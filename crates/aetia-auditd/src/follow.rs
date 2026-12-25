//! A reader for an auditd log that is still being written.
//!
//! The one property everything here protects: a line with no terminating
//! newline is a write in progress, not a line. Yield it and every poll
//! invents a drop, which would make the adapter's `unparseable_lines` a
//! function of how often the reader was called rather than of the input.

use aetia_model::SourceError;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long to wait before looking for new bytes again. Not configurable:
/// it trades latency against wakeups and nothing in the design depends on
/// the value.
const POLL: Duration = Duration::from_millis(100);

/// The most unterminated bytes to hold before giving up on the line they
/// belong to. Not configurable, for the same reason `POLL` is not: nothing
/// in the design depends on the value, and no real auditd record comes
/// close to it. It exists to bound memory on an input that never completes
/// a line, which a follow can meet and a whole-file read cannot.
pub const MAX_UNFRAMED: usize = 1 << 20;

/// Enough of a file's identity to tell "the same file" from "a different
/// file at the same path". Only equality is ever asked of it.
type FileId = (u64, u64);

#[cfg(unix)]
fn id_from(m: &std::fs::Metadata) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt;
    Some((m.dev(), m.ino()))
}

/// No identity on Windows, which disables the check rather than failing
/// it. `volume_serial_number` and `file_index` are behind an unstable std
/// feature, and the stable alternative does not work: NTFS file-system
/// tunneling restores a deleted file's creation time to a new file of the
/// same name created within about 15 seconds, which is precisely the
/// rename-then-create pattern this would be trying to catch. A real
/// identity needs `GetFileInformationByHandle` through hand-written FFI.
/// Not worth it here: an auditd log is a Linux artifact, so following one
/// live on Windows is not a deployment.
#[cfg(not(unix))]
fn id_from(_m: &std::fs::Metadata) -> Option<FileId> {
    None
}

/// The identity of whatever the path names NOW, which need not be the file
/// the reader holds open. `Err(NotFound)` means the path is gone. Opens
/// the file because a handle's metadata is what carries an identity on
/// some platforms.
fn id_at_path(p: &Path) -> std::io::Result<Option<FileId>> {
    let f = File::open(p)?;
    Ok(id_from(&f.metadata()?))
}

/// How many consumed bytes to keep as a witness of the content under the
/// handle. A truncation that regrows past our offset inside one poll is
/// invisible to both other checks — the file is tall again, so nothing looks
/// short, and `copytruncate` keeps the inode — but it cannot hide from the
/// bytes themselves. 64 is far below any real record, so the compare is
/// against content, not against a boundary.
const ANCHOR: usize = 64;

/// Read at an absolute offset without disturbing the sequential position.
#[cfg(unix)]
fn read_at(f: &File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    f.read_at(buf, off)
}

/// Windows has no `read_at`: `seek_read` moves the file pointer, so the
/// caller's position is saved and restored around it. Unlike the identity
/// check above, this one works here, so the anchor closes on Windows a gap
/// that `id_from` has to concede.
#[cfg(not(unix))]
fn read_at(f: &File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    use std::io::{Seek, SeekFrom};
    use std::os::windows::fs::FileExt;
    let mut f = f;
    let here = (&mut f).stream_position()?;
    let got = f.seek_read(buf, off);
    (&mut f).seek(SeekFrom::Start(here))?;
    got
}

/// Whether a probe of the path says the handle we hold is no longer the
/// log. Split out as a pure function so the decision is covered on every
/// platform, including those where `id_from` reports nothing and the
/// integration tests below cannot run.
fn path_says_rotated(open: FileId, probe: &std::io::Result<Option<FileId>>) -> bool {
    match probe {
        // The path names a different file than the one we hold.
        Ok(Some(now)) => *now != open,
        // Rotated away with no replacement.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        // An identity this platform does not report, or a path we could
        // not examine. Never stop on missing information: the handle still
        // works, and a rotation reported from a failed probe would truncate
        // a healthy snapshot and name a cause that never happened.
        Ok(None) | Err(_) => false,
    }
}

/// Why a follow stopped. Every variant means the snapshot is partial, so
/// every one of them also sets `truncated` on the build's report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FollowEnd {
    Limit,
    Idle,
    /// The file under the handle is no longer the one being followed:
    /// shrunk, renamed away, or emptied and refilled. The last is found by
    /// content, not by metadata, because a refill past our offset leaves
    /// length and identity both unchanged.
    Rotation,
    Error,
    /// More than `MAX_UNFRAMED` bytes held with no line terminator. The
    /// bytes are discarded and counted like any other non-limit stop's.
    Unframed,
}

impl FollowEnd {
    pub fn as_str(self) -> &'static str {
        match self {
            FollowEnd::Limit => "limit",
            FollowEnd::Idle => "idle",
            FollowEnd::Rotation => "rotation",
            FollowEnd::Error => "error",
            FollowEnd::Unframed => "unframed",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct FollowBounds {
    /// Records read, not events mapped. `None` leaves `idle`, `rotation`
    /// and `error` as the only ways to stop.
    pub limit: Option<u64>,
    /// Measured from the last byte READ, not the last event yielded: a
    /// group can buffer many lines without completing, and a follow that
    /// stopped while records were still arriving would be a bug.
    pub idle: Duration,
}

pub struct FollowReader {
    file: File,
    /// Kept so the path can be re-examined. The open handle cannot answer
    /// what the path names now: it follows the file, so after a rename it
    /// serves the renamed one and reports its own unchanged metadata.
    path: PathBuf,
    /// The identity of the file this reader opened, or `None` where the
    /// platform does not report one.
    id: Option<FileId>,
    /// Bytes read so far. Compared against the file's length to notice a
    /// truncation under the open handle.
    offset: u64,
    /// The last `ANCHOR` bytes consumed, re-checked against the file before
    /// any later read is trusted. Empty until the first byte arrives, when
    /// there is nothing yet to splice onto.
    anchor: Vec<u8>,
    /// Bytes read but not yet terminated by a newline.
    partial: Vec<u8>,
    /// How much of `partial` has already been searched for a newline.
    /// Without this the search restarts at byte 0 on every read, which
    /// makes a no-newline input quadratic.
    scanned: usize,
    /// The line handed out by the last `next_line`, reused every call so
    /// that following costs no more allocations than reading does.
    line: String,
    /// Complete lines framed, valid UTF-8 or not. This is what `limit`
    /// bounds.
    records: u64,
    /// Lines that arrived and could not be decoded. Counted as
    /// unparseable by the adapter, which keeps
    /// `lines == unparseable + grouped` true.
    invalid_utf8_lines: u64,
    /// At most one: a partial line still buffered when the stop fired. In
    /// neither `lines` nor `unparseable_lines`, because it is not a line.
    /// A Limit stop contributes nothing: what it leaves buffered is
    /// explained by the limit, not by an incomplete write.
    partial_at_stop: u64,
    bounds: FollowBounds,
    last_byte: Instant,
    end: Option<FollowEnd>,
}

impl FollowReader {
    pub fn open(path: &Path, bounds: FollowBounds) -> Result<Self, SourceError> {
        let file = File::open(path).map_err(|e| SourceError::Io(e.to_string()))?;
        let id = file.metadata().ok().and_then(|m| id_from(&m));
        Ok(Self {
            file,
            path: path.to_path_buf(),
            id,
            offset: 0,
            anchor: Vec::new(),
            partial: Vec::new(),
            scanned: 0,
            line: String::new(),
            records: 0,
            invalid_utf8_lines: 0,
            partial_at_stop: 0,
            bounds,
            last_byte: Instant::now(),
            end: None,
        })
    }

    pub fn end(&self) -> Option<FollowEnd> {
        self.end
    }

    pub fn records(&self) -> u64 {
        self.records
    }

    pub fn invalid_utf8_lines(&self) -> u64 {
        self.invalid_utf8_lines
    }

    pub fn partial_at_stop(&self) -> u64 {
        self.partial_at_stop
    }

    /// Latch the reason and account for anything still buffered.
    /// Idempotent: the first reason wins, so a later call cannot relabel
    /// the stop.
    /// Whether the bytes already consumed are still what the file holds at
    /// that position. This is the only check that can see an in-place
    /// truncation: length cannot, because the file regrew, and identity
    /// cannot, because the inode never changed.
    ///
    /// `Err(())` means the probe itself could not run, which decides nothing.
    fn anchor_holds(&self) -> Result<bool, ()> {
        if self.anchor.is_empty() {
            return Ok(true);
        }
        let Some(at) = self.offset.checked_sub(self.anchor.len() as u64) else {
            return Ok(true);
        };
        let mut buf = vec![0u8; self.anchor.len()];
        let mut got = 0;
        while got < buf.len() {
            match read_at(&self.file, &mut buf[got..], at + got as u64) {
                // Short of what we already consumed: the content is gone.
                Ok(0) => return Ok(false),
                Ok(n) => got += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(()),
            }
        }
        Ok(buf == self.anchor)
    }

    fn stop(&mut self, why: FollowEnd) {
        if self.end.is_some() {
            return;
        }
        self.end = Some(why);
        // Only the read path can leave a genuine partial line behind: the
        // newline search runs before it, so anything still buffered there
        // has no `\n`. A Limit stop is different, because it fires BEFORE
        // that search, so the buffer can hold whole lines the limit simply
        // told us not to read. Counting those as a partial line would put
        // a line that never existed into the build report on every
        // bounded run over a non-empty file.
        if why != FollowEnd::Limit && !self.partial.is_empty() {
            self.partial_at_stop += 1;
        }
        self.partial.clear();
        // `scanned` is left stale on purpose: it can now exceed
        // `partial.len()`, but it is only used to slice `partial` in
        // `next_line`, right after the `end.is_some()` early return, and
        // every `stop` call site returns `None` at once with `end` set for
        // good, so no later call reaches that slice. Resetting it would be
        // dead code.
    }

    /// The next complete line, or `None` once a bound has fired. `None` is
    /// final: it never resumes.
    pub fn next_line(&mut self) -> Option<&str> {
        loop {
            if self.end.is_some() {
                return None;
            }
            if let Some(n) = self.bounds.limit {
                if self.records >= n {
                    self.stop(FollowEnd::Limit);
                    return None;
                }
            }
            if let Some(rel) = self.partial[self.scanned..]
                .iter()
                .position(|&b| b == b'\n')
            {
                let i = self.scanned + rel;
                let mut end = i;
                if end > 0 && self.partial[end - 1] == b'\r' {
                    end -= 1;
                }
                self.records += 1;
                let valid = match std::str::from_utf8(&self.partial[..end]) {
                    Ok(s) => {
                        self.line.clear();
                        self.line.push_str(s);
                        true
                    }
                    Err(_) => {
                        self.invalid_utf8_lines += 1;
                        false
                    }
                };
                self.partial.drain(..=i);
                // The buffer shifted, and nothing remaining has been
                // searched: everything before the newline we just consumed
                // is gone.
                self.scanned = 0;
                if valid {
                    return Some(&self.line);
                }
                continue;
            }
            // Nothing in what we hold ends a line, so the next search can
            // start where this one gave up.
            self.scanned = self.partial.len();
            // Checked HERE, where the search has just failed over the whole
            // buffer, so these bytes provably cannot complete a line.
            // Checking as bytes ARRIVE would stop on the read carrying a
            // long line's terminator and discard a complete line, which is
            // the one outcome this reader exists to prevent. The bound is
            // therefore reached, not exceeded, by a line of exactly
            // `MAX_UNFRAMED` bytes.
            if self.partial.len() > MAX_UNFRAMED {
                self.stop(FollowEnd::Unframed);
                return None;
            }
            let mut buf = [0u8; 8192];
            let read = self.file.read(&mut buf);
            match read {
                Ok(0) => {
                    // Check for a truncation before sleeping: a shrunk file
                    // will never yield again, so waiting out the idle bound
                    // would report the wrong reason.
                    match self.file.metadata() {
                        Ok(m) if m.len() < self.offset => {
                            self.stop(FollowEnd::Rotation);
                            return None;
                        }
                        Ok(_) => {}
                        Err(_) => {
                            self.stop(FollowEnd::Error);
                            return None;
                        }
                    }
                    // A rename-then-create rotation can only surface here.
                    // Our handle keeps serving the renamed file, so nothing
                    // shrinks and the length check above passes, while the
                    // read stays empty for good. Checking identity on an
                    // empty read also keeps clear of the invariant that
                    // anything buffered at a read-path stop has no newline:
                    // no bytes arrived, so nothing was buffered.
                    if let Some(open_id) = self.id {
                        if path_says_rotated(open_id, &id_at_path(&self.path)) {
                            self.stop(FollowEnd::Rotation);
                            return None;
                        }
                    }
                    let waited = self.last_byte.elapsed();
                    if waited >= self.bounds.idle {
                        self.stop(FollowEnd::Idle);
                        return None;
                    }
                    // Never sleep past the deadline, so `idle` means what it
                    // says instead of being rounded up to a multiple of POLL.
                    std::thread::sleep(POLL.min(self.bounds.idle - waited));
                }
                Ok(n) => {
                    // Before these bytes are trusted, confirm the content we
                    // already consumed is still there. A file truncated and
                    // regrown past our offset hands back a read from the
                    // middle of a different record, and appending it to a
                    // partial line would yield a record that was never
                    // written. Losing input is a drop this adapter counts;
                    // inventing input is not something a later reader could
                    // ever detect.
                    match self.anchor_holds() {
                        Ok(true) => {}
                        Ok(false) => {
                            self.stop(FollowEnd::Rotation);
                            return None;
                        }
                        // A probe that could not run decides nothing, exactly
                        // as a failed identity probe decides nothing.
                        Err(()) => {}
                    }
                    self.offset += n as u64;
                    self.last_byte = Instant::now();
                    self.partial.extend_from_slice(&buf[..n]);
                    let keep = n.min(ANCHOR);
                    if keep == ANCHOR {
                        self.anchor.clear();
                    } else if self.anchor.len() + keep > ANCHOR {
                        let drop = self.anchor.len() + keep - ANCHOR;
                        self.anchor.drain(..drop);
                    }
                    self.anchor.extend_from_slice(&buf[n - keep..n]);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    self.stop(FollowEnd::Error);
                    return None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::Duration;

    /// Tens of milliseconds: the suite is single-tier and cannot afford a
    /// test that sleeps for seconds.
    fn bounds(limit: Option<u64>) -> FollowBounds {
        FollowBounds {
            limit,
            idle: Duration::from_millis(50),
        }
    }

    fn fresh(name: &str, body: &[u8]) -> std::path::PathBuf {
        let d = std::env::temp_dir().join("aetia-auditd-follow");
        std::fs::create_dir_all(&d).expect("dir");
        let p = d.join(name);
        std::fs::write(&p, body).expect("write");
        p
    }

    fn append(p: &std::path::Path, body: &[u8]) {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(p)
            .expect("append");
        f.write_all(body).expect("write");
    }

    fn drain(r: &mut FollowReader) -> Vec<String> {
        let mut got = Vec::new();
        while let Some(line) = r.next_line() {
            got.push(line.to_string());
        }
        got
    }

    #[test]
    fn complete_lines_are_framed_and_the_idle_bound_ends_the_read() {
        let p = fresh("framed.log", b"a\nb\n");
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(drain(&mut r), vec!["a", "b"]);
        assert_eq!(r.end(), Some(FollowEnd::Idle));
        assert_eq!(r.records(), 2);
    }

    #[test]
    fn a_carriage_return_is_stripped_as_str_lines_strips_it() {
        let p = fresh("crlf.log", b"a\r\nb\n");
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(drain(&mut r), vec!["a", "b"]);
    }

    /// A line split across two reads is reassembled. The stronger property,
    /// that an unterminated tail is never yielded at all, is pinned by
    /// `a_partial_line_still_held_at_the_stop_is_counted_and_dropped`:
    /// this test appends before the second call, so it never reaches a
    /// zero-byte read with a partial line buffered.
    #[test]
    fn a_line_split_across_two_reads_is_reassembled() {
        let p = fresh("partial.log", b"a\nhal");
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(r.next_line(), Some("a"));
        append(&p, b"f\n");
        assert_eq!(r.next_line(), Some("half"));
        assert_eq!(r.records(), 2, "the held line counts once, when complete");
    }

    #[test]
    fn a_partial_line_still_held_at_the_stop_is_counted_and_dropped() {
        let p = fresh("atstop.log", b"a\nhal");
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(drain(&mut r), vec!["a"]);
        assert_eq!(r.end(), Some(FollowEnd::Idle));
        assert_eq!(r.partial_at_stop(), 1);
        assert_eq!(r.records(), 1, "half a line is not a record");
    }

    /// Batch rejects the whole file for one bad byte. Per-line validation
    /// rejects one line. This is the divergence `limitations.md` states.
    #[test]
    fn an_invalid_utf8_line_is_counted_and_the_next_line_still_arrives() {
        let p = fresh("utf8.log", b"a\n\xff\xfe\nc\n");
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(drain(&mut r), vec!["a", "c"]);
        assert_eq!(r.invalid_utf8_lines(), 1);
        assert_eq!(r.records(), 3, "it was framed, so it was read");
    }

    #[test]
    fn the_limit_stops_the_read_at_exactly_n_records() {
        let p = fresh("limit.log", b"a\nb\nc\n");
        let mut r = FollowReader::open(&p, bounds(Some(2))).expect("open");
        assert_eq!(drain(&mut r), vec!["a", "b"]);
        assert_eq!(r.end(), Some(FollowEnd::Limit));
        assert_eq!(r.records(), 2, "the bound counts framed lines");
        assert_eq!(
            r.partial_at_stop(),
            0,
            "`c\\n` was whole; the limit is why it went unread, not an incomplete write"
        );
    }

    /// `None` is final. The drive loop in `source.rs` does not depend on
    /// this today, because it latches its own `finished` flag, but the
    /// contract is documented there as a requirement on every reader, and
    /// an undocumented-but-tested invariant outlives a verified-once one.
    #[test]
    fn none_is_final_even_if_the_file_grows_again() {
        let p = fresh("fused.log", b"a\n");
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(drain(&mut r), vec!["a"]);
        assert_eq!(r.end(), Some(FollowEnd::Idle));
        append(&p, b"b\nc\n");
        for _ in 0..3 {
            assert_eq!(r.next_line(), None, "a latched stop never resumes");
        }
        assert_eq!(r.end(), Some(FollowEnd::Idle), "nor does the reason change");
    }

    #[test]
    fn a_bare_newline_and_a_bare_crlf_each_frame_an_empty_line() {
        let p = fresh("empty.log", b"\n\r\na\n");
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(drain(&mut r), vec!["", "", "a"]);
        assert_eq!(r.records(), 3, "an empty line is still a line that arrived");
    }

    /// The decision these feed is pure, so it is checked on every platform
    /// even where no identity is reported and the rename tests are skipped.
    #[test]
    fn an_unchanged_identity_is_not_a_rotation() {
        assert!(!path_says_rotated((1, 2), &Ok(Some((1, 2)))));
    }

    #[test]
    fn a_changed_identity_is_a_rotation() {
        assert!(path_says_rotated((1, 2), &Ok(Some((1, 3)))));
        assert!(path_says_rotated((1, 2), &Ok(Some((9, 2)))));
    }

    #[test]
    fn a_vanished_path_is_a_rotation() {
        let gone = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        assert!(path_says_rotated((1, 2), &Err(gone)));
    }

    /// The two ways identity can be missing rather than different. Both
    /// must leave the follow alone: a rotation invented from a failed probe
    /// would cut a healthy read short and blame something that never
    /// happened.
    #[test]
    fn missing_information_is_never_a_rotation() {
        assert!(!path_says_rotated((1, 2), &Ok(None)));
        let denied = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "no");
        assert!(!path_says_rotated((1, 2), &Err(denied)));
    }

    #[cfg(unix)]
    fn rename_away(p: &std::path::Path) -> std::path::PathBuf {
        let moved = p.with_extension("1");
        let _ = std::fs::remove_file(&moved);
        std::fs::rename(p, &moved).expect("rename");
        moved
    }

    /// `logrotate` without `copytruncate`: the log is renamed and a fresh
    /// one created at the same path. Our handle keeps serving the renamed
    /// file, which never grows again, so nothing shrinks and the length
    /// check cannot see it. Identity does, and the operator gets
    /// `rotation` instead of being told the log went quiet.
    #[cfg(unix)]
    #[test]
    fn a_log_renamed_and_recreated_ends_the_read_as_rotation() {
        let p = fresh("renamed.log", b"a\n");
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(r.next_line(), Some("a"));
        let moved = rename_away(&p);
        std::fs::write(&p, b"b\n").expect("recreate");
        assert_eq!(r.next_line(), None, "the new file is not ours to read");
        assert_eq!(r.end(), Some(FollowEnd::Rotation));
        let _ = std::fs::remove_file(moved);
    }

    /// Rotated away with no replacement. Still a rotation, not an error and
    /// not a quiet log.
    #[cfg(unix)]
    #[test]
    fn a_log_renamed_with_no_replacement_ends_the_read_as_rotation() {
        let p = fresh("vanished.log", b"a\n");
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(r.next_line(), Some("a"));
        let moved = rename_away(&p);
        assert_eq!(r.next_line(), None);
        assert_eq!(r.end(), Some(FollowEnd::Rotation));
        let _ = std::fs::remove_file(moved);
    }

    /// The guard on all of the above: an untouched quiet log still ends as
    /// `idle`, on every platform.
    #[test]
    fn an_untouched_quiet_log_still_ends_as_idle_not_rotation() {
        let p = fresh("quiet.log", b"a\n");
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(drain(&mut r), vec!["a"]);
        assert_eq!(r.end(), Some(FollowEnd::Idle));
    }

    /// `logrotate copytruncate` shrinks the file under the open handle,
    /// which the length check catches without needing an identity.
    #[test]
    fn a_file_truncated_under_the_handle_ends_the_read_as_rotation() {
        let p = fresh("rotate.log", b"a\n");
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(r.next_line(), Some("a"));
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&p)
            .expect("truncate");
        assert_eq!(r.next_line(), None);
        assert_eq!(r.end(), Some(FollowEnd::Rotation));
    }

    /// Truncate, then regrow past the old offset before the next read.
    /// Neither existing check can see this: the file is tall again, so the
    /// length check passes, and `copytruncate` keeps the inode, so the
    /// identity check passes too. Without an anchor the handle resumes mid
    /// record and splices bytes of a new record onto a partial line of an
    /// old one, yielding the join as an ordinary line — fabricated input,
    /// which is worse than input lost.
    #[test]
    fn a_truncate_and_regrow_within_one_poll_is_a_rotation_not_a_spliced_line() {
        let p = fresh("regrow.log", b"a\nPARTIAL");
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(r.next_line(), Some("a"));
        // Longer than the reader's offset, so nothing ever looks short.
        std::fs::write(&p, b"type=NEW msg=audit(9.9:9): name=\"/replaced\"\n").expect("regrow");
        assert_eq!(
            r.next_line(),
            None,
            "no line may be built from content the handle did not read in order"
        );
        assert_eq!(r.end(), Some(FollowEnd::Rotation));
        // The invariant this design had to respect: whatever is buffered at a
        // read-path stop carries no newline. The check runs BEFORE the new
        // bytes are appended, so only the old partial is held. A check placed
        // after them could buffer a newline and miscount the partial line,
        // which is why `limitations.md` had rejected the metadata variant.
        // Exactly one partial line is held, and it is the OLD one: the
        // check ran before the new bytes could add a newline to it.
        assert_eq!(r.partial_at_stop(), 1);
    }

    /// The anchor must not cost a legitimate follow. Ordinary appends leave
    /// consumed bytes untouched, so many reads in a row have to pass the
    /// check — a false rotation here would stop a healthy log, which is a
    /// worse failure in practice than the splice this guards against.
    #[test]
    fn repeated_appends_past_the_anchor_are_never_a_rotation() {
        let p = fresh("appends.log", b"first\n");
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(r.next_line(), Some("first"));
        // Each append is longer than ANCHOR, so the witness is fully
        // replaced every round rather than merely shifted.
        let mut want = vec!["first".to_string()];
        for i in 0..5 {
            let line = format!("{}{}\n", "x".repeat(ANCHOR + 7), i);
            append(&p, line.as_bytes());
            want.push(line.trim_end().to_string());
        }
        let mut got = vec!["first".to_string()];
        got.extend(drain(&mut r));
        assert_eq!(got, want, "every appended line arrives");
        assert_eq!(
            r.end(),
            Some(FollowEnd::Idle),
            "a growing log ends as idle, never as rotation"
        );
    }

    /// Regrown to exactly the old length, so even a length check taken at the
    /// right moment would see nothing. Only the content differs.
    #[test]
    fn a_regrow_to_the_same_length_with_different_content_is_a_rotation() {
        let p = fresh("samelen.log", b"aaaa\nbbbb\n");
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(r.next_line(), Some("aaaa"));
        assert_eq!(r.next_line(), Some("bbbb"));
        std::fs::write(&p, b"cccc\ndddd\n").expect("regrow");
        append(&p, b"eeee\n");
        assert_eq!(r.next_line(), None);
        assert_eq!(r.end(), Some(FollowEnd::Rotation));
    }
    /// The bound fires only when NOTHING in what we hold completes a line,
    /// so it must be checked after the newline search fails, not when the
    /// bytes arrive. A line that ends exactly AT the bound proves the
    /// difference: checking on arrival would stop on the read that carries
    /// its terminator and discard a complete line, which is the one thing
    /// this reader exists to avoid.
    #[test]
    fn a_line_ending_exactly_at_the_bound_is_framed_not_discarded() {
        let mut body = vec![b'a'; MAX_UNFRAMED];
        body.extend_from_slice(b"\ntail\n");
        let p = fresh("atbound.log", &body);
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        let got = drain(&mut r);
        assert_eq!(got.len(), 2, "the long line and its successor both arrive");
        assert_eq!(got[0].len(), MAX_UNFRAMED);
        assert_eq!(got[1], "tail");
        assert_eq!(
            r.end(),
            Some(FollowEnd::Idle),
            "the bound was reached, not exceeded"
        );
        assert_eq!(r.records(), 2);
        assert_eq!(r.partial_at_stop(), 0);
    }

    /// Past the bound with no terminator the read stops and the snapshot is
    /// written. The held bytes are discarded and counted exactly as every
    /// other non-limit stop already counts them.
    #[test]
    fn an_unframed_buffer_past_the_bound_stops_the_read() {
        let body = vec![b'a'; MAX_UNFRAMED + 1];
        let p = fresh("pastbound.log", &body);
        let mut r = FollowReader::open(&p, bounds(None)).expect("open");
        assert_eq!(drain(&mut r), Vec::<String>::new());
        assert_eq!(r.end(), Some(FollowEnd::Unframed));
        assert_eq!(r.records(), 0, "nothing was ever framed");
        assert_eq!(r.partial_at_stop(), 1, "the held bytes are not a line");
    }
}
