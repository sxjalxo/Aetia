//! A reader for an auditd log that is still being written.
//!
//! The one property everything here protects: a line with no terminating
//! newline is a write in progress, not a line. Yield it and every poll
//! invents a drop, which would make the adapter's `unparseable_lines` a
//! function of how often the reader was called rather than of the input.

use aetia_model::SourceError;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

/// How long to wait before looking for new bytes again. Not configurable:
/// it trades latency against wakeups and nothing in the design depends on
/// the value.
const POLL: Duration = Duration::from_millis(100);

/// Why a follow stopped. Every variant means the snapshot is partial, so
/// every one of them also sets `truncated` on the build's report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FollowEnd {
    Limit,
    Idle,
    Rotation,
    Error,
}

impl FollowEnd {
    pub fn as_str(self) -> &'static str {
        match self {
            FollowEnd::Limit => "limit",
            FollowEnd::Idle => "idle",
            FollowEnd::Rotation => "rotation",
            FollowEnd::Error => "error",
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
    /// Bytes read so far. Compared against the file's length to notice a
    /// truncation under the open handle.
    offset: u64,
    /// Bytes read but not yet terminated by a newline.
    partial: Vec<u8>,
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
    partial_at_stop: u64,
    bounds: FollowBounds,
    last_byte: Instant,
    end: Option<FollowEnd>,
}

impl FollowReader {
    pub fn open(path: &Path, bounds: FollowBounds) -> Result<Self, SourceError> {
        let file = File::open(path).map_err(|e| SourceError::Io(e.to_string()))?;
        Ok(Self {
            file,
            offset: 0,
            partial: Vec::new(),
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
    fn stop(&mut self, why: FollowEnd) {
        if self.end.is_some() {
            return;
        }
        self.end = Some(why);
        if !self.partial.is_empty() {
            self.partial_at_stop += 1;
            self.partial.clear();
        }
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
            if let Some(i) = self.partial.iter().position(|&b| b == b'\n') {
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
                if valid {
                    return Some(&self.line);
                }
                continue;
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
                    if self.last_byte.elapsed() >= self.bounds.idle {
                        self.stop(FollowEnd::Idle);
                        return None;
                    }
                    std::thread::sleep(POLL);
                }
                Ok(n) => {
                    self.offset += n as u64;
                    self.last_byte = Instant::now();
                    self.partial.extend_from_slice(&buf[..n]);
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

    /// The property the whole design rests on: an unterminated line is a
    /// write in progress, so it is held. Yielding it would make the
    /// adapter's `unparseable_lines` a function of polling frequency.
    #[test]
    fn a_half_written_line_is_held_until_its_newline_arrives() {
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
    }

    /// `logrotate copytruncate` shrinks the file under the open handle. A
    /// rename-then-create rotation is NOT detectable this way and ends as
    /// `Idle`; that gap is stated in the spec and in limitations.md.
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
}
