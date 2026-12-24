//! A reader for an auditd stream the caller pushes, read blocking until the
//! stream ends.
//!
//! `follow.rs` hand-rolls line framing to protect one property: "a line with
//! no terminating newline is a write in progress, not a line." A poll cannot
//! tell *not yet* from *never*. A blocking read at end of stream can, so this
//! reader does not need that state machine -- and, more importantly, must not
//! inherit its conclusion. Here the unterminated tail is a complete record
//! that simply lacks a newline, and it is YIELDED. `str::lines` already
//! yields it on the resident path; discarding it here would make the same
//! bytes give different graphs through two readers.

use crate::follow::MAX_UNFRAMED;
use std::io::{BufRead, Read};

/// Why a stream read stopped. A separate enum from `FollowEnd`, which carries
/// a `Rotation` that cannot happen to a pipe and an `Idle` this adapter
/// declines, and which has no variant for a clean end at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamEnd {
    /// The stream ended. The ONLY reason that leaves the read complete.
    Eof,
    Limit,
    Error,
    /// More than `MAX_UNFRAMED` bytes with no line terminator. The bytes are
    /// discarded.
    Unframed,
}

impl StreamEnd {
    pub fn as_str(self) -> &'static str {
        match self {
            StreamEnd::Eof => "eof",
            StreamEnd::Limit => "limit",
            StreamEnd::Error => "error",
            StreamEnd::Unframed => "unframed",
        }
    }
}

pub struct StreamReader<R: BufRead> {
    reader: R,
    buf: Vec<u8>,
    line: String,
    records: u64,
    invalid_utf8_lines: u64,
    /// Framed lines this reader may consume, or `None` for all of them.
    /// Compared against `records` rather than decremented, mirroring
    /// `follow.rs`'s loop head.
    limit: Option<u64>,
    end: Option<StreamEnd>,
}

impl<R: BufRead> StreamReader<R> {
    pub fn new(reader: R, limit: Option<u64>) -> Self {
        Self {
            reader,
            buf: Vec::new(),
            line: String::new(),
            records: 0,
            invalid_utf8_lines: 0,
            limit,
            end: None,
        }
    }

    pub fn end(&self) -> Option<StreamEnd> {
        self.end
    }

    pub fn records(&self) -> u64 {
        self.records
    }

    pub fn invalid_utf8_lines(&self) -> u64 {
        self.invalid_utf8_lines
    }

    /// First reason wins: a stop is final and is never overwritten.
    fn stop(&mut self, why: StreamEnd) {
        if self.end.is_none() {
            self.end = Some(why);
        }
    }

    /// `None` means no further line will arrive, and is FINAL: once this
    /// returns `None`, every later call returns it too. That contract is what
    /// lets `source.rs`'s drive loop call `Grouper::finish` on every exit
    /// path without growing a second one.
    pub fn next_line(&mut self) -> Option<&str> {
        let mut found = false;
        loop {
            if self.end.is_some() {
                break;
            }
            if let Some(n) = self.limit {
                if self.records >= n {
                    self.stop(StreamEnd::Limit);
                    break;
                }
            }
            self.buf.clear();
            let read = (&mut self.reader)
                // The `+ 1` is load-bearing. `follow.rs` bounds CONTENT bytes,
                // terminator excluded, so a line of `MAX_UNFRAMED` content
                // bytes plus its newline must be allowed to frame here too.
                .take(MAX_UNFRAMED as u64 + 1)
                .read_until(b'\n', &mut self.buf);
            let n = match read {
                Ok(n) => n,
                Err(_) => {
                    // Records already yielded stand; the error ends the
                    // stream, it does not retract them.
                    self.stop(StreamEnd::Error);
                    break;
                }
            };
            if n == 0 {
                // Exhausted with nothing held. This is both the empty stream
                // and the byte after a trailing newline, which is why a
                // stream ending `b"a\n"` yields no phantom empty record.
                self.stop(StreamEnd::Eof);
                break;
            }
            // Branch on whether the DELIMITER was consumed, NEVER on `n`
            // alone. `MAX_UNFRAMED + 1` bytes ending in a newline are a
            // framed line; the same count without one is the bound being
            // exceeded. Deciding from the count alone conflates them.
            let framed = self.buf.last() == Some(&b'\n');
            let end = if framed {
                let mut e = self.buf.len() - 1;
                // `\r` is stripped ONLY here, immediately before the consumed
                // `\n`, because that is the only place `str::lines` strips it.
                if e > 0 && self.buf[e - 1] == b'\r' {
                    e -= 1;
                }
                e
            } else if self.buf.len() == MAX_UNFRAMED + 1 {
                self.stop(StreamEnd::Unframed);
                break;
            } else {
                // EOF mid-line: a complete record that lacks a newline. A
                // lone trailing `\r` is KEPT -- see the module doc.
                self.buf.len()
            };
            // BEFORE the UTF-8 check, matching `follow.rs:237`, which
            // increments before validating at `:238`. On both live paths
            // `records` counts framed lines whether or not they decode, so a
            // framed undecodable line spends limit budget. Counting after
            // validation would make the two readers disagree.
            self.records += 1;
            match std::str::from_utf8(&self.buf[..end]) {
                Ok(s) => {
                    self.line.clear();
                    self.line.push_str(s);
                    found = true;
                    break;
                }
                Err(_) => {
                    // Counted and skipped, never surfaced: the one caller is
                    // a drive loop with nowhere to put a per-line error.
                    self.invalid_utf8_lines += 1;
                }
            }
        }
        if found {
            Some(&self.line)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Drive a reader to exhaustion, collecting every line it yields.
    fn drain(bytes: &[u8], limit: Option<u64>) -> (Vec<String>, Option<StreamEnd>, u64, u64) {
        let mut r = StreamReader::new(Cursor::new(bytes.to_vec()), limit);
        let mut out = Vec::new();
        while let Some(l) = r.next_line() {
            out.push(l.to_string());
        }
        (out, r.end(), r.records(), r.invalid_utf8_lines())
    }

    #[test]
    fn a_line_split_across_two_reads_is_reassembled() {
        // `chain` under `BufReader` delivers the line in two chunks.
        let first = Cursor::new(b"type=SYSCALL ms".to_vec());
        let second = Cursor::new(b"g=audit(1:2):\n".to_vec());
        let mut r = StreamReader::new(std::io::BufReader::new(first.chain(second)), None);
        assert_eq!(r.next_line(), Some("type=SYSCALL msg=audit(1:2):"));
        assert_eq!(r.next_line(), None);
        assert_eq!(r.end(), Some(StreamEnd::Eof));
    }

    #[test]
    fn a_line_of_exactly_the_bound_in_content_bytes_still_frames() {
        let mut body = vec![b'a'; MAX_UNFRAMED];
        body.push(b'\n');
        let (lines, end, records, _) = drain(&body, None);
        assert_eq!(
            lines.len(),
            1,
            "the newline does not count against the bound"
        );
        assert_eq!(lines[0].len(), MAX_UNFRAMED);
        assert_eq!(end, Some(StreamEnd::Eof));
        assert_eq!(records, 1);
    }

    #[test]
    fn the_bound_filled_with_no_newline_stops_unframed() {
        // One byte over the bound: the same body size as `follow.rs`'s test of
        // its own bound, so the two readers are pinned at the same edge.
        let body = vec![b'a'; MAX_UNFRAMED + 1];
        let (lines, end, _, _) = drain(&body, None);
        assert!(
            lines.is_empty(),
            "the unframed bytes are discarded, not yielded"
        );
        assert_eq!(
            end,
            Some(StreamEnd::Unframed),
            "bytes past the bound with no terminator are discarded, not yielded"
        );
    }

    #[test]
    fn an_unterminated_tail_at_exactly_the_bound_is_still_a_record() {
        let body = vec![b'a'; MAX_UNFRAMED];
        let (lines, end, records, _) = drain(&body, None);
        assert_eq!(lines.len(), 1, "at the bound, not over it");
        assert_eq!(lines[0].len(), MAX_UNFRAMED);
        assert_eq!(end, Some(StreamEnd::Eof));
        assert_eq!(records, 1);
    }

    #[test]
    fn crlf_framing_strips_the_carriage_return() {
        let (lines, end, _, _) = drain(b"a\r\nb\r\n", None);
        assert_eq!(lines, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(end, Some(StreamEnd::Eof));
    }

    /// The counterpart to the test above, and the one a naive implementation
    /// fails: `str::lines` keeps a lone trailing `\r`, stripping it ONLY
    /// before a `\n`. Measured: `"a\r".lines()` yields `["a\r"]`.
    #[test]
    fn a_lone_trailing_carriage_return_is_kept() {
        let (lines, end, _, _) = drain(b"a\r", None);
        assert_eq!(
            lines,
            vec!["a\r".to_string()],
            "no newline, so no `\\r` to strip"
        );
        assert_eq!(end, Some(StreamEnd::Eof));
    }

    /// The claim this whole sub-project exists to make.
    #[test]
    fn a_stream_ending_mid_line_yields_the_final_record_and_is_complete() {
        let (lines, end, records, _) = drain(b"a\nb", None);
        assert_eq!(lines, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(records, 2, "the unterminated tail is a record");
        assert_eq!(
            end,
            Some(StreamEnd::Eof),
            "a blocking reader at EOF knows no further byte can arrive"
        );
    }

    #[test]
    fn a_stream_ending_on_a_newline_yields_no_phantom_record() {
        let (lines, end, records, _) = drain(b"a\nb\n", None);
        assert_eq!(lines, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(records, 2, "exactly two, not a third empty one");
        assert_eq!(end, Some(StreamEnd::Eof));
    }

    #[test]
    fn an_empty_stream_yields_nothing_and_is_complete() {
        let (lines, end, records, _) = drain(b"", None);
        assert!(lines.is_empty());
        assert_eq!(records, 0);
        assert_eq!(end, Some(StreamEnd::Eof));
    }

    /// `"\n".lines()` yields `[""]` and `"a\n\n".lines()` yields `["a", ""]`:
    /// an empty framed line IS a record. Measured, not assumed.
    #[test]
    fn an_empty_framed_line_is_a_record() {
        let (lines, _, records, _) = drain(b"\n", None);
        assert_eq!(lines, vec!["".to_string()]);
        assert_eq!(records, 1);

        let (lines, _, records, _) = drain(b"a\n\n", None);
        assert_eq!(lines, vec!["a".to_string(), "".to_string()]);
        assert_eq!(records, 2);
    }

    #[test]
    fn an_invalid_utf8_line_is_counted_and_the_next_line_still_arrives() {
        let (lines, _, records, invalid) = drain(b"a\n\xff\xfe\nb\n", None);
        assert_eq!(lines, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(invalid, 1);
        assert_eq!(records, 3, "the undecodable line is a framed line");
    }

    #[test]
    fn several_invalid_lines_are_each_counted_and_a_later_valid_line_arrives() {
        let (lines, _, records, invalid) = drain(b"\xff\n\xfe\n\xff\xfe\nok\n", None);
        assert_eq!(lines, vec!["ok".to_string()]);
        assert_eq!(invalid, 3);
        assert_eq!(records, 4);
    }

    /// `records` is incremented before UTF-8 validation, so a framed
    /// undecodable line spends limit budget, matching `follow.rs`. This is
    /// the one place the two live readers could silently come to disagree.
    #[test]
    fn an_undecodable_line_spends_limit_budget() {
        let (lines, end, records, invalid) = drain(b"a\n\xff\nb\n", Some(2));
        assert_eq!(
            lines,
            vec!["a".to_string()],
            "the second good line is NOT read"
        );
        assert_eq!(invalid, 1);
        assert_eq!(records, 2, "one good line plus one undecodable one");
        assert_eq!(end, Some(StreamEnd::Limit));
    }

    #[test]
    fn an_undecodable_final_unterminated_record_is_counted_and_dropped() {
        let (lines, end, records, invalid) = drain(b"a\n\xff\xfe", None);
        assert_eq!(lines, vec!["a".to_string()]);
        assert_eq!(invalid, 1, "the tail is counted undecodable, not yielded");
        assert_eq!(records, 2);
        assert_eq!(end, Some(StreamEnd::Eof));
    }

    /// The limit fires on the call AFTER the Nth line, because the reader
    /// cannot know the producer was about to close without consuming another
    /// byte. So a stream of exactly N lines read with `--limit N` reports
    /// `Limit`, not `Eof`, and is therefore truncated.
    #[test]
    fn a_limit_equal_to_the_line_count_still_reports_limit_not_eof() {
        let (lines, end, records, _) = drain(b"a\nb\n", Some(2));
        assert_eq!(lines, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(records, 2);
        assert_eq!(
            end,
            Some(StreamEnd::Limit),
            "conservative: finding out otherwise costs a byte we cannot put back"
        );
    }

    #[test]
    fn the_limit_stops_at_exactly_n_records_mid_stream() {
        let (lines, end, records, _) = drain(b"a\nb\nc\nd\n", Some(2));
        assert_eq!(lines, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(records, 2);
        assert_eq!(end, Some(StreamEnd::Limit));
    }

    /// An I/O error AFTER earlier records were yielded keeps them.
    #[test]
    fn an_error_after_earlier_records_keeps_them_and_stops_error() {
        struct FailsAfterFirstRead {
            served: bool,
        }
        impl Read for FailsAfterFirstRead {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.served {
                    return Err(std::io::Error::other("stream broke"));
                }
                self.served = true;
                // Clamped to `buf`, not assumed to fit: a `Read` impl that
                // writes past its buffer is a panic waiting for a smaller
                // reader, even though `BufReader`'s default 8 KiB fits this.
                let body: &[u8] = b"a\nb\n";
                let n = body.len().min(buf.len());
                buf[..n].copy_from_slice(&body[..n]);
                Ok(n)
            }
        }
        let mut r = StreamReader::new(
            std::io::BufReader::new(FailsAfterFirstRead { served: false }),
            None,
        );
        let mut got = Vec::new();
        while let Some(l) = r.next_line() {
            got.push(l.to_string());
        }
        assert_eq!(
            got,
            vec!["a".to_string(), "b".to_string()],
            "earlier records stand"
        );
        assert_eq!(r.end(), Some(StreamEnd::Error));
        assert_eq!(r.records(), 2);
    }

    /// Bytes are deliberately left unread after the stop: at end of stream a
    /// second `None` would come back anyway and pin nothing.
    #[test]
    fn none_is_final_after_a_stop() {
        let mut body = vec![b'a'; MAX_UNFRAMED + 1];
        body.extend_from_slice(b"rest of the oversized line\n");
        let mut r = StreamReader::new(Cursor::new(body), None);
        assert_eq!(r.next_line(), None);
        assert_eq!(r.end(), Some(StreamEnd::Unframed));
        assert_eq!(
            r.next_line(),
            None,
            "the leftover bytes must not surface as a record"
        );
        assert_eq!(r.next_line(), None);
        assert_eq!(r.records(), 0);
    }
}
