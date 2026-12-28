//! One audit line: `type=NAME msg=audit(SECS.MILLIS:SERIAL): k=v k=v ...`,
//! with `node=MACHINE ` before it where auditd's `name_format` is set.

pub struct Line<'a> {
    pub node: Option<&'a str>,
    pub rtype: &'a str,
    pub ts_secs: i64,
    pub ts_millis: u32,
    pub serial: u64,
    pub rest: &'a str,
}

/// Longest name taken for a machine, which is the longest a DNS name can be.
const LONGEST_NAME: usize = 255;

/// The machine a line names and the record after it. A name that is empty, too
/// long or holds a control character makes the line unparseable: without it the
/// record would join those of every other machine that is not named, and names
/// are printed as they stand, where a newline could forge a line of output.
fn split_node(line: &str) -> Option<(Option<&str>, &str)> {
    let Some(named) = line.strip_prefix("node=") else {
        return Some((None, line));
    };
    // Not to the first space: an administrator may choose the name.
    let end = named.find(" type=")?;
    let (node, record) = (&named[..end], &named[end + 1..]);
    let usable =
        !node.is_empty() && node.len() <= LONGEST_NAME && !node.chars().any(char::is_control);
    usable.then_some((Some(node), record))
}

/// `ts_millis` is the digits after the dot parsed as a number, not scaled: `.5`
/// would read as 5 ms rather than 500. auditd pads the field to three digits;
/// that held on all 135,842 lines of a real capture, so no normalisation is
/// done. If a format ever dropped the padding, timestamps would be wrong by up
/// to 495 ms with nothing failing.
pub fn parse_line(line: &str) -> Option<Line<'_>> {
    let (node, line) = split_node(line)?;
    let rest = line.strip_prefix("type=")?;
    let (rtype, rest) = rest.split_once(' ')?;
    let rest = rest.strip_prefix("msg=audit(")?;
    let (stamp, rest) = rest.split_once("): ")?;
    let (time, serial) = stamp.split_once(':')?;
    let (secs, millis) = time.split_once('.')?;
    Some(Line {
        node,
        rtype,
        ts_secs: secs.parse().ok()?,
        ts_millis: millis.parse().ok()?,
        serial: serial.parse().ok()?,
        rest,
    })
}

/// ASCII Group Separator. auditd `log_format = ENRICHED` (the default in
/// auditd 3.x) writes one between the raw fields and the resolved ones.
const GROUP_SEP: char = '\u{1d}';

fn is_sep(b: u8) -> bool {
    b == b' ' || b == GROUP_SEP as u8
}

/// The value for `key`, with surrounding quotes (`"..."` or `'...'`) stripped.
///
/// The record is scanned token by token, `key=value` separated by spaces or by
/// the enriched-format Group Separator (0x1d), and a quoted value is consumed
/// whole. Treating 0x1d as a separator matters: without it the last raw value
/// runs into the enriched tail (`nametype=NORMAL<0x1d>OUID=...`).
///
/// Raw values keep winning over enriched ones because `field` returns the first
/// match, the raw fields precede the separator, and enriched names are
/// predominantly uppercase (`UID`, `AUID`, `OUID`, `ARCH`). The exception is the
/// SOCKADDR tail, which carries lowercase `saddr_fam` and `path`; the adapter
/// never looks those up, but `path` is close to a name someone might reach for.
///
/// Further consequences, both deliberate:
///
/// - Matching is whole-key: a scan for `pid` cannot land inside `ppid`, nor
///   `a1` inside `a10`, which would attribute every event to its parent.
/// - A key inside a quoted value is never a field of the record. Double-quoted
///   values never contain a space or a key-like token (measured zero in
///   539,172 quoted fields of a real capture; auditd hex-encodes values with
///   special characters instead). Single-quoted `msg='...'` regions on `USER_*`,
///   `CRED_*` and `SERVICE_*` records do: 118 of 118 contain spaces and
///   key-like tokens, and they hold their own `op=`, `acct=`, `res=` pairs. The
///   scan skips quoted spans for that reason.
///
/// Assumption: auditd never escapes a quote inside a quoted value, so a quoted
/// value ends at the next matching quote. This holds for auditd but it is an
/// assumption, not something the code verifies.
pub fn field<'a>(rest: &'a str, key: &str) -> Option<&'a str> {
    if key.is_empty() {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_sep(bytes[i]) {
            i += 1;
            continue;
        }
        // Derived from `is_sep`, never restated: the separator-skip above and
        // this token-end search must agree, and a disagreement is not a wrong
        // answer but an infinite loop — `i` lands on a byte the skip will not
        // skip, the search reports it at offset 0, the token is empty, there is
        // no `=`, and `i = tok_end` advances nothing. Every separator is ASCII,
        // so a byte offset from here is also a char boundary.
        let tok_end = rest[i..]
            .bytes()
            .position(is_sep)
            .map_or(rest.len(), |r| i + r);
        let Some(eq) = rest[i..tok_end].find('=').map(|r| i + r) else {
            i = tok_end;
            continue;
        };
        let vstart = eq + 1;
        let (value, next) = match bytes.get(vstart) {
            Some(&q) if q == b'"' || q == b'\'' => {
                let body = &rest[vstart + 1..];
                match body.find(q as char) {
                    Some(close) => (&body[..close], vstart + 1 + close + 1),
                    None => (body, rest.len()),
                }
            }
            _ => (&rest[vstart..tok_end], tok_end),
        };
        if &rest[i..eq] == key {
            return Some(value);
        }
        i = next;
    }
    None
}

pub fn u64_field(rest: &str, key: &str) -> Option<u64> {
    field(rest, key)?.parse().ok()
}

/// auditd writes syscall arguments as hex with no `0x` prefix.
pub fn hex_field(rest: &str, key: &str) -> Option<u64> {
    u64::from_str_radix(field(rest, key)?, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYSCALL: &str = concat!(
        "type=SYSCALL msg=audit(1763800000.123:4567): arch=c000003e syscall=257 ",
        "success=yes exit=3 a0=ffffff9c a1=7f1234 a2=80000 items=1 ppid=1000 ",
        "pid=1234 auid=1000 uid=1000 comm=\"bash\" exe=\"/usr/bin/bash\" key=\"aetia_open\""
    );

    #[test]
    fn a_syscall_header_parses() {
        let l = parse_line(SYSCALL).expect("parses");
        assert_eq!(l.rtype, "SYSCALL");
        assert_eq!(l.ts_secs, 1763800000);
        assert_eq!(l.ts_millis, 123);
        assert_eq!(l.serial, 4567);
    }

    /// `pid` must not match inside `ppid`. Getting this wrong silently
    /// attributes every event to its parent.
    #[test]
    fn a_key_matches_whole_not_as_a_suffix() {
        let l = parse_line(SYSCALL).expect("parses");
        assert_eq!(u64_field(l.rest, "pid"), Some(1234));
        assert_eq!(u64_field(l.rest, "ppid"), Some(1000));
    }

    #[test]
    fn quotes_are_stripped_and_absence_is_none() {
        let l = parse_line(SYSCALL).expect("parses");
        assert_eq!(field(l.rest, "exe"), Some("/usr/bin/bash"));
        assert_eq!(field(l.rest, "comm"), Some("bash"));
        assert_eq!(field(l.rest, "nosuchkey"), None);
    }

    /// openat's flags live in a2 and are hex without a 0x prefix. The measured
    /// capture had a2=80000 (O_RDONLY|O_CLOEXEC) on 12,652 of 26,979 opens.
    #[test]
    fn hex_fields_decode_without_a_prefix() {
        let l = parse_line(SYSCALL).expect("parses");
        assert_eq!(hex_field(l.rest, "a2"), Some(0x80000));
    }

    /// The parser reads a quoted value whole, so a space inside quotes cannot
    /// truncate it. For double-quoted values auditd never produces one: it
    /// hex-encodes values with special characters, and this occurred zero times
    /// in 539,172 double-quoted fields of a real capture. So for double quotes
    /// the behaviour is defensive rather than required, and this test pins it
    /// so a simplification to "split on the first space" fails loudly.
    ///
    /// Single-quoted `msg='...'` regions are different: they do contain spaces
    /// and key-like tokens (118 of 118), which is why `field` skips quoted
    /// spans. See `a_key_inside_a_quoted_region_is_not_a_field_of_the_record`.
    #[test]
    fn a_quoted_value_is_read_whole_rather_than_to_the_first_space() {
        let line = "type=USER_CMD msg=audit(1.0:2): cmd=\"ls -l /etc\" res=success";
        let l = parse_line(line).expect("parses");
        assert_eq!(field(l.rest, "cmd"), Some("ls -l /etc"));
        assert_eq!(field(l.rest, "res"), Some("success"));
    }

    /// Real captures are `log_format = ENRICHED` (the auditd 3.x default): each
    /// SYSCALL, inode-bearing PATH, SOCKADDR and `USER_*` line carries one ASCII
    /// Group Separator (0x1d) followed by resolved fields. Values are synthetic.
    #[test]
    fn enriched_raw_fields_win_and_the_last_raw_value_is_clean() {
        let line = concat!(
            "type=SYSCALL msg=audit(1763800000.123:4567): arch=c000003e syscall=257 ",
            "a0=ffffff9c a1=7f1234 a2=80000 ppid=1 pid=1234 auid=1000 uid=0 ",
            "comm=\"bash\" exe=\"/usr/bin/bash\" key=\"aetia_open\"\u{1d}",
            "ARCH=x86_64 SYSCALL=openat AUID=\"alice\" UID=\"root\""
        );
        let l = parse_line(line).expect("parses");
        assert_eq!(u64_field(l.rest, "uid"), Some(0));
        assert_eq!(u64_field(l.rest, "auid"), Some(1000));
        assert_eq!(field(l.rest, "key"), Some("aetia_open"));
        let tail = "type=SYSCALL msg=audit(1.0:2): a1=7f a2=80000\u{1d}ARCH=x86_64";
        let l = parse_line(tail).expect("parses");
        assert_eq!(hex_field(l.rest, "a2"), Some(0x80000));
    }

    #[test]
    fn an_enriched_path_nametype_is_exact() {
        let line = concat!(
            "type=PATH msg=audit(1.0:2): item=0 name=\"/etc/example\" inode=7 ",
            "dev=08:01 nametype=NORMAL\u{1d}OUID=\"root\" OGID=\"root\""
        );
        let l = parse_line(line).expect("parses");
        assert_eq!(field(l.rest, "nametype"), Some("NORMAL"));
        assert_eq!(field(l.rest, "name"), Some("/etc/example"));
    }

    /// The SOCKADDR tail carries lowercase `saddr_fam` and `path`; the raw
    /// `saddr` precedes it and wins because `field` returns the first match.
    #[test]
    fn an_enriched_saddr_is_exactly_the_hex() {
        let line = concat!(
            "type=SOCKADDR msg=audit(1.0:2): saddr=01002F746D702F78",
            "\u{1d}SADDR={ saddr_fam=local path=/tmp/x }"
        );
        let l = parse_line(line).expect("parses");
        assert_eq!(field(l.rest, "saddr"), Some("01002F746D702F78"));
    }

    #[test]
    fn an_enriched_name_is_a_real_token_after_the_separator() {
        let line = "type=PATH msg=audit(1.0:2): nametype=NORMAL\u{1d}OUID=\"root\" OGID=\"wheel\"";
        let l = parse_line(line).expect("parses");
        assert_eq!(field(l.rest, "OUID"), Some("root"));
        assert_eq!(field(l.rest, "OGID"), Some("wheel"));
    }

    #[test]
    fn an_empty_key_is_none_rather_than_an_infinite_loop() {
        assert_eq!(field("pid=3 x=1", ""), None);
    }

    #[test]
    fn a_key_must_be_followed_by_equals_not_more_name() {
        assert_eq!(field("pidx=7 pid=3", "pid"), Some("3"));
        assert_eq!(field("a10=ff a2=80000", "a1"), None);
    }

    /// `USER_*` records carry a single-quoted `msg='...'` holding its own
    /// key=value pairs, with spaces. Measured: 118 of 118 single-quoted fields in
    /// a real capture contain a key-like token. A scan that does not skip quoted
    /// spans returns the inner value, which is a different fact about a different
    /// thing.
    #[test]
    fn a_key_inside_a_quoted_region_is_not_a_field_of_the_record() {
        let rest = "pid=10 uid=0 auid=1000 msg='op=login acct=\"root\" res=success'";
        assert_eq!(field(rest, "auid"), Some("1000"));
        assert_eq!(field(rest, "op"), None, "op is inside the quoted msg");
        assert_eq!(field(rest, "acct"), None, "acct is inside the quoted msg");
        assert_eq!(field(rest, "res"), None, "res is inside the quoted msg");
    }

    #[test]
    fn a_line_without_a_readable_header_is_none() {
        assert!(parse_line("garbage").is_none());
        assert!(parse_line("type=X msg=audit(nope): a=1").is_none());
        assert!(parse_line("").is_none());
    }

    #[test]
    fn a_line_may_name_its_machine_first() {
        let line = format!("node=web1.example {SYSCALL}");
        let l = parse_line(&line).expect("a line");
        assert_eq!(
            (l.node, l.rtype, l.serial),
            (Some("web1.example"), "SYSCALL", 4567)
        );
        assert_eq!(field(l.rest, "pid"), Some("1234"));
        assert_eq!(parse_line(SYSCALL).expect("a line").node, None);
        // `name_format = user` is whatever the administrator wrote.
        let line = format!("node=front door {SYSCALL}");
        let l = parse_line(&line).expect("a line");
        assert_eq!(l.node, Some("front door"));
    }

    /// Read as a line with no name, one of these would join its machine to
    /// every other machine that gave none.
    #[test]
    fn a_line_whose_machine_has_no_usable_name_is_none() {
        let long = "x".repeat(LONGEST_NAME + 1);
        for name in ["", "a\tb", "a\u{1b}[2J", &long] {
            assert!(
                parse_line(&format!("node={name} {SYSCALL}")).is_none(),
                "{name:?}"
            );
        }
        assert!(parse_line("node=web1").is_none());
        assert!(parse_line("node=web1 msg=audit(1.0:1): a=1").is_none());
    }
}
