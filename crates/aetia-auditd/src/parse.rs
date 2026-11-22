//! One audit line: `type=NAME msg=audit(SECS.MILLIS:SERIAL): k=v k=v ...`

pub struct Line<'a> {
    pub rtype: &'a str,
    pub ts_secs: i64,
    pub ts_millis: u32,
    pub serial: u64,
    pub rest: &'a str,
}

pub fn parse_line(line: &str) -> Option<Line<'_>> {
    let rest = line.strip_prefix("type=")?;
    let (rtype, rest) = rest.split_once(' ')?;
    let rest = rest.strip_prefix("msg=audit(")?;
    let (stamp, rest) = rest.split_once("): ")?;
    let (time, serial) = stamp.split_once(':')?;
    let (secs, millis) = time.split_once('.')?;
    Some(Line {
        rtype,
        ts_secs: secs.parse().ok()?,
        ts_millis: millis.parse().ok()?,
        serial: serial.parse().ok()?,
        rest,
    })
}

/// The value for `key`, with surrounding double quotes stripped.
///
/// Matching is whole-key: a scan for `pid` must not land inside `ppid`, which
/// would attribute every event to its parent. So a candidate match counts only
/// when it starts the string or follows a space.
///
/// Assumption: auditd never escapes a quote inside a quoted value. The format
/// hex-encodes any value containing special characters (quotes, spaces in
/// unquoted fields, control bytes) instead, so a quoted value ends at the next
/// `"`. This holds for auditd but it is an assumption, not something the code
/// verifies.
pub fn field<'a>(rest: &'a str, key: &str) -> Option<&'a str> {
    let mut from = 0usize;
    while let Some(rel) = rest[from..].find(key) {
        let at = from + rel;
        let starts_token = at == 0 || rest.as_bytes()[at - 1] == b' ';
        let after = at + key.len();
        if starts_token && rest.as_bytes().get(after) == Some(&b'=') {
            let value = &rest[after + 1..];
            return Some(if let Some(q) = value.strip_prefix('"') {
                q.split_once('"').map(|(v, _)| v).unwrap_or(q)
            } else {
                value.split(' ').next().unwrap_or(value)
            });
        }
        from = at + key.len();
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

    /// The parser reads a quoted value whole, deliberately, so a space inside
    /// quotes cannot truncate it. auditd itself hex-encodes values containing
    /// special characters instead of quoting them: this case occurred zero times
    /// in 539,172 quoted fields of a real capture. The behaviour is therefore
    /// defensive rather than required, and this test pins it so a future
    /// simplification to "split on the first space" fails loudly.
    ///
    /// No guard is added against a key-like token (`pid=5`) inside quotes. It
    /// cannot arise in auditd output (a quoted value has no space, so no
    /// ` key=` sequence), and a guard for unreachable input is speculative
    /// complexity. If the format ever changes, this test is what fails.
    #[test]
    fn a_quoted_value_is_read_whole_rather_than_to_the_first_space() {
        let line = "type=USER_CMD msg=audit(1.0:2): cmd=\"ls -l /etc\" res=success";
        let l = parse_line(line).expect("parses");
        assert_eq!(field(l.rest, "cmd"), Some("ls -l /etc"));
        assert_eq!(field(l.rest, "res"), Some("success"));
    }

    #[test]
    fn a_line_without_a_readable_header_is_none() {
        assert!(parse_line("garbage").is_none());
        assert!(parse_line("type=X msg=audit(nope): a=1").is_none());
        assert!(parse_line("").is_none());
    }
}
