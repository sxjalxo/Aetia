//! Synthetic Linux auditd traces. Every path, pid, inode, uid and address is
//! invented; the addresses are TEST-NET-1 (192.0.2.0/24).

use std::path::{Path, PathBuf};

/// The clean trace, RAW format. Seven groups covering eight mapped edge kinds.
const CLEAN: &[&str] = &[
    r#"type=USER_START msg=audit(100.000:1): pid=200 uid=0 auid=1000 res=success"#,
    r#"type=SYSCALL msg=audit(101.000:2): arch=c000003e syscall=56 success=yes exit=201 a0=1200011 items=0 ppid=1 pid=200 auid=1000 uid=0 comm="worker" exe="/opt/app/worker""#,
    r#"type=SYSCALL msg=audit(102.000:3): arch=c000003e syscall=59 success=yes exit=0 a0=7f0000000080 items=1 ppid=200 pid=201 auid=1000 uid=0 comm="render" exe="/opt/app/render""#,
    r#"type=PATH msg=audit(102.000:3): item=0 name="/opt/app/render" inode=4011 dev=08:01 nametype=NORMAL"#,
    r#"type=SYSCALL msg=audit(103.000:4): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7f0000000100 a2=0 items=1 ppid=200 pid=201 auid=1000 uid=0 comm="render" exe="/opt/app/render""#,
    r#"type=PATH msg=audit(103.000:4): item=0 name="/opt/app/templates/base.tmpl" inode=4021 dev=08:01 nametype=NORMAL"#,
    r#"type=SYSCALL msg=audit(104.000:5): arch=c000003e syscall=257 success=yes exit=4 a0=ffffff9c a1=7f0000000200 a2=c1 items=2 ppid=200 pid=201 auid=1000 uid=0 comm="render" exe="/opt/app/render""#,
    r#"type=PATH msg=audit(104.000:5): item=0 name="/var/cache/render" inode=4030 dev=08:01 nametype=PARENT"#,
    r#"type=PATH msg=audit(104.000:5): item=1 name="/var/cache/render/out.html" inode=4031 dev=08:01 nametype=CREATE"#,
    r#"type=SYSCALL msg=audit(105.000:6): arch=c000003e syscall=42 success=yes exit=0 a0=5 a1=7f0000000300 a2=10 items=0 ppid=200 pid=201 auid=1000 uid=0 comm="render" exe="/opt/app/render""#,
    r#"type=SOCKADDR msg=audit(105.000:6): saddr=020001BBC000020A0000000000000000"#,
    r#"type=SYSCALL msg=audit(106.000:7): arch=c000003e syscall=106 success=yes exit=0 a0=3e8 items=0 ppid=200 pid=201 auid=1000 uid=0 comm="render" exe="/opt/app/render""#,
];

/// The enriched tail for one RAW line: the Group Separator, then resolved
/// fields with mostly uppercase names. Line N of the enriched trace is line N
/// of `CLEAN` plus this tail.
///
/// Every SYSCALL gets `SYSCALL=openat`, even the clone, exec and connect, on
/// purpose: a mapping that read the enriched name instead of the raw numeric
/// one would resolve every syscall to openat and the equivalence test fails.
/// The uppercase AUID/UID tails likewise must lose to the raw numeric fields
/// that precede the separator.
fn enriched_tail(line: &str) -> &'static str {
    if line.starts_with("type=SYSCALL") {
        "\u{1d}ARCH=x86_64 SYSCALL=openat AUID=\"alice\" UID=\"root\""
    } else if line.starts_with("type=PATH") {
        "\u{1d}OUID=\"root\" OGID=\"root\""
    } else if line.starts_with("type=SOCKADDR") {
        "\u{1d}SADDR={ saddr_fam=inet laddr=192.0.2.10 lport=443 }"
    } else if line.starts_with("type=USER_START") {
        "\u{1d}UID=\"root\" AUID=\"alice\""
    } else {
        unreachable!("no enriched tail defined for fixture line: {line}")
    }
}

fn write_lines(dir: &Path, name: &str, lines: &[&str]) -> std::io::Result<PathBuf> {
    let path = dir.join(name);
    let mut text = lines.join("\n");
    text.push('\n');
    std::fs::write(&path, text)?;
    Ok(path)
}

/// Seven groups exercising eight mapped edge kinds once, in order.
pub fn auditd_clean_trace(dir: &Path) -> std::io::Result<PathBuf> {
    write_lines(dir, "auditd_clean.log", CLEAN)
}

/// The same trace as [`auditd_clean_trace`] in ENRICHED format.
pub fn auditd_clean_enriched_trace(dir: &Path) -> std::io::Result<PathBuf> {
    let lines: Vec<String> = CLEAN
        .iter()
        .map(|l| format!("{l}{}", enriched_tail(l)))
        .collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    write_lines(dir, "auditd_clean_enriched.log", &refs)
}

/// One process writes a payload (t=200) and only afterwards reads a secret
/// (t=300): no time-respecting path runs from the secret to the payload.
pub fn auditd_false_dependency_trace(dir: &Path) -> std::io::Result<PathBuf> {
    write_lines(
        dir,
        "auditd_false_dependency.log",
        &[
            r#"type=SYSCALL msg=audit(100.000:1): arch=c000003e syscall=59 success=yes exit=0 a0=7f0000000080 items=1 ppid=1 pid=300 auid=1000 uid=0 comm="worker" exe="/opt/app/worker""#,
            r#"type=PATH msg=audit(100.000:1): item=0 name="/opt/app/worker" inode=5011 dev=08:01 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(200.000:2): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7f0000000100 a2=1 items=1 ppid=1 pid=300 auid=1000 uid=0 comm="worker" exe="/opt/app/worker""#,
            r#"type=PATH msg=audit(200.000:2): item=0 name="/var/tmp/payload" inode=5021 dev=08:01 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(300.000:3): arch=c000003e syscall=257 success=yes exit=4 a0=ffffff9c a1=7f0000000200 a2=0 items=1 ppid=1 pid=300 auid=1000 uid=0 comm="worker" exe="/opt/app/worker""#,
            r#"type=PATH msg=audit(300.000:3): item=0 name="/var/lib/secret" inode=5031 dev=08:01 nametype=NORMAL"#,
        ],
    )
}

/// One case per drop class: a gap (failed syscall), an attributed damage (unix
/// connect), an unparseable line, and an unattributed damage (orphan PATH).
pub fn auditd_damaged_trace(dir: &Path) -> std::io::Result<PathBuf> {
    write_lines(
        dir,
        "auditd_damaged.log",
        &[
            r#"type=SYSCALL msg=audit(200.000:1): arch=c000003e syscall=257 success=no exit=-2 a0=ffffff9c a1=7f0000000100 a2=0 items=1 ppid=1 pid=400 auid=1000 uid=0 comm="probe" exe="/opt/app/probe""#,
            r#"type=PATH msg=audit(200.000:1): item=0 name="/opt/app/missing.conf" nametype=UNKNOWN"#,
            r#"type=SYSCALL msg=audit(201.000:2): arch=c000003e syscall=42 success=yes exit=0 a0=3 a1=7f0000000300 a2=6e items=0 ppid=1 pid=400 auid=1000 uid=0 comm="probe" exe="/opt/app/probe""#,
            // An UNNAMED unix sockaddr: family 1 and no name at all. This
            // was "/run/app.sock" until that gained a node; an autobound
            // socket has nothing to point at, so it is still damage, and
            // this fixture exists to carry one case per drop class.
            r#"type=SOCKADDR msg=audit(201.000:2): saddr=0100"#,
            "this line is not an audit record at all",
            r#"type=PATH msg=audit(202.000:3): item=0 name="/opt/app/orphan" inode=5001 dev=08:01 nametype=NORMAL"#,
        ],
    )
}

/// Two unrelated processes connect to ONE unix socket, and one of them also
/// connects to an INET endpoint.
///
/// The shared socket is the worst case for a node kind that many processes
/// point at: if an endpoint were ever traversable, this is the shape that
/// would make every such process an ancestor of every other. Nothing here
/// links pid 500 to pid 501 — no clone, no exec, no shared file — so any
/// reachability between them would come from the socket alone.
///
/// The INET connect is present so a test asserting "no edge starts at an
/// endpoint" covers both endpoint kinds rather than only the new one.
pub fn auditd_shared_socket_trace(dir: &Path) -> std::io::Result<PathBuf> {
    write_lines(
        dir,
        "auditd_shared_socket.log",
        &[
            // "/run/bus.sock", NUL-terminated.
            r#"type=SYSCALL msg=audit(300.000:1): arch=c000003e syscall=42 success=yes exit=0 a0=3 a1=7f0000000300 a2=6e items=0 ppid=1 pid=500 auid=1000 uid=0 comm="alpha" exe="/opt/app/alpha""#,
            r#"type=SOCKADDR msg=audit(300.000:1): saddr=01002F72756E2F6275732E736F636B00"#,
            r#"type=SYSCALL msg=audit(301.000:2): arch=c000003e syscall=42 success=yes exit=0 a0=3 a1=7f0000000300 a2=6e items=0 ppid=1 pid=501 auid=1000 uid=0 comm="beta" exe="/opt/app/beta""#,
            r#"type=SOCKADDR msg=audit(301.000:2): saddr=01002F72756E2F6275732E736F636B00"#,
            r#"type=SYSCALL msg=audit(302.000:3): arch=c000003e syscall=42 success=yes exit=0 a0=4 a1=7f0000000400 a2=10 items=0 ppid=1 pid=500 auid=1000 uid=0 comm="alpha" exe="/opt/app/alpha""#,
            r#"type=SOCKADDR msg=audit(302.000:3): saddr=020001BBC000020A0000000000000000"#,
        ],
    )
}

/// Pid 400 execs, is re-created by a clone from pid 1, then execs again: two
/// generations of one pid.
pub fn auditd_pid_reuse_trace(dir: &Path) -> std::io::Result<PathBuf> {
    write_lines(
        dir,
        "auditd_pid_reuse.log",
        &[
            r#"type=SYSCALL msg=audit(300.000:1): arch=c000003e syscall=59 success=yes exit=0 a0=7f0000000080 items=1 ppid=1 pid=400 auid=1000 uid=0 comm="first" exe="/opt/app/first""#,
            r#"type=PATH msg=audit(300.000:1): item=0 name="/opt/app/first" inode=6001 dev=08:01 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(301.000:2): arch=c000003e syscall=56 success=yes exit=400 a0=1200011 items=0 ppid=0 pid=1 auid=1000 uid=0 comm="init" exe="/sbin/init""#,
            r#"type=SYSCALL msg=audit(302.000:3): arch=c000003e syscall=59 success=yes exit=0 a0=7f0000000080 items=1 ppid=1 pid=400 auid=1000 uid=0 comm="second" exe="/opt/app/second""#,
            r#"type=PATH msg=audit(302.000:3): item=0 name="/opt/app/second" inode=6002 dev=08:01 nametype=NORMAL"#,
        ],
    )
}

/// Pid 800 makes `/tmp/old` and 801 reads it. It is gone when 802 makes
/// `/tmp/new`, which gets its inode; 802 opens that again, 803 reads it and 804
/// runs it.
pub fn auditd_inode_reuse_trace(dir: &Path) -> std::io::Result<PathBuf> {
    write_lines(
        dir,
        "auditd_inode_reuse.log",
        &[
            r#"type=SYSCALL msg=audit(701.000:1): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7f0000000100 a2=241 a3=1b6 ppid=1 pid=800 auid=1000 uid=0 comm="maker" exe="/opt/app/maker""#,
            r#"type=PATH msg=audit(701.000:1): item=0 name="/tmp/old" inode=8001 dev=08:01 mode=0100755 nametype=CREATE"#,
            r#"type=SYSCALL msg=audit(702.000:2): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7f0000000100 a2=0 a3=1b6 ppid=1 pid=801 auid=1000 uid=0 comm="reader" exe="/opt/app/reader""#,
            r#"type=PATH msg=audit(702.000:2): item=0 name="/tmp/old" inode=8001 dev=08:01 mode=0100755 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(703.000:3): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7f0000000100 a2=241 a3=1b6 ppid=1 pid=802 auid=1000 uid=0 comm="second" exe="/opt/app/second""#,
            r#"type=PATH msg=audit(703.000:3): item=0 name="/tmp/new" inode=8001 dev=08:01 mode=0100755 nametype=CREATE"#,
            r#"type=SYSCALL msg=audit(704.000:4): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7f0000000100 a2=441 a3=1b6 ppid=1 pid=802 auid=1000 uid=0 comm="second" exe="/opt/app/second""#,
            r#"type=PATH msg=audit(704.000:4): item=0 name="/tmp/new" inode=8001 dev=08:01 mode=0100755 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(705.000:5): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7f0000000100 a2=0 a3=1b6 ppid=1 pid=803 auid=1000 uid=0 comm="other" exe="/opt/app/other""#,
            r#"type=PATH msg=audit(705.000:5): item=0 name="/tmp/new" inode=8001 dev=08:01 mode=0100755 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(706.000:6): arch=c000003e syscall=59 success=yes exit=3 a0=ffffff9c a1=7f0000000100 a2=0 a3=1b6 ppid=1 pid=804 auid=1000 uid=0 comm="new" exe="/opt/app/new""#,
            r#"type=PATH msg=audit(706.000:6): item=0 name="/tmp/new" inode=8001 dev=08:01 mode=0100755 nametype=NORMAL"#,
        ],
    )
}

/// 900 makes `/tmp/old`, which 902 replaces by renaming another file. 901 makes
/// `/srv/data`, named by an open directory, and 902 deletes it by a name that
/// cannot be completed; 901 deletes `/srv/gone`, never seen before. 903 fails to
/// delete a file, makes one on the inode of `/srv/data` and deletes that.
pub fn auditd_deletion_trace(dir: &Path) -> std::io::Result<PathBuf> {
    write_lines(
        dir,
        "auditd_deletion.log",
        &[
            r#"type=SYSCALL msg=audit(801.000:1): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7f0000000100 a2=241 a3=1b6 ppid=1 pid=900 auid=1000 uid=0 comm="app" exe="/opt/app/app""#,
            r#"type=CWD msg=audit(801.000:1): cwd="/home/op""#,
            r#"type=PATH msg=audit(801.000:1): item=0 name="/tmp/old" inode=9001 dev=08:01 mode=0100644 nametype=CREATE"#,
            r#"type=SYSCALL msg=audit(802.000:2): arch=c000003e syscall=257 success=yes exit=7 a0=ffffff9c a1=7f0000000100 a2=290000 a3=0 ppid=1 pid=901 auid=1000 uid=0 comm="app" exe="/opt/app/app""#,
            r#"type=CWD msg=audit(802.000:2): cwd="/home/op""#,
            r#"type=PATH msg=audit(802.000:2): item=0 name="/srv" inode=9000 dev=08:01 mode=040755 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(803.000:3): arch=c000003e syscall=257 success=yes exit=8 a0=7 a1=7f0000000100 a2=241 a3=1b6 ppid=1 pid=901 auid=1000 uid=0 comm="app" exe="/opt/app/app""#,
            r#"type=CWD msg=audit(803.000:3): cwd="/home/op""#,
            r#"type=PATH msg=audit(803.000:3): item=0 name="data" inode=9002 dev=08:01 mode=0100644 nametype=CREATE"#,
            r#"type=SYSCALL msg=audit(804.000:4): arch=c000003e syscall=263 success=yes exit=0 a0=7 a1=7f0000000100 a2=0 a3=0 ppid=1 pid=902 auid=1000 uid=0 comm="app" exe="/opt/app/app""#,
            r#"type=CWD msg=audit(804.000:4): cwd="/home/op""#,
            r#"type=PATH msg=audit(804.000:4): item=0 name="/srv" inode=9000 dev=08:01 mode=040755 nametype=PARENT"#,
            r#"type=PATH msg=audit(804.000:4): item=1 name="data" inode=9002 dev=08:01 mode=0100644 nametype=DELETE"#,
            r#"type=SYSCALL msg=audit(805.000:5): arch=c000003e syscall=263 success=yes exit=0 a0=7 a1=7f0000000100 a2=0 a3=0 ppid=1 pid=901 auid=1000 uid=0 comm="app" exe="/opt/app/app""#,
            r#"type=CWD msg=audit(805.000:5): cwd="/home/op""#,
            r#"type=PATH msg=audit(805.000:5): item=0 name="/srv" inode=9000 dev=08:01 mode=040755 nametype=PARENT"#,
            r#"type=PATH msg=audit(805.000:5): item=1 name="gone" inode=9004 dev=08:01 mode=0100644 nametype=DELETE"#,
            r#"type=SYSCALL msg=audit(806.000:6): arch=c000003e syscall=82 success=yes exit=0 a0=7f0000000100 a1=7f0000000200 a2=0 a3=0 ppid=1 pid=902 auid=1000 uid=0 comm="app" exe="/opt/app/app""#,
            r#"type=CWD msg=audit(806.000:6): cwd="/home/op""#,
            r#"type=PATH msg=audit(806.000:6): item=0 name="/tmp/" inode=8000 dev=08:01 mode=040755 nametype=PARENT"#,
            r#"type=PATH msg=audit(806.000:6): item=1 name="/tmp/" inode=8000 dev=08:01 mode=040755 nametype=PARENT"#,
            r#"type=PATH msg=audit(806.000:6): item=2 name="/tmp/new" inode=9003 dev=08:01 mode=0100644 nametype=DELETE"#,
            r#"type=PATH msg=audit(806.000:6): item=3 name="/tmp/old" inode=9001 dev=08:01 mode=0100644 nametype=DELETE"#,
            r#"type=PATH msg=audit(806.000:6): item=4 name="/tmp/old" inode=9003 dev=08:01 mode=0100644 nametype=CREATE"#,
            r#"type=SYSCALL msg=audit(807.000:7): arch=c000003e syscall=87 success=no exit=-2 a0=7f0000000100 a1=0 a2=0 a3=0 ppid=1 pid=903 auid=1000 uid=0 comm="app" exe="/opt/app/app""#,
            r#"type=CWD msg=audit(807.000:7): cwd="/home/op""#,
            r#"type=PATH msg=audit(807.000:7): item=0 name="/tmp/" inode=8000 dev=08:01 mode=040755 nametype=PARENT"#,
            r#"type=SYSCALL msg=audit(808.000:8): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7f0000000100 a2=241 a3=1b6 ppid=1 pid=903 auid=1000 uid=0 comm="app" exe="/opt/app/app""#,
            r#"type=CWD msg=audit(808.000:8): cwd="/home/op""#,
            r#"type=PATH msg=audit(808.000:8): item=0 name="/tmp/next" inode=9002 dev=08:01 mode=0100644 nametype=CREATE"#,
            r#"type=SYSCALL msg=audit(809.000:9): arch=c000003e syscall=87 success=yes exit=0 a0=7f0000000100 a1=0 a2=0 a3=0 ppid=1 pid=903 auid=1000 uid=0 comm="app" exe="/opt/app/app""#,
            r#"type=CWD msg=audit(809.000:9): cwd="/tmp""#,
            r#"type=PATH msg=audit(809.000:9): item=0 name="/tmp" inode=8001 dev=08:01 mode=040755 nametype=PARENT"#,
            r#"type=PATH msg=audit(809.000:9): item=1 name="next" inode=9002 dev=08:01 mode=0100644 nametype=DELETE"#,
        ],
    )
}

/// Pid 700 names its files relative to directories it has open and to where it
/// runs. It copies a number over a directory's, opens another there, and starts
/// a program, which closes the one of the two opened with `O_CLOEXEC`.
pub fn auditd_open_directories_trace(dir: &Path) -> std::io::Result<PathBuf> {
    write_lines(
        dir,
        "auditd_open_directories.log",
        &[
            r#"type=SYSCALL msg=audit(601.000:1): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7f0000000100 a2=290000 a3=0 ppid=1 pid=700 auid=1000 uid=0 comm="app" exe="/srv/app/bin/app""#,
            r#"type=CWD msg=audit(601.000:1): cwd="/home/op""#,
            r#"type=PATH msg=audit(601.000:1): item=0 name="/srv/app" inode=7001 dev=08:01 mode=040755 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(602.000:2): arch=c000003e syscall=257 success=yes exit=4 a0=3 a1=7f0000000100 a2=90000 a3=0 ppid=1 pid=700 auid=1000 uid=0 comm="app" exe="/srv/app/bin/app""#,
            r#"type=CWD msg=audit(602.000:2): cwd="/home/op""#,
            r#"type=PATH msg=audit(602.000:2): item=0 name="conf" inode=7002 dev=08:01 mode=040755 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(603.000:3): arch=c000003e syscall=257 success=yes exit=5 a0=4 a1=7f0000000100 a2=0 a3=0 ppid=1 pid=700 auid=1000 uid=0 comm="app" exe="/srv/app/bin/app""#,
            r#"type=CWD msg=audit(603.000:3): cwd="/home/op""#,
            r#"type=PATH msg=audit(603.000:3): item=0 name="main.ini" inode=7003 dev=08:01 mode=0100644 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(604.000:4): arch=c000003e syscall=257 success=yes exit=6 a0=4 a1=7f0000000100 a2=c1 a3=0 ppid=1 pid=700 auid=1000 uid=0 comm="app" exe="/srv/app/bin/app""#,
            r#"type=CWD msg=audit(604.000:4): cwd="/home/op""#,
            r#"type=PATH msg=audit(604.000:4): item=0 name="../log/app.log" inode=7004 dev=08:01 mode=0100644 nametype=CREATE"#,
            r#"type=SYSCALL msg=audit(605.000:5): arch=c000003e syscall=257 success=yes exit=7 a0=ffffff9c a1=7f0000000100 a2=0 a3=0 ppid=1 pid=700 auid=1000 uid=0 comm="app" exe="/srv/app/bin/app""#,
            r#"type=CWD msg=audit(605.000:5): cwd="/home/op""#,
            r#"type=PATH msg=audit(605.000:5): item=0 name="notes" inode=7005 dev=08:01 mode=0100644 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(606.000:6): arch=c000003e syscall=32 success=yes exit=4 a0=5 a1=7f0000000100 a2=0 a3=0 ppid=1 pid=700 auid=1000 uid=0 comm="app" exe="/srv/app/bin/app""#,
            r#"type=SYSCALL msg=audit(607.000:7): arch=c000003e syscall=257 success=yes exit=8 a0=4 a1=7f0000000100 a2=0 a3=0 ppid=1 pid=700 auid=1000 uid=0 comm="app" exe="/srv/app/bin/app""#,
            r#"type=CWD msg=audit(607.000:7): cwd="/home/op""#,
            r#"type=PATH msg=audit(607.000:7): item=0 name="copied" inode=7006 dev=08:01 mode=0100644 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(608.000:8): arch=c000003e syscall=257 success=yes exit=4 a0=3 a1=7f0000000100 a2=10000 a3=0 ppid=1 pid=700 auid=1000 uid=0 comm="app" exe="/srv/app/bin/app""#,
            r#"type=CWD msg=audit(608.000:8): cwd="/home/op""#,
            r#"type=PATH msg=audit(608.000:8): item=0 name="bin" inode=7007 dev=08:01 mode=040755 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(609.000:9): arch=c000003e syscall=322 success=yes exit=0 a0=4 a1=7f0000000100 a2=0 a3=0 ppid=1 pid=700 auid=1000 uid=0 comm="app" exe="/srv/app/bin/app""#,
            r#"type=CWD msg=audit(609.000:9): cwd="/home/op""#,
            r#"type=PATH msg=audit(609.000:9): item=0 name="run" inode=7008 dev=08:01 mode=0100755 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(610.000:10): arch=c000003e syscall=257 success=yes exit=5 a0=4 a1=7f0000000100 a2=0 a3=0 ppid=1 pid=700 auid=1000 uid=0 comm="app" exe="/srv/app/bin/app""#,
            r#"type=CWD msg=audit(610.000:10): cwd="/home/op""#,
            r#"type=PATH msg=audit(610.000:10): item=0 name="kept" inode=7009 dev=08:01 mode=0100644 nametype=NORMAL"#,
            r#"type=SYSCALL msg=audit(611.000:11): arch=c000003e syscall=257 success=yes exit=5 a0=3 a1=7f0000000100 a2=0 a3=0 ppid=1 pid=700 auid=1000 uid=0 comm="app" exe="/srv/app/bin/app""#,
            r#"type=CWD msg=audit(611.000:11): cwd="/home/op""#,
            r#"type=PATH msg=audit(611.000:11): item=0 name="closed" inode=7010 dev=08:01 mode=0100644 nametype=NORMAL"#,
        ],
    )
}

/// The log at `trace` as each of `machines` would have written it, `node=`
/// first on every line, collected into one: a line from each in turn, so that
/// no event's lines are together.
pub fn auditd_on_machines(trace: &Path, machines: &[&str]) -> std::io::Result<PathBuf> {
    let text = std::fs::read_to_string(trace)?;
    let lines: Vec<String> = text
        .lines()
        .flat_map(|l| machines.iter().map(move |m| format!("node={m} {l}")))
        .collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let dir = trace.parent().expect("a file is in a directory");
    write_lines(dir, &format!("auditd_on_{}.log", machines.join("_")), &refs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_auditd::identity::on_machine;
    use aetia_auditd::AuditdSource;
    use aetia_model::{Attribution, EdgeKind, Event, Source as _, SourceError};

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join("aetia-auditd-fx").join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    fn mapped(p: &Path) -> (Vec<Event>, AuditdSource) {
        let mut s = AuditdSource::open(p).expect("open");
        let evs: Vec<Event> = s.events().filter_map(Result::ok).collect();
        (evs, s)
    }

    /// The clean trace is built so that each of the eight mapped edge kinds
    /// occurs exactly once, in this order. Asserting the ordered sequence
    /// rather than a deduped set also pins that a log adapter emits its edges
    /// in log order.
    #[test]
    fn the_clean_trace_yields_every_mapped_edge_kind_once_in_order() {
        let p = auditd_clean_trace(&dir("clean")).expect("trace");
        let (evs, s) = mapped(&p);
        let kinds: Vec<EdgeKind> = evs.iter().map(|e| e.kind).collect();
        assert_eq!(
            kinds,
            vec![
                EdgeKind::RunsAs,
                EdgeKind::Spawn,
                EdgeKind::Exec,
                EdgeKind::Read,
                EdgeKind::Create,
                EdgeKind::Write,
                EdgeKind::Connect,
                EdgeKind::RunsAsGroup,
            ]
        );
        // §4: `source_offset` is mandatory on every edge and must not be
        // compromised for space, and for auditd it is the audit SERIAL — what
        // correlates the several lines of one logical event, and so what a
        // reader would search the log for. The trace's serials are 1..7 in
        // order, and group 5 emits two edges, so `Create` and `Write` share
        // serial 5. Without this, every auditd edge could ship with a
        // constant provenance pointer and nothing would notice.
        assert_eq!(
            evs.iter().map(|e| e.source_offset).collect::<Vec<u64>>(),
            vec![1, 2, 3, 4, 5, 5, 6, 7],
            "each edge points back at the serial of the group that produced it"
        );
        let c = s.counts();
        assert_eq!(c.groups, 7);
        assert_eq!(c.mapped_groups, 7);
        assert_eq!(c.gap_groups, 0);
        assert_eq!(c.unsupported_groups, 0);
        assert_eq!(c.unparseable_lines, 0);
    }

    /// Ruling 20/23: the adapter spent four tasks unable to read the real
    /// ENRICHED format with every test green, because every fixture was RAW.
    /// This is the assertion that makes that regression impossible to hide,
    /// and it pins EQUIVALENCE rather than parseability: the same logical
    /// trace in both formats must produce the identical events and counts.
    #[test]
    fn the_enriched_form_of_the_clean_trace_is_indistinguishable_from_the_raw_one() {
        let raw = auditd_clean_trace(&dir("eq_raw")).expect("trace");
        let enr = auditd_clean_enriched_trace(&dir("eq_enriched")).expect("trace");
        let (raw_evs, raw_s) = mapped(&raw);
        let (enr_evs, enr_s) = mapped(&enr);
        assert_eq!(
            raw_evs, enr_evs,
            "the enriched form must yield the same edges, entity ids and timestamps"
        );
        assert_eq!(raw_s.counts(), enr_s.counts());
    }

    /// The enriched file must actually be enriched, or the test above passes
    /// by comparing two identical RAW traces.
    #[test]
    fn the_enriched_fixture_really_contains_group_separators() {
        let p = auditd_clean_enriched_trace(&dir("enriched_shape")).expect("trace");
        let text = std::fs::read_to_string(&p).expect("read");
        assert_eq!(
            text.matches('\u{1d}').count(),
            12,
            "one separator on every record of the clean trace"
        );
        let plain =
            std::fs::read_to_string(auditd_clean_trace(&dir("plain_shape")).expect("trace"))
                .expect("read");
        assert_eq!(plain.matches('\u{1d}').count(), 0);
    }

    /// THE DECISIVE PROPERTY, carried to a second adapter. The trace is built
    /// so a time-blind walk would join the secret to the payload and a
    /// time-respecting one must not: one process writes the payload BEFORE it
    /// reads the secret, so no time-respecting path runs from secret to
    /// payload.
    #[test]
    fn a_time_blind_walk_would_invent_an_edge_this_trace_forbids() {
        let p = auditd_false_dependency_trace(&dir("false_dep")).expect("trace");
        let (evs, _) = mapped(&p);

        let write = evs
            .iter()
            .find(|e| e.kind == EdgeKind::Write)
            .expect("the write to the payload");
        let read = evs
            .iter()
            .find(|e| e.kind == EdgeKind::Read)
            .expect("the read of the secret");
        assert!(
            write.ts.0 < read.ts.0,
            "the write must precede the read, or the fixture proves nothing: \
             write at {} read at {}",
            write.ts.0,
            read.ts.0
        );
        assert_eq!(
            write.src.id, read.dst.id,
            "one process does both, so only time separates them"
        );
        assert_ne!(
            write.dst.id, read.src.id,
            "the payload and the secret are different files"
        );
    }

    /// The two short names are the ones the log does not say the place of.
    #[test]
    fn the_open_directories_trace_names_files_from_what_is_open() {
        let p = auditd_open_directories_trace(&dir("open_directories")).expect("trace");
        let names: Vec<String> = mapped(&p)
            .0
            .into_iter()
            .filter_map(|e| e.src.attrs.path.or(e.dst.attrs.path))
            .collect();
        assert_eq!(
            names,
            [
                "/srv/app/conf/main.ini",
                "/srv/app/log/app.log",
                "/srv/app/log/app.log",
                "/home/op/notes",
                "copied",
                "/srv/app/bin/run",
                "/srv/app/bin/kept",
                "closed",
            ]
        );
    }

    /// One case per drop class the adapter can produce.
    #[test]
    fn the_damaged_trace_carries_one_of_each_drop_class() {
        let p = auditd_damaged_trace(&dir("damaged")).expect("trace");
        let mut s = AuditdSource::open(&p).expect("open");
        let errs: Vec<SourceError> = s.events().filter_map(Result::err).collect();
        assert_eq!(errs.len(), 3, "three dropped groups");

        let c = s.counts();
        assert!(c.drained, "the pass ran to the end of the input");
        assert_eq!(c.lines, 6);
        assert_eq!(c.unparseable_lines, 1);
        assert_eq!(c.grouped_lines, 5);
        assert_eq!(c.groups, 3);
        assert_eq!(c.mapped_groups, 0);
        assert_eq!(c.gap_groups, 1, "the failed syscall");
        assert_eq!(
            c.unsupported_groups, 2,
            "the unnamed unix sockaddr and the orphan PATH"
        );
        // The spec's manual gate, stated at line level, now computable from
        // outside the crate. This fixture is the one that exercises it with a
        // non-zero unparseable count.
        assert_eq!(c.lines, c.unparseable_lines + c.grouped_lines);
        assert_eq!(
            c.groups,
            c.mapped_groups + c.gap_groups + c.unsupported_groups
        );

        let reasons: Vec<&str> = s.reasons().keys().map(String::as_str).collect();
        assert_eq!(reasons.len(), 3, "three distinct reasons: {reasons:?}");
    }

    /// A gap lost no causal edge, so it must attribute NOTHING; damage lost an
    /// edge, so it must attribute with a severed direction. Both arrive as the
    /// same error type, so the distinction has to be checked on `touched`.
    #[test]
    fn the_gap_attributes_nothing_and_the_damage_attributes_its_caller() {
        let p = auditd_damaged_trace(&dir("damaged_sides")).expect("trace");
        let mut s = AuditdSource::open(&p).expect("open");
        let errs: Vec<SourceError> = s.events().filter_map(Result::err).collect();
        let touched: Vec<usize> = errs
            .iter()
            .map(|e| match e {
                SourceError::UnsupportedRecord { touched, .. } => touched.len(),
                other => panic!("unexpected error variant: {other:?}"),
            })
            .collect();
        assert_eq!(
            touched,
            vec![0, 1, 0],
            "the failed syscall and the orphan PATH attribute nothing; the unix \
             connect attributes its caller"
        );
    }

    /// A reused pid must not collapse two processes into one node.
    #[test]
    fn a_reused_pid_becomes_a_second_generation() {
        let p = auditd_pid_reuse_trace(&dir("pid_reuse")).expect("trace");
        let (evs, s) = mapped(&p);
        let execs: Vec<&Event> = evs.iter().filter(|e| e.kind == EdgeKind::Exec).collect();
        assert_eq!(execs.len(), 2);
        assert_ne!(
            execs[0].dst.id, execs[1].dst.id,
            "the same pid before and after reuse is two distinct processes"
        );
        let spawn = evs
            .iter()
            .find(|e| e.kind == EdgeKind::Spawn)
            .expect("the clone that re-creates the pid");
        assert_eq!(
            spawn.dst.id, execs[1].dst.id,
            "the spawned child is the second generation, not the first"
        );
        // note_spawn counts a re-creation, not a first creation: the pid is
        // seen at the first exec, so its re-creation is the only generation.
        assert_eq!(s.counts().pid_generations, 1);
    }

    /// Linux gives the inode of a deleted file to a new one.
    #[test]
    fn a_reused_inode_becomes_a_second_file() {
        let p = auditd_inode_reuse_trace(&dir("inode_reuse")).expect("trace");
        let (evs, _) = mapped(&p);
        let files: Vec<_> = evs
            .iter()
            .flat_map(|e| [&e.src, &e.dst])
            .filter_map(|n| Some((n.attrs.path.as_deref()?, n.id)))
            .collect();
        let of = |path| {
            let mut ids: Vec<_> = files.iter().filter(|f| f.0 == path).map(|f| f.1).collect();
            assert!(ids.len() > 1, "{path} is used after it is made");
            ids.dedup();
            assert_eq!(
                ids.len(),
                1,
                "{path} is one file however often it is opened"
            );
            ids[0]
        };
        assert_ne!(of("/tmp/old"), of("/tmp/new"));
    }

    #[test]
    fn a_deleted_or_replaced_file_has_an_edge_from_what_removed_it() {
        let p = auditd_deletion_trace(&dir("deletion")).expect("trace");
        let (evs, drops) = read(&p);
        let of = |kind| -> Vec<_> {
            let its = evs.iter().filter(move |e| e.kind == kind);
            its.map(|e| {
                let path = e.dst.attrs.path.as_deref().expect("a file");
                (e.src.attrs.pid.expect("a pid"), path, e.dst.id)
            })
            .collect()
        };
        let (made, gone) = (of(EdgeKind::Create), of(EdgeKind::Delete));
        let named: Vec<_> = gone.iter().map(|g| (g.0, g.1)).collect();
        assert_eq!(
            named,
            [
                (902, "data"),
                (901, "/srv/gone"),
                (902, "/tmp/old"),
                (903, "/tmp/next")
            ]
        );
        assert_eq!(made[0].2, gone[2].2, "/tmp/old");
        assert_eq!(made[1].2, gone[0].2, "/srv/data");
        assert_eq!(made[2].2, gone[3].2, "/tmp/next");
        assert_ne!(gone[0].2, gone[3].2, "one inode, two files");

        // What replaced `/tmp/old` was `/tmp/new` before.
        let renamed = of(EdgeKind::Rename);
        assert_eq!(renamed.len(), 1);
        assert_eq!((renamed[0].0, renamed[0].1), (902, "/tmp/old"));
        assert_ne!(renamed[0].2, gone[2].2);
        assert!(drops.iter().all(|d| d.1.is_empty()), "{drops:?}");
    }

    type Read = (Vec<Event>, Vec<(String, Vec<Attribution>)>);

    fn read(p: &Path) -> Read {
        let (mut events, mut drops) = Read::default();
        for e in AuditdSource::open(p).expect("open").events() {
            match e {
                Ok(e) => events.push(e),
                Err(SourceError::UnsupportedRecord { kind, touched }) => {
                    drops.push((kind, touched))
                }
                Err(e) => panic!("{e}"),
            }
        }
        (events, drops)
    }

    /// Both machines use the same pids, inodes, uids, addresses and serials,
    /// and write at the same moment. Each must come out as if alone, which is
    /// as the log without a name does but for whose the entities are.
    #[test]
    fn a_log_two_machines_share_gives_each_what_it_gives_alone() {
        let d = dir("two-machines");
        let mut attributed = 0;
        for trace in [
            auditd_clean_trace,
            auditd_clean_enriched_trace,
            auditd_false_dependency_trace,
            auditd_damaged_trace,
            auditd_shared_socket_trace,
            auditd_pid_reuse_trace,
            auditd_inode_reuse_trace,
            auditd_deletion_trace,
        ] {
            let plain = trace(&d).expect("trace");
            let on = |name: &str| {
                let (mut events, mut drops) = read(&plain);
                for e in events.iter_mut().flat_map(|e| [&mut e.src, &mut e.dst]) {
                    e.id = on_machine(name, e.id);
                    e.attrs.host = Some(name.into());
                }
                for t in drops.iter_mut().flat_map(|(_, touched)| touched) {
                    t.entity = on_machine(name, t.entity);
                }
                (events, drops)
            };
            let (one, two) = (on("web1"), on("web2"));
            let both = read(&auditd_on_machines(&plain, &["web1", "web2"]).expect("trace"));
            for (name, alone) in [("web1", &one), ("web2", &two)] {
                let its = both.0.iter();
                let its = its.filter(|e| e.src.attrs.host.as_deref() == Some(name));
                assert!(its.eq(&alone.0), "{name} in {}", plain.display());
            }
            assert_eq!(both.0.len(), 2 * one.0.len());

            let mut dropped = [one.1, two.1].concat();
            attributed += dropped.iter().filter(|d| !d.1.is_empty()).count();
            let mut found = both.1;
            for v in [&mut dropped, &mut found] {
                v.sort_by_key(|d| format!("{d:?}"));
            }
            assert_eq!(found, dropped, "{}", plain.display());
        }
        assert!(
            attributed > 0,
            "no drop names an entity, so none is checked"
        );
    }
}
