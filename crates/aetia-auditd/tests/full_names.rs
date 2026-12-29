//! The name a file node gets when the program gave a relative one.
//!
//! Every log here is numbered without a gap unless the test is about one: a
//! missing serial makes the adapter forget which directories are open.

use aetia_auditd::AuditdSource;
use aetia_model::{NodeKind, Source};

const CWD: &str = "ffffff9c";
const CLOEXEC: u32 = 0o2_000_000;
const DIRECTORY: u32 = 0o200_000;
const FILE: &str = "0100644";

/// Writes the lines of a log, one serial for each event.
#[derive(Default)]
struct Log {
    text: String,
    serial: u64,
    node: &'static str,
}

impl Log {
    fn event(&mut self, records: &[&str]) -> &mut Self {
        self.serial += 1;
        for r in records {
            let (kind, rest) = r.split_once(' ').expect("a type and its fields");
            let (node, serial) = (self.node, self.serial);
            self.text += &format!("{node}type={kind} msg=audit(5.000:{serial}): {rest}\n");
        }
        self
    }

    /// `openat(dirfd, name, flags)` that returned `fd`, run from `/home/op`.
    fn openat(
        &mut self,
        pid: u32,
        dirfd: &str,
        name: &str,
        flags: u32,
        fd: u32,
        mode: &str,
    ) -> &mut Self {
        let inode = 1000 + self.serial;
        self.event(&[
            &format!("SYSCALL arch=c000003e syscall=257 success=yes exit={fd} a0={dirfd} a1=7f a2={flags:x} a3=0 ppid=1 pid={pid}"),
            "CWD cwd=\"/home/op\"",
            &format!("PATH item=0 name=\"{name}\" inode={inode} dev=08:01 mode={mode} nametype=NORMAL"),
        ])
    }

    fn dir(&mut self, pid: u32, dirfd: &str, name: &str, fd: u32) -> &mut Self {
        self.openat(pid, dirfd, name, DIRECTORY | CLOEXEC, fd, "040755")
    }

    fn file(&mut self, pid: u32, dirfd: &str, name: &str) -> &mut Self {
        self.openat(pid, dirfd, name, 0, 90, FILE)
    }

    fn exec(&mut self, pid: u32, name: &str) -> &mut Self {
        self.event(&[
            &format!("SYSCALL arch=c000003e syscall=59 success=yes exit=0 a0=7f ppid=1 pid={pid} exe=\"/usr/bin/x\""),
            "CWD cwd=\"/home/op\"",
            &format!("PATH item=0 name=\"{name}\" inode=7 dev=08:01 mode=0100755 nametype=NORMAL"),
        ])
    }

    /// An event the log lost.
    fn lose(&mut self) -> &mut Self {
        self.serial += 1;
        self
    }

    /// The name of the file of each event that has one, in order.
    fn names(&self) -> Vec<String> {
        read(&self.text).0
    }
}

/// The names, and how many files were known by name alone.
fn read(text: &str) -> (Vec<String>, u64) {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("aetia-names-{}-{n}.log", std::process::id()));
    std::fs::write(&path, text).expect("write");
    let mut source = AuditdSource::open(&path).expect("opens");
    let names = source
        .events()
        .filter_map(Result::ok)
        .filter_map(|e| {
            let file = [e.src, e.dst]
                .into_iter()
                .find(|r| r.kind == NodeKind::File)?;
            file.attrs.path
        })
        .collect();
    let weak = source.fidelity().expect("declared").weakly_keyed_entities;
    std::fs::remove_file(&path).expect("remove");
    (names, weak)
}

fn log() -> Log {
    Log::default()
}

#[test]
fn a_name_is_joined_to_the_working_directory() {
    let mut l = log();
    l.file(5, CWD, "count")
        .file(5, "ffffffffffffff9c", "./w//note")
        .file(5, CWD, "../other/note")
        .file(5, CWD, "/etc/./passwd")
        .exec(5, "./work.sh");
    assert_eq!(
        l.names(),
        [
            "/home/op/count",
            "/home/op/w/note",
            "/home/other/note",
            "/etc/./passwd",
            "/home/op/work.sh"
        ]
    );
}

#[test]
fn open_has_no_directory_argument() {
    let mut l = log();
    l.dir(5, CWD, "/srv", 7).event(&[
        "SYSCALL arch=c000003e syscall=2 success=yes exit=9 a0=7 a1=0 a2=0 ppid=1 pid=5",
        "CWD cwd=\"/home/op\"",
        "PATH item=0 name=\"count\" inode=9 dev=08:01 mode=0100644 nametype=NORMAL",
    ]);
    assert_eq!(l.names(), ["/home/op/count"]);
}

/// An open from the working directory, with these records after its own.
fn opened(rest: &[&str]) -> (Vec<String>, u64) {
    let open = format!(
        "SYSCALL arch=c000003e syscall=257 success=yes exit=3 a0={CWD} a1=7f a2=0 ppid=1 pid=5"
    );
    let mut l = log();
    for r in rest.chunks(2) {
        l.event(&[&open, r[0], r[1]]);
    }
    read(&l.text)
}

const COUNT: &str = "PATH item=0 name=\"count\" inode=9 dev=08:01 mode=0100644 nametype=NORMAL";

#[test]
fn a_working_directory_written_as_hex_is_decoded() {
    let got = opened(&["CWD cwd=2F746D702F6120622F63", COUNT]);
    assert_eq!(got.0, ["/tmp/a b/c/count"]);
}

#[test]
fn a_name_stays_as_it_is_without_a_working_directory() {
    for cwd in [
        "CWD cwd=(null)",
        "CWD cwd=\"gone\"",
        "PROCTITLE proctitle=\"x\"",
    ] {
        assert_eq!(opened(&[cwd, COUNT]).0, ["count"], "{cwd}");
    }
}

/// Without an inode the name is the identity, so one name in two directories
/// was one file.
#[test]
fn files_known_by_name_alone_are_two_in_two_directories() {
    let path = "PATH item=0 name=\"count\" nametype=NORMAL";
    let got = opened(&["CWD cwd=\"/a\"", path, "CWD cwd=\"/b\"", path]);
    assert_eq!(got, (vec!["/a/count".into(), "/b/count".into()], 2));
}

#[test]
fn a_name_is_joined_to_the_open_directory_it_was_given() {
    let mut l = log();
    l.dir(5, CWD, "/etc", 7)
        .dir(5, "7", "ssh", 8)
        .file(5, "8", "sshd_config")
        .file(5, "7", "passwd")
        .dir(5, "8", "..", 9)
        .file(5, "9", "group");
    assert_eq!(
        l.names(),
        ["/etc/ssh/sshd_config", "/etc/passwd", "/etc/group"]
    );
}

/// systemd opens directories without saying that they are one.
#[test]
fn a_directory_is_known_by_its_mode() {
    let mut l = log();
    l.openat(5, CWD, "/etc", 0, 7, "040755")
        .file(5, "7", "passwd");
    assert_eq!(l.names(), ["/etc", "/etc/passwd"]);
}

/// A handle is a number of one process.
#[test]
fn an_unknown_handle_leaves_the_name_alone() {
    let mut l = log();
    l.dir(5, CWD, "/etc", 7)
        .file(6, "7", "passwd")
        .file(5, "8", "passwd");
    assert_eq!(l.names(), ["passwd", "passwd"]);
}

#[test]
fn a_number_used_again_is_the_newer_directory() {
    let mut l = log();
    l.dir(5, CWD, "/etc", 7)
        .dir(5, CWD, "/srv", 7)
        .file(5, "7", "x")
        // Then a directory whose own place is not known.
        .dir(5, "44", "lost", 7)
        .file(5, "7", "y")
        // And a file.
        .dir(5, CWD, "/etc", 7)
        .openat(5, CWD, "/f", 0, 7, FILE)
        .file(5, "7", "z");
    assert_eq!(l.names(), ["/srv/x", "y", "/f", "z"]);
}

/// `openat2` keeps its flags in memory, so its event is still not mapped.
#[test]
fn a_directory_opened_by_openat2_is_known() {
    let mut l = log();
    l.event(&[
        &format!("SYSCALL arch=c000003e syscall=437 success=yes exit=7 a0={CWD} a1=7f a2=7e a3=18 ppid=1 pid=5"),
        "CWD cwd=\"/home/op\"",
        "PATH item=0 name=\"w\" inode=2 dev=08:01 mode=040755 nametype=NORMAL",
    ])
    .file(5, "7", "count");
    assert_eq!(l.names(), ["/home/op/w/count"]);
}

#[test]
fn a_number_that_became_a_copy_is_forgotten() {
    // dup, dup2, dup3 and fcntl.
    for (nr, args) in [
        (32, "a0=3"),
        (33, "a0=3 a1=7"),
        (292, "a0=3 a1=7"),
        (72, "a0=3 a1=406"),
    ] {
        let mut l = log();
        l.dir(5, CWD, "/etc", 7)
            .event(&[&format!(
                "SYSCALL arch=c000003e syscall={nr} success=yes exit=7 {args} ppid=1 pid=5"
            )])
            .file(5, "7", "passwd");
        assert_eq!(l.names(), ["passwd"], "syscall {nr}");
    }
}

#[test]
fn a_new_program_has_only_the_directories_left_open_for_it() {
    let mut l = log();
    l.dir(5, CWD, "/etc", 7)
        .openat(5, CWD, "/srv", DIRECTORY, 8, "040755")
        .exec(5, "/bin/x")
        .file(5, "7", "a")
        .file(5, "8", "b");
    assert_eq!(l.names(), ["/bin/x", "a", "/srv/b"]);
}

/// `execveat` closes the directory, and the program is named by it all the
/// same.
#[test]
fn a_program_is_named_by_the_directory_it_was_started_from() {
    let mut l = log();
    l.dir(5, CWD, "/opt", 7).event(&[
        "SYSCALL arch=c000003e syscall=322 success=yes exit=0 a0=7 ppid=1 pid=5 exe=\"/opt/x\"",
        "CWD cwd=\"/home/op\"",
        "PATH item=0 name=\"x\" inode=7 dev=08:01 mode=0100755 nametype=NORMAL",
    ]);
    assert_eq!(l.names(), ["/opt/x"]);
}

#[test]
fn a_process_id_used_again_starts_with_nothing_open() {
    let mut l = log();
    l.dir(6, CWD, "/etc", 7)
        .event(&["SYSCALL arch=c000003e syscall=57 success=yes exit=6 ppid=1 pid=5"])
        .file(6, "7", "passwd");
    assert_eq!(l.names(), ["passwd"]);
}

/// What was lost may have closed the directory and opened another.
#[test]
fn a_gap_in_the_serials_forgets_every_open_directory() {
    let mut l = log();
    l.dir(5, CWD, "/etc", 7)
        .lose()
        .file(5, "7", "a")
        .dir(5, CWD, "/etc", 7)
        .file(5, "7", "b");
    assert_eq!(l.names(), ["a", "/etc/b"]);
}

/// The directory, or one above it, may be the one that has another name now.
#[test]
fn a_renamed_directory_forgets_them_too() {
    let mut l = log();
    l.dir(5, CWD, "/etc", 7)
        .event(&[
            "SYSCALL arch=c000003e syscall=82 success=yes exit=0 a0=7f a1=7f ppid=1 pid=6",
            "CWD cwd=\"/\"",
            "PATH item=0 name=\"/etc\" inode=2 dev=08:01 mode=040755 nametype=DELETE",
            "PATH item=1 name=\"/old\" inode=2 dev=08:01 mode=040755 nametype=CREATE",
        ])
        .file(5, "7", "a");
    assert_eq!(l.names(), ["a"]);
}

#[test]
fn an_event_that_lost_its_syscall_forgets_them_too() {
    let mut l = log();
    l.dir(5, CWD, "/etc", 7)
        .event(&[
            "CWD cwd=\"/\"",
            "PATH item=0 name=\"/srv\" inode=2 dev=08:01 mode=040755 nametype=NORMAL",
        ])
        .file(5, "7", "a");
    assert_eq!(l.names(), ["a"]);
}

/// As one that cannot be read does.
#[test]
fn a_damaged_syscall_forgets_them_too() {
    for sys in [
        "arch=c000003e success=yes exit=7 pid=5",
        "arch=c000003e syscall=257 exit=7 pid=5",
        "arch=c000003e syscall=257 success=yes exit=7",
    ] {
        let mut l = log();
        l.dir(5, CWD, "/etc", 7)
            .event(&[&format!("SYSCALL {sys}")])
            .file(5, "7", "a");
        assert_eq!(l.names(), ["a"], "{sys}");
    }
}

/// Its numbers mean other calls, so what it opened is not known.
#[test]
fn a_call_of_another_architecture_forgets_those_of_its_process() {
    let mut l = log();
    l.dir(5, CWD, "/etc", 7)
        .dir(6, CWD, "/etc", 7)
        .event(&["SYSCALL arch=40000003 syscall=295 success=yes exit=7 pid=5"])
        .file(5, "7", "a")
        .file(6, "7", "b");
    assert_eq!(l.names(), ["a", "/etc/b"]);
}

/// Each machine counts its own events, and a gap in one says nothing of the
/// other.
#[test]
fn two_machines_have_directories_and_gaps_of_their_own() {
    let on = |node| Log { node, ..log() };
    let (mut a, mut b) = (on("node=a "), on("node=b "));
    a.dir(5, CWD, "/etc", 7).file(5, "7", "x");
    b.dir(5, CWD, "/srv", 7).lose().file(5, "7", "x");
    let mixed: String = (a.text.lines().zip(b.text.lines()))
        .map(|(x, y)| format!("{x}\n{y}\n"))
        .collect();
    assert_eq!(read(&mixed).0, ["/etc/x", "x"]);
}

/// Such a name says which handle was opened again, not where it leads.
#[test]
fn a_directory_opened_through_a_link_in_proc_is_not_remembered() {
    for name in ["/proc/self/fd/4", "/proc/12/cwd", "/proc/thread-self/root"] {
        let mut l = log();
        l.dir(5, CWD, name, 7).file(5, "7", "x");
        assert_eq!(l.names(), ["x"], "{name}");
    }
    let mut l = log();
    l.dir(5, CWD, "/proc/12", 7).file(5, "7", "stat");
    assert_eq!(l.names(), ["/proc/12/stat"]);
}

/// What is before a `..` may be a link, and then the step up is from where it
/// leads.
#[test]
fn a_step_up_is_taken_only_at_the_start_of_a_name() {
    let mut l = log();
    l.file(5, CWD, "link/../x").file(5, CWD, "../../../../x");
    assert_eq!(l.names(), ["link/../x", "/x"]);
}

/// Each step adds a name to the one before, so a short log could ask for a
/// long text.
#[test]
fn a_name_longer_than_a_path_can_be_is_not_made() {
    let mut l = log();
    let part = "d".repeat(200);
    l.dir(5, CWD, "/", 7);
    for _ in 0..30 {
        l.dir(5, "7", &part, 7);
    }
    l.file(5, "7", "x");
    assert_eq!(l.names(), ["x"]);
}
