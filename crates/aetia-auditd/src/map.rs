//! Maps one serial group of audit records to provenance events.
//!
//! The syscall taxonomy here is measured, not assumed. In a real capture
//! `openat` was 85% of all syscalls and `read` occurred zero times, because
//! auditd's `-F dir=` cannot filter fd-bearing syscalls and auditing them is
//! all-or-nothing. Data-flow edges therefore come from the `openat` flags in
//! `a2`, not from read/write calls.
//!
//! `source_offset` on every event is the audit serial: a group carries no byte
//! offset, and the serial is what traces an edge back to its records.

use crate::group::Group;
use crate::handles::{join, Handles};
use crate::identity::{Identities, AUID_UNSET};
use crate::parse::{field, hex_field, u64_field};
use aetia_model::{Attribution, EdgeKind, EntityRef, Event, NodeKind, Severed, Timestamp};

/// `Timestamp` is nanoseconds since the Unix epoch (`aetia_model::Timestamp`),
/// so the header's seconds and milliseconds both scale up to it.
const NANOS_PER_SEC: i64 = 1_000_000_000;
const NANOS_PER_MILLI: i64 = 1_000_000;

const O_CREAT: u64 = 0o100;
const O_DIRECTORY: u64 = 0o200_000;
const O_CLOEXEC: u64 = 0o2_000_000;
const O_ACCMODE: u64 = 3;
/// `O_TMPFILE` contains the `O_DIRECTORY` bit, so it must be tested first.
const O_TMPFILE: u64 = 0o20_200_000;
/// `exit` of a non-blocking connect that is still in progress.
const EINPROGRESS: i64 = -115;

/// `dirfd` for "relative to the working directory", as an `int`.
const AT_FDCWD: i32 = -100;
/// The type bits of a PATH record's `mode`, and their value for a directory.
const S_IFMT: u32 = 0o170_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFSOCK: u32 = 0o140_000;

const SYS_OPEN: u64 = 2;
const SYS_DUP: u64 = 32;
const SYS_DUP2: u64 = 33;
const SYS_CONNECT: u64 = 42;
const SYS_KILL: u64 = 62;
const SYS_CLONE: u64 = 56;
const SYS_FORK: u64 = 57;
const SYS_VFORK: u64 = 58;
const SYS_EXECVE: u64 = 59;
const SYS_FCNTL: u64 = 72;
const SYS_RENAME: u64 = 82;
const SYS_LINK: u64 = 86;
const SYS_RMDIR: u64 = 84;
const SYS_CREAT: u64 = 85;
const SYS_UNLINK: u64 = 87;
const SYS_CHMOD: u64 = 90;
const SYS_FCHMOD: u64 = 91;
const SYS_CHOWN: u64 = 92;
const SYS_FCHOWN: u64 = 93;
const SYS_LCHOWN: u64 = 94;
const SYS_SETUID: u64 = 105;
const SYS_SETGID: u64 = 106;
const SYS_SETREUID: u64 = 113;
const SYS_SETREGID: u64 = 114;
const SYS_SETRESUID: u64 = 117;
const SYS_SETRESGID: u64 = 119;
const SYS_UTIME: u64 = 132;
const SYS_TKILL: u64 = 200;
const SYS_TGKILL: u64 = 234;
const SYS_UTIMES: u64 = 235;
const SYS_OPENAT: u64 = 257;
const SYS_FCHOWNAT: u64 = 260;
const SYS_FUTIMESAT: u64 = 261;
const SYS_UNLINKAT: u64 = 263;
const SYS_RENAMEAT: u64 = 264;
const SYS_LINKAT: u64 = 265;
const SYS_FCHMODAT: u64 = 268;
const SYS_UTIMENSAT: u64 = 280;
const SYS_DUP3: u64 = 292;
const SYS_RENAMEAT2: u64 = 316;
const SYS_EXECVEAT: u64 = 322;
const SYS_CLONE3: u64 = 435;
const SYS_OPENAT2: u64 = 437;

pub enum Mapped {
    Events(Vec<Event>),
    /// A drop that loses no causal edge, so it attributes NOTHING. Attributing
    /// such a drop would mark both endpoints severed on both sides, and on a
    /// real trace those events touch nearly every process and file.
    Gap {
        reason: String,
    },
    /// The input was not what the format promises, or the adapter cannot map
    /// it. Carries the entities whose edges are now missing, with the side
    /// each one lost.
    Unsupported {
        reason: String,
        touched: Vec<Attribution>,
    },
    /// Both: the call did one thing an edge shows and one that none does. Its
    /// group counts as unsupported.
    Partly {
        events: Vec<Event>,
        reason: String,
        touched: Vec<Attribution>,
    },
}

fn unsupported(reason: impl Into<String>, touched: Vec<Attribution>) -> Mapped {
    Mapped::Unsupported {
        reason: reason.into(),
        touched,
    }
}

fn gap(reason: impl Into<String>) -> Mapped {
    Mapped::Gap {
        reason: reason.into(),
    }
}

/// Longest input-derived value allowed inside a drop reason.
const REASON_VALUE_MAX: usize = 32;

/// `-1` in a `setre*`/`setres*` argument means "leave this id alone", and it
/// reaches the log as `ffffffff`. The number is `u32::MAX`, which is also the
/// snapshot's absent-attribute sentinel and the kernel's unset login uid
/// (`AUID_UNSET`); those are three unrelated meanings of one value, so this
/// carries its own name rather than borrowing one of theirs. It is the same
/// sentinel for the uid and the gid arguments.
const ID_UNCHANGED: u32 = u32::MAX;

/// `AUDIT_ARCH_*` in `linux/audit.h` is an ELF machine number OR'd with flags
/// for word size and endianness. Composed here rather than written as a single
/// literal so each value can be checked against `elf.h` instead of trusted.
const ARCH_64BIT: u64 = 0x8000_0000;
const ARCH_LE: u64 = 0x4000_0000;
const ARCH_X86_64: u64 = 62 | ARCH_64BIT | ARCH_LE;

/// Architectures this adapter can NAME when it refuses one. The list serves
/// the message and nothing else: an architecture missing from it is refused
/// exactly the same way with its raw value echoed, so a wrong or absent name
/// here cannot mislead anyone about the outcome.
const ARCH_NAMES: &[(u64, &str)] = &[
    (3 | ARCH_LE, "i386"),
    (40 | ARCH_LE, "arm"),
    (183 | ARCH_64BIT | ARCH_LE, "aarch64"),
    (21 | ARCH_64BIT, "ppc64"),
    (21 | ARCH_64BIT | ARCH_LE, "ppc64le"),
    (22 | ARCH_64BIT, "s390x"),
    (243 | ARCH_64BIT | ARCH_LE, "riscv64"),
];

/// `None` when the record may be read against the x86_64 syscall table, and
/// otherwise the reason it may not.
///
/// Only a PRESENT value is judged. An absent `arch=` keeps the legacy x86_64
/// assumption this adapter has always made, which `limitations.md` records as
/// an assumption rather than a verified architecture.
fn foreign_architecture(arch: &str) -> Option<String> {
    let tail = "and this adapter's syscall numbers are x86_64's";
    match u64::from_str_radix(arch, 16) {
        Ok(ARCH_X86_64) => None,
        Ok(v) => Some(match ARCH_NAMES.iter().find(|(k, _)| *k == v) {
            Some((_, name)) => {
                format!("SYSCALL record is from architecture {name} (arch={arch}), {tail}")
            }
            // Refused, not assumed: the field says the log came from
            // somewhere this table does not describe, and guessing x86_64 is
            // the exact mistake this check removes.
            None => {
                format!("SYSCALL record is from an unrecognised architecture (arch={arch}), {tail}")
            }
        }),
        Err(_) => Some(format!(
            "SYSCALL record has a malformed architecture (arch={}), {tail}",
            bounded(arch)
        )),
    }
}

/// A socket name as text, for DISPLAY only.
///
/// Identity is taken over the raw bytes (`Identities::unix_socket`), which
/// frees this to be lossless rather than lossy: a byte outside printable
/// ASCII becomes `\xNN` instead of U+FFFD. A replacement character would
/// merge names that the kernel keeps apart everywhere a reader looks at
/// them, and would put a raw control byte into the GraphML writer, which has
/// already shipped one defect of that exact shape.
fn display_bytes(b: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(b) {
        if !s.chars().any(char::is_control) {
            return s.to_string();
        }
    }
    b.iter()
        .map(|&c| {
            if c.is_ascii_graphic() || c == b' ' {
                (c as char).to_string()
            } else {
                format!("\\x{c:02x}")
            }
        })
        .collect()
}

/// An input-derived value, bounded for interpolation into a drop reason.
///
/// A reason becomes a key in `AuditdSource::reasons()`, which lives for the
/// source's lifetime and is printed verbatim into the ingest report, so a token
/// lifted out of a record must not carry its length in with it: a 4,096-byte
/// `res` value produced a 4,121-byte map key. The real capture's longest reason
/// is 52 bytes in total, so 32 bytes of value loses nothing that matters, and
/// the marker says the value was cut rather than being that short.
fn bounded(v: &str) -> String {
    if v.len() <= REASON_VALUE_MAX {
        return v.to_string();
    }
    let mut end = REASON_VALUE_MAX;
    while !v.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &v[..end])
}

/// The PATH record naming the file the syscall acted on.
///
/// `nametype=PARENT` names the containing directory (424 records in the
/// measured capture) and is skipped: taking it as the target would invent a
/// file node for a directory. `NORMAL` and `CREATE` are the targets, and
/// `CREATE` wins when both are present because the created file is what the
/// syscall produced.
fn target_path(g: &Group) -> Option<&str> {
    let mut normal = None;
    for rest in g.all("PATH") {
        match field(rest, "nametype") {
            Some("CREATE") => return Some(rest),
            Some("NORMAL") => normal = normal.or(Some(rest)),
            _ => {}
        }
    }
    normal
}

/// auditd writes a name containing special characters as unquoted hex. `field`
/// strips quotes, so the raw text is checked to tell the two apart: a hex name
/// taken literally would become a path that never existed.
fn path_name(rest: &str, key: &str) -> Option<String> {
    let v = field(rest, key)?;
    if v == "(null)" {
        return None;
    }
    let start = format!("{key}=\"");
    let quoted = rest.starts_with(&start) || rest.contains(&format!(" {start}"));
    if !quoted && !v.is_empty() && v.len() % 2 == 0 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        // Every byte pair is already checked to be ASCII hex, so `ok()` never
        // drops one; it is used instead of a fabricated 0 byte.
        let bytes: Vec<u8> = (0..v.len() / 2)
            .filter_map(|i| u8::from_str_radix(&v[i * 2..i * 2 + 2], 16).ok())
            .collect();
        return Some(match std::str::from_utf8(&bytes) {
            Ok(s) => s.to_string(),
            // Not text at all. U+FFFD here would merge names the kernel keeps
            // apart -- `/tmp/\xfe` and `/tmp/\xff` read as one path, and a
            // lookup for either answers with both -- which is why a socket
            // name is escaped rather than decoded lossily. The same holds for
            // a file, so the same rendering is used. Nothing is dropped or
            // assumed: the bytes are all still there, one unescape away.
            Err(_) => display_bytes(&bytes),
        });
    }
    Some(v.to_string())
}

/// The file the syscall named: its PATH record and its name, in full where
/// the log says what a relative one starts from.
struct Target<'a> {
    record: &'a str,
    name: Option<String>,
}

/// The name of the target, and what the syscall did to the open directories
/// of its process. Only for one that succeeded.
fn named_target<'a>(
    g: &'a Group,
    sys: &str,
    nr: u64,
    pid: u32,
    ids: &mut Identities,
) -> Option<Target<'a>> {
    let result = || field(sys, "exit").and_then(|e| e.parse::<i32>().ok());
    let handles = &mut ids.handles;
    match nr {
        SYS_DUP | SYS_DUP2 | SYS_DUP3 | SYS_FCNTL => {
            // `fcntl` returns other things than a number of a file too, and
            // forgetting one directory more is harmless.
            if let Some(fd) = result() {
                handles.set(pid, fd, None, false);
            }
            return None;
        }
        SYS_CLONE | SYS_FORK | SYS_VFORK | SYS_CLONE3 => {
            if let Some(child) = result().and_then(|c| u32::try_from(c).ok()) {
                handles.forget(child);
            }
            return None;
        }
        SYS_OPEN | SYS_CREAT | SYS_OPENAT | SYS_OPENAT2 | SYS_EXECVE | SYS_EXECVEAT => {}
        _ => return None,
    }
    let target = target_path(g).map(|record| {
        let from = match nr {
            SYS_OPENAT | SYS_OPENAT2 | SYS_EXECVEAT => Some("a0"),
            _ => None,
        };
        Target {
            record,
            name: full_name(g, sys, record, from, pid, handles),
        }
    });
    if matches!(nr, SYS_EXECVE | SYS_EXECVEAT) {
        handles.exec(pid);
    } else if let Some(fd) = result() {
        // `openat2` has its flags in memory and `creat` opens no directory.
        // Taken as closed on exec, a directory is forgotten there.
        let flags = match nr {
            SYS_OPEN => hex_field(sys, "a1"),
            SYS_OPENAT => hex_field(sys, "a2"),
            _ => None,
        };
        let place = target
            .as_ref()
            .filter(|t| is_directory(t.record))
            .and_then(|t| t.name.as_deref());
        let cloexec = flags.is_none_or(|f| f & O_CLOEXEC != 0);
        handles.set(pid, fd, place, cloexec);
    }
    target
}

/// The name in a PATH record, completed where the log says what it starts from:
/// the open directory in the register `from`, or where the process runs.
fn full_name(
    g: &Group,
    sys: &str,
    record: &str,
    from: Option<&str>,
    pid: u32,
    handles: &Handles,
) -> Option<String> {
    let given = path_name(record, "name")?;
    if given.starts_with('/') {
        return Some(given);
    }
    let full = || {
        // An `int` in a 64-bit register, so only its low half counts.
        let dirfd = match from {
            Some(reg) => hex_field(sys, reg)? as u32 as i32,
            None => AT_FDCWD,
        };
        if dirfd == AT_FDCWD {
            join(&path_name(g.first("CWD")?, "cwd")?, &given)
        } else {
            join(handles.directory(pid, dirfd)?, &given)
        }
    };
    full().or(Some(given))
}

fn is_directory(path_rec: &str) -> bool {
    has_type(path_rec, S_IFDIR)
}

fn has_type(path_rec: &str, of: u32) -> bool {
    field(path_rec, "mode")
        .and_then(|m| u32::from_str_radix(m, 8).ok())
        .is_some_and(|m| m & S_IFMT == of)
}

/// The PATH record of the file that is gone after the call. A rename has one
/// for the old name of what it moved too, and that file has a `CREATE` record
/// for its new name.
fn gone(g: &Group) -> Option<&str> {
    of_type(g, "DELETE").find(|r| !of_type(g, "CREATE").any(|c| same_inode(c, r)))
}

/// The PATH records that say `nametype`.
fn of_type<'g>(g: &'g Group, nametype: &'static str) -> impl Iterator<Item = &'g str> {
    g.all("PATH")
        .filter(move |r| field(r, "nametype") == Some(nametype))
}

fn same_inode(a: &str, b: &str) -> bool {
    ["dev", "inode"]
        .into_iter()
        .all(|key| field(a, key) == field(b, key))
}

/// What a rename moved has a `CREATE` record for its new name. There are two if
/// it exchanged two files, and what it replaced has none.
fn map_rename(
    g: &Group,
    sys: &str,
    nr: u64,
    pid: u32,
    ids: &mut Identities,
    ev: &dyn Fn(EdgeKind, EntityRef, EntityRef) -> Event,
) -> Mapped {
    let moved: Vec<&str> = of_type(g, "CREATE").collect();
    // Without the record of the new name, what it moved looks deleted.
    if moved.is_empty() {
        return unsupported(
            format!("syscall {nr} has no CREATE PATH record"),
            lost(ids, pid, Severed::Outbound),
        );
    }
    let (old_dir, new_dir) = match nr {
        SYS_RENAME => (None, None),
        _ => (Some("a0"), Some("a2")),
    };
    // Of two exchanged files, the log does not say which was in which directory.
    let fd = |reg| hex_field(sys, reg).map(|fd| fd as u32);
    let known = moved.len() == 1 || nr == SYS_RENAME || fd("a0") == fd("a2");
    let named = |record, dir, ids: &Identities| match known {
        true => full_name(g, sys, record, dir, pid, &ids.handles),
        false => path_name(record, "name"),
    };

    let mut parts = Vec::new();
    if gone(g).is_some() {
        parts.push(map_delete(g, sys, nr, new_dir, pid, ids, ev));
    }
    for record in moved {
        parts.push(if is_directory(record) {
            // Any open directory may be in it, and have another place now.
            ids.handles.forget_all();
            gap("rename of a directory")
        } else if has_type(record, S_IFSOCK) {
            unsupported("rename of a socket", lost(ids, pid, Severed::Outbound))
        } else if let Some(name) = named(record, new_dir, ids) {
            let former = of_type(g, "DELETE")
                .find(|r| same_inode(r, record))
                .and_then(|r| named(r, old_dir, ids));
            let mut file = file_ref(ids, record, &name);
            file.attrs.former_path = former.map(Into::into);
            let proc = process_ref(ids, pid);
            Mapped::Events(vec![ev(EdgeKind::Rename, proc, file)])
        } else {
            unsupported(
                format!("syscall {nr} PATH has no name"),
                lost(ids, pid, Severed::Outbound),
            )
        });
    }
    joined(parts)
}

/// One answer for a call that did several things: every event, and the first
/// thing that was lost. A gap counts only where there is nothing else.
fn joined(parts: Vec<Mapped>) -> Mapped {
    let (mut all, mut missing, mut nothing) = (Vec::new(), None, None);
    for part in parts {
        match part {
            Mapped::Events(events) => all.extend(events),
            Mapped::Gap { reason } => nothing = nothing.or(Some(reason)),
            Mapped::Unsupported { reason, touched } => {
                missing = missing.or(Some((reason, touched)));
            }
            Mapped::Partly {
                events,
                reason,
                touched,
            } => {
                all.extend(events);
                missing = missing.or(Some((reason, touched)));
            }
        }
    }
    match (missing, nothing) {
        (Some((reason, touched)), _) if all.is_empty() => Mapped::Unsupported { reason, touched },
        (Some((reason, touched)), _) => Mapped::Partly {
            events: all,
            reason,
            touched,
        },
        (None, Some(reason)) if all.is_empty() => Mapped::Gap { reason },
        (None, _) => Mapped::Events(all),
    }
}

/// `from` holds the open directory the name of a deleted file starts from.
/// A hard link: the file goes on under the name it had and under the one this
/// made, which is the same shape a rename gives its file and the same kind the
/// CADETS adapter gives a CDM `EVENT_LINK`. The new name is keyed by the
/// inode, so it joins the file that was there rather than making another.
fn map_link(
    g: &Group,
    sys: &str,
    nr: u64,
    new_dir: Option<&str>,
    pid: u32,
    ids: &mut Identities,
    ev: &dyn Fn(EdgeKind, EntityRef, EntityRef) -> Event,
) -> Mapped {
    let Some(made) = of_type(g, "CREATE").next() else {
        return unsupported(
            format!("syscall {nr} has no CREATE PATH record"),
            lost(ids, pid, Severed::Outbound),
        );
    };
    let Some(name) = full_name(g, sys, made, new_dir, pid, &ids.handles) else {
        return unsupported(
            format!("syscall {nr} PATH has no name"),
            lost(ids, pid, Severed::Outbound),
        );
    };
    let old_dir = match nr {
        SYS_LINK => None,
        _ => Some("a0"),
    };
    let former = of_type(g, "NORMAL")
        .find(|r| same_inode(r, made))
        .and_then(|r| full_name(g, sys, r, old_dir, pid, &ids.handles));
    let mut file = file_ref(ids, made, &name);
    file.attrs.former_path = former.map(Into::into);
    let proc = process_ref(ids, pid);
    Mapped::Events(vec![ev(EdgeKind::Link, proc, file)])
}

/// A change of a file's mode, owner or times: what may be done to it later.
/// One kind covers the three, as it does for CDM, because they are one act on
/// one file and the log tells them apart by the call alone.
fn map_attrs(
    g: &Group,
    sys: &str,
    nr: u64,
    from: Option<&str>,
    pid: u32,
    ids: &mut Identities,
    ev: &dyn Fn(EdgeKind, EntityRef, EntityRef) -> Event,
) -> Mapped {
    // `fchmod`, `fchown` and `futimesat` name a descriptor, and the kernel
    // writes a PATH record for one only where it can resolve the name. Where
    // it does not, the act is an outbound side the log never gives.
    let Some(record) = of_type(g, "NORMAL").next() else {
        return unsupported(
            format!("syscall {nr} has no NORMAL PATH record"),
            lost(ids, pid, Severed::Outbound),
        );
    };
    if is_directory(record) {
        return gap("attribute change of a directory");
    }
    // Its node is known by the name programs connect to, not by an inode.
    if has_type(record, S_IFSOCK) {
        return unsupported(
            "attribute change of a socket",
            lost(ids, pid, Severed::Outbound),
        );
    }
    let Some(name) = full_name(g, sys, record, from, pid, &ids.handles) else {
        return unsupported(
            format!("syscall {nr} PATH has no name"),
            lost(ids, pid, Severed::Outbound),
        );
    };
    let file = file_ref(ids, record, &name);
    let proc = process_ref(ids, pid);
    Mapped::Events(vec![ev(EdgeKind::ChangeAttributes, proc, file)])
}

/// One process signalling another, from `a0`. A signal a process sends itself
/// is an act on nothing else and would be a loop on its node, which no answer
/// follows; a thread is not a node this model has.
fn map_signal(
    sys: &str,
    nr: u64,
    pid: u32,
    ids: &mut Identities,
    ev: &dyn Fn(EdgeKind, EntityRef, EntityRef) -> Event,
) -> Mapped {
    if nr == SYS_TKILL {
        return unsupported(
            "tkill names a thread, not a process",
            lost(ids, pid, Severed::Outbound),
        );
    }
    let Some(target) = hex_field(sys, "a0") else {
        return unsupported(
            format!("syscall {nr} has no target"),
            lost(ids, pid, Severed::Outbound),
        );
    };
    // An `int` in a 64-bit register: 0 is the caller's group and a negative
    // number another group or every process, none of them one entity.
    let target = target as u32 as i32;
    if target <= 0 {
        return unsupported(
            "signal to a process group, not one process",
            lost(ids, pid, Severed::Outbound),
        );
    }
    let target = target as u32;
    if target == pid {
        return gap("signal to itself");
    }
    let to = process_ref(ids, target);
    let from = process_ref(ids, pid);
    Mapped::Events(vec![ev(EdgeKind::Signal, from, to)])
}

fn map_delete(
    g: &Group,
    sys: &str,
    nr: u64,
    from: Option<&str>,
    pid: u32,
    ids: &mut Identities,
    ev: &dyn Fn(EdgeKind, EntityRef, EntityRef) -> Event,
) -> Mapped {
    let Some(record) = gone(g) else {
        return unsupported(
            format!("syscall {nr} has no DELETE PATH record"),
            lost(ids, pid, Severed::Outbound),
        );
    };
    if is_directory(record) {
        return gap("deletion of a directory");
    }
    // Its node is known by the name programs connect to, not by an inode.
    if has_type(record, S_IFSOCK) {
        return unsupported("deletion of a socket", lost(ids, pid, Severed::Outbound));
    }
    let Some(name) = full_name(g, sys, record, from, pid, &ids.handles) else {
        return unsupported(
            format!("syscall {nr} PATH has no name"),
            lost(ids, pid, Severed::Outbound),
        );
    };
    let file = file_ref(ids, record, &name);
    let proc = process_ref(ids, pid);
    Mapped::Events(vec![ev(EdgeKind::Delete, proc, file)])
}

enum Sock {
    Inet(String, u16),
    Unix(UnixName),
    /// A well-formed sockaddr of a family with no endpoint here (AF_UNSPEC,
    /// anything unrecognised).
    Other(u16),
}

/// What an `AF_UNIX` sockaddr named, if anything.
///
/// The three cases are genuinely different and only two of them have an
/// identity: an unnamed socket is not a socket this adapter can point at.
enum UnixName {
    /// A filesystem path, up to the first NUL.
    Pathname(Vec<u8>),
    /// The abstract namespace: the bytes AFTER a leading NUL. Not a path,
    /// and not necessarily UTF-8.
    Abstract(Vec<u8>),
    /// Autobound or unnamed: no bytes, or nothing but NULs.
    Unnamed,
}

/// `saddr` is a hex-encoded raw sockaddr whose first two bytes are the
/// little-endian family. AF_INET and AF_INET6 become endpoints; IPv6 is
/// rendered as eight uncompressed groups of four lowercase hex digits. `Err`
/// means the record claimed an address and did not deliver one.
fn decode_saddr(hex: &str) -> Result<Sock, &'static str> {
    if !hex.is_ascii() || !hex.len().is_multiple_of(2) {
        return Err("saddr is not whole hex bytes");
    }
    let b: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
        .collect::<Option<_>>()
        .ok_or("saddr is not hex")?;
    if b.len() < 2 {
        return Err("saddr is shorter than a family");
    }
    match u16::from_le_bytes([b[0], b[1]]) {
        2 => {
            if b.len() < 8 {
                return Err("AF_INET saddr is truncated");
            }
            let port = u16::from_be_bytes([b[2], b[3]]);
            Ok(Sock::Inet(
                format!("{}.{}.{}.{}", b[4], b[5], b[6], b[7]),
                port,
            ))
        }
        10 => {
            // sockaddr_in6: family 2, port 2, flowinfo 4, address 16.
            if b.len() < 24 {
                return Err("AF_INET6 saddr is truncated");
            }
            let port = u16::from_be_bytes([b[2], b[3]]);
            let groups: Vec<String> = b[8..24]
                .chunks(2)
                .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
                .collect();
            Ok(Sock::Inet(groups.join(":"), port))
        }
        // AF_UNIX. `sockaddr_un` is the 2-byte family followed by up to 108
        // path bytes. A leading NUL marks the abstract namespace, where the
        // name is the bytes after it rather than a path.
        1 => {
            let tail = &b[2..];
            let first = tail.first().copied();
            Ok(Sock::Unix(match first {
                None | Some(0) => {
                    let mut name: Vec<u8> = tail.iter().skip(1).copied().collect();
                    while name.last() == Some(&0) {
                        name.pop();
                    }
                    if name.is_empty() {
                        UnixName::Unnamed
                    } else {
                        UnixName::Abstract(name)
                    }
                }
                Some(_) => {
                    UnixName::Pathname(tail.iter().copied().take_while(|b| *b != 0).collect())
                }
            }))
        }
        f => Ok(Sock::Other(f)),
    }
}

fn process_ref(ids: &mut Identities, pid: u32) -> EntityRef {
    let mut r = EntityRef::new(ids.process(pid), NodeKind::Process);
    r.attrs.pid = Some(pid);
    r
}

fn file_ref(ids: &mut Identities, path_rec: &str, name: &str) -> EntityRef {
    let id = ids.file(field(path_rec, "dev"), u64_field(path_rec, "inode"), name);
    let mut f = EntityRef::new(id, NodeKind::File);
    f.attrs.path = Some(name.to_string());
    f
}

/// The calling process, as the one entity known to have lost an edge.
fn lost(ids: &mut Identities, pid: u32, severed: Severed) -> Vec<Attribution> {
    vec![Attribution {
        entity: ids.process(pid),
        severed,
    }]
}

/// The group's header timestamp in NANOSECONDS, or `None` when it is not
/// representable.
///
/// `Timestamp` is nanoseconds since the Unix epoch, which is the unit the
/// model documents and the one the CLI parses `--at` into. This scaled to
/// milliseconds for four tasks, so every auditd instant rendered as 1970 and
/// `--at` compared a nanosecond bound against a millisecond edge.
///
/// `ts_millis` is the digits after the dot parsed as a number and not scaled
/// (see `parse_line`); auditd pads that field to three digits, so a millisecond
/// is `1_000_000` nanoseconds.
///
/// `ts_secs` comes straight from `parse_line`'s `i64::parse`, so a header can
/// name a second count whose nanosecond value overflows. Unchecked, that panics
/// in debug and — far worse — wraps in release to a timestamp before every real
/// event, which can admit a dependency a time-respecting traversal would refuse.
/// An absent timestamp is reported as absent. In nanoseconds the bound is real
/// rather than absurd: `i64` runs out in the year 2262, so a header past that
/// is dropped as damage.
pub(crate) fn group_ts(g: &Group) -> Option<Timestamp> {
    let sub = i64::from(g.ts_millis).checked_mul(NANOS_PER_MILLI)?;
    g.ts_secs
        .checked_mul(NANOS_PER_SEC)
        .and_then(|nanos| nanos.checked_add(sub))
        .map(Timestamp)
}

pub fn map_group(g: &Group, ids: &mut Identities) -> Mapped {
    let whole = match g.first("SYSCALL") {
        Some(s) => ["syscall", "success", "pid"]
            .iter()
            .all(|key| field(s, key).is_some()),
        None => g.first("PATH").is_none() && g.first("CWD").is_none(),
    };
    ids.handles.event(g.serial, whole);
    let Some(ts) = group_ts(g) else {
        // The header is not what the format promises, so an edge was lost. The
        // pid is independently parsed and still readable, so attribute rather
        // than report an unattributed loss: over-reporting incompleteness at
        // one node is the conservative error, and silently losing an edge is
        // the one this project refuses. `Severed::Both` because whether the
        // syscall succeeded is unknowable from a header this damaged, so the
        // lost direction is too.
        let touched = g
            .first("SYSCALL")
            .and_then(|s| u64_field(s, "pid"))
            .and_then(|p| u32::try_from(p).ok())
            .map_or_else(Vec::new, |p| lost(ids, p, Severed::Both));
        return unsupported("audit timestamp out of representable range", touched);
    };
    let ev = |kind, src, dst| Event {
        ts,
        kind,
        src,
        dst,
        source_offset: g.serial,
    };
    let Some(sys) = g.first("SYSCALL") else {
        if let Some(user) = g.records.iter().find(|r| r.rtype.starts_with("USER_")) {
            return map_user(&user.rest, ids, &ev);
        }
        // Also what a non-contiguous fragment looks like: its SYSCALL line is
        // in another group. A `CRED_*` record carries a user-to-process
        // association this adapter does not map (C.5) and a readable `pid`
        // with it, and some fragments carry one too, so the pid is taken from
        // the first record that has one. A lost `RunsAs` has the process as
        // its DESTINATION, hence `Severed::Inbound`. Where no record carries a
        // pid nothing is known, and the empty attribution is the honest
        // answer rather than a silent loss.
        let touched = g
            .records
            .iter()
            .find_map(|r| u64_field(&r.rest, "pid").and_then(|p| u32::try_from(p).ok()))
            .map_or_else(Vec::new, |p| lost(ids, p, Severed::Inbound));
        return unsupported("group has no SYSCALL record", touched);
    };
    // Read before the checks below so a damaged record still attributes its
    // caller when the pid is readable.
    let pid = u64_field(sys, "pid").and_then(|p| u32::try_from(p).ok());
    let both = |ids: &mut Identities| match pid {
        Some(p) => lost(ids, p, Severed::Both),
        None => Vec::new(),
    };
    // Before the syscall number is read, so a foreign number never reaches
    // the x86_64 dispatch below. On aarch64, 56 is `openat` and not `clone`,
    // so the mapping would not fail: it would emit a confidently wrong
    // `Spawn` with a child pid read out of `exit`. A counted refusal is a
    // reading the report can be trusted on; a wrong edge is not.
    match field(sys, "arch") {
        Some(arch) => {
            if let Some(reason) = foreign_architecture(arch) {
                if let Some(pid) = pid {
                    ids.handles.forget(pid);
                }
                return unsupported(reason, both(ids));
            }
        }
        // Absent: read as x86_64, which is a legacy assumption and not a
        // verified architecture. Recorded here, where the assumption is
        // applied, so the snapshot can say the reading rested on it.
        None => ids.note_assumption(),
    }
    let Some(nr) = u64_field(sys, "syscall") else {
        return unsupported("SYSCALL record has no syscall number", both(ids));
    };
    match field(sys, "success") {
        Some("yes") => {}
        // A connect still in progress audits as success=no while the
        // connection proceeds. Measured over 290 connects: success=no exit=-2
        // (ENOENT) 146, genuinely failed; success=yes exit=0 136, mapped;
        // success=no exit=-115 (EINPROGRESS) 8, real connections.
        Some("no")
            if nr == SYS_CONNECT
                && field(sys, "exit").and_then(|e| e.parse::<i64>().ok()) == Some(EINPROGRESS) => {}
        // Any other failed syscall caused no influence: nothing was lost.
        Some("no") => return gap(format!("syscall {nr} failed (success=no)")),
        _ => return unsupported("SYSCALL record has no success field", both(ids)),
    }
    let Some(pid) = pid else {
        return unsupported(format!("syscall {nr} has no pid"), Vec::new());
    };

    let target = named_target(g, sys, nr, pid, ids);
    match nr {
        SYS_EXECVE | SYS_EXECVEAT => {
            let Some(Target { record, name }) = target else {
                return unsupported(
                    format!("exec syscall {nr} has no NORMAL PATH record"),
                    lost(ids, pid, Severed::Inbound),
                );
            };
            let Some(name) = name else {
                return unsupported(
                    format!("exec syscall {nr} PATH has no name"),
                    lost(ids, pid, Severed::Inbound),
                );
            };
            let file = file_ref(ids, record, &name);
            let mut proc = process_ref(ids, pid);
            // exe_path is populated ONLY here: a process legitimately changes
            // exe at each exec (21.5% of real pids show more than one), so
            // setting it elsewhere would make attr_conflicts fire on ordinary
            // fork-then-exec.
            proc.attrs.exe_path = Some(field(sys, "exe").map_or(name, str::to_string));
            Mapped::Events(vec![ev(EdgeKind::Exec, file, proc)])
        }
        SYS_CLONE | SYS_FORK | SYS_VFORK | SYS_CLONE3 => {
            let child = field(sys, "exit")
                .and_then(|e| e.parse::<i64>().ok())
                .filter(|c| *c > 0)
                .and_then(|c| u32::try_from(c).ok());
            let Some(child) = child else {
                return unsupported(
                    format!("spawn syscall {nr} has no child pid in exit"),
                    lost(ids, pid, Severed::Outbound),
                );
            };
            ids.note_spawn(child);
            let parent = process_ref(ids, pid);
            let mut kid = process_ref(ids, child);
            kid.attrs.ppid = Some(pid);
            Mapped::Events(vec![ev(EdgeKind::Spawn, parent, kid)])
        }
        SYS_SETUID | SYS_SETREUID | SYS_SETRESUID => {
            // `setuid(uid)` has the effective uid as its only argument.
            // `setreuid(ruid, euid)` and `setresuid(ruid, euid, suid)` keep
            // it in `a1`: `a0` is the REAL uid, which does not govern
            // privilege, so reading it would name the wrong identity on
            // exactly the calls that drop privilege asymmetrically.
            let reg = if nr == SYS_SETUID { "a0" } else { "a1" };
            let Some(raw) = hex_field(sys, reg) else {
                return unsupported(
                    format!("privilege transition syscall {nr} has no {reg}"),
                    lost(ids, pid, Severed::Inbound),
                );
            };
            let Ok(uid) = u32::try_from(raw) else {
                return unsupported(
                    format!("privilege transition syscall {nr} has a {reg} outside u32"),
                    lost(ids, pid, Severed::Inbound),
                );
            };
            if uid == ID_UNCHANGED {
                // Nothing was lost: the call succeeded and deliberately left
                // this id alone, so there is no transition to record.
                return gap(format!(
                    "syscall {nr} left the effective uid unchanged ({reg} = -1)"
                ));
            }
            let mut user = EntityRef::new(Identities::user(uid), NodeKind::User);
            user.attrs.uid = Some(uid);
            // Deliberately nothing on the process: changing uid is what this
            // call IS, and writing it as a process attribute would make every
            // privilege drop collide with the uid the process had before.
            // `exe_path` carries the same lesson at exec.
            let proc = process_ref(ids, pid);
            Mapped::Events(vec![ev(EdgeKind::RunsAs, user, proc)])
        }
        SYS_SETGID | SYS_SETREGID | SYS_SETRESGID => {
            // The effective gid is the identity the process acts under, the
            // same choice the uid arm above makes and for the same reason.
            let reg = if nr == SYS_SETGID { "a0" } else { "a1" };
            let Some(raw) = hex_field(sys, reg) else {
                return unsupported(
                    format!("privilege transition syscall {nr} has no {reg}"),
                    lost(ids, pid, Severed::Inbound),
                );
            };
            let Ok(gid) = u32::try_from(raw) else {
                return unsupported(
                    format!("privilege transition syscall {nr} has a {reg} outside u32"),
                    lost(ids, pid, Severed::Inbound),
                );
            };
            if gid == ID_UNCHANGED {
                // Nothing was lost: the call succeeded and deliberately left
                // this id alone, so there is no transition to record.
                return gap(format!(
                    "syscall {nr} left the effective gid unchanged ({reg} = -1)"
                ));
            }
            let mut group = EntityRef::new(Identities::group(gid), NodeKind::Group);
            group.attrs.gid = Some(gid);
            // Deliberately nothing on the process, for the reason the uid arm
            // gives above: changing the id is what the call IS, and writing
            // it as a process attribute would make every privilege drop
            // collide with the id the process held before.
            let proc = process_ref(ids, pid);
            Mapped::Events(vec![ev(EdgeKind::RunsAsGroup, group, proc)])
        }
        SYS_OPEN | SYS_OPENAT => map_open(target, sys, nr, pid, ids, &ev),
        SYS_UNLINK => map_delete(g, sys, nr, None, pid, ids, &ev),
        SYS_UNLINKAT => map_delete(g, sys, nr, Some("a0"), pid, ids, &ev),
        SYS_RMDIR => gap("deletion of a directory"),
        SYS_RENAME | SYS_RENAMEAT | SYS_RENAMEAT2 => map_rename(g, sys, nr, pid, ids, &ev),
        SYS_LINK => map_link(g, sys, nr, None, pid, ids, &ev),
        // `linkat(olddirfd, oldpath, newdirfd, newpath, flags)`: the name it
        // makes is resolved against a2 and the one it copies against a0.
        SYS_LINKAT => map_link(g, sys, nr, Some("a2"), pid, ids, &ev),
        SYS_CHMOD | SYS_FCHMOD | SYS_CHOWN | SYS_FCHOWN | SYS_LCHOWN | SYS_UTIME | SYS_UTIMES => {
            map_attrs(g, sys, nr, None, pid, ids, &ev)
        }
        SYS_FCHMODAT | SYS_FCHOWNAT | SYS_FUTIMESAT | SYS_UTIMENSAT => {
            map_attrs(g, sys, nr, Some("a0"), pid, ids, &ev)
        }
        SYS_KILL | SYS_TKILL | SYS_TGKILL => map_signal(sys, nr, pid, ids, &ev),
        SYS_CONNECT => {
            let Some(saddr) = g.first("SOCKADDR").and_then(|s| field(s, "saddr")) else {
                return unsupported(
                    "connect has no SOCKADDR record",
                    lost(ids, pid, Severed::Outbound),
                );
            };
            // A connect happened in every arm below. Anything that is not an
            // endpoint is therefore a lost edge on the caller, never a gap: a
            // unix-socket connect is a real IPC flow the model has no node
            // kind for (195 of 290 measured connects), and a gap would tell a
            // reader nothing was lost.
            let (addr, port) = match decode_saddr(saddr) {
                Ok(Sock::Inet(a, p)) => (a, p),
                Ok(Sock::Unix(name)) => {
                    let (id, shown) = match name {
                        UnixName::Pathname(p) => (Identities::unix_socket(&p), display_bytes(&p)),
                        // Prefixed for DISPLAY, so a reader and a selector can both
                        // tell an abstract socket from a pathname one that spells the
                        // same bytes. The identity already separates them; this
                        // separates what a human sees.
                        UnixName::Abstract(n) => (
                            Identities::unix_abstract(&n),
                            format!("abstract:{}", display_bytes(&n)),
                        ),
                        // Nothing to name, so nothing to point at. Issuing
                        // one identity for every unnamed socket would merge
                        // them into a single node: a false join, which is
                        // worse than the drop it would replace.
                        UnixName::Unnamed => {
                            return unsupported(
                                "connect to a unix sockaddr that named nothing".to_string(),
                                lost(ids, pid, Severed::Outbound),
                            )
                        }
                    };
                    let mut sock = EntityRef::new(id, NodeKind::UnixSocket);
                    sock.attrs.path = Some(shown);
                    let proc = process_ref(ids, pid);
                    return Mapped::Events(vec![ev(EdgeKind::ConnectUnix, proc, sock)]);
                }
                Ok(Sock::Other(f)) => {
                    return unsupported(
                        format!("connect to sockaddr family {f} has no endpoint kind"),
                        lost(ids, pid, Severed::Outbound),
                    )
                }
                Err(why) => {
                    return unsupported(
                        format!("connect with a malformed saddr: {why}"),
                        lost(ids, pid, Severed::Outbound),
                    )
                }
            };
            let mut ep =
                EntityRef::new(Identities::endpoint(&addr, port), NodeKind::NetworkEndpoint);
            ep.attrs.remote_addr = Some(addr);
            ep.attrs.remote_port = Some(port);
            let proc = process_ref(ids, pid);
            Mapped::Events(vec![ev(EdgeKind::Connect, proc, ep)])
        }
        _ => unsupported(
            format!("unmapped syscall {nr}"),
            lost(ids, pid, Severed::Outbound),
        ),
    }
}

fn map_open(
    target: Option<Target>,
    sys: &str,
    nr: u64,
    pid: u32,
    ids: &mut Identities,
    ev: &dyn Fn(EdgeKind, EntityRef, EntityRef) -> Event,
) -> Mapped {
    // openat(dirfd, path, flags, mode) keeps its flags in a2, but
    // open(path, flags, mode) keeps them in a1 and a2 is the creation mode:
    // reading a2 there would take mode 0666 for O_RDWR and invent a Write.
    let reg = if nr == SYS_OPEN { "a1" } else { "a2" };
    let Some(flags) = hex_field(sys, reg) else {
        return unsupported(
            format!("open syscall {nr} has no {reg} flags"),
            lost(ids, pid, Severed::Both),
        );
    };
    if flags & O_TMPFILE == O_TMPFILE {
        // An anonymous file: created and written, but with no path no File
        // node can be built. Not a directory, so not a gap.
        return unsupported(
            format!("open syscall {nr} with O_TMPFILE has no nameable file"),
            lost(ids, pid, Severed::Outbound),
        );
    }
    if flags & O_DIRECTORY != 0 {
        return gap("open of a directory");
    }
    if flags & O_ACCMODE == O_ACCMODE {
        return unsupported(
            format!("open syscall {nr} has invalid access mode 3"),
            lost(ids, pid, Severed::Both),
        );
    }
    // Every edge derived here is access INTENT, not observed I/O: read and
    // write cannot be audited by path, and auditing them unconditionally is
    // unusable (read occurred zero times in the measured capture). A Read edge
    // is not evidence that bytes moved. Given that, an O_RDWR open (179
    // measured, against 836 O_WRONLY and 23,309 O_RDONLY) declares both
    // directions, and emitting only one half would be arbitrary.
    let acc = flags & O_ACCMODE;
    let write = acc != 0;
    let Some(Target { record, name }) = target else {
        let side = if write {
            Severed::Outbound
        } else {
            Severed::Inbound
        };
        return unsupported(
            format!("open syscall {nr} has no NORMAL or CREATE PATH record"),
            lost(ids, pid, side),
        );
    };
    // Create only when the PATH record says the file was created. O_CREAT on
    // an existing file is nametype=NORMAL and creates nothing: of 411 measured
    // O_CREAT opens only 295 had a CREATE record, so gating on the flag alone
    // would invent 116 false Create edges. 295 is also the graph's own Create
    // edge count on that capture, which is the check. (Measured on
    // serial-MERGED groups the ratio reads 308 and 103, a basis this adapter
    // does not use -- see C.1. And the 321 CREATE PATH records seen across ALL
    // syscalls answer a different question and are not this ratio either.)
    let created = flags & O_CREAT != 0 && field(record, "nametype") == Some("CREATE");
    if created {
        ids.note_created(field(record, "dev"), u64_field(record, "inode"));
    }
    let Some(name) = name else {
        return unsupported(
            format!("open syscall {nr} PATH has no name"),
            lost(ids, pid, Severed::Both),
        );
    };
    // Resolved once: Create and Write share one file, and resolving twice
    // would double-count the path-only fallback.
    let file = file_ref(ids, record, &name);
    let proc = process_ref(ids, pid);
    let mut out = Vec::new();
    if created {
        out.push(ev(EdgeKind::Create, proc.clone(), file.clone()));
    }
    // Read requires !created for every access mode: a file this open created
    // has no prior content, so an edge saying it influenced the process would
    // invent a flow. O_RDONLY and O_RDWR are the access modes that read.
    if (acc == 0 || acc == 2) && !created {
        out.push(ev(EdgeKind::Read, file.clone(), proc.clone()));
    }
    if write {
        out.push(ev(EdgeKind::Write, proc, file));
    }
    Mapped::Events(out)
}

fn map_user(
    rest: &str,
    ids: &mut Identities,
    ev: &dyn Fn(EdgeKind, EntityRef, EntityRef) -> Event,
) -> Mapped {
    let Some(pid) = u64_field(rest, "pid").and_then(|p| u32::try_from(p).ok()) else {
        return unsupported("USER record has no pid", Vec::new());
    };
    let Some(auid) = u64_field(rest, "auid").and_then(|a| u32::try_from(a).ok()) else {
        // The process is the destination of the RunsAs edge that was lost.
        return unsupported("USER record has no auid", lost(ids, pid, Severed::Inbound));
    };
    if auid == AUID_UNSET {
        return gap("auid unset: no login user to attribute");
    }
    // The outcome sits inside the single-quoted msg, which `field` skips, so
    // it is read by a second lookup on the msg text. Where it says anything
    // but success there was no session, so no edge was lost: a gap. Where it
    // says nothing the record does not say, and inventing a refusal would be
    // as wrong as inventing a session.
    if let Some(res) = field(rest, "msg").and_then(|m| field(m, "res")) {
        if res != "success" {
            return gap(format!("USER record refused: res={}", bounded(res)));
        }
    }
    let mut user = EntityRef::new(Identities::user(auid), NodeKind::User);
    user.attrs.uid = Some(auid);
    let proc = process_ref(ids, pid);
    Mapped::Events(vec![ev(EdgeKind::RunsAs, user, proc)])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::{Grouper, Push};
    use aetia_model::{EdgeKind, NodeKind};

    fn group(lines: &[&str]) -> crate::group::Group {
        let mut g = Grouper::new();
        for l in lines {
            if let Push::Completed(done) = g.push(l) {
                return done;
            }
        }
        g.finish().pop().expect("one group")
    }

    fn events(lines: &[&str]) -> Vec<Event> {
        let mut ids = Identities::new();
        match map_group(&group(lines), &mut ids) {
            Mapped::Events(e) => e,
            Mapped::Gap { reason } => panic!("unexpected gap: {reason}"),
            Mapped::Unsupported { reason, .. } | Mapped::Partly { reason, .. } => {
                panic!("unexpected unsupported: {reason}")
            }
        }
    }

    fn drop_reason(lines: &[&str]) -> String {
        let mut ids = Identities::new();
        match map_group(&group(lines), &mut ids) {
            Mapped::Events(e) => panic!("expected a drop, got {} events", e.len()),
            Mapped::Gap { reason }
            | Mapped::Unsupported { reason, .. }
            | Mapped::Partly { reason, .. } => reason,
        }
    }

    fn is_gap(lines: &[&str]) -> bool {
        let mut ids = Identities::new();
        matches!(map_group(&group(lines), &mut ids), Mapped::Gap { .. })
    }

    /// a2=0 is O_RDONLY: the file influenced the process.
    #[test]
    fn a_read_only_open_is_a_read_edge_from_file_to_process() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=0 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/etc/passwd\" inode=7 dev=08:01 nametype=NORMAL",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::Read);
        assert_eq!(e[0].src.kind, NodeKind::File);
        assert_eq!(e[0].dst.kind, NodeKind::Process);
        assert_eq!(e[0].ts.0, 5_000_000_000, "5.000 s, in nanoseconds");
    }

    /// a2=1 is O_WRONLY: the process influenced the file. The direction is the
    /// whole point - reversed, every provenance answer is backwards.
    #[test]
    fn a_write_open_is_a_write_edge_from_process_to_file() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=1 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/tmp/out\" inode=9 dev=08:01 nametype=NORMAL",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::Write);
        assert_eq!(e[0].src.kind, NodeKind::Process);
        assert_eq!(e[0].dst.kind, NodeKind::File);
    }

    /// 0xc1 is O_WRONLY|O_CREAT. 411 real opens carried O_CREAT.
    #[test]
    fn a_creating_open_yields_create_then_write() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=c1 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/tmp/new\" inode=9 dev=08:01 nametype=CREATE",
        ]);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].kind, EdgeKind::Create);
        assert_eq!(e[1].kind, EdgeKind::Write);
        assert_eq!(e[0].src.id, e[1].src.id, "same process both times");
        assert_eq!(e[0].dst.id, e[1].dst.id, "same file both times");
    }

    /// O_CREAT on a file that already existed is nametype=NORMAL: nothing was
    /// created, so a Create edge would be invented. Of 411 real O_CREAT opens
    /// only 308 had a CREATE record (321 CREATE records exist across all
    /// syscalls, which is a different count).
    #[test]
    fn o_creat_on_an_existing_file_is_only_a_write() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=c1 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/tmp/old\" inode=9 dev=08:01 nametype=NORMAL",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::Write);
    }

    /// O_RDWR (a2=2) declares both directions: Read then Write, same file.
    #[test]
    fn a_read_write_open_is_a_read_and_a_write() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=2 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/tmp/rw\" inode=9 dev=08:01 nametype=NORMAL",
        ]);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].kind, EdgeKind::Read);
        assert_eq!(e[0].src.kind, NodeKind::File);
        assert_eq!(e[1].kind, EdgeKind::Write);
        assert_eq!(e[1].dst.kind, NodeKind::File);
        assert_eq!(e[0].src.id, e[1].dst.id, "same file");
        assert_eq!(e[0].dst.id, e[1].src.id, "same process");
    }

    /// O_RDONLY|O_CREAT on an existing file reads it.
    #[test]
    fn o_creat_read_only_on_an_existing_file_is_a_read() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=40 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/tmp/old\" inode=9 dev=08:01 nametype=NORMAL",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::Read);
    }

    /// The file is resolved once: Create and Write must not each count a
    /// path-only fallback. The shared-id assertion above passes either way, so
    /// the counter is what pins this.
    #[test]
    fn a_creating_open_counts_a_path_only_file_once() {
        let mut ids = Identities::new();
        let g = group(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=c1 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/tmp/new\" nametype=CREATE",
        ]);
        let Mapped::Events(e) = map_group(&g, &mut ids) else {
            panic!("expected events");
        };
        assert_eq!(e.len(), 2);
        assert_eq!(ids.weakly_keyed_entities(), 1);
    }

    /// The file is new whether or not it can be shown.
    #[test]
    fn a_file_made_without_a_name_still_ends_the_one_that_had_its_inode() {
        let mut ids = Identities::new();
        let mut open = |a2, name, nametype| {
            let g = group(&[
                &format!("type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2={a2} pid=10 ppid=1"),
                &format!("type=PATH msg=audit(5.0:1): item=0 name={name} inode=9 dev=08:01 nametype={nametype}"),
            ]);
            match map_group(&g, &mut ids) {
                Mapped::Events(e) => Some(e[0].src.id),
                _ => None,
            }
        };
        let before = open("0", "\"/tmp/a\"", "NORMAL").expect("read");
        assert_eq!(open("c1", "(null)", "CREATE"), None);
        let after = open("0", "\"/tmp/b\"", "NORMAL").expect("read");
        assert_ne!(before, after);
    }

    /// 2,655 real opens had O_DIRECTORY. A directory is not a File node here,
    /// and inventing one would populate the graph with entities the model has
    /// no kind for.
    #[test]
    fn a_directory_open_is_a_gap_not_a_file() {
        let lines = [
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=90800 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/etc\" inode=1 dev=08:01 nametype=NORMAL",
        ];
        assert!(is_gap(&lines));
        assert!(drop_reason(&lines).contains("directory"));
    }

    /// nametype=PARENT names the containing directory, and 424 real records
    /// were PARENT. Taking it as the target invents a file node for a directory.
    #[test]
    fn a_parent_path_record_is_not_the_target() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=c1 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/tmp\" inode=1 dev=08:01 nametype=PARENT",
            "type=PATH msg=audit(5.0:1): item=1 name=\"/tmp/new\" inode=9 dev=08:01 nametype=CREATE",
        ]);
        assert_eq!(e.len(), 2, "Create and Write for the CREATE record only");
        for ev in &e {
            assert_eq!(ev.dst.attrs.path.as_deref(), Some("/tmp/new"));
        }
    }

    /// A group whose only PATH record is PARENT has no target at all.
    #[test]
    fn a_group_with_only_a_parent_path_has_no_target() {
        let mut ids = Identities::new();
        let g = group(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=0 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/tmp\" inode=1 dev=08:01 nametype=PARENT",
        ]);
        assert!(matches!(
            map_group(&g, &mut ids),
            Mapped::Unsupported { .. }
        ));
    }

    /// auditd writes names with special characters as unquoted hex; taking
    /// that literally would name a file that never existed.
    #[test]
    fn a_hex_encoded_name_is_decoded() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=0 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=2F746D702F6120622F63 inode=7 dev=08:01 nametype=NORMAL",
        ]);
        assert_eq!(e[0].src.attrs.path.as_deref(), Some("/tmp/a b/c"));
    }

    #[test]
    fn an_execve_is_an_exec_edge_from_the_binary_to_the_process() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=59 success=yes pid=10 ppid=1 exe=\"/usr/bin/ls\"",
            "type=EXECVE msg=audit(5.0:1): argc=1 a0=\"ls\"",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/usr/bin/ls\" inode=3 dev=08:01 nametype=NORMAL",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::Exec);
        assert_eq!(e[0].src.kind, NodeKind::File);
        assert_eq!(e[0].dst.kind, NodeKind::Process);
        assert_eq!(
            e[0].dst.attrs.exe_path.as_deref(),
            Some("/usr/bin/ls"),
            "exe_path is populated ONLY from execve groups"
        );
    }

    /// The other half of "only from execve": an open by a process that has an
    /// exe field must not carry it.
    #[test]
    fn exe_path_is_not_populated_outside_execve() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=0 pid=10 ppid=1 exe=\"/usr/bin/ls\"",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/etc/x\" inode=7 dev=08:01 nametype=NORMAL",
        ]);
        assert_eq!(e[0].dst.attrs.exe_path, None);
    }

    #[test]
    fn a_clone_is_a_spawn_edge_from_parent_to_child() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=56 success=yes exit=77 pid=10 ppid=1",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::Spawn);
        assert_eq!(e[0].src.attrs.pid, Some(10), "parent is the calling pid");
        assert_eq!(e[0].dst.attrs.pid, Some(77), "child is the return value");
        assert_eq!(e[0].dst.attrs.ppid, Some(10));
    }

    /// A pid spawned twice is reuse, and must become a new process.
    #[test]
    fn a_reused_child_pid_becomes_a_new_process() {
        let mut ids = Identities::new();
        let g =
            group(&["type=SYSCALL msg=audit(5.0:1): syscall=56 success=yes exit=77 pid=10 ppid=1"]);
        let first = match map_group(&g, &mut ids) {
            Mapped::Events(e) => e[0].dst.id,
            _ => panic!("expected events"),
        };
        let second = match map_group(&g, &mut ids) {
            Mapped::Events(e) => e[0].dst.id,
            _ => panic!("expected events"),
        };
        assert_ne!(first, second);
        assert_eq!(ids.pid_generations(), 1);
    }

    #[test]
    fn a_connect_is_a_connect_edge_to_an_endpoint() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=42 success=yes pid=10 ppid=1",
            "type=SOCKADDR msg=audit(5.0:1): saddr=02000050A0B0C0D00000000000000000",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::Connect);
        assert_eq!(e[0].dst.kind, NodeKind::NetworkEndpoint);
        assert_eq!(e[0].dst.attrs.remote_port, Some(80));
        assert_eq!(
            e[0].dst.attrs.remote_addr.as_deref(),
            Some("160.176.192.208")
        );
    }

    fn connect_drop(saddr: &str) -> String {
        let mut ids = Identities::new();
        let line = format!("type=SOCKADDR msg=audit(5.0:1): saddr={saddr}");
        let g = group(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=42 success=yes pid=10 ppid=1",
            &line,
        ]);
        match map_group(&g, &mut ids) {
            Mapped::Unsupported { reason, touched } => {
                assert_eq!(
                    touched,
                    vec![Attribution {
                        entity: ids.process(10),
                        severed: Severed::Outbound
                    }]
                );
                reason
            }
            Mapped::Gap { reason } => panic!("a connect is never a gap: {reason}"),
            Mapped::Events(_) | Mapped::Partly { .. } => panic!("expected a drop"),
        }
    }

    /// A pathname socket: family 1, then "/tmp/x" and its NUL terminator.
    /// 195 of the 290 measured connects were AF_UNIX, which is why this edge
    /// exists at all.
    #[test]
    fn a_pathname_unix_connect_is_a_connect_unix_edge() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=42 success=yes pid=10 ppid=1",
            "type=SOCKADDR msg=audit(5.0:1): saddr=01002F746D702F7800",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::ConnectUnix);
        assert_eq!(e[0].dst.kind, NodeKind::UnixSocket);
        assert_eq!(e[0].dst.attrs.path.as_deref(), Some("/tmp/x"));
        assert_eq!(e[0].dst.id, Identities::unix_socket(b"/tmp/x"));
        // The socket is the DESTINATION. Everything that keeps a hub socket
        // from joining unrelated processes rests on this.
        assert_eq!(e[0].src.kind, NodeKind::Process);
    }

    /// An abstract socket is named after a LEADING NUL and is not a
    /// filesystem path, so it keys in its own domain. Were it keyed as a
    /// path, an abstract socket spelling "/tmp/x" would silently become the
    /// same entity as the pathname socket above.
    #[test]
    fn an_abstract_unix_connect_keys_in_its_own_domain() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=42 success=yes pid=10 ppid=1",
            "type=SOCKADDR msg=audit(5.0:1): saddr=0100002F746D702F78",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::ConnectUnix);
        assert_eq!(e[0].dst.id, Identities::unix_abstract(b"/tmp/x"));
        assert_ne!(e[0].dst.id, Identities::unix_socket(b"/tmp/x"));
        // The DISPLAY must say so too. Separate hash domains keep the two
        // apart as entities, but a reader seeing `UnixSocket /tmp/x` cannot
        // tell which one it is, and neither can a selector: without the
        // prefix, `why /tmp/x` is ambiguous between a real path and an
        // abstract name that spells one.
        assert_eq!(
            e[0].dst.attrs.path.as_deref(),
            Some("abstract:/tmp/x"),
            "an abstract socket must be labelled as one"
        );
    }

    /// A name auditd wrote as hex need not be text. Lossy decoding gave every
    /// such name the same U+FFFD, so two files the kernel keeps apart read as
    /// one path and a lookup for either answered with both.
    #[test]
    fn a_file_name_that_is_not_utf8_keeps_distinct_names_distinct() {
        let of = |hex: &str| {
            let e = events(&[
                "type=SYSCALL msg=audit(5.0:1): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7f01 a2=241 items=1 ppid=1 pid=10 comm=\"app\"",
                &format!("type=PATH msg=audit(5.0:1): item=0 name={hex} inode=9001 dev=08:01 nametype=CREATE"),
            ]);
            e[0].dst.attrs.path.clone().expect("a path")
        };
        let (a, b) = (of("2F746D702FFE"), of("2F746D702FFF"));
        assert_eq!(a, "/tmp/\\xfe");
        assert_eq!(b, "/tmp/\\xff");
        assert_ne!(a, b, "two names the kernel keeps apart must stay apart");
    }

    /// An abstract name is arbitrary bytes. Identity is taken over them, and
    /// the displayed `path` is an escaped rendering rather than a lossy
    /// decode -- a control byte here reaches the GraphML writer, which has
    /// already shipped one defect of exactly that shape.
    #[test]
    fn an_abstract_name_that_is_not_utf8_keeps_its_identity() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=42 success=yes pid=10 ppid=1",
            "type=SOCKADDR msg=audit(5.0:1): saddr=010000FF01",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].dst.id, Identities::unix_abstract(&[0xff, 0x01]));
        let shown = e[0].dst.attrs.path.as_deref().expect("a displayed name");
        assert!(
            shown.is_char_boundary(shown.len()) && !shown.contains('\u{fffd}'),
            "the display must be escaped, not lossy: {shown:?}"
        );
    }

    /// An autobound or unnamed socket has NOTHING to name. Issuing an
    /// identity anyway would merge every unnamed socket in a trace into one
    /// node, which is a false join -- worse than the drop it replaced.
    #[test]
    fn an_unnamed_unix_sockaddr_is_still_unsupported() {
        for unnamed in ["0100", "01000000"] {
            let r = connect_drop(unnamed);
            assert!(r.contains("named nothing"), "{unnamed}: {r}");
            // Recognised and unrepresentable, not ignored. The gid
            // transition carried this assertion until it became a
            // `RunsAsGroup` edge; an AF_UNIX connect carried it next, until
            // this commit gave it a node; and an unnamed sockaddr is now the
            // clearest case of the distinction. The invariant has outlived
            // two of its bearers, so it moves rather than being deleted with
            // whichever test held it.
            assert!(
                !r.contains("unmapped"),
                "a unix connect is recognised, not unmapped: {r}"
            );
        }
    }

    #[test]
    fn an_unrecognised_family_is_unsupported_and_attributed_outbound() {
        let r = connect_drop("00000000");
        assert!(r.contains("family 0"), "{r}");
    }

    #[test]
    fn a_malformed_saddr_is_damage_and_attributed_outbound() {
        for bad in ["0200\u{e9}050A0B0C0D0", "020", "zz00", "02", "0200005"] {
            let r = connect_drop(bad);
            assert!(r.contains("malformed"), "{bad}: {r}");
        }
        let r = connect_drop("0200");
        assert!(r.contains("truncated"), "{r}");
    }

    /// sockaddr_in6: family, port, flowinfo, 16 address bytes, scope id.
    #[test]
    fn an_inet6_connect_is_a_connect_edge_with_an_uncompressed_address() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=42 success=yes pid=10 ppid=1",
            "type=SOCKADDR msg=audit(5.0:1): saddr=0A0001BB0000000020010DB8000000000000000000000001",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::Connect);
        assert_eq!(e[0].dst.attrs.remote_port, Some(443));
        assert_eq!(
            e[0].dst.attrs.remote_addr.as_deref(),
            Some("2001:0db8:0000:0000:0000:0000:0000:0001")
        );
    }

    /// The syscall numbers in this adapter are x86_64's, so a record that
    /// names x86_64 is the only one they can be read against. `c000003e` is
    /// `AUDIT_ARCH_X86_64`, and 59 there is `execve`.
    #[test]
    fn an_x86_64_record_is_mapped_against_the_x86_64_table() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): arch=c000003e syscall=59 success=yes pid=10 ppid=1 exe=\"/bin/sh\"",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/bin/sh\" inode=3 dev=08:01 nametype=NORMAL",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::Exec);
    }

    /// The danger this guard exists for: on aarch64, 56 is `openat`, not
    /// `clone`. Mapped against the x86_64 table it would become a `Spawn`
    /// with a child pid read out of `exit` -- a confidently wrong edge, which
    /// is worse than no edge. The reason has to NAME the architecture, not
    /// merely say the group was refused, because the whole point is telling
    /// an operator which table their log needs.
    #[test]
    fn a_non_x86_64_record_is_refused_and_the_reason_names_the_architecture() {
        for (hex, name) in [
            ("c00000b7", "aarch64"),
            ("40000003", "i386"),
            ("40000028", "arm"),
        ] {
            let line = format!(
                "type=SYSCALL msg=audit(5.0:1): arch={hex} syscall=56 success=yes exit=201 pid=10 ppid=1"
            );
            let r = drop_reason(&[&line]);
            assert!(r.contains(name), "{hex}: the reason must name it: {r}");
            assert!(r.contains(hex), "{hex}: the raw value must appear: {r}");
        }
    }

    /// A value present but not one this adapter knows is still not x86_64, so
    /// it is refused with the value echoed. Assuming x86_64 here is the exact
    /// mistake the guard removes: the field says the log is from somewhere
    /// this table does not describe.
    #[test]
    fn a_malformed_or_unknown_architecture_is_refused_rather_than_assumed() {
        for bad in ["zz", "", "c000003", "ffffffffffffffffff", "0"] {
            let line = format!(
                "type=SYSCALL msg=audit(5.0:1): arch={bad} syscall=59 success=yes pid=10 ppid=1"
            );
            let r = drop_reason(&[&line]);
            assert!(
                r.contains("architecture"),
                "arch={bad:?} must be refused as an architecture: {r}"
            );
        }
    }

    /// Compatibility, deliberately kept: auditd always writes `arch=`, but a
    /// record without it is read against the x86_64 table as it always has
    /// been. That is a LEGACY ASSUMPTION and not a verified architecture,
    /// which `limitations.md` states. Refusing it instead would reject older
    /// or incomplete logs that this adapter has read correctly until now.
    #[test]
    fn an_absent_architecture_keeps_the_legacy_x86_64_assumption() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=59 success=yes pid=10 ppid=1 exe=\"/bin/sh\"",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/bin/sh\" inode=3 dev=08:01 nametype=NORMAL",
        ]);
        assert_eq!(e.len(), 1, "an absent arch still maps");
        assert_eq!(e[0].kind, EdgeKind::Exec);
    }

    /// The gap the architecture guard left open: a record with no `arch=` is
    /// read as x86_64, and the snapshot must be able to say the reading rested
    /// on that.
    #[test]
    fn a_record_with_no_arch_counts_as_one_assumed_record() {
        let mut ids = Identities::new();
        let g = group(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=59 success=yes pid=10 ppid=1 exe=\"/bin/sh\"",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/bin/sh\" inode=3 dev=08:01 nametype=NORMAL",
        ]);
        assert!(matches!(map_group(&g, &mut ids), Mapped::Events(_)));
        assert_eq!(ids.assumed_records(), 1);
    }

    /// An architecture that is STATED is never assumed, whichever it is: the
    /// x86_64 record is read on evidence, and the aarch64 one is refused
    /// rather than interpreted.
    #[test]
    fn a_stated_architecture_is_never_an_assumption() {
        let mut ids = Identities::new();
        for arch in ["c000003e", "c00000b7"] {
            let line = format!(
                "type=SYSCALL msg=audit(5.0:1): arch={arch} syscall=59 success=yes pid=10 ppid=1"
            );
            let _ = map_group(&group(&[&line]), &mut ids);
        }
        assert_eq!(ids.assumed_records(), 0);
    }

    /// The assumption is counted where it is applied, so a group the mapping
    /// later refuses still counts: being unable to use a record does not mean
    /// it was not read under the assumption.
    #[test]
    fn a_refused_group_still_counts_the_assumption_it_was_read_under() {
        let mut ids = Identities::new();
        let g = group(&["type=SYSCALL msg=audit(5.0:1): syscall=44 success=yes pid=10 ppid=1"]);
        assert!(matches!(
            map_group(&g, &mut ids),
            Mapped::Unsupported { .. }
        ));
        assert_eq!(ids.assumed_records(), 1);
    }

    /// The check runs BEFORE the syscall number is read, so a foreign number
    /// never reaches the x86_64 dispatch at all. Pinned by a group whose
    /// syscall number is absent as well: were the order reversed, the reason
    /// would complain about the missing number instead of the architecture.
    #[test]
    fn the_architecture_is_checked_before_the_syscall_number() {
        let r = drop_reason(&[
            "type=SYSCALL msg=audit(5.0:1): arch=c00000b7 success=yes pid=10 ppid=1",
        ]);
        assert!(r.contains("aarch64"), "arch first, number second: {r}");
    }

    /// Both absent at once: the assumption is applied for the missing `arch=`
    /// and the group is then refused for the missing number. The arch-first
    /// test cannot show this, because it STATES a foreign arch; this one
    /// pins that an assumption counted on a record the mapping never used
    /// still stands, and that the refusal names the number rather than the
    /// architecture.
    #[test]
    fn a_group_with_neither_architecture_nor_syscall_number_counts_the_assumption() {
        let mut ids = Identities::new();
        let g = group(&["type=SYSCALL msg=audit(5.0:1): success=yes pid=10 ppid=1"]);
        assert!(matches!(
            map_group(&g, &mut ids),
            Mapped::Unsupported { .. }
        ));
        assert_eq!(ids.assumed_records(), 1, "read under the x86_64 assumption");
        let r = drop_reason(&["type=SYSCALL msg=audit(5.0:1): success=yes pid=10 ppid=1"]);
        assert!(
            !r.contains("aarch64"),
            "no architecture was stated to complain about: {r}"
        );
    }

    /// A successful `setuid` changes the identity the process acts under, so
    /// it is a `RunsAs` from the new user to the process -- the same edge a
    /// login produces, because it is the same relationship. `a0` is the uid,
    /// written as hex with no prefix like every syscall argument.
    #[test]
    fn a_setuid_is_a_runs_as_edge_to_the_new_effective_user() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=105 success=yes a0=3e8 pid=10 ppid=1",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::RunsAs);
        assert_eq!(e[0].src.kind, NodeKind::User);
        assert_eq!(e[0].src.attrs.uid, Some(1000));
        assert_eq!(e[0].dst.kind, NodeKind::Process);
        assert_eq!(e[0].dst.attrs.pid, Some(10));
    }

    /// `setresuid(ruid, euid, suid)` can change three ids at once and only the
    /// effective one governs privilege, so `a1` is the identity and `a0` is
    /// not. Pinned with a real uid in `a0` that must NOT be chosen: a test
    /// where the two agree would pass against an implementation reading
    /// either.
    #[test]
    fn setresuid_takes_its_identity_from_the_effective_uid_not_the_real_one() {
        for line in [
            "type=SYSCALL msg=audit(5.0:1): syscall=117 success=yes a0=7b a1=3e8 a2=0 pid=10 ppid=1",
            "type=SYSCALL msg=audit(5.0:1): syscall=113 success=yes a0=7b a1=3e8 pid=10 ppid=1",
        ] {
            let e = events(&[line]);
            assert_eq!(e.len(), 1, "{line}");
            assert_eq!(e[0].src.attrs.uid, Some(1000), "{line}: euid, not ruid");
        }
    }

    /// `-1` in a `setre*`/`setres*` argument means "leave this id alone", and
    /// it reaches the log as `ffffffff`. That is `u32::MAX`, the same number
    /// the snapshot uses for an absent attribute and the same one an unset
    /// login uid carries. A call that left the effective uid alone changed
    /// nothing about the identity the process runs under, so nothing was
    /// lost: a gap, not damage.
    #[test]
    fn an_unchanged_effective_uid_is_a_gap_and_not_a_lost_edge() {
        let lines =
            ["type=SYSCALL msg=audit(5.0:1): syscall=117 success=yes a0=0 a1=ffffffff a2=0 pid=10 ppid=1"];
        assert!(is_gap(&lines), "{}", drop_reason(&lines));
        assert!(
            drop_reason(&lines).contains("effective uid"),
            "the reason says which id was unchanged: {}",
            drop_reason(&lines)
        );
    }

    /// The transition is the edge, never an attribute on the process. A
    /// process that changes uid is exactly what `attr_conflicts` is there to
    /// catch, and writing the uid here would make every privilege drop look
    /// like a damaged input -- the lesson `exe_path` already carries.
    #[test]
    fn a_privilege_transition_leaves_the_process_uid_attribute_unset() {
        let e =
            events(&["type=SYSCALL msg=audit(5.0:1): syscall=105 success=yes a0=0 pid=10 ppid=1"]);
        assert_eq!(e[0].dst.attrs.uid, None, "the edge carries the change");
    }

    /// The gid twin of the setuid test. A successful `setgid` changes the
    /// identity the process acts under, so it is an edge, not damage.
    #[test]
    fn a_setgid_is_a_runs_as_group_edge_to_the_new_effective_group() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=106 success=yes a0=3e8 pid=10 ppid=1",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::RunsAsGroup);
        assert_eq!(e[0].src.kind, NodeKind::Group);
        assert_eq!(e[0].src.attrs.gid, Some(1000));
        assert_eq!(e[0].src.attrs.uid, None);
        assert_eq!(e[0].dst.kind, NodeKind::Process);
        assert_eq!(e[0].dst.attrs.pid, Some(10));
        assert_eq!(e[0].dst.attrs.gid, None, "the edge carries the change");
    }

    /// `setregid` and `setresgid` can change several ids at once and only the
    /// effective one is the identity the process acts under. A real gid in
    /// `a0` that must NOT be chosen, so the test fails against an
    /// implementation reading either register.
    #[test]
    fn setresgid_takes_its_identity_from_the_effective_gid_not_the_real_one() {
        for line in [
            "type=SYSCALL msg=audit(5.0:1): syscall=119 success=yes a0=7b a1=3e8 a2=0 pid=10 ppid=1",
            "type=SYSCALL msg=audit(5.0:1): syscall=114 success=yes a0=7b a1=3e8 pid=10 ppid=1",
        ] {
            let e = events(&[line]);
            assert_eq!(e.len(), 1, "{line}");
            assert_eq!(e[0].kind, EdgeKind::RunsAsGroup, "{line}");
            assert_eq!(e[0].src.attrs.gid, Some(1000), "{line}: egid, not rgid");
        }
    }

    /// -1 means "leave this id alone", so nothing was lost and there is no
    /// transition to record.
    #[test]
    fn a_setregid_that_leaves_the_effective_gid_alone_is_a_gap_not_an_edge() {
        let lines =
            ["type=SYSCALL msg=audit(5.0:1): syscall=114 success=yes a0=7b a1=ffffffff pid=10 ppid=1"];
        assert!(is_gap(&lines), "{}", drop_reason(&lines));
        assert!(
            drop_reason(&lines).contains("effective gid"),
            "the reason says which id was unchanged: {}",
            drop_reason(&lines)
        );
    }

    /// The domain tag is the only thing keeping these apart. Without this
    /// test a refactor could collapse them and nothing else would fail.
    #[test]
    fn a_gid_and_a_uid_of_the_same_number_are_different_entities() {
        assert_ne!(Identities::group(1000), Identities::user(1000));
    }

    /// A uid names an account, so the user a transition reaches and the user
    /// a login reaches are one node. Were they two, a process that logged in
    /// as 1000 and later set its euid to 1000 would show two unrelated
    /// identities for one account.
    #[test]
    fn a_transition_and_a_login_for_the_same_uid_are_one_user_node() {
        let t = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=105 success=yes a0=3e8 pid=10 ppid=1",
        ]);
        let l = events(&["type=USER_START msg=audit(5.0:1): pid=10 uid=0 auid=1000 res=success"]);
        assert_eq!(t[0].src.id, l[0].src.id, "one account, one node");
    }

    /// No argument means the record cannot say what the process became, and
    /// an edge INTO the process was lost, so the attribution is inbound --
    /// the same direction a lost `RunsAs` already takes.
    #[test]
    fn a_privilege_transition_with_no_argument_is_damage_attributed_inbound() {
        let mut ids = Identities::new();
        let g = group(&["type=SYSCALL msg=audit(5.0:1): syscall=105 success=yes pid=10 ppid=1"]);
        match map_group(&g, &mut ids) {
            Mapped::Unsupported { reason, touched } => {
                assert!(reason.contains("105"), "{reason}");
                assert_eq!(
                    touched,
                    vec![Attribution {
                        entity: ids.process(10),
                        severed: Severed::Inbound
                    }]
                );
            }
            Mapped::Events(e) => panic!("expected damage, got {} events", e.len()),
            Mapped::Partly { events, .. } => panic!("expected damage, got {} events", events.len()),
            Mapped::Gap { reason } => panic!("expected damage, got a gap: {reason}"),
        }
    }

    #[test]
    fn a_user_session_record_is_a_runs_as_edge() {
        let e = events(&["type=USER_START msg=audit(5.0:1): pid=10 uid=0 auid=1000 res=success"]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::RunsAs);
        assert_eq!(e[0].src.kind, NodeKind::User);
        assert_eq!(e[0].dst.kind, NodeKind::Process);
        assert_eq!(e[0].src.attrs.uid, Some(1000));
        assert_eq!(e[0].dst.attrs.pid, Some(10));
    }

    /// USER_* records carry a quoted msg='...' with its own pid= and auid=.
    /// The outer values must win.
    #[test]
    fn a_user_record_reads_outer_fields_not_the_quoted_message() {
        let e = events(&[
            "type=USER_START msg=audit(5.0:1): pid=10 uid=0 auid=1000 msg='op=PAM:session_open pid=99 auid=5 res=success'",
        ]);
        assert_eq!(e[0].src.attrs.uid, Some(1000));
        assert_eq!(e[0].dst.attrs.pid, Some(10));
    }

    #[test]
    fn an_unset_auid_is_a_gap() {
        let lines = ["type=USER_START msg=audit(5.0:1): pid=10 uid=0 auid=4294967295 res=success"];
        assert!(is_gap(&lines));
        assert!(drop_reason(&lines).contains("auid"));
    }

    /// 180 real syscalls failed. A failed syscall caused no influence, so
    /// dropping it loses no edge: a gap, not damage.
    #[test]
    fn a_failed_syscall_is_a_gap() {
        let lines = [
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=no exit=-2 a2=0 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/nope\" inode=1 dev=08:01 nametype=UNKNOWN",
        ];
        assert!(is_gap(&lines));
        assert!(drop_reason(&lines).contains("success=no"));
    }

    /// 464 real groups had no `SYSCALL` record and 397 of those carried no
    /// `USER_*` record either, so this is the commonest damage class on a real
    /// capture — and until this round it attributed nothing at all. Where no
    /// record in the group carries a pid there is genuinely nothing to name,
    /// and the empty attribution is honest.
    #[test]
    fn a_group_with_no_syscall_and_no_readable_pid_attributes_nothing() {
        let mut ids = Identities::new();
        let g = group(&["type=PROCTITLE msg=audit(5.0:1): proctitle=61"]);
        match map_group(&g, &mut ids) {
            Mapped::Unsupported { reason, touched } => {
                assert!(reason.contains("SYSCALL"), "{reason}");
                assert!(touched.is_empty(), "no entity is known");
            }
            _ => panic!("expected unsupported"),
        }
    }

    /// The other branch, and the one the `CRED_*` family reaches. A
    /// `CRED_REFR`/`CRED_DISP`/`CRED_ACQ` record carries a user-to-process
    /// association this adapter deliberately does not map (C.4, C.5), but it
    /// carries a readable `pid`, so the lost edge is attributed rather than
    /// dropped unattributed. A `RunsAs` has the process as its destination, so
    /// the severance is INBOUND.
    #[test]
    fn a_cred_record_attributes_its_process_inbound() {
        for rtype in ["CRED_REFR", "CRED_DISP", "CRED_ACQ"] {
            let line = format!("type={rtype} msg=audit(5.0:1): pid=10 uid=0 auid=1000 res=success");
            let reason = assert_pid10_lost(&[&line], Severed::Inbound);
            assert_eq!(reason, "group has no SYSCALL record", "{rtype}");
        }
    }

    /// The pid is taken from the FIRST record that has one, not only from the
    /// first record: a fragment whose leading line carries no pid still
    /// attributes.
    #[test]
    fn the_pid_comes_from_the_first_record_that_carries_one() {
        assert_pid10_lost(
            &[
                "type=CWD msg=audit(5.0:1): cwd=\"/tmp\"",
                "type=CRED_DISP msg=audit(5.0:1): pid=10 uid=0 auid=1000",
            ],
            Severed::Inbound,
        );
    }

    /// Runs one call that names its files, from `/w`.
    fn call(nr: u32, args: &str, paths: &[&str]) -> (Vec<Event>, String, usize) {
        let sys = format!("type=SYSCALL msg=audit(5.0:1): arch=c000003e syscall={nr} success=yes exit=0 {args} pid=10 ppid=1");
        let mut lines = vec![sys, "type=CWD msg=audit(5.0:1): cwd=\"/w\"".to_string()];
        lines.extend(
            paths
                .iter()
                .map(|p| format!("type=PATH msg=audit(5.0:1): {p}")),
        );
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        match map_group(&group(&lines), &mut Identities::new()) {
            Mapped::Events(e) => (e, String::new(), 0),
            Mapped::Partly {
                events,
                reason,
                touched,
            } => (events, reason, touched.len()),
            Mapped::Gap { reason } => (Vec::new(), reason, 0),
            Mapped::Unsupported { reason, touched } => (Vec::new(), reason, touched.len()),
        }
    }

    const OLD: &str = "name=\"old\" inode=8 dev=08:01 mode=0100644 nametype=DELETE";

    #[test]
    fn a_deletion_is_an_edge_from_the_process_to_the_file() {
        for (nr, args) in [(87, "a0=7f a2=200"), (263, "a0=ffffff9c a1=7f a2=0")] {
            let (e, _, _) = call(
                nr,
                args,
                &[
                    "name=\"/w\" inode=1 dev=08:01 mode=040755 nametype=PARENT",
                    OLD,
                ],
            );
            assert_eq!(e.len(), 1, "syscall {nr}");
            assert_eq!(e[0].kind, EdgeKind::Delete);
            assert_eq!(e[0].src.attrs.pid, Some(10));
            assert_eq!(e[0].dst.attrs.path.as_deref(), Some("/w/old"));
        }
    }

    /// The same three acts the CADETS adapter reads: a standard Linux audit
    /// ruleset watches the mode and owner calls as `perm_mod`, and every one
    /// of them was an unmapped syscall until this.
    #[test]
    fn a_change_of_mode_owner_or_times_is_an_edge_to_the_file() {
        let named = "name=\"f\" inode=8 dev=08:01 mode=0100644 nametype=NORMAL";
        for (nr, args) in [
            (90, "a0=7f a1=1a4"),              // chmod
            (92, "a0=7f a1=0 a2=0"),           // chown
            (94, "a0=7f a1=0 a2=0"),           // lchown
            (132, "a0=7f a1=0"),               // utime
            (235, "a0=7f a1=0"),               // utimes
            (268, "a0=ffffff9c a1=7f a2=1a4"), // fchmodat, against the cwd
            (260, "a0=ffffff9c a1=7f a2=0"),   // fchownat
            (280, "a0=ffffff9c a1=7f a2=0"),   // utimensat
        ] {
            let (e, reason, _) = call(nr, args, &[named]);
            assert_eq!(e.len(), 1, "syscall {nr}: {reason}");
            assert_eq!(e[0].kind, EdgeKind::ChangeAttributes, "syscall {nr}");
            assert_eq!(e[0].src.attrs.pid, Some(10), "syscall {nr}");
            assert_eq!(e[0].dst.attrs.path.as_deref(), Some("/w/f"), "syscall {nr}");
        }

        // A descriptor the kernel wrote no name for: an act the log places on
        // nothing, which is the calling process's outbound side.
        let (e, reason, touched) = call(91, "a0=3 a1=1a4", &[]);
        assert!(e.is_empty());
        assert_eq!(reason, "syscall 91 has no NORMAL PATH record");
        assert_eq!(touched, 1);
    }

    /// A hard link in auditd, the same act CDM reports as `EVENT_LINK`: the
    /// file goes on under both names, and the new one is keyed by the inode so
    /// it joins the file that was there.
    #[test]
    fn a_hard_link_is_an_edge_that_gives_the_file_another_name() {
        let had = "name=\"f\" inode=8 dev=08:01 mode=0100644 nametype=NORMAL";
        let made = "name=\"g\" inode=8 dev=08:01 mode=0100644 nametype=CREATE";
        for (nr, args) in [
            (86, "a0=7f a1=8f"),
            (265, "a0=ffffff9c a1=7f a2=ffffff9c a3=8f a4=0"),
        ] {
            let (e, reason, _) = call(nr, args, &[had, made]);
            assert_eq!(e.len(), 1, "syscall {nr}: {reason}");
            assert_eq!(e[0].kind, EdgeKind::Link, "syscall {nr}");
            assert_eq!(
                (
                    e[0].dst.attrs.former_path.as_deref(),
                    e[0].dst.attrs.path.as_deref()
                ),
                (Some("/w/f"), Some("/w/g")),
                "syscall {nr}: both names travel"
            );
        }
    }

    /// A signal is one process acting on another. What it cannot be is a loop
    /// on one node or an act on a group, and `raise` makes the first of those
    /// through `tgkill`.
    #[test]
    fn a_signal_is_an_edge_to_the_process_it_named() {
        for nr in [62, 234] {
            let (e, reason, _) = call(nr, "a0=b a1=f", &[]);
            assert_eq!(e.len(), 1, "syscall {nr}: {reason}");
            assert_eq!(e[0].kind, EdgeKind::Signal, "syscall {nr}");
            assert_eq!(e[0].src.attrs.pid, Some(10), "syscall {nr}");
            assert_eq!(e[0].dst.attrs.pid, Some(11), "syscall {nr}");
        }

        let cases = [
            // 0xa is the caller's own pid: `raise` reaches here through
            // `tgkill` and is a loop on one node, which no answer follows.
            ("a0=a a1=f", 62, "signal to itself", 0),
            (
                "a0=0 a1=f",
                62,
                "signal to a process group, not one process",
                1,
            ),
            (
                "a0=ffffffff a1=f",
                62,
                "signal to a process group, not one process",
                1,
            ),
            ("a0=b a1=f", 200, "tkill names a thread, not a process", 1),
        ];
        for (args, nr, want, touched) in cases {
            let (e, reason, lost) = call(nr, args, &[]);
            assert!(e.is_empty(), "syscall {nr} {args}");
            assert_eq!(reason, want, "syscall {nr} {args}");
            assert_eq!(lost, touched, "syscall {nr} {args}");
        }
    }

    const FROM: &str = "name=\"new\" inode=9 dev=08:01 mode=0100644 nametype=DELETE";
    const TO: &str = "name=\"old\" inode=9 dev=08:01 mode=0100644 nametype=CREATE";

    /// The kind of each edge, and the name its file had and has.
    fn shown(events: &[Event]) -> Vec<(EdgeKind, Option<&str>, &str)> {
        events
            .iter()
            .map(|e| {
                let a = &e.dst.attrs;
                (e.kind, a.former_path.as_deref(), a.path.as_deref().unwrap())
            })
            .collect()
    }

    /// A rename says `DELETE` of the old name too, and that file goes on under
    /// the new one.
    #[test]
    fn a_rename_is_an_edge_and_deletes_only_what_it_replaces() {
        let renamed = (EdgeKind::Rename, Some("/w/new"), "/w/old");
        for (nr, args) in [
            (82, "a0=7f a1=7f"),
            (264, "a0=ffffff9c a1=7f a2=ffffff9c a3=7f"),
            (316, "a0=ffffff9c a1=7f a2=ffffff9c a3=7f"),
        ] {
            let (e, reason, _) = call(nr, args, &[FROM, TO]);
            assert_eq!(shown(&e), [renamed], "syscall {nr} replaced nothing");
            assert_eq!(e[0].src.attrs.pid, Some(10));
            assert_eq!(reason, "", "nothing is missing");

            let (e, reason, _) = call(nr, args, &[FROM, OLD, TO]);
            assert_eq!(
                shown(&e),
                [(EdgeKind::Delete, None, "/w/old"), renamed],
                "syscall {nr}"
            );
            assert_ne!(e[0].dst.id, e[1].dst.id);
            assert_eq!(reason, "");
        }
    }

    /// The two names may start from two directories.
    #[test]
    fn each_name_of_a_rename_starts_from_its_own_directory() {
        let (e, _, _) = call(316, "a0=5 a2=ffffff9c", &[FROM, TO]);
        assert_eq!(shown(&e), [(EdgeKind::Rename, Some("new"), "/w/old")]);
        let (e, _, _) = call(316, "a0=ffffff9c a2=5", &[FROM, TO]);
        assert_eq!(shown(&e), [(EdgeKind::Rename, Some("/w/new"), "old")]);
    }

    #[test]
    fn two_files_that_change_places_are_both_renamed() {
        let back = "name=\"new\" inode=8 dev=08:01 mode=0100644 nametype=CREATE";
        let paths = [FROM, OLD, TO, back];
        let (e, _, _) = call(316, "a0=ffffff9c a2=ffffff9c", &paths);
        assert_eq!(
            shown(&e),
            [
                (EdgeKind::Rename, Some("/w/new"), "/w/old"),
                (EdgeKind::Rename, Some("/w/old"), "/w/new")
            ]
        );
        // Which directory is whose is not in the log.
        let (e, _, _) = call(316, "a0=ffffff9c a2=5", &paths);
        assert_eq!(
            shown(&e),
            [
                (EdgeKind::Rename, Some("new"), "old"),
                (EdgeKind::Rename, Some("old"), "new")
            ]
        );
    }

    #[test]
    fn a_rename_that_is_not_shown_says_why() {
        // Without the record of the new name, what it moved looks deleted.
        let (e, reason, touched) = call(82, "a0=7f a1=7f", &[FROM, OLD]);
        assert!(e.is_empty());
        assert_eq!(
            (reason.as_str(), touched),
            ("syscall 82 has no CREATE PATH record", 1)
        );
        for (mode, want, lost) in [
            ("040755", "rename of a directory", 0),
            ("0140755", "rename of a socket", 1),
        ] {
            let of = |r: &str| r.replace("0100644", mode);
            let (from, to) = (of(FROM), of(TO));
            let (e, reason, touched) = call(82, "a0=7f a1=7f", &[&from, &to]);
            assert!(e.is_empty());
            assert_eq!((reason.as_str(), touched), (want, lost));
        }
        // One that replaced a file did delete it.
        let to = TO.replace("0100644", "0140755");
        let (e, reason, touched) = call(82, "a0=7f a1=7f", &[FROM, OLD, &to]);
        assert_eq!(shown(&e), [(EdgeKind::Delete, None, "/w/old")]);
        assert_eq!((reason.as_str(), touched), ("rename of a socket", 1));
    }

    #[test]
    fn a_deletion_that_makes_no_edge_says_why() {
        let dir = "name=\"d\" inode=8 dev=08:01 mode=040755 nametype=DELETE";
        let sock = "name=\"s\" inode=8 dev=08:01 mode=0140755 nametype=DELETE";
        let none = "name=(null) inode=8 dev=08:01 mode=0100644 nametype=DELETE";
        for (nr, paths, want, lost) in [
            (263, vec![dir], "deletion of a directory", 0),
            (84, vec![dir], "deletion of a directory", 0),
            (87, vec![sock], "deletion of a socket", 1),
            (87, vec![none], "syscall 87 PATH has no name", 1),
            (87, vec![], "syscall 87 has no DELETE PATH record", 1),
        ] {
            let (e, reason, touched) = call(nr, "a0=ffffff9c a2=0", &paths);
            assert!(e.is_empty());
            assert_eq!((reason.as_str(), touched), (want, lost));
        }
    }

    /// sendto appeared 11 times and is not mapped. An unmapped syscall is an
    /// outbound loss on the caller: whatever it influenced is missing.
    #[test]
    fn an_unmapped_syscall_is_unsupported_and_attributed_outbound() {
        let mut ids = Identities::new();
        let g = group(&["type=SYSCALL msg=audit(5.0:1): syscall=44 success=yes pid=10 ppid=1"]);
        match map_group(&g, &mut ids) {
            Mapped::Unsupported { reason, touched } => {
                assert!(reason.contains("44"), "{reason}");
                assert_eq!(
                    touched,
                    vec![Attribution {
                        entity: ids.process(10),
                        severed: Severed::Outbound
                    }]
                );
            }
            _ => panic!("expected unsupported"),
        }
    }

    /// A successful exec with no binary lost an edge INTO the process.
    #[test]
    fn an_exec_without_a_path_loses_the_inbound_side() {
        let mut ids = Identities::new();
        let g = group(&["type=SYSCALL msg=audit(5.0:1): syscall=59 success=yes pid=10 ppid=1"]);
        match map_group(&g, &mut ids) {
            Mapped::Unsupported { touched, .. } => assert_eq!(
                touched,
                vec![Attribution {
                    entity: ids.process(10),
                    severed: Severed::Inbound
                }]
            ),
            _ => panic!("expected unsupported"),
        }
    }

    fn lost_side(lines: &[&str]) -> (String, Vec<Attribution>, Identities) {
        let mut ids = Identities::new();
        match map_group(&group(lines), &mut ids) {
            Mapped::Unsupported { reason, touched } => (reason, touched, ids),
            Mapped::Gap { reason } => panic!("expected unsupported, got gap: {reason}"),
            Mapped::Events(_) | Mapped::Partly { .. } => panic!("expected a drop"),
        }
    }

    fn assert_pid10_lost(lines: &[&str], side: Severed) -> String {
        let (reason, touched, mut ids) = lost_side(lines);
        assert_eq!(
            touched,
            vec![Attribution {
                entity: ids.process(10),
                severed: side
            }],
            "{reason}"
        );
        reason
    }

    /// open(path, flags, mode): flags are a1, and a2 is the creation mode.
    /// 0x1b6 is mode 0666, which as flags would read as O_RDWR.
    #[test]
    fn open_2_reads_its_flags_from_a1_not_a2() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=2 success=yes a1=0 a2=1b6 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/etc/x\" inode=7 dev=08:01 nametype=NORMAL",
        ]);
        assert_eq!(
            e.len(),
            1,
            "a read-only open, not Read plus an invented Write"
        );
        assert_eq!(e[0].kind, EdgeKind::Read);
    }

    #[test]
    fn open_2_directory_flag_comes_from_a1() {
        assert!(is_gap(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=2 success=yes a1=10000 a2=0 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/etc\" inode=1 dev=08:01 nametype=NORMAL",
        ]));
    }

    /// A newly created file has no prior content, whatever the access mode.
    #[test]
    fn a_created_read_only_open_is_only_a_create() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=40 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/tmp/new\" inode=9 dev=08:01 nametype=CREATE",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::Create);
    }

    #[test]
    fn a_created_read_write_open_is_create_and_write_but_no_read() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=42 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/tmp/new\" inode=9 dev=08:01 nametype=CREATE",
        ]);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].kind, EdgeKind::Create);
        assert_eq!(e[1].kind, EdgeKind::Write);
    }

    /// Resolved once across Read and Write too, not just Create and Write.
    #[test]
    fn a_read_write_open_counts_a_path_only_file_once() {
        let mut ids = Identities::new();
        let g = group(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=2 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/tmp/rw\" nametype=NORMAL",
        ]);
        let Mapped::Events(e) = map_group(&g, &mut ids) else {
            panic!("expected events");
        };
        assert_eq!(e.len(), 2);
        assert_eq!(ids.weakly_keyed_entities(), 1);
    }

    /// The same path reached through DIFFERENT event kinds is one weakly keyed
    /// entity. Driven through `map_group` and two separate groups, because a
    /// direct double call to `Identities::file` cannot show that two record
    /// kinds resolve to one `EntityId`. The PATH records are `nametype=NORMAL`
    /// with no `dev`/`inode`: `target_path` accepts only NORMAL and CREATE, so
    /// that is the shape that genuinely reaches the weak-key fallback.
    #[test]
    fn one_path_reached_through_open_and_execve_is_one_weakly_keyed_entity() {
        let mut ids = Identities::new();
        let open = group(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=0 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/tmp/shared\" nametype=NORMAL",
        ]);
        let exec = group(&[
            "type=SYSCALL msg=audit(6.0:2): syscall=59 success=yes pid=10 ppid=1 exe=\"/tmp/shared\"",
            "type=PATH msg=audit(6.0:2): item=0 name=\"/tmp/shared\" nametype=NORMAL",
        ]);
        assert!(matches!(map_group(&open, &mut ids), Mapped::Events(_)));
        assert!(matches!(map_group(&exec, &mut ids), Mapped::Events(_)));
        assert_eq!(
            ids.weakly_keyed_entities(),
            1,
            "one path, two record kinds, one entity"
        );
    }

    /// A read-only open also resolves its file exactly once.
    #[test]
    fn a_read_only_open_counts_a_path_only_file_once() {
        let mut ids = Identities::new();
        let g = group(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=0 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/tmp/r\" nametype=NORMAL",
        ]);
        assert!(matches!(map_group(&g, &mut ids), Mapped::Events(_)));
        assert_eq!(ids.weakly_keyed_entities(), 1);
    }

    /// O_TMPFILE (0o20200000) contains the O_DIRECTORY bit but is a file.
    #[test]
    fn an_o_tmpfile_open_is_unsupported_not_a_directory_gap() {
        let reason = assert_pid10_lost(
            &["type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=410001 pid=10 ppid=1"],
            Severed::Outbound,
        );
        assert!(reason.contains("O_TMPFILE"), "{reason}");
    }

    #[test]
    fn a_failed_authentication_is_a_gap_not_a_session() {
        let lines = [
            "type=USER_AUTH msg=audit(5.0:1): pid=10 uid=0 auid=1000 msg='op=PAM:authentication res=failed'",
        ];
        assert!(is_gap(&lines));
        assert!(drop_reason(&lines).contains("failed"));
    }

    /// A reason becomes a `reasons()` key that outlives the group and is
    /// printed verbatim into the ingest report, so the value lifted out of the
    /// record is bounded: a 4,096-byte `res` produced a 4,121-byte key.
    #[test]
    fn a_long_refusal_value_does_not_grow_the_drop_reason() {
        let res = "x".repeat(4096);
        let line = format!(
            "type=USER_AUTH msg=audit(5.0:1): pid=10 uid=0 auid=1000 \
             msg='op=PAM:authentication res={res}'"
        );
        let reason = drop_reason(&[line.as_str()]);
        assert!(reason.len() < 80, "{} bytes: {reason}", reason.len());
        assert!(reason.ends_with("..."), "the cut is marked: {reason}");
        assert!(
            reason.starts_with("USER record refused: res=xxxx"),
            "{reason}"
        );
    }

    /// A value that fits is carried whole, with no marker to read as content.
    #[test]
    fn a_short_refusal_value_is_untouched() {
        let reason = drop_reason(&[
            "type=USER_AUTH msg=audit(5.0:1): pid=10 uid=0 auid=1000 msg='op=PAM:auth res=failed'",
        ]);
        assert_eq!(reason, "USER record refused: res=failed");
    }

    #[test]
    fn a_successful_inner_res_still_maps() {
        let e = events(&[
            "type=USER_AUTH msg=audit(5.0:1): pid=10 uid=0 auid=1000 msg='op=PAM:authentication res=success'",
        ]);
        assert_eq!(e[0].kind, EdgeKind::RunsAs);
    }

    #[test]
    fn a_user_record_with_no_inner_msg_maps_as_before() {
        let e = events(&["type=USER_START msg=audit(5.0:1): pid=10 uid=0 auid=1000"]);
        assert_eq!(e[0].kind, EdgeKind::RunsAs);
    }

    #[test]
    fn a_user_record_with_no_auid_loses_the_inbound_side_of_the_process() {
        assert_pid10_lost(
            &["type=USER_START msg=audit(5.0:1): pid=10 uid=0 res=success"],
            Severed::Inbound,
        );
    }

    /// success=no exit=-115 is a connection in progress: 8 of 290 measured.
    #[test]
    fn a_connect_in_progress_is_a_connect_edge() {
        let e = events(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=42 success=no exit=-115 pid=10 ppid=1",
            "type=SOCKADDR msg=audit(5.0:1): saddr=02000050A0B0C0D00000000000000000",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EdgeKind::Connect);
    }

    /// 146 of 290 measured connects were ENOENT and genuinely failed.
    #[test]
    fn a_failed_connect_is_still_a_gap() {
        assert!(is_gap(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=42 success=no exit=-2 pid=10 ppid=1",
            "type=SOCKADDR msg=audit(5.0:1): saddr=02000050A0B0C0D00000000000000000",
        ]));
    }

    /// -115 is an exception for connect only.
    #[test]
    fn exit_minus_115_on_another_syscall_is_still_a_gap() {
        assert!(is_gap(&[
            "type=SYSCALL msg=audit(5.0:1): syscall=257 success=no exit=-115 a2=0 pid=10 ppid=1",
            "type=PATH msg=audit(5.0:1): item=0 name=\"/x\" inode=1 dev=08:01 nametype=NORMAL",
        ]));
    }

    #[test]
    fn a_syscall_with_no_success_field_attributes_the_caller_both_ways() {
        assert_pid10_lost(
            &["type=SYSCALL msg=audit(5.0:1): syscall=257 a2=0 pid=10 ppid=1"],
            Severed::Both,
        );
    }

    #[test]
    fn a_syscall_with_no_number_attributes_the_caller_both_ways() {
        assert_pid10_lost(
            &["type=SYSCALL msg=audit(5.0:1): success=yes pid=10 ppid=1"],
            Severed::Both,
        );
    }

    /// Exec and read lose an edge INTO the process; write loses one OUT of it.
    #[test]
    fn an_open_with_no_path_record_attributes_by_access_direction() {
        assert_pid10_lost(
            &["type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=0 pid=10 ppid=1"],
            Severed::Inbound,
        );
        assert_pid10_lost(
            &["type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes a2=1 pid=10 ppid=1"],
            Severed::Outbound,
        );
    }

    #[test]
    fn an_open_with_no_flags_register_attributes_both_ways() {
        assert_pid10_lost(
            &["type=SYSCALL msg=audit(5.0:1): syscall=257 success=yes pid=10 ppid=1"],
            Severed::Both,
        );
    }

    #[test]
    fn an_exec_whose_path_has_no_name_loses_the_inbound_side() {
        assert_pid10_lost(
            &[
                "type=SYSCALL msg=audit(5.0:1): syscall=59 success=yes pid=10 ppid=1",
                "type=PATH msg=audit(5.0:1): item=0 name=(null) inode=3 dev=08:01 nametype=NORMAL",
            ],
            Severed::Inbound,
        );
    }

    #[test]
    fn a_spawn_with_no_child_pid_loses_the_outbound_side() {
        assert_pid10_lost(
            &["type=SYSCALL msg=audit(5.0:1): syscall=56 success=yes exit=0 pid=10 ppid=1"],
            Severed::Outbound,
        );
    }

    #[test]
    fn a_connect_with_no_sockaddr_loses_the_outbound_side() {
        assert_pid10_lost(
            &["type=SYSCALL msg=audit(5.0:1): syscall=42 success=yes pid=10 ppid=1"],
            Severed::Outbound,
        );
    }

    /// A weakened bound would slice out of range and panic rather than error.
    #[test]
    fn every_truncated_inet_and_inet6_buffer_is_an_error_not_a_panic() {
        for n in 2..8 {
            let hex = format!("0200{}", "00".repeat(n - 2));
            assert!(
                matches!(decode_saddr(&hex), Err(m) if m.contains("truncated")),
                "AF_INET with {n} bytes"
            );
        }
        for n in 2..24 {
            let hex = format!("0A00{}", "00".repeat(n - 2));
            assert!(
                matches!(decode_saddr(&hex), Err(m) if m.contains("truncated")),
                "AF_INET6 with {n} bytes"
            );
        }
        assert!(decode_saddr(&format!("0200{}", "00".repeat(6))).is_ok());
        assert!(decode_saddr(&format!("0A00{}", "00".repeat(22))).is_ok());
    }
}
