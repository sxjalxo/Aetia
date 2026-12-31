//! Which directories each process of one machine has open.
//!
//! A program may name a file relative to a directory it opened before, and
//! the record then holds that name and the number of the open directory, not
//! where the directory is. The opens before it say that, if none is missing.
//!
//! A wrong name is worse than a short one, so whatever leaves a doubt makes
//! this forget. The kernel numbers its events in turn, so a loss shows as a
//! gap, and what was lost may have closed any directory and opened another
//! under its number.

use std::collections::HashMap;

/// The longest name Linux takes, `PATH_MAX`. A log can ask for a longer one:
/// each open directory adds its name to that of the one before.
const MAX_NAME: usize = 4096;

/// How many are kept. The most open at the end of a real log was 455, and past
/// this all are forgotten, so that a followed log cannot grow without a bound.
const MAX_OPEN: usize = 16_384;

struct Directory {
    path: String,
    /// Closed when its process starts another program.
    cloexec: bool,
}

#[derive(Default)]
pub(crate) struct Handles {
    /// The serial of the event before this one.
    latest: Option<u64>,
    open: HashMap<u32, HashMap<i32, Directory>>,
    count: usize,
}

impl Handles {
    /// As `event` would leave a fresh table for `serial`: see
    /// `Identities::after_event`.
    pub(crate) fn after_event(serial: u64) -> Self {
        Self {
            latest: Some(serial),
            ..Self::default()
        }
    }

    /// Whether it holds a handle. `latest` alone decides nothing.
    pub(crate) fn holds_nothing(&self) -> bool {
        self.open.is_empty() && self.count == 0
    }

    /// Every event passes here, mapped or not, in the order of the log.
    /// `whole` is false for one that does not say what it did.
    pub(crate) fn event(&mut self, serial: u64, whole: bool) {
        let next = self.latest.and_then(|n| n.checked_add(1));
        if next != Some(serial) || !whole {
            self.forget_all();
        }
        self.latest = Some(serial);
    }

    pub(crate) fn directory(&self, pid: u32, fd: i32) -> Option<&str> {
        Some(&self.open.get(&pid)?.get(&fd)?.path)
    }

    /// `fd` now stands for this directory, or for something whose place is
    /// not known.
    pub(crate) fn set(&mut self, pid: u32, fd: i32, path: Option<&str>, cloexec: bool) {
        if let Some(of) = self.open.get_mut(&pid) {
            self.count -= usize::from(of.remove(&fd).is_some());
        }
        let Some(path) = path.filter(|p| is_a_place(p)) else {
            return;
        };
        if self.count == MAX_OPEN {
            self.forget_all();
        }
        let path = path.to_string();
        let of = self.open.entry(pid).or_default();
        of.insert(fd, Directory { path, cloexec });
        self.count += 1;
    }

    /// The process started another program.
    pub(crate) fn exec(&mut self, pid: u32) {
        if let Some(of) = self.open.get_mut(&pid) {
            let before = of.len();
            of.retain(|_, d| !d.cloexec);
            self.count -= before - of.len();
        }
    }

    /// The number is a new process, or one whose calls cannot be followed.
    pub(crate) fn forget(&mut self, pid: u32) {
        self.count -= self.open.remove(&pid).map_or(0, |of| of.len());
    }

    pub(crate) fn forget_all(&mut self) {
        self.open.clear();
        self.count = 0;
    }
}

/// `/proc/<process>/fd/4`, `cwd` and `root` are links to wherever the process
/// had it at the time.
fn is_a_place(path: &str) -> bool {
    let mut parts = path.split('/').filter(|p| !p.is_empty());
    let link = parts.next() == Some("proc")
        && parts.next().is_some()
        && matches!(parts.next(), Some("fd" | "cwd" | "root"));
    path.starts_with('/') && !link
}

/// `name` as reached from the directory `base`, or `None` if that cannot be
/// told from the text.
pub(crate) fn join(base: &str, name: &str) -> Option<String> {
    let mut path = base.trim_end_matches('/');
    if !base.starts_with('/') {
        return None;
    }
    let mut parts = name
        .split('/')
        .filter(|p| !matches!(*p, "" | "."))
        .peekable();
    while parts.next_if_eq(&"..").is_some() {
        let (above, last) = path.rsplit_once('/').unwrap_or(("", ""));
        if matches!(last, "." | "..") {
            return None;
        }
        path = above.trim_end_matches('/');
    }
    let mut path = path.to_string();
    for part in parts {
        // What is before it may be a link, and the step up is then from where
        // it leads.
        if part == ".." || path.len() + 1 + part.len() > MAX_NAME {
            return None;
        }
        path.push('/');
        path.push_str(part);
    }
    if path.is_empty() {
        path.push('/');
    }
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_reached_from_its_base() {
        for (base, name, want) in [
            ("/a/b", "c", Some("/a/b/c")),
            ("/a/b/", "./c//d/", Some("/a/b/c/d")),
            ("/a/b", "..", Some("/a")),
            ("/a/b", "../../../c", Some("/c")),
            ("/a/b", "", Some("/a/b")),
            ("/", "c", Some("/c")),
            ("/", "..", Some("/")),
            ("/a/b", "c/../d", None),
            ("/a/..", "../c", None),
            ("a", "c", None),
        ] {
            assert_eq!(join(base, name).as_deref(), want, "{base} {name}");
        }
        assert_eq!(join("/", &"x".repeat(MAX_NAME)), None);
        assert!(join("/", &"x".repeat(MAX_NAME - 1)).is_some());
    }

    #[test]
    fn the_number_kept_is_bounded_and_counted() {
        let mut h = Handles::default();
        let fds = i32::try_from(MAX_OPEN).expect("small");
        for fd in 0..fds {
            h.set(1, fd, Some("/a"), fd % 2 == 0);
            h.set(1, fd, Some("/b"), fd % 2 == 0);
        }
        assert_eq!((h.count, h.directory(1, 0)), (MAX_OPEN, Some("/b")));
        h.exec(1);
        assert_eq!(h.count, MAX_OPEN / 2);
        h.set(1, 1, None, false);
        assert_eq!(h.count, MAX_OPEN / 2 - 1);
        h.forget(1);
        assert_eq!(h.count, 0);
        for fd in 0..=fds {
            h.set(2, fd, Some("/a"), false);
        }
        assert_eq!(h.count, 1, "past the bound, only the newest");
    }
}
