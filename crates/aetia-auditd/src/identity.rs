//! auditd carries no entity identifiers, so every `EntityId` here is
//! synthesised. That is the point of this adapter: CDM hands the other one a
//! uuid per entity, so the identity abstraction has never been tested.

use crate::handles::Handles;
use aetia_model::{Counted, EntityId};
use std::collections::{HashMap, HashSet};

/// auditd writes an unset login uid as `u32::MAX`.
pub const AUID_UNSET: u32 = 4_294_967_295;

/// FNV-1a, run twice over the same bytes with different offset bases to fill
/// 128 bits. No dependency, deterministic on every platform, and a collision
/// would surface as a kind conflict rather than a silent merge.
fn hash128(domain: &str, parts: &[&[u8]]) -> u128 {
    const PRIME: u64 = 0x100_0000_01b3;
    let mut h: [u64; 2] = [0xcbf2_9ce4_8422_2325, 0x9e37_79b9_7f4a_7c15];
    for (i, h) in h.iter_mut().enumerate() {
        for b in domain.as_bytes().iter().chain(std::iter::once(&(i as u8))) {
            *h ^= u64::from(*b);
            *h = h.wrapping_mul(PRIME);
        }
        for part in parts {
            for b in part.iter().chain(std::iter::once(&0xffu8)) {
                *h ^= u64::from(*b);
                *h = h.wrapping_mul(PRIME);
            }
        }
    }
    (u128::from(h[0]) << 64) | u128::from(h[1])
}

/// What `id` is on the machine called `name`. Nothing auditd records is unique
/// beyond the machine that wrote it: a pid, an inode, a uid and a loopback
/// address all come again on the next.
///
/// What a line with no name refers to keeps the identity it always had.
pub fn on_machine(name: &str, id: EntityId) -> EntityId {
    let name = name.to_ascii_lowercase();
    EntityId(hash128("host", &[name.as_bytes(), &id.0.to_be_bytes()]))
}

fn first_on_inode(dev: &str, inode: u64) -> EntityId {
    EntityId(hash128("file", &[dev.as_bytes(), &inode.to_be_bytes()]))
}

/// Process identity is `(pid, generation)`. Generations are a mitigation for
/// pid reuse, not a cure: a reused pid whose creation was never observed stays
/// collapsed, and `exe` cannot detect it because a process legitimately changes
/// `exe` at every `execve`. That residual is a stated limitation.
///
/// One of these serves one machine.
#[derive(Default)]
pub struct Identities {
    /// Kept here because they are one machine's too, and numbered by its pids.
    pub(crate) handles: Handles,
    generation: HashMap<u32, u32>,
    seen: HashSet<u32>,
    /// The inodes seen, by the identity of the first file each had, with how
    /// many files were made on it since.
    inodes: HashMap<EntityId, u32>,
    /// Weakly keyed ids already ISSUED, so a second reference to one adds
    /// nothing. Counting fallback-branch executions instead would count a file
    /// once per event that named it, which measures identity reuse rather
    /// than identity strength.
    ///
    /// No overflow flag, and none is possible: the count is this set's `len`,
    /// which cannot exceed `usize::MAX` and so cannot exceed what a `u64`
    /// holds. Nothing is accumulated, so there is no `checked_add` to fail.
    weak: HashSet<EntityId>,
    /// Records interpreted under an explicit fallback assumption. Counted
    /// where the assumption is APPLIED, so a group refused later still counts:
    /// the outcome does not retract the assumption.
    ///
    /// Accumulated one record at a time, so unlike `weak` it can in principle
    /// overflow and carries its own flag. `Fidelity::checked_from` refuses a
    /// flagged count and the build writes no snapshot, rather than persisting
    /// a wrapped one.
    assumed: Counted,
    generations: u64,
}

impl Identities {
    pub fn new() -> Self {
        Self::default()
    }

    /// A table for a machine whose group is being mapped now, as `handles.event`
    /// would have left it: a group that stores a handle must see the NEXT
    /// group's serial as consecutive, or the handle is forgotten one event
    /// after it was opened.
    pub(crate) fn after_event(serial: u64) -> Self {
        Self {
            handles: Handles::after_event(serial),
            ..Self::default()
        }
    }

    /// Whether this table would be the same if it had never existed.
    ///
    /// `handles.latest` is deliberately not part of it: on a table holding no
    /// handle it decides nothing, and `after_event` puts it back for the group
    /// that first needs one. Everything else here is either an identity issued
    /// or a count of one.
    pub(crate) fn holds_nothing(&self) -> bool {
        self.handles.holds_nothing()
            && self.generation.is_empty()
            && self.seen.is_empty()
            && self.inodes.is_empty()
            && self.weak.is_empty()
            && self.generations == 0
            && self.assumed.value == 0
            && !self.assumed.overflowed
    }

    pub fn process(&mut self, pid: u32) -> EntityId {
        self.seen.insert(pid);
        let generation = self.generation.get(&pid).copied().unwrap_or(0);
        EntityId(hash128(
            "proc",
            &[&pid.to_be_bytes(), &generation.to_be_bytes()],
        ))
    }

    pub fn note_spawn(&mut self, child: u32) {
        // A pid we have already seen being created again is reuse. The first
        // creation of a pid is not: nothing preceded it.
        if self.seen.contains(&child) {
            *self.generation.entry(child).or_insert(0) += 1;
            self.generations += 1;
        }
        self.seen.insert(child);
    }

    /// A file was made on this inode. Linux gives the inode of a deleted file
    /// to a new one, so what had it before is another file.
    pub fn note_created(&mut self, dev: Option<&str>, inode: Option<u64>) {
        if let (Some(d), Some(i)) = (dev, inode) {
            if let Some(made) = self.inodes.get_mut(&first_on_inode(d, i)) {
                *made += 1;
            }
        }
    }

    /// The file that has this inode now.
    pub fn file(&mut self, dev: Option<&str>, inode: Option<u64>, name: &str) -> EntityId {
        match (dev, inode) {
            (Some(d), Some(i)) => {
                let first = first_on_inode(d, i);
                match *self.inodes.entry(first).or_insert(0) {
                    0 => first,
                    made => EntityId(hash128(
                        "file",
                        &[d.as_bytes(), &i.to_be_bytes(), &made.to_be_bytes()],
                    )),
                }
            }
            _ => {
                // 0.5% of real PATH records lack these: 172 of 36,167, and all
                // 172 are nametype=UNKNOWN. `target_path` accepts only NORMAL
                // and CREATE, so on the measured capture this branch was never
                // taken and the count printed 0. Recorded because a reader
                // deserves to know WHETHER any of the graph used the weaker
                // key -- and the record-level 0.5% is not that number.
                let id = EntityId(hash128("path", &[name.as_bytes()]));
                self.weak.insert(id);
                id
            }
        }
    }

    pub fn endpoint(addr: &str, port: u16) -> EntityId {
        EntityId(hash128("net", &[addr.as_bytes(), &port.to_be_bytes()]))
    }

    /// A unix socket bound to a filesystem path.
    ///
    /// Keyed over BYTES, not a `String`: a socket name is whatever the
    /// caller put in the sockaddr, and a lossy decode would merge names
    /// that the kernel keeps apart.
    ///
    /// There is no namespace or mount scope in the key, because a `connect`
    /// record carries none -- no `PATH` record, so no dev, no inode, no
    /// mount id. Two processes in different mount namespaces connecting to
    /// the same path alias to one entity here. That is a stated cost in
    /// `limitations.md`, not an oversight: inventing a scope the adapter
    /// never observed is the error the `arch=` guard exists to avoid.
    pub fn unix_socket(path: &[u8]) -> EntityId {
        EntityId(hash128("unix", &[path]))
    }

    /// A unix socket in the abstract namespace, whose name follows a leading
    /// NUL and is not a filesystem path.
    ///
    /// A SEPARATE domain from `unix_socket`, so an abstract socket whose
    /// name happens to spell a path cannot collide with the pathname socket
    /// at that path. They are different objects to the kernel.
    pub fn unix_abstract(name: &[u8]) -> EntityId {
        EntityId(hash128("unix-abstract", &[name]))
    }

    /// A uid names an ACCOUNT, not a way of arriving at one, so a login's
    /// `auid` and a `setuid`'s effective uid hash to the same entity. The
    /// parameter was called `auid` while login was the only producer; a
    /// privilege transition is the second, and both mean account 1000 when
    /// they say 1000.
    pub fn user(uid: u32) -> EntityId {
        EntityId(hash128("user", &[&uid.to_be_bytes()]))
    }

    /// A unix group. The `"group"` tag is what keeps gid 5 and uid 5 apart;
    /// without it they would hash to the same entity.
    pub fn group(gid: u32) -> EntityId {
        EntityId(hash128("group", &[&gid.to_be_bytes()]))
    }

    /// Distinct entities whose identity used a weaker key than the input
    /// offered. Counts issued identities, not references to them.
    ///
    /// A `len`, not an accumulation, so there is nothing here to overflow: a
    /// `HashSet` holds at most `usize::MAX` entries and this crate is built
    /// for no target where that exceeds `u64::MAX`.
    pub fn weakly_keyed_entities(&self) -> u64 {
        self.weak.len() as u64
    }

    /// One record was interpreted under an explicit fallback assumption.
    pub fn note_assumption(&mut self) {
        self.assumed.add(1);
    }

    pub fn assumed_records(&self) -> u64 {
        self.assumed.value
    }

    /// The assumed count as accounted, overflow flag and all, for the
    /// declaration this adapter makes. `assumed_records` above is the number
    /// the build report prints; this is the number the snapshot would persist,
    /// and it carries whether it can be trusted.
    pub fn assumed_accounting(&self) -> Counted {
        self.assumed
    }

    pub fn pid_generations(&self) -> u64 {
        self.generations
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_pid_is_the_same_entity_until_it_is_respawned() {
        let mut ids = Identities::new();
        let a = ids.process(1234);
        assert_eq!(ids.process(1234), a, "no spawn seen, same entity");
        ids.note_spawn(1234);
        let b = ids.process(1234);
        assert_ne!(a, b, "a respawned pid is a different process");
        assert_eq!(ids.process(1234), b, "and is stable afterwards");
        assert_eq!(ids.pid_generations(), 1);
    }

    /// The first spawn of a pid is not a reuse: nothing was seen before it.
    #[test]
    fn a_first_spawn_does_not_advance_a_generation() {
        let mut ids = Identities::new();
        ids.note_spawn(99);
        assert_eq!(ids.pid_generations(), 0);
        let a = ids.process(99);
        ids.note_spawn(99);
        assert_ne!(ids.process(99), a);
        assert_eq!(ids.pid_generations(), 1);
    }

    /// (dev, inode) is available on 99.5% of real PATH records, so it is the
    /// primary key. Two names for one inode are one file; the same name on a
    /// different inode is not.
    #[test]
    fn a_file_is_identified_by_device_and_inode_when_available() {
        let mut ids = Identities::new();
        let a = ids.file(Some("08:01"), Some(7), "/tmp/a");
        let same = ids.file(Some("08:01"), Some(7), "/tmp/hardlink");
        let other = ids.file(Some("08:01"), Some(8), "/tmp/a");
        assert_eq!(a, same, "one inode is one file whatever it is called");
        assert_ne!(a, other, "a different inode is a different file");
        assert_eq!(ids.weakly_keyed_entities(), 0);
    }

    #[test]
    fn an_inode_is_another_file_once_one_is_made_on_it() {
        let mut ids = Identities::new();
        let key = (Some("08:01"), Some(7));
        ids.note_created(key.0, key.1);
        let a = ids.file(key.0, key.1, "/tmp/a");
        assert_eq!(a, first_on_inode("08:01", 7), "nothing had it before");
        ids.note_created(key.0, key.1);
        let b = ids.file(key.0, key.1, "/tmp/a");
        assert_ne!(a, b, "even under the same name");
        assert_eq!(ids.file(key.0, key.1, "/tmp/b"), b);
        ids.note_created(key.0, key.1);
        let c = ids.file(key.0, key.1, "/tmp/a");
        assert!(c != a && c != b);
        let other = ids.file(Some("08:02"), Some(7), "/tmp/a");
        assert_eq!(other, first_on_inode("08:02", 7));
    }

    /// The invariant: DISTINCT issued identities, not fallback-branch
    /// executions. A second reference to an identity already issued adds
    /// nothing, because nothing new was keyed weakly.
    #[test]
    fn three_uses_of_one_weak_path_are_one_weakly_keyed_entity() {
        let mut ids = Identities::new();
        let a = ids.file(None, None, "/tmp/unknown");
        assert_eq!(ids.file(None, None, "/tmp/unknown"), a);
        assert_eq!(ids.file(None, None, "/tmp/unknown"), a);
        assert_eq!(ids.weakly_keyed_entities(), 1, "one entity, three uses");
    }

    #[test]
    fn two_weak_paths_used_twice_each_are_two_weakly_keyed_entities() {
        let mut ids = Identities::new();
        for _ in 0..2 {
            ids.file(None, None, "/tmp/one");
            ids.file(None, None, "/tmp/two");
        }
        assert_eq!(ids.weakly_keyed_entities(), 2);
    }

    /// A strongly keyed file never counts, however often it is named.
    #[test]
    fn a_file_keyed_by_inode_is_never_weakly_keyed() {
        let mut ids = Identities::new();
        ids.file(Some("08:01"), Some(7), "/tmp/a");
        ids.file(Some("08:01"), Some(7), "/tmp/a");
        assert_eq!(ids.weakly_keyed_entities(), 0);
    }

    #[test]
    fn an_assumption_is_counted_once_per_application() {
        let mut ids = Identities::new();
        assert_eq!(ids.assumed_records(), 0, "zero is established, not absent");
        ids.note_assumption();
        ids.note_assumption();
        assert_eq!(ids.assumed_records(), 2);
        assert!(
            !ids.assumed_accounting().overflowed,
            "and it is trustworthy"
        );
    }

    /// The accumulation is checked, and the flag is what says so. A plain `+`
    /// would wrap to 0 and the snapshot would claim no record was read under
    /// an assumption when every one of them was. Unreachable from any log --
    /// this would need 2^64 `SYSCALL` records -- so the brink is set directly.
    #[test]
    fn an_assumption_past_the_ceiling_flags_the_accounting_rather_than_wrapping() {
        let mut ids = Identities::new();
        ids.assumed = Counted::exact(u64::MAX);
        ids.note_assumption();
        assert_eq!(
            ids.assumed_records(),
            u64::MAX,
            "the count stops rather than wrapping"
        );
        assert!(
            ids.assumed_accounting().overflowed,
            "and says that it stopped"
        );
    }

    #[test]
    fn a_file_without_an_inode_falls_back_to_its_path_and_is_counted() {
        let mut ids = Identities::new();
        let a = ids.file(None, None, "/tmp/unknown");
        assert_eq!(ids.file(None, None, "/tmp/unknown"), a);
        assert_ne!(ids.file(None, None, "/tmp/other"), a);
        assert_eq!(
            ids.weakly_keyed_entities(),
            2,
            "two distinct paths were keyed weakly; the repeat of the first is \
             the same entity named twice"
        );
    }

    /// A file keyed by inode and one keyed by path are different entities for
    /// these inputs. The mechanism itself is pinned by
    /// `the_domain_string_participates_in_the_hash`.
    #[test]
    fn an_inode_keyed_file_and_a_path_keyed_file_do_not_collide() {
        let mut ids = Identities::new();
        let by_inode = ids.file(Some("08:01"), Some(7), "/tmp/a");
        let by_path = ids.file(None, None, "/tmp/a");
        assert_ne!(by_inode, by_path);
    }

    /// The domain string is NOT redundant, and this is the input that proves
    /// it through the public API alone. `file(None, None, "ABCD")` hashes
    /// `("path", [b"ABCD"])`; `user(auid)` hashes `("user", [auid_be])`, and
    /// for `auid == 0x4142_4344` — an ordinary `u32` — those four bytes *are*
    /// `b"ABCD"`. So the two calls differ in their domain and in nothing else,
    /// and without it a `User` node and a `File` node would be one node.
    ///
    /// Both halves are reachable from real input: `map_user` accepts any
    /// `auid` that fits in `u32`, and the path-only branch is taken by any
    /// `NORMAL`/`CREATE` `PATH` record without `dev`/`inode`. The other
    /// cross-domain tests cannot pin this — their inputs differ in structure
    /// as well as domain, so they pass with domain separation removed
    /// entirely.
    #[test]
    fn the_domain_is_the_only_thing_separating_a_path_keyed_file_from_a_user() {
        let auid: u32 = 0x4142_4344;
        assert_eq!(
            &auid.to_be_bytes(),
            b"ABCD",
            "the premise: the key parts are byte-identical"
        );
        let mut ids = Identities::new();
        assert_ne!(ids.file(None, None, "ABCD"), Identities::user(auid));
    }

    #[test]
    fn endpoints_and_users_are_keyed_by_their_natural_identity() {
        assert_eq!(
            Identities::endpoint("10.0.0.1", 443),
            Identities::endpoint("10.0.0.1", 443)
        );
        assert_ne!(
            Identities::endpoint("10.0.0.1", 443),
            Identities::endpoint("10.0.0.1", 80)
        );
        assert_eq!(Identities::user(1000), Identities::user(1000));
        assert_ne!(Identities::user(1000), Identities::user(0));
    }

    /// A process, a file, an endpoint and a user with numerically similar keys
    /// do not share an id for these inputs. They differ in structure as well as
    /// domain, so this is a representative check; the mechanism is pinned by
    /// `the_domain_string_participates_in_the_hash`.
    #[test]
    fn four_representative_entities_do_not_collide() {
        let mut ids = Identities::new();
        let v = [
            ids.process(1000),
            ids.file(Some("00:00"), Some(1000), "/x"),
            Identities::endpoint("0.0.0.0", 1000),
            Identities::user(1000),
        ];
        for i in 0..v.len() {
            for j in i + 1..v.len() {
                assert_ne!(v[i], v[j], "domains {i} and {j} collided");
            }
        }
    }

    /// The domain string must participate in the hash. Without it, two entity
    /// kinds whose key bytes coincide would become one node: a pid and a uid
    /// are both small integers, and merging them would invent a causal link
    /// between a process and a user.
    ///
    /// The cross-domain tests cannot pin this. Their inputs differ in
    /// structure as well as domain, so they pass even with domain separation
    /// removed entirely, verified by mutation.
    #[test]
    fn the_domain_string_participates_in_the_hash() {
        let parts: [&[u8]; 1] = [&1000u32.to_be_bytes()];
        assert_ne!(hash128("proc", &parts), hash128("user", &parts));
        assert_ne!(hash128("file", &parts), hash128("path", &parts));
        assert_ne!(hash128("net", &parts), hash128("user", &parts));
    }

    /// Parts are separated, so concatenation cannot make two different keys
    /// the same. Without the separator, ("ab","c") and ("a","bc") would be one
    /// id.
    #[test]
    fn parts_are_separated_so_concatenation_cannot_collide() {
        assert_ne!(
            hash128("d", &[b"ab".as_slice(), b"c".as_slice()]),
            hash128("d", &[b"a".as_slice(), b"bc".as_slice()])
        );
    }
    /// An abstract socket named "/tmp/foo" and a pathname socket at
    /// "/tmp/foo" are different objects to the kernel and must be different
    /// entities here. Two hash domains, rather than one domain with a
    /// prefix byte, is what makes that true for every spelling instead of
    /// most of them: a prefix can be forged by a name that starts with it.
    #[test]
    fn an_abstract_socket_never_collides_with_a_pathname_socket() {
        let name = b"/tmp/foo";
        assert_ne!(
            Identities::unix_socket(name),
            Identities::unix_abstract(name)
        );
        assert_eq!(Identities::unix_socket(name), Identities::unix_socket(name));
        assert_ne!(
            Identities::unix_socket(b"/tmp/foo"),
            Identities::unix_socket(b"/tmp/bar")
        );
    }

    /// An abstract name is an arbitrary byte sequence, not text, so identity
    /// must not route through a lossy decode. Both of these are invalid
    /// UTF-8 and would collapse to the same replacement character if the
    /// identity were taken over a `String`.
    #[test]
    fn a_socket_identity_is_taken_over_raw_bytes() {
        assert_ne!(
            Identities::unix_abstract(&[0xff, 0x01]),
            Identities::unix_abstract(&[0xff, 0x02])
        );
        assert_eq!(
            Identities::unix_abstract(&[0xff, 0x01]),
            Identities::unix_abstract(&[0xff, 0x01])
        );
    }

    #[test]
    fn an_entity_is_its_own_on_each_machine_whatever_the_case_of_the_name() {
        let id = Identities::user(0);
        assert_eq!(on_machine("Web1", id), on_machine("web1", id));
        assert_ne!(on_machine("web1", id), on_machine("web2", id));
        assert_ne!(on_machine("web1", id), id);
    }
}
