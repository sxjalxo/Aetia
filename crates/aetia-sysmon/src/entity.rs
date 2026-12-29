//! Identity for Sysmon entities.
//!
//! `ProcessGuid` is a genuinely unique process key, so unlike
//! `aetia-auditd` there is no generation tracking here: a pid is reused, a
//! GUID is not. Every key sits under its own domain tag so a file path and a
//! user name of the same text are different entities.
//!
//! A process is keyed on its GUID alone. Everything else is keyed within the
//! machine that recorded it, because a log can be forwarded from several and a
//! path or an account name means something else on each.
//!
//! The one exception to the GUID: Sysmon writes all zeros when it cannot say
//! which process it means. Such a process is keyed within its machine on the
//! one record that mentions it.

use aetia_model::{Counted, EntityId, Timestamp};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// FNV-1a, run twice with different offset bases to fill 128 bits. The same
/// construction as `aetia-auditd`, kept local because that one is private to
/// its crate.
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

/// The longest a machine's name may be. A domain name is at most 253, and every
/// node of the machine repeats it in the output.
const LONGEST_NAME: usize = 255;

/// Whether `name` is short enough, and free of control characters: names are
/// printed as they stand, and a newline in one could forge a line of output.
pub(crate) fn is_name(name: &str) -> bool {
    name.len() <= LONGEST_NAME && !name.chars().any(char::is_control)
}

/// A key within a machine, under a domain of its own: one without a machine is
/// never the same as one with. The name is folded to lower case in the key, in
/// ASCII only, so two spellings that differ in the case of a letter outside
/// ASCII are two machines.
fn within(domain: &str, host: Option<&str>, parts: &[&[u8]]) -> EntityId {
    let Some(host) = host else {
        return EntityId(hash128(domain, parts));
    };
    let host = host.to_ascii_lowercase();
    let mut keyed = vec![host.as_bytes()];
    keyed.extend(parts);
    EntityId(hash128(&format!("{domain}@host"), &keyed))
}

/// The part a process plays in its record. One record can name two processes
/// without a GUID, and they are not the same one.
#[derive(Clone, Copy)]
pub(crate) enum Role {
    /// The parent in a process start.
    Parent,
    /// The process the record is about.
    Process,
}

/// Whether a GUID is the one Sysmon writes for a process it cannot identify:
/// nothing but zeros, braces and hyphens.
fn identifies_nobody(guid: &str) -> bool {
    guid.chars().all(|c| matches!(c, '0' | '{' | '}' | '-'))
}

/// Identity issuing and the fidelity accounting that goes with it.
#[derive(Default)]
pub struct Identities {
    /// Weakly keyed ids already ISSUED, so a second reference adds nothing.
    /// Only an endpoint whose port was unusable lands here; a process never
    /// does: it is keyed by its GUID, or without one on its own, so it merges
    /// with no other.
    weak: HashSet<EntityId>,
    /// Ids issued to processes whose GUID the log does not give.
    unidentified: HashSet<EntityId>,
    /// Values read but not convertible, counted per value.
    dropped: Counted,
    /// Records interpreted under a stated assumption.
    assumed: Counted,
    /// Each machine named so far, by its name in lower case, as first spelled.
    hosts: HashMap<String, Arc<str>>,
}

impl Identities {
    pub fn new() -> Self {
        Self::default()
    }

    /// A process is its `ProcessGuid`. Case is folded because a GUID is hex
    /// and its case carries no meaning; nothing else is normalised.
    ///
    /// A GUID is unique, with one exception: all zeros identifies nobody, and
    /// the mapping does not key such a process through this.
    pub fn process(guid: &str) -> EntityId {
        EntityId(hash128("process", &[guid.to_ascii_lowercase().as_bytes()]))
    }

    /// The process a record names. One without a GUID gets an identity of its
    /// own from where it is mentioned, so that it merges with no other, and
    /// reading the same record again gives the same one. What remains: records
    /// alike in machine, time, record number, role and pid are one process. A
    /// record with no usable number counts as number 0.
    pub(crate) fn process_at(
        &mut self,
        guid: &str,
        host: Option<&str>,
        ts: Timestamp,
        record: u64,
        role: Role,
        pid: Option<u32>,
    ) -> EntityId {
        if !identifies_nobody(guid) {
            return Self::process(guid);
        }
        // No pid is no bytes, which no pid's four are.
        let pid = pid.map(u32::to_be_bytes);
        let id = within(
            "process-unknown",
            host,
            &[
                &ts.0.to_be_bytes(),
                &record.to_be_bytes(),
                &[role as u8],
                pid.as_ref().map_or(&[], |p| p.as_slice()),
            ],
        );
        self.unidentified.insert(id);
        id
    }

    /// The processes issued an identity for want of a GUID.
    pub(crate) fn unidentified(&self) -> impl Iterator<Item = EntityId> + '_ {
        self.unidentified.iter().copied()
    }

    /// Windows paths and account names are case-insensitive, so case is
    /// folded in the KEY only; the caller keeps the original spelling in the
    /// node's attributes.
    pub fn file(host: Option<&str>, path: &str) -> EntityId {
        within("file", host, &[path.to_ascii_lowercase().as_bytes()])
    }

    pub fn user(host: Option<&str>, name: &str) -> EntityId {
        within("user", host, &[name.to_ascii_lowercase().as_bytes()])
    }

    /// An endpoint is address and port. With no usable port the id is keyed on
    /// the address alone, which merges every port of that address, so it is
    /// recorded as weakly keyed rather than passed off as the full key.
    pub fn endpoint(&mut self, host: Option<&str>, addr: &str, port: Option<u16>) -> EntityId {
        match port {
            Some(p) => within("net", host, &[addr.as_bytes(), &p.to_be_bytes()]),
            None => {
                let id = within("net-noport", host, &[addr.as_bytes()]);
                self.weak.insert(id);
                id
            }
        }
    }

    /// The machine a record names, as first spelled. A name that is too long
    /// or holds a control character is a dropped value. A missing name is only
    /// missing.
    pub fn host(&mut self, name: &str) -> Option<Arc<str>> {
        if name.is_empty() {
            return None;
        }
        if !is_name(name) {
            self.note_dropped();
            return None;
        }
        let known = self.hosts.entry(name.to_ascii_lowercase());
        Some(known.or_insert_with(|| name.into()).clone())
    }

    /// One source value was read, could not be converted, and was discarded.
    pub fn note_dropped(&mut self) {
        self.dropped.add(1);
    }

    /// One record was interpreted under a stated fallback assumption.
    pub fn note_assumption(&mut self) {
        self.assumed.add(1);
    }

    pub fn values_dropped(&self) -> u64 {
        self.dropped.value
    }

    pub fn assumed_records(&self) -> u64 {
        self.assumed.value
    }

    /// The accumulated counts with their overflow flags, for the declaration.
    pub fn dropped_accounting(&self) -> Counted {
        self.dropped
    }

    pub fn assumed_accounting(&self) -> Counted {
        self.assumed
    }

    /// Distinct entities keyed more weakly than the source offered. A `len`,
    /// so it cannot overflow a `u64`.
    pub fn weakly_keyed_entities(&self) -> u64 {
        self.weak.len() as u64
    }
}
