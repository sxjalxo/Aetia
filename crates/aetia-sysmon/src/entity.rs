//! Identity for Sysmon entities.
//!
//! `ProcessGuid` is a genuinely unique process key, so unlike
//! `aetia-auditd` there is no generation tracking here: a pid is reused, a
//! GUID is not. Every key sits under its own domain tag so a file path and a
//! user name of the same text are different entities.

use aetia_model::{Counted, EntityId};
use std::collections::HashSet;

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

/// Identity issuing and the fidelity accounting that goes with it.
#[derive(Default)]
pub struct Identities {
    /// Weakly keyed ids already ISSUED, so a second reference adds nothing.
    /// Only an endpoint whose port was unusable lands here; a process never
    /// does, because its key is its GUID.
    weak: HashSet<EntityId>,
    /// Values read but not convertible, counted per value.
    dropped: Counted,
    /// Records interpreted under a stated assumption.
    assumed: Counted,
}

impl Identities {
    pub fn new() -> Self {
        Self::default()
    }

    /// A process is its `ProcessGuid`. Case is folded because a GUID is hex
    /// and its case carries no meaning; nothing else is normalised.
    pub fn process(guid: &str) -> EntityId {
        EntityId(hash128("process", &[guid.to_ascii_lowercase().as_bytes()]))
    }

    /// Windows paths and account names are case-insensitive, so case is
    /// folded in the KEY only; the caller keeps the original spelling in the
    /// node's attributes.
    pub fn file(path: &str) -> EntityId {
        EntityId(hash128("file", &[path.to_ascii_lowercase().as_bytes()]))
    }

    pub fn user(name: &str) -> EntityId {
        EntityId(hash128("user", &[name.to_ascii_lowercase().as_bytes()]))
    }

    /// An endpoint is address and port. With no usable port the id is keyed on
    /// the address alone, which merges every port of that address, so it is
    /// recorded as weakly keyed rather than passed off as the full key.
    pub fn endpoint(&mut self, addr: &str, port: Option<u16>) -> EntityId {
        match port {
            Some(p) => EntityId(hash128("net", &[addr.as_bytes(), &p.to_be_bytes()])),
            None => {
                let id = EntityId(hash128("net-noport", &[addr.as_bytes()]));
                self.weak.insert(id);
                id
            }
        }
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
