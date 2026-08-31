use std::collections::HashMap;

/// Index into the interner's blob. `NONE` means "absent", not "empty string".
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StringId(pub u32);

impl StringId {
    pub const NONE: StringId = StringId(u32::MAX);

    pub fn is_none(self) -> bool {
        self == StringId::NONE
    }
}

/// Assigns string ids in first-seen order.
///
/// The `offsets` vector, not the hash map, is the serialization order. Walking
/// the map instead would make snapshots differ between runs over identical
/// input.
#[derive(Clone, Debug, Default)]
pub struct StringInterner {
    map: HashMap<String, StringId>,
    blob: String,
    /// `offsets[i]..offsets[i + 1]` bounds string `i`; always starts with `0`.
    offsets: Vec<u32>,
}

impl StringInterner {
    pub fn intern(&mut self, s: &str) -> StringId {
        if let Some(id) = self.map.get(s) {
            return *id;
        }
        if self.offsets.is_empty() {
            self.offsets.push(0);
        }
        let id = StringId(self.len() as u32);
        self.blob.push_str(s);
        // Format ceiling: string offsets are u32 on disk, so a blob past
        // 4 GiB would truncate silently and every offset after it would point
        // into the wrong bytes. Stated here rather than discovered later.
        debug_assert!(
            self.blob.len() <= u32::MAX as usize,
            "string blob exceeds the u32 offset ceiling ({} bytes)",
            self.blob.len()
        );
        self.offsets.push(self.blob.len() as u32);
        self.map.insert(s.to_string(), id);
        id
    }

    pub fn intern_opt(&mut self, s: Option<&str>) -> StringId {
        match s {
            Some(s) => self.intern(s),
            None => StringId::NONE,
        }
    }

    /// Read-back over the interner's own offsets. No production caller: the
    /// frozen graph reads strings from its columns through `Graph::string`,
    /// not from the interner. Kept for the tests below, which use it to pin
    /// the offset bookkeeping that snapshot determinism rests on.
    #[cfg(test)]
    pub fn get(&self, id: StringId) -> Option<&str> {
        let i = id.0 as usize;
        if id.is_none() || i + 1 >= self.offsets.len() {
            return None;
        }
        let (start, end) = (self.offsets[i] as usize, self.offsets[i + 1] as usize);
        Some(&self.blob[start..end])
    }

    pub fn len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn blob(&self) -> &str {
        &self.blob
    }

    pub fn offsets(&self) -> &[u32] {
        &self.offsets
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_assigned_in_first_seen_order_and_deduplicated() {
        let mut si = StringInterner::default();
        let a = si.intern("/tmp/vUgefal");
        let b = si.intern("/usr/bin/wget");
        let a_again = si.intern("/tmp/vUgefal");

        assert_eq!(a, StringId(0));
        assert_eq!(b, StringId(1));
        assert_eq!(a_again, a);
        assert_eq!(si.len(), 2);
    }

    #[test]
    fn get_returns_the_original_text() {
        let mut si = StringInterner::default();
        let a = si.intern("alpha");
        let b = si.intern("beta");
        assert_eq!(si.get(a), Some("alpha"));
        assert_eq!(si.get(b), Some("beta"));
        assert_eq!(si.get(StringId::NONE), None);
        assert_eq!(si.get(StringId(7)), None);
    }

    #[test]
    fn intern_opt_maps_none_to_the_none_sentinel() {
        let mut si = StringInterner::default();
        assert_eq!(si.intern_opt(None), StringId::NONE);
        assert_eq!(si.intern_opt(Some("x")), StringId(0));
        assert_eq!(si.len(), 1);
    }

    /// Serialization walks the offsets vector, never a hash map, so identical
    /// input order always produces identical blob bytes.
    #[test]
    fn blob_and_offsets_follow_insertion_order() {
        let mut si = StringInterner::default();
        si.intern("aa");
        si.intern("b");
        si.intern("aa");
        si.intern("ccc");

        assert_eq!(si.blob(), "aabccc");
        assert_eq!(si.offsets(), &[0, 2, 3, 6]);
    }

    #[test]
    fn two_interners_fed_the_same_order_agree_byte_for_byte() {
        let feed = ["x", "yy", "x", "zzz", "yy"];
        let mut first = StringInterner::default();
        let mut second = StringInterner::default();
        for s in feed {
            first.intern(s);
            second.intern(s);
        }
        assert_eq!(first.blob(), second.blob());
        assert_eq!(first.offsets(), second.offsets());
    }
}
