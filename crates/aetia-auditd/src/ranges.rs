//! A set of numbers kept as its unbroken runs.

use std::collections::BTreeMap;

#[derive(Default)]
pub(crate) struct Ranges {
    /// The last number of each run, by its first. No two runs touch.
    runs: BTreeMap<u64, u64>,
    len: u64,
}

impl Ranges {
    pub(crate) fn contains(&self, n: u64) -> bool {
        let below = self.runs.range(..=n).next_back();
        below.is_some_and(|(_, &last)| last >= n)
    }

    pub(crate) fn insert(&mut self, n: u64) {
        if self.contains(n) {
            return;
        }
        self.len += 1;
        let after = n.checked_add(1).and_then(|next| self.runs.remove(&next));
        let last = after.unwrap_or(n);
        match self.runs.range_mut(..n).next_back() {
            Some((_, end)) if *end + 1 == n => *end = last,
            _ => {
                self.runs.insert(n, last);
            }
        }
    }

    /// How many numbers it holds.
    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    /// How many runs they form, which is what it costs to keep them.
    pub(crate) fn ranges(&self) -> u64 {
        self.runs.len() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn of(numbers: &[u64]) -> Ranges {
        let mut r = Ranges::default();
        for &n in numbers {
            r.insert(n);
        }
        r
    }

    #[test]
    fn neighbours_share_a_range_in_any_order() {
        for order in [[1, 2, 3], [3, 2, 1], [1, 3, 2], [2, 1, 3]] {
            let r = of(&order);
            assert_eq!((r.len(), r.ranges()), (3, 1), "{order:?}");
        }
        let r = of(&[1, 3, 5, 5, 3]);
        assert_eq!((r.len(), r.ranges()), (3, 3));
    }

    /// A serial is any 64-bit number the log writes.
    #[test]
    fn both_ends_of_the_number_line_are_held() {
        let r = of(&[0, u64::MAX, u64::MAX - 1, 1, u64::MAX]);
        assert_eq!((r.len(), r.ranges()), (4, 2));
        assert!(r.contains(0) && r.contains(1) && r.contains(u64::MAX - 1));
        assert!(r.contains(u64::MAX));
        assert!(!r.contains(2) && !r.contains(u64::MAX - 2));
    }

    #[test]
    fn it_answers_as_a_plain_set_does() {
        let mut x = 0x9E37_79B9_7F4A_7C15_u64;
        // Crowded, so that most join a range, and then sparse.
        for spread in [40, 150, 4_000] {
            let (mut r, mut plain) = (Ranges::default(), BTreeSet::new());
            for _ in 0..400 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let n = x % spread;
                assert_eq!(r.contains(n), plain.contains(&n));
                r.insert(n);
                plain.insert(n);
                let gaps = plain.iter().zip(plain.iter().skip(1));
                let runs = 1 + gaps.filter(|(a, b)| **a + 1 != **b).count();
                assert_eq!((r.len(), r.ranges()), (plain.len() as u64, runs as u64));
            }
            assert!((0..spread).all(|n| r.contains(n) == plain.contains(&n)));
        }
    }
}
