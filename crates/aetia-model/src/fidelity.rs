use std::fmt;

/// What a build qualified about its own output, persisted so the artifact
/// carries it after the build report has scrolled away.
///
/// **Three different units, never one measure.** One weakly keyed entity is
/// not better or worse than a thousand dropped attributes. These are not
/// summable, not comparable, and not a reliability score. There is
/// deliberately no `total()`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fidelity {
    /// Source attribute values the adapter read and discarded, counted per
    /// VALUE in THIS build: two unusable ports on one record is 2, and a
    /// duplicate record carrying the same unusable value counts again.
    pub values_dropped: u64,
    /// Records interpreted under an explicit fallback assumption, counted
    /// where the assumption was applied whether or not the record went on to
    /// map. A read bound is not an assumption and never appears here.
    pub assumed_records: u64,
    /// Distinct entities whose identity used a weaker key than the source
    /// offered. A reference to an already-issued identity adds nothing.
    pub weakly_keyed_entities: u64,
}

/// A counter that cannot be trusted, named so an operator knows which.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FidelityError {
    pub counter: &'static str,
}

impl fmt::Display for FidelityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the {} fidelity counter reached its ceiling, so the number this \
             build would persist is not the number it counted; no snapshot was \
             written",
            self.counter
        )
    }
}

impl std::error::Error for FidelityError {}

impl Fidelity {
    /// No qualification occurred, as an assertion rather than a default.
    ///
    /// Reachable only from callers that are not production adapters: the
    /// synthetic benchmark builder, fixtures and test helpers. Adapters
    /// declare through `Source::fidelity`, which has no default body, so the
    /// adapter path cannot reach this by omission.
    pub fn unqualified() -> Self {
        Self::default()
    }

    /// The three counts, refusing any that saturated.
    ///
    /// This is a backstop at the `Fidelity` boundary, not a discipline the
    /// adapters follow: their per-counter sums are plain additions (for CADETS,
    /// `AttrLoss::total`), whose overflow is unreachable at any real trace
    /// size. `u64::MAX` is treated as "not a count" because it is the value a
    /// saturated or wrapped counter would most plausibly show, and persisting
    /// it would store a number nobody counted.
    pub fn checked_from(
        values_dropped: u64,
        assumed_records: u64,
        weakly_keyed_entities: u64,
    ) -> Result<Self, FidelityError> {
        for (n, counter) in [
            (values_dropped, "values_dropped"),
            (assumed_records, "assumed_records"),
            (weakly_keyed_entities, "weakly_keyed_entities"),
        ] {
            if n == u64::MAX {
                return Err(FidelityError { counter });
            }
        }
        Ok(Self {
            values_dropped,
            assumed_records,
            weakly_keyed_entities,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Zero means the caller established that nothing was qualified, which is
    /// why the constructor is named for the claim it makes.
    #[test]
    fn unqualified_is_three_zeros() {
        let f = Fidelity::unqualified();
        assert_eq!(f.values_dropped, 0);
        assert_eq!(f.assumed_records, 0);
        assert_eq!(f.weakly_keyed_entities, 0);
    }

    /// Three units, three fields: a transposition here would be invisible to
    /// a test that only checked a total, which is one reason there is no
    /// total.
    #[test]
    fn checked_from_carries_each_count_to_its_own_field() {
        let f = Fidelity::checked_from(7, 2, 1).expect("in range");
        assert_eq!(f.values_dropped, 7);
        assert_eq!(f.assumed_records, 2);
        assert_eq!(f.weakly_keyed_entities, 1);
    }

    /// A persisted counter that wrapped would be a stored lie, so the build
    /// fails instead. Unreachable in practice: E3 is 13.9M records against a
    /// 2^64 ceiling.
    #[test]
    fn an_overflowed_count_is_refused_and_names_the_counter() {
        let e = Fidelity::checked_from(u64::MAX, 1, 0)
            .expect_err("a saturated counter cannot be trusted");
        assert!(format!("{e}").contains("values_dropped"), "{e}");
        let e = Fidelity::checked_from(0, 0, u64::MAX).expect_err("also refused");
        assert!(format!("{e}").contains("weakly_keyed_entities"), "{e}");
    }
}
