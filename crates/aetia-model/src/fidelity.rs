use std::fmt;

/// What a build qualified about its own output, persisted so the artifact
/// carries it after the build report has scrolled away.
///
/// **Three different units, never one measure.** One weakly keyed entity is
/// not better or worse than a thousand dropped attributes. These are not
/// summable, not comparable, and not a reliability score. There is
/// deliberately no `total()`.
///
/// **No `Default`, deliberately.** Every zero here is a claim an adapter made,
/// and `Fidelity::default()` would be a way to produce three of them without
/// making it -- the same silent-zeros hole that `Source::fidelity` having no
/// default body exists to close. A caller that means three zeros says so with
/// `unqualified()`, which is named for the assertion it makes. A struct that
/// derives `Default` around this one will not compile, which is the point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fidelity {
    /// Source attribute values the adapter read, could not convert, and
    /// discarded, counted per VALUE in THIS build: two unusable ports on one
    /// record is 2, and a duplicate record carrying the same unusable value
    /// counts again.
    ///
    /// A CONVERSION failure, not every discard. CADETS declares
    /// `AttrLoss::total()`, which covers the nine attributes its audit
    /// reaches -- `cid`, `startTimestampNanos`, a port, a `userId`, `cmdLine`,
    /// `localAddress`, `remoteAddress`, `username`, and an event's
    /// `predicateObjectPath` -- and nothing else. A value discarded because
    /// the model has nowhere to put it, such as an event's
    /// `predicateObjectPath` when the target is not a `File`, reaches no
    /// counter: that path converted successfully. Widening the counter to
    /// cover those would change what every published figure measured, so the
    /// counter stayed and this line narrowed.
    pub values_dropped: u64,
    /// Records interpreted under an explicit fallback assumption, counted
    /// where the assumption was applied whether or not the record went on to
    /// map. A read bound is not an assumption and never appears here.
    pub assumed_records: u64,
    /// Distinct entities whose identity used a weaker key than the source
    /// offered. A reference to an already-issued identity adds nothing.
    pub weakly_keyed_entities: u64,
}

/// One counter as an adapter accounted it: the running value, and whether an
/// accumulation into it overflowed.
///
/// The FLAG is the mechanism, deliberately. Saturating at `u64::MAX` and
/// reading that value back as "overflowed" would reserve an in-range count as
/// a sentinel, which is the collision class this project was already bitten by
/// once, in `NONE_U32`. A counter that overflowed says so in a field of its
/// own, and no value of `value` means anything other than itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counted {
    /// What the accumulation holds. Meaningless when `overflowed` is set: it
    /// is then whatever the last addition that fit left behind.
    pub value: u64,
    /// Set when a `checked_add` into `value` returned `None`.
    pub overflowed: bool,
}

impl Counted {
    /// A count taken whole from something that cannot overflow a `u64`, such
    /// as a `HashSet::len`, rather than accumulated one at a time.
    pub fn exact(value: u64) -> Self {
        Self {
            value,
            overflowed: false,
        }
    }

    /// Add `n`, recording an overflow instead of wrapping past it.
    ///
    /// Once set the flag is never cleared: the total is wrong from that point
    /// on however the rest of the build goes, and `Fidelity::checked_from`
    /// refuses it.
    pub fn add(&mut self, n: u64) {
        match self.value.checked_add(n) {
            Some(v) => self.value = v,
            None => self.overflowed = true,
        }
    }
}

impl From<u64> for Counted {
    /// A plain number declared as exact. Used where an adapter has nothing to
    /// accumulate — a counter it affirms as 0 — so the flag cannot be set.
    fn from(value: u64) -> Self {
        Self::exact(value)
    }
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
            "the {} fidelity counter overflowed as it was accumulated, so the \
             number this build would persist is not the number it counted; no \
             snapshot was written",
            self.counter
        )
    }
}

impl std::error::Error for FidelityError {}

impl Fidelity {
    /// No qualification occurred, as an assertion rather than a default.
    ///
    /// Reachable only from callers that are not production adapters: fixtures,
    /// test helpers and test-only `Source` implementations. The benchmark
    /// ingest path takes its adapter's own declaration instead. Adapters
    /// declare through `Source::fidelity`, which has no default body, so the
    /// adapter path cannot reach this by omission.
    pub fn unqualified() -> Self {
        // Written out rather than derived from `Default`, so that the one
        // construction allowed to produce three zeros is the one whose name
        // says it is asserting them.
        Self {
            values_dropped: 0,
            assumed_records: 0,
            weakly_keyed_entities: 0,
        }
    }

    /// The three counts, refusing any whose accumulation overflowed.
    ///
    /// The adapters do the checking: each one's accounting accumulates through
    /// `Counted::add`, which sets `overflowed` where a plain `+` would wrap,
    /// and this is where a set flag stops the build. A persisted counter that
    /// wrapped would be a stored lie, so no snapshot is written at all rather
    /// than one carrying a number nobody counted.
    ///
    /// A counter an adapter affirms without accumulating — CADETS's
    /// `assumed_records`, auditd's `values_dropped` — is passed as a plain
    /// `u64` and converts to an exact `Counted`, which has no flag to set.
    pub fn checked_from(
        values_dropped: impl Into<Counted>,
        assumed_records: impl Into<Counted>,
        weakly_keyed_entities: impl Into<Counted>,
    ) -> Result<Self, FidelityError> {
        let values_dropped = values_dropped.into();
        let assumed_records = assumed_records.into();
        let weakly_keyed_entities = weakly_keyed_entities.into();
        for (c, counter) in [
            (values_dropped, "values_dropped"),
            (assumed_records, "assumed_records"),
            (weakly_keyed_entities, "weakly_keyed_entities"),
        ] {
            if c.overflowed {
                return Err(FidelityError { counter });
            }
        }
        Ok(Self {
            values_dropped: values_dropped.value,
            assumed_records: assumed_records.value,
            weakly_keyed_entities: weakly_keyed_entities.value,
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
    /// fails instead. Reaching a real overflow is impossible at any trace size
    /// -- E3 is 13.9M records against a 2^64 ceiling -- so the flagged state is
    /// constructed directly, which is also the only thing a caller of this
    /// function can be asked to get right.
    #[test]
    fn an_overflowed_count_is_refused_and_names_the_counter() {
        let flagged = Counted {
            value: 9,
            overflowed: true,
        };
        for (f, counter) in [
            (Fidelity::checked_from(flagged, 0, 0), "values_dropped"),
            (Fidelity::checked_from(0, flagged, 0), "assumed_records"),
            (
                Fidelity::checked_from(0, 0, flagged),
                "weakly_keyed_entities",
            ),
        ] {
            let e = f.expect_err("an overflowed counter cannot be trusted");
            assert_eq!(e.counter, counter);
            assert!(format!("{e}").contains(counter), "{e}");
        }
    }

    /// `u64::MAX` is a COUNT, not a sentinel. Reserving it as one is the
    /// mechanism the design rejected, so a counter that legitimately reached
    /// it -- unreachable, but not reserved -- still constructs.
    #[test]
    fn the_ceiling_value_is_a_count_and_not_a_sentinel() {
        let f = Fidelity::checked_from(u64::MAX, 0, 0).expect("in range, and not flagged");
        assert_eq!(f.values_dropped, u64::MAX);
    }

    /// The accumulation itself, which is where the flag is set. A `+` here
    /// would wrap to 0 and persist a count of nothing for a build that
    /// counted everything.
    #[test]
    fn adding_past_the_ceiling_flags_instead_of_wrapping() {
        let mut c = Counted::exact(u64::MAX - 1);
        c.add(1);
        assert_eq!(c.value, u64::MAX);
        assert!(
            !c.overflowed,
            "the last addition that fits is not an overflow"
        );
        c.add(1);
        assert!(c.overflowed);
        assert_eq!(c.value, u64::MAX, "the value stops rather than wrapping");
    }
}
