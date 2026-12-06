## What this changes

<!-- What the change makes true, and why. Link the issue if there is one. -->

## Evidence it works

<!--
Not "tests pass" on its own. Something a reviewer can check:
the gate output, the measurement, or the test you broke on purpose to
confirm it notices.
-->

## Gates

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `cargo test --workspace --release`
- [ ] `aetia bench all --quick --baseline bench/baselines/quick.json` reports `baseline: matches`

## Checklist

- [ ] No new dependencies, or a design discussion happened first.
- [ ] `docs/design.md` updated if this changes anything it specifies.
- [ ] Any new number in the docs says what produced it and what it cannot be read as.
- [ ] Schema versions bumped only for reasons specific to each one, if at all.
- [ ] Every unusable record still reaches a counter.

## Anything a reviewer should look at hardest

<!-- Where you're least sure. Saying so is useful, not a weakness. -->
