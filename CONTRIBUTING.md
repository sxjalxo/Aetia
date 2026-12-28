# Contributing to Aetia

Thanks for looking. Issues, questions and pull requests are all welcome,
including ones that only point out that something here is wrong.

## Before you start

`docs/design.md` is the specification, and it is binding: where the code, the
README or this file disagree with it, the specification is right and the other
one is a bug. It is long, but you only need the sections your change touches,
and they are cross-referenced.

For anything larger than a bug fix, open an issue first and describe what you
want to change. A design conversation before the code is cheaper for both of us
than a review that ends in a rewrite.

## The five gates

Every change has to pass all five, locally, before review. CI runs the same ones
on every pull request.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --release
cargo run --release -p aetia-cli -- bench all --quick \
  --out bench/results.json --baseline bench/baselines/quick.json
```

The release test run is a separate gate rather than a repetition: optimisation
and the absence of debug assertions change behaviour, and a release-only
regression is a real class of defect.

The benchmark gate has to print `baseline: matches` for its deterministic
metrics. If your change legitimately moves one of them, say so in the pull
request and explain why the new value is correct; re-blessing a baseline is a
reviewed decision, not a mechanical step. Machine-dependent figures such as wall
time are written to `results.json` and not asserted.

Two notes on running the tests. `cargo test` stops after the first failing test
binary, so use `--no-fail-fast` when you want the whole picture. And
`damaged_input.rs` runs a few hundred damaged files; after a change to a reader,
run more, with `AETIA_DAMAGED_CASES=20000` or by starting the `ci` workflow by hand,
which does so on Linux under a memory limit.

## House rules

These are the ones most likely to surprise you.

**No new dependencies.** The dependency set is fixed in `docs/design.md` §3. A
change that needs a new crate needs a design discussion first.

**A dropped record is counted and reported, never silently discarded.** Every
record an adapter cannot map lands in a counter, and every counter reaches a
human. A query answer that stops because data was missing says so, by reporting
a severed frontier rather than calling that node a root. Code that swallows an
unusable record will not be merged, however small the case looks.

**Traversals respect time.** An edge may only extend a path if it happened after
the edge that reached its source. All three adapters have a
`false-dependency` test, defined by an edge that must be absent: it passes under
a time-respecting walk and fails under a time-blind one. Keep it passing.

**No number goes into the README or the docs unless its meaning can be
defended.** If you measure something, say what configuration produced it, on
what input, at what commit, and what it cannot be read as. "One observation on
one machine" is an acceptable thing to write; a throughput claim derived from
the synthetic workload is not, because that workload has been measured against
the real trace and does not resemble it.

**The seven schema versions are independent.** The snapshot format version, and
the query, inspect, bench, eval, label-file and export document versions, each
move for their own reasons. Never assume a change to one implies a change to
another, and never bump one without a reason specific to it. The snapshot format
is checked with a strict `!=`: there is no migration path, by design. A change
that moves any of the seven gets a `CHANGELOG.md` entry saying which one moved
and what a reader of the old version will no longer find, because the version
number alone tells a consumer that something changed and not what.

**Exit codes are a public contract.** 0 success, 1 operational or internal
error, 2 the selector matched nothing, 3 the answer is incomplete.

## Tests

Write the failing test first, watch it fail for the reason you expect, then make
it pass. A test that passes against a deliberately broken implementation is
worse than no test, so when you add one, break the code under it once and check
that the test notices. Say in the pull request that you did.

There is a single test suite. Don't split it into fast and slow tiers.

## Commits and pull requests

Commit subjects are written in the present tense and describe what the change
makes true, prefixed with its kind:

```
feat: a scenario can declare itself outside a dataset's coverage
fix: the CADETS adapter refuses a CDM version it cannot read
docs: the ground-truth gate has run
```

`main` is protected. All changes arrive through a pull request, including the
maintainer's. Keep the pull request description about what changed and why, with
the evidence that it works: the gate output, or the measurement, or the test you
broke on purpose.

## Reporting a security issue

Don't open a public issue. See [SECURITY.md](SECURITY.md).

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).

## Licence

Contributions are accepted under [Apache-2.0](LICENSE), the same licence as the
project.
