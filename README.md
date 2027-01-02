<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/aetia-lockup-white.svg">
    <img src="docs/assets/aetia-lockup-black.svg" alt="Aetia" width="320">
  </picture>
</h1>

[![CI](https://github.com/sxjalxo/Aetia/actions/workflows/ci.yml/badge.svg)](https://github.com/sxjalxo/Aetia/actions/workflows/ci.yml)

A provenance substrate for security telemetry: it turns a stream of system events
into an immutable graph you can ask causal questions of, and it is explicit about
what it could not use.

Aetia is **not** an attack detector. It is the layer underneath one — a
dependable, reusable way to construct and query security provenance, so that
tools built on top can argue about detection instead of about plumbing.

**Status: 0.9.2 is the latest release.** The model, the graph, the query engine, three
adapters — a DARPA Transparent Computing CDM18 and CDM20 reader, a Linux auditd
reader and a Windows Sysmon reader over `.evtx` files — and the CLI all exist and
are tested. CDM20 has been run over 24 of the 122 files of E5 CADETS, which hold both
of its attacks ([the E5 run](docs/e5-run.md)). An auditd log can also be
followed as it grows or read from a pipe, and a query answers as text, JSON,
Graphviz dot or GraphML.
[Limitations](docs/limitations.md) lists what does not exist yet. The synthetic benchmark workload has been *measured*
against the real E3 trace and does not resemble it, so its figures gate
regressions rather than predict real-trace behaviour — which is why the
harness can now be pointed at a real trace instead, and
[what it costs](docs/e3-run.md#what-it-costs-on-the-real-trace) is reported
from E3 itself, on one stated machine. This project does not publish
numbers whose meaning it cannot defend, and that figure is a measurement of one
laptop rather than a benchmark claim.

## At a glance

Run against the real DARPA Transparent Computing E3 CADETS trace, all three Avro
files, 3.17 GB, read as one logical trace.

| | |
|---|---|
| Records ingested | 13,911,713 |
| Graph | 518,402 nodes, 1,958,273 edges |
| Snapshot | 173,360,800 bytes, mmap-backed, every section checksum verified |
| Same trace, `--no-dedupe` | 6,562,855 edges, 306,893,472 bytes, identical answers |
| Malformed records | 0, on both passes — `--strict` would have passed |
| Build time | 1m45s default, 1m46s with no collapse (wall) — one machine, one run each |
| Ingest rate | 62,339 mapped events/sec, 28.7 MB/s, 1,447.5 MiB peak RSS (pre-collapse) |
| `why` over 21,371 nodes | 435 ms end to end as text on a default build with no depth budget, median of ten |
| Tests | 1,406, debug and release, gated in CI |

Every figure above was re-measured on 2027-01-02 at snapshot format 16, on the
machine named in
[the real-dataset run](docs/e3-run.md#re-measured-on-2027-01-02). The graph has grown
four times over. A unix socket that CDM reports as a file is now a `UnixSocket` with
edges of its own, so 69.6% of this trace's nodes are sockets, and a privilege
transition is an edge rather than a gap: together those turned 91,456 events that
were reported as lost causality into edges -- 28,274 connects and accepts on a
unix socket and 63,182 privilege transitions, less the seven executes of a
socket that a socket cannot have. Three acts followed, 16,620 events that were
counted as gaps in every build before them: 2,986 hard links, 1,544 signals and
12,090 changes of a file's mode, owner or times. Then every process gained the
user it was started under, from its own subject record: 73,849 more `RunsAs`
edges over the same 20 users, where only the 32,966 processes that CHANGED
identity had one before. The answer above is larger because it now carries all of
them, and what CDM reports and this reader still does not map carries no flow at
all.

Ground-truth evaluation was first executed on 2026-12-05 at `0bba8b7`:
labelled-entity recall of **7 of 7 in 1 of 4 scenarios**, over a result of 7,301
nodes. The current build finds the same 7, over a result of 21,375, because it
follows messages between processes that the earlier one could not. `7 of 7` is never to be quoted without `1 of 4 scenarios` beside it — the
other three scenarios' attack paths are absent from the published trace, which is
a property of the dataset rather than of Aetia. The full record, with the commit
behind every figure, is in [the real-dataset run](docs/e3-run.md), and what bounds
it is in [Limitations](docs/limitations.md).

On E5 CADETS, over 240,000,000 records, both attacks are evaluated: **13 of 13 in 2
of 2 scenarios**, with 4 further labels the trace holds no record of. The answer to
the second attack is large, 193,007 of 3,303,535 nodes, and
[the E5 run](docs/e5-run.md#the-attacks) says what that means.

## The two claims

Everything here follows from two properties, and both are enforced by tests
rather than asserted in prose.

**A traversal respects time.** An edge may only extend a path if it happened
after the edge that reached its source. A process that wrote a file at 10:00 and
read a secret at 10:05 did not leak that secret into the file, and `why` on the
file will not say it did. The decisive test is a fixture called
`false-dependency`, defined by an edge that must be *absent*: it passes under a
time-respecting walk and fails under a time-blind one. All three adapters have a
version of it, over three unrelated telemetry formats, and breaking the
substrate's time comparison fails all three.

**A dropped record is counted and reported, never silently discarded.** Real
telemetry contains records an adapter cannot map — unknown entity types,
bookkeeping events, damaged rows. Dropping one silently produces a confidently
wrong answer, which is worse than a missing feature. So every record that cannot
be used lands in a counter, every counter reaches a human, and a query answer
that stops because data was missing says so: it reports a *severed frontier*
rather than calling that node a root.

## Build and test

Requires a stable Rust toolchain; `rust-toolchain.toml` pins the channel and
components, so `rustup` will fetch what is needed.

```bash
cargo build --release
cargo test --workspace
```

The binary is `target/release/aetia`.

## Try it

No sample trace is committed — the DARPA TC E3 data is gigabytes behind a
third-party download, and vendoring it is neither legal nor useful. The benchmark
generates a synthetic CDM trace and leaves it on disk, so there is something to
build without obtaining anything:

```bash
cargo build --release
./target/release/aetia bench all --quick -o /tmp/results.json
./target/release/aetia build /tmp/bench-work/synthetic-5000-42.bin -o /tmp/sample.aetia
./target/release/aetia why /tmp/sample.aetia pid:1001
```

The `build` command prints the drop-accounting report, which is the thing worth
reading, and `why` returns the backward closure over a time-respecting walk with
every terminal classified. [Using Aetia](docs/usage.md) walks through both, and
explains the one surprising line in that report.

A trace can hold several machines, each with its own `/etc/passwd`. `aetia inspect`
lists them, an answer says which one each node is on, and `--host` picks one to ask about.

## Documentation

| | |
|---|---|
| [Why we refused CPR merging](docs/why-we-refused-cpr-merging.md) | Where lossless and lossy graph reduction divide, and what the fidelity counters replace it with |
| [Why adding one node kind breaks the snapshot format](docs/why-adding-one-node-kind-breaks-the-format.md) | What a format break cost, and what it bought |
| [Using Aetia](docs/usage.md) | The commands, what each one does, and the crate layout |
| [The real-dataset run](docs/e3-run.md) | The E3 CADETS figures and the edge-deduplication measurement |
| [The E5 run](docs/e5-run.md) | Real CDM20 through the reader: the assumptions it disproved, and both CADETS attacks evaluated |
| [The Sysmon runs](docs/sysmon-run.md) | One real Sysmon file, and one that three machines forwarded to, through the adapter: parsing and mapping checked, with no recall or precision figure and why |
| [Limitations](docs/limitations.md) | What has not been built, and what the published figures cannot be read as |
| [docs/design.md](docs/design.md) | The specification |
| [CONTRIBUTING.md](CONTRIBUTING.md) | The five gates, the house rules, and how to open a pull request |
| [CHANGELOG.md](CHANGELOG.md) | What each version changed, and which of the seven schema versions moved |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability, and what counts as one here |

`docs/design.md` is binding: where this README and the specification disagree,
the specification is right and the README is a bug.

## Contributing

Issues, questions and pull requests are welcome, including ones that only point
out that something here is wrong. Start with [CONTRIBUTING.md](CONTRIBUTING.md),
and note that `main` is protected: every change arrives through a pull request
that passes the five gates. Participation is under the
[Contributor Covenant](CODE_OF_CONDUCT.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
