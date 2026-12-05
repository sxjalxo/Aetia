# Aetia

[![CI](https://github.com/sxjalxo/Aetia/actions/workflows/ci.yml/badge.svg)](https://github.com/sxjalxo/Aetia/actions/workflows/ci.yml)

A provenance substrate for security telemetry: it turns a stream of system events
into an immutable graph you can ask causal questions of, and it is explicit about
what it could not use.

Aetia is **not** an attack detector. It is the layer underneath one — a
dependable, reusable way to construct and query security provenance, so that
tools built on top can argue about detection instead of about plumbing.

## At a glance

Run against the real DARPA Transparent Computing E3 CADETS trace — all three
Avro files, 3.17 GB, read as one logical trace. The record figures
were first recorded at commit `61d1606` and re-measured identically at commit
`55ed477`, the format 6 binary quoted here, which is also where the plain
(`--no-dedupe`) row was measured. The deduplicated rows were measured on the
branch that made the collapse the default. `aetia build` collapses duplicate
edges by default, so the first three rows are what a build produces today;
`--no-dedupe` keeps every edge, which is what the first run recorded. That
plain row is larger than the first run's 267,189,680 bytes because the format
has since gained a per-edge offset index.

| | |
|---|---|
| Records ingested | 13,911,713 |
| Graph | 503,726 nodes, 1,761,817 edges |
| Snapshot | 159,871,472 bytes, mmap-backed, every section checksum verified |
| Same trace, `--no-dedupe` | 6,336,441 edges, 292,535,536 bytes, identical answers |
| Malformed records | 0, on both passes — `--strict` would have passed |
| Build time | 1m37s at `61d1606`, a build with no collapse (one observation, not a benchmark) |
| Tests | 723, debug and release, gated in CI |

Details, including the motivating query's answer, are under
[The real-dataset run](#the-real-dataset-run).

**Status: v0.1, in development.** The model, the graph, the query engine, two
adapters — a DARPA Transparent Computing CDM18 reader and a Linux auditd reader —
and the CLI all exist and are tested. What does not exist yet is listed under
[Limitations](#limitations), and the headline absence is a published throughput
figure: the benchmark harness exists and CI gates its deterministic metrics, but
its synthetic workload has now been *measured* against the real E3 trace and
does not resemble it in shape, so its figures gate regressions rather than
predict real-trace behaviour. This project does not publish numbers whose
meaning it cannot defend.

## The two claims

Everything here follows from two properties, and both are enforced by tests
rather than asserted in prose.

**A traversal respects time.** An edge may only extend a path if it happened
after the edge that reached its source. A process that wrote a file at 10:00 and
read a secret at 10:05 did not leak that secret into the file, and `why` on the
file will not say it did. The decisive test is a fixture called
`false-dependency`, which is defined by an edge that must be *absent*: it passes
under a time-respecting walk and fails under a time-blind one. It now exists for
both adapters, over two unrelated telemetry formats, and breaking the substrate's
time comparison fails both under the same test name.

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
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check
```

The binary is `target/release/aetia`.

## Using it

```
aetia build    <input>... -o snapshot.aetia [--source cadets|auditd] [--strict] [--limit N] [--schema S] [--no-dedupe]
aetia inspect  snapshot.aetia [--verify] [--format text|json]
aetia why      snapshot.aetia <selector> [--at T] [--format text|json|dot]
aetia impact   snapshot.aetia <selector> [--at T]
aetia ancestors | descendants | path
aetia bench    <build|all> -o results.json [--baseline P] [--scale N] [--seed N] [--iterations N] [--quick]
aetia eval     --snapshot S --labels L [--out P] [--format text|json]
```

`aetia build` ingests a CDM18 Avro trace, or a Linux audit log with
`--source auditd`, into a snapshot — an mmap-backed file whose adjacency is read
without parsing anything at query time. A CDM18 trace may be split across
several files: name them in stream order and they are read as one logical trace
(auditd takes a single log). Record ordinals then run continuously across the
whole trace, and the snapshot stores the inputs it was built from — each file
name with the number of records read from it — so an ordinal can be resolved
back to a file without knowing what was on the command line. `aetia inspect`
prints that list. The build summary is the drop-accounting report, and it is
meant to be read rather than skimmed.

A build collapses duplicate edges by default — see
[Edge deduplication](#edge-deduplication-measured-on-the-same-trace) — and
`--no-dedupe` turns that off. `--dedupe` is still accepted, so an existing
command line keeps working; it now asks for what already happens. Passing both
is a usage error rather than a silent precedence rule.

`aetia eval` scores a snapshot against a ground-truth label file and reports
**labelled-entity recall** — of the entities a label file names, how many a
scenario's anchor query returned — beside the result size that makes it
interpretable. Both inputs are required: it never falls back to generated data.
It reports **no precision**, deliberately and for a stated reason, and it says
"not measurable" rather than `0 of 0` when nothing was measured. The committed
label file is `eval/cadets-e3.json`, 36 entities transcribed by hand from the
DARPA TC E3 ground-truth report; `docs/design.md` §9 is the binding description,
including what the figure cannot be read as.

**It has now been run once against the real E3 snapshot, and the figure covers
1 of 4 scenarios.** §3.1 — the one evaluated of the four — reported a
labelled-entity recall of **7 of 7** over a result of 7,301 nodes, with zero
unresolved and zero malformed selectors; §3.8, §3.13 and §3.14 reported
`NOT EVALUATED` and the run exited 1, because the attack paths they anchor on
are absent from the published trace. That is a
property of the dataset, not of Aetia: exact-string counts over the three raw
Avro inputs find `/tmp/grain`, `/tmp/XIM`, `/tmp/done.so` and `/tmp/pEja72mA`
**zero** times each, while §3.1's `/tmp/vUgefal` and `/var/log/devc` are present
and both resolved. **`7 of 7` is never to be quoted without `1 of 4 scenarios`
beside it** — it is 7 of the file's 36 entities in one of its four scenarios,
not a verdict on Aetia's retrieval on E3. See [Limitations](#limitations) and
`docs/design.md` §9 and §10.

Having a measurement mechanism is not the same as having measured, so the two
are tabulated apart:

| | |
|---|---|
| `aetia eval` implementation | shipped |
| 36 transcribed labels | committed, with each judgement recorded in the file |
| Recall and result-size reporting | implemented |
| Precision reporting | excluded on purpose, reason in the document |
| **Ground-truth evaluation gate** | **executed**, 2026-12-05 at `0bba8b7`: **1 of 4 scenarios** evaluated, **7 of 7** in §3.1, three `NOT EVALUATED`, exit 1 |
| Dataset coverage of the four transcribed scenarios | one; the other three days' attack paths are absent from the published trace |
| Figure-derived labels | none; the report's 21 figures were never read |
| Total-absence semantics | deferred, needs its own design pass |
| Scenario self-declared outside a dataset's coverage | in the label schema (version 2), checked rather than trusted; `eval/cadets-e3.json` declares §3.8, §3.13 and §3.14, each with its evidence, so a re-run reports **1 of 4 scenarios** evaluated, three `NOT COVERED`, the same **7 of 7**, and exit 0 |

Everything above the gate row describes committed artifacts and is reproducible
from this repository. The gate row is *executed*, which is not *passed*: it ran
and reported truthfully, and what it reported includes that this dataset
supports one of the four scenarios. So the figure is a claim about Aetia's
retrieval behaviour on §3.1 of real telemetry, and about nothing wider.

## Try it in three commands

No sample trace is committed — the DARPA TC E3 data is gigabytes behind a
third-party download, and vendoring it is neither legal nor useful. But the
benchmark generates a synthetic CDM trace and leaves it on disk, so there is
something to build without obtaining anything:

```bash
cargo build --release
./target/release/aetia bench all --quick -o /tmp/results.json
./target/release/aetia build bench/bench-work/synthetic-5000-42.bin -o /tmp/sample.aetia
```

That last command prints the drop-accounting report, which is the thing worth
reading:

```
nodes: 200   edges: 4533
node kinds: Process 50   File 150
edge kinds: Spawn 49   Write 2500   Read 2500
pass one: records: 5449   entities: 300   unsupported: 0   malformed: 0   duplicates: 0   kind conflicts: 0
events seen: 5149   mapped: 5049   dropped: 0   malformed: 0   unsupported: 100
attribute conflicts: 0   kind collisions: 0   duplicate edges: 4527
severed nodes: 67 (inbound 40, outbound 27; ...)
unattributable drops: 110 (...)
EDGES DEDUPLICATED: edges identical in src, dst, kind and ts were collapsed into one keeping every source offset, so `duplicate edges` above was counted before the collapse and may exceed the edge count. No record was discarded.
  unsupported events: 50 x EVENT_WRITE whose object was never defined
  unsupported events: 50 x EVENT_WRITE whose subject was never defined
read: complete
```

The generator deliberately emits unmappable records, so drop accounting is under
test rather than merely present: 100 events could not be used, every one is
counted with its reason, and 67 nodes are marked as having lost an edge.

`edges: 4533` against `mapped: 5049` is the default collapse, not a loss: 516
of those events repeated an earlier one in all four of source, destination, kind
and timestamp, and each such group is now one edge carrying every one of their
source offsets. The same command with `--no-dedupe` prints `edges: 5049` and no
`EDGES DEDUPLICATED` line; nothing else in the report moves. Then ask a
question:

```bash
./target/release/aetia why /tmp/sample.aetia pid:1001
```

`why` returns the backward closure over a time-respecting walk, with every
terminal classified: a genuine `[root]`, a `[truncated frontier]` where a budget
stopped the walk, or a `[severed frontier]` where records the adapter could not
use would have continued it. `complete: false` means this answer stops somewhere
it should not — never merely that the input had drops.

For real data, `docs/design.md` Appendix A is the runbook for DARPA TC E3 and
Appendix C is the same for a Linux audit log you capture yourself. For
development, `aetia-fixtures` generates CDM and auditd traces programmatically,
including the scalable synthetic one used above.

## Layout

| Crate | Responsibility |
|---|---|
| `aetia-model` | The canonical event model: entities, edge kinds, the direction table, the ingest report |
| `aetia-graph` | Construction and storage: the builder, the frozen CSR graph, the mmap snapshot format |
| `aetia-query` | Traversal: `why`, `impact`, `ancestors`, `descendants`, `path`, with budgets |
| `aetia-cadets` | The DARPA TC CDM18 adapter, in two passes over the input |
| `aetia-auditd` | The Linux auditd adapter: `ENRICHED` and `RAW` logs, grouped by audit serial, with every entity id synthesised |
| `aetia-fixtures` | Scenario, CDM and auditd trace fixtures, including a seeded synthetic generator |
| `aetia-cli` | The `aetia` binary |
| `aetia-bench` | Measurement: the seeded synthetic workload, the instrumented ingest loop, graph and query statistics, and the baseline gate |
| `aetia-eval` | Retrieval evaluation: the ground-truth label schema and loader, labelled-entity recall, and the evaluation document |

`docs/design.md` is the specification. It is binding: where this README and the
specification disagree, the specification is right and the README is a bug.

## The real-dataset run

`docs/design.md` §10 makes a run against DARPA Transparent Computing E3 CADETS a
documented manual gate. **Both halves have now been executed.** The ingest half
ran at commit `61d1606`, over the whole `ta1-cadets-e3-official` topic — all
three Avro files, 3.17 GB, read as one logical trace. The evaluation half ran on
2026-12-05 at `0bba8b7`, on a format 6 rebuild from the same three inputs
(503,726 nodes, 1,761,817 edges, 159,871,472 bytes, `read: complete`): **1 of 4
scenarios** evaluated, **7 of 7** in §3.1 over 7,301 nodes, three
`NOT EVALUATED`, exit 1. See [Using it](#using-it) for what that figure means
and [Limitations](#limitations) for what bounds it.

```
inputs: 3
  1: ta1-cadets-e3-official.bin   (5,000,000 records)
  2: ta1-cadets-e3-official.bin.1 (5,000,000 records)
  3: ta1-cadets-e3-official.bin.2 (3,911,713 records)

pass one: records 13,911,713   entities 963,054   unsupported 33,063
          malformed 0   duplicates 0   kind conflicts 0
events seen 12,915,596   mapped 6,336,441   dropped 0   malformed 0
          unsupported 6,579,155
nodes 503,726   edges 6,336,441
  Process 74,131   File 404,420   NetworkEndpoint 13,831   Pipe 11,344
attribute conflicts 583,836   kind collisions 0   duplicate edges 5,104,753
severed nodes 36,414 (inbound 33,517, outbound 14,465)
unattributable drops 61,416
read: complete
```

Snapshot: 267 MB. `aetia inspect --verify` reports every section checksum
matching. **`--strict` would have passed**: zero malformed on both passes, zero
kind conflicts, zero rejected events, and a complete read.

That run predates the default collapse, so its 6,336,441 edges are the figure
`--no-dedupe` reproduces today; the next subsection carries both configurations
against the same three inputs. The record, drop and severance counts above are
the same either way, because every one of them is counted before any collapse.

Every one of the 6.58M unsupported events is an accounted gap, not damage —
`EVENT_CLOSE` 1.97M, `EVENT_FCNTL` without a predicate 1.46M, `EVENT_LSEEK`
1.27M, `EVENT_OPEN` 1.23M and so on. **No `whose subject was never defined` or
`whose object was never defined` drop appears at all**, which is the evidence
that reading the three files as one trace worked: built separately, parts 2 and 3
would be full of them, and those are classed as damage.

Then the question the project exists to answer, on the attack artifact the TA5.1
ground-truth report names:

```
aetia why cadets-e3.aetia path:/tmp/vUgefal
```

One entity matched, at `2018-04-06T15:33:43Z` — inside the TA5.1 "Nginx Backdoor
w/ Drakon In-Memory" window. The closure covers 7,296 nodes in either build;
it holds 280,584 edges in a `--no-dedupe` build and 104,110 in the default
one, which still carries all 280,584 offsets, and the verdict is:

```
complete: false   roots: 1105   truncated: 0   severed: 11
```

`complete: false` is the honest answer, not a failure. All eleven severed
frontiers carry the same reason, `EVENT_CREATE_OBJECT on Pipe` — the modelling
gap already described under [Limitations](#limitations), where the fork edge
carries the causal link so pipe creation is deliberately not an edge. Nothing
here is damaged input.

The 1m37s wall clock for 13.9M records is one observation on one machine, not a
benchmark, and no throughput figure is claimed from it.

### Edge deduplication, measured on the same trace

**This is now what `aetia build` does by default.** It collapses edges identical
in **all four** of source, destination, kind and timestamp into one edge that
keeps every one of their source offsets. Edges that differ in timestamp are
never merged, with or without a flag: collapsing those needs a decision about
which timestamp survives, and a wrong answer manufactures the false dependency
this project exists to refuse. `--no-dedupe` keeps every edge and reproduces the
pre-collapse graph, which is how the duplicate-volume baseline below stays
reproducible rather than historical. `--dedupe` remains accepted for
compatibility with existing command lines and now asks for what already
happens; passing it together with `--no-dedupe` is a usage error.

Both forms were built at commit `55ed477` from the same three inputs, in the
same order — `ta1-cadets-e3-official.bin` (5,000,000 records),
`ta1-cadets-e3-official.bin.1` (5,000,000) and `ta1-cadets-e3-official.bin.2`
(3,911,713), 13,911,713 records in all — and `aetia why path:/tmp/vUgefal` was
then run against each. That commit predates the default, so the columns name
the two configurations rather than the two command lines; only which one is
default has changed since, and no figure has:

| | plain (`--no-dedupe`) | deduplicated (default) |
|---|---|---|
| edges stored | 6,336,441 | 1,761,817 |
| snapshot | 292,535,536 bytes | 159,871,472 bytes |
| `duplicate edges` reported | 5,104,753 | 5,104,753 |
| `why path:/tmp/vUgefal`: nodes / roots / severed / `complete` | 7,296 / 1,105 / 11 / false | 7,296 / 1,105 / 11 / false |
| edges in that closure | 280,584 | 104,110 |
| source offsets across those edges | 280,584 | 280,584 |

**The answers are identical.** Same node set, same 1,105 roots, same eleven
severed frontiers with the same `EVENT_CREATE_OBJECT on Pipe` reason, same
`complete: false`, and the sorted list of all 280,584 source offsets in the
closure is the same list in both — so the deduplicated answer reaches every
telemetry record the plain one does, through 104,110 edges instead of 280,584.
`aetia inspect --verify` reports every section checksum matching on both, and
`inspect` names which build it is reading. The `duplicate edges` figure is the
honest baseline any reduction must beat, so it is counted before the collapse
and is deliberately unmoved by it — which is what lets that baseline survive a
collapsing default.

Deduplication removes 72.2% of the edges and 45.4% of the snapshot. Both
numbers are from a single build of each form on one machine; sizes are
deterministic for a given binary and input, and no timing is claimed.

## Limitations

Stated here rather than discovered later.

- **No published performance figures.** The harness measures, and CI gates its
  deterministic metrics, but no throughput, latency or memory number has been
  measured on a real trace, so none is claimed. The harness also measures the
  **pre-collapse** path deliberately, while `aetia build` collapses by default,
  so even its synthetic figures are not default-path figures. Each results
  document says which configuration it measured, in `config.deduped`.
- **The synthetic workload is a deterministic regression workload, not a model
  of real telemetry — and that is now measured rather than assumed.** Both
  graphs were measured by the same function, the real one being the E3 gate
  snapshot and the synthetic `aetia bench build --scale 13900000 --seed 42`,
  sized to put the node counts within 13% so the comparison means something:

  | | Real E3 | Synthetic |
  |---|---|---|
  | nodes / edges | 503,726 / 6,336,441 | 568,497 / 14,038,999 |
  | median degree | **1** | **24** |
  | p99 degree | 355 | 388 |
  | distinct edge kinds | 13 | 3 |
  | `NetworkEndpoint` / `Pipe` | 13,831 / 11,344 | 0 / 0 |

  Its degree distribution substantially overrepresents how connected a typical
  node is — half of a real provenance graph is nodes touched exactly once, and
  the synthetic median is 24 at every scale tested. Its aggregate p99 is close
  to E3's, but that is agreement at one percentile between populations whose
  node-kind and edge-kind distributions differ materially, so it should not be
  read as the generator modelling busy nodes in general. Edge density is about
  2.2× higher, and `Mmap` — 23% of the real graph — is absent entirely.

  Both columns are **pre-collapse** graphs, which is what makes them
  comparable: the real snapshot was built before the collapse existed at all,
  and the benchmark does not collapse. Reproducing the real column today needs
  `--no-dedupe`, because the collapse moves degree percentiles — the very
  statistic the mismatch is about.

  **So synthetic closure-coverage and query-cost figures must not be read as
  predictions of real-trace behaviour.** They gate regressions, which is the
  job they are given. `docs/design.md` Appendix B.8 carries the full comparison
  and its methodology; B.7 carries the synthetic query cases.
- **The real-dataset gate has been executed, and *executed* is not *passed*.**
  Its ingest, drop accounting, graph statistics and motivating query have been
  run against DARPA TC E3 CADETS and are reported under
  [The real-dataset run](#the-real-dataset-run), and its fourth checklist item —
  ground-truth evaluation — ran on 2026-12-05 at `0bba8b7`. It ran and reported
  truthfully, and what it reported is in the next entry. No figure derived from
  fixtures may be presented as a CADETS result; the figures above are from the
  real trace and say which commit produced them.
- **Retrieval evaluation has been run once on real data, and the published trace
  covers 1 of the 4 transcribed scenarios.** `aetia eval`, the label schema, the
  scoring and the evaluation document all exist and are tested at fixture scale,
  and `eval/cadets-e3.json` holds 36 entities across four scenarios transcribed
  by hand from `tc_ground_truth_report_e3_update.pdf` — a **prose incident
  report, not a labelled entity set**, since the release ships no
  machine-readable labels at all. The run evaluated §3.1 — **labelled-entity
  recall 7 of 7, in 1 of 4 scenarios**, over a result of 7,301 nodes, with zero
  unresolved and zero malformed selectors — and reported §3.8, §3.13 and §3.14
  `NOT EVALUATED`, each because its anchor path matches no node.

  **Those three anchors fail because of the dataset, not because of Aetia or of
  the transcription.** Exact-string counts over the three raw Avro inputs find
  `/tmp/grain`, `/tmp/XIM`, `/tmp/done.so` and `/tmp/pEja72mA` **zero** times
  each, corroborated on the later days' distinctive names (`tmux-1002`,
  `netlog`, `eWq10bVcx`, `memhelp.so`, `microapt`, `minions`, all zero), while
  §3.1's `/tmp/vUgefal` and `/var/log/devc` are present and both resolved.
  The precise claim is that **the published trace contains none of the later
  days' attack artifacts** — *not* that it holds no records after 2018-04-06,
  which nothing here measured. Aetia retained everything the trace contained,
  and the transcription held: **zero malformed selectors** across all 36 labels.
  Because those three anchors are honest and will fail forever here, `aetia eval`
  would exit 1 against this dataset permanently. A scenario can now declare
  itself outside a dataset's coverage — `coverage: absent_from_dataset`, with its
  evidence required in a note and its anchors still resolved, so a declaration
  the dataset contradicts is a label-file defect rather than a free pass. The
  committed label file **declares those three**, each note carrying its zero
  full-path counts and the snapshot they were checked against. Every one of the
  seven committed anchors was resolved individually first, because the scorer
  stops at a scenario's first failing anchor and §3.14's second anchor,
  `path:/tmp/pEja72mA`, had never been reached by any run. A re-run therefore
  exits 0 — **with the figure, its denominators and its scenario count
  unchanged**, the three still named by id, and the run still stating that it is
  not a result. A permanent failure that would mask a real one is what went
  away; nothing was measured that was not measured before.

  **So `7 of 7` is never stated without `1 of 4 scenarios` beside it.** It is 7
  of the file's 36 entities in one of its four scenarios, and alone it would
  read as a verdict on Aetia's retrieval on E3, which it is not.

  Three things bound what this figure says, all recorded in §9. Retrieval
  quality and causal correctness are kept strictly separate: a retrieval figure
  says nothing about whether the edges joining those nodes describe real
  causality. Labelled-entity recall is **not** attack-reconstruction
  completeness — 36 labels cannot establish that an attack was reconstructed,
  and an unlabelled node is not a negative. And some labelled entities are
  siblings or descendants of every honest anchor a scenario has, so a miss is
  not automatically a retrieval failure; §9 states that beside the figure rather
  than under it, and declines to compute a ceiling that a transcriber could set.
  That third bound is still a **reading** of the ground-truth report rather than
  a measurement: the run evaluated none of the three scenarios it bears on.

  There is **no precision**, in any form, under any name: the labels name only
  what the report recorded, so an entity returned but not labelled is unlabelled
  rather than wrong, and there is no denominator for false positives. §11 keeps
  it deferred with that reason attached, so it is not added later as the
  correction of an oversight.
- **Pipe creation is not an edge.** `PipeWrite` and `PipeRead` are modelled;
  `EVENT_CREATE_OBJECT` on a pipe is an accounted gap, because the fork edge
  already carries the causal link. It over-attributes severance in one narrow
  case, documented in §6.
- **Severance marking is best-effort in one respect.** It no longer depends on
  record order, but an attribution naming an entity no mapped edge ever named
  cannot be placed on a node; those are counted in `unattributable_drops`.
- **Batch readers only. No live or streaming source exists.** `Source` now
  carries two structurally unalike adapters — an Avro container of typed CDM
  records with a uuid per entity, and a line-oriented text log carrying no entity
  ids at all — and making it do so required factoring a generic tail out of a CLI
  that had been CADETS-shaped. That much is proven, and `docs/design.md` §12 is
  the evidence. The axis that is *not* proven is a different one: **both adapters
  read a whole file that is already on disk.** Neither tails a running source,
  and the auditd reader additionally holds its entire input in memory, where the
  CDM18 reader streams through a `BufReader` in two passes. Live, streaming and
  incremental adapters are recorded in §11.

## License

Apache-2.0. See [LICENSE](LICENSE).
