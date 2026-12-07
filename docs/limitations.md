# Limitations

Back to the [README](../README.md).

Stated here rather than discovered later.

- **Performance has now been measured on the real trace, on one machine, once.**
  Throughput, per-stage time, peak RSS and query latency over DARPA E3 CADETS
  are reported under [What it costs on the real trace](e3-run.md), with the
  machine stated, because a timing figure without its machine is not a
  measurement. Ingest ran at 57,949 mapped events/sec and 27.6 MB/s with a
  1,328.5 MiB peak, and a `why` over 7,296 nodes takes 223.5 ms end to end on
  a default build with no depth budget.

  **What that is not:** a benchmark claim about Aetia in general, a comparison
  against any other system, or a figure anyone should plan capacity from. It is
  one dataset on one laptop. Nothing gates on it: `design.md` §9 keeps latency
  and throughput in the `Measured` tier, which CI never compares, and the
  deterministic counters it does gate are gated against the synthetic workload
  alone.

  Two of the numbers mean less than they look like. The ingest figure is
  **mostly an adapter measurement**: 98% of it is Avro decode and entity
  indexing, and `freeze` plus `serialize` — the graph and the snapshot — are
  2% between them. And the harness measures the **pre-collapse** path
  deliberately, while `aetia build` collapses by default, so a harness figure
  is never a default-path figure; `config.deduped` says which configuration
  each results document measured, and `e3-run.md` carries both paths side by
  side. The collapsed build turned out 1.26× faster to query for an answer
  §5 had already pinned as identical, and 2.3× faster under the insertion
  order that a depth budget still selects.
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
  job they are given. `design.md` Appendix B.8 carries the full comparison
  and its methodology; B.7 carries the synthetic query cases.
- **The real-dataset gate has been executed, and *executed* is not *passed*.**
  Its ingest, drop accounting, graph statistics and motivating query have been
  run against DARPA TC E3 CADETS and are reported under
  [The real-dataset run](e3-run.md), and its fourth checklist item —
  ground-truth evaluation — ran on 2026-12-05 at `0bba8b7`. It ran and reported
  truthfully, and what it reported is in the next entry. No figure derived from
  fixtures may be presented as a CADETS result; the figures above are from the
  real trace and say which commit produced them.
- **Retrieval evaluation has been run once on real data, and the published trace
  covers 1 of the 4 transcribed scenarios.** `aetia eval`, the label schema, the
  scoring and the evaluation document all exist and are tested at fixture scale,
  and `../eval/cadets-e3.json` holds 36 entities across four scenarios transcribed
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

  **The run exercised no absence assertion, and this dataset cannot supply
  one.** All seven of §3.1's labels are `present`; the file's only `absent`
  label belongs to §3.8, which is declared outside the dataset's coverage. That
  is not a pending transcription task. Absence here is scoped to a scenario's
  closure, so exercising it needs either an entity the report names and the
  trace lacks, or one the trace holds and the closure excludes. §3.1's only
  candidate for the first was refused during transcription, because a connect
  that failed need leave no endpoint behind, so confirming that endpoint absent
  asserts nothing — and the report spells its address three ways. There is no
  candidate for the second, because §3.1's closure is the union of a backward
  and a forward walk from the same payload and every entity the report names
  falls inside it. §9 carries the evidence. Closing this needs a different
  dataset, not another pass over this one.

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
  that had been CADETS-shaped. That much is proven, and `design.md` §12 is
  the evidence. The axis that is *not* proven is a different one: **both adapters
  read a whole file that is already on disk.** Neither tails a running source,
  and the auditd reader additionally holds its entire input in memory, where the
  CDM18 reader streams through a `BufReader` in two passes. Live, streaming and
  incremental adapters are recorded in §11.
- **A query that sets `--max-depth` keeps insertion order.** The frontier is
  ordered by time bound only when no depth budget is set, so a depth-budgeted
  query still re-expands a node once per improving bound and gains none of the
  saving. Its answer is unchanged. See `design.md` §6, "Frontier order".
