# The real-dataset run

The headline figures are in the [README](../README.md); this is the full record,
including what produced each number.

`design.md` §10 makes a run against DARPA Transparent Computing E3 CADETS a
documented manual gate. **Both halves have now been executed.** The ingest half
ran at commit `61d1606`, over the whole `ta1-cadets-e3-official` topic — all
three Avro files, 3.17 GB, read as one logical trace. The evaluation half ran on
2026-12-05 at `0bba8b7`, on a format 6 rebuild from the same three inputs
(503,726 nodes, 1,761,817 edges, 159,871,472 bytes, `read: complete`): **1 of 4
scenarios** evaluated, **7 of 7** in §3.1 over 7,301 nodes, three
`NOT EVALUATED`, exit 1. See [Using it](usage.md) for what that figure means
and [Limitations](limitations.md) for what bounds it.

**A re-run today reports the same figure and exits 0.** Since that run, a
scenario can declare itself outside a dataset's coverage with its evidence
attached, so §3.8, §3.13 and §3.14 report `NOT COVERED` rather than
`NOT EVALUATED` and the permanent failure that would have masked a real one is
gone. **1 of 4 scenarios**, **7 of 7**, 7,301 nodes and the three named ids are
all unchanged: nothing was measured that was not measured before.

**The re-run also records what each closure was taken under**, which the
document at `0bba8b7` could not say (`design.md` §6). §3.1 is anchored both
backward and forward on entity `f77e454dca076b5d87ca9efdcd6ba3ed`, and the two
walks ran under different bounds:

| anchor | observation time | `--at` |
|---|---|---|
| `why:path:/tmp/vUgefal` | 2018-04-06T15:33:43.506157091Z | `1523028823506157091` |
| `descendants:path:/tmp/vUgefal` | 2018-04-06T15:31:49.886158284Z | `1523028709886158284` |

The node's last and first activity, nearly two minutes apart. Either query can
be reissued from those values alone.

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
gap already described under [Limitations](limitations.md), where the fork edge
carries the causal link so pipe creation is deliberately not an edge. Nothing
here is damaged input.

The 1m37s wall clock for 13.9M records is one observation on one machine, not a
benchmark, and no throughput figure is claimed from it.

## Which commit produced which figure

The record figures were first recorded at commit `61d1606` and re-measured
identically at commit `55ed477`, the format 6 binary quoted here, which is also
where the plain (`--no-dedupe`) row was measured. The deduplicated figures were
measured on the branch that made the collapse the default. `aetia build`
collapses duplicate edges by default, so the deduplicated column is what a build
produces today; `--no-dedupe` keeps every edge, which is what the first run
recorded. That plain row is larger than the first run's 267,189,680 bytes
because the format has since gained a per-edge offset index.

## Edge deduplication, measured on the same trace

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
