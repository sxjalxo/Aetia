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

> **The format 10 rebuild has been run, and both halves re-verify.** The
> `UnixSocket` node kind moved the snapshot format 9 to 10, and `read.rs`
> refuses on an exact version mismatch, so `e3-v9.aetia` is stranded exactly
> as every snapshot before it was. What stood here said no openable format 10
> snapshot existed, that the rebuild had not been run, and that nothing in
> this document could be *re-verified* until one did. Four exist and open
> (`e3-v10`, `e3-v10-pipefix`, `e3-v10-gated` and `e3-v10-pathfix`, the last
> at `fnv1a64:b64925183f769203`). Format 11 has since stranded those too, and the
> current snapshot is `e3-v11`, described with the figures below.
>
> **The check that note was waiting for has been made.** It expected the
> CADETS adapter's lack of unix sockets to move no count, and said so as an
> expectation because nobody had looked. At format 10 the trace reports
> **503,726 nodes and 1,761,817 edges** with `read: complete` and 5,104,753
> duplicate edges — every one identical to the format 6 figures this document
> carries throughout. The expectation is now a measurement.
>
> **The evaluation half reproduces on a format 10 snapshot too**, exit 0:
> **1 of 4 scenarios**, **7 of 7** in §3.1 over **7,301 nodes**, the same
> anchor `f77e454dca076b5d87ca9efdcd6ba3ed` under the same two bounds, 3.8,
> 3.13 and 3.14 `NOT COVERED`, 0 false presences, 0 malformed selectors.
>
> One published figure moved across these rebuilds, and the format is not why:
> attribute conflicts fell 583,836 to 578,831 when the producer's `<unknown>`
> sentinel stopped being read as a path. The fifth-rebuild paragraph below
> records that change and bounds it.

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

**Every one of the 583,836 attribute conflicts is `path`.** The snapshot was
rebuilt at format 9 from the same three inputs in the same stream order, to a new
file beside the older ones. Format 9 records which of the 13 attributes
disagreed, and `inspect --format json` (`schema_version` 6) reports the histogram:
exactly one entry is non-zero, `path` at 583,836, and the other twelve record
zero. The histogram sums to `attr_conflicts` exactly. Not a majority or a
plurality: all of them.

The build also keeps a sample of what was discarded. All four rows it shows are
node 103, discarded in this order:

```
node 103  path  discarded "/usr/home/darpa/ta1-integration-cadets/translator/./kafka.sh"
node 103  path  discarded "./kafka.sh"
node 103  path  discarded "./kafka.sh"
node 103  path  discarded "./kafka.sh"
(showing 4 of 583836 for path)
```

For node 103, then, the same file object is reported by absolute path and by
relative path. Each report after the first disagrees with the path the node
already holds, so it is counted and the incoming value is discarded.

**That mechanism is established for node 103 only.** The sample is capped at four
per attribute, not four per node, and all four rows are node 103, so one node
filled the entire sample for `path`. The output cannot say whether the 583,836
conflicts come from one pathological node or from hundreds of thousands of
nodes; it shows only that node 103 is one of them. The histogram gives the total
and the sample gives one mechanism, and neither gives the spread, which is
unmeasured. Reading the sample as representative of all 583,836 would draw a
conclusion the data does not support. The Sysmon adapter's run published an
explanation of its own attribute conflicts that its File-node count then
refuted ([Sysmon run](sysmon-run.md)); this is why the claim stops at node 103.

**The published count did not move.** `attr_conflicts` was 583,836 before this
change and is 583,836 after, over the same 12,915,596 events and 6,336,441
mapped ones. The builder replaced a counter with a 13-bit mask and derives the
count as `count_ones()`, so reproducing the figure to the unit is the evidence
that the refactor preserved it. The format 9 build's 503,726 nodes and 1,761,817
edges likewise match the format 6 snapshot's documented figures exactly, so the
format change perturbed the graph not at all. **Format 10 reproduces them a
third time** — rebuilt 2026-12-24 at 0.4.0 in 101 s, `read: complete`, giving
the same 503,726 nodes, 1,761,817 edges, 6,336,441 mapped events, 583,836
`path` conflicts, zero kind collisions, 5,104,753 duplicate edges and 36,414
severed nodes (33,517 inbound, 14,465 outbound). `why path:/tmp/vUgefal`
on that build returned the verdict [Edge deduplication, measured on the same
trace](#edge-deduplication-measured-on-the-same-trace) records, unchanged:
7,296 nodes, 104,110 edges, 1,105 roots, 11 severed, `complete: false`.

**Format 10 could not have moved these figures, which is what makes
reproducing them a regression check rather than a discovery.** Its additions,
`NodeKind::UnixSocket` and `EdgeKind::ConnectUnix`, are emitted only by the
auditd adapter (`crates/aetia-auditd/src/map.rs`); CADETS maps a unix-domain
socket to `Pipe` deliberately, and says why at
`crates/aetia-cadets/src/entity.rs:238`. Format 13 changed that -- a CDM20 socket now takes
the `UnixSocket` kind and two transit edges of its own -- and left this graph alone for the
same reason: CDM18 has no `IpcObject`, so there is nothing in E3 to move. The rebuild at
format 13 gives the same 511,373 nodes and 1,795,686 edges, the same `Pipe 11,344`, and no
`UnixSocket` node at all. The 195-of-290 `connect` figure that
justified the new node kind was measured on the auditd capture, not on this
topic. Expect a bump whose kinds another adapter owns to leave this graph
alone — and read a figure that *did* move as a defect rather than a
consequence of the bump.

That expectation holds for a bump whose kinds another adapter owns, and format 14 is not one:
a unix socket that CDM reports as a `FileObject` is a `UnixSocket` now, four in five of this
trace's FileObject records are that, and the figures moved more than at any bump before it.
The paragraph below records them.

Only the file grew: **161,886,704 bytes** against format 6's 159,871,472, up
1.26%, which is the format's own overhead rather than a change in what was
stored. The rebuild also records `adapter version: 0.4.0`, because the CADETS
adapter version is `env!("CARGO_PKG_VERSION")` — every workspace version bump
changes snapshot content by that one string, so a byte-for-byte comparison
across releases will differ there even when the graph does not.

That run predates the default collapse, so its 6,336,441 edges are the figure
`--no-dedupe` reproduces today; the next subsection carries both configurations
against the same three inputs. The record, drop and severance counts above are
the same either way, because every one of them is counted before any collapse.

**A fourth rebuild, on 2026-12-25, reproduces the graph a fourth time and
moves only severance.** Built from the same three files at the created-pipe
fix in 123 s, `read: complete`: the same 503,726 nodes, 1,761,817 edges,
6,336,441 mapped events, 583,836 `path` conflicts, zero kind collisions and
5,104,753 duplicate edges — every graph figure unmoved, which is the evidence
that the change touched attribution and not content. Severed nodes fell from
36,414 to 23,056 (22,173 inbound, 12,422 outbound) and unattributable drops
from 61,416 to 56,229. The inbound fall is exactly 11,344, the snapshot's
whole `Pipe` node count: every pipe in the trace had carried one spurious
inbound mark from its own creation. The 16,531 `EVENT_CREATE_OBJECT on Pipe`
events are still counted and still reported unsupported; only their
attribution is gone. The snapshot is 161,779,824 bytes, 106,880 fewer than
the 0.4.0 build, being the severance records no longer stored.

**A fifth rebuild, on 2026-12-25, moves one figure and only one.** Built from
the same three files at the `<unknown>` fix in 111 s -- measured while other
work ran on the machine, so comparable to the 101 s and 123 s above only as
evidence of no regression -- `read: complete`: the same 503,726 nodes,
1,761,817 edges, zero kind collisions, 5,104,753 duplicate edges and the
fourth rebuild's 23,056 severed nodes (22,173 inbound, 12,422 outbound).
**Attribute conflicts fell from 583,836 to 578,831**, down 5,005.

The fall is the whole of what the sentinel had been causing. `<unknown>` is the
CADETS producer writing "this object has no path" into the field a path would
occupy, and it had been stored as a path like any other string; on the
pre-change snapshot `why "path:<unknown>"` resolved to **21,355 File nodes**,
and on this one it resolves to none. Each of those 21,355 carried an attribute
the trace never asserted, and 5,005 assertions against them disagreed with a
path already held -- which is what the conflict counter had been counting. How
many distinct nodes those 5,005 came from is not measured and is not inferred
here: `attr_conflicts` counts assertions, not nodes, and §5 records that its
sample cannot give the spread. The 578,831 that remain are disagreements
between real paths -- the absolute-against-relative mechanism §5 samples at
node 103 -- because the sentinel is no longer among the values that can
disagree.

The snapshot is 161,609,072 bytes, 170,752 fewer than the fourth rebuild's
161,779,824, being the sentinel strings no longer stored. `why
path:/tmp/vUgefal` returns 7,296 nodes, 104,110 edges, 1,116 roots, 0 severed
and `complete: true` -- identical on the pre-change snapshot, queried to
confirm it. That verdict's difference from the 1,105 roots, 11 severed and
`complete: false` recorded above predates this change and belongs to the
created-pipe fix.

**A later build is 2,816 bytes larger,** 161,611,888, and 294,275,952 with
`--no-dedupe`. [The E5 run](e5-run.md) led to naming a file from any event that
gives its path, and 81 of the 404,420 files here gain a name. Compared node by
node, nothing else moved: no existing name, and no node, edge or drop count. The
sizes elsewhere on this page are from before it.

**Processes then gained names,** on 2026-12-28. Until then no process here had one,
because CADETS puts the command line on the event that runs a program. Of the
74,131 processes, 68,709 now have a command line, 5,230 the bare name their events
give, 3 a program path alone, and 189 nothing. The snapshot is 161,626,384 bytes,
and 294,290,448 with `--no-dedupe`.
Attribute conflicts rise by 3,553 to 582,384: 1,784 `exe_path` and 1,769 `cmdline`,
from processes that ran more than one program. The `path` conflicts are still
578,831, and node by node and edge by edge nothing else moved.

**Unix sockets then stopped passing for the start of an answer,** after 0.7.0. CADETS
reports each side of a connection as its own file and does not say which two belong
together, and what was read from one used to look as if it came from nowhere, or from
its reader. The trace now builds to 511,254 nodes: 7,528 more, one for what goes
into each socket that is also read from. 17,630 of the 1,761,817 edges lead there
instead, and edge by edge the rest are the same. No attribute, drop or conflict
count moved. Severed nodes rise from 23,056 to 41,190 (36,543 inbound, 26,790
outbound). The snapshot is 162,600,208 bytes, and 295,264,272 with `--no-dedupe`.
`aetia eval` still reports **7 of 7** in **1 of 4 scenarios** over 7,301 nodes.

**Messages between processes were then linked,** in 0.8.0, where the log says who received them:
by the number the kernel gives a message, or by the call that made a pair of sockets
([design.md Appendix A](design.md#how-a-unix-socket-recorded-as-a-file-maps)). 39,172
sends and receives are edges now, and the trace builds to 511,350 nodes and 1,790,362
edges, or 6,375,613 with `--no-dedupe`. Severed nodes go from 41,190 to 40,777 (36,540
inbound, 26,374 outbound). The snapshot is 163,748,368 bytes, and 296,720,528 with
`--no-dedupe`. `aetia eval` reports **7 of 7** in **1 of 4 scenarios**, now over 21,332
nodes.

**Each node then gained the host it is from,** in snapshot format 11, built on 2026-12-28
at `19788b2`. All 511,350 nodes are on `ta1-cadets`, the one host the trace names. The
nodes and edges are the ones 0.8.0 builds from the same files, compared value by value,
and `why path:/tmp/vUgefal` prints the same text byte for byte. The snapshot is
165,794,000 bytes, and 298,766,160 with `--no-dedupe`: 1.2% and 0.7% more. A build took
103.4 s against 103.9 s for 0.8.0, and peaked at 1,208 MiB against 1,167. `aetia eval`
reports the same **7 of 7** in **1 of 4 scenarios** over 21,332 nodes. The snapshot is
`Data/tc-e3-work/e3-v11.aetia`, at `fnv1a64:f88f6a8abef0c2dd`.

**Files then kept every name, and renames became edges,** in snapshot format 12, built on
2026-12-29. 5,343 files had several names, 10,407 besides their first, and `path:` finds them
by each. The 5,324 `EVENT_RENAME` records are `Rename` edges, so the trace builds to 511,373
nodes and 1,795,686 edges, or 6,380,937 with `--no-dedupe`: 23 files have no other edge. No
other edge, severed node or drop changed. Attribute conflicts go from 582,384 to 3,553, since
578,831 were names. The snapshot is 166,424,544 bytes, and 299,396,832 with `--no-dedupe`.
`aetia eval` reports the same **7 of 7** in **1 of 4 scenarios** over 21,332 nodes. The
snapshot is `Data/tc-e3-work/e3-v12.aetia`, at `fnv1a64:c0f322350274b78d`.

**Then most of the trace stopped being files,** in snapshot format 14, built on 2026-12-31 in
104 s, 1,257.9 MiB peak, to a snapshot of 168,262,368 bytes (301,234,528 with
`--no-dedupe`, which gives 6,409,204 edges and the same node set to the entity). Both CDM releases report a unix socket as a `FileObject` of type
`FILE_OBJECT_UNIX_SOCKET`, and it took the `File` kind until this format: **677,967 of the
845,797 FileObject records in these three files are sockets**, four in five, and 352,796 of
them carry an edge. So the graph's `File` count falls from 412,063 to **58,379** and
**360,662 nodes are `UnixSocket`**, which is 69.6% of all 518,402 nodes.

The splits are exact. 60,774 writes, 55,714 reads and 324,854 creations move to
`SocketWrite`, `SocketRead` and `SocketCreate`, each leaving `Write`, `Read` and `Create`
lower by that count. Two kinds of event that were gaps become edges: 17,583 `ConnectUnix` and
10,691 `AcceptUnix`, which is why the node count rises by 6,978 -- those sockets had no edge
at all before -- and the edge count by 28,267. Severed nodes fall from 40,777 to 40,350 and
inbound marks from 36,540 to 25,920, because a connect that was reported as lost causality is
now an edge. `aetia eval` reports the same **7 of 7** over 21,338 nodes, with 0 false
presences, and `why path:/tmp/vUgefal` answers over 21,333 in 336 ms, median of ten.

The one loss is **seven `EVENT_EXECUTE` events on a socket**, which are gaps now: a socket
cannot be executed, and the kind is what says so. `Exec` falls from 70,468 to 70,461.

A socket keeps the name its events give it, so `path:` finds it as before; that is the only
name it has, since no `FileObject` record carries a path.

**And its privilege transitions became edges,** on 2027-01-01 in 104 s, with no format bump:
`RunsAs` and `RunsAsGroup` are the kinds the auditd adapter has always used. An
`EVENT_CHANGE_PRINCIPAL` names the process on both sides, so the identity is in the event's
properties, and 63,531 of them were reported as `EVENT_CHANGE_PRINCIPAL on Process`. Now
**32,966 `RunsAs` and 30,216 `RunsAsGroup` edges** reach **20 `User` and 21 `Group` nodes**,
and 349 of those events remain unmapped -- the calls that failed, and the ones whose id was
`-1`.

The graph is 518,393 nodes and 1,869,691 edges, in a snapshot of 170,007,712 bytes
(303,486,112 and 6,472,386 edges with `--no-dedupe`, built in 117 s). The 63,182 edges emitted
store as 45,738 more than before, so 17,444 were identical in source, destination, kind and timestamp and were
collapsed, keeping every source offset as the collapse always does. **Severed nodes fall from
40,350 to 28,899**, inbound marks from 25,920 to 14,469: a transition reported as lost
causality is an edge now. `aetia eval` reports the same **7 of 7**, over 21,375 nodes, and
`why path:/tmp/vUgefal` answers over 21,370 in 414 ms, median of ten.

**And a hard link became an edge,** in snapshot format 15, built on 2027-01-01 in 110 s. The
2,986 `EVENT_LINK` records were gaps, where §3 has promised since the start that a file keeps
every name it was seen under "through a hard link". Each is now a `Link` edge from the process
to the file, which takes the graph to 518,394 nodes and 1,872,677 edges: one more file, and
2,986 more edges, exactly the records that were dropped.

**The names were already there and the act was not.** File names go from 10,407 of 5,343 files
to 10,409 of 5,345 -- two -- because the other events on those files already name them both
ways; E3's links are mostly log rotation, and a rotated file is opened by each name. What no
edge said before is WHICH process made the second name, which is the whole of what this adds
and the reason the name alone was not enough. `aetia eval` reports the same **7 of 7**.

**And the last two acts became edges,** in snapshot format 16, built on 2027-01-01 in 105 s.
The 1,544 `EVENT_SIGNAL` records with a target give `Signal` edges and the 12,090
`EVENT_MODIFY_FILE_ATTRIBUTES` give `ChangeAttributes`, taking the graph to 518,402 nodes
and 1,884,564 edges: six processes and two files that no other event reached, and 11,887
more edges than before, where the 13,634 records hold 1,747 pairs that agree in source,
target, kind and time and collapse into one. The 75 signals that name no target stay
unmapped. `aetia eval` reports the same **7 of 7**.

**Every process now says who ran it,** which the earlier builds answered only for one that
changed identity: `RunsAs` goes from 32,966 to **106,815**, one edge per subject record with
a usable principal and start time, over the same **20** users. 332 subjects name a start time
of zero or less and 6 a principal with no uid; both are counted and dropped. The users have
names now -- `root`, `darpa` -- which a privilege change never carries.

**554 more files have a second name** for the same reason, 10,409 names of 5,345 files becoming
10,963 of 5,899: an attribute change names the file it acts on, and for those it is the only
record that named it that way.

What is left unread in E3 after them carries no flow -- 1.99M closes, 1.46M `EVENT_FCNTL`,
1.27M seeks, 1.23M opens, 72,114 exits, 363,632 `aue_umask` -- except for two the trace
makes gaps itself: 3,142 `aue_setlogin` records that name no object, and 253
`EVENT_FLOWS_TO` that name the same object twice.

Every one of the 6.54M unsupported events is an accounted gap, not damage —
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
w/ Drakon In-Memory" window. The closure covers 21,327 nodes in either build;
it holds 652,758 edges in a `--no-dedupe` build and 245,430 in the default
one, and the verdict is:

```
complete: false   roots: 316   truncated: 0   severed: 4230
```

**All 4,230 are unix sockets whose other side the log does not name.**

**Most of it is there because of one process.** `syslogd` reads what every other
process logs, from one socket, and writes files that others read. Following a message
to it makes everything logged up to then part of what came before. Before messages were linked this
answer had 7,296 nodes, all still in it. Of the 14,031 it gained, 12,145 are reached
only through `syslogd`. That is a real path for data, and not evidence that those
processes had to do with the attack. Other answers mostly do not have it: for 150
files, processes and addresses spread over the trace, the median `why` went from
1,163 nodes to 1,165, 10 more than doubled, and none changed its verdict. `impact` changed
for 31 of the 150, 18 of them to more than double, and 5 went from complete to not.

**It used to say it was complete.** Up to and including 0.7.0 this answer said `complete: true` with
1,116 roots over 104,110 edges, and that was wrong. 842 of the roots were sockets
that a process had read from, reported as if nothing came before them. The other
2,270 had also been written to by the process that read them, so the answer took its
own request for where the reply came from. 3,906 edges, or 6,368 with no collapse,
were writes of that kind, and they are no longer in it. With only that put right the nodes were the same
7,296, so nothing it had named was wrong. What was missing is whatever sent the data.

**The verdict had moved once before.** Until 2026-12-25 this query answered
`complete: false   roots: 1105   truncated: 0   severed: 11`, and all eleven severed frontiers carried the same
reason, `EVENT_CREATE_OBJECT on Pipe`. Creating a pipe is not an edge this
model can represent, so the drop was correct — but the event loses no
causality, because the fork edge already carries the link between the
processes sharing the pipe, so marking its endpoints severed was wrong. The adapter now counts that drop without
attributing it, and the eleven frontiers became the eleven additional roots:
1,105 to 1,116, which is the same eleven nodes restated as "nothing came
before" rather than "what came before is unknown". Those eleven are among the 274
roots today. That they are roots rests on the fork-edge premise: if a created pipe
does lose causality, they only look like the start
([Limitations](limitations.md), "Pipe creation is not an edge").

The 1m37s wall clock for 13.9M records is one observation on one machine, taken
at `61d1606` with no collapse and before the format gained its per-edge offset
index. Nothing is claimed from it, and it is **not** comparable with the
figures in the next section: those were measured on one commit, on one machine,
with both build paths timed against each other, and comparing a wall clock
across two formats would be comparing two different amounts of work.

## What it costs on the real trace

[Limitations](limitations.md) opened, until this run, by saying that no
throughput, latency or memory figure had ever been measured on a real trace, so
none was claimed. These are those figures. Read the caveats first, because they
bound what the numbers mean more than the numbers do.

**One machine, and the machine is part of the figure.** AMD Ryzen 7 250, 8
cores / 16 threads, 23.3 GB RAM, Windows 11, inputs and snapshot both on an
NVMe Gen3 SSD. A timing figure without its machine is not a measurement, and
nothing here is a claim about Aetia's cost in general — it is what this trace
cost on this hardware, once.

**Latency and throughput are reported and never gated.** `design.md` §9 puts
them in the `Measured` tier, which CI does not compare, precisely because they
move with the machine. Only the deterministic counters beside them are gated,
and those are gated against the synthetic workload, never against this.

### Ingest, pre-collapse

`aetia bench all --input` over all three Avro files as one logical trace,
13,911,713 records, 3.17 GB:

| | |
|---|---|
| total measured | 109.35 s |
| mapped events / sec | 57,949 |
| records read / sec | 127,227 |
| throughput | 27.6 MB/s |
| peak RSS | 1,328.5 MiB |

The two rates measure different things and both are true: 13.9 million records
were read, 12.9 million of them were events, and 6.3 million mapped to edges
(§10's report has the full accounting). `events_per_sec` counts the **mapped**
ones, so it is the lower number.

Where the time goes, which is the part worth reading:

| stage | | |
|---|---|---|
| `open_and_index` | 51.84 s | 47.4% |
| `decode_and_push` | 55.33 s | 50.6% |
| `freeze` | 1.59 s | 1.5% |
| `serialize` | 0.59 s | 0.5% |

**Nearly half the cost is the first pass**, which indexes entities before any
event is decoded. The CDM18 reader streams the input twice through a
`BufReader` by design, and this is what the second pass costs to make possible.
Building the graph and writing 292 MB of snapshot together account for 2% — so
the figure above is an **adapter** measurement far more than a graph one, and
should not be read as the cost of Aetia's data structures.

**The read is not I/O-bound on this machine.** 27.6 MB/s is an order of
magnitude below what the SSD delivers; the work is Avro decode and entity
indexing. A faster disk would move this figure very little.

The graph it produced is the same one §10 recorded — 503,726 nodes, 6,336,441
edges, degree p50 1 and p99 355, 80.6% of edges exact duplicates. Those four
match the ingest gate and Appendix B.8 exactly, which is the main reason to
believe the timing beside them was taken over the right work.

### Query, pre-collapse

Fifty iterations of each case, `--target` naming the selector, each bounded by
its own node's default observation time — so these are the queries
`aetia why <snapshot> <selector>` actually issues:

| case | result | frontier pops | p50 | p95 | p99 |
|---|---|---|---|---|---|
| `why path:/tmp/vUgefal` | 7,296 nodes | 54,301 | 1.531 s | 1.745 s | 1.783 s |
| `why addr:81.49.200.166` | 7,288 nodes | 54,241 | 1.511 s | 1.658 s | 1.668 s |
| `why path:/var/log/devc` | 7,299 nodes | 63,124 | 1.424 s | 1.438 s | 1.451 s |

This table is a dated record and is kept as measured. Every column in it is
an insertion-order figure, the latency percentiles included. The closure now
expands its frontier by time bound when no depth budget is set, and level by
level when one is. Neither is the order this table was measured under. The
figures for the bound order, on the same query, are in
[Bound order, measured](#bound-order-measured) below, and those for a depth
budget are in
[Depth-budgeted queries, measured](#depth-budgeted-queries-measured).

`why path:/tmp/vUgefal` returning **7,296** nodes is the same figure §5
recorded for that query in either build, measured there for a different
purpose. It agreeing here is a cross-check, not a coincidence.

Two things in this table are worth more than the latencies.

**Around 54,000 expansions produce a 7,296-node answer.** That ratio is what
insertion order costs, not what a time-respecting traversal costs in general.
Under insertion order a node reached later on a backward walk has a wider
admissible window and is expanded again (§6), so roughly seven expansions per
node in the answer is the price of that order on real provenance structure.
No synthetic figure predicted the ratio. It was also the ratio a query paid
under a depth budget, until the level walk. A query with no depth budget now
expands each node once, and [Bound order, measured](#bound-order-measured)
carries the figures for that. A depth-budgeted query now expands a node once
per level it appears at, and
[Depth-budgeted queries, measured](#depth-budgeted-queries-measured) carries
those.

**More work is not slower here.** `/var/log/devc` performs the most expansions
of the three and is the fastest of the three. So `frontier_pops` does not
predict latency, and neither quantity substitutes for the other — which is
exactly why §9 records them in separate tiers rather than deriving one from the
other.

### The default path, which is what a user actually pays

Everything above is **pre-collapse**, because that is what the bench harness
measures and §9 gives four reasons for keeping it that way. `aetia build`
collapses duplicate edges by default, so none of it is the cost of the command
a user runs. That command was timed separately, end to end:

| | pre-collapse | default (collapsed) |
|---|---|---|
| build | 109.35 s (summed stages) | **101.56 s** (total wall) |
| snapshot | 292,535,536 B | **159,871,472 B** |
| `why path:/tmp/vUgefal`, median of 10 | 1,776 ms | **770 ms** |
| same query, insertion order, remeasured | 1,836 ms | 802 ms |
| same query, bound order | 282.5 ms | **223.5 ms** |

The `median of 10` row is the dated record and was taken under insertion
order. The `remeasured` row is those same two numbers taken again on the
branch that changed the order, and the `bound order` row is the new figure.
Both remeasured rows are one session, one machine and one binary, medians of
ten, interleaved. The insertion-order row came from that binary run with a
non-binding `--max-depth 1000000`. That method no longer reproduces it: on a
build after the level walk, that command runs the level walk. It applies to
the binary at `d5925c8` and to `main` at `d08a858`, and the figures it
produced stand.

**The collapse makes the build faster, not slower.** It does strictly more
work: every edge is still pushed through the CSR and the collapse happens
after. Yet it finishes sooner, because it writes 132 MB less.

The comparison is also conservative in the default's favour by construction:
109.35 s is the sum of the harness's instrumented stages, excluding process
start and report rendering, while 101.56 s is total wall time including both.
They are not two wall clocks, and the gap is at least what it shows.

**And it answers the same query faster, by less than it used to.** §5
pinned that the two builds return the *same answer*: same nodes, same roots,
same severed frontiers, element-wise identical source-offset multisets. Under
insertion order the default build was 2.3x faster on this query, 1,836 ms
against 802 ms. Under bound order it is 1.26x faster, 282.5 ms against
223.5 ms. The cause is the edge count, 6,336,441 against 1,761,817, which is
both less structure to walk and less snapshot to page in. That was also the
cause of what went away. Most of the old 2.3x was the re-walking of duplicate
edges, and bound order no longer re-walks anything, so there is less for the
collapse to save. What remains is the cause above, on one query.

§11 recorded making the collapse the default as a deferred decision, and took
it on size alone — 72% fewer edges, a snapshot 45% smaller, answers unchanged.
The latency half of that argument did not exist when the decision was made.
It does now, and it points the same way, though the figure is smaller than
the 2.3x first measured. The size argument is untouched by the order: 72%
fewer edges, a snapshot 45% smaller, answers unchanged.

Every query figure in that table is **end to end**: process start, snapshot
open, traversal and text render. That is deliberate, since it is what a user
waits for. The in-process figure for the dated pre-collapse row is the 1.531 s
in the query table above, and the 245 ms between the two is the fixed overhead
end-to-end adds. The same gap holds for the remeasured rows, whose in-process
figures are in [Bound order, measured](#bound-order-measured): every
end-to-end figure there sits 209 to 253 ms above its in-process figure, on
both builds and under both orders. Measurements agreeing to a constant is a
check on all of them.

**Determinism, incidentally confirmed.** The default build here is
**byte-identical** to `e3-v6.aetia`, the snapshot the evaluation figures were
taken against, built from the same three inputs on a different day. §8 asserts
that property at fixture scale; this is it holding over 3.17 GB.

**And it survived the format change.** The format 7 rebuild,
`Data/tc-e3-work/e3-v7.aetia`, was built from the same three inputs in the
same order on a later day. It is the same size as `e3-v6.aetia` to the byte,
and 76 of those 159,871,472 bytes differ: the version field, the three
fidelity counters, and the checksums covering them. The graph payload is
bit-for-bit identical. `ReportBlock` grew 24 bytes and the file did not,
which is `design.md` §5's padding argument holding at trace scale: section
bodies round up to `SECTION_ALIGN`, and 288 and 312 round to the same 320.
That section predicted this without re-measuring; this is the measurement,
and it agrees.

### Bound order, measured

The closure orders its frontier by time bound, widest first, when no depth
budget is set, so each node is expanded once instead of once per improving
bound (`design.md` §6, "Frontier order"). This is what that cost and saved
on this query, `aetia why <snapshot> path:/tmp/vUgefal --stats`. It is one
query on one trace on one machine, median of ten, end to end with stdout
redirected to a file. Nothing here says a query with `--max-depth` gets any
of it: when this was measured, that query kept insertion order. It no longer
does, and [Depth-budgeted queries, measured](#depth-budgeted-queries-measured)
has its figures.

Insertion order was taken from the same binary with `--max-depth 1000000`,
a cap far above any depth either order reaches, so it is non-binding and
the answer stays complete. That reproduction applies to the binary at
`d5925c8`, and equally to `main` at `d08a858`. On a later build the same
command runs the level walk. The two deterministic counters reproduced the
published figures exactly, 54,301 pops and 34,960,030 edges examined, which
is the evidence that this is the old traversal and not something near it.

| | pre-collapse | collapsed (default) |
|---|---|---|
| edges in graph | 6,336,441 | 1,761,817 |
| `nodes_in_result`, both orders | 7,296 | 7,296 |
| `frontier_pops`, insertion order | 54,301 | 54,301 |
| `frontier_pops`, bound order | **7,296** | **7,296** |
| `edges_examined`, insertion order | 34,960,030 | 13,803,907 |
| `edges_examined`, bound order | 280,584 | 104,110 |
| in-process `elapsed`, insertion order | 1.6064 s | 570.6 ms |
| in-process `elapsed`, bound order | 29.85 ms | 14.57 ms |
| end to end, insertion order | 1,836 ms | 802 ms |
| end to end, bound order | 282.5 ms | 223.5 ms |

**The answer is the same under both orders on this query.** The rendered
output, 110,348 lines holding every node, edge, root, severed frontier and
source offset, is byte-identical between the two orders on both builds,
checked with `cmp`. That is a stronger check than the counters. It holds
here because no budget fires. A node or edge budget truncates a differently
ordered discovery and may return different members. The renderings of the
two builds differ from each other, as they did before, because the collapse
merges source offsets.

Three observations.

**`frontier_pops` is the same on both builds.** It is 54,301 under insertion
order and 7,296 under bound order whichever snapshot is read. Collapsing
duplicate edges removes edges to walk, not relaxations to perform, so it
never moved this metric. Only `edges_examined` moves with the build.

**The collapse buys less latency under bound order.** Its end-to-end
advantage on this query fell from 1,836/802, 2.3x, to 282.5/223.5, 1.26x.
The README stated 2.3x and now states 1.26x. This retires a figure published
earlier, and the reason is above: most of it was duplicate-edge re-walking.
The collapse's size argument is untouched.

**`depth_reached` moved from 19 to 37 on both builds.** It is a `--stats`
diagnostic and this is not a regression. Insertion order, the order that
produced the 19 and has since been replaced, took the maximum over every
expansion, superseded ones included, and on this trace those reached no deeper
than 19. The 19 still reproduces on current code, measured on the release
binary built at `6b6003d` against the same snapshot: `--max-depth 1000000`
gives 7,296 nodes and `depth_reached` 19, where the uncapped bound-order query
gives the same 7,296 nodes and 37. The level order is also level-synchronous,
which is why a cap that cannot bind lands on the old value. Bound order
expands each node once at its widest bound, and the path that reached a node
there runs to 37. `design.md` says the frontier orders can give different
values and does not say which is larger; this is that case on real data.
Neither value is the correct one.

### Depth-budgeted queries, measured

A closure query that sets `--max-depth` used to expand a node once per
improving time bound. It now walks level by level and expands each node once
per level it appears at. This is what that is worth on the same query,
`aetia why <snapshot> path:/tmp/vUgefal --max-depth K --stats`, against
`Data/tc-e3-work/e3-v6.aetia` (format 6, 503,726 nodes, 1,761,817 edges),
with the release binary built at `6b6003d`. These are the deterministic
counters, not timings, so they are exact and were identical across three runs.

| `--max-depth` | `nodes_in_result` | `frontier_pops`, before | `frontier_pops`, after |
|---|---|---|---|
| 8 | 928 | 9,957 | **930** |
| 12 | 4,043 | 39,659 | **4,491** |
| 19 | 7,296 | 54,301 | **7,937** |

"Before" was measured on `main` at `d08a858`, the code prior to this change.
"After" is not a floor: a node that appears at more than one level is still
expanded once at each, so the pops exceed the node count by 2, 448 and 641.
The uncapped bound-order query above pops exactly 7,296.

| `--max-depth` | `edges_examined`, before | `edges_examined`, after | factor |
|---|---|---|---|
| 8 | 3,085,981 | **14,487** | 213x |
| 12 | 12,105,405 | **78,621** | 154x |
| 19 | 13,803,236 | **146,506** | 94x |

The same `main` at `d08a858` produced the before column. The pops fall by
10.7x, 8.8x and 6.8x, while the edge examinations fall by far more. One
avoided re-expansion is one whole adjacency scan avoided, so the edge saving
compounds where the re-expanded nodes had high degree. That explains the
mechanism. It is not a measurement of which nodes those were.

The 13,803,236 at cap 19 sits below the 13,803,907 recorded above for the
uncapped walk, with the same 54,301 pops. A cap at the walk's own depth gates
the deepest level's expansions. That is measured, not inferred: on the binary
built at `6b6003d`, same snapshot and query, cap 19 gives 7,937 pops and
146,506 edges examined, while caps 25 and 40 both give 7,937 and 146,733.
The pops are identical and cap 19 examines 227 fewer edges. The difference
between 13,803,907 and 13,803,236 is 671, which is printed nowhere else. It
is very likely the same effect under the old order, but the old order was not
re-measured for it.

**One observation, carrying no claim.** Between `--max-depth 6` and
`--max-depth 8` the answer grows from 176 nodes to 928. The node counts do
not depend on traversal order, and the jump points at a high-degree node
entering the frontier at level 7. Edge examinations do depend on order. They
still jump across that step, from 392 at cap 6 to 14,487 at cap 8, about
37x. The same step used to cost 786 at cap 6 and 3,085,981 at cap 8. So the
jump remains, and is roughly 200x smaller in absolute terms. Nothing in this
change addresses the underlying hub. It is recorded so the next reader does
not rediscover it.

### Re-measured on 2027-01-02

The same machine and inputs, at snapshot format 16, with every act CDM reports now read and
every process carrying the user it was started under. These are the figures the README
quotes. The sections above and below keep the figures they were taken at, and the formats
they used.

| | no collapse | default (collapsed) |
|---|---|---|
| build, total wall, one run | 106 s | 105 s |
| snapshot (format 16) | 306,893,472 B | 173,360,800 B |
| edges | 6,562,855 | 1,958,273 |
| `why path:/tmp/vUgefal`, text, median of 10 | -- | 435 ms |

The bench harness, which measures the build with no collapse, reports 62,339 mapped
events/sec, 28.7 MB/s and a peak RSS of 1,447.5 MiB.

The answer is 21,371 nodes over 284,112 edges, 346 roots, 4,234 of its nodes severed and
`complete: false` -- which is what an answer that reaches a side the log never gave has said
since 0.8.0. It is the same 21,371 nodes as before the ownership edges, and 8 more of its
edges, because a user is a root: an ancestor query reaches the identity a process ran as and
stops there, where a descendant query from that user would reach everything it ran.
`aetia eval` reports **7 of 7**.

### Re-measured on 2026-12-27

The same machine and inputs, with the code merged as `f4f277a`. These are the
figures the README quotes. The sections above keep the figures and the commits
they were taken at.

| | no collapse | default (collapsed) |
|---|---|---|
| build, total wall, one run | 102.3 s | 100.9 s |
| snapshot (format 10) | 294,273,136 B | 161,609,072 B |
| `why path:/tmp/vUgefal`, text, median of 10 | 180.7 ms | 112.9 ms |
| the same as JSON | 2,476.8 ms | 1,054.8 ms |

The bench harness, which measures the build with no collapse, reports 62,850
mapped events/sec, 30.0 MB/s and a peak RSS of 1,333.5 MiB.

The answer has not changed: 7,296 nodes, 1,116 roots and `complete: true`.
`aetia eval` again reports **7 of 7** in **1 of 4 scenarios** over 7,301 nodes.

The JSON answer is slower because it is 32 MB, or 69 MB with no collapse, and
producing it is most of the time. The older sections do not say which format their
query timings used, so how much of the difference from 223.5 ms is the code is
not known.

## Which commit produced which figure

The record figures were first recorded at commit `61d1606` and re-measured
identically at commit `55ed477`, the format 6 binary quoted here, which is also
where the plain (`--no-dedupe`) row was measured. The deduplicated figures were
measured on the branch that made the collapse the default. `aetia build`
collapses duplicate edges by default, so the deduplicated column is what a build
produces today; `--no-dedupe` keeps every edge, which is what the first run
recorded. That plain row is larger than the first run's 267,189,680 bytes
because the format has since gained a per-edge offset index.

The bound-order figures, and the matched insertion-order remeasurement beside
them, were measured at commit `d5925c8` on the `traversal-frontier-order`
branch, one session, on the machine named above. The pre-collapse snapshot
there is the format 6 build of the same trace described in this document.

The depth-budget figures were measured with the release binary built at
`6b6003d`, against the format 6 snapshot `e3-v6.aetia`; their before column
was measured on `main` at `d08a858`, the code prior to the level-synchronous
change.

Both of those snapshots predate format 7 and can no longer be opened. The
figures above stand as measured and were not re-measured; what has been
checked against the format 7 rebuild is that it answers the same. On
`e3-v7.aetia` the `--max-depth 19` row reproduces exactly —
`nodes_in_result` 7,296 and `frontier_pops` 7,937 — and the rebuild's own
build report reproduces every count this document opens with. Timings were not re-taken, and none here were
measured on the rebuild.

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
the two configurations rather than the two command lines. Which one is default
has changed since, and that flip moved no figure. The created-pipe fix later
moved roots, severed and `complete`, which the dated row records:

| | plain (`--no-dedupe`) | deduplicated (default) |
|---|---|---|
| edges stored | 6,336,441 | 1,761,817 |
| snapshot | 292,535,536 bytes | 159,871,472 bytes |
| `duplicate edges` reported | 5,104,753 | 5,104,753 |
| `why path:/tmp/vUgefal`: nodes / roots / severed / `complete` | 7,296 / 1,105 / 11 / false | 7,296 / 1,105 / 11 / false |
| ^ as of 2026-12-25 | 7,296 / 1,116 / 0 / true (inferred, not measured) | 7,296 / 1,116 / 0 / true |
| ^ after 0.7.0, before messages were linked, both measured | 7,296 / 274 / 3,112 / false | 7,296 / 274 / 3,112 / false |
| ^ in 0.8.0, once messages were linked, both measured | 21,327 / 316 / 4,230 / false | 21,327 / 316 / 4,230 / false |
| edges in that closure | 280,584 | 104,110 |
| source offsets across those edges | 280,584 | 280,584 |

**The answers are identical.** Same node set, same roots, same severed
frontiers and the same verdict in both columns when this table was measured:
1,105 roots and eleven `EVENT_CREATE_OBJECT on Pipe` frontiers. Since the
created-pipe fix the deduplicated build reports 1,116 roots and none. Only that
build was rebuilt at the fix. The plain column's dated figures are inferred from
it, because severance is counted before any collapse. The sorted list of all
280,584 source offsets in the closure is the same list in both — so the
deduplicated answer reaches every telemetry record the plain one does, through
104,110 edges instead of 280,584. `aetia inspect --verify` reports every section
checksum matching on both, and `inspect` names which build it is reading. The
`duplicate edges` figure is the honest baseline any reduction must beat, so it
is counted before the collapse and is deliberately unmoved by it — which is what
lets that baseline survive a collapsing default.

Deduplication removes 72.2% of the edges and 45.4% of the snapshot. Both
numbers are from a single build of each form on one machine; sizes are
deterministic for a given binary and input, and no timing is claimed.
