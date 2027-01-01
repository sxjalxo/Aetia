# Using Aetia

Back to the [README](../README.md).

## The commands

```
aetia build    <input>... -o snapshot.aetia [--source cadets|auditd|sysmon] [--strict] [--limit N] [--schema S] [--no-dedupe]
               [--follow [--follow-idle MS]]
aetia build    - -o snapshot.aetia --source auditd [--strict] [--limit N] [--no-dedupe]
aetia inspect  snapshot.aetia [--verify] [--format text|json]
aetia why         snapshot.aetia <selector> [--host H] [--at T]    [budgets] [--verify] [--format text|json|dot|graphml]
aetia ancestors   snapshot.aetia <selector> [--host H] [--at T]    [budgets] [--verify] [--format ...]
aetia descendants snapshot.aetia <selector> [--host H] [--after T] [budgets] [--verify] [--format ...]
aetia impact      snapshot.aetia <selector> [--host H] [--after T] [budgets] [--verify] [--format ...]
aetia path        snapshot.aetia <from> <to> --after T  [--host H] [--verify] [--format ...]
aetia bench    <build|all> -o results.json [--baseline P] [--scale N] [--seed N] [--iterations N] [--quick]
               [--input <path>...] [--target <selector>...]
aetia eval     --snapshot S --labels L [--out P] [--format text|json]
```

`T` is in nanoseconds since the Unix epoch. The budgets are `--max-depth`,
`--max-nodes` and `--max-edges`, and an answer that one of them cut short says so.
With `--fail-on-truncated`, an answer that is not complete, for that reason or
because records were dropped, also exits 3.

`aetia build` ingests a CDM18 or CDM20 Avro trace, a Linux audit log with
`--source auditd`, or Windows Sysmon `.evtx` files with `--source sysmon`, into a snapshot — an mmap-backed file whose adjacency is read
without parsing anything at query time. A CDM trace may be split across
several files of one release: name them in stream order and they are read as one logical trace
(auditd takes a single log; Sysmon takes one or more `.evtx` files in order). For CDM, record ordinals then run continuously across the
whole trace (a Sysmon `source_offset` is the log's own per-file `EventRecordID` and does not), and the snapshot stores the inputs it was built from — each file
name with the number of records read from it — so an ordinal can be resolved
back to a file without knowing what was on the command line. `aetia inspect`
prints that list. The build summary is the drop-accounting report, and it is
meant to be read rather than skimmed.

A build collapses duplicate edges by default — see
[Edge deduplication](e3-run.md#edge-deduplication-measured-on-the-same-trace) — and
`--no-dedupe` turns that off. `--dedupe` is still accepted, so an existing
command line keeps working; it now asks for what already happens. Passing both
is a usage error rather than a silent precedence rule.

`aetia eval` scores a snapshot against a ground-truth label file and reports
**labelled-entity recall** — of the entities a label file names, how many a
scenario's anchor query returned — beside the result size that makes it
interpretable. Both inputs are required: it never falls back to generated data.
It checks every section checksum of the snapshot first, and a snapshot that
fails one is refused rather than scored.
It reports **no precision**, deliberately and for a stated reason, and it says
"not measurable" rather than `0 of 0` when nothing was measured. The committed
label file is `../eval/cadets-e3.json`, 36 entities transcribed by hand from the
DARPA TC E3 ground-truth report; `design.md` §9 is the binding description,
including what the figure cannot be read as.

**It has been run against the real E3 snapshot, and the figure covers 1 of 4
scenarios.** §3.1 — the one evaluated of the four — reports a labelled-entity
recall of **7 of 7** over a result of 21,332 nodes, with zero unresolved and zero
malformed selectors. §3.8, §3.13 and §3.14 report `NOT COVERED`, because the
attack paths they anchor on are absent from the published trace, and the run
exits 0. The first run, on 2026-12-05, gave the same recall over 7,301 nodes but exited 1: a
scenario could not yet be declared outside a dataset, so those three were
`NOT EVALUATED`. Their absence is a
property of the dataset, not of Aetia: exact-string counts over the three raw
Avro inputs find `/tmp/grain`, `/tmp/XIM`, `/tmp/done.so` and `/tmp/pEja72mA`
**zero** times each, while §3.1's `/tmp/vUgefal` and `/var/log/devc` are present
and both resolved. **`7 of 7` is never to be quoted without `1 of 4 scenarios`
beside it** — it is 7 of the file's 36 entities in one of its four scenarios,
not a verdict on Aetia's retrieval on E3. See [Limitations](limitations.md) and
`design.md` §9 and §10.

A second label file, `../eval/cadets-e5.json`, covers both CADETS attacks in the E5
trace: 13 of 13 in 2 of 2 scenarios, over 24 of its 122 files. [The E5
run](e5-run.md#the-attacks) has the result sizes and what bounds them.

In a trace of several machines, an anchor or an entity can carry `"host": "NAME"`, which
confines it to that machine as `--host` does a query. Without it, every machine is
searched. A host the snapshot does not have leaves the scenario unevaluated, and the run
exits 1.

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
| Scenario self-declared outside a dataset's coverage | in the label schema since version 2, checked rather than trusted; `../eval/cadets-e3.json` declares §3.8, §3.13 and §3.14, each with its evidence, so a re-run reports **1 of 4 scenarios** evaluated, three `NOT COVERED`, the same **7 of 7**, and exit 0 |

Everything above the gate row describes committed artifacts and is reproducible
from this repository. The gate row is *executed*, which is not *passed*: it ran
and reported truthfully, and what it reported includes that this dataset
supports one of the four scenarios. So the figure is a claim about Aetia's
retrieval behaviour on §3.1 of real telemetry, and about nothing wider.

### Piping a log into a build

`-` as the input reads an audit log from stdin, so a rotated, compressed log
needs no temporary file:

```bash
zcat /var/log/audit/audit.log.1.gz | aetia build - --source auditd -o audit.aetia
```

The build reads until the stream ends, then writes one snapshot. A clean end
prints a `stream: stopped (eof)` line and `read: complete`, which means the pipe
closed, not that the producer succeeded: check its exit status separately.

Syslog puts a header before each line it relays, and Aetia does not read such lines: a
log of nothing else is refused. Remove the header on the way in:

```bash
sed -E 's/^[^=]* (node=|type=)/\1/' relayed.log | aetia build - --source auditd -o audit.aetia
```

A producer that never closes, such as `tail -f`, keeps the build waiting.
Interrupting the pipeline does not produce a snapshot. Bound it with `--limit N`,
which counts **lines, not events** (one audit event spans several lines):

```bash
tail -n +1 -f /var/log/audit/audit.log | aetia build - --source auditd --limit 100000 -o audit.aetia
```

This stops after 100,000 lines and marks the snapshot a partial read; on a
quiet log the shell may then appear to hang, although the snapshot is written,
until `tail` next writes and finds the pipe closed. If fewer lines than that
ever arrive, the build goes on waiting. To read a growing file and stop when it
goes quiet, use `--follow` on the file instead.

`-` is for `--source auditd` only, takes no other input beside it, and cannot be
combined with `--follow`. [Limitations](limitations.md) says where a streamed
read differs from a file read.

### Naming an entity

Every query takes a `<selector>`:

```
path:<filesystem-path>     a file, by its full path
pid:<pid>                  a process, by process id
addr:<ip>                  a network endpoint, at any port
addr:<ip>:<port>           a network endpoint, at that port
addr:[<ip6>]               IPv6 needs brackets to carry a port
uuid:<entity-id>           the telemetry source's own object id
node:<node-id>             a node in this snapshot, by its id
```

A bare argument is a path, so `C:\Windows` works without a prefix. A selector
may match several nodes — a deleted-and-recreated path is two entities, not one
— and all of them are explained; `--node` narrows that set but cannot point
outside it.

A Windows path, one that starts with a drive such as `C:\` or with a backslash, is found
in any case. Any other path must be spelled as the log has it, since `/tmp/a` and
`/tmp/A` are two files.

A log can hold several machines, and `/etc/passwd` is on each. `--host` keeps the
matches on one, by the name `aetia inspect` lists, in any case:

```bash
aetia inspect cadets-e5.aetia          # hosts: 3 (ta1-cadets-1: 96136 nodes, ...)
aetia impact cadets-e5.aetia path:/etc/passwd --host ta1-cadets-1
```

An auditd log says which machine a line is from only when `name_format` is set in
`auditd.conf`, or for forwarded lines in the configuration of the sender.

On `path` it applies to both ends, and an answer of no route then names the host it
holds for. Without it, a snapshot of two or more hosts says which host each answer
is about; a `path` with no route has no nodes to say it of, and covers every host.

`addr:` matches a node whose local **or** remote address is the IP. With a port,
an address is paired with *its own* port, so `addr:<local>:<remote-port>` names
a combination no node has and matches nothing. A selector that matches nothing
exits 2, which is a different answer from an entity with no history.

A process that started one program and became another is named by both, as in
`Process 3626 limits -C daemon /usr/sbin/sshd, then /usr/sbin/sshd`. Between more than
two it counts the rest, and `--format json` lists each with its time in `programs`.

A file that was renamed, or had several names at once, is found by any of them and shown with
the first and the last, as in `File /etc/passwd+ (also /etc/passwd)`. `--format json` lists all
in `names`. What renamed it has a `Rename` edge to it, for auditd and CADETS.

### Loading an answer into a graph tool

`--format graphml` on `why`, `ancestors`, `descendants`, `impact` and `path`
writes one GraphML document describing the answer, for graph tools. Gephi, yEd
and NetworkX read GraphML and are the expected targets; the output has not been
loaded into any of them:

```bash
aetia why cadets-e3.aetia path:/tmp/vUgefal --format graphml > why.graphml
aetia path cadets-e3.aetia pid:4721 path:/tmp/vUgefal --after 0 --format graphml > route.graphml
```

Unlike `--format dot`, which is a picture, this is an interface with a version
of its own (`export_schema_version`), typed keys and byte-stable output. It
carries every node attribute, the role of each node (target, root, truncated
frontier, severed frontier), one `<edge>` per stored edge with its
`source_offsets`, and the answer's `complete` flag and truncation reason. A
graph, node or edge whose own data XML 1.0 could not hold carries
`unrepresentable_keys`, giving `key=count` per altered attribute; those counts
sum to the document-wide `unrepresentable_chars`. A file that had several names has them
in `names`, and a process the programs it started in `programs`, each as the JSON text of
the list that `--format json` gives. Two
things to know before drawing it: the edge set is the traversal tree plus the
edges it crossed, **not** the induced subgraph on the nodes, and a character XML
cannot hold is replaced and counted in `d_unrepresentable_chars`. Node ids are
local to the document; join on `d_entity`. See [Limitations](limitations.md) and
`design.md` section 13.

## Try it in three commands

No sample trace is committed — the DARPA TC E3 data is gigabytes behind a
third-party download, and vendoring it is neither legal nor useful. But the
benchmark generates a synthetic CDM trace and leaves it on disk, so there is
something to build without obtaining anything:

```bash
cargo build --release
./target/release/aetia bench all --quick -o /tmp/results.json
./target/release/aetia build /tmp/bench-work/synthetic-5000-42.bin -o /tmp/sample.aetia
```

To measure telemetry you already have rather than a generated trace, point the
same loop at it. Several files are read as one logical trace, and `--target`
names a query case by selector:

```bash
./target/release/aetia bench all -o /tmp/real.json \
  --input trace.bin --input trace.bin.1 \
  --target path:/tmp/vUgefal
```

`--scale` and `--seed` do not apply there, and `--baseline` is refused: a
baseline is blessed from the generated workload, and a real trace's counts are
a different population. The figures are still **pre-collapse**, because that is
what the benchmark measures, so they are not what a default `aetia build` of
the same trace costs — [the real-dataset run](e3-run.md) carries both.

The `build` command above prints the drop-accounting report, which is the thing
worth reading:

```
nodes: 200   edges: 4533
node kinds: Process 50   File 150
edge kinds: Spawn 49   Write 2500   Read 2500
pass one: records: 5449   entities: 300   unsupported: 0   malformed: 0   duplicates: 0   kind conflicts: 0
attributes: every present value was usable (0 dropped)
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
stopped the walk, or a `[severed frontier]` where something that would have
continued it is missing: a record the adapter could not use, the other side of a
CADETS unix socket, where the log does not name it, or a process Sysmon could not
identify. `complete: false` means this answer stops somewhere it should not — never
merely that the input had drops.

A drop leaves a `[severed frontier]` only where it **named** the entity it
severed. A drop that named nothing marks no node, so `complete: true` and an
empty severed list are not a measure of what the input lost, and the statement
line says so. How many drops named nothing is not stored in a snapshot; a build
report is the only place it is said, and `provenance.drops_naming_nothing` in
the JSON is `null` to state that rather than imply a zero.

Every answer also says whether the snapshot itself was checked. A query opens a
snapshot without reading all of it, so a damaged byte that still holds a legal
value is answered from. `--verify`, on `inspect` and on every query command,
checksums the whole file first and refuses if any section fails; without it the
answer reads `verified: no`. Use it once on a snapshot that was copied or stored,
or on every answer that will be published.

For real data, `design.md` Appendix A is the runbook for DARPA TC E3 and
Appendix C is the same for a Linux audit log you capture yourself. Appendix D
documents the Sysmon adapter, and [the Sysmon runs](sysmon-run.md) are its two on real
logs. A log that other machines forward their events to is read as any other:

    aetia build --source sysmon path/to/Sysmon.evtx -o sysmon.aetia

`--follow`, `--schema` and `--limit` are refused for `--source sysmon` rather
than ignored. Only event IDs 1, 2, 3 and 11 are mapped; every other ID is counted
as unsupported and named in the build summary, and `docs/limitations.md` says
why for each. Events that other programs wrote to the same log are counted the same way. A
file with no Sysmon event in it is refused, and so is a log of which damage leaves nothing;
no snapshot is written then. For development, `aetia-fixtures` generates CDM and auditd traces and
`.evtx` files programmatically, including the scalable synthetic trace used above.

## Reading attribute conflicts

When two records describe one entity and disagree about an attribute, the
builder keeps the first value and counts the disagreement. The count has always
been in the build report and in `aetia inspect`; both now also say *which*
attributes disagreed and show a sample of what was discarded.

`inspect` prints the count line with named counts on it, ordered by count
descending and then by attribute declaration order, naming only attributes whose
count is non-zero. For example (illustrative, not measured output):

```
attribute conflicts: 2 (cmdline 1, exe_path 1)
```

Below it comes one indented row per sampled conflict: the node index, the
attribute name, and the **discarded** value. The kept value is not repeated
because it survives on the node. The sample holds at most four conflicts per
attribute, so a conflict beyond the cap is counted but not located. When an
attribute's sample was cut short, a note reading
`(showing N of TOTAL for <attr>)` is printed for it. All the rows come first, in
the order the snapshot stores them and not grouped by attribute, and then all the
notes; N is the number of rows the snapshot actually holds, not the cap.

`inspect --format json` carries the same information under `report`, beside
`attr_conflicts`, which is unchanged in name and value: `attr_conflicts_by_field`
is an object of counts with zero-valued attributes omitted, and
`attr_conflict_samples` is an array of `{node, field, discarded}`. The elision
note is **text-mode only**. The JSON carries the histogram and the rows, so a
consumer compares the two counts itself.

**Compatibility.** With no conflicts the build report line is byte-identical to
what it has always printed (`attribute conflicts: 0   kind collisions: 0 ...`),
so a parser of the quiet case did not move. A populated build is different: the
line gains a trailing parenthesis group, so a parser that matches
`attribute conflicts: <integer>` through to end-of-line **will break** on it.
That is the one compatibility break in this change. The snapshot format is now
12 and `inspect --format json` `schema_version` is 10; a format 11 snapshot is refused
rather than misread, and must be rebuilt. A second name of a file is counted in
`file names`, not here.

## The crates

| Crate | Responsibility |
|---|---|
| `aetia-model` | The canonical event model: entities, edge kinds, the direction table, the ingest report |
| `aetia-graph` | Construction and storage: the builder, the frozen CSR graph, the mmap snapshot format |
| `aetia-query` | Traversal: `why`, `impact`, `ancestors`, `descendants`, `path`, with budgets |
| `aetia-cadets` | The DARPA TC CDM18 and CDM20 adapter, in two passes over the input |
| `aetia-auditd` | The Linux auditd adapter: `ENRICHED` and `RAW` logs of one machine or several, grouped by audit serial, with every entity id synthesised |
| `aetia-sysmon` | The Windows Sysmon adapter over native `.evtx` files (event IDs 1, 2, 3 and 11); the only crate that depends on the `evtx` parser |
| `aetia-json` | Key-sorted JSON rendering for query and inspect output and the bench baseline, so key order does not depend on `serde_json` feature unification |
| `aetia-fixtures` | Scenario, CDM, auditd and `.evtx` fixtures, including a seeded synthetic generator |
| `aetia-cli` | The `aetia` binary |
| `aetia-bench` | Measurement: the seeded synthetic workload, the instrumented ingest loop, graph and query statistics, and the baseline gate. `--input` points the same loop at telemetry already on disk, which is how the real-trace figures in [the real-dataset run](e3-run.md) were taken |
| `aetia-eval` | Retrieval evaluation: the ground-truth label schema and loader, labelled-entity recall, and the evaluation document |

`design.md` is the specification. It is binding: where these documents and the
specification disagree, the specification is right and the document is a bug.
