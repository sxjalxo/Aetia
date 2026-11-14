# Running Aetia against DARPA TC E3 CADETS

This is a manual gate, executed once when the data is available. It is
deliberately not part of CI: the input is large — the README states no size —
and lives behind a third-party download.

Build the binary once with `cargo build --release -p aetia-cli`. Commands below
are written as `aetia`; run `./target/release/aetia` or put it on your `PATH`.

## 1. Get the data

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

Do not commit any of it. The repository ignores `*.aetia` snapshots and the
E3 schema and tarball paths deliberately, but not trace files: keep those
outside the repository. See `scripts/fetch-cadets-e3.md`.

## 2. Build a snapshot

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
`nodes` and `edges` from the second line, and every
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

## 3. Inspect what was built

    aetia inspect cadets-e3.aetia
    aetia inspect cadets-e3.aetia --verify

`--verify` checksums every section and is slow by design; the plain form is
O(1) and is what you would use routinely. `--format json` is also accepted.

## 4. Ask the question the project exists to answer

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

## 5. Record the result

Write the numbers from steps 2 and 4 into the README alongside the exact
commit hash that produced them. Until that is done, no figure derived from the
fixtures may be presented as a CADETS result.

## Known limits of this adapter

### Reading the drop breakdown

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
  object. These are bookkeeping events like `EVENT_OPEN`, and every event whose
  object is a `Pipe`, since no `EdgeKind` has a Pipe endpoint.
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

Separately from the breakdown, the `malformed` and `kind conflicts` counts are
damage, and `--strict` rejects them.

### Modelling choices

- Only `SUBJECT_PROCESS` subjects become nodes. Threads, units and basic blocks
  are counted as unsupported (`Subject of type <T>`).
- Bookkeeping events — open, close, seek, dup, exit and the rest — are
  deliberately not edges. They describe access, not influence.
- `ppid` is never populated; the parent relationship reaches the graph as a
  `Spawn` edge instead.
- A file's path comes only from an event's `predicateObjectPath`, because
  CDM18's `FileObject` carries no path field. A file touched by no
  path-carrying event stays unnamed.
