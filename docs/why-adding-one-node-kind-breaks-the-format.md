---
title: "Why adding one node kind breaks the snapshot format"
description: "Aetia's model could not represent a group identity, so a privilege drop was counted as damage. Closing that gap cost a format break, and this is what the break buys."
---

# Why adding one node kind breaks the snapshot format

*Aetia v0.3.0. Every figure below is measured, and the measurement is named.*

A process calls `setgid` and drops its group privileges. Until format 8 our
auditd adapter read that record, understood it completely, and then refused
it: the call was counted as damage, with a reason naming what the model was
missing.

Nothing was wrong with the parser. The model had no group. `NodeKind` is a
closed enum and it is written to disk, so there was no node for a
`RunsAsGroup` edge to start from. Adding one is a one-line change to the
enum and a format break for every snapshot in existence. This is about why
it is a break, and what the break buys.

## What the model could not say

The adapter had three syscalls in this position: `setgid`, `setregid` and
`setresgid`. It recognised all three and could represent none of them.

The important part is that it said so. A refused syscall does not go into
the `unmapped syscall` bucket with the long tail the adapter ignores. It
gets its own reason, because a reader has to be able to tell "this adapter
does not look at that" from "this model has no node for that". The first is
a gap in coverage. The second is a gap in the data model, and only one of
them is fixed by writing more adapter code.

That distinction is what made the limitation honest while it stood. It is
also what made it impossible to leave alone.

## Why this is a break and not a migration

A snapshot carries a format version, and the reader compares it with a
strict `!=`. There is no migration path, by choice: a format 7 file is not
upgraded to format 8, it is rebuilt from the source log.

That is a real cost, paid in full every time. The DARPA E3 build is 3.17 GB
of input and about nine minutes of work, and every snapshot built before the
bump stops being readable the moment the bump lands. We pay it because the
alternative is a converter that has to be correct about every field it does
not change, and a converter is code that runs on data nobody is looking at
any more.

Rebuilding is reproducible. Converting is a claim about a file you no longer
have the inputs for.

## Three ways a stale snapshot is refused

The version check is the obvious one. It is not the only one, and the other
two matter because the first is a single integer that a truncated download
or a hand-edited header could get wrong.

**The version word, before anything is read.** The reader rejects a
mismatched version before it touches a single section. Nothing downstream
runs on a file from the wrong format.

**The report block's own size.** The report section declares its element
size as the size of the report struct itself, which moved from 312 to 328
bytes when the per-kind arrays each grew a slot. A format 7
block declared against an expected format 8 size is a corrupt section even
if the version word has been forged to agree.

**Every section must be present.** The reader walks `SectionId::ALL` and
requires each member. Format 8 added a `NodeGid`
section to hold the gid a group node stands for. A format 7 file does not
have it, and cannot be made to.

Three independent checks, any one of which stops a stale file. None of them
was added for this change; the change simply had to satisfy all three.

## What the compiler refuses

The persisted width of the per-kind counters is written as a bare literal:
`[u64; 6]` for node kinds and `[u64; 15]` for edge kinds. In memory the same
counters are `[u64; NodeKind::COUNT]` and `[u64; EdgeKind::COUNT]`.

The write path assigns one to the other. Array assignment in Rust requires
equal lengths, so adding a kind to the model without changing the persisted
literal does not compile. The format cannot drift away from the model
quietly, because the two are joined by an assignment that has to typecheck.

This is the part worth stealing. A constant that must match another
constant is a comment unless something forces the match; here the force is
the type system, and the failure arrives at build time rather than as a
field of zeros in a file somebody reads next year.

## The bytes, exactly

The E3 trace rebuilt at format 8 gives 503,726 nodes, 1,761,817 edges and
13,911,713 records, with the build reporting nothing dropped, assumed or
weakly keyed. Those are the same figures as the format 6 and format 7
rebuilds of the same three inputs. The change moved bytes and did not touch
ingest, which is the only claim the rebuild is there to support.

The file grew from 159,871,472 to 161,886,448 bytes. That delta of 2,014,976
is accounted for exactly:

| | |
|---|---|
| the `NodeGid` column | 503,726 nodes x 4 bytes = 2,014,904 |
| padded to the 64-byte section alignment | 2,014,912 |
| the report block crossing an alignment boundary | 64 |
| **total** | **2,014,976** |

The last row is the one with a story. Section bodies round up to a 64-byte
alignment, so a block that grows inside its current multiple costs nothing
on disk. When the format went 6 to 7 the report block grew 288 to 312 bytes
and the file did not grow at all, because 288 and 312 both round to 320.
This time 328 rounds to 384, so the same argument that predicted no growth
before predicts 64 bytes now.

It is the same reasoning either way. We have seen people treat "the last
change was free" as evidence that this class of change is free, and it is
not: the padding argument predicts the outcome, it does not promise a
particular one.

## What this costs us

Neither half of privilege-transition mapping has run on real telemetry. The
uid half shipped earlier, the gid half ships now, and the one auditd capture
we have held no transition of either kind, so both are exercised by
synthetic records and nothing else. The tests pin the register each syscall
carries its identity in, and that is a smaller claim than it sounds: it says
the code reads what we believe the kernel writes, not that we have watched
it do so.

There is also a renderer gap, and it has outlived the change that created
it. A group node's gid is visible in the text and dot output, and in the
GraphML export added later, and it is still absent from the query JSON. The
original reason was that adding the key would move a second schema version
and this change was allowed to move exactly one. The snapshot format has
moved again since, and the export document has brought a seventh version of
its own, so that reason has expired and the key is still missing. It is a
gap we have kept, not a cost we paid once, and it is written down rather
than left to be discovered.

## Where this leaves the project

A privilege drop now has a node to point at, and the graph says
`Group --RunsAsGroup--> Process` where it used to record damage. The count
of things the model recognises but cannot represent went down by three.

The format is at 9 now and still forward-only. The bump to 9 was not another
node kind — it records which attribute disagreed when two source records
describe the same entity differently — but it paid exactly the same price
this article describes: every snapshot built before it, format 8 included,
stopped opening the moment it landed, and the three refusals above had to be
satisfied again by a change that had nothing to do with node kinds.

The next kind that does not fit will cost another break, another rebuild and
another nine minutes, and will have to satisfy the array assignment as well,
which a non-kind change like format 9 never touches.

That sentence was written as a prediction and has since been charged.
`UnixSocket` arrived at format 10, for a unix-domain `connect` — 195 of the
290 connects on the auditd capture — and the bill was exactly the one
described here: both per-kind arrays grew a slot, the block went from 432 to
448 bytes, the size test demanded its new row, the baseline demanded a
re-bless, and every format 9 snapshot was stranded. One thing the account
above does not cover turned up with it. A node kind alone was not enough: a
`Connect` edge landing on a socket fails `Event::validate`, because each edge
kind names one legal pair of endpoints, so the change needed a sixteenth edge
kind as well and widened the second array for a reason this piece had
attributed only to the first.

That is the intended price, and it is worth seeing it charged to a second,
unrelated change. A model that is cheap to extend on disk is a model that
can be extended without anyone noticing, and the whole argument for
publishing these numbers is that nothing changes quietly.
