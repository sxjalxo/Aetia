# The Sysmon corpus run

The adapter is documented in `design.md` Appendix D. This is the record of the
one run it has had against real Sysmon data: what was run, what came out, and
what that does and does not establish.

## The input

One file from the public EVTX-ATTACK-SAMPLES corpus,
`AutomatedTestingTools/Malware/rundll32_cmd_schtask.evtx`: **50 records**. The
corpus is third-party, GPL-licensed and gitignored, so it is kept under `Data/`
on the machine that ran this and nothing from it is committed to this
repository, which is Apache-2.0. The command, with the path left relative:

    aetia build --source sysmon rundll32_cmd_schtask.evtx --out sysmon.aetia
    aetia inspect sysmon.aetia

This is one file out of the 60 that were inventoried. Nothing here generalises to the
rest of it, and nothing was run over the whole thing.

## The figures

The build was made at `80e1ccf`.

    nodes: 22   edges: 29
    node kinds: Process 10   File 10   User 2
    edge kinds: Exec 8   Spawn 8   Create 5   RunsAs 8
    records read: 50   unreadable: 0
    events seen: 66   mapped: 29   dropped: 0   malformed: 0   unsupported: 37
    attribute conflicts: 2   kind collisions: 0   duplicate edges: 0
    severed nodes: 0   unattributable drops: 0
    unsupported: 3 x event 10, 10 x event 12, 24 x event 13

`inspect` on the snapshot:

    format version: 8      source: sysmon      adapter version: sysmon-0.1
    read: complete
    fidelity: nothing dropped, assumed or weakly keyed (this build declared
              each of these; it did not decline to say)
    inputs: 1 -> rundll32_cmd_schtask.evtx (50 records)

Both blocks above are the output of the format 8 build this run was made with. A
later build reports its own `format version:` and appends named counts to the
attribute-conflicts line; this run has not been re-measured since, so what that
group would contain here is not known. The format was 9 when this paragraph was
written and is 10 now, which is why it no longer names one.

How the figures reconcile. `events seen` counts events, not records: one Sysmon
process-create record yields three (Spawn, Exec, RunsAs). The 50 records are
8 process creates, 5 file creates and 37 records of other kinds. 8 x 3 + 5 =
29 mapped, which is the edge count, and 29 + 37 = 66. The 37 unsupported
records are 3 process-access (10), 10 registry key events (12) and 24 registry
value events (13), each declared unsupported in Appendix D.5. This file holds
no network-connection record, so **event 3 was not exercised here**.

## What the run establishes

**`TargetFilename` is confirmed against real records.** The adapter refuses an
event-11 record that has no `TargetFilename` and counts it `malformed`.
`malformed` is 0 over five event-11 records, so the name resolves. A field name
taken from documentation and wrong would have shown as five refusals here. The
same argument covers the event-1 fields (`ProcessGuid`, `ParentProcessGuid`,
`Image`, `User`), each required and each refused when absent: eight records, no
refusals.

**The fidelity line reads zero, and means it.** Nothing was dropped, nothing
was assumed and nothing was weakly keyed, and the adapter *declared* all three
rather than declining to say. Counters that exist and read zero on real data is
the claim this adapter makes. It is a measurement over 13 mapped records, not a
property of Sysmon logs.

**The attribute-conflict count rose from 1 to 2, and the cause is unresolved.**
The same file was built before event 11 was mapped, at `532bad9`, and again
after:

| | before (`532bad9`) | after (`80e1ccf`) |
|---|---|---|
| mapped | 24 | 29 |
| unsupported | 42 | 37 |
| nodes | 17 | 22 |
| File nodes | 5 | 10 |
| attribute conflicts | 1 | 2 |

Every row reconciles: the five event-11 records left the unsupported bucket and
became five Create edges and five File nodes, and no other count moved.

The rise coincided with event 11 producing File nodes and re-asserting `Image`.
The File-node count rules out a File-node merge: five event-11 records added
exactly five File nodes (5 to 10), one new node each, where a merge would have
given 9. Process nodes stayed at 10, so every event-11 process was already known
from event 1. Event 11 re-asserts `exe_path` from its `Image` on those existing
nodes, and attribute merging compares strings exactly, so an `Image` that
differs in casing from the one event 1 recorded would conflict there; the path
case fold does not touch process attributes. Event 11 also re-asserts `pid`, and
attribute merging covers `pid`, `ppid`, `cmdline` and `start_ts` too, so the
conflicting attribute need not be `exe_path`. That is a candidate consistent with
the figures, not a finding. `inspect` can now name the attribute that conflicted
and show the discarded value, but this run was built at format 8, before it
could, and has not been rebuilt since, so the cause is unresolved. Rebuilding
it at the current format and reading the named attribute would settle it —
the third place this advice is written, after `design.md` and
`limitations.md`, and all three had gone stale on the same number. A
later rise in conflicts should be investigated and not dismissed, and the
investigation is now cheap.

**The severance figures are not evidence.** `severed nodes: 0` and
`unattributable drops: 0` are structural zeros: the adapter reports no
attributions, so they read 0 on every Sysmon snapshot, here with 37 of 50 records
unsupported. Unlike the fidelity line, which was declared, these must not be read
as a measurement that no edge was lost.

## What it does not establish

**There are no recall or precision figures, and there cannot be.** The corpus
labels each file with a MITRE ATT&CK technique. It carries no ground-truth list
of the entities an attack touched, so there is nothing to score a retrieval
against. This run therefore validates *parsing and mapping against a real
corpus* and nothing about whether the graph answers a causal question
correctly.

For the same reason it **does not close the "second dataset family" roadmap
item**. That item is a second source of ground truth, and technique-named files
are not one.

Beyond that, the following were not exercised by this run:

- **The `Accept` path.** No inbound connection record was available. See
  Appendix D, limit 2.
- **The `SystemTime` fallback.** Every record had a usable `UtcTime`.
- **Events 1, 3 and 11 at volume.** Fifty records is a parse check, not a load.
- **Anything about performance.** No timing was taken and none is claimed.
