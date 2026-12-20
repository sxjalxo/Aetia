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

**The path case fold adds an attribute conflict, and that is correct.** The
same file was built before event 11 was mapped, at `532bad9`, and again after:

| | before (`532bad9`) | after (`80e1ccf`) |
|---|---|---|
| mapped | 24 | 29 |
| unsupported | 42 | 37 |
| nodes | 17 | 22 |
| File nodes | 5 | 10 |
| attribute conflicts | 1 | 2 |

Every row reconciles: the five event-11 records left the unsupported bucket and
became five Create edges and five File nodes, and no other count moved.

The conflict rose by one. Identity for a File folds the path's ASCII case, so a
path Windows wrote in two casings is one File node. Before event 11 a file
could appear only as an event-1 `Image`; now the same file can also appear as an
event-11 `TargetFilename` in a different casing, the two merge into one node,
and the node's `path` attribute then holds two spellings. That is recorded as a
conflict instead of being silently resolved to one of them. **A later rise in
attribute conflicts on case-varied data is this, and is not a regression.**

State the limit of that explanation. `inspect` reports the conflict *count* and
does not name the node or the attribute, so the mechanism is consistent with the
observation (1 to 2, exactly when event 11 began producing File nodes) and is not
proven by it. Proving it needs a report that names the conflicting node, which
does not exist.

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
