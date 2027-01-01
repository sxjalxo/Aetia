# The Sysmon runs

The adapter is documented in `design.md` Appendix D. This is the record of the
two runs it has had against real Sysmon data: what was run, what came out, and
what that does and does not establish. The first is one file of a public corpus.
The second, [three machines that forward to one](#three-machines-that-forward-to-one),
is at the end.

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

**A second file was read for event 2,** on 2027-01-01, when `sysmon-0.5` began mapping it:
`Defense Evasion/sysmon_2_11_evasion_timestomp_MACE.evtx`, the one file of the inventory
named for that event. It holds two records, and before the change it built one edge and
reported `1 x event 2` unsupported. It now builds both:

    nodes: 3   edges: 2
    edge kinds: Create 1   ChangeAttributes 1
    events seen: 2   mapped: 2   dropped: 0   malformed: 0   unsupported: 0

Which is the whole of what that event is for: the file was made, and then the same creation
time was set back to hide when it arrived. No other file was opened.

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

Both blocks above are the output of the format 8 build this run was made with.

**Built again on 2026-12-28** at `a7c0a60`, snapshot format 11, adapter version
`sysmon-0.2`:

    nodes: 23   edges: 29
    node kinds: Process 11   File 10   User 2
    attribute conflicts: 1 (exe_path 1)
    severed nodes: 2 (inbound 2, outbound 2)
    hosts: 1 (MSEDGEWIN10: 23 nodes)

Every other count is the same. The one node more and the one conflict fewer are the same
change, explained below. All 50 records name the machine, `MSEDGEWIN10`.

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

**The attribute-conflict count rose from 1 to 2, and both causes are now known.**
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

The later build names the two attributes and the values discarded, and the records say
where each came from:

- **The one that was there before is a pid, and it was a fault.** Sysmon could not
  identify the parent in two of the eight process creates and gave both an all-zero
  GUID, with pids 836 and 1216. The adapter took that GUID as a key and made them one
  process, so `descendants` of one listed what the other had started. From `sysmon-0.2`
  each is a process of its own, and an answer that stops at one says it is incomplete.
- **The one event 11 added is a spelling.** Event 1 gives a parent's image as
  `C:\Users\Public\test.tmp` and event 11 gives the same process
  `c:\Users\Public\test.tmp`. The key folds case and an attribute does not, so this
  one is still counted.

**The severance figures are not evidence.** No drop is attributed to an entity, so
`unattributable drops` reads 0 on every Sysmon snapshot, here with 37 of 50 records
unsupported, and `severed nodes` counts only the processes with an all-zero GUID.
Unlike the fidelity line, which was declared, these must not be read as a measurement
that no edge was lost.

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

- **The `Accept` path.** The file has no inbound connection record. The second run has.
- **The `SystemTime` fallback.** Every record had a usable `UtcTime`.
- **Events 1, 2, 3 and 11 at volume.** Fifty records is a parse check, not a load.
- **Anything about performance.** No timing was taken and none is claimed.

## Three machines that forward to one

Three virtual machines with Windows Server 2022 were set up for this, each running Sysmon.
Windows Event Forwarding collected the events of all three in the `ForwardedEvents` log of
one. They ran programs, wrote files, copied them to each other and opened connections, and
one was restarted partway. No attack was made. The log is not committed.

    nodes: 2469   edges: 3878
    edge kinds: Exec 616   Spawn 616   Create 1196   Connect 389   Accept 453   RunsAs 616
    records read: 3911   unreadable: 0
    events seen: 5143   mapped: 3886   dropped: 0   malformed: 0   unsupported: 1257
    hosts: 3 (app01: 789 nodes, db01: 874 nodes, wec01: 806 nodes)

It found two faults, both in 0.9.0 and earlier:

- **Nothing in a forwarded log was read.** Every value in one is text, and the event number
  had to be a number, so the build called all 3,911 records malformed, gave an empty graph
  and exited 0.
- **The sender of what came in by UDP was wrong.** Sysmon gives the peer of an inbound TCP
  connection as the source, and of an inbound UDP one as the destination. Both were read
  from the source, which for UDP is the receiver or a group address: 144 of the 453 inbound
  records.

With both corrected, each machine's log was compared with the collected one:

- **All 3,893 records in the machines' own logs are in it** and are the same.
- **54 answers, 18 for each machine, are those of its own log.** They were `why` and `impact` of
  files, programs and addresses that all three have, up to the end of its own log.
- **The sender of every inbound record is right.** The 453 were counted by machine and sender
  without the adapter, and the 23 counts agree.

The recording was made a second time, and all 3,920 records of that log were read as well.

It establishes no more than the first run did about recall, and nothing about other versions
of Windows. Two of the three machines were set to send each event with its text
(`RenderedText`). No record of either log holds that text, so one that does is untested.
