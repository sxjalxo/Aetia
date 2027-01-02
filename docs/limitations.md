# Limitations

Back to the [README](../README.md).

Stated here rather than discovered later.

- **Performance has been measured on the real trace, on one machine only.**
  Throughput, per-stage time, peak RSS and query latency over DARPA E3 CADETS
  are reported under [What it costs on the real trace](e3-run.md), with the
  machine stated, because a timing figure without its machine is not a
  measurement. Ingest ran at 62,850 mapped events/sec and 30.0 MB/s with a
  1,333.5 MiB peak, and a `why` over 7,296 nodes took 113 ms end to end as text
  on a default build with no depth budget. As JSON it took 1.05 s, because the
  document was 32 MB. That answer has since grown to 21,327 nodes, and takes 278 ms
  as text.

  **What that is not:** a benchmark claim about Aetia in general, a comparison
  against any other system, or a figure anyone should plan capacity from. It is
  one dataset on one laptop. Nothing gates on it: `design.md` §9 keeps latency
  and throughput in the `Measured` tier, which CI never compares, and the
  deterministic counters it does gate are gated against the synthetic workload
  alone.

  Two of the numbers mean less than they look like. The ingest figure is
  **mostly an adapter measurement**: 98% of it is Avro decode and entity
  indexing, and `freeze` plus `serialize` — the graph and the snapshot — are
  2% between them. And the harness measures the **pre-collapse** path
  deliberately, while `aetia build` collapses by default, so a harness figure
  is never a default-path figure; `config.deduped` says which configuration
  each results document measured, and `e3-run.md` carries both paths side by
  side. The collapsed build turned out 1.26× faster to query (1.6× when measured
  again on 2026-12-27) for an answer
  §5 had already pinned as identical, and 2.3× faster than the insertion order
  that a depth budget selected before the level-synchronous walk replaced it.
- **The synthetic workload is a deterministic regression workload, not a model
  of real telemetry — and that is now measured rather than assumed.** Both
  graphs were measured by the same function, the real one being the E3 gate
  snapshot and the synthetic `aetia bench build --scale 13900000 --seed 42`,
  sized to put the node counts within 13% so the comparison means something:

  | | Real E3 | Synthetic |
  |---|---|---|
  | nodes / edges | 503,726 / 6,336,441 | 568,497 / 14,038,999 |
  | median degree | **1** | **24** |
  | p99 degree | 355 | 388 |
  | distinct edge kinds | 13 | 3 |
  | `NetworkEndpoint` / `Pipe` | 13,831 / 11,344 | 0 / 0 |

  Its degree distribution substantially overrepresents how connected a typical
  node is — half of a real provenance graph is nodes touched exactly once, and
  the synthetic median is 24 at every scale tested. Its aggregate p99 is close
  to E3's, but that is agreement at one percentile between populations whose
  node-kind and edge-kind distributions differ materially, so it should not be
  read as the generator modelling busy nodes in general. Edge density is about
  2.2× higher, and `Mmap` — 23% of the real graph — is absent entirely.

  Both columns are **pre-collapse** graphs, which is what makes them
  comparable: the real snapshot was built before the collapse existed at all,
  and the benchmark does not collapse. Reproducing the real column today needs
  `--no-dedupe`, because the collapse moves degree percentiles — the very
  statistic the mismatch is about.

  **So synthetic closure-coverage and query-cost figures must not be read as
  predictions of real-trace behaviour.** They gate regressions, which is the
  job they are given. `design.md` Appendix B.8 carries the full comparison
  and its methodology; B.7 carries the synthetic query cases.
- **The real-dataset gate has been executed, and *executed* is not *passed*.**
  Its ingest, drop accounting, graph statistics and motivating query have been
  run against DARPA TC E3 CADETS and are reported under
  [The real-dataset run](e3-run.md), and its fourth checklist item —
  ground-truth evaluation — ran on 2026-12-05 at `0bba8b7`. It ran and reported
  truthfully, and what it reported is in the next entry. No figure derived from
  fixtures may be presented as a CADETS result; the figures above are from the
  real trace and say which commit produced them.
- **Retrieval evaluation has been run once on real data, and the published trace
  covers 1 of the 4 transcribed scenarios.** `aetia eval`, the label schema, the
  scoring and the evaluation document all exist and are tested at fixture scale,
  and `../eval/cadets-e3.json` holds 36 entities across four scenarios transcribed
  by hand from `tc_ground_truth_report_e3_update.pdf` — a **prose incident
  report, not a labelled entity set**, since the release ships no
  machine-readable labels at all. The run evaluated §3.1 — **labelled-entity
  recall 7 of 7, in 1 of 4 scenarios**, over a result of 7,301 nodes, with zero
  unresolved and zero malformed selectors — and reported §3.8, §3.13 and §3.14
  `NOT EVALUATED`, each because its anchor path matches no node.

  **Those three anchors fail because of the dataset, not because of Aetia or of
  the transcription.** Exact-string counts over the three raw Avro inputs find
  `/tmp/grain`, `/tmp/XIM`, `/tmp/done.so` and `/tmp/pEja72mA` **zero** times
  each, corroborated on the later days' distinctive names (`tmux-1002`,
  `netlog`, `eWq10bVcx`, `memhelp.so`, `microapt`, `minions`, all zero), while
  §3.1's `/tmp/vUgefal` and `/var/log/devc` are present and both resolved.
  The precise claim is that **the published trace contains none of the later
  days' attack artifacts** — *not* that it holds no records after 2018-04-06,
  which nothing here measured. Aetia retained everything the trace contained,
  and the transcription held: **zero malformed selectors** across all 36 labels.
  Because those three anchors are honest and will fail forever here, `aetia eval`
  would exit 1 against this dataset permanently. A scenario can now declare
  itself outside a dataset's coverage — `coverage: absent_from_dataset`, with its
  evidence required in a note and its anchors still resolved, so a declaration
  the dataset contradicts is a label-file defect rather than a free pass. The
  committed label file **declares those three**, each note carrying its zero
  full-path counts and the snapshot they were checked against. Every one of the
  seven committed anchors was resolved individually first, because the scorer
  stops at a scenario's first failing anchor and §3.14's second anchor,
  `path:/tmp/pEja72mA`, had never been reached by any run. A re-run therefore
  exits 0 — **with the figure, its denominators and its scenario count
  unchanged**, the three still named by id, and the run still stating that it is
  not a result. A permanent failure that would mask a real one is what went
  away; nothing was measured that was not measured before.

  **So `7 of 7` is never stated without `1 of 4 scenarios` beside it.** It is 7
  of the file's 36 entities in one of its four scenarios, and alone it would
  read as a verdict on Aetia's retrieval on E3, which it is not.

  Three things bound what this figure says, all recorded in §9. Retrieval
  quality and causal correctness are kept strictly separate: a retrieval figure
  says nothing about whether the edges joining those nodes describe real
  causality. Labelled-entity recall is **not** attack-reconstruction
  completeness — 36 labels cannot establish that an attack was reconstructed,
  and an unlabelled node is not a negative. And some labelled entities are
  siblings or descendants of every honest anchor a scenario has, so a miss is
  not automatically a retrieval failure; §9 states that beside the figure rather
  than under it, and declines to compute a ceiling that a transcriber could set.
  That third bound is still a **reading** of the ground-truth report rather than
  a measurement: the run evaluated none of the three scenarios it bears on.

  **The E3 run exercised no absence assertion, and that dataset cannot supply
  one.** E5 supplied one, of the weaker kind: an address the report says the
  implants were not built to reach, and which the trace does not hold. All seven of §3.1's labels are `present`; the file's only `absent`
  label belongs to §3.8, which is declared outside the dataset's coverage. That
  is not a pending transcription task. Absence here is scoped to a scenario's
  closure, so exercising it needs either an entity the report names and the
  trace lacks, or one the trace holds and the closure excludes. §3.1's only
  candidate for the first was refused during transcription, because a connect
  that failed need leave no endpoint behind, so confirming that endpoint absent
  asserts nothing — and the report spells its address three ways. There is no
  candidate for the second, because §3.1's closure is the union of a backward
  and a forward walk from the same payload and every entity the report names
  falls inside it. §9 carries the evidence. Closing this needs a different
  dataset, not another pass over this one.

  There is **no precision**, in any form, under any name: the labels name only
  what the report recorded, so an entity returned but not labelled is unlabelled
  rather than wrong, and there is no denominator for false positives. §11 keeps
  it deferred with that reason attached, so it is not added later as the
  correction of an oversight.
- **Pipe creation is not an edge.** `PipeWrite` and `PipeRead` are modelled;
  `EVENT_CREATE_OBJECT` on a pipe is an accounted gap, because the fork edge
  already carries the causal link. On CDM18 the drop is counted and attributes
  no severance, so it never makes an answer incomplete. CDM18, which the
  DARPA E3 trace
  uses, has only `UnnamedPipeObject`, which is not reachable by name. The
  exclusion still rests on the fork-edge argument: if a created pipe does lose
  causality, answers look complete when they are not (§6).
- **On CDM20, creating a channel that has a name still marks both ends
  severed.** `IPC_OBJECT_SOCKET_PATHNAME`, `IPC_OBJECT_SOCKET_ABSTRACT` and
  `IPC_OBJECT_PIPE_NAMED` are reached by name by unrelated processes, so no fork
  edge accounts for them. An unnamed pipe and a socket pair can only be inherited
  and mark nothing, as on CDM18. `IPC_OBJECT_SOCKET_UNNAMED` is treated as named,
  which can only make an answer look less complete than it is.
- **Severance marking is best-effort in one respect.** It no longer depends on
  record order, but an attribution naming an entity no mapped edge ever named
  cannot be placed on a node; those are counted in `unattributable_drops`.
- **An unusable ATTRIBUTE is counted per value, and the audit behind that count
  covers nine CADETS attributes and no others.** Every other counter in the
  ingest report is per record. A record that maps but carries one value the
  adapter cannot use keeps its node
  and loses the value, and until recently it did so in silence: in the CADETS
  adapter a `cid` outside `u32`, a port above 65535, a `startTimestampNanos`
  that is not an `i64`, and a `userId` that does not parse each read through a
  fallible parse whose failure becomes `None` — the same `None` an absent field
  gives. Leaving the value unset is still the right choice over coercing it to
  a wrong number, and
  `a_non_numeric_user_id_leaves_uid_unset_rather_than_guessing` pins that; what
  was missing was any record that it happened. The build report now says, on
  every CADETS build, either `attributes: every present value was usable (0
  dropped)` or an `ATTRIBUTES DROPPED` line naming each attribute and its
  count.

  The audit covers `cid`, `startTimestampNanos`, a port, a `userId`, `cmdLine`,
  `localAddress`, `remoteAddress`, `username` and an event's
  `predicateObjectPath`, with a rename's `predicateObject2Path`; the first four are the ones described above, the next
  four were added later, and the ninth is the only audited attribute read
  on the event path (see the boundary entry below).

  **What it cost nothing to learn: the loss on the E3 trace is zero.** Over
  13,911,713 records the adapter dropped no usable value at all. That is not
  the first answer the counter gave. Counting every unusable value, it reported
  9,740 — 9,739 ports and one `userId` — and every one of them turned out to be
  the number -1: CDM types a port as a signed int and a `userId` as a string,
  so a source with nothing to report has no null to write INSIDE the field and
  writes -1 instead, as a number in the first case and as the text "-1" in the
  second. Those are the producer saying absent, exactly as `u32::MAX` says
  unset login uid elsewhere in this codebase, and `is_negative_sentinel` now
  reads them that way. No port in the trace exceeded 65535, no `cid` failed,
  and no timestamp was of the wrong type. The figures come from
  `aetia build` over all three `ta1-cadets-e3-official.bin*` parts; the graph
  it produced is identical in nodes and edges to the run before the sentinel
  rule, because the rule changes what is COUNTED and never what is stored.

  **A reader of a `.aetia` file can now see it.** The count was for a while in
  `IndexCounts` alone, printed and never serialized, and putting it in the
  snapshot was declined there as a format change. It is in the snapshot now, as
  the `values_dropped` fidelity counter at format 7, and `aetia inspect` reports
  it in text and in `--json`; the entry below on the three counters describes
  what each one means.

  Three things to read with this count. It covers the nine CADETS attributes
  named above -- eight an entity's, one an event's -- and nothing else, which
  is a narrower claim than "values the adapter discarded": a value the model
  has nowhere to put is not a conversion failure and reaches no counter, as an
  event's `predicateObjectPath` does when it converted fine and its target is
  not a `File`. The auditd adapter's attribute writes were audited too, and
  its declared `values_dropped` of 0 rests on that audit rather than on nobody
  having looked: an unusable value there decides its group's fate and reaches
  a damage reason carrying its own text, instead of being discarded quietly.
  And a negative `cid` is still counted as a loss rather than read as the same
  sentinel, because the E3 trace contained none and reclassifying an
  unobserved case would be a guess dressed as a reading.

  One case is a value collision rather than a parse failure, and it is
  unchanged. The absent-value sentinel in the `u32` attribute columns is
  `u32::MAX`, which is also the number Linux uses for an unset login uid, so a
  uid of 4294967295 is stored and read back as "no uid". That is the defensible
  reading, since the number means unset wherever it appears, and the auditd
  adapter rejects such a record outright. A source using it as a genuine uid
  would lose it, with no counter, unlike the attributes above. `NONE_U32` in
  `aetia-graph` carries the same note at its definition.
- **The attribute audit has a boundary, and the type system helps hold it.** A
  STRUCTURAL read decides a record's fate -- `uuid` and `type` -- and its
  failure is already counted as `unsupported`; counting it again as a dropped
  value would make a refused record indistinguishable from a kept one that
  lost a field. An ATTRIBUTE read fills a `NodeAttrs` slot, and a present
  value it cannot convert is counted. The two are different types:
  `Attr::read` takes an `Acct`, so a read through `Attr` cannot leave its
  accounting unstated. That is a guarantee about reads through `Attr`, not
  about every read: the type cannot stop a new site from bypassing the gate by
  calling `field` directly, which stays available for structural reads.
  Grepping for constructions of `Acct::Exempt(` outside tests gives the
  complete list of reads the gate does not count. They are all of an event's
  names and command line in pass two, and the reason is that pass one already
  counted them: `Attr::read` consults the accounting only when conversion
  fails, so a present non-string path is the only value that reaches the
  exemption, and `event_path` has it. A valid path that finds no slot -- the
  target is not a `File`, or it already has one -- never reaches the
  exemption at all: it converted, so it is a successful read whose value is
  discarded afterwards, and a value that converted is not a dropped value.
  Fields this adapter never reads at all -- such as `threadId`, `programPoint`, and everything in `properties` but `cmdLine` and
  `exec`, among the many CDM fields it ignores -- are outside the counter by design: a counter covering them
  would measure how much of CDM Aetia models, not what a build lost. This
  entry used to say the event path had no counter at all because `AttrLoss`
  is pass-one only. `AttrLoss` still is, and that was never the reason: pass
  one visits every `Event` record and already read one of its attributes
  there, the timestamp that bounds the trace span. The gap was real and the
  cause given for it was not. CDM's own schema makes the case unreachable,
  so the figure is zero on conformant input and the E3 rebuild measured
  zero; a schema supplied through `build --schema` can reach it.
- **Live reading exists for auditd only. A followed snapshot is a partial
  read by construction; a streamed one is not.** `build --source auditd
  --follow` tails a log that is still being written. It stops at the first of:
  a record limit (`--limit`), an idle timeout (`--follow-idle <MS>`, default
  5000, valid only with `--follow`), a detected truncation of the file, a read
  error, or more than 1 MiB held with no line terminator. The report names the
  reason (`limit`, `idle`, `rotation`, `error`, `unframed`) and says the
  snapshot is a partial read, and the snapshot is stored with its truncated
  flag set. This is true on every exit path, including the ones that went well.
  An idle stop over a log that genuinely ended produces a snapshot that is in
  fact complete, but the reader cannot tell a quiet log from a finished one, so
  it reports partial either way. That is deliberate and conservative: the tool
  never claims a completeness it cannot know. Under `--strict` the truncation
  is the operator's own request, not damage, and by itself does not violate it.
  A line with no terminating newline when the read stops is a write in
  progress; it is always discarded, never parsed. It is reported (the follow
  block says a partial line was held) on an idle, rotation or error stop, but
  not on a `limit` stop: there the buffer can hold whole lines the limit merely
  declined to read, so no count is made. Snapshots stay immutable and
  single-freeze: a follow builds one snapshot when it stops, and nothing
  updates it afterwards.

  `build - --source auditd` reads a log pushed to stdin instead, blocking until
  the stream ends. It stops at the first of: the end of the stream (`eof`), a
  record limit, a read error, or more than 1 MiB with no line terminator. Only
  `eof` leaves the read complete, and that completeness is weaker than it
  sounds. A closed pipe cannot say whether its producer finished or died, so a
  producer killed partway through is reported complete. An unterminated final
  record is yielded rather than discarded, so nothing the producer did send is
  thrown away at `eof`, but that removes only the discarded-bytes half of the
  problem. What was never sent cannot be detected, and a producer that died
  mid-line leaves a fragment that is parsed as if it were a whole record. Check
  the producer's own exit status if it matters.

  **CADETS stays batch, and cannot be tailed or piped.** Its pass one indexes
  entities across every input before pass two maps any event. A tail would
  report every entity not yet defined as damage and sever the causal chain at
  each cut. The auditd adapter has no such first pass, which is why it can
  follow and read a stream.

  **The files of a trace must not change during a build,** since each is read twice. A
  file that gives fewer records the second time is refused. One changed in between with
  as many records as before is not noticed.

  What the wider axis still lacks: following is a polling file tail (100 ms,
  not configurable). Pushed records are received for auditd only, over a pipe
  only, with no socket and no daemon. A stream has no idle timeout, so a
  producer that never closes its end keeps the build waiting, and `--limit` is
  what bounds it, provided that many lines arrive. Falco and
  Tetragon sources are recorded in §11, as is live reading of Sysmon (the
  Sysmon adapter reads finished `.evtx` files only). `Source` carries three
  structurally unalike adapters: an Avro container of typed CDM records with a
  uuid per entity, a text log with no entity ids at all, and a binary EVTX file
  with a unique key for processes only. `design.md` §12 is the evidence for the
  first two, and says why the third is weaker evidence; the deferral §11
  carried for Sysmon is resolved, and Appendix D is the adapter.
- **A followed or streamed build and a read build decode UTF-8 differently.** A
  read build decodes the whole file at once, so one invalid byte rejects every
  line. A followed or streamed build validates per line, so one invalid line is
  rejected and counted unparseable while the rest survive. The same bytes
  therefore give different results, two readers against one. The follow and
  stream reports print how many lines they rejected this way. Unifying them
  would change a shipped path with golden tests and the E3 snapshot behind it,
  so the divergence was accepted.
- **Rotation detection is partial, and one case misleads.** Rotation is
  checked only when a read returns no bytes, by comparing the file's length
  with the reader's offset and, on Unix, the file's identity against the
  path's. Three cases follow from that.
  - *Truncation in place* (`logrotate copytruncate`) is detected and stops
    the follow as `rotation`.
  - *Rename, then create* is detected on Unix, by comparing the identity
    (`dev` and `ino`) of the file the reader opened against whatever the path
    names now. The old handle keeps serving the renamed file, so nothing
    shrinks and the length check cannot see it, but the path has come to name
    a different file. A log rotated away with no replacement counts the same
    way. Not detected on Windows, where the reader reports no identity at
    all: the std fields that would give one are unstable, and the stable
    alternative of comparing creation times is defeated by NTFS file-system
    tunneling, which restores a deleted file's creation time to a new file of
    the same name created within about fifteen seconds -- exactly this
    pattern. An auditd log is a Linux artifact, so following one live on
    Windows is not a deployment. Where no identity is reported the check is
    disabled rather than failed, and the read ends as `idle` as before.
  - *Truncate, then regrow past the old offset within one poll* (100 ms) is
    detected, by a check on content rather than on metadata. The reader keeps
    the last 64 bytes it consumed and re-reads them at their own offset before
    it trusts the bytes of any later read. A file emptied and refilled under
    the handle no longer holds them, so the read is refused and the follow
    stops as `rotation`.

    The check had to be on content, and the reasoning that says so is worth
    keeping because two earlier readings of this case were wrong. It is not a
    polling problem: checking more often does not help, since the whole
    truncate-and-regrow can land inside one sleep, and `tail -F` has the same
    hole. Nor is it an identity problem, which an earlier version of this
    document claimed and which sent an issue down the wrong path: truncating a
    file does not change its identity, because `copytruncate` and
    `open(O_TRUNC)` both work in place and leave `dev` and `ino` untouched.
    No metadata field reveals it either -- the length went up rather than
    down, and both mtime and ctime advance on ordinary writes. Between two
    observations the file was emptied and refilled, and no observation OF THE
    FILE'S METADATA can show it. What can show it is the content the reader
    already consumed, which the refill necessarily replaced.

    Where the check is placed is load-bearing. A metadata check on non-zero
    reads was considered and rejected during an earlier pass, because placed
    after the new bytes are buffered it collides with the invariant that
    anything held at a read-path stop contains no newline: bytes from the new
    file can carry one, and breaking that invariant miscounted a partial line
    during development. The content check runs BEFORE the read's bytes are
    appended, so the buffer still holds only the old unterminated line and the
    invariant survives. A test pins it.

    Two bounds. A refill whose first 64 bytes at that offset are identical to
    what was consumed is not detected, which is sound: nothing is spliced if
    nothing changed. And unlike the identity check above, this one needs no
    file identity, so it works on Windows -- it closes there the only one of
    these three cases that was ever likely to matter, though following an
    auditd log live on Windows is still not a deployment.

- **A SYSCALL record with no `arch=` is assumed to be x86_64, and that is an
  assumption rather than a reading.** The adapter's syscall numbers are
  x86_64's, so a record naming any other architecture is refused outright:
  `arch=` is checked against `AUDIT_ARCH_X86_64` before the number is read,
  and a value that is some other architecture, one the adapter does not
  recognise, or one it cannot parse at all is counted as damage with the
  value echoed. None of that covers a record where the field is simply
  missing. Such a record is read against the x86_64 table exactly as before,
  because auditd always writes `arch=` and refusing the absent case would
  reject older or incomplete logs this adapter has read correctly until now.
  The cost is that a log stripped of its `arch=` fields — by a lossy
  pipeline, a hand-written fixture, or a converter — is mapped as x86_64,
  and on a non-x86_64 host those edges would be wrong in the way the guard
  exists to prevent.

  It is not silent, and an earlier version of this entry was wrong to say so.
  The assumption is counted where it is APPLIED, carried in `assumed_records`,
  persisted in the snapshot — format 7 was bumped for these three counters —
  and read back by `inspect` on the `fidelity:` line and in its JSON. What a
  snapshot does not say is WHICH assumption was made: the counter is shared,
  and Sysmon reaches it by another road (a `SystemTime` standing in for a
  missing `UtcTime`). With two sources feeding one counter, a non-zero value
  says a value was guessed, not which one.

  Requiring the field in every build is still refused, and for the original
  reason: it would reject older or incomplete logs this adapter has read
  correctly until now. `--strict` is where it IS refused. That flag asserts
  the input is clean, and a guessed value is not a read one, so a build that
  needed the assumption aborts there — before the snapshot is written, so no
  file is left behind to be mistaken for a clean read. The check sits on the
  shared counter rather than in the auditd arm, so it covers Sysmon's road to
  the same counter and any later one. Neither assumption fires on the real
  corpora measured here: E3 and the Sysmon corpus both report zero.

- **The three acts auditd gained in `auditd-0.4` have never run on real
  telemetry either, for the same reason and with the same evidence.** `kill`
  and `tgkill` map to `Signal`, the eleven mode, owner and time calls to
  `ChangeAttributes`, and `link` and `linkat` to `Link`. A standard Linux
  ruleset watches the mode and owner calls as `perm_mod`, but the two captures
  this project holds hold none of them: their rules watch `openat`, `execve`,
  `connect` and the clone family, and nothing else. What exists is unit tests
  over synthetic groups, which is implementation evidence, plus one
  measurement that is not of the mapping but of its blast radius -- both
  captures' build reports are identical before and after the change, so a log
  without these calls is read exactly as it was. Four cases within those
  families are named and not read, each with its reason in the report:
  `fchmod`, `fchown` and `futimesat` name a descriptor and the kernel writes a
  `PATH` record for one only where it can resolve the name; `tkill` names a
  thread, which is not a node this model has; a signal to `0` or a negative pid
  goes to a process group, which is not one entity; and a signal a process
  sends itself is a gap, since a loop on one node is not a path any answer
  follows. On Sysmon the one act of the three it reports is event 2, a file's
  creation time changed, measured on the single inventory file named for it.

- **A group-identity change is represented, and the mapping has never run on
  real telemetry.** `setgid`, `setregid` and `setresgid` map to a
  `RunsAsGroup` edge from a `Group` node to the process, the gid half of what
  `setuid`, `setreuid` and `setresuid` already did for the uid. This was once
  a limitation of the model: §4's `NodeKind` carried `User` and no group, so
  the adapter counted these calls as damage with a reason naming the missing
  node kind, and a process that dropped only its group privileges showed no
  transition at all. Adding the node was a `NodeKind` variant, which the
  snapshot persists, so it was a format change (7 to 8), and format 7
  snapshots are rebuilt rather than converted. The effective gid is the
  identity, read from `a0` for `setgid` and `a1` for the other two, and a `-1`
  argument is a gap rather than damage, exactly as for the uid. `setfsgid` and
  `setgroups` remain out, unmapped with the long tail. `setfsgid` changes the
  identity used for file-access checks alone, not the identity the process
  acts under. `setgroups` replaces the supplementary group list, which is
  membership and not a gid the process runs as; see the entry on
  `Principal.groupIds` below for why membership has no edge.

  Also unmeasured: the mapping has never run on real telemetry. C.7's capture
  is private and uncommitted, but its damage taxonomy names `sendto` as the
  only unmapped syscall it contained, so it held no transition of either kind
  — which is also why C.7's published counts are unaffected by this and did
  not need re-running, and why the shipped uid half is equally unmeasured.
  What exists is unit tests over synthetic groups, which is implementation
  evidence and not a measurement. The E3 rebuild at format 8 shows the new
  kind and section moved nothing in ingest; it exercises no gid transition,
  because the CADETS adapter reads none.
- **A unix-socket name carries no namespace or mount scope, and an unnamed
  one is still damage.** A named unix-domain `connect` now maps to a
  `ConnectUnix` edge into a `UnixSocket` node, which closed the largest
  damage class the auditd adapter had with a model cause: 195 of the 290
  `connect` calls on C.7's capture name a unix-family sockaddr. Two narrower
  costs replaced it, and neither is an oversight.

  The socket's identity is the socket NAME and nothing else, because a
  `connect` record carries nothing else — there is no `PATH` record on a
  connect, so no `dev`, no `inode`, no mount id. Two processes in different
  mount namespaces or chroots that connect to the same path therefore alias
  to one entity, and nothing in a snapshot records that they were different
  sockets. Scoping the key was considered and refused for the same reason the
  `arch=` guard above exists: the adapter would have to invent a scope it
  never observed, and a key built from an invention is worse than one with a
  stated limit. A pathname socket and an abstract socket cannot alias,
  because they key in separate hash domains, and an abstract one is displayed
  and selected as `abstract:<name>` so a reader cannot mistake it for a path
  either.

  An unnamed or autobound sockaddr — family 1 with no name, or nothing but
  NULs — stays unsupported and attributes its caller outbound. There is
  nothing to point at, and issuing one identity for every such socket would
  merge all of them into a single node that many unrelated processes connect
  to. That is a false join rather than a lost edge, and a false join is worse
  than the damage it would replace. How many of the 195 name nothing has
  never been broken out, so the size of this residue is unknown.

  Also unmeasured: C.7 has not been re-run since the change, so what the
  capture's damage count becomes is an expectation and not a reading. What
  exists is unit tests over synthetic sockaddrs and two tests that walk a
  shared socket in a built graph, which is implementation evidence and not a
  measurement.
- **A unix socket is a sink in an auditd graph and a transit node in a CADETS
  one.** Both adapters now give one the `UnixSocket` kind, and what each sees
  of it differs: an audit log records the `connect`, so the socket has inbound
  `ConnectUnix` edges and nothing out, which is what
  `crates/aetia-query/tests/socket_is_a_sink.rs` pins on an auditd-built graph.
  A CDM trace records reads and writes through the object, so `SocketWrite` and
  `SocketRead` make it transit, exactly as `PipeWrite` and `PipeRead` make a
  pipe transit.

  **A socket with many clients joins every writer to every reader, and on E3
  most nodes are sockets.** Transit through a shared channel is a false
  dependency of the kind this project exists to avoid, and it is not new: these
  objects carried the same transit edges as `Pipe` and `File` nodes before,
  so formats 13 and 14 moved labels and left reachability where it was. What IS
  new is how much of a graph it covers: 360,662 of E3's 518,402 nodes are unix
  sockets, where the trace reports four in five of its FileObject records as
  one. Telling a bus from a socket pair would need something that says how many
  clients a socket has, and no CDM record says. Until that is designed, read a
  CADETS answer that passes THROUGH a unix socket as "these two touched the
  same channel", not as "this one's bytes reached that one"; `why` and
  `ancestors` of a socket, and the edges on it, are exact either way.
- **A CDM20 IPC object says pipe or socket and nothing finer.** Pathname,
  abstract, paired and unnamed sockets take one kind between them, so an answer
  cannot say which a `UnixSocket` was; the four are told apart only while the
  record is being read. The record has no path field either, so the node is
  identified by its uuid alone.
- **An IPC object never receives a path from its own record, in either release.**
  CDM's `UnnamedPipeObject` and `IpcObject` records carry none. A `Pipe` is
  therefore identified by its uuid alone. A unix socket takes the path its
  events carry, as a file does, since format 14 -- the only name it has, and the
  one `path:` finds it by; without that the kind change would have taken the
  name off every socket in E3. A socket pair has no filesystem name to take,
  and on the measured traces no real path is attached to one: every path
  discarded on a non-file target over the first 3,000,000 E3 records was the
  `<unknown>` sentinel, 9,464 of them, which is filtered before the attachment.

  The clause this entry used to carry -- that a socket whose event names a path
  loses it -- was never measured, and measuring it found the opposite. Over the
  first 3,000,000 E3 records, **every** path discarded on a non-`File` target
  was the string `<unknown>`: 9,464 of them, and not one real path. The entry
  described a loss that does not occur on this trace while missing the one that
  did.

  **What did occur: the sentinel was stored as a path.** `<unknown>` is the
  CADETS producer writing "this object has no path" into the field a path would
  occupy, and the adapter attached it to `File` nodes like any other string --
  42,996 times in that slice. On the committed E3 snapshot
  `why "path:<unknown>"` resolved to **21,355 File nodes**: a selector that
  should name one file named 21,355 unrelated ones, and every answer over them
  carried an attribute the trace never asserted. It is now read as absence, on
  the same ground `is_negative_sentinel` reads `-1`: absent is not a lost value
  and nothing is counted for it. Measured on that slice, `path:<unknown>` went
  from 3,797 matches to none, with nodes, edges, node kinds and severance
  identical and `path:/var/log/messages` still resolving to the same single
  node.

  **The original clause survives for CDM20 and is still unmeasured.** CDM20's
  named socket subtypes -- `IPC_OBJECT_SOCKET_PATHNAME`,
  `IPC_OBJECT_PIPE_NAMED`, `IPC_OBJECT_SOCKET_ABSTRACT` -- are objects an event
  could name a real path for, and that path would still be discarded. The E5
  files read hold none of the three, so whether it happens is not known, and the
  adapter was not given behaviour for a case no trace has shown.

  **The cost of the reading, stated.** Angle brackets are legal in a FreeBSD
  path, so a file genuinely named `<unknown>` is read as unnamed. The
  comparison is exact -- no trimming, no case folding -- so one hypothetical
  file is traded against 21,355 measured false matches.
- **CDM can hold the unnamed sockets auditd refuses.** auditd derives a
  socket's identity from its name, so it refuses one with no name rather than
  merge them all. CDM assigns every object its own `uuid`, so
  `IPC_OBJECT_SOCKET_PAIR` and `IPC_OBJECT_SOCKET_UNNAMED` objects are kept as
  distinct nodes. The difference between these two follows from where identity
  comes from; Sysmon has no part in it, since it maps no unix sockets.
- **Connecting and accepting on a CDM20 IPC object are gaps.** Sends and receives
  are `PipeWrite` and `PipeRead`, as writes and reads are. `EVENT_CONNECT` and
  `EVENT_ACCEPT` have no legal edge against a `Pipe`, so each is counted as
  `<Type> on Pipe` and marks both ends severed.
- **An event on a two-ended CDM20 channel that does not say which end is a gap.**
  An unnamed pipe or socket pair is two nodes, one for each direction, and an
  event naming the channel itself fits neither. 11 of the 9,841,665 events in
  [the E5 run](e5-run.md) are like this.
- **A unix socket connection is followed only where CADETS says who received the
  data.** That is a message with a number both sides report, or a pair of sockets one
  call made. A connection made with `connect` and `accept` has neither, and it is how
  most programs use a unix socket. An answer that reaches one stops there, marks it
  severed and says `complete: false`. The connects and accepts themselves are counted
  as `<Type> on File` and mark the process severed: 28,274 of them on E3.

  Up to and including 0.7.0 such an answer could say `complete: true`, because nothing had been
  dropped. On E3 that included the worked example, `why path:/tmp/vUgefal`.
- **An answer that passes through `syslogd` is large and mostly unrelated.** It reads
  every process's messages from one socket, so whatever it wrote depends on all that
  was logged before. The graph does not know which message led to which line. On E3 the worked
  example goes from 7,296 nodes to 21,327 this way. `--max-depth` bounds it.
- **A socket read from has a node the log does not name.** What goes into it leads
  to a second node with a derived identity, which looking up the socket's UUID does
  not find. So does what it received from no known sender, if it had a known one too. [`design.md` Appendix A](design.md#how-a-unix-socket-recorded-as-a-file-maps)
  says why.
- **A host has a name only if what was read gives one.** In CADETS E5 the names are in
  the first file, so a build from later files alone shows each host by its id. In E3 the
  one `Host` record is in the first file, and without that file no node has a host.
  `--host` takes whichever of the two `aetia inspect` lists.
- **An auditd node has a host only if its lines name one.** auditd writes the name when
  `name_format` is set. If that was turned on partway through a log, the lines before
  and after it count as two machines, and a dependency that crosses it is missing.
- **In an auditd log collected from several machines, a `source_offset` needs the host
  beside it.** Their serials overlap, and one machine's start again when it restarts. The
  build report counts a serial used again under `reopened serials`. Its `timestamp range`
  can run backwards in such a log because one machine sends later than another, and not
  only because files were joined in the wrong order. Tested on one real log: four virtual
  machines with auditd 3.0.7, 3.1.2 and 3.1.5, sent to one of them by `audisp-remote`,
  590,011 lines. Each machine's answers were those of its own lines alone.
- **Some auditd files are found only by a relative name.** Where a program gave one, it
  is completed from the working directory, or from the open directory it was relative to,
  which is known from the opens before it. All of those are forgotten when a serial is
  missing, when a directory is renamed, or when an event is damaged or comes in pieces, since what was lost may have
  opened another directory under the same number. Three real logs had 2,180 files first
  opened by a relative name, and 13 kept it. A log whose rules do not record the opening
  of directories completes only what is relative to the working directory.
- **A completed auditd name can be wrong where an open directory was copied and the log
  does not say so,** by `dup` or by being passed to another program, or where a process id
  was used again unseen. No case was found in the three logs, by comparing with the full
  names other events gave the same files.
- **Two auditd files can still share a node if the log does not show the second being
  made.** Linux gives the inode of a deleted file to a new one. Aetia starts a new node at
  an open that made a file, and cannot where the rules did not record that open, where its
  lines come in pieces, or where the file was made by another call, such as `mknod`. An answer
  can then link programs that never used the same file.
- **A renamed directory leaves the files in it with the names they had.** The log names the
  directory alone. A file used again under the new path has that name too.
- **A file is found by a name at any time, also before it had it.** `path:/a --at T` can give
  a file that took the name `/a` after `T`. The answer names no name first seen later than
  `T`, so its line may not show `/a`, and the first line says how many matched.
- **A GraphML viewer shows the names of a file as one text.** GraphML has no list type, so
  `names` holds JSON, as `programs` does for a process. `path` is still the first name.
- **A Sysmon log does not say that a file was renamed.** No event type does.
- **An absent `Delete` edge in an auditd graph is no evidence that a file survived.** The rules
  may not record deletions: they need the calls `unlink`, `unlinkat`, `rename`, `renameat` and
  `renameat2`. The deletion or renaming of a directory or a socket is only counted.
- **An auditd file with several names is given as deleted when one of them is.** The log does
  not say how many names a file has. What deleted one can then be linked to a program that
  read the file by another. No case was found in three real logs.
- **The first name of an auditd file, which its line starts with, can say little.** It can
  be `/proc/self/fd/21`, or a second place where the same directory is mounted, such as
  `/run/systemd/mount-rootfs/sys` for `/sys`. `path:` finds the file by its other names.
- **An auditd line with a syslog header before it is not read.** It counts as
  unparseable, and a log of nothing else is refused. [Using Aetia](usage.md) shows how
  to remove the header.
- **A Windows machine renamed partway through a log counts as two.** Its files, users and
  endpoints split at the rename, so a dependency that crosses it is missing. Merging two
  machines would give a false one instead. Only ASCII letters are folded, so two
  spellings of a name that differ in the case of a letter outside ASCII also count as
  two machines.
- **In a Sysmon log forwarded from several machines, a `source_offset` needs the host
  beside it.** It is the number the record had on its own machine: in the one real log
  tested, of three machines and 3,911 records, 1,298 of the 1,370 numbers are used by more
  than one. `--strict` does not refuse such a log, as it does several files.
- **A forwarded Sysmon record that also holds the text of its event is untested.** A
  subscription can ask for that text (`RenderedText`). Two of the three machines tested were
  set to send it, and no record that arrived had it.
- **A Sysmon process with an all-zero GUID is linked to nothing else.** Sysmon writes one
  when it cannot tell which process it means. The process may be in the log under its real
  GUID, so an answer that stops at it says it is incomplete. `descendants` of it goes on
  to what that one record says it did, and does not say that there may be more.
- **A UUID that several hosts define cannot be looked up.** Each host's file gets
  an identity of its own, so `uuid:` with the shared value finds nothing rather
  than one of them. Every other UUID is the one in the log. Whether a UUID is
  shared depends on what was read, so a build from more files can change it.
- **`EVENT_SPLICE`, `EVENT_VMSPLICE` and `EVENT_TEE` are still gaps, but they
  no longer make an answer falsely complete.** They move data between pipes,
  files and memory, and no edge in this model holds that. They used to be
  counted in the drop breakdown and nowhere else: on a fixture whose process
  both writes to a named pipe and splices from it, the build reported `severed
  nodes: 0` and `why pid:100` reported `complete: true`, with the transfer
  missing from the answer. The same fixture now reports `severed nodes: 2
  (inbound 2, outbound 2)` and `complete: false`, with the frontier naming
  `EVENT_SPLICE on Pipe`.

  **The mark carries no direction, and that is deliberate.** CDM names the
  second descriptor in `predicateObject2`, which this adapter does not read for them, so
  which of the two `predicateObject` is -- the source or the sink -- is not
  something the adapter knows. A direction picked here would put an edge the
  wrong way round on half the records, and the direction of an edge is what
  keeps a query from manufacturing a dependency. Both ends are therefore marked
  `Severed::Both`, which the model already documents as what an adapter reports
  when it cannot derive the direction. The cost is over-attribution: an answer
  touching a spliced node reads as less complete than it may really be. That
  error runs in this project's safe direction, and the previous behaviour ran in
  the other one.

  **What this is not** is a mapping. No edge is emitted, nothing says what moved
  or which way, and the three remain in the unsupported breakdown. An analyst
  learns that a flow was lost at this node and must go to the trace to learn
  what it was. All three are CDM20-only event types and the E5 files read
  hold none, so this is measured on a fixture and on no real data.
- **An event on a refused object reports that the object was never defined.**
  A record the adapter refuses as a gap, such as a netlink `IpcObject` or a
  thread, is not indexed, so an event naming it is counted `whose object was
  never defined`, or `whose subject was never defined`, which the taxonomy
  otherwise calls damage. The entity lines of the build summary show what was
  refused; they do not say which events named it.

  **On E3 it never fires**, and [the E3 run](e3-run.md) already records the
  zero -- there as evidence that reading the three inputs as one trace worked,
  since parts 2 and 3 built separately would be full of these drops. Read
  against the refusal counts it also bounds THIS entry, which is the reading
  the two documents never put together. A rebuild at the current format
  confirms both halves: 13,911,713 records, 33,063 entity records refused
  (33,062 `SrcSinkObject` and one `Host`), and 6,579,155 unsupported events
  across 35 distinct reasons that sum to exactly that total, so the reason map
  accounts for every one. Not one is a "never defined" -- each is an edge the
  model refuses (`EVENT_CLOSE on File`, 1,972,582) or a record with no
  predicate object (`EVENT_FCNTL`, 1,456,899). Entity records were refused and
  no event reported an undefined reference, so no mapped event in E3 named a
  refused entity: the types refused there are not the types its events name.

  The mechanism is real, and the fixtures exercise it -- `aetia-fixtures`
  builds a trace whose `EVENT_WRITE` names an undefined subject. What the
  measurement settles is its frequency on real data, which is zero, and
  therefore what a fix would be worth. Separating the two cases exactly means
  remembering the ID of every refused record, since the index counts refusals
  by reason and keeps no IDs: an event asking for an unknown ID cannot tell a
  refusal from a reference to a record that was never in the trace. That is a
  per-entity structure, in the class this document already warns about above,
  bought to disambiguate no observed events. It has not been built for that
  reason, and this paragraph is the reason rather than an oversight.

  It would fire where a refused type IS one the events reference. The E5 file
  was that case at first: events named the ends of pipes, which are refused as
  `SrcSinkObject`, and 93,122 were counted as undefined. The reader now takes the
  ends from the `IpcObject` record, and the count on that file is zero. A nonzero
  "never defined" on a trace that also refused entity records is still the signal
  to look for.
- **A CDM20 record whose `RecordType` contradicts its union index is damage,
  and the reason now reaches the command line.** The read goes on past it.
  `malformed` carried three causes in one number -- a decode error, this
  contradiction, and an envelope resolving to no datum branch -- and pass one
  printed none of them while pass two returned each as a
  `SourceError::Malformed` carrying its reason. The build report now breaks the
  count out by cause beneath the pass-one line, and a strict refusal carries the
  same text instead of `strict: malformed = 1 while indexing the input`. Both
  wordings were measured before and after on a two-record fixture.

  **What it still does not say is which record.** The breakdown is per cause,
  not per record: a trace with two contradictions of the same shape reports
  `2 x` one reason and no ordinals. Pass two's `SourceError::Malformed` carries
  the record's ordinal and a library caller sees it, but pass one's counters are
  not per record and giving them an ordinal list is the unbounded-growth class
  this document warns about elsewhere. The reason map is bounded instead: a
  decode error ends the read so it contributes one key, and a contradiction's
  text names a record type and a branch index, both from fixed tables.
- **A CDM version disagreement fails the build, but only the first declaration
  is compared.** An input whose first declared `CDMVersion` is not the release
  settled at open makes the read void: no snapshot is written and the exit code
  is non-zero, with or without `--strict`. That is deliberate, because a graph
  built under the wrong branch table is wrong rather than merely incomplete.
  The usual case is CDM20 data through a `--schema` that declares no namespace,
  so is taken for CDM18; the message names both releases and advises supplying
  a schema that declares its namespace. A namespace the adapter does not read,
  or a mix of releases across inputs, also fails the build with its message.
  **Every record carrying a `CDMVersion` is now compared**, not only the first.
  The comparison used to latch, which left a stream changing release part-way
  through unnoticed: its later records were read through a branch table those
  records themselves call the wrong one, which is the one failure mode this
  adapter treats as unacceptable. The field's position is carried between
  records so the steady state is an index rather than a scan, and it is a hint
  only -- the name is confirmed before the value is read, and a hint that is
  wrong or out of range falls back to the scan. Measured on 3,000,000 real E3
  records read twice: 20,430-20,579 ms against a warm 20,544-21,011 ms before,
  so no cost at that scale, with every figure identical.

  What is left unchecked: a schema that carries no `CDMVersion` is never
  checked against its records, because there is nothing in them to check. With
  neither a namespace nor that field, the release settled at open stands on
  nothing.
- **24 of the 122 E5 files have been read.** They hold both CADETS attacks, and 28%
  of their events name something defined in a file that was not read
  ([the E5 run](e5-run.md#the-attacks)). They hold unnamed pipes and socket pairs
  and none of the other `IpcObject` subtypes, no thread, and no
  `UnknownProvenanceNode`, so those are still read from fixtures and unit tests
  only.
- **An anchor cannot say when.** A label file selects by path, address, pid or UUID,
  on one host or on all, and every match is scored whatever its time.
- **A process keeps the name of the first program it started.** A CDM process that
  ran `sh -c atrun` and then became `atrun` reads `sh -c atrun, then
  /usr/libexec/atrun`: text and DOT put the last program it had started by the
  time asked about after the first, and JSON lists all of them in `programs`. Only
  the first keeps its command line. The later ones are known by path alone, which
  for an auditd script is the script and not its interpreter. `cmdline` and
  `exe_path` stay those of the first, and each
  later value is counted as an attribute conflict. A process that started nothing
  shows the bare name its events give, such as `nginx`, and one that never acted
  shows `(unknown)`.
- **A CDM20 socket pair was never linked until the `names` rename was read.** `aue_socketpair`
  is what says two sockets are one call's, and CDM20 keeps the call in `names` where CDM18
  keeps it in `name`. Any CDM20 snapshot built before that fix has the two ends of every
  socket pair apart, each marked severed, where a CDM18 one has them linked. Rebuild such a
  snapshot to get the pairing.
- **A CDM identity node has a name where its principal record gives one, and a
  `Group` node still does not.** A principal CHANGE carries the uid it moved to and no
  name, so the users E3 named that way had uids and nothing else. A `Principal` record
  carries the name -- `root` for uid 0, `darpa` for 1001 -- and every subject names the
  principal it runs under, so a `User` node has both wherever the trace gives one, as an
  auditd one does. Two things this does not fix. A principal whose `username` is null,
  as uid 65534 is in E5, has a uid and no name, and nothing else in the trace names it.
  A `Group` node is still only ever made by an auditd gid transition or a CDM privilege
  change, and has no name in either: CDM has no group record to take one from.
- **CDM group membership is unread, and in these two traces there is nothing to
  read.** `Principal` in `docs/CDM18.avdl` carries `groupIds`, the groups a user
  belongs to, and the CADETS adapter reads none of it. Measured since: the list is
  EMPTY in every principal record of E3 and of E5, so on these traces the unread
  field costs nothing. The argument against reading it stands for a trace that fills
  it. Membership is a timeless fact and every edge in this model carries a timestamp,
  so it has no natural edge here: a `Group`-to-`User` edge would have to invent a time,
  or be stamped with the moment the principal record was read, which says nothing about
  when the membership began. It is left unread rather than modelled badly. Reading it
  would be its own design pass, and probably an attribute or a section and not an edge.
  What a subject's `localPrincipal` gives instead is not membership but the identity a
  process RAN as, which has a time: the process's own start.
- **`--limit` cuts an auditd read at a line, not at an event boundary, and
  the group it lands in is kept.** The cap counts framed lines, on the read,
  followed and streamed paths alike, because one audit event spans several
  lines and a cap that meant events here and lines under `--follow` would be
  two flags wearing one name. The consequence is that a cap can land inside a
  group. `Grouper::finish` flushes the group still open at that point rather
  than discarding it, so the group is accounted for from the lines it got and
  an event built from it can be thinner than the log supports: a SYSCALL whose
  PATH line fell past the cap maps without the name it would have had. Such a
  group does reach a counter — an `openat` with no PATH line is counted
  `damaged` on the build's `groups:` line — and **the report now says whether
  the cap is why**. The `CUT SHORT BY LIMIT` line distinguishes a cap that
  landed inside a group from one that fell on a boundary, so a bounded run's
  damage count is comparable with an unbounded one's to within the one
  group of each machine that a cap can cut.

  It is decided from the INPUT, at open, beside the flag that decides whether
  the cap cuts at all: a machine's last line before the cap and its first after it
  either share a serial or they do not. A read file is resident, so that comparison
  is exact, and no line past the cap enters the graph. What cannot
  serve is the obvious proxy, "a group was still open when the read stopped":
  the grouper closes a group only when a different serial arrives, so the last
  group of a bounded read is ALWAYS still open, cut or not. On the clean
  fixture `--limit 3` cuts group 3 and reports `damaged: 1`; `--limit 4`
  reaches the same three groups with `damaged: 0`. One line apart, and the
  open-group proxy would have called both a cut.

  A followed or streamed read reports false here and keeps the gap. A stream
  cannot look past its own cap without blocking for a line that may never
  arrive — the same reason the cap is not rounded up to a group boundary — and
  a followed log has no fixed end to look past.
  Rounding the cap up to the next group boundary was rejected: it would make
  `--limit N` read more than N lines, which is not what the flag means anywhere
  else. What marks the difference instead is the snapshot's truncated flag, set
  whenever the cap cuts the input, so a bounded run's counts are never mistaken
  for a whole log's. A cap the input never reaches cuts nothing, is reported as
  unreached, and leaves the snapshot complete.

  A stream differs at the boundary. A file of exactly N lines under `--limit N`
  is complete, because the read path counts the lines before parsing and knows
  the input ended on the cap. A stream of exactly N lines is marked partial: the
  reader stops after line N, and learning whether line N+1 exists would mean
  blocking on a pipe for a record that may never arrive, which would hang the
  one control that bounds an endless stream. It answers conservatively because a
  snapshot wrongly called partial is recoverable and one wrongly called complete
  is not.
- **A followed or streamed input with no newline stops at a byte bound, not at
  a time bound.** Under `--follow` the idle clock runs from the last byte read,
  not the last line framed, because a follow that stopped while records were
  still arriving would be a bug. So a writer that emits bytes forever without
  completing a line keeps the idle clock from ever firing, and `--limit` is no
  escape either, since it counts framed lines and none are ever framed. What
  ends such a read is the unframed-buffer bound: once more than 1 MiB is held
  with no line terminator, the follow stops with reason `unframed`, discards
  the held bytes, counts them in `partial line at stop` exactly as every other
  non-limit stop does, and writes the snapshot. The bound is reached, not
  exceeded, by a line of exactly 1 MiB, so a legitimate record of any plausible
  size still frames. That bounds memory absolutely. It bounds time only in
  proportion to how fast the bytes arrive: a hostile writer fills the buffer in
  moments, while a slow trickle of unterminated bytes can keep a follow alive
  for hours before the bound fires. It is finite, not prompt. There is still no
  signal handling, so killing the process in the meantime produces no snapshot.
  auditd writes whole lines, so this remains pathological rather than expected;
  following a binary file, or a log with one corrupt and very long record, is
  how it would happen. Do not follow a file you have not already confirmed is a
  text auditd log.

  A stream has the same 1 MiB bound and the same `unframed` reason, and its
  report says the bytes were discarded. The stream reader applies the bound
  exactly. The follow reader checks it only between 8 KiB reads, so it can frame
  a line somewhat over the bound, depending on where those reads land. At the
  bound itself, a line of exactly 1 MiB ending `\r\n` is refused by the stream
  reader, since the `\r` needs a byte of its own, while the same line ending
  `\n` frames. What the follow reader does at that exact size depends on where
  its 8 KiB reads land, so there is no precise behaviour to match. The bound is
  a memory guard, and no auditd line comes near it. A read build has no line
  bound at all.
- **A follow or a stream can reach a memory ceiling that a file read never
  could.** The graph grows with what the log holds. Beside it, the drop-reason map
  grows with the number of distinct reasons, and the identity table keeps a set
  of weakly keyed `EntityId`s that grows with every distinct path-keyed file —
  the set `weakly_keyed_entities` is the size of, which must hold every id it
  has issued for the count to mean distinct entities rather than fallback uses.
  Both were accepted because a file read keeps the whole input resident
  anyway. A follow or a stream can run indefinitely, since nothing in the input
  bounds it, so the ceiling is reachable.

  The serials of finished groups are also kept, so that `reopened serials` is exact.
  They are kept as unbroken ranges, one for each gap in a machine's serials and one
  more. Two real captures of 31,893 and 36,777 serials form one range each. A log
  filtered so that most serials are missing still costs a range for nearly every one.

  The machines a log names cost the most of the three, and are the ones the report
  did not say. Each keeps its name, a slot in two vectors, its open group and, once
  it has something to key, an identity table of 288 bytes. Measured against its own
  control, a machine costs about 930 bytes: a 110 MiB log naming two million of
  them, which mapped not one record, peaked at 1.9 GiB. The identity table is now
  made only for a machine that has an entity, which took 477 MiB off that figure
  and 237 MiB off a log of a million machines whose groups close; a log of one
  machine is unchanged, in memory and in time. Nothing bounds how many machines a
  log may name, and the remaining ~930 bytes each is the standing cost.

  The build report prints
  `retained: machines: K   closed serials: N in R ranges   drop reasons: M`,
  beside the `path-only files` line that is the size of the identity table's set.
  `reopened serials` is no proxy for N, and the two move independently in both
  directions. It counts reopen EVENTS, one per time a serial returns
  after its group closed, so a log whose serials never repeat reports zero
  reopens while N grows with every group; two serials interleaving
  report a reopen per alternation while N stays at two. Both directions
  are pinned by tests in `group.rs`. N counts DISTINCT serials displaced
  by a later group, so it also trails the group count by the one group of each
  machine that the end of input closes.
- **The three fidelity counters are three facts in three units, and are never
  summed.** A snapshot records `values_dropped` (source attribute values the
  adapter read, could not convert, and discarded, per value: for CADETS the
  nine attributes its audit reaches -- `cid`, `startTimestampNanos`, a port, a
  `userId`, `cmdLine`, `localAddress`, `remoteAddress`, `username` and an
  event's `predicateObjectPath` -- and not every value discarded),
  `assumed_records` (records read under an explicit fallback assumption: for
  auditd a `SYSCALL` with no `arch=`, read as x86_64; for Sysmon a
  `SystemTime` standing in for a missing `UtcTime`. Two sources, one counter,
  so it says a value was guessed and not which. `--strict` refuses a build
  that needed either) and
  `weakly_keyed_entities` (distinct entities whose identity used a weaker key
  than the source offered). Those are values, records and entities. One weakly
  keyed entity is not better or worse than a thousand dropped attributes, and
  there is deliberately no total, in the struct or in any output, so the three
  cannot become an implicit quality score. Read each against its own unit and
  its own source. CADETS declares the latter two as 0 positively: an
  undecodable UUID rejects its entity as `unsupported` and issues no identity,
  and it makes no fallback assumption of the kind counted.
- **`weakly_keyed_entities` changed meaning, and no published figure moved.**
  It was the auditd `path-only files` count, of fallback uses, and now counts
  distinct issued identities. The capture in [the E3 run](e3-run.md) measured
  0, and zero uses is zero entities, so every published figure stays as
  measured and was not re-measured. The printed label `path-only files:` is
  unchanged.
- **The format moved 11 to 12, and every snapshot built before it, by 0.9.1 or
  earlier, stays unreadable.** The check is a strict `!=` with no migration path. Each change
  replaces this entry rather than leaving a stale one, which is the convention
  the 6 to 7 change set — and which then failed twice: this entry still named
  7 to 8 while the format was 10, so a reader was told the wrong snapshots were
  stranded. The E3 build is kept at the current format on disk, as
  `Data/tc-e3-work/e3-v12.aetia`, and [the E3 run](e3-run.md) re-verifies both
  halves against it.
  Earlier figures there stand as measured against the snapshots they were
  taken on. `bench-work/bench.aetia` needs no deliberate
  rebuild, because it is scratch that any `aetia bench` run over its work
  directory overwrites (`bench_cmd.rs`). Rebuilding from the source log, rather
  than migrating, remains what this project does when a snapshot is next needed.
- **A `Group` node's gid is in the query JSON now, and the wait worked as
  stated.** `node_json` (`render/json.rs`) had no `gid` key, so `aetia why`,
  `descendants` and `impact` with `--format json` rendered a `Group` node with
  every typed attribute null while the text and dot renderers showed it as
  `Group 1000`: the same query read differently by format, and `Group` was the
  only node kind whose sole attribute had no JSON key.

  The entry that stood here said the key would be "added by the next change that
  moves that version anyway", and that is what happened — the severance bound
  below moved the query document 4 to 5, and the key went in beside it, so the
  version moved once for two changes. gid 0 renders as `0` and an absent gid as
  `null`: 0 is root’s group and a real value, the distinction the text renderer
  spells out as `(unknown)`. No fixture carries a `Group` node, so every golden
  renders `"gid": null` whatever the code does; the test that proves it builds
  its own graph.

  **The asymmetry this created is gone.** `--format graphml` emitted `d_gid`
  from the start, because its document had no version to move at the time, so a
  consumer comparing the query JSON with the GraphML document for one answer
  found a key in the second that the first lacked. Both now carry it.
- **A query answer’s severed list covers only the drops that named something,
  and the answer now says so.** A severance mark exists where a drop named the
  entity it severed; a drop that named nothing marks no node. So
  `severed_at: []` with `result.complete: true` was a reader’s only evidence,
  and on 20,000 real CADETS records — where the build reported `drops naming
  nothing: 9423` of 9,549 unsupported events — `aetia path` printed
  `complete: true   no expanded node had outbound edges dropped at ingest, so
  this absence is proven`. The premise was true and the conclusion was unearned:
  the premise is satisfied partly by the adapter’s silence.

  The complete arm now carries `a drop that named nothing marks no node and is
  not counted here`, and the query JSON carries
  `provenance.drops_naming_nothing: null`, which says "not stored" where a 0
  would claim a measurement no snapshot made. The incomplete arms are
  deliberately untouched: a claim of proof can be overstated, a claim of doubt
  cannot.

  **What is NOT fixed:** the renderer cannot make the claim conditional on the
  count, because the count is read before the freeze and is not persisted (the
  entry on the inspect document weighs that against a format bump). The claim is
  scoped for every answer rather than qualified for the answers that need it, so
  a build whose every drop named something reads the same bound as one whose
  drops named nothing.
- **Every `inspect` document and query answer says whether its checksums were
  checked, and an older evaluation document cannot.** `--verify` checksums every
  section and the plain form is O(1) by design, which is `design.md` 13’s
  specification and not a defect. The defect was that the output did not say
  which of the two a reader was holding: `--verify` added one text line, so its
  ABSENCE was the only signal, and the JSON document had no key at all —
  `--format json` and `--verify --format json` were byte-identical.

  Measured on a 267,824-byte CADETS snapshot with one byte flipped at a time:
  **40 of 41 single-byte flips were read with exit 0**, and one of them changed
  a reported fact — `node 103` became `node 152` in the attribute-conflict
  sample — with nothing in the output to say the snapshot had not been
  checked. The same 41 all fail under `--verify`, and the one that did not
  (offset 0) fails either way. Those were flips `inspect` was asked about. A
  query reads far more of the file, and what it did is the next entry.

  Both documents now state it either way. The JSON gained `verified`, which
  moved `inspect`’s `schema_version` 7 to 8; `false` means nothing was checked,
  never that a check failed, because a failed check exits non-zero and prints no
  document.

  The five query commands take the same flag and state the same thing, in every
  format: a `verified:` line in text, `provenance.verified` in the JSON
  (`schema_version` 5 to 6), a `verified` graph key in GraphML
  (`export_schema_version` 3 to 4) and a comment in DOT.

  `eval` has no flag, because it always checks: it reads the whole file to
  fingerprint it, so there was no O(1) open to protect. Before it did, flipping
  each section byte of a 4,608-byte fixture snapshot in turn gave 1,126 that
  were scored, and 49 of those changed the aggregate and still exited 0. Its
  document gained no key and stays at `schema_version` 3, so a document written
  before this change looks the same as one written after.
  `inputs.snapshot_fingerprint` is what settles an older one: `inspect --verify`
  on the snapshot it names, or a second run.
- **A query over a corrupt snapshot refuses when it reads an impossible value,
  and answers wrongly when it reads a merely different one.** `open` hashes no
  section body, so a rotted value is first met by the accessor that reads it.
  Two things used to go wrong there. An unknown node or edge kind, or an
  endpoint past the node table, **panicked**, although `SECURITY.md` puts that
  in scope. And where an accessor did fail closed, dropping the entry, the
  answer came out short with nothing to say so.

  Measured by flipping one byte at a time, every seventh byte of a 267,824-byte
  CADETS snapshot, and asking four queries of each result:

  | of 38,261 flips | before | after |
  | --- | --- | --- |
  | at least one query panicked | 260 | 0 |
  | at least one output differed with no error, `inspect` included | 2,001 | 1,410 |

  Every value a query follows is now checked as it is followed: the index is in
  range, the kind is known, and an adjacency entry names an edge that really has
  that node on that side. One that fails is noted on the graph, and the command
  exits 1 with `the snapshot is corrupt` instead of printing an answer. `eval`
  refuses the same way, before it writes its document. Opening stays O(1). The
  checks cost about 18% of traversal time on the 104,110-edge E3 closure (16.4
  to 19.4 ms, medians on one machine) and change no byte of its output in any of
  the four formats.

  **What is NOT fixed: the 1,410.** A flip that turns one legal value into
  another -- a different pid, a different timestamp, a cleared severance mark --
  cannot be told from a sound one by reading it. Only a checksum can, and a
  query checks none unless given `--verify`. With it, a flip anywhere in any
  section is refused before the query runs, which a test asserts at every byte
  of a fixture. It is off by default because it reads the whole file: about
  45 ms more per query on the E3 snapshot, warm, where a one-node question took
  64 ms. An answer given without it says so.
- **Another program can still pull a snapshot from under a query.** `aetia build`
  and `aetia bench` replace a snapshot without disturbing a query that is reading
  it. A program that empties the file in place, as `cp` over it does, can still kill
  the query on Linux with a bus error and no message. Copy to a new name and
  rename it.

  Replacing has costs of its own. The disk holds the old and the new snapshot
  until the build ends. The directory must be writable, not only the file. A
  build killed while it writes leaves its file, `.aetia-<process id>-<n>.tmp`, in
  that directory, and nothing removes it.
- **`--verify` says a snapshot is undamaged, not that it is honest.** The
  checksums carry no key, so whoever edits a snapshot can recompute them. A file
  edited that way can state any graph that a sound file could, and it will be
  answered with `verified: true`. Trust in a snapshot comes from knowing who
  built it.

  What a crafted file should not be able to do is crash a query, or get an answer
  whose parts contradict each other. Two fixture snapshots were edited 51,360
  ways, one to seven values at a time, with every checksum recomputed, and each
  was put to 14 queries covering all five commands and all four formats. The
  checksums passed on 41,075 of them; none panicked and none took over 1.5 s.
  That is a sample over small files, not a proof, and it missed both defects that
  were then found by building files on purpose: overlapping runs in the offset
  index, and a text renderer that overflowed the stack on a long chain.

  What is left is size. A string is stored once and may be shared by every node,
  and an answer writes it out for each: a 258 KB snapshot with one 100,000-byte
  path on 1,000 files gives a 101 MB JSON document. A sound snapshot can do the
  same, so it is not refused. `--max-nodes` bounds it. The list of inputs works
  the same way: many may have one name, and both `inspect` and JSON output write
  it for each. `--max-nodes` does not bound that.

  Opening a file no longer has this cost. Up to 0.8.0 the name of every input and
  the value of every sampled conflict was copied for each row, so a 200 KB file
  with 6,000 rows of one 100,000-byte string took 578 MiB to open. Rows now share
  one copy, and the same file takes 6 MiB. Rows that name overlapping strings,
  which no build writes, are refused. What is left is proportional to the file: a
  20 MB file of a million rows, each with its own empty string, takes 147 MiB.
- **A small input file can still need a lot of memory.** All three adapters were
  given input built to break them, and what is left is inputs that expand. The
  cost is proportional to the file, so it is bounded, but the factor is large:

  - A compressed CDM container shrinks a repeated letter or record a
    thousandfold. A 302 KB file of long paths took 1 GB in 0.6.0, and a 4.7 MB
    file of one unusable event repeated took 2.2 GB. Now the records of a file may not
    hold more than 16 times its size, counting each as 64 bytes and the text it
    leaves in the graph, or the build fails. A block may expand to 64 MB, which
    costs 193 MB at the peak. A real E3 file recompressed in 16 MB blocks is
    accepted and builds the same graph. What is left is small records that all
    differ: a 5.4 MB file of a million processes peaks at 764 MB, about 140 times
    its size.
  - An `.evtx` record is a template plus the values that fill it, and a template
    may use one value many times. A 1.4 MB file built that way took 3.9 GB in
    0.6.0. Now the text of a file's events may not pass eight times the size of
    the file, which no genuine value comes near, and a record that would pass it
    is counted malformed. The same file peaks at 77 MB. One that stays just
    inside the limit needs about 30 times its own size.

  An auditd log does not expand: 53 MB of the shape that cost most took 213 MB.
  Build untrusted input under a memory limit.

  Besides those, 48,622 randomly damaged copies of small fixtures were built, in
  all three formats. None panicked and none took over a second. That was on
  Windows. On Linux, under a 4 GiB limit, 82,000 damaged logs, 22,000 of them on
  stdin or followed, and 20,000 damaged snapshots gave no crash, no hang and no
  snapshot that fails its own checksums. That is a sample, not a proof: the crashes
  fixed so far came from files built on purpose.
- **A CDM value nested deeper than the Avro decoder allows ends the read.** CDM's
  `Value` can contain an array of `Value`. Decoding one recurses, so without a
  limit a small file overflows the stack. The limit is 32 decoding steps, which
  reaches six values deep inside an event's parameters. No record in the three
  E3 CADETS files reaches it. A record past it is counted malformed, nothing
  after it is read, and the report says the read was cut short.
- **`EdgeKind::Delete` is never emitted by the Sysmon adapter, and that is a
  scope reduction.** Sysmon events 23 and 26 (file delete) were cut from the
  branch. Their field names are unconfirmed: the only source was a community fork
  of the Sysmon manifest, not Microsoft's schema. A wrong JSON pointer reads
  `None` forever and fires no counter, so a guess fails silently, and a test
  written from the same guess passes and catches nothing. Neither ID appears in
  any of the 60 corpus files inventoried, so the names could be neither read nor
  checked. A Sysmon graph therefore records no file removal, and the absence of a
  `Delete` edge is not evidence a file survived. Event 5 (process terminate) is
  also unsupported: the model's `Event` is an edge, and there is no edge for a
  process's lifetime ending.
- **Sysmon registry events (12, 13, 14) are unsupported: there is no `Registry`
  node kind.** On the first real file they are 34 of 50 records. A graph built from
  Sysmon says nothing about registry persistence, which is much of what the
  telemetry exists to show. Adding the kind is a model change and a snapshot
  format change, so it is its own design pass.
- **Sysmon WMI events (19, 20, 21) are unsupported: no node kind fits a WMI
  filter, consumer or binding.** Mapping them onto an existing kind would assert
  an entity the record does not describe.
- **Sysmon DNS events (22) are unsupported, because a name resolution is not a
  connection.** Forcing it into `Connect` would make a lookup indistinguishable
  from a socket, so the graph would claim a network connection that never
  happened.
- **Sysmon named-pipe events (17, 18) are unsupported, and this is the one that
  looks mappable.** `Pipe` exists as a node kind, but the only pipe edges are
  `PipeWrite` and `PipeRead`, and both assert the direction of data flow. Sysmon
  17 is *Pipe Created* and 18 is *Pipe Connected*: neither is a read or a write,
  and there is no `(Process, Pipe)` creation edge. Mapping creation onto
  `PipeWrite` would assert flow the record does not report. Events 7, 8 and 10
  (image load, remote thread, process access) are deferred, not refused.
- **A Sysmon log that is damaged nearly throughout still builds.** It is refused only if
  damage leaves no event at all. With one event left the graph is written, and only the
  counts in the build report show how much is missing. `--strict` refuses it.
- **The Sysmon reader has no committed test against a real file.** No `.evtx` may
  be committed: the corpus is GPL and this repository is Apache-2.0. The tests
  read files that `aetia-fixtures` writes, with templates, several chunks and the
  value types Sysmon declares. That shows the reader and a reading of the format
  agree, not that either agrees with Windows. Behaviour on real data rests on two
  documented runs ([the Sysmon runs](sysmon-run.md)), over one file of 50 records and over
  the logs of three machines that forward to one. Neither gives a recall or precision
  figure, because neither has ground-truth entity labels, and they do not close the
  second-dataset roadmap item.
- **Which end of an inbound Sysmon connection is the peer was measured on Windows
  Server 2022 only.** The peer is the `Source` of a TCP record and the `Destination`
  of a UDP one there. A Sysmon or Windows that writes them otherwise would have the
  wrong end named, and nothing in the build report would say so.
- **The Sysmon `TimeCreated/SystemTime` fallback has never fired on real data,** since
  every real record had a usable `UtcTime`. It is tested over written files.
- **Sysmon cannot always say which program made a connection.** It then writes
  `<unknown process>` and an all-zero GUID. In the forwarded log above that is 359 of 842
  connections, nearly all of the system process or of a short `curl`. The record does give a
  process id, but ids are used again, so Aetia does not match it to a process: the
  connection gets a node of its own, and an answer that reaches it stops there and says
  `complete: false`.
- **A Sysmon connection records the peer and discards the local socket.** The fields of
  the machine's own end are not read, including an inbound listening port. That is a
  modelling choice and not a dropped value, since `values_dropped` counts values the
  adapter read and could not convert.
- **A Windows path is found in any case, and in no other form.** Only ASCII letters are
  folded, so `É` and `é` differ. A short name (`PROGRA~1`), forward slashes (`C:/Windows`)
  and the prefix `\\?\` are compared as they stand.
- **Sysmon severance figures say nothing of what was dropped, and the build report
  says so.** The adapter attributes no drop to an entity (the `Source` contract permits
  this), so `unattributable drops` reads 0 on every Sysmon snapshot, and `severed nodes`
  counts only processes with an all-zero GUID. Neither is evidence that no edge was lost.
  In the first real run 37 of 50 records were unsupported.

  A `drops naming nothing:` line now counts the drops that arrived with no
  attribution at all, so a zero above it cannot be read as "nothing was lost".
  It is a different failure from `unattributable drops`, which counts an
  attribution the graph could not place on a node: there the adapter said what
  was severed, here it said nothing, and only the first can ever move the
  severance figures.

  **This is not a Sysmon-only shortfall.** On 20,000 CADETS records, 9,423 of
  the 9,549 unsupported events named nothing -- only 126 carried an
  attribution, against 35 severed nodes. So the severance figures on any
  snapshot describe a small part of what was dropped, and the new line is what
  says how small. Sysmon is the extreme of a general case, not a special one.

  The count still reaches the build report only, and that part is a decision
  rather than a gap: `IngestReport` is persisted, so a field there would move
  the snapshot format and strand every snapshot on disk, which is not worth a
  counter. The figure is read from the builder before the freeze instead, and
  only a rebuild gives the number.

  **`inspect` no longer shows the figures bare.** It used to print `severed
  nodes` and `unattributable drops` with nothing to qualify them, which let a
  reader take the adapter’s reticence for the input’s completeness. Measured on
  20,000 real CADETS records, the build reported 35 severed nodes, 54
  unattributable drops and `drops naming nothing: 9423` of 9,549 unsupported
  events — so the severance figures spoke for 126 drops — while `inspect` on
  that same snapshot printed only the 35 and the 54. It now states under them
  that they count drops which named what was severed, and the first also entities
  with a side the log never gives, that how many drops named
  nothing is not stored in a snapshot, and that neither figure is evidence of
  how much the input lost. The JSON carries
  `severance.drops_naming_nothing: null`, which says "not stored" where a 0
  would claim a measurement no snapshot made; `schema_version` moved 6 to 7.
  **What a snapshot cannot say, it now says it cannot say.**
- **A Sysmon `source_offset` is a per-file `EventRecordID`, and the input
  manifest cannot resolve it.** The manifest walks inputs subtracting each one's
  record count, which assumes ordinals that run on across files; `EventRecordID`
  restarts at 1 in each `.evtx`. Over several inputs offsets also collide, so a
  deduplicated edge's `rec#` (the smallest offset in its list) may name a
  different record than a `--no-dedupe` build names for the same edge. Within
  one file of one machine the offsets are the log's own record numbers and resolve exactly.
  **`--strict` now refuses several `.evtx` inputs** for this reason, before a
  byte is read, so a build that asserts its input is clean cannot rest on an
  offset that names no single record. It is the only strict trigger that is a
  property of the command rather than of the input. A lenient build is
  unchanged and still useful: the offsets are ambiguous across files, not
  wrong within one.

  Two fixes were considered and refused. Giving the reader a per-input base,
  as CADETS has, would make the offsets run on and resolve -- but a Sysmon
  offset would stop being the `EventRecordID` the log itself shows, which is
  what makes it checkable against the original. Recording each input's offset
  range in the manifest would fix it completely and keep that property, at the
  cost of moving the snapshot format, which strands every snapshot on disk.
  Refusing the ambiguous case costs neither, and leaves both fixes open.
- **A GraphML export is built in memory, in one `String`, and the JSON export
  costs far more.** `--format graphml` accumulates the whole document before
  writing it. So does the JSON document, and measurement below shows the two
  are not comparable in what that costs.
  The measured size of the problem is the `why path:/tmp/vUgefal` closure on the
  E3 trace: **7,296 nodes**, and **280,584 edges** against a `--no-dedupe` build
  (104,110 in a default one), per [the E3 run](e3-run.md). Every edge is its own
  `<edge>` element, since the export applies no display collapse. §3.1's
  evaluated result of 7,301 nodes is, by `design.md` §10's cross-check between
  two separately executed runs and not a measurement of its composition, that
  closure plus the five nodes its forward anchor adds.

  **It has now been run, and the concern was aimed at the wrong format.** On
  one machine, release build, against the format-10 E3 snapshot, with the peak
  taken as the process's peak working set:

  | build | format | document | wall | peak |
  | --- | --- | --- | --- | --- |
  | default | graphml | 34,432,916 B (32.8 MiB) | 0.28 s | 158.5 MiB |
  | default | json | 31,886,174 B (30.4 MiB) | 1.01 s | 523.9 MiB |
  | default | text | 16,791,405 B (16.0 MiB) | 0.19 s | 70.3 MiB |
  | `--no-dedupe` | graphml | 82,490,568 B (78.7 MiB) | 0.59 s | 366.7 MiB |
  | `--no-dedupe` | json | 69,183,312 B (66.0 MiB) | 2.41 s | 1,206.9 MiB |

  Both closures reproduce the counts above exactly -- 7,296 nodes with 104,110
  edges deduped and 280,584 without -- which is what says the figures describe
  the answer this entry is about.

  This entry used to put the two exports side by side as though accumulating
  a document cost them the same. It does not. **JSON peaks at 3.3 times
  GraphML for a document 7% smaller**, and takes four times as long; the
  ratio held at 3.30 and 3.29 across the two builds and was stable to 0.1 MiB
  over three repeats. The mechanism is visible in the renderers: `graphml.rs`
  pushes text straight into one `String`, while `json.rs` builds a
  `serde_json::Value` for every node and every edge -- 111,406 maps for the
  deduped answer -- and serialises the tree only afterwards, so the `Value`
  tree and the rendered text are both resident at the peak.

  So **a 66 MiB JSON answer costs 1.2 GiB of resident memory**, and if a
  streaming writer is ever warranted it is the JSON path that needs it first.
  There is still no streaming writer anywhere, and nothing here says one is
  needed: a query answer this size is already an unusual ask, and the figures
  are from one machine and one closure. What has changed is that the decision
  now has numbers under it rather than none.

  One caveat on the peak: the snapshot is read through a memory map, so the
  process's working set includes mapped snapshot pages as well as the
  document. GraphML's 158.5 MiB sits just under the 161 MB snapshot for that
  reason. The ~365 MiB by which JSON exceeds it is allocation, and that
  difference is the figure to read, not either peak on its own.
- **`text` and `dot` make a character that hides or reorders visible rather than
  printing it.** A file name holding a newline is legal on Linux, and a name is
  whatever the telemetry said. Printed as it stands it writes its own lines into
  an answer: a node that is not in the graph, a root that is not one, or a
  `verified: yes` under an answer that verified nothing; an escape sequence does
  worse to a terminal. Nor need a character be a control to deceive: `U+202E`
  reverses what follows it, so `/tmp/<U+202E>gnp.ne_txt_evil` is read as
  `/tmp/live_txt_en.png` -- the Trojan Source attack, against an analyst rather
  than a compiler -- and a zero-width space makes two names that differ look
  identical. So the two formats that quote nothing escape every control
  character, every bidirectional mark, override and isolate, the zero-width and
  invisible characters, the two separators a viewer may break a line at, the
  interlinear annotations and the tag block, as `\xNN` below U+0080 and
  `\u{NN}` above it, in a path, command line, machine name, drop reason or the
  echoed selector. `json` escapes its own strings and `graphml` replaces what
  XML cannot hold, so neither needed the first of those; neither escapes the
  rest, since both are read by a program that is not deceived by them.

  Nothing else is touched. A name in any script is a name, and the variation
  selector an emoji carries is left alone. A literal backslash is left as it is
  too: a file really named `/tmp/a\x0a` renders exactly as one named with a
  newline. Taking that apart would mean escaping every backslash of every
  Windows path, which costs more than the ambiguity does. The value itself is
  unchanged in the snapshot and in `json`.

  **An escaped name cannot be pasted back as a `path:` selector**, since the
  selector is the value and not its rendering. `--format json` carries the value
  itself, and the `uuid:` of an entity names it without a path at all.
- **An auditd name that is not text is escaped byte by byte, not decoded.** A
  name auditd wrote as hex need not be UTF-8. A lossy decode gave every such
  name the same U+FFFD, so two files the kernel keeps apart read as one path and
  a lookup for either answered with both. Each byte that is not printable is now
  rendered as `\xNN`, the rendering a socket name has always had. A name that
  IS text is stored exactly as it stands, control characters included; those are
  escaped when printed, by the item above.
- **A GraphML export can alter a value. It now says which, and no longer only
  how many.** XML 1.0 forbids the C0 control characters other than tab, newline
  and carriage return, and U+FFFE and U+FFFF, and no escaping makes them legal.
  Each is replaced with U+FFFD and counted in the graph-level
  `d_unrepresentable_chars`. The count is of **replacements performed**, so one
  character appearing in two graphs counts twice.

  **What the count could not say was where.** Nor could a reader work it out
  from the document: U+FFFD is itself legal XML and passes through unchanged, so
  a substituted character and one the value already carried are the same bytes,
  and scanning for it finds candidates rather than answers. Measured on the
  renderer as it stood, the document for a node whose path held a `0x01` carried
  `<data key="d_unrepresentable_chars">1</data>` beside
  `<data key="d_path">/tmp/a\u{fffd}b</data>`, and nothing saying the path was
  the altered value.

  A graph, node or edge whose own data was altered now carries
  `unrepresentable_keys`, as `key=count` pairs; an element without it was not
  altered. The datum is bounded by the keys the scope declares, not by the
  graph’s size, and the document-wide count is unchanged — this adds a
  location, it does not re-count. It moved `export_schema_version` from 1 to 3,
  in two steps.

  **The counts reconcile, and asserting that found a gap.** Every replacement
  happens inside exactly one element, so the per-element counts sum over a
  document to `unrepresentable_chars`. With the records on nodes and edges only,
  a `why` whose selector and whose node path each held a `0x01` published
  `<data key="d_unrepresentable_chars">2</data>` with one node naming `path`
  and nothing naming the other: 1 of 2 accounted for, a document counting a
  replacement no element owned. `selector` is the operator’s own text, and
  querying a file whose name holds a control character is the case this applies
  to, so the graph scope declares the key too.

  **What remains irrecoverable is the characters themselves**, which is
  inherent: XML 1.0 cannot hold them, which is why they were replaced. A
  consumer that needs the exact bytes still cannot get them from this document:
  **the JSON document can hold them and the GraphML one cannot.** Refusing the
  export and dropping the attribute were both rejected (`design.md` section
  13.5).
  Separately, the test-only gate that parses the committed documents now checks
  two things it used to pass over: a datum's text against the `attr.type` its
  key declares, and each graph's edge endpoints against that graph's own nodes
  rather than against one shared set that a `<graph>` nested inside a `<node>`
  emptied. Both gaps were measured against the parser as it stood: a `long` key
  holding `x` was accepted, a dangling endpoint in a graph holding a nested one
  was accepted, and where the endpoint check did run across a nesting it named a
  legitimate node as the defect.

  **The declarations themselves are checked now.** The gate read each document
  against what that document declared, so a key declaring `string` where the
  model holds a number passed — every number is also a string. Closing it needed
  the two machine-readable documents to carry the same typed attributes, which
  they did not while `gid` was declared in GraphML and absent from the JSON; the
  query document gained `gid` at `schema_version` 5, so each can now witness the
  other. One answer is rendered both ways and every shared field compared, with
  the graph built in the test rather than taken from a fixture, because the
  committed fixtures leave six typed attributes null in every document —
  `gid`, `local_addr`, `local_port`, `ppid`, `uid` and `username` — and a null
  witnesses no type. The test asserts each one was witnessed, so it cannot
  quietly check less than it claims. Measured first: the declarations and the
  model agree today, on the fixtures and on a real E3 answer, so this is a
  regression guard and not a repair. Declaring `gid` a `string` fails it with
  `GraphML declares gid as string, the model holds 1000`.

  The width rule of `design.md` 13.4.3 is covered by the same test: GraphML’s `int` is
  32-bit and its `long` 64-bit, so a `u32` takes `long`. The four such attributes of a
  node hold values above 2^31-1 there, and declaring any of them `int` fails it.
- **A GraphML edge set is not the induced subgraph.** The edges are the
  traversal tree plus every time-valid edge the walk crossed between two included
  nodes. An edge between two included nodes that the walk never crossed is
  absent, so a viewer that counts the document's edges, or computes density or
  degree from them, reports a graph sparser than the nodes imply. That is a
  property of the *answer*, which the text, JSON and DOT outputs share; the
  export hands it to tools that will draw it, so the document's `<desc>` states
  it. It is not a defect in the export and a consumer should not "repair" it by
  adding edges.
