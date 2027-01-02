# Changelog

Versions are `0.x`, and any release can break something. After 0.9.0 only the last number
moves until 1.0.0, for a breaking change too, so read what each release says to act on.

The seven schema versions are independent of this one and of each other: the
snapshot format version, and the query, inspect, bench, eval, label-file and
export document versions, each move only for a reason specific to themselves
(`CONTRIBUTING.md`). Each release below says which of them moved, because that
is the part a consumer has to act on. The snapshot format is checked with a
strict `!=` and has no migration path, by design, so a format bump means old
snapshots must be rebuilt rather than converted.

## Unreleased

- **Every snapshot must be built again.** The snapshot format moved 12 to 13, and an older
  file is refused.
- **A unix socket in a DARPA trace is a `UnixSocket` and no longer a `Pipe`.** CDM20 reports
  pipes and unix sockets as one record with a subtype, and the sockets took the `Pipe` kind
  because no edge carried what goes through a `UnixSocket`. Rebuilt from all 24 E5 files,
  **16,157 of its 421,107 channel nodes are sockets** (3.8%), with 32,914 `SocketWrite` and
  34,977 `SocketRead` edges. Two edge kinds now carry that transit, `SocketWrite` (Process →
  UnixSocket) and `SocketRead` (UnixSocket → Process), and a CDM connect to one is the
  `ConnectUnix` the auditd adapter has always emitted. An E3 graph is unchanged: CDM18 has no
  such record, and the rebuild gives the same 511,373 nodes and 1,795,686 edges.
- **Nothing was created or lost with the label.** `Pipe` plus `UnixSocket` is the old pipe
  count exactly, and so are the write and the read totals; the node and edge counts, the
  severance figures and E5's recall of 13 of 13 are unchanged. A first attempt moved the kind
  on the object and left the graph untouched, because a CDM20 event names an END of a channel
  and never the channel: the ends are what reach a graph, and they now take their channel's
  kind. The share was first stated as one in six, from a record-level scan of four files; the
  graph says 3.8%, and `docs/design.md` says why the two differ.
- **Reachability did not change with it.** `PipeWrite` and `PipeRead` are transit edges too,
  so a process writing to one of these objects could always reach one reading from it. A
  pathname socket may be a bus with many clients, and transit through one joins every writer
  to every reader -- true before the bump and true after. `docs/limitations.md` says what that
  means for an answer, and an auditd unix socket remains a sink.
- **Every snapshot must be built again.** The snapshot format moved 13 to 16 over this
  release, and an older file is refused.
- **A CDM process runs as the user its own record names.** Every `Subject` in E3 and E5
  names a `localPrincipal`, the principal it runs under, and nothing read it: a process that
  never changed identity had no `RunsAs` edge at all, so the question asked of a process
  first -- who was it running as -- had an answer only for one that changed identity
  mid-life. E3 goes from 32,966 `RunsAs` edges to **106,815**, one per subject, over the same
  **20** users: the edge is made to the identity that uid IS, the node a privilege change
  makes, so a process that started as one user and became another has two edges to two nodes
  and not to three. The principal record also carries the name, so a CADETS `User` node now
  has one wherever the trace gives it -- `root` for uid 0, `darpa` for 1001 -- where before
  it had a uid and nothing else. Counted and not read: **332** subjects in E3 whose start
  time is zero or less, since a time at or before the epoch is not one, and **6** whose
  principal has no uid. No schema version moves.
- **The other two adapters read the same acts, where their logs report them** (`auditd-0.4`,
  `sysmon-0.5`). auditd gains `kill` and `tgkill` as `Signal`, the eleven mode, owner and
  time calls as `ChangeAttributes`, and `link` and `linkat` as `Link` with both names, so a
  graph does not say which log it came from. Three are named and not read, each with its
  reason in the report: `fchmod`, `fchown` and `futimesat` name a descriptor the kernel may
  write no path for, `tkill` names a thread, and a signal to `0` or a negative pid goes to a
  process group. A signal a process sends itself is a gap, as a loop on one node is not a
  path. Sysmon gains event 2 as `ChangeAttributes`: Windows has no signal and Sysmon reports
  no change of mode or owner, so a file's creation time is the one act of the three it can
  report, and that event exists because setting it back hides when a file arrived. Event 2
  was, until now, neither mapped nor in the appendix of the deliberately unsupported.
- **A signal and a change of a file's attributes are edges.** The last two CDM event types
  that carry an act were reported as gaps: **1,544** signals in E3 and **4,483** in E5,
  **12,090** attribute changes and **71,712**. They give the `Signal` (Process → Process)
  and `ChangeAttributes` (Process → File) kinds. E3's signals are `aue_kill` throughout, and
  its attribute changes are six calls across mode, owner and times, so the kind is named for
  what they share. What CDM still reports unmapped now carries no flow: opens, closes,
  seeks, `EVENT_FCNTL`, `EVENT_EXIT`, and `EVENT_MODIFY_PROCESS`, which is `aue_umask` in
  all 363,632 of E3's and 13,492,391 of E5's -- a process changing its own default, with
  itself as the object. `EVENT_LOGIN` is `aue_setlogin` throughout and names no object.
  `EVENT_FLOWS_TO`, the one type CDM defines as a flow between two objects, names the same
  object twice in every record measured, which is a self-loop and not a path.
- **A hard link is an edge, and the name it made is the file's.** §3 has promised since the
  start that a file keeps every name it was seen under "through a hard link", and nothing read
  one: E3 holds **2,986** `EVENT_LINK` records and E5 **3,046**, reported as gaps. They give a
  `Link` edge (Process → File) and the new name joins the file's names, so `path:` finds it by
  either. On E3 the names were nearly all known already, from the other events that name those
  files -- two were new -- and the 2,986 edges are the whole of what this adds: the act of
  making a second name for a file is what no other edge said.
- **Two things a CDM20 trace says were read from the wrong field.** CDM18 writes an event's
  call in `name`; CDM20 replaced it with `names`, an array. The adapter read only the first,
  so on every CDM20 trace the `aue_socketpair` call that links the two ends of a socket pair
  matched nothing -- inert since it was written -- and the privilege transitions below stayed
  gaps: E5 kept all **389,354** of them while E3 gained its edges from the same code. Both
  fields are read now. A CDM20 snapshot built before this has every socket pair unlinked and
  no identity edges; rebuild it.
- **A DARPA trace's privilege transitions are edges.** An `EVENT_CHANGE_PRINCIPAL` names the
  process on both sides, so the identity it moved to is in the event's properties: **E3
  dropped 63,531 of them and E5 389,354**, each as `EVENT_CHANGE_PRINCIPAL on Process`, which
  is the one class of event an analyst looks for first. They now give `RunsAs` and
  `RunsAsGroup` edges from a `User` or `Group` node, the kinds the auditd adapter has always
  used, so no format version moves for this. On E3 that is 32,966 and 30,216 edges over 20
  users and 21 groups, and **severed nodes fall from 40,350 to 28,899**, since a transition
  that was reported as lost causality is now an edge. The effective id is the one taken, as
  on the auditd side; a failed call and an id of `-1` stay unmapped, and E3 keeps 349 such.
- **A unix socket that CDM reports as a file is a `UnixSocket` and no longer a `File`.** Both
  releases record one as a `FileObject` of type `FILE_OBJECT_UNIX_SOCKET`. On E3 four in five
  FileObject records are that, so **352,796 of the graph's 412,063 `File` nodes were not
  files**; rebuilt, E3 has 58,379 files and 360,662 unix sockets. E5 gains 80,598 sockets the
  same way. Any `path:` selector or evaluation label still finds one: a socket keeps the name
  its events give it, which is the only name it has.
- **A unix socket's creation and its accepts are edges.** `SocketCreate` (Process →
  UnixSocket) and `AcceptUnix` (UnixSocket → Process) carry what `Create` and `Accept` carry
  for a file and a network endpoint, and a `connect` was already `ConnectUnix`. On E3 those
  were gaps: **324,854 creations, 10,691 accepts and 17,583 connects now have edges**, and
  28,274 events that reported lost causality no longer do, so E3's severed nodes fall from
  40,777 to 40,350. E5 gains 77,848 connects and 16,500 accepts.
- **The counts move only where the kinds moved.** On E3 the writes, reads and creations split
  to the unit -- 60,774 `SocketWrite`, 55,714 `SocketRead`, 324,854 `SocketCreate` -- and the
  recall stays 7 of 7; E5's stays 13 of 13. The one loss is seven `EVENT_EXECUTE` events on a
  socket, which are gaps now, because a socket cannot be executed.
- **Read a CADETS answer that passes THROUGH a unix socket with care.** Transit through a
  shared socket joins every writer to every reader, as it always did when these were `File`
  and `Pipe` nodes; what changed is that most of E3's graph is now visibly sockets.
  `docs/limitations.md` says how to read it.
- **A DARPA build refuses an input it cannot open before it reads any of them, and says
  which.** Pass one opens the inputs in order, so a 24-file trace with one file that is not
  an Avro container was read for **924 seconds** before the refusal, and the message named no
  file at all -- on a two-dozen-file build, which one had to be found by hand. Every input is
  now opened first, which costs 40 ms for 24 inputs and decodes no record, and the error
  carries the path. A file past a `--limit` is opened as well; the record counts are
  unchanged, since nothing is read.
- **The build report says how many machines a read is holding.** The `retained:` line had the
  closed serials and the drop reasons, which a followed log grows without end, and not the
  machines -- which cost the most of the three. Each is about 930 bytes, and nothing in a log
  bounds how many it may name: a 110 MiB log naming two million of them, which mapped not one
  record, peaked at 2.3 GiB and reported `machines` nowhere.
- **A machine that has nothing to key keeps no identity table.** It was made for every machine
  a mapped group named, used or not, at 288 bytes each. Measured: 477 MiB less on that
  two-million-machine log, 237 MiB less on a log of a million machines whose groups close, and
  no change at all, in memory or in time, on a log of one machine. The three remaining costs
  are stated in `docs/limitations.md` and in `SECURITY.md`, which no longer names only the
  serials.

## 0.9.2 — 2026-12-31

**Upgrade if you answer questions from telemetry you did not write.** A backward query could
report that a file had no ancestry at all, `complete: true` and exit 0, when one adjacency
entry in the snapshot could not be read; a lookup could report that nothing in the graph
carries a path it does hold; and a name out of a log could write its own lines into an answer,
a `verified: yes` among them, or be read as a different name entirely. Each of those is the
one thing this project exists to rule out: an answer that is wrong and says nothing about it.
Every snapshot must be built again.

- **Every snapshot must be built again.** The snapshot format moved 11 to 12, and an older
  file is refused.
- **A backward query no longer answers that a target is a root when its ancestry was
  unreadable.** One adjacency entry naming an edge the file cannot hold was read as one past
  the observation time, which cut off every entry behind it. `why` and `ancestors` then
  answered with the target alone, `complete: true`, `roots: 1` and exit 0 -- "nothing
  influenced this" -- where the sound answer had six nodes and seven edges. It now refuses
  with exit 1, as the forward direction already did. One flipped byte reaches it; a crafted
  snapshot reaches it on purpose.
- **A lookup over an index that is out of order refuses instead of answering that nothing
  matches.** The path, pid and entity indexes are binary-searched, and a search over keys out
  of order walks the wrong way and finds nothing. `path:`, `pid:` and `uuid:` reported no such
  entity, with exit 0 and nothing said. Each index's order is now checked on its first
  lookup, as the file names always have been.
- **`--format text` and `--format dot` escape what a value could deceive a reader with.** A
  file name holding a newline forged whole lines of an answer: a node that is not in the
  graph, a root that is not one, a `verified: yes` under an answer that verified nothing. An
  escape sequence repainted the terminal. A `U+202E` reversed what followed it, so
  `/tmp/<U+202E>gnp.ne_txt_evil` was READ as `/tmp/live_txt_en.png`, and a zero-width space
  made two different names look like one. Paths, command lines, machine names, drop reasons
  and the echoed selector now render such a character as `\xNN` or `\u{NN}`, in query
  answers, `inspect`, the build report and the message that says nothing matched. `json` and
  `graphml` already escaped or replaced what their own syntax cannot hold.

  A name that was escaped cannot be pasted back as a `path:` selector. Use `--format json`,
  which carries the value itself, or the `uuid:` of the entity.
- **What a snapshot says about itself is escaped too, and so is every message on stderr.**
  The source name and the adapter version come out of the snapshot's own string blob, so a
  crafted file chooses them: an adapter version holding a line break wrote a line of its own
  under `inspect`'s `adapter version:`, and the same two are printed in an `eval` document.
  Every error message now passes through the same escaping as well, since a message names
  what it was given -- a file name, a machine, the reason the first damaged record gave.
- **A flip in a snapshot's structure now has to refuse or answer the same.** Every byte of the
  two adjacency arrays, the two CSR offset arrays and the starts of the edge offset index is
  flipped, and each of five query shapes must either answer exactly what the sound snapshot
  answers or refuse as corrupt. "No match" does not count as refusing. On the commit before
  the in-adjacency fix, 16 of the 100 structural bytes of one fixture fail it.
- **An auditd name that is not UTF-8 keeps its bytes.** It was decoded lossily, so
  `/tmp/\xfe` and `/tmp/\xff` both became `/tmp/<U+FFFD>`: one path for two files, and a
  lookup for either answered with both. Such a name is now escaped byte by byte, as a socket
  name has always been.
- **A file is found by every name it had.** The graph kept the first name of a file and counted
  the others as conflicts, so `path:` did not find a file under the name it was renamed to.
  Now all are kept, for every source, also those of hard links. The text shows the first
  and the last, as in `File /etc/passwd+ (also /etc/passwd)`. A `path:` selector and an
  evaluation label can match more files than before.
- **What renamed a file is shown,** for auditd and CADETS. A rename gives the new edge kind
  `Rename`, from the process to the file, so `why` and `ancestors` of a file include what
  renamed it. In auditd logs a rename was counted as damage and made answers say
  `complete: false`. Three real logs held 150: each has its edge, and each file is
  found by both names, where nine were before.
- **A second name of a file is no longer an attribute conflict.** Nearly every conflict counted
  in real logs was one. `aetia inspect` has a `file names:` line instead.
- **GraphML has every name of a file and every program of a process.** It had the first of
  each. The new node keys `names` and `programs` hold the lists of the query JSON, as JSON
  text. The other keys did not change.
- **Three documents changed.** The query JSON is version 9: every node has `names`. The
  inspect JSON is version 10: it has `file_names`. The GraphML export is version 6.
- **An auditd file is found by its full path.** A program often names a file relative to
  its working directory, or to a directory it has open, and the graph kept that name. So
  `path:/home/op/w/count` found nothing and `path:count` did. The name is now completed where
  the log says what it starts from: 2,167 of 2,180 such files in three real logs. The rest
  keep the short name. No edge changes.
- **A `path:` selector or an evaluation label that uses such a short name must change to the
  full path.** The short name no longer matches a file whose name was completed.
- **Two files are no longer one because they have the same relative name.** That happened
  only where the log gives no inode, since the name is then all that identifies a file.
- **An auditd file is no longer one with an earlier file that had its inode.** Linux gives
  the inode of a deleted file to a new one, and Aetia took both for one file: an answer gave
  the first one's name for the second, and linked a program that wrote the one to a program
  that read the other. A file the log shows being made is now a new node. Five real logs
  held 251 such files and 13 such links. All the links are gone, and 85 of the 96 files that
  `path:` did not find are found.
- **What deleted a file is shown for auditd.** A deletion gives a `Delete` edge from the
  process to the file, and so does a rename that replaces one. `descendants` and `impact` of a
  process list what it deleted. `why` and `ancestors` of a deleted file include what deleted
  it, unless `--at` names an earlier time. The audit rules must record these calls and renames: the
  runbook in `docs/design.md` has a new line for it. Three real logs held 143 such files.
- **A Windows path is found in any case.** Windows logs one file as both
  `C:\Windows\System32\cmd.exe` and `C:\Windows\system32\cmd.exe`, and `path:` found only
  the spelling read first. It can match more files than before, one on each machine that has
  it. Other paths are still matched as they stand.
- **A label file that lists one Windows path in two cases is refused,** as one that lists a
  selector twice is.
- **A Sysmon input that gives nothing is refused.** A log of another program, such as
  Security, and a log damaged throughout both gave an empty graph and exit code 0, which also
  replaced a good snapshot of that name. Both now exit with 1 and write nothing. An empty
  log still builds, and so does one that holds only event types Aetia does not read.
- **An event of another program is no longer taken for a Sysmon one.** Programs number
  their events independently, so another's event 1, 3 or 11 was counted as a damaged Sysmon
  record, and `--strict` refused a sound log that several programs write to.
- **A DARPA build that cannot read its input the second time is refused.** The build reads each
  file twice. When the second read failed, as on a full memory or a file that changed, the
  rest of that file was missing from the graph, and the report said `read: complete` with
  exit code 0. It now exits with 1, names the file and keeps the old snapshot.
- The adapter versions are `auditd-0.3` and `sysmon-0.4`. Of the seven document versions, four
  moved: the snapshot format to 12, the query JSON to 9, the inspect JSON to 10 and the GraphML
  export to 6. The bench results (3), the evaluation report (4) and the label file (3) did not.

## 0.9.1 — 2026-12-29

**Upgrade if you read logs that several machines send to, or any Sysmon log.** 0.9.0 and
earlier went wrong on them, mostly without an error:

- **An auditd log with `node=` lines, and a Sysmon log that other machines forward to, gave
  an empty graph** and exit 0. Both are read now, and were tested on real logs of four
  Linux and three Windows machines.
- **A Sysmon answer named the wrong sender for what came in by UDP:** the receiver itself, or
  a group address. Build such a snapshot again.

Every other 0.9.0 snapshot opens and answers as it did, apart from the program names below.

This release has changes that break a consumer, though only the last number moves. What to
act on:

- **Two documents changed.** In the query JSON, version 8, every node has `programs`. In the
  evaluation report, version 4, four lists hold objects where they held strings.
- **A label file must say `"schema_version": 3`.** An older one is refused.
- **`--strict` refuses an auditd log with any line that is not a record,** and
  `--source auditd` refuses a file that is not an audit log. Both exit 1.
- **The directory of a snapshot must be writable,** and it holds the old and the new
  snapshot until a build ends.
- **The `retained:` line of an auditd build report** reads `closed serials: N in R ranges`.
- **A library caller** passes a time to `describe_node` and the query kind to
  `render_dot_subgraph`. `AuditdCounts` has a new field, `closed_ranges`. The label and
  report types hold a host, and `LoadError` and `SelectorError` have new variants.

### Schema versions

| Schema | 0.9.0 | 0.9.1 | |
|---|---|---|---|
| Snapshot format | 11 | 11 | unchanged |
| Query JSON | 7 | 8 | `programs` |
| Inspect JSON | 9 | 9 | unchanged |
| Bench results JSON | 3 | 3 | unchanged |
| Eval report JSON | 3 | 4 | `host`, and objects in four lists |
| Label file | 2 | 3 | `host` |
| GraphML export | 5 | 5 | unchanged |

The adapter versions are `auditd-0.2` and `sysmon-0.3`.

### Known

An auditd file first opened by a relative name is found only by that name, and a Sysmon file
only by the spelling the log used first. Sysmon does not name the program of many
connections, and those are linked to nothing else. In a log of several machines the record
numbers repeat, so a `source_offset` needs the host beside it. The two logs of several
machines were made for the test, on virtual machines, and hold no attack. In CADETS a unix
socket connection made with `connect` and `accept` is still not linked, so an answer stops
there and says so. The retrieval figures are 7 of 7 labelled entities in one E3 scenario of
four, and 13 of 13 in both E5 scenarios, over 24 of the 122 E5 files.
[Limitations](docs/limitations.md) has the rest.

### What changed

- **Rebuilding a snapshot no longer kills a query that is reading it.** On Linux,
  `aetia build` onto an existing snapshot emptied the file under any query that had it
  open, and the query died with a bus error and no message. On Windows the build failed
  instead, with OS error 1224. The new snapshot is now written beside the old one and
  takes its name when it is complete, so the query finishes on the snapshot it opened,
  and a build that fails leaves the old one whole.
- **The directory of the output must be writable,** not only the file, and it holds both
  snapshots until the build ends. A build killed while writing leaves a file named
  `.aetia-<process id>-<n>.tmp`.
- **Damaged input is tested on Linux.** All three adapters, stdin, `--follow` and
  snapshots are run over randomly damaged files with every test run, and a longer run can be
  started by hand. 102,000 cases found no crash in a reader.
- **An auditd log that names its machines is read.** With `name_format` set, auditd starts
  each line with `node=NAME`, and every such line was unparseable: the build gave an empty
  graph and exited 0. The name is now each node's host, for `--host`, `inspect` and every
  output format. Machines that send to one log are kept apart, though their process ids,
  inodes, user ids and event serials repeat and their lines alternate. A log without names
  gives the same graph as before. The adapter version is `auditd-0.2`.
- **A file that is not an audit log is refused by `--source auditd`.** The build wrote an
  empty graph, over a sound snapshot if there was one, and exited 0, with `--strict` too. It
  now exits 1 and writes nothing. An audit log relayed by syslog, with a header before each
  line, is such a file, and [Using Aetia](docs/usage.md) shows how to remove the header. An
  empty log still gives an empty graph.
- **`--strict` refuses an auditd log with any line that is not a record,** as it already did
  for a damaged CADETS or Sysmon record. Such a build used to succeed.
- **Following an auditd log takes less memory.** `--follow` and stdin kept the serial of
  every finished event, about 51 MiB for a million. They are now kept as unbroken ranges, of
  which each of two real logs forms one. Four million events that add nothing to the graph
  take 6 MiB where they took 210. Every count is still exact, and snapshots do not change.
  The build report prints `closed serials: N in R ranges`, so a script that reads that line
  must change, and `AuditdCounts` has a new field, `closed_ranges`.
- **An evaluation label can name its host.** An anchor or an entity takes `"host": "NAME"`
  and is then looked for on that machine alone, as with `--host`. One selector on two hosts
  is two labels. A host the snapshot does not have leaves the scenario unevaluated, and
  `aetia eval` exits 1.
- **The E5 labels name hosts.** The first attack is answered in 8 nodes where it took
  267,569, with the same 4 of 4. `/etc/passwd` is a label for each host that lost it, so
  the two attacks are 13 of 13 where they were 12 of 12.
- **The label file version goes from 2 to 3, and an older file is refused.** Changing its
  `schema_version` is enough: a file that names no host is scored as before.
- **The evaluation report version goes from 3 to 4.** Each anchor has a `host`, and
  `present_unresolved_selectors`, `malformed`, `misses` and `false_presences` hold objects
  with `selector` and `host` where they held strings. `host` is `null` where the label file
  names none. A library caller finds the same in `Anchor`, `Entity`, `AnchorRecord` and
  `Counts`, and `LoadError` and `SelectorError` have new variants.
- **A process that ran several programs is no longer shown as the first alone.** One that
  started `sh -c atrun` and became `atrun` reads `sh -c atrun, then /usr/libexec/atrun`, in
  text and in DOT. With more than two, the line gives the first, a count and the last. An
  answer that looks back from a time names no program started after it. On E3 this is 1,779
  processes. Snapshots do not change and need no rebuild.
- **The query JSON version goes from 7 to 8.** Each node has `programs`, a list of the `path`
  and `ts` of every program the process started. It is empty for any other kind of node.
  `cmdline` and `exe_path` are still the first program's. GraphML does not change. In the
  library, `describe_node` takes the time to stop at, and `render_dot_subgraph` the query kind.
- **A Sysmon log that other machines forward to is read.** Windows Event Forwarding stores
  every value as text, and the event number had to be a number. Every record was counted
  as malformed, the graph was empty, and the build exited 0. One record's `source_offset`
  is the number its own machine gave it, so in such a log it needs the host beside it.
- **The sender of what came in by UDP is right in a Sysmon graph.** It was given as the
  receiver itself or as a group address such as `224.0.0.252`. Incoming TCP was right.
  The adapter version is `sysmon-0.3`.
- **Both adapters were tested on real logs of several machines.** Four Linux machines sent
  to one auditd log of 590,011 lines, and three Windows machines forwarded 3,911 Sysmon
  events to one. In each, the answers for a machine are those its own log gives.
  [Limitations](docs/limitations.md) has what the logs showed that is not solved.

## 0.9.0 — 2026-12-28

**Upgrade if you read Sysmon logs, and distrust what 0.8.0 and earlier said of them** in
two cases. Unrelated activity was joined, so an answer could give a false explanation:

- **A log forwarded from several machines.** A file, an account and a peer address were one
  node for all of them.
- **A process Sysmon could not identify.** It writes an all-zero GUID for one, most often a
  parent, and all of them were one process. On the one real file read, two parents were
  merged and each was given what the other had started.

**Every snapshot must be built again from its log,** whichever adapter made it. One from
0.8.0 or earlier is refused.

What else a consumer must act on:

- **Three documents have new fields.** Query JSON has `query.host`, the `--host` given or
  `null`, and `host` on every node, `null` where the log does not say. Inspect JSON has
  `hosts`, a list of `name` and `nodes`, and `nodes_without_host`. GraphML has the node key
  `host` and the graph key `host_filter`.
- **Sysmon entity ids change once,** except those of processes with a GUID and of the
  files, users and endpoints of a record with no usable `Computer`. The adapter version
  is `sysmon-0.2`.
- **A Sysmon answer that was `complete: true` can now be `complete: false`.** It stops at a
  process Sysmon could not identify, with the reason `a process whose GUID the log does not
  give`. A script that uses `--fail-on-truncated` sees exit 3.
- **A library caller** passes a host, or `None`, to `resolve`, `run_closure_query` and
  `run_path_query`. `NodeAttrs` has a new field, `host`, and `AttrField` and
  `ResolveError` have new variants. `InputRecord::name` and
  `AttrConflictSample::discarded` are `Arc<str>` where they were `String`.

What is read from CADETS and auditd logs does not change. E3 gives the same nodes, edges
and evaluation in a snapshot 1.2% larger, and so do the 24 E5 files, 0.7% larger.

### Schema versions

| Schema | 0.8.0 | 0.9.0 | |
|---|---|---|---|
| Snapshot format | 10 | 11 | hosts |
| Query JSON | 6 | 7 | `host` |
| Inspect JSON | 8 | 9 | `hosts`, `nodes_without_host` |
| Bench results JSON | 3 | 3 | unchanged |
| Eval report JSON | 3 | 3 | unchanged |
| Label file | 2 | 2 | unchanged |
| GraphML export | 4 | 5 | `host`, `host_filter` |

### Known

No real Sysmon log forwarded from several machines was available, so that they are kept
apart was tested on built records. A machine renamed partway through a log counts as two,
and auditd nodes have no host. What 0.8.0 left open in CADETS is still open: a unix socket
connection made with `connect` and `accept` is not linked, so an answer stops there and
says so. The 24 E5 files, 240,000,000 records, peaked at 10,302 MiB. The retrieval figures
are 7 of 7 labelled entities in one E3 scenario of four, and 12 of 12 in both E5 scenarios,
over 24 of the 122 E5 files. [Limitations](docs/limitations.md) has the rest.

### What changed

- **An answer says which host each node is on.** A CADETS E5 trace holds three machines, and
  `path:/etc/passwd` gave three answers without saying which was which. Every format says
  it now. Text does so only when the snapshot holds two or more, so an answer from a trace
  of one machine prints as before.
- **`--host <name>`** on `why`, `ancestors`, `descendants`, `impact` and `path` keeps the
  matches on one host. A name the snapshot does not have exits 2 and lists the ones it
  does.
- **`aetia inspect` lists the hosts** with the number of nodes on each.
- **A Sysmon file, account or peer address belongs to the machine that recorded it,** and a
  process with an all-zero GUID is a node of its own.
- **The build report and `inspect` say what `severed nodes` counts.** Both said drops only,
  and it also counts entities with a side the log never gives.
- **A small crafted snapshot can no longer take a lot of memory to open.** Many inputs, or
  many sampled conflicts, could name one long string, and it was copied for each. A 200 KB
  file took 578 MiB and now takes 6 MiB. Every sound snapshot opens with the same content.
- **The quick start works from a fresh clone.** It named a folder the benchmark does not
  write to.

## 0.8.0 — 2026-12-28

**Upgrade if you read CADETS data, and rebuild its snapshots.** 0.7.0 and earlier can
say `complete: true` when an answer stops at a unix socket whose other side the log
does not name. The fault is in the graph, so an older snapshot opened here still
gives the older answer.

Three things a consumer must act on:

- **An answer that was `complete: true` can now be `complete: false`.** The reason it
  gives is `a unix socket whose other side the log does not name`. A script that uses
  `--fail-on-truncated` sees exit 3. On E3 the worked example, `why path:/tmp/vUgefal`,
  is one of these: it said complete with 1,116 roots, and now has 316 roots and 4,230
  severed.
- **An answer that passes through a logger is larger.** What a process sent over a unix
  socket is now followed to whoever received it, and every numbered message measured
  went to `syslogd`. The same example goes from 7,296 nodes to 21,327. A typical answer
  hardly changes: over 150 files, processes and addresses spread over E3, linking the
  messages moved the median `why` from 1,163 nodes to 1,165.
- **A library caller that implements `Source` must add a method, `severed`.** It names
  the sides a log leaves out, and an adapter with none returns an empty iterator. A
  caller that feeds a `GraphBuilder` itself has to pass each item to `note_severed`
  after the last event, as `aetia build` does.

Snapshots from auditd and Sysmon logs do not change. No document version moves, so
0.7.0 and 0.8.0 open each other's snapshots.

### Schema versions

| Schema | 0.7.0 | 0.8.0 | |
|---|---|---|---|
| Snapshot format | 10 | 10 | unchanged |
| Query JSON | 6 | 6 | unchanged |
| Inspect JSON | 8 | 8 | unchanged |
| Bench results JSON | 3 | 3 | unchanged |
| Eval report JSON | 3 | 3 | unchanged |
| Label file | 2 | 2 | unchanged |
| GraphML export | 4 | 4 | unchanged |

### Known

A connection made with `connect` and `accept` is how most programs use a unix socket,
and CADETS does not say which two sockets it joined, so an answer still stops there
and says so. What passes through `syslogd` is mostly unrelated to the question, and
`--max-depth` is the way to bound it. A large trace needs a large memory: the 24 E5
files, 240,000,000 records, peaked at 10,108 MiB. The retrieval figures are 7 of 7
labelled entities in one E3 scenario of four, and 12 of 12 in both E5 scenarios, over
24 of the 122 E5 files. [Limitations](docs/limitations.md) has the rest.

### What changed

- **An answer no longer says it is complete when it stops at a unix socket.** CADETS
  records each side of a connection as a file of its own, and what is read from one
  was written to the other. Such a socket could be reported as a root, or explained by
  what its own reader had written to it. It is now a severed frontier.
- **What one process sends another over a unix socket is followed, where CADETS says
  who received it.** The kernel numbers a message and puts the number on both the send
  and the receive, and the call that makes a pair of sockets names both. Sends and
  receives on a unix socket are now edges, and a send leads to the socket its receiver
  reads from. On E3, 39,172 events that were unsupported are edges.
- **No link is a guess.** A number has to be sent once, received once and not before
  it was sent, on one host, by two processes the trace defines. Across all 24 E5 files
  read, no number was used twice in 744,872.
- **A socket that is read from is two nodes, or three.** What goes in leads to a second
  one, and what came from no known sender is read from a third if a known one sent
  something too. The identities of those are not in the log. E3 goes from 503,726 nodes
  to 511,350.
- **`path` says `outbound edges missing from this graph`** where it said `dropped at
  ingest`, since these were never in the log.
- **Both evaluations find the same labels,** E3 over 21,332 nodes in place of 7,301.

## 0.7.0 — 2026-12-28

**Upgrade if you read CDM20.** 0.6.0 had been tried on made-up CDM20 only, and on
the real thing it treats files on different hosts as one, loses unnamed pipes and
socket pairs, and leaves most files without a name. Rebuild any snapshot it made
from CDM20.

**Upgrade if you build from input you did not make.** A small compressed CDM file
or a crafted `.evtx` can take gigabytes of memory in 0.6.0. Both are bounded here.

Three things a consumer must act on:

- **Answers over CADETS data name their processes.** Text that read
  `Process 1141 (unknown)` now reads `Process 1141 nginx`, and the JSON, DOT and
  GraphML carry the program and command line. A CDM18 snapshot has to be rebuilt to
  show them. Nothing else in the E3 graph moved except 81 files that gained a name.
- **An input that expands too far is refused.** A CDM file past the limit fails the
  build, and an `.evtx` record past it is counted malformed. The 27 E3 and E5 files
  read so far are all accepted.
- **A command whose reader has gone exits with its own code,** not 101. One that
  cannot write its output for any other reason exits 1.

No document version moves. A snapshot 0.6.0 wrote opens here, and one written here
opens in 0.6.0.

### Schema versions

| Schema | 0.6.0 | 0.7.0 | |
|---|---|---|---|
| Snapshot format | 10 | 10 | unchanged |
| Query JSON | 6 | 6 | unchanged |
| Inspect JSON | 8 | 8 | unchanged |
| Bench results JSON | 3 | 3 | unchanged |
| Eval report JSON | 3 | 3 | unchanged |
| Label file | 2 | 2 | unchanged |
| GraphML export | 4 | 4 | unchanged |

For library callers, opening a CADETS input now sets the allocation limit of
`apache-avro` to 64 MB for the whole process, unless the program set or used it
first.

### Known

A small file can still need many times its size in memory: about 140 times for a
compressed CDM file and 30 for an `.evtx`, where 0.6.0 had no such bound. A query
without `--verify` still answers from a flipped byte that holds a legal value. On
CADETS, a unix socket that the trace records as a file has no link between its two
sides, and an answer does not show which host a node is from. The retrieval figures
are 7 of 7 labelled entities in one E3 scenario of four, and 12 of 12 in both E5
scenarios, over 24 of the 122 E5 files. [Limitations](docs/limitations.md) has the
rest.

### What changed

- **Real CDM20 data has been read,** the first file of DARPA E5 CADETS, 10,000,000
  records with none malformed. It showed three faults that no fixture had, all
  fixed. [The E5 run](docs/e5-run.md) has the figures.
  - Files on different hosts that share a UUID were one file, so a write on one
    machine could explain a read on another. They are now separate files.
  - Unnamed pipes and socket pairs were missing from the graph, because events name
    their ends and the reader did not know them. They now join the process that
    writes to the one that reads. Sends and receives on them are edges too.
  - Most files had no name, because the path is on the event that opens a file.
    `path:` now finds them. On E3 this names 81 more files and changes no other.
- **A CADETS process now shows what it ran.** Every one was `(unknown)`, on E3 and
  on E5, because the command line is on the event that runs a program. An answer now
  reads `Process 1141 nginx` or `Process 13473 cleanup -z -t unix -u`. On E3 this
  names 73,942 of 74,131 processes. One that ran several programs shows the first,
  and `attribute conflicts` counts the others. Rebuild a snapshot to get them.
- **Both CADETS attacks in E5 are evaluated,** over 240,000,000 records from 24 of its
  122 files: 12 of 12 labelled entities in 2 of 2 scenarios. The labels are in
  `eval/cadets-e5.json`.
- **`aetia why … | head` no longer crashes.** Any command whose output was closed
  before the end stopped with a Rust panic and exit code 101. It now stops quietly
  with the code it would have had. Output that cannot be written for another reason,
  such as a full disk, exits 1 and says why.
- **Creating an unnamed pipe or a socket pair on CDM20 no longer makes an answer
  incomplete,** as it already did not on CDM18.
- **A crafted `.evtx` can no longer fill memory.** A template can write one value
  out many times, and a 1.4 MB file built that way took 3.9 GB and wrote a 983 MB
  snapshot. The text of a file's events may now not pass eight times the size of
  the file. No value Windows writes grows that much, so a genuine log cannot
  reach it. A record that would pass it is counted malformed, the rest are read,
  and `--strict` refuses the file. The one above now peaks at 77 MB. 0.6.0 listed
  this as known and put it at a thousandfold; the worst case was nearer three.
- **A small compressed CDM file can no longer fill memory.** A 302 KB file took
  1 GB, and a 4.7 MB one took 2.2 GB. The records of a file may now not hold more
  than 16 times its size, and one compressed block may expand to 64 MB where the
  decoder allowed 512. A file past the first limit fails the build. Those two now
  stop at 59 and 149 MB. The three E3 files build the same snapshot as before,
  byte for byte, and one of them recompressed in large blocks builds the same
  graph as the original.
- **A long command line no longer makes a CDM build slow.** It was copied into
  every event of its process, so a 5.3 MB file with one 4 MB command line and
  8,000 events took 5.3 s. It takes 0.06 s, and the snapshot is the same.
- **Dropped events use less memory.** A drop naming an entity the graph did not
  have yet was held until the end with its own copy of the reason. They are now
  held once per entity. Two million of them, naming the same two, took 521 MB
  and take 2 MB, and the report is the same.
- **A Sysmon build says why a record was malformed.** It printed the count alone.
  It now names each cause and the first record it applied to, as a CADETS build
  already does, for up to ten causes.
- **The Sysmon reader is tested over whole files.** `aetia-fixtures` can write an
  `.evtx` with templates, several chunks and the value types Sysmon declares. The
  committed tests had covered an empty file and a damaged one.

## 0.6.0 — 2026-12-27

**Upgrade if you build from input or open snapshots you did not make.** In 0.5.0
a CDM file of 187 bytes can crash a build, one of 223 bytes can make it reserve
28 GB, and a crafted snapshot can pass `--verify` while its edges cite records
that belong to others. Those are fixed here.

Two things a consumer must act on. **The text output of a deep answer changes
shape**: past 40 levels the indentation stops and lines carry a step number. Text
is not versioned, so a script that reads it whole will notice. **A CDM file that
nests values more than about six deep is now read only up to that record**, and
the report says the read was cut short.

No document version moves. A snapshot 0.5.0 wrote opens here and one written here
opens in 0.5.0. Built from the same E3 file by both, the two differ only in the
adapter version they record and the checksums over it.

An existing snapshot keeps what it was built with. One built from a Sysmon log
with an absurd `UtcTime` year, or a CDM file with a cut-off string, has to be
rebuilt to lose the wrong value.

### Schema versions

| Schema | 0.5.0 | 0.6.0 | |
|---|---|---|---|
| Snapshot format | 10 | 10 | unchanged |
| Query JSON | 6 | 6 | unchanged |
| Inspect JSON | 8 | 8 | unchanged |
| Bench results JSON | 3 | 3 | unchanged |
| Eval report JSON | 3 | 3 | unchanged |
| Label file | 2 | 2 | unchanged |
| GraphML export | 4 | 4 | unchanged |

For library callers, `aetia-cadets` takes and returns `apache-avro` types, so a
crate that uses both has to move to `apache-avro` 0.23.

### Known

A small file can still need a lot of memory: a compressed CDM block or an `.evtx`
template can expand about a thousandfold. The cost is proportional to the file.
What 0.5.0 listed is unchanged: a query without `--verify` still answers from a
flipped byte that holds a legal value, CDM20 has been read from fixtures only,
and the retrieval figure is 7 of 7 labelled entities in one scenario of four.
[Limitations](docs/limitations.md) has the rest.

### What changed

- **A long causal chain no longer crashes the text output.** The tree was drawn
  by recursing once per step, so `why` on a sound snapshot of a 4,000-step chain
  overflowed the stack and killed the process. `text` is the default format. The
  other three formats were never affected.
- **Text indentation stops at 40 levels.** Past that a line carries its step
  number, `[21]`, and the answer ends with a note saying how to read it.
  Indentation that never stopped made the output grow with the square of the
  depth: a `path` over 16,000 steps printed 769 MB, and now prints 5 MB. The E3
  `why path:/tmp/vUgefal` tree is 459 levels deep; it goes from 16.8 MB to
  8.2 MB, with the same lines in the same order. An answer that stays within 40
  levels is unchanged.
- **A crafted snapshot can no longer make an edge cite records that belong to
  other edges.** Two runs in the offset index could overlap while each was in
  range, and with the checksums recomputed `--verify` passed the file. A 1.2 MB
  snapshot built that way was answered with 579 MB, exit 0, `verified: true`. It
  is now refused as corrupt. The check is linear in the edges and runs once, on
  the first read of an edge's evidence: about 5 ms on the E3 snapshot. `open`
  and `inspect` do not pay it.
- **A walk stops at the first corrupt read.** It used to go on to the end and
  refuse there, which overlapping adjacency ranges could make cost nodes times
  edges.
- **Labelling nodes no longer costs nodes times labels.** The text, DOT and
  GraphML renderers searched a list for every node drawn. An `impact` with
  128,000 results rendered as text in 1.9 s, and now takes 0.12 s.
- **A crafted CDM container can no longer crash a build or make it allocate
  gigabytes.** A 187-byte file whose schema contains itself overflowed the stack,
  as did 10 KB of nested records. A 223-byte file claiming 2^29 array items
  reserved 28 GB, and a fixed-width type of 2^40 bytes aborted the process. Each
  is now an ordinary error. `apache-avro` moves from 0.17 to 0.23 for its limits
  on depth and allocation, and the adapter refuses at open a schema that would
  make every input byte expensive. The three E3 CADETS files, 13.9 million
  records, build the same snapshots byte for byte in the same time.
- **A CDM string cut off by the end of its block is an error.** It was read as a
  null, so the record passed for a sound one with a field missing.
- **CDM values nested more than about six deep stop the read**, and the report
  says so. There was no limit before. `docs/limitations.md` has the detail.
- **A Sysmon `UtcTime` with an absurd year no longer becomes a real date.** The
  year 252527349277667565 overflowed and came out as 2019-04-16 in a release
  build, and panicked in a debug one. Such a time is now unusable, so
  `SystemTime` stands in and the report counts it, as for any other bad time.

## 0.5.0 — 2026-12-27

Four things a consumer must act on. **Three document versions moved**: the query
JSON 4 to 6, the inspect JSON 6 to 8 and the GraphML export 1 to 4. Each move
adds keys; none that 0.4.0 wrote was removed or renamed. The snapshot format did
not move, so a snapshot 0.4.0 wrote opens here. **`--strict` refuses more**: a
build that needed a fallback assumption, and several Sysmon `.evtx` inputs in one
build. **A corrupt snapshot is refused** where it used to panic a query or
shorten its answer, and `eval` will not score one at all.

**The fourth is quieter: the same CADETS input can give a different answer.** A
created pipe no longer marks its endpoints severed on CDM18, the three
descriptor-moving events now do on CDM20, and a path of `<unknown>` is read as no
path. All three are decided when a snapshot is built, so an existing snapshot
opens and keeps its old answers until it is rebuilt from its inputs.

The text output of every query gained a `verified:` line, and a complete `path`
answer a clause saying what its proof does not cover. Neither is versioned, so a
script that compares text whole will notice.

What the release adds is mostly the ability to tell when not to trust an answer.
Every query and `inspect` says whether the snapshot's checksums were checked, and
`--verify` checks them. A build report says how many drops named nothing, why a
record was malformed, and whether a `--limit` cut a group. A GraphML export says
which attribute it had to alter.

### Schema versions

| Schema | 0.4.0 | 0.5.0 | |
|---|---|---|---|
| Snapshot format | 10 | 10 | unchanged |
| Query JSON | 4 | **6** | 5: `provenance.drops_naming_nothing` and `nodes[].gid`; 6: `provenance.verified` |
| Inspect JSON | 6 | **8** | 7: `severance.drops_naming_nothing`; 8: `verified` |
| Bench results JSON | 3 | 3 | unchanged |
| Eval report JSON | 3 | 3 | unchanged |
| Label file | 2 | 2 | unchanged |
| GraphML export | 1 | **4** | 2 and 3: `unrepresentable_keys`; 4: `verified` |

For library callers, `SnapshotError` gained `Inconsistent`, so an exhaustive
match on it no longer compiles, and `aetia_cli::run_closure_query` and
`run_path_query` take a `verify` argument.

### Known

A query without `--verify` still answers from a flipped byte that holds a legal
value; its answer says `verified: no`. CDM20 has still been read from fixtures
only, and the retrieval figure is still 7 of 7 labelled entities in one scenario
of four. [Limitations](docs/limitations.md) has the rest.

### What changed, newest first

**A corrupt snapshot could panic a query, or shorten its answer in silence.**
`open` hashes no section body, by design, and three things a query then trusted
were never checked: that a node or edge kind is a known one, that an edge's
endpoints exist, and that an adjacency entry belongs to the node it is filed
under. The first two panicked. Elsewhere an accessor dropped the bad entry and
the answer came out short without saying so.

Of 38,261 single-byte flips across a CADETS snapshot, 260 panicked one of four
queries. None does now. Each value is checked as it is followed, and a query or
`eval` that meets an impossible one exits 1 with `the snapshot is corrupt`
rather than printing an answer. Opening stays O(1); traversal of a 104,110-edge
closure costs about 18% more, and sound snapshots answer byte for byte as
before.

A flip that yields a different but legal value is still answered from by
default, as `limitations.md` records with its count. Only `--verify` finds
those.

Library callers: `Graph::check_reads` reports whether an accessor dropped
anything, and `Graph::try_node` is the checked form of `node`. `SnapshotError`
gained `Inconsistent`. No document version moves and neither does the snapshot
format.

`inspect` did not say whether it had checked anything. `--verify` checksums
every section and the plain form is O(1) by design; what the output did not say
is which of the two produced it. The flag added one text line, so its absence
was the only signal, and the JSON document had no key at all — `--format json`
and `--verify --format json` were byte-identical, leaving a machine consumer
unable to tell a checked read from an unchecked one in either direction.

Measured on a 267,824-byte CADETS snapshot: 40 of 41 single-byte flips were read
with exit 0, and one changed a reported fact (`node 103` became `node 152` in
the attribute-conflict sample) with nothing saying the snapshot was unchecked.
All 41 fail under `--verify`.

Both documents now state it either way. The JSON gained `verified`, moving
`inspect`’s `schema_version` 7 to 8. `false` means nothing was checked, never
that a check failed: a failed check exits non-zero and prints no document.

**`why`, `ancestors`, `descendants`, `impact` and `path` take `--verify`.** It
checksums every section before answering and exits 1 with no answer if one
fails. It is opt-in, because it reads the whole snapshot where a query reads
only what it follows: about 45 ms more per query on the E3 snapshot.

Every answer now says whether that was done, with or without the flag, in all
four formats. Two versions move: the query JSON's `schema_version` 5 to 6, for
`provenance.verified`, and the GraphML `export_schema_version` 3 to 4, for a
`verified` graph key. Text gained a `verified:` line after the completeness
statement and DOT a comment. The snapshot format does not move, so no snapshot
needs rebuilding. `Graph::verified` is the same fact for library callers.

**`eval` checks every section before it scores, with no flag.** Flipping each
section byte of a 4,608-byte fixture snapshot in turn, 1,126 were scored and 49
of those changed the aggregate while still exiting 0. All are now refused with
exit 1 and no document. It already read the whole file to fingerprint it. The
evaluation document does not change and stays at `schema_version` 3.

The test-only gate that parses the committed GraphML documents now checks the
key declarations against the model, not only the data against the declarations.
It read each document against what that document declared, so a key declaring
`string` where the model holds a number passed, every number being also a
string. The check needed both machine-readable documents to carry the same typed
attributes, which they did not while `gid` was declared in GraphML and absent
from the JSON; that closed at query `schema_version` 5, so one answer is now
rendered both ways and every shared field compared.

The graph is built in the test rather than taken from a fixture, because the
committed fixtures leave `gid`, `local_addr`, `local_port`, `ppid`, `uid` and
`username` null in every document and a null witnesses no type. The test asserts
each typed attribute was witnessed with a real value, so it cannot quietly check
less than it claims. Measured first: the declarations and the model agree today,
on the fixtures and on a real E3 answer — a regression guard, not a repair.
Declaring `gid` a `string` fails it.

Still a renderer property the goldens pin rather than something the gate
verifies: the width rule, that a `u32` attribute takes `long` and not `int`. No
fixture carries a value above 2^31-1, which is the only value that would
distinguish them.

`aetia path` claimed more than it could show. On a complete answer it printed
`complete: true   no expanded node had outbound edges dropped at ingest, so this
absence is proven`, and the premise was true while the conclusion was unearned: a
severance mark exists only where a drop **named** the entity it severed, so a
drop that named nothing marks no node and satisfies the premise by the adapter’s
silence.

Measured on 20,000 real CADETS records, where the build reported `drops naming
nothing: 9423` of 9,549 unsupported events and the line above still read
"proven". The complete arm now ends `; a drop that named nothing marks no node
and is not counted here`, as its own clause because the consequence differs by
query ("this absence is proven", "no shorter route is hidden") and no appended
phrase parses after both. The incomplete arms are untouched: a claim of proof can
be overstated, a claim of doubt cannot. Text, dot and GraphML share the sentence,
so all three moved together.

The query JSON gained `provenance.drops_naming_nothing`, always `null`, which
says "not stored" where a 0 would claim a measurement no snapshot made — the same
key the inspect document carries.

**A `Group` node’s `gid` is in the query JSON**, which `limitations.md` had
deferred to "the next change that moves that version anyway". This is that
change, so the query `schema_version` moves 4 to 5 once for both. gid 0 renders
as `0` and an absent gid as `null`, since 0 is root’s group and a real value. No
fixture carries a `Group` node, so the test that proves it builds its own graph.

`docs/e3-run.md` carried a standing block saying **"No openable E3 snapshot
exists at format 10"**, that the rebuild had not been run, and that nothing in
the document could be re-verified until it was. Four format 10 E3 snapshots are
on disk and open, three of them built days before that note was read.

The rebuild has been run and both halves now re-verify at format 10. Ingest
reports 503,726 nodes and 1,761,817 edges with `read: complete` and 5,104,753
duplicate edges — identical to the format 6 figures the document carries
throughout, which discharges the expectation the note said had never been
checked. Evaluation reports 1 of 4 scenarios, 7 of 7 in §3.1 over 7,301 nodes,
the same anchor under the same two bounds, 0 false presences, exit 0.

Seven further doc sites named a superseded snapshot format as current state,
across three format changes: the `limitations.md` entry that by its own stated
convention replaces itself on each change still said "the format moved 7 to 8";
`usage.md` said the format "is now 9" and that a format 8 snapshot is refused;
two specimen JSON documents in `design.md` showed `"format_version": 9`; and the
advice to rebuild a Sysmon run "at format 9" stood in `design.md`,
`limitations.md` and `sysmon-run.md` alike. All are corrected, and the advice no
longer names a number.

A test now asserts that every `"format_version"` in the `design.md` specimens
equals `FORMAT_VERSION`. It is keyed on the JSON field, not the prose, so
rewording cannot break it and a format bump cannot slip past it. No code that
ships changed.

`aetia inspect` printed `severed nodes` and `unattributable drops` with nothing
to qualify them. Both count only the drops that named what was severed; how many
named nothing is read from the builder before the freeze and is not persisted, so
no snapshot can answer it.

Measured on 20,000 real CADETS records: the build reported 35 severed nodes, 54
unattributable drops and `drops naming nothing: 9423` of 9,549 unsupported
events — the severance figures spoke for 126 drops — while `inspect` on that
same snapshot printed only the 35 and the 54. A reader took the adapter’s
reticence for the input’s completeness.

`inspect` now states under the two figures what they cover, and the JSON carries
`severance.drops_naming_nothing: null`, which says "not stored" where a 0 would
claim a measurement no snapshot made. The inspect `schema_version` moves 6 to 7.
The counter is still not persisted: a field in `IngestReport` would move the
snapshot format and strand every snapshot on disk, which that entry already
weighed and refused.

The GraphML `unrepresentable_keys` record now carries `key=count` pairs rather
than bare names, and the **graph** scope declares it too. Every replacement
happens inside exactly one element, so the per-element counts sum over a
document to `unrepresentable_chars` — an identity a test now asserts.

Asserting it found a gap. With the records on nodes and edges alone, a `why`
whose selector and whose node path each held a `0x01` published
`<data key="d_unrepresentable_chars">2</data>` with one node naming `path` and
nothing naming the other: 1 of 2 accounted for, a document counting a
replacement no element owned. `selector` is the operator’s own text, so the case
is reached by querying a file whose name holds a control character — the case
the replacement exists for.

`export_schema_version` moves 2 to 3 and the three GraphML golden documents move
with it. None of the other six versioned documents moved.

A GraphML export replaces every character XML 1.0 cannot hold with U+FFFD and
counts the replacements. The count said how many and never where, and a reader
could not recover that from the document: U+FFFD is itself legal XML and passes
through unchanged, so a substituted character and one the value already carried
are the same bytes.

A node or edge whose own data was altered now carries `unrepresentable_keys`,
naming those attribute keys, sorted; an element without it was not altered. The
datum is bounded by the keys the scope declares rather than by the graph’s size,
and the document-wide `unrepresentable_chars` is unchanged — this adds a
location, it does not re-count.

Measured on the renderer as it stood, a node whose path held a `0x01` produced
`<data key="d_unrepresentable_chars">1</data>` beside
`<data key="d_path">/tmp/a\u{fffd}b</data>`, with nothing saying the path was
the altered value.

`export_schema_version` moves 1 to 2, and the three GraphML golden documents
move with it. None of the other six versioned documents moved. What remains
irrecoverable is the characters themselves, which is inherent: XML 1.0 cannot
hold them, which is why they were replaced.

A CADETS `predicateObjectPath` of `<unknown>` is the producer saying the object
has no path. It was stored as one. On the committed E3 snapshot
`why "path:<unknown>"` resolved to **21,355 File nodes**, so a selector that
should name one file named 21,355 unrelated ones, and every answer over them
carried an attribute the trace never asserted. It is now read as absence, on the
same ground `is_negative_sentinel` reads `-1` for ports and `userId`: absent is
not a lost value, so nothing is counted for it.

Measured on the first 3,000,000 E3 records: 52,460 events carry the sentinel and
42,996 of those reached a File node and became its path. Before and after,
`path:<unknown>` went from 3,797 matches to none, with nodes, edges, node kinds
and severance identical and `path:/var/log/messages` still resolving to the same
single node.

The same measurement corrected a limitation that had never been measured. It
said a socket whose event names a path loses it; over those 3,000,000 records
every path discarded on a non-`File` target was the sentinel -- 9,464 of them,
not one real path. The clause survives only for CDM20's named socket subtypes,
where no E5 trace has been read, and the adapter was given no behaviour for a
case no trace has shown.

The cost, stated: angle brackets are legal in a FreeBSD path, so a file
genuinely named `<unknown>` reads as unnamed. The comparison is exact, so one
hypothetical file is traded against 21,355 measured false matches. Snapshots
built before this keep the attribute; no schema version moved.

Every CADETS record carrying a `CDMVersion` is now compared against the release
the stream was opened as, not only the first one. The comparison latched, so a
stream that changed release part-way through was not noticed and its later
records were mapped through a branch table those records call the wrong one --
the one failure mode this adapter treats as unacceptable, and the reason a
disagreement voids the read rather than counting as damage.

The field's position is carried between records, so the steady state is a
bounds-checked index and one string comparison instead of a scan of the
envelope's fields. The position is a hint and never the authority: the name is
confirmed before the value is read, and a hint that is wrong or past the end
falls back to the scan.

Measured on 3,000,000 real E3 records read twice -- 6,000,000 comparisons --
against a warm baseline: 20,430-20,579 ms after, 20,544-21,011 ms before, with
nodes, edges, entities and severance all identical. No cost at that scale.

`EVENT_SPLICE`, `EVENT_VMSPLICE` and `EVENT_TEE` now mark both of their
endpoints severed. The three move data between descriptors and this model has no
edge for any of them, so the loss reached the drop breakdown and stopped there.
Measured on a fixture whose process both writes to a named pipe and splices from
it: the build reported `severed nodes: 0` and `why pid:100` reported
`complete: true`, with the transfer missing from the answer. It now reports
`severed nodes: 2 (inbound 2, outbound 2)` and `complete: false`, the frontier
naming `EVENT_SPLICE on Pipe`.

The mark carries no direction. CDM names the second descriptor in
`predicateObject2`, which this adapter does not read, so which side
`predicateObject` is cannot be known here and is not guessed; both ends are
marked `Severed::Both`, which the model documents as what an adapter reports
when it cannot derive a direction. The cost is over-attribution, which can make
an answer look less complete than it is and never the reverse.

Still not a mapping: no edge is emitted, nothing says what moved or which way,
and all three remain in the unsupported breakdown. All three are CDM20-only
event types, so no CDM18-sourced figure moves and no committed snapshot or
golden file changes. No schema version moved.

A CADETS build report now says why a record was malformed, not only how many
were. `malformed` carried three causes in one number -- a decode error, a CDM20
record whose `RecordType` contradicts its own union index, and an envelope that
resolves to no datum branch -- and pass one printed none of them, while pass two
had returned each as a `SourceError::Malformed` carrying its reason all along.
The count is broken out by cause beneath the pass-one line, and a strict refusal
carries the same text rather than `strict: malformed = 1 while indexing the
input`.

Measured on a two-record CDM20 fixture: the refusal went from `strict:
malformed = 1 while indexing the input` to that line plus `1 x RecordType
"RECORD_EVENT" contradicts union index 9, which is "NetFlowObject"`.

The breakdown is per cause and not per record, so two contradictions of one
shape report `2 x` a single reason and no ordinals. Per-record ordinals would be
a structure that grows with the input; the reason map is bounded by fixed
tables. No schema version moved, and the line is absent from a clean trace.

The test-only gate that parses every committed GraphML document now checks a
datum's text against the `attr.type` its key declares, and resolves each graph's
edge endpoints against that graph's own nodes. Both gaps were measured against
the parser as it stood, not argued from reading it: a `long` key holding `x` was
accepted; a graph with a dangling edge endpoint was accepted outright when it
held a `<graph>` nested inside a `<node>`, because the nested graph emptied the
one shared node and edge set and took the enclosing graph's pending edges with
it; and where the endpoint check did run across such a nesting, it named a
legitimate node as the defect instead of the dangling one.

No document and no renderer changed, and no schema version moved. The ten
existing golden files are untouched, which is what shows the committed output
already satisfied the stricter gate.

A build report now counts the drops that named nothing. `severed nodes: 0` and
`unattributable drops: 0` read as "nothing was lost", but a drop whose adapter
reported no attribution cannot move either figure however much the input lost,
and nothing said how many drops were of that kind. A `drops naming nothing:`
line does, beside the counts it qualifies. It is a different failure from
`unattributable drops`, where an attribution WAS given and the graph could not
place it on a node.

The Sysmon adapter reports no attributions at all, so this is every drop it
makes -- but it is not a Sysmon-only shortfall: on 20,000 CADETS records 9,423
of the 9,549 unsupported events named nothing, only 126 carrying an attribution
against 35 severed nodes.

Build report only. `IngestReport` is persisted, so a field there would move the
snapshot format and strand every snapshot on disk; the figure is read from the
builder before the freeze, and `inspect` on an existing snapshot still shows
the bare severance figures.

A bounded auditd build now says whether the cap cut a group. `--limit` counts
framed lines, so it can land inside an audit event; the group open there is
flushed from the lines it got, and an event built from it can be thinner than
the log supports — counted `damaged` beside everything the log really did
truncate. The `CUT SHORT BY LIMIT` line now distinguishes a cap inside a group
from one on a boundary, so that count is comparable with an unbounded run's to
within the single group a cap can cut. On the clean fixture `--limit 3` reports
`damaged: 1` and `--limit 4` reports `damaged: 0` over the same three groups.

It is decided from the input at open, by comparing the serial at the cap with
the serial after it; a read file is resident, so the comparison is exact and no
line past the cap enters the graph. The obvious proxy — whether a group was
still open at the stop — cannot serve: the grouper closes a group only when a
different serial arrives, so the last group of a bounded read is always still
open whether or not it was cut. A followed or streamed read reports neither
case, because looking past the cap would mean blocking for a line that may
never arrive.

`--strict` now refuses a `--source sysmon` build given several `.evtx`
inputs. A Sysmon `source_offset` is the record's own `EventRecordID`, which
restarts at 1 in every file, so across two inputs an offset names no single
record and nothing in the snapshot says which file it came from. Strict
asserts the input is clean, and an offset that resolves to nothing cannot
support the one claim an offset exists to make. Refused before the read, so a
refused build costs nothing and writes no snapshot. A lenient build is
unchanged: the offsets are exact within each file, which is where most reading
happens. This is the seventh strict condition and the only one that is a
property of the command rather than of the input. CADETS is unaffected -- its
reader adds a per-input base, so its offsets run on across files.

An auditd build report now prints `retained: closed serials: N   drop
reasons: M`, the sizes of the two structures that grow for the life of a read
and are never pruned. A file read bounds them by its own length; `--follow`
and a streamed read do not, so these are what an operator watches. Neither is
bounded, and bounding the closed set would make `reopened serials` inexact,
which is the trade that count exists to make visible. `reopened serials` was
never a proxy for the size: a log whose serials never repeat reports zero
reopens while the set grows with every group, and interleaved serials report
more reopens than the set has entries. No behaviour and no schema version
changes; one line is added to the report.

A followed auditd log that is truncated and regrown past the reader's offset
inside one poll now stops the follow as `rotation`, instead of resuming in the
middle of a record. Previously those bytes were appended to whatever partial
line was buffered and the join was yielded as an ordinary line: a record that
was never written, usually counted unparseable but not always. Neither
existing check could see it, because the file is tall again and an in-place
truncation keeps the inode, so the reader now keeps the last 64 bytes it
consumed and re-reads them before trusting any later read. This costs one
positional read per read and needs no file identity, so unlike the
rename-then-create check it works on Windows too.

`--strict` now refuses a build that needed a fallback assumption. An
assumption is a value an adapter GUESSED where one it read should be: auditd
reads a `SYSCALL` with no `arch=` against the x86_64 table, and Sysmon lets a
`SystemTime` stand in for a missing `UtcTime`. Both were already counted in
`assumed_records` and shown on `inspect`'s `fidelity:` line, which stays the
lenient default; what changes is that `--strict`, which asserts the input is
clean, no longer accepts one. The check is on the shared counter rather than
in either adapter's arm, so it covers both and any later one, and it runs
before the snapshot is written, so a refused build leaves no file behind.
Neither assumption fires on the E3 or Sysmon corpora, which report zero.
No schema version moves.

**A created pipe no longer marks its endpoints severed** (CADETS, CDM18). The
model has no edge for `EVENT_CREATE_OBJECT` on a `Pipe`, and for a pipe nothing
is lost with it: the fork edge already links the processes sharing it. The event
is still counted and named in the drop breakdown. On a CDM18 trace that contains
created pipes, `severed nodes` can be lower, and a query that reported
`complete: false` may now report `complete: true`, which also changes what
`--fail-on-truncated` exits with. The cost is that if a created pipe does lose
causality, the answer now looks complete when it is not.

CDM20 input is unchanged: creating an `IpcObject` pipe or socket still marks
both ends. Those are all `Pipe` nodes, and a pathname or abstract socket, or a
named pipe, is reached by name by processes with no fork relationship. The
adapter cannot tell those from an inherited channel, so it over-attributes,
which errs in the safe direction.

No schema version moved and the snapshot format is unchanged, so existing
snapshots still open. Severance is written at build time, so they keep their old
marks until rebuilt from their inputs.

## 0.4.0 — 2026-12-24

Three things a consumer must act on. **The snapshot format moved 9 to 10** for
the `UnixSocket` node kind and the `ConnectUnix` edge kind, so a snapshot a
0.3.0 build wrote is refused by this one, under the strict `!=` check that has
no migration path by design — those snapshots are rebuilt from their inputs,
not converted. **`aetia_cadets::variant` now takes a `CdmVersion`**, because a
record union index means different things in CDM18 and CDM20 and the function
can no longer guess which it was handed. **A CADETS read that cannot be
trusted now fails the build** instead of writing a snapshot and exiting 0: the
exit code changed for inputs that were already broken, so a pipeline that
swallowed them will start reporting them.

What the release adds is reach. CDM20 traces read, with the release taken from
the schema's own namespace rather than assumed. Unix-domain sockets are
representable, which is what the format bump bought: 195 `connect` calls that
previously had nowhere to land. A query answer exports to GraphML, the seventh
independently versioned document. And an auditd log can be pushed down a pipe —
`build - --source auditd` — read blocking until the stream ends, which is the
first input this project accepts that it cannot re-read.

The documentation was corrected throughout. Several claims about "the build"
were true of CADETS alone and had quietly become false as the third adapter
arrived; each now sits beside the adapter it describes.

### Schema versions

| Schema | 0.3.0 | 0.4.0 | |
|---|---|---|---|
| Snapshot format | 9 | **10** | the `UnixSocket` node kind and the `ConnectUnix` edge kind |
| Query JSON | 4 | 4 | unchanged |
| Inspect JSON | 6 | 6 | unchanged |
| Bench results JSON | 3 | 3 | unchanged |
| Eval report JSON | 3 | 3 | unchanged |
| Label file | 2 | 2 | unchanged |
| GraphML export | | **1** | new: the seventh independently versioned document |

**No other version moved.** A new node kind adds a possible *value* to the
`kind` field in the query JSON, the inspect output and the GraphML export, and
none of their key sets changed, so none of those versions moves — the same
reading format 8's `Group` took. A consumer that switches on the kind name
will see `UnixSocket` and `ConnectUnix` for the first time, which is a
compatibility note rather than a schema change.

The golden files did change, but only where they embed the snapshot format
version as a value: seven occurrences across six files, 9 to 10. Their
structure is untouched, and the golden suite in
`crates/aetia-cli/tests/golden.rs` still checks every one against its
committed copy.

### CDM20 is read

The CADETS adapter now reads CDM20, the version DARPA TC E5 ships, as well as
CDM18. CDM20 has been read from fixtures only: the gate over real E5 data is
pending and has never executed, so there is no figure to report.

**No schema version moved for it**, which is worth saying with seven of them:
the one move in the table above belongs to the unix socket work below. CDM20
adds no node kind, edge kind or counter. What tells an E5 build from an E3 one
is the source name, `cadets20` against `cadets`, a new value in a string slot
that already existed. The adapter version does not: it is the workspace
version, which has not moved since 0.3.0.

- The release is taken from the schema's namespace at open. A schema that
  declares none is taken to be CDM18. One build reads one release, and a mix is
  refused.
- CDM20 inserts a branch at index 3 of the record union, so it has its own
  branch table, checked against the envelope's `RecordType`. A disagreement is
  damage.
- CDM20's `IpcObject` maps to `Pipe` for its two pipe and four unix-socket
  subtypes. Netlink and the two Windows subtypes are gaps. A unix socket's
  subtype is kept nowhere, and it gets no path.
- `EVENT_SPLICE`, `EVENT_VMSPLICE` and `EVENT_TEE` are gaps although they move
  data.
- For library callers, `aetia_cadets::variant` now takes a `CdmVersion`.

[Limitations](docs/limitations.md) has the rest. When the first `CDMVersion`
an input declares is not the release settled at open, the build fails and
writes no snapshot (see Changed, below).

### Unix-domain sockets are representable

A unix-domain `connect` is a real IPC flow. 195 of the 290 `connect` calls on
the real auditd capture name a unix-family sockaddr, and every one was counted
as damage because the model had no node to point at. `NodeKind::UnixSocket`
and `EdgeKind::ConnectUnix` close that.

The edge kind is required, not cosmetic. `EdgeKind::endpoints()` gives each
kind one legal `(src, dst)` pair and `Event::validate` enforces both ends, so
reusing `Connect` would have had every unix connect dropped as an invalid
event rather than stored — worse than the damage it replaced.

A socket cannot bridge unrelated processes. `ConnectUnix` is
`(Process, UnixSocket)`, so the socket is a destination, and no edge kind any
adapter emits names an endpoint as a source: a shared bus socket has many
inbound edges and no outbound ones. Two tests pin that, one structural and one
walking the worst case, rather than leaving it as an argument.

Two narrower costs are new, and are stated rather than absorbed:

- **A socket name carries no namespace or mount scope**, because a `connect`
  record carries none — no `PATH` record, so no dev, inode or mount id. Two
  processes in different mount namespaces connecting to the same path alias to
  one entity.
- **An unnamed or autobound sockaddr is still damage.** It has nothing to
  name, and issuing one identity for all of them would merge every unnamed
  socket in a trace into a single node.

Pathname and abstract sockets key in separate hash domains, so an abstract
socket whose name spells a path cannot collide with the pathname socket there.
Identity is taken over raw bytes, never a `String`, because an abstract name
need not be UTF-8.

**The real capture's figures are not updated.** C.7 is a manual gate against a
private capture and has not been re-run since this change, so how the damage
count actually moves is an expectation and not a reading.

### Added

- **Build from a pushed auditd stream.** `build - --source auditd` reads the log
  from stdin, blocking until the stream ends, and freezes one snapshot. A clean
  end (`eof`) reports `read: complete`; a `--limit`, a read error or more than
  1 MiB with no line terminator (`limit`, `error`, `unframed`) marks the
  snapshot a partial read. An unterminated final record is kept. `--limit`
  counts lines, and a stream of exactly that many is still marked partial.
  CADETS and Sysmon refuse `-`, and it cannot be combined with `--follow` or
  with another input. **No schema version moves for it.** What a clean end does
  not establish is in `docs/limitations.md`.
- **`--format graphml` on `why`, `ancestors`, `descendants`, `impact` and
  `path`.** One GraphML document describing the answer the query computed, as
  an interface rather than a picture: its own document version
  (`export_schema_version`, 1), typed `<key>` declarations, byte-stable output
  for a given answer, no display collapse (one `<edge>` per stored edge, with
  its `source_offsets`), and every statement of incompleteness the answer
  carries. A selector that matches several entities yields one `<graph>` each
  inside one document, since concatenated `<graphml>` documents are not XML. The
  document is specified in `docs/design.md` section 13. A reader of it should
  know:
  - Element ids are scoped to the document: `g{i}_n{id}` and `g{i}_e{id}`. The
    identity that survives a rebuild is the `d_entity` datum.
  - The edge kind's key id is `d_edge_kind` (`attr.name="kind"`), because key
    ids are unique and the node's kind already holds `d_kind`.
  - `d_limit_applied` is a `long` and is absent when no limit applied.
  - One key table serves every query, so a closure document declares the
    path-only keys (`d_on_route`, `d_to_selector`, `d_after`, `d_from_matches`,
    `d_to_matches`) without using them.
  - A `path` document marks every node `d_on_route`, and includes severed nodes
    off the route; the JSON document lists those as id, direction and reason, and
    the export adds the node's own attributes.
  - **`gid` is emitted although the query JSON omits it**, so the two outputs
    disagree about a `Group` node (`docs/limitations.md`).
  - **The JSON document's `provenance.inputs` manifest is not carried.** It
    describes how the snapshot was built and not what the answer says.
  - A character XML 1.0 cannot hold is replaced with U+FFFD and counted in
    `d_unrepresentable_chars`; a consumer that needs the exact bytes uses the
    JSON document.
  - The edge set is the traversal tree plus the time-valid edges it crossed,
    **not** the induced subgraph, and the document's `<desc>` says so.
- **A test-only parse of every GraphML document.** `quick-xml` is a
  dev-dependency and never enters a normal build. The gate checks
  well-formedness, key declaration and scope, unique ids and that each edge's
  endpoints resolve within its own graph. It does not check that a datum's text
  matches its key's `attr.type`.

### Changed

- **Breaking:** a CDM version disagreement now fails the build, with or without
  `--strict`. Without it, such a build used to exit 0 with a truncated snapshot,
  empty in the usual case. An input whose first declared `CDMVersion` disagrees
  with its stream's release is reported as a void read — a read whose records
  cannot be trusted, as distinct from damage among trustworthy ones — and no
  snapshot is written. The message names both versions instead of reporting
  `READ TRUNCATED: a decode error stopped the Avro stream`. A build whose inputs
  are different releases, which was already refused, is reported in the same
  category. A mid-stream decode error is unchanged: it still yields a partial
  graph and still exits 0 without `--strict`. Anyone scripting against exit 0
  from a version-mismatched read is affected; a clean read is not.
- For library callers, `SourceError` has a new variant, `Void`, so an
  exhaustive match needs another arm. `aetia_cadets`'s `RecordStream` no longer
  yields a version disagreement as an item: iteration ends, and `void()` says
  why.

## 0.3.0 — 2026-12-20

A third adapter, over a third telemetry format, and the first new dependency the
project has taken since the Avro reader. The snapshot format moved three times
inside this one release — 6 to 7 for the fidelity counters, 7 to 8 for the group
identity node, 8 to 9 for the located attribute conflicts — so **a snapshot a
0.2.0 build wrote is refused by this one**, under the strict `!=` check that has
no migration path by design. Those snapshots are rebuilt from their inputs, not
converted.

The rest of the release is about making a claim exactly as strong as its
evidence. An unusable attribute reaches a counter instead of vanishing. A
conflict says which attribute disagreed and shows the value that was discarded.
A non-x86_64 auditd record is refused rather than mismapped into `Spawn` edges
it never described. A group identity is a node, where the model used to name it
unrepresentable.

### Schema versions

| Schema | 0.2.0 | 0.3.0 | |
|---|---|---|---|
| Snapshot format | 6 | **9** | three bumps: fidelity counters, `Group`, located conflicts |
| Query JSON | 4 | 4 | unchanged |
| Inspect JSON | 4 | **6** | two bumps: the `fidelity` group, then the two conflict keys |
| Bench results JSON | 3 | 3 | unchanged |
| Eval report JSON | 3 | 3 | unchanged |
| Label file | 2 | 2 | unchanged |

Two of the six moved, and both are a consumer's problem rather than a
reformatting. A format-6, 7 or 8 snapshot is refused by this build and an older
build refuses a format-9 one, in both directions, with no conversion offered. A
reader of `inspect --json` written by 0.2.0 will not find the `fidelity` group,
so a schema-4 document cannot say what its build discarded, assumed or keyed
weakly, and it will not find `report.attr_conflicts_by_field` or
`report.attr_conflict_samples`, so it can give a conflict count and never name
the attribute behind it.

One output outside those six changed shape. The build report's conflict line is
byte-identical to 0.2.0's when there are no conflicts, and a populated build
appends a parenthesis group naming the attributes, so a parser matching
`attribute conflicts: <integer>` to end-of-line breaks on it.

### Added

- **Attribute conflicts say which attribute disagreed, and where.** The builder
  already counted a conflict when two records gave one entity different values
  for an attribute; it could not say which attribute, so the count could not be
  acted on. `merge_from` now returns a 13-bit mask of the attributes that
  disagreed, and `count_ones()` of it reproduces the old count exactly, so
  `attr_conflicts` keeps its published meaning. The builder keeps a
  per-attribute histogram and a sample of located conflicts, capped at four per
  attribute, storing the **discarded** value because the kept one survives on the
  node. A conflict beyond the cap is counted but not located. `inspect` names the
  attributes and shows the sample, and the build report names the attributes on
  its conflict line without the sample; with no conflicts the
  build line is byte-identical to before, but a populated build gains a trailing
  parenthesis group, so a parser matching `attribute conflicts: <integer>` to
  end-of-line breaks on it. `docs/usage.md` documents the output.

- **A Windows Sysmon adapter, and with it the project's first new dependency
  since the Avro reader.** `aetia build --source sysmon` reads native `.evtx`
  files into a snapshot. **The new dependency is the `evtx` crate (0.17, default
  features off), used only by the new `aetia-sysmon` crate.** The reason is the
  rule the project already followed: `apache-avro` is taken for the binary CDM
  format and nothing for the text auditd one, so a binary structured format gets a
  parser and text does not. Hand-rolling EVTX would risk a silently wrong graph,
  and reading an XML export makes the input depend on export flags the adapter
  never sees. `aetia-sysmon` has 53 crates in its normal dependency graph
  (measured on Windows) against 13 for `aetia-auditd`, almost all of it `evtx`'s
  tree. `design.md` §11 had gated Sysmon on this decision; it is resolved there,
  with Appendix D documenting the adapter.

  Three event IDs are mapped: 1 (process create, as `Spawn`, `Exec` and
  `RunsAs`), 3 (network connection, as `Connect` or, when `Initiated` is false,
  `Accept`) and 11 (file create, as `Create`). Every other ID is counted as
  unsupported and named in the build summary, and `docs/limitations.md` gives each
  reason. **`EdgeKind::Delete` is never emitted: events 23 and 26 (file delete)
  were cut, because their field names are unconfirmed and a wrong JSON pointer
  fails silently.** Registry, named-pipe, WMI and DNS events are unsupported
  because no node kind or edge kind means what they report.

  **This change moved no schema version** (at the time it was made the
  versions were snapshot 8, inspect 5, query 4, bench 3, eval 3, label 2). The adapter needed no change to `aetia-model`, `aetia-graph` or
  `aetia-query`.

  `docs/sysmon-run.md` records the one real run: a 50-record file from the
  EVTX-ATTACK-SAMPLES corpus, 22 nodes and 29 edges, nothing dropped or
  malformed, 37 records unsupported by declaration. It checks parsing and mapping
  against real records and gives **no recall or precision figure**, because the
  corpus has technique names and no ground-truth entity labels. It does not close
  the second-dataset roadmap item. Known limits: the `Accept` path and the
  `SystemTime` fallback have never run on real data, a wrong `SourcePort` name
  fails silently where a wrong `SourceIp` fails loudly, and the reader's only
  committed tests are an empty and a damaged file.

- **`aetia-json`: JSON key order no longer depends on feature unification.**
  `evtx` enables `serde_json`'s `preserve_order`, which Cargo applies to the whole
  workspace, so the alphabetical key order of query and inspect JSON and of the
  bench baseline had become an accident of the dependency graph. Those documents
  now render through `aetia_json::to_string_pretty_sorted`, and a test fails if
  another crate pretty-prints a `Value` without it. The emitted documents are
  unchanged.

- **An unusable CADETS attribute now reaches a counter, and the loss on E3
  measures zero.** A record that mapped but carried one value the adapter could
  not use kept its node and dropped the value in silence, because every other
  ingest counter is per record. `IndexCounts` now carries an `AttrLoss` — pid,
  start_ts, port, uid — and every CADETS build reports it, saying `attributes:
  every present value was usable (0 dropped)` when nothing went, so a measured
  zero is stated rather than inferred from a missing line. No schema version
  moves: `IndexCounts` is printed and never serialized.

  The 0.2.0 known-issues entry deferred this partly because "no measurement has
  shown the loss to be non-zero on a real trace". One has now been made, over
  all 13,911,713 records of the E3 CADETS trace, and the answer is **zero**.
  Counting naively it was 9,740 — 9,739 ports and one `userId` — and every one
  was the value -1, which CADETS writes for "none" in fields CDM types as a
  signed int and as a string respectively. Those are absence, not loss, and
  `is_negative_sentinel` reads them so. A port above 65535 is still counted, as
  a real value the model cannot hold; E3 contained none.

  Still open, in `docs/limitations.md`: a negative `cid` is still counted
  rather than read as the same sentinel, since E3 showed no such record. (The
  other half of this note, that the audit covered four attributes and no
  others, is closed by the widening under **Changed**.) The count no longer
  stops at the build report — the fidelity-counter entry under **Changed**
  persists it in the snapshot as `values_dropped`.

- **A non-x86_64 auditd record is refused instead of mismapped.** The adapter's
  syscall numbers are x86_64's and `arch=` was never read, so an aarch64 or
  i386 log did not fail — it produced a wrong graph, with `openat` calls
  becoming `Spawn` edges carrying a child pid taken from `exit`. `arch=` is now
  compared against `AUDIT_ARCH_X86_64` before the syscall number is read, and
  anything else is counted as damage with a reason naming the architecture and
  echoing the raw value. A value the adapter cannot parse or does not
  recognise is refused too, rather than assumed to be x86_64.

  A record with **no** `arch=` keeps the x86_64 assumption it has always had,
  so no existing log changes its reading. `docs/limitations.md` now records
  that as a legacy assumption rather than a verified architecture.

- **uid privilege transitions become `RunsAs` edges.** `setuid`, `setreuid`
  and `setresuid` now map from the new effective user to the process, the same
  edge a login already produced. The effective uid is the identity: `a0` for
  `setuid`, `a1` for the other two, because `a0` there is the real uid and does
  not govern privilege. An argument of `-1`, which reaches the log as
  `ffffffff`, means the id was left alone, so an unchanged effective uid is a
  gap rather than damage. A uid names an account, so a transition and a login
  for the same uid are one `User` node.

  The **gid** half of that §11 item ships as well. `setgid`, `setregid` and
  `setresgid` map to a `RunsAsGroup` edge from a new `Group` node to the
  process, on the same reading: the effective gid is `a0` for `setgid` and `a1`
  for the other two, and a `-1` leaves the id alone, so it is a gap rather than
  damage. A gid names a group, so every transition to the same gid is one
  `Group` node. `setfsgid` and `setgroups` stay unmapped. The format change
  this needed is under Changed below. Neither half has run on real telemetry:
  the one capture held no transition of either kind, and `docs/limitations.md`
  says so.

- **A finished auditd log can be read bounded.** `--limit` is no longer refused
  for `--source auditd` without `--follow`. It means a cap on framed lines on
  both of the adapter's paths, which is what it already meant under `--follow`.
  A cap that cuts the input marks the snapshot a partial read and prints a
  `CUT SHORT BY LIMIT` line; a cap the input never reaches cuts nothing, is
  reported as unreached, and leaves the snapshot complete. The group still open
  where the cap lands is flushed from the lines it got rather than discarded,
  so an event there can be thinner than the log supports: `docs/limitations.md`
  records that and why rounding the cap to a group boundary was refused. This
  closes the last named item in the wider-auditd-coverage entry of
  `docs/design.md` §11 that was not a new format or a new architecture.

### Changed

- **The snapshot format moves 8 to 9, and `inspect --json` moves 5 to 6.**
  Format 9 appends a `[u64; 13]` per-attribute histogram to `ReportBlock` (328 to
  432 bytes) and adds a section, id 90, of 12-byte rows holding the sample.
  Format 8 snapshots are refused rather than misread, by the strict `!=` check;
  they are rebuilt, not converted. `inspect --json` gains
  `report.attr_conflicts_by_field` and `report.attr_conflict_samples`, which are
  new keys on a documented contract, so `schema_version` is 6. The query, bench,
  eval and label-file versions did not move: query 4, bench 3, eval 3, label 2.
  `bench/baselines/quick.json` was re-blessed with the format change, and exactly
  two values moved: `section_bytes.60` 328 to 432, and a new `section_bytes.90`
  at 0, since the quick fixture has no conflicts and so an empty sample.

- **The snapshot format moves 7 to 8: a group identity is a node.** `NodeKind`
  gains `Group` and `EdgeKind` gains `RunsAsGroup` (`Group` to `Process`), the
  per-kind arrays in the report block grow by one slot, and a new `NodeGid`
  section carries the gid a group node stands for. Format 7 snapshots are
  rebuilt, not converted: the format is checked with a strict `!=` and has no
  migration path. The E3 rebuild has the same 503,726 nodes and 1,761,817
  edges across formats 6, 7 and 8, so the change moved bytes and no ingest. The
  query, inspect and bench JSON versions did not move.

- **The CADETS attribute audit now covers the event path, and E3 still
  measures zero.** The audit reached eight attributes, all of them an
  entity's; a `predicateObjectPath` that was present and not a string was
  read, failed to convert, and was discarded uncounted, which `limitations.md`
  named as the one hole the type system could not close. Pass one, which holds
  the `AttrLoss`, already visits every `Event` record, so the ninth attribute
  is counted there. Pass two still reads the path for use, and its exemption
  now names only that already-counted case; a valid path with no slot to land
  in is a successful read discarded outside the accounting, which is no loss.
  `values_dropped` keeps its meaning exactly -- a present value the adapter
  read and could not convert -- and only its coverage widened. One consequence
  is worth stating: an event that pass two rejects, for any reason -- an
  unreadable `type`, an unresolved subject, an unmodelled edge, a non-positive
  timestamp -- is counted `malformed` or `unsupported` there and has its path
  counted here, so a single record can reach two counters. The
  three-facts-in-three-units rule allows that, and an entity record already
  showed it: a duplicate whose attribute is unusable counts in `attrs_lost`
  and in `duplicates`. CDM's own schema makes the case unreachable, since the
  field is a `["null","string"]` union, but a schema supplied through `build
  --schema` can reach it. The E3 trace still reports every present value
  usable. No schema version moves.
- **A snapshot records what its build qualified: three fidelity counters, and
  the snapshot format moves 6 to 7.** The counters are `values_dropped`
  (source attribute values read, not convertible and discarded, in values:
  CADETS pass-one attribute conversion failures, not every value an
  adapter discards), `assumed_records`
  (records read under an explicit fallback assumption, in records) and
  `weakly_keyed_entities` (distinct entities identified by a weaker key than
  the source offered, in entities). They are not summable or comparable and no
  output totals them. `Source::fidelity()` is required with no default and
  `GraphBuilder::freeze` takes a `Fidelity`, so no build yields a snapshot
  without declaring one.

  Two of the six versions moved. The **snapshot format** went 6 to 7: this
  build cannot read a format-6 file, and an older build refuses a format-7 file,
  under the strict `!=` check. The **inspect JSON** went 4 to 5: a schema-4
  document has no `fidelity` group, so it cannot say what the build discarded,
  assumed or keyed weakly. The auditd `path-only files` count was only ever in
  the build report, never in this document.
  The query, bench, eval and label-file versions did not move.

  `weakly_keyed_entities` counts distinct issued identities, where
  the auditd `path-only files` count counted fallback uses. The capture
  measured 0, so no published figure changes. The build report's `path-only
  files:` label is unchanged. Every snapshot built before this is unreadable,
  with no migration path. The E3 build under `Data/tc-e3-work` has since been
  rebuilt from its source inputs as `e3-v7.aetia`, reproducing the published
  build report; `e3-v6.aetia` and the older formats beside it stay on disk and
  unreadable. `bench-work/bench.aetia` is scratch any bench run overwrites.

- **`Fidelity` no longer derives `Default`.** A zero in these three counters
  means an adapter established it, so a constructor that produces three of
  them without a claim behind it is the hole the design closes elsewhere --
  `Source::fidelity` deliberately has no default body for the same reason.
  `Fidelity::unqualified()` is the supported way to assert three zeros and now
  writes them out literally. Breaking for anything outside this repository
  that called `Fidelity::default()` or derived `Default` on a struct holding
  one; nothing in the workspace did. No schema version moves.

- **The CADETS attribute audit widened from four attributes to eight, and the
  boundary is now a compile error.** `cmdLine`, `localAddress`,
  `remoteAddress` and `username` were read with `.and_then(as_str)` and
  reached no counter, so a present value of the wrong type was discarded in
  silence. Reading a field as an attribute now goes through `Attr::read`,
  which takes an `Acct` that is either a counter or a named exemption, so a
  read cannot leave its accounting unstated. That is a guarantee about the
  signature, not about coverage: one read is still uncounted, by name. The
  one exemption is an event's `predicateObjectPath`. When the target is not a
  `File` the value has nowhere to go and nothing failed to convert. It also
  used to cover a `predicateObjectPath` that is present but not a string,
  because the accounting is chosen before the target kind is known: a real
  conversion failure that reached no counter, since the event path had no
  attribute counter. The first entry under Changed above now counts it. CDM's
  schema makes that case unreachable.

  No schema version moves: `AttrLoss` is build-side and only its `total()`
  reaches the snapshot, as the `values_dropped` field that already exists at
  format 7.

  The published E3 figure is unchanged. Under CDM's own schema the four new
  counters cannot fire: `cmdLine` and `username` are `["null","string"]`
  unions, and `localAddress` and `remoteAddress` are required `"string"`
  fields, so none of the four can hold a present non-string value. The trace
  was rebuilt from its three inputs to confirm it rather than argue it:
  `attributes: every present value was usable (0 dropped)` over all
  13,911,713 records. They are reachable through `build --schema`, where the
  operator supplies the schema, which is why they are counted at all.

### Known

0.2.0 listed three. One is closed: an unusable attribute reaches a counter now,
across nine attributes rather than none, and the loss over all 13,911,713
records of the E3 CADETS trace measures zero. The other two stand, and the third
adapter brought its own.

- **The retrieval run still exercises no absence assertion, and E3 still cannot
  supply one.** Unchanged from 0.2.0, and not a transcription task: §3.1 has no
  defensible candidate for either arm, so closing it needs a different dataset.
  Three of the label file's four scenarios are absent from E3 by declaration,
  which is why the per-scenario absence assertion that did ship has never run on
  real data.
- **The absent-value sentinel still collides with a real uid.** `u32::MAX` marks
  an absent `u32` attribute and is also the number Linux uses for an unset login
  uid, so a uid genuinely equal to 4294967295 reads back as absent.
- **The Sysmon adapter rests on one documented run.** No `.evtx` may be
  committed — the corpus is GPL and this repository is Apache-2.0 — so the
  reader's only committed tests are an empty file and a damaged one, and its
  behaviour on real data rests on one 50-record run that gives no recall or
  precision figure. The `Accept` path and the `TimeCreated/SystemTime` fallback
  have never fired on real data, and a wrong `SourcePort` field name would fail
  silently where a wrong `SourceIp` fails loudly.
- **That run was built at format 8, which this release refuses to open.** Its
  attribute-conflict count rose from 1 to 2 and the cause is unresolved. This
  release is what makes the question answerable — the report and `inspect` now
  name the attribute that conflicted and show the discarded value — so
  rebuilding the run at format 9 would settle it. It has not been rebuilt.
- **A third adapter is not a second dataset family.** The Sysmon corpus carries
  technique names and no ground-truth entity labels, so it closes nothing the
  evaluation is waiting on, and the second-dataset item in `docs/design.md` §11
  stands where it did.

`docs/design.md` §11 is shorter than it was: the Sysmon/EVTX dependency gate is
resolved, and the uid and gid privilege transitions and the bounded auditd read
have shipped out of it. `docs/limitations.md` is longer, by the Sysmon adapter's
own limits. Everything deliberately not built is still in the first, and what
the published figures cannot be read as is still in the second.

## 0.2.0 — 2026-12-13

`v0.1.0` was tagged before the repository had any of its public documentation:
`CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `docs/usage.md`,
`docs/limitations.md` and `docs/e3-run.md` all arrived after it, as did the
issue and pull-request templates. Thirteen pull requests have landed since, and
two document schemas moved with them while the version string stayed at
`0.1.0`. This release is what the tag should have been pointing at.

### Schema versions

| Schema | 0.1.0 | 0.2.0 | |
|---|---|---|---|
| Snapshot format | 6 | 6 | unchanged |
| Query JSON | 4 | 4 | unchanged |
| Inspect JSON | 4 | 4 | unchanged |
| Bench results JSON | 2 | **3** | `scale` and `seed` replaced by `workload` |
| Eval report JSON | 2 | **3** | new `budgets` field |
| Label file | 2 | 2 | unchanged |

A reader of `bench` results written by 0.1.0 will not find `workload`, and one
written by 0.2.0 will not find `scale` or `seed` at the top level. They moved
inside `workload`, which is now a tagged union: `Synthetic { scale, seed }` for
the generated trace, or `File { inputs }` for telemetry already on disk. The
change is what let a real trace be measured at all — a run over E3 has no scale
and no seed, and reporting zeros for them would have been a lie about what was
measured.

### Added

- **Follow a growing auditd log into one snapshot.**
  `build --source auditd --follow` tails a log that is still being written and
  freezes one snapshot when it stops, with `--follow-idle <MS>` (default 5000)
  setting how long a quiet log is waited on. The report names why the read
  stopped — `limit`, `idle`, `rotation`, `error` or `unframed` — and the
  snapshot is stored with its truncated flag set on every exit path, including
  the ones that went well, because a reader cannot tell a quiet log from a
  finished one. It is an item from the post-v0.1 checkpoint list in
  `docs/design.md` §11, which is where live and streaming adapters sit.
  CADETS stays batch and cannot be tailed: its first pass indexes entities
  across every input before the second maps any event, so a tail would report
  every entity not yet defined as damage.
  ([#10](https://github.com/sxjalxo/Aetia/pull/10))
- **The benchmark can measure telemetry already on disk.** `aetia bench all
  --input <PATH>` measures a real trace as it is, with `--target` naming the
  entities the query cases start from. `--baseline` is refused with `--input`,
  because a real trace's deterministic metrics are a different population from
  the generated workload's and comparing them would mean nothing. The E3 CADETS
  figures this produced are published in `docs/e3-run.md`.
  ([#6](https://github.com/sxjalxo/Aetia/pull/6))
- **Select a network endpoint by address.** `addr:<ip>`, `addr:<ip>:<port>` and
  the bracketed IPv6 forms join the selector grammar, which previously could
  not reach an endpoint at all: a `NetFlowObject` carries addresses and ports
  and no path, so the text output rendered endpoints that nothing could select.
  An address and port must be the pair that actually exists — a local address
  is tested against the local port and a remote against the remote, never
  crosswise. The IP is parsed before any lookup, so a typo reports a bad
  selector rather than no match.
  ([#3](https://github.com/sxjalxo/Aetia/pull/3))
- **The evaluation document records the bound every closure ran under.** The
  eval report carries a `budgets` field, so a recall figure can no longer be
  read without knowing what truncated the walks that produced it.
  ([#5](https://github.com/sxjalxo/Aetia/pull/5))
- **Public documentation.** `docs/usage.md` walks through the commands,
  `docs/limitations.md` states what has not been built and what the published
  figures cannot be read as, and `docs/e3-run.md` holds the real-dataset run.
  `CONTRIBUTING.md` carries the five gates and the house rules.
  ([#2](https://github.com/sxjalxo/Aetia/pull/2))

### Changed

- **A query with no depth budget expands each node once.** The closure holds its
  frontier in bound order — widest bound first, ties by ascending `NodeId` —
  which makes a node's bound final when it is popped, so re-expansion is no
  longer needed for correctness. Measured over the six published cases,
  expansions fell from 1026 to 82, 648 to 83, 350 to 8, 664 to 8, 515 to 60 and
  166 to 140, each new count equal to that case's `nodes_in_result`. Five of the
  six set no budget and none of their `nodes_in_result` moved, which is the
  evidence their answers did not change. The sixth sets `max_nodes` and its
  members did change: a budget truncates a differently ordered discovery, so a
  count is not evidence of identity. Both orders are now a documented contract,
  including the tie-break, because every budget-truncated answer depends on
  them. ([#7](https://github.com/sxjalxo/Aetia/pull/7))
- **A depth-budgeted query expands each node once per level.** With `max_depth`
  set the frontier is level-synchronous, in first-discovery order within a
  level. It does not get one expansion per node: a node appearing at two levels
  is expanded twice, and that residual is measured in `docs/e3-run.md` rather
  than claimed away. The depth-capped answer is pinned at workload scale by its
  members and not only by its size, because a count is the one thing a
  reordering cannot disturb.
  ([#8](https://github.com/sxjalxo/Aetia/pull/8),
  [#9](https://github.com/sxjalxo/Aetia/pull/9))
- **`build()` takes a `BuildOptions` struct** instead of eight positional
  parameters. Two pairs could previously be transposed with nothing to catch
  it: `strict`/`dedupe`, both `bool`, and `limit`/`follow`, both `Option<u64>`
  though one is a record cap and the other an idle timeout. The bools were the
  worse pair, since `dedupe` is persisted into the snapshot's report, so a swap
  would have changed what a snapshot claims about itself with the whole suite
  still green. ([#16](https://github.com/sxjalxo/Aetia/pull/16))

### Fixed

- **A renamed log is a rotation, not a quiet log.** A follow now compares the
  file's identity, on Unix by inode, against the handle it is reading, so a
  `logrotate` move ends the read as `rotation` rather than waiting out the idle
  timeout and reporting a complete-looking stop. Creation time is not used: NTFS
  file-system tunneling gives a recreated file the old one's creation time
  within about 15 seconds, which is exactly the logrotate pattern.
  ([#15](https://github.com/sxjalxo/Aetia/pull/15))
- **A follow holds at most 1 MiB for one unframed line.** A line with no
  terminating newline is a write in progress and was buffered without bound; it
  now stops the read with reason `unframed`. A partial line is always discarded,
  never parsed. ([#14](https://github.com/sxjalxo/Aetia/pull/14))
- **The snapshot's little-endian flag is taken from the host.** The writer
  stamped it unconditionally while `bytemuck::bytes_of` emits native-endian
  bytes, so a big-endian host would have written a file claiming little-endian
  that a little-endian reader accepts and reads byte-swapped. The reader's
  existing rejection now makes the claim true by construction. Unreachable on
  any target Rust ships as tier one, which is why it was a claim nothing
  checked. No byte of a little-endian snapshot changed.
  ([#17](https://github.com/sxjalxo/Aetia/pull/17))
- **Opening a snapshot is not O(1), and `docs/design.md` said it was.** The
  string blob is UTF-8 validated once on open so the mapped `text()` accessor
  can skip the check per read. The cost is bounded by the blob rather than the
  file, and it is paid because `text()` has nowhere to fail: an invalid blob
  would otherwise make every string read as empty, and `nodes_by_path("")`
  would answer with every path-bearing node. The specification now says what
  open actually does. ([#17](https://github.com/sxjalxo/Aetia/pull/17))

### Known

- **The retrieval run exercised no absence assertion, and E3 cannot supply
  one.** All seven of §3.1's labels are `present`, and the label file's only
  `absent` label belongs to a scenario declared outside the dataset's coverage.
  This is not a pending transcription task: absence is scoped to a scenario's
  closure, and §3.1 has no defensible candidate for either arm — the one entity
  the report names and the trace might lack was refused during transcription,
  because a connect that failed need leave no endpoint behind, and no entity the
  report names falls outside the closure, since that closure is the union of a
  backward and a forward walk from the same payload. Closing it needs a
  different dataset rather than another pass over this one.
  ([#4](https://github.com/sxjalxo/Aetia/pull/4))
- **The absent-value sentinel collides with a real uid.** `u32::MAX` marks an
  absent `u32` attribute and is also the number Linux uses for an unset login
  uid, so a uid genuinely equal to 4294967295 reads back as absent. The auditd
  adapter never stores it; the CADETS adapter parses `Principal.userId` without
  a guard, so that is the path the value takes. Pinned by a test on both the
  built and the opened store, so the two cannot disagree about one snapshot.
  ([#17](https://github.com/sxjalxo/Aetia/pull/17))
- **An unusable attribute reaches no counter, unlike an unusable record.** Every
  counter in the ingest report is per record. A record that maps but carries one
  value the adapter cannot use keeps its node and loses the value in silence.
  Recorded in `docs/limitations.md` and not scheduled: a per-attribute counter
  would be a new report field, so a format change, for a loss no measurement has
  shown to be non-zero on a real trace.
  ([#17](https://github.com/sxjalxo/Aetia/pull/17))

Everything deliberately not built is in `docs/design.md` §11, and what the
published figures cannot be read as is in `docs/limitations.md`. Neither list is
shortened by this release.

## 0.1.0 — 2026-12-06

First tagged version: the canonical provenance model, the DARPA TC E3 CADETS
adapter, the Linux auditd adapter over the `ENRICHED` and `RAW` formats, the
immutable snapshot format, the five queries (`why`, `ancestors`, `descendants`,
`path`, `impact`), the `aetia` CLI with text, JSON and DOT output, and the
benchmark and evaluation harnesses. Duplicate-edge collapse became the default
for `aetia build` here, with `--no-dedupe` recovering the pre-collapse graph.

Tagged before the repository's public documentation existed, so it has no
`CONTRIBUTING.md`, no `docs/usage.md` and no `docs/limitations.md`.
