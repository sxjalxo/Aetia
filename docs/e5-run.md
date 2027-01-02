# The E5 run

Real CDM20 records through the reader, in two runs. The first read one file and
showed what the reader had wrong. The second read 24 of the trace's 122 files and
scored both CADETS attacks: **13 of 13 labelled entities that the trace holds, in
2 of 2 scenarios**, with 4 more labels that the trace does not hold.

## The first file

`ta1-cadets-1-e5-official-2.bin`, the first file of DARPA Transparent Computing
E5 CADETS: 291,519,727 bytes compressed, matching the published MD5, and
2,268,912,017 bytes unpacked. It holds 10,000,000 records from three FreeBSD
hosts, over 4 hours 40 minutes on 7 May 2019. The run was made on 2026-12-27,
after 0.6.0, on the machine named in
[the E3 run](e3-run.md#re-measured-on-2026-12-27).

| | |
|---|---|
| Records | 10,000,000: 140,963 entities, 17,372 unsupported, 9,841,665 events, 0 malformed |
| Events | 4,025,318 mapped, 5,816,347 unsupported, 0 malformed |
| Graph | 22,298 nodes, 956,822 edges |
| Nodes | 13,499 processes, 4,036 files, 2,855 pipes, 1,908 network endpoints |
| Snapshot | 62,889,904 bytes |
| Build | 91 s, 341 MiB peak, one run |

Both lines of records add up exactly. A separate program that shares none of the
reader's code counted the same file and agrees on every record and event type.
Every present attribute was usable.

## What the data disproved

The reader had been tested on fixtures alone. It read every record of this file,
and three things it assumed were wrong.

**A UUID is not unique across hosts.** 38,449 UUIDs, all files and directories,
are defined on two or three of the hosts. CADETS derives a file's UUID from the
file, so machines installed from one image share them, and 739 have a different
path on each host. Read as one file, a write on one machine explained a read on
another: 129,199 reads by 1,543 processes followed a write made on a different
host. An entity is now its UUID and the host that reported it, and no object
touches processes of two hosts. A CDM18 record is read as before.

**An event names one end of a pipe, never the pipe.** An `IpcObject` gives two
further UUIDs, one for each end, and those are what events use. The reader took
only the object's own UUID, so this file gave a graph with no pipes in it. Each
end is now a node that stands for what can be read from it, and a write to one end
goes to the other. 17,592 writes and 123,651 reads become edges, 51,834 of the
reads follow a write into the same channel, and 2,450 pairs of processes are
joined by one.

**The event that opens a file is the one that names it.** An open is no edge, and
the reads and writes that are edges seldom carry a path here. 674 of the 4,036
files had a name, and `path:/etc/passwd` found nothing. A file no edge names now
takes the first path any event gives it, which names 3,741 of them.

## What did not change on E3

The three E3 files build the same graph: the same nodes, edges, severance and
drops. 81 of its 404,420 files gain a name, and none changes one. The evaluation
result is the same, 7 of 7 in 1 of 4 scenarios.

## What is still not read

- **Unix sockets, in part.** CADETS reports a connected unix socket as a file of type
  `FILE_OBJECT_UNIX_SOCKET`. From 0.8.0 a message is followed to whoever received it
  if the kernel numbered it, and those here all went to `syslogd`. A connection made
  with `connect` and `accept` is not, and an answer that stops at one says it is
  incomplete.
- **`EVENT_FLOWS_TO`,** 5.45M of them over the 24 files: 2,313,835 on a file, 353,883 on a
  pipe, 472 on a unix socket, and 2,779,082 more whose subject or object no record defines.
  CDM defines this type as a flow between two objects and marks it `Object1 -> Object2`,
  making even the subject optional, but CADETS writes the same uuid in both fields -- every
  one of the 246,646 in the first file, and all 253 of E3's -- which says an object flowed
  to itself. A self-loop is not a path.
- **`EVENT_LOGIN`,** 18,832, every one `aue_setlogin` with no object to point at.
- **The rest of the unsupported events** are opens, closes, seeks, `EVENT_FCNTL`,
  `EVENT_EXIT` and 13,492,391 `aue_umask`, which describe access and not influence.

## The attacks

DARPA attacked the CADETS hosts twice, both times through a backdoor in nginx. The
report gives them as sections 9.3 and 10.4.

| | First, 16 May 2019 | Second, 17 May 2019 |
|---|---|---|
| Entry | HTTP POST from 128.55.12.167 | the same |
| Implant fetched from | 98.23.182.25:80 | the same |
| Called back to | 4.21.51.250:80, from ta1-cadets-1 | 128.55.12.233:80, from ta1-cadets-1 and -2 |
| Outcome | connection lost after 12 minutes | `/etc/passwd` read on both hosts |

### What was built

The first file and files 95 to 117, as one trace, on 2026-12-28 on the same
machine. Every file matched its published MD5. A late file cannot be read alone:
in file 115, 82% of the events name something defined in an earlier one. The first
file defines much of that: 36 of the 43 processes file 115 lacks, and
`/etc/passwd` on every host.

| | |
|---|---|
| Records | 240,000,000, 0 malformed |
| Events | 100,708,429 mapped, 134,421,747 unsupported |
| Graph | 3,298,397 nodes, 21,906,151 edges |
| Processes named | 1,323,518 of 1,345,249, and 903,785 with a command line |
| Snapshot | 1,845,932,432 bytes |
| Build | 32 minutes, with other work on the machine |
| Events naming something no file read defines | 65,913,847, or 28% |

The last row is the cost of leaving out files 1 to 94. Those events are counted
and mark what they touched as severed.

### The result

`eval/cadets-e5.json` held 17 labels transcribed from the report, and none named a host.
Each anchor is the address the implant called back to, taken backward and forward.

| | 9.3 | 10.4 |
|---|---|---|
| Labelled-entity recall | 4 of 4 | 8 of 8 |
| Labels the trace does not hold | 0 | 4 |
| Asserted absent, and absent | none asserted | 1 of 1 |
| Result size | 266,783 nodes | 192,624 nodes |

Both together took under 4 seconds.

**Built again after unix sockets were linked,** later the same day, from the same 24
files: 3,303,535 nodes and 22,493,246 edges, with 101,902,021 events mapped and
133,228,155 unsupported. The snapshot is 1,873,111,696 bytes. The build took 33
minutes with other work on the machine, and peaked at 10,108 MiB; the peak of the
earlier build was not measured. The two scenarios give the same recall over 267,569
and 193,007 nodes, 0.3% and 0.2% more, and the first attack is still answered in 7
nodes and complete.

**Each node now says which host it is on,** from snapshot format 11. Files 1, 100 and 116
alone, built on 2026-12-28 at `19788b2`, give the 306,172 nodes and 2,359,718 edges that
0.8.0 does, compared value by value:

| Host | Nodes |
|---|---|
| ta1-cadets-1 | 96,136 |
| ta1-cadets-2 | 98,808 |
| ta1-cadets-3 | 111,228 |

`impact path:/etc/passwd` gives three answers, and each now names its host. With `--host
ta1-cadets-2` it gives one. The snapshot is 199,735,920 bytes against 198,510,992. The
names come from the first file.

**All 24 files were built again at format 11,** on 2026-12-28 at `462a237`: the same
3,303,535 nodes and 22,493,246 edges, the same events mapped and unsupported, and the
same recall over 267,569 and 193,007 nodes. The hosts hold 1,064,717, 1,063,256 and
1,175,562 nodes. The snapshot is 1,886,326,128 bytes, 0.7% more. The build took 34
minutes with other work on the machine and peaked at 10,302 MiB.

**The labels were then given hosts, and scored again,** on 2026-12-28, over all 24 files
built once more with the same counts:

| | 9.3 | 10.4 |
|---|---|---|
| Labelled-entity recall | 4 of 4 | 9 of 9 |
| Labels the trace does not hold | 0 | 4 |
| Asserted absent, and absent | none asserted | 1 of 1 |
| Result size | 8 nodes | 193,007 nodes |

The first attack's anchors now name ta1-cadets-1, the host whose console the report's log
shows. This was done after the earlier result had shown that a second host widened it, so
the 8 is not a first measurement. The report says `/etc/passwd` was read on both hosts,
and that is now a label for each, which makes 18 labels in all. The labels as they were
give the earlier figures on the same snapshot. The hosts' names come from the first file,
so a build without it leaves both scenarios unevaluated.

**Files then kept every name, and renames became edges,** in snapshot format 12, built from
all 24 files on 2026-12-30 at `d5225e7`. 335,724 files had several names, 407,389 besides
their first. The 292,032 renames are the only new edges, which makes 22,785,278, and 10,027
nodes have no other edge, which makes 3,313,562. The recall is the same, 4 of 4 and 9 of 9,
with the same 4 labels not in the trace and 1 of 1 confirmed absent. The first attack's
answer still has 8 nodes, and the second's has 194,269 where it had 193,007. The snapshot is
1,922,277,712 bytes, 1.9% more. The build took 37 minutes with other work on the machine.

**A socket is no longer a pipe,** in snapshot format 13, built from all 24 files on
2026-12-31 at `6c075e9`. 16,157 of the 421,107 channel nodes are `UnixSocket` and 404,950 stay
`Pipe`; the two add to the 421,107 pipes of format 12 exactly. Their transit splits the same
way: 32,914 `SocketWrite` of the 1,665,276 writes and 34,977 `SocketRead` of the 2,962,977
reads. So **3.8% of this trace's channels, and 1.5% of its transit, were called pipes and are
not**. Nothing else moved -- 3,313,562 nodes, 22,785,278 edges, the same severance figures, the
same recall of 13 of 13 with 4 labels the trace does not hold and 1 of 1 confirmed absent --
and the snapshot grew by 2,752 bytes, which is the wider report block. The build took 38
minutes.

A scan of four files and 40,000,000 records had put one socket pair against every five unnamed
pipes, read as one in six, and that figure reached a commit message and a changelog entry
before this build corrected it. One of the four files was half sockets and the other three a
tenth, and a channel reaches the graph as its two ends rather than as itself: a share of
records is not a share of nodes. The node figure is the one an answer shows.

**And the sockets CDM reports as files followed,** in snapshot format 14, built from all 24
files on 2026-12-31 in 32 minutes. `FILE_OBJECT_UNIX_SOCKET` takes the `UnixSocket` kind
here too: `File` falls from 1,510,100 to 1,503,935 and `UnixSocket` rises from 16,157 to
**96,755**, so 6,165 nodes were relabelled and 74,433 sockets reach the graph for the first
time, through connects and accepts that were gaps. 458,513 writes and 738,513 reads move to
`SocketWrite` and `SocketRead` to the unit, and 77,848 `ConnectUnix` and 16,500 `AcceptUnix`
edges are new, which takes the graph to 3,387,996 nodes and 22,879,623 edges. E5 has no
`EVENT_CREATE_OBJECT` on a socket, so `SocketCreate` is zero here where it is 324,854 on E3.
The recall is the same **13 of 13**, with 0 false presences, over 194,282 nodes.

**And its privilege transitions became edges, once the field they are in was read,** in a build
of all 24 files on 2027-01-01 in 33 minutes. CDM20 keeps an event's call in `names`, an array,
where CDM18 keeps it in `name`, and the adapter read only the second: the build before this one
mapped not one of E5's principal changes while E3 gained 63,182 edges from the same code.

`EVENT_CHANGE_PRINCIPAL on Process` falls from **389,354 to 35,264** -- the calls that failed and
the ids left alone -- and the 354,090 mapped give **182,610 `RunsAs` and 171,480 `RunsAsGroup`**
edges over **27 `User` and 27 `Group` nodes**. The graph is 3,389,046 nodes and 23,033,580 edges:
1,050 more nodes, which is the 54 identities and 996 processes that no other edge reached, and
153,957 more edges, since 200,133 of the 354,090 were identical in source, destination, kind and
timestamp and were collapsed, keeping every source offset. **Severed nodes fall from 815,359 to
768,834**, inbound by 46,933 and outbound by 54,311. The recall is the same **13 of 13**, with 0
false presences.

The same rename had kept `aue_socketpair` from matching anything, so no socket pair in a CDM20
trace had ever been linked. That is fixed in the same build, and its effect is inside the
severance fall above rather than beside it: both changes move the same figures, and telling them
apart would take a build with one of them alone.

**And every process it could name gained the user it was started under,** built from all 24
files on 2027-01-02 in 34.4 minutes. `RunsAs` goes from 182,610 to **888,921** over the same
**27** users -- 706,311 more, one per subject whose principal and start time the trace gives
-- taking E5 to 3,389,064 nodes and 23,809,295 edges. The recall is the same **13 of 13**
with 0 false presences.

**Where E3 lost 338 subjects, E5 loses 678,684,** and the reason is that this is 24 files of
122. 440,594 subjects name a principal no record in those 24 defines, 238,084 carry a start
time of zero or less -- 40% of the subjects in the first file alone -- and 6 have a principal
with no readable uid. Each is an ownership edge the trace asserted and this read could not
make, so each severs its process on the inbound side: **severed nodes go from 768,834 to
1,079,522**, 310,688 more processes whose history an answer will now call incomplete. That
number is the measurement of what a partial trace costs, not a regression: those processes
always had an unknown owner, and until this read the graph had no way to say so.

**And its signals and attribute changes became edges,** in snapshot format 16, built from
all 24 files on 2027-01-01 in 33.5 minutes. The 4,483 `EVENT_SIGNAL` records with a target
give `Signal` edges and the 71,712 `EVENT_MODIFY_FILE_ATTRIBUTES` give `ChangeAttributes`:
3,389,055 nodes and 23,110,484 edges, so nine entities and 73,869 edges more than before,
where 2,326 of the 76,195 records agree with another in source, target, kind and time. E5
leans the other way from E3 on which call does this -- `aue_chown` 4,158 against `aue_chmod`
38 in the first file, where E3 has 4,727 chmods -- and the one kind covers both. The 2,773
signals and 7,409 changes whose subject or object no record defines stay unmapped. The
recall is the same **13 of 13**, with 0 false presences.

**And its hard links became edges,** in snapshot format 15, built from all 24 files on
2027-01-01 in 31 minutes. The 3,035 `EVENT_LINK` records whose object is known give 3,035 `Link`
edges -- the graph goes to 23,036,615 edges and no new node -- and the 11 whose object no record
defines stay unmapped, as they were. The recall is the same **13 of 13**.

**Here the links brought names with them, where on E3 they brought almost none.** File names go
from 407,389 of 335,724 files to **407,839 of 336,161**: 450 names over 437 files that nothing
else named that way. E3's 2,986 links are log rotation, and a rotated file is opened by each of
its names anyway, so only two names there were new; E5's name files no other event does. The
edge is worth having either way -- it is what says which process made the name -- but the two
traces disagree about whether the name is.

The first build of all 24 files at format 13 produced no `UnixSocket` at all, which is what
found the second half of the change: a CDM20 event names an END of a channel, never the
channel, and the ends were made `Pipe` whatever their channel was. The kind on the object
never reached the graph. `docs/design.md` carries the rule the ends follow now.

The figures below are from the first build of all 24 files.

- **The first attack is answered in 7 nodes and is complete.** `why
  addr:4.21.51.250:80` gives the POST, the implant's server, the nginx worker and
  its callback, with nothing severed. The 266,783 above is not that attack.
  ta1-cadets-3 contacted the same address at 02:14 UTC that night, and the address
  selects both; `--host ta1-cadets-1` leaves the attack alone. The report does not
  describe the other contact. It does say the implant was tested on that host, on the
  evening before the first attack. From the first file, 100 and 116 alone the scenario
  is 8 nodes, with the same 4 of 4.
- **The second attack is found inside a large answer.** Its two callbacks have
  68,872 and 123,749 nodes behind them, 2.1% and 3.8% of the graph. Each holds that
  host's own read of `/etc/passwd`, at 14:32:40 and 15:31:27 UTC. nginx had been
  restarted the day before, and on ta1-cadets-2 the answer follows that back
  through `sudo service nginx restart` and `-bash` to an SSH login, and so to what
  led to those. Both
  answers are severed at some nodes.
- **The report's pid is right.** The attacker's `getpid` answered 29481, and that
  is the pid the trace gives the worker.
- **Four labels are local port numbers,** such as `128.55.12.75:34919`. CADETS
  recorded those connections without their local address, so nothing can match
  them. `aetia eval` leaves such labels out of the denominator and names them.

### What it does not say

- Labels were transcribed after the attacks had been located in the trace. Each
  rests on the report's own words, which `as_written` quotes.
- Two of the 13 are the anchors themselves, and the POST and nginx's own address
  are two ends of one connection. Fewer than 13 separate things were found.
- Recall says nothing about the unlabelled nodes, and most of the second answer is
  ordinary activity.
- The absence is weak evidence. An address nothing contacted leaves no record, and
  neither would a misspelt one.
- A process keeps the name of the first program it started, and its line names the last
  one after it. The nginx process that ran `limits` first reads as `limits`, then nginx.

To repeat it:

```
aetia build ta1-cadets-1-e5-official-2.bin ta1-cadets-1-e5-official-2.bin.{95..117} --out e5.aetia
aetia eval --snapshot e5.aetia --labels eval/cadets-e5.json
```
