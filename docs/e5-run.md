# The E5 run

The first real CDM20 records through the reader. It covers one file of 122, so it
says how the reader handles real CDM20 and nothing about finding an attack.

## What was read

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

- **Unix sockets.** CADETS reports a connected unix socket as a file of type
  `FILE_OBJECT_UNIX_SOCKET`, and nothing in the log links its two sides. 170,387
  sends, receives, connects and accepts on files are counted as unsupported and
  mark the process severed.
- **`EVENT_FLOWS_TO`,** 246,646 of them, each naming the same object twice.
- **The rest of the unsupported events** are mostly opens, closes, seeks and
  process changes, which describe access and not influence.

## What this run cannot say

There is no recall figure. The two CADETS attacks in the ground truth are on 16
and 17 May, and this file ends on 7 May. The whole trace is about 34 GB
compressed and has not been read, and a file from the middle of it would lack the
entities defined before it.
