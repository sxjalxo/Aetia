---
title: "Why we refused CPR merging, and count dropped telemetry instead"
description: "Aetia takes a 3.6x lossless edge reduction on the DARPA E3 trace and then stops. This is where that line sits, and what replaces the reduction we declined."
---

# Why we refused CPR merging, and count dropped telemetry instead

*Aetia v0.3.0. Every figure below is measured, and the measurement is named.*

Provenance graphs from system telemetry get large fast. The DARPA
Transparent Computing E3 CADETS trace is 13.9 million records. Read it
naively and you get 6.3 million edges, which is where most of the
literature reaches for log reduction.

We took a 3.6x reduction and then stopped on purpose. This is about where
that line sits and why.

## What we shipped

Duplicate-edge collapse. Two edges merge when they agree on source,
destination, kind, **and timestamp**. The E3 trace:

| | |
|---|---|
| Records read | 13,911,713 |
| Events seen | 12,915,596 |
| Mapped to edges | 6,336,441 |
| Edges after collapse | **1,761,817** |
| Nodes | 503,726 |
| Snapshot | 159,871,472 bytes (format 6) |

The snapshot size is the one figure above that is tied to a particular
format; the graph figures are not. The same three inputs rebuilt at formats
7, 8 and 9 gave the same 503,726 nodes and 1,761,817 edges each time, which
is the only claim those rebuilds were run to support.

That is 3.6x fewer edges. The important part is what it costs: nothing.
Every `source_offset` survives the collapse, so any edge still points back
at every byte range in the original log that produced it. Edges that differ
in time are never merged, so a traversal that respects time sees exactly
what it would have seen before.

## What we refused

CPR-style merging and redundant-dependency elimination, the two techniques
that would take the reduction further.

Both work by discarding causal structure, on the argument that what they
discard is either recoverable later or not interesting in the first place.
That argument may well be right. It is also not an argument we have made,
and our 3.6x does not make it for us.

This is the distinction we keep coming back to: **a technique that discards
nothing is no licence for one that does.** They are not points on the same
curve. Duplicate collapse succeeded precisely because it was lossless, so
its success says nothing about whether lossy reduction is acceptable here.
Each of those would need its own argument, against its own adversarial
dataset, and neither has one yet.

```
6,336,441 mapped events
    |
    |-- duplicate-edge collapse  ------>  1,761,817 edges   (shipped)
    |     every source_offset survives     3.6x, discards nothing
    |     edges differing in time
    |     are never merged
    |
    `-- CPR merging,              ------>  REFUSED
        redundant-dependency              discards causal structure on the
        elimination                       argument that it is recoverable
```

So they stay deferred. Not as a backlog item somebody will get to, but as a
decision with a reason attached. [Limitations](limitations.md) records it in
terms, including that nobody should add either as the correction of an
oversight.

## The thing that replaces it

If you will not discard data quietly, you have to account for the data you
do lose. Not estimate it. Count it.

Aetia publishes three fidelity counters, and keeps them in three different
units so they can never be quietly summed:

- `values_dropped` — source attribute **values** read, not convertible,
  discarded
- `assumed_records` — **records** read under an explicit fallback assumption
- `weakly_keyed_entities` — **entities** whose identity rested on a weak key

Three facts, three units, never added together, never compared.

### Where a value is counted

```
CDM record
    |
    |-- structural read (uuid, type)
    |     `-- fails ----------------->  unsupported / malformed   [records]
    |
    `-- attribute read, through one gate
          |
          |-- absent, or null ------->  nothing counted
          |                             (nothing was there to lose)
          |-- converts -------------->  stored on the node
          `-- present, unconvertible ->  values_dropped           [values]
```

Every attribute read goes through that gate. The gate's type has two
variants and no default, so a read either names a counter or names an
exemption with a written reason. There is no third option, which means a
new read cannot be added that silently accounts for nothing. Grepping for
the exemption constructor gives you the complete list of reads the gate
does not count, each carrying why.

Today that list has one entry, and its reason is that the value is counted
somewhere else.

### The number, and what it is worth

On the full E3 trace, `values_dropped` is **0**. Every attribute value the
adapter read was usable.

Two things are worth saying about that zero, because a zero is the easiest
number in the world to publish dishonestly.

**First, it is measured, not assumed.** The counter started non-zero. An
earlier version reported 9,740 dropped values, which turned out to be 9,739
ports and one `userId` that the adapter was reading wrongly. Fixing the
adapter is what moved it to zero. A zero from a counter that has never
fired is a different claim from a zero from a counter that fired, got
diagnosed, and stopped.

**Second, the API will not let a build produce a zero without claiming it.**
A snapshot that declines to say is distinguishable from one that says zero.
"We counted and found none" and "we did not look" are different states, and
conflating them is how fidelity claims rot.

### What it took to make the coverage honest

The audit covers nine attributes today. Getting there was less glamorous
than it sounds. Eight of those nine are an entity's. The ninth is an
event's, and for a while it was the hole in the floor: the only attribute
read on the event path, read in the pass that holds no counter, so a value
that was present and of the wrong type reached nothing at all.

We shipped that as a documented exemption first, because the counter it
needed did not exist yet. Then we built the counter. The fix was to take
the count in the first pass, which already visits every event record, so
counting cost no new state.

It also surfaced an over-count we chose to disclose rather than prevent: a
record the second pass rejects for any reason is counted there **and**
contributes its unusable attribute here. One record, two counters. The
three-units rule permits it, and an entity record already showed the same
shape. We document it instead of hiding it.

## What this costs us

Honest accounting is not free, and the refusals have a price.

We have no precision@k and no ranking that would make it definable. The
ground truth labels only name what the incident report happened to record,
so an unlabelled entity inside a query result is unlabelled, not wrong.
Calling it a false positive would be inventing a negative class we do not
have. Our evaluation is therefore recall against labelled entities: **7 of
7, in 1 of 4 scenarios**, over a 7,301-node result. The other three
scenarios are absent from the dataset, which we say rather than averaging
over.

That is a less impressive table than a precision/recall grid. It is the one
the data supports.

## Where this leaves the project

Aetia is 11 crates and roughly 40,800 lines of Rust, with no database, no
graph framework and no async runtime, 1,009 tests passing in debug and
release, and a committed benchmark baseline that CI enforces. Three
adapters: DARPA TC E3 CADETS, Linux auditd, and Windows Sysmon. Five causal
queries, whose answers carry severed frontiers instead of calling a
data-starved node a root.

An earlier version of this page named three things as the honest remaining
distance: a Windows adapter, another dataset family, and an interchange
path. Two of the three have since shipped, and saying what they turned out
to be worth is more useful than moving the goalposts quietly. The Windows
adapter reads finished `.evtx` files only, not a live channel, and its
evidence is the weakest of the three: one 50-record file, with 37 of those
records declared unsupported on purpose, and the logs of three machines set up
to test it. The interchange path is a GraphML
export of a query answer, verified by a parser rather than by string
matching, and it carries a seventh independently versioned document.

What remains is another dataset family, live reading for Sysmon, and the
fact that Linux is still the only deployment: an auditd log is a Linux
artifact, and one of our own log-rotation checks is disabled on Windows
because NTFS tunneling defeats the only identity signal available there.
None of that is blocked by the foundation, which is the same thing we said
last time and is still the part most in need of being proved wrong.

If you work on provenance, causal analysis, or DFIR tooling, the part I
would most like to be argued with about is the refusal. If you think
CPR-style reduction is defensible on adversarial traces, I would genuinely
like to read the argument, because we could not make it.

The code is at
[github.com/sxjalxo/Aetia](https://github.com/sxjalxo/Aetia), and
[Limitations](limitations.md) is where the figures above are bounded.
