<h1><img src="assets/aetia-lockup-black.svg" alt="Aetia" width="320"></h1>

A provenance substrate for security telemetry. It builds a reproducible
provenance graph from a supported source, answers five causal queries over
it with evidence-carrying results, exports an answer as GraphML for other
tools to read, and measures its own behaviour through a benchmark harness.

Two properties carry the project's weight, and both are enforced by tests
rather than prose: **a traversal respects time**, and **a dropped record is
counted, never silently discarded**.

Source: [github.com/sxjalxo/Aetia](https://github.com/sxjalxo/Aetia)

## Writing

- [Why we refused CPR merging, and count dropped telemetry instead](why-we-refused-cpr-merging.md)
  — where the line between lossless and lossy graph reduction sits, and what
  replaces the reduction we declined.
- [Why adding one node kind breaks the snapshot format](why-adding-one-node-kind-breaks-the-format.md)
  — the model could not represent a group identity, so a privilege drop was
  counted as damage. What the format break cost, and what it buys.

## Documents

| | |
|---|---|
| [Using Aetia](usage.md) | The commands, what each does, and the crate layout |
| [The real-dataset run](e3-run.md) | The E3 CADETS figures, the edge-deduplication measurement, and what the attribute conflicts turned out to be |
| [The Sysmon runs](sysmon-run.md) | The Windows adapter on a real `.evtx` file and on one that three machines forwarded to, and what that does not establish |
| [Limitations](limitations.md) | What has not been built, and what the published figures cannot be read as |
| [Design](design.md) | The full design, including the deferred-checkpoint roadmap |

`Limitations` is the one to read first if you are deciding whether to trust
a number from this project. It is written to be read against the figures,
not around them.
