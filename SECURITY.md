# Security policy

## Reporting a vulnerability

Please don't open a public issue for a security problem.

Use GitHub's private reporting:
[open a draft advisory](https://github.com/sxjalxo/Aetia/security/advisories/new).
That channel is visible only to the maintainer until an advisory is published.

Include what you need to reproduce it: the input, the command line, the commit,
and what you observed. A proof-of-concept input file helps more than anything
else. If the input is large, a generator for it is fine.

This is a one-maintainer project, so there is no response-time guarantee. I will
acknowledge a report as soon as I see it and tell you what I think the severity
is and when I expect to have a fix.

## Supported versions

Only the latest release and `main` are supported. Aetia is still at `0.x`, so
there are no backports to older tags.

| Version | Supported |
|---|---|
| 0.9.x | yes |
| < 0.9 | no |

## What counts as a vulnerability here

Aetia parses telemetry that it has no reason to trust. A CDM Avro container, a
Linux audit log or a Windows Sysmon `.evtx` file can come from a compromised
host, which means the input is attacker-controlled by assumption. So the
following are in scope:

- A panic, hang, unbounded allocation or out-of-bounds access reachable from a
  malformed or hostile input file, in any of the three adapters.
- The same reachable from a crafted `.aetia` snapshot. Section checksums catch
  accidental corruption; they are not an authentication boundary, and the
  snapshot is read through a memory map, so a deliberately malformed one is
  worth reporting.
- Any path by which a query answer silently loses records instead of reporting
  a severed frontier or an incomplete result. Aetia's whole claim is that it
  does not do this, so a case where it does is a serious bug in its own right,
  whether or not an attacker can reach it.
- Anything that writes outside the output path given on the command line. A
  snapshot is written to `.aetia-<process id>-<n>.tmp` in the same directory and
  then renamed, which is intended.

Out of scope:

- Running out of memory or disk on an input genuinely larger than the machine.
  Aetia reads whole files, and a read-once auditd build holds its entire input
  in memory; that limit is documented, not a vulnerability.
- Incorrect modelling of an event type. That's a correctness issue, so please do
  file it as a normal issue.
- Anything in `bench/`, `eval/` or the fixtures, which take trusted local input.

Not decided either way: `aetia build --source auditd --follow` keeps three
things that grow with what the log names, so a log carrying enough of them can
exhaust memory. They are unbounded by choice and still are; what the build
report prints is the size of each, on the `retained:` line, so the growth is
visible while a read is running rather than only inferable after it. Measured
on 1,000,000-line logs, each against its own control: a machine named by
`node=` costs about 930 bytes, a distinct drop reason about 293, and a serial
range about 38. The machines are the expensive ones and were the ones the
report did not mention: a 110 MiB log naming two million of them, which mapped
not one record, peaked at 1.9 GiB. Their identity tables are now made only for
a machine that has something to key, which took about a fifth off that. The unframed-buffer bound now caps the related
no-newline case, but it bounds memory rather than time: a slow writer emitting
unterminated bytes can hold a follow open for a long while before the bound
fires. `docs/limitations.md` describes both. They are neither excluded above
nor promised as in scope. A researcher who finds one should report it
privately, as for anything else here.

## Disclosure

Report privately, and give me a chance to ship a fix before publishing. Once a
fix is released I'll publish the advisory and credit you unless you'd rather
not be named.
