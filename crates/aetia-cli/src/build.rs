use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::{Path, PathBuf};

use aetia_auditd::{
    AuditdCounts, AuditdSource, FollowBounds, StreamEnd, ADAPTER_VERSION as AUDITD_VERSION,
};
use aetia_cadets::{AttrLoss, CadetsSource, ADAPTER_VERSION as CADETS_VERSION};
use aetia_graph::{Graph, GraphBuilder, PushOutcome};
use aetia_model::{EdgeKind, Event, InputRecord, NodeKind, Source, SourceError};
use aetia_sysmon::{SysmonSource, ADAPTER_VERSION as SYSMON_VERSION};

use crate::cli::{CliError, SourceKind};
use crate::render::visible;
use crate::time::format_rfc3339;

/// `Kind n` for each kind that occurs, or `none`.
///
/// The per-kind counters travel inside every snapshot and were printed by
/// nothing, so there was no way to see how many `PipeWrite` edges a build
/// produced. Zero-count kinds are left out: a run of zeroes would bury the
/// numbers that matter.
fn kind_breakdown<'a>(counts: impl Iterator<Item = (&'a str, u64)>) -> String {
    let parts: Vec<String> = counts
        .filter(|(_, n)| *n > 0)
        .map(|(name, n)| format!("{name} {n}"))
        .collect();
    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join("   ")
    }
}

/// What a build does with its input, as against where the input is and
/// which reader opens it.
///
/// These five travelled as positional parameters until two pairs of them
/// could be transposed with nothing to catch it: `strict` and `dedupe`, both
/// `bool`, and `limit` and `follow`, both `Option<u64>` though one is a
/// record cap and the other an idle timeout in milliseconds. The bools were
/// the worse pair, because `dedupe` is persisted into the snapshot's report,
/// so a swap would have changed what a snapshot claims about itself while the
/// whole suite still passed.
///
/// `inputs`, `out` and `kind` stay positional. They are distinctly typed, so
/// a transposition there does not compile, and every call has to supply them.
///
/// `BuildOptions::default()` is a lenient, unbounded read with no schema, no
/// follow and no edge de-duplication. That is what most tests want, and it is
/// deliberately NOT what `aetia build` does: the command de-duplicates unless
/// `--no-dedupe` is passed, so `main` names every field rather than starting
/// from the default.
#[derive(Debug, Clone, Copy, Default)]
pub struct BuildOptions<'a> {
    /// Abort the build, writing no snapshot, on input that is not clean. What
    /// that covers differs by adapter: see `build_cadets`, `build_auditd` and
    /// `build_sysmon`. Unsupported records and duplicates are never fatal.
    pub strict: bool,
    /// Stop after this many source records. For auditd a source record is a
    /// log line, and one audit event spans several. Refused for Sysmon.
    pub limit: Option<u64>,
    /// A reader schema for the Avro datum stream. CADETS only.
    pub schema: Option<&'a Path>,
    /// Collapse edges identical in source, destination, kind and timestamp.
    pub dedupe: bool,
    /// Follow a growing log. The value is the idle bound: stop after this many
    /// milliseconds with no new bytes. `limit`, a rotation, a read error or
    /// unframed input also stop it. auditd only.
    pub follow: Option<u64>,
}

/// Ingest telemetry into a snapshot, returning the summary printed.
///
/// This refuses what no arm should see (an empty input list, `follow` or `-`
/// for anything but auditd, and the two together), then hands over to one arm
/// per adapter. What an arm refuses, what `strict` aborts on there and when
/// its snapshot is marked a truncated read are documented on the arm, beside
/// the code that does it: `build_cadets`, `build_auditd` and `build_sysmon`.
///
/// What the arms share is the tail once the source is open: see
/// `ingest_and_write` and `ingest`.
pub fn build(
    inputs: &[PathBuf],
    out: &Path,
    kind: SourceKind,
    opts: BuildOptions,
) -> Result<String, CliError> {
    // clap enforces this on the command line; a library caller gets an error
    // rather than an index panic.
    if inputs.is_empty() {
        return Err(CliError::Ingest("no input files were given".to_string()));
    }
    if opts.follow.is_some() && !matches!(kind, SourceKind::Auditd) {
        return Err(CliError::Ingest(
            "--follow is only supported for --source auditd: the CADETS and Sysmon readers need \
             the whole input before they can map it (CADETS indexes every entity first; an evtx \
             file is a chunked binary container, not an appendable text stream), so a tail would \
             misreport what is not there yet. Read the finished file without --follow, or bound a \
             CADETS read with --limit"
                .to_string(),
        ));
    }
    // Anywhere in the list, so `-` beside a file is refused for what it is
    // rather than opened as a path. auditd with two inputs is refused by
    // `build_auditd`.
    let piped = inputs.iter().any(|p| p.as_os_str() == "-");
    if piped && !matches!(kind, SourceKind::Auditd) {
        return Err(CliError::Ingest(
            "reading `-` is only supported for --source auditd: the CADETS and Sysmon readers \
             need the whole input before they can map it (CADETS indexes every entity first; an \
             evtx file is a chunked binary container), and a stream cannot be read twice. Write \
             the stream to a file and build from that"
                .to_string(),
        ));
    }
    if piped && opts.follow.is_some() {
        return Err(CliError::Ingest(
            "`-` cannot be combined with --follow: a pipe is not a file, so it has no length, no \
             stable offset and no identity, which is what follow's rotation and idle bounds are \
             defined over. A pipe already blocks until its writer closes; bound it with --limit"
                .to_string(),
        ));
    }
    match kind {
        SourceKind::Cadets => build_cadets(inputs, out, opts),
        SourceKind::Auditd => build_auditd(inputs, out, opts),
        SourceKind::Sysmon => build_sysmon(inputs, out, opts),
    }
}

/// Everything after the source is open: drive its events into the builder,
/// freeze, write the snapshot. Returns the graph and the unsupported-event
/// reasons, counted verbatim.
///
/// Deliberately generic over `Source` and deliberately NOT given the
/// pre-flight. CADETS has a two-pass index; auditd has line and group
/// conservation counts. Neither belongs in the trait, and widening `Source`
/// to hold one adapter's idea of a pre-flight is how a seam becomes a hole.
// One parameter per fact about the build. `build` above bundles the same
// pattern into `BuildOptions`, and what separates them is reach: this one is
// private with three production callers, all in this file, each destructuring
// a `BuildOptions` at the top of the same function, so the names a
// transposition would swap are in view. `build` is the public entry point the
// CLI and dozens of tests call, where they were not.
#[allow(clippy::too_many_arguments)]
fn ingest_and_write<S: Source>(
    source: &mut S,
    out: &Path,
    adapter_version: &str,
    strict: bool,
    limit: Option<u64>,
    truncated: bool,
    judge: impl Fn(&S) -> Result<bool, CliError>,
    dedupe: bool,
    inputs: Vec<InputRecord>,
) -> Result<Ingested, CliError> {
    let mut builder = GraphBuilder::new(source.name(), adapter_version);
    // Records the limit, so a bounded build is never mistaken for a full one.
    // The adapter already stops at N records, so this can never reject an event.
    //
    // For an auditd build, however it is read, the reader's N counts framed
    // LINES and this backstop counts mapped EVENTS, so it is a backstop only if
    // events never exceed lines, and today they cannot: `map_group` yields at
    // most one event per arm except `map_open`, which yields up to two but
    // needs a SYSCALL and a PATH line, and unparseable lines spend the reader's
    // budget without yielding any. A rejection here would be dropped (lenient)
    // or fatal (strict) with no drop counter and no line in the auditd report,
    // so a new event-producing arm in `map_group` must keep events <= lines.
    if let Some(n) = limit {
        builder = builder.with_limit(n);
    }
    // The adapter's own pre-flight already knows this; the trait does not,
    // and widening it for one adapter's concept is how a seam becomes a hole.
    if truncated {
        builder.mark_truncated();
    }
    if dedupe {
        builder.dedupe_edges();
    }
    builder.set_inputs(inputs);

    let (reasons, malformed) = ingest(source.events(), &mut builder, strict)?;
    // Whether the read was cut short, or is refused, where only the pass can
    // tell. A refusal here is before the write, so an existing snapshot stays.
    // Sound because the borrow `source.events()` took ends with
    // the statement above -- `source.fidelity()` below relies on the same
    // thing. A pre-pass flag cannot express "complete unless the stream
    // ended badly", which is what a pushed stream needs.
    if judge(source)? {
        builder.mark_truncated();
    }

    for (side, reason) in source.severed() {
        builder.note_severed(side, reason);
    }

    let fidelity = source
        .fidelity()
        .map_err(|e| CliError::Ingest(e.to_string()))?;
    // Strict asserts "this input is clean", and a record read under a
    // fallback assumption is not: a value the adapter GUESSED stands where
    // one it read should be. auditd reads a `SYSCALL` with no `arch=` against
    // the x86_64 table; Sysmon lets `SystemTime` stand in for a missing
    // `UtcTime`. Both are counted and visible in a lenient build, which is
    // the right default, but an input that needed either is not one strict
    // should accept.
    //
    // Checked here, on the shared counter, rather than in each adapter's own
    // arm: the three arms have drifted apart before, and a new assumption
    // anywhere is caught here by construction. Checked before the write, so a
    // refused build leaves no snapshot behind to be mistaken for a clean one.
    if strict && fidelity.assumed_records > 0 {
        return Err(CliError::Ingest(format!(
            "strict: assumed_records = {} while reading the input",
            fidelity.assumed_records
        )));
    }
    // Read BEFORE the freeze, which consumes the builder. Not persisted:
    // see the field in `aetia-graph`.
    let drops_without_attribution = builder.drops_without_attribution();
    let graph = builder.freeze(fidelity);
    graph.write_snapshot(out)?;
    Ok(Ingested {
        graph,
        reasons,
        malformed,
        drops_without_attribution,
    })
}

/// What one ingest produced. A struct rather than a tuple because the third
/// member is a bare count whose meaning no position conveys.
#[derive(Debug)]
struct Ingested {
    graph: Graph,
    reasons: BTreeMap<String, u64>,
    /// Why records were malformed. Printed for Sysmon: CADETS reports its own,
    /// and auditd yields none.
    malformed: Malformed,
    /// Drops that named nothing, so the severance figures could not move for
    /// them. Build report only.
    drops_without_attribution: u64,
}

/// Why records were malformed, for the first few distinct reasons.
#[derive(Debug, Default)]
struct Malformed {
    /// How many records gave each reason, and the offset of the first.
    by_reason: BTreeMap<String, (u64, u64)>,
    /// Records whose reason did not fit in the map.
    others: u64,
}

impl Malformed {
    /// A reason can quote the input, so a hostile one can make every reason
    /// different. The count is exact whatever this holds.
    const MAX_REASONS: usize = 10;

    fn note(&mut self, e: SourceError) {
        let (offset, reason) = match e {
            SourceError::Malformed { offset, reason } => (offset, reason),
            e => (0, e.to_string()),
        };
        if let Some((n, _)) = self.by_reason.get_mut(&reason) {
            *n += 1;
        } else if self.by_reason.len() < Self::MAX_REASONS {
            self.by_reason.insert(reason, (1, offset));
        } else {
            self.others += 1;
        }
    }

    fn render(&self) -> String {
        let mut s = String::new();
        for (reason, (n, first)) in &self.by_reason {
            // Offset 0 is a failure that named no record.
            let first = match first {
                0 => String::new(),
                r => format!(" (first at record {r})"),
            };
            let _ = writeln!(s, "  malformed records: {n} x {reason}{first}");
        }
        if self.others > 0 {
            let _ = writeln!(s, "  malformed records: {} x other reasons", self.others);
        }
        s
    }
}

/// `wrote`, node and edge totals, and the two kind breakdowns.
fn render_head(out: &Path, graph: &Graph) -> String {
    let c = graph.counts();
    let r = graph.report();
    format!(
        "wrote {}\n\
         nodes: {}   edges: {}\n\
         node kinds: {}\n\
         edge kinds: {}\n",
        out.display(),
        c.nodes,
        c.edges,
        kind_breakdown(
            (1..=NodeKind::COUNT as u8)
                .filter_map(NodeKind::from_u8)
                .map(|k| (k.name(), r.node_count_of(k)))
        ),
        kind_breakdown(
            EdgeKind::ALL
                .into_iter()
                .map(|k| (k.name(), r.edge_count_of(k)))
        ),
    )
}

/// The builder's own report: events seen, conflicts, severance, drops.
fn render_graph_report(graph: &Graph, drops_without_attribution: u64) -> String {
    let r = graph.report();
    let mut s = format!(
        "events seen: {}   mapped: {}   dropped: {}   malformed: {}   unsupported: {}\n\
         {}   kind collisions: {}   duplicate edges: {}\n\
         severed nodes: {} (inbound {}, outbound {}; a node both ways is counted once here \
         and in each direction)\n\
         unattributable drops: {} (attributions naming an entity no mapped edge ever named, \
         so the severance could not be placed on a node)\n",
        r.events_seen,
        r.events_mapped,
        r.events_dropped,
        r.events_malformed,
        r.events_unsupported,
        crate::inspect::conflict_line(r.attr_conflicts, &r.conflicts_by_attr),
        r.kind_collisions,
        r.duplicate_edges,
        r.severed_nodes,
        r.severed_inbound,
        r.severed_outbound,
        r.unattributable_drops,
    );
    // Without this, the two lines above read as covering every drop. They say
    // nothing of one that named nothing: the `Source` contract permits an
    // attribution-free drop, and the Sysmon adapter takes that option for every
    // drop it makes. `severed nodes` also counts entities with a side the log
    // never gives, which no drop put there. Printed only when it happened, and
    // silent at zero, where a denial would be noise.
    if drops_without_attribution > 0 {
        let _ = writeln!(
            s,
            "drops naming nothing: {drops_without_attribution} (of the {} dropped and {} \
             unsupported above, not of the line before this one). The adapter reported no \
             attribution for these, so the severance figures say nothing of them, however much \
             the input lost. Those figures count drops that named what was severed, and \
             entities with a side the log never gives. Distinct from `unattributable drops`, \
             where an attribution WAS given and could not be placed.",
            r.events_dropped, r.events_unsupported
        );
    }
    // Only when it happened, following `limit:` rather than `read:`. It is now
    // the default rather than something the operator asked for, so the line
    // carries more weight than it did as a flag's echo: it is where a reader
    // learns the collapse occurred at all. A line denying it would still be
    // noise, since `--no-dedupe` is the operator's own choice. Said here
    // because `duplicate edges` two lines up is counted before the collapse
    // and otherwise reads as larger than the edge count for no reason.
    if r.deduped {
        s.push_str(
            "EDGES DEDUPLICATED: edges identical in src, dst, kind and ts were collapsed into \
             one keeping every source offset, so `duplicate edges` above was counted before the \
             collapse and may exceed the edge count. No record was discarded.\n",
        );
    }
    s
}

/// `  unsupported events: N x reason`, one line per reason, in reason order.
///
/// The reasons are counted verbatim and never parsed, so this prints whatever
/// the adapter named. Every arm renders them identically, so the loop is here
/// once.
fn render_unsupported_reasons(reasons: &BTreeMap<String, u64>) -> String {
    let mut s = String::new();
    for (reason, n) in reasons {
        let _ = writeln!(s, "  unsupported events: {n} x {}", visible(reason));
    }
    s
}

/// What the ingest lost at ATTRIBUTE level, which no record counter can show.
/// CADETS only: the counts come from its index pass.
///
/// Printed even when nothing was lost: silence would leave "no line" and "no
/// loss" indistinguishable and make a measured zero unquotable.
fn render_attr_loss(l: &AttrLoss) -> String {
    let mut s = String::new();
    if l.total().value == 0 {
        let _ = writeln!(s, "attributes: every present value was usable (0 dropped)");
        return s;
    }
    let named: Vec<String> = l
        .named()
        .iter()
        .map(|(what, n)| format!("{what}: {n}"))
        .collect();
    let _ = writeln!(
        s,
        "ATTRIBUTES DROPPED: {} present value(s) could not be used ({}). Each record \
         still mapped and kept its node, so these losses appear in NO record counter \
         above: only the value is gone. An absent field, or one the producer wrote as \
         null, is not counted here.",
        l.total().value,
        named.join(", ")
    );
    s
}

/// What `--limit` did to an auditd read: of a finished log, or of a stream it
/// did not stop. Nothing for an unbounded read, nothing for a follow, which
/// reports its own stop as a `FollowEnd` instead, and nothing for a stream the
/// limit stopped, which its `StreamEnd` already says.
///
/// A free function over `AuditdCounts` for the same reason as
/// `render_follow_end`: both branches stay reachable from a unit test with
/// synthetic counts.
fn render_read_limit(a: &AuditdCounts, limit: Option<u64>) -> String {
    let mut s = String::new();
    let (Some(n), None) = (limit, a.follow_end) else {
        return s;
    };
    // Only the limit stop is the stream block's to report. A stream that
    // stopped any other way did not reach the cap, and is told so below.
    if a.stream_end == Some(StreamEnd::Limit) {
        return s;
    }
    if a.read_capped {
        // Whether a group was actually cut is now known, so it is stated
        // rather than assumed: the cap can land on a group boundary, and this
        // line used to describe a cut group either way. Which it is decides
        // whether the `damaged` tally on the groups line can be compared with
        // an unbounded run's, so it is the difference an operator acts on.
        let cut = if a.capped_mid_group {
            "The cap landed INSIDE a group. That group was accounted for from the lines it got, \
             so an event there can be thinner than the log supports: a SYSCALL whose PATH line \
             fell past the cap maps without the name it would have had, and is counted `damaged` \
             with everything the log really did truncate. At most one group is open at a time for \
             each machine the lines name, or in all if they name none, so the `damaged` count is \
             comparable with an unbounded run's to within that many."
        } else {
            "The cap landed on a group boundary, so no group was cut and every group counted here \
             got all the lines the log gave it. The `damaged` count is comparable with an \
             unbounded run's for the lines that were read."
        };
        let _ = writeln!(
            s,
            "CUT SHORT BY LIMIT: stopped after {n} lines; counts describe the bounded run, not \
             the whole log. {cut} The snapshot is a partial read."
        );
    } else {
        // Said rather than left silent: an operator who passed --limit and
        // sees no cut-short line should learn the cap was never reached, not
        // be left to infer it from the absence of a warning.
        let _ = writeln!(s, "limit: {n} lines (not reached)");
    }
    s
}

/// The stream block of a build report, empty for every other input. A free
/// function over `AuditdCounts` for the same reason as `render_follow_end`:
/// both branches stay reachable from a unit test with synthetic counts.
fn render_stream_end(a: &AuditdCounts) -> String {
    let mut s = String::new();
    if let Some(end) = a.stream_end {
        if end == StreamEnd::Eof {
            let _ = writeln!(
                s,
                "stream: stopped (eof) after {} lines; the stream ended, so the read is complete",
                a.follow_records,
            );
            // The verdict line CADETS builds and `inspect` print. A complete
            // auditd file build prints no `read:` line.
            s.push_str("read: complete\n");
        } else {
            let _ = writeln!(
                s,
                "stream: stopped ({}) after {} lines; the snapshot is a partial read",
                end.as_str(),
                a.follow_records,
            );
        }
        if a.invalid_utf8_lines > 0 {
            let _ = writeln!(
                s,
                "  {} line(s) could not be decoded and are counted unparseable. A read build \
                 rejects the whole file for one such byte; a streamed build rejects the line.",
                a.invalid_utf8_lines,
            );
        }
        if end == StreamEnd::Unframed {
            let _ = writeln!(
                s,
                "  more than {} bytes arrived with no line terminator, and were discarded",
                aetia_auditd::MAX_UNFRAMED,
            );
        }
    }
    s
}

/// The follow block of a build report, empty for a read build. A free
/// function taking `AuditdCounts`, like `render_auditd_counts`, so each
/// branch is reachable from a unit test with synthetic counts.
fn render_follow_end(a: &AuditdCounts) -> String {
    let mut s = String::new();
    if let Some(end) = a.follow_end {
        let _ = writeln!(
            s,
            "follow: stopped ({}) after {} lines; the snapshot is a partial read",
            end.as_str(),
            a.follow_records,
        );
        if a.partial_line_at_stop > 0 {
            s.push_str(
                "  a partial line was held when the read stopped, and discarded: it had no \
                 newline, so whether the writer had finished it is unknowable\n",
            );
        }
        if a.invalid_utf8_lines > 0 {
            let _ = writeln!(
                s,
                "  {} line(s) could not be decoded and are counted unparseable. A read build \
                 rejects the whole file for one such byte; a followed build rejects the line.",
                a.invalid_utf8_lines,
            );
        }
        if end == aetia_auditd::FollowEnd::Unframed {
            let _ = writeln!(
                s,
                "  note: {} bytes accumulated with no line terminator, so the read stopped \
                 rather than hold an unterminated line without bound. A log this far from \
                 line-oriented is probably not an auditd log.",
                aetia_auditd::MAX_UNFRAMED,
            );
        }
        if end == aetia_auditd::FollowEnd::Idle {
            s.push_str(
                "  note: a rotation that renames the log rather than truncating it is \
                 indistinguishable from a quiet log, and stops here as `idle`.\n",
            );
        }
    }
    s
}

/// The auditd adapter's own counts: line and group conservation, the identity
/// counters, the timestamp range, and whether the pass was drained.
///
/// A free function taking `AuditdCounts` rather than code inline in
/// `build_auditd`, so that every branch is reachable with synthetic counts.
/// One of them cannot be reached through `build_auditd` at all: a pass that
/// was not drained.
///
/// The range is rendered as RFC 3339, not as the bare `i64`. A bare integer
/// carries no unit, so an adapter building `Timestamp` on the wrong scale reads
/// as plausible — which is exactly how the auditd adapter shipped four tasks in
/// milliseconds against a nanosecond type. A date is self-checking: the wrong
/// scale says `1970-` on the first look.
fn render_auditd_counts(a: AuditdCounts) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "auditd: lines: {}   unparseable: {}   grouped: {}",
        a.lines, a.unparseable_lines, a.grouped_lines
    );
    let _ = writeln!(
        s,
        "groups: {}   mapped: {}   gaps: {}   damaged: {}   reopened serials: {}",
        a.groups, a.mapped_groups, a.gap_groups, a.unsupported_groups, a.reopened_serials
    );
    let _ = writeln!(
        s,
        "path-only files: {}   pid generations: {}",
        a.weakly_keyed_entities, a.pid_generations
    );
    // Sizes of what is kept for the life of the read and never pruned. A file
    // read bounds them by its own length; a follow or a stream does not. The
    // serials are kept as unbroken ranges, so the ranges are the memory
    // figure: a second one means a gap in the serials. `reopened serials`
    // above counts events and tracks neither. The set holds DISTINCT serials
    // displaced by a later group, so it trails the group count by the one
    // group the end of input closes, and a repeated serial adds nothing.
    let _ = writeln!(
        s,
        "retained: machines: {}   closed serials: {} in {} {}   drop reasons: {}",
        a.machines,
        a.closed_serials,
        a.closed_ranges,
        if a.closed_ranges == 1 {
            "range"
        } else {
            "ranges"
        },
        a.drop_reasons
    );
    match (a.first_ts, a.last_ts) {
        (Some(first), Some(last)) => {
            let _ = writeln!(
                s,
                "timestamp range: {} .. {} (file order, not min and max; a reversed range means \
                 rotated files were concatenated newest-first)",
                format_rfc3339(first),
                format_rfc3339(last)
            );
        }
        // A measurement that could not be taken is reported absent, never as
        // zero: `0 .. 0` would read as the epoch, a measured instant.
        _ => s.push_str("timestamp range: none (no group had a representable timestamp)\n"),
    }
    if !a.drained {
        s.push_str(
            "INCOMPLETE: the event stream was not read to the end, so every auditd count \
             above describes only part of the input.\n",
        );
    }
    s
}

/// The file name, or the full path only when there is none. Used for the
/// manifest and for messages, so neither carries one machine's directory layout.
fn display_name(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string())
}

/// The CADETS arm: index every entity, judge the index, then map the events.
///
/// Several inputs are read as one logical trace. `limit` bounds both passes to
/// the first N source records of the whole trace.
///
/// A read that cannot be trusted at all fails the build, strict or not: inputs
/// of different CDM releases, an unrecognised schema namespace, or a stream
/// whose first `CDMVersion` contradicts the release it was opened as.
///
/// With `strict`, these abort the build and no snapshot is written:
///
/// - from the index, before anything is mapped: a truncated read, an entity
///   whose kind the input contradicts itself about, a malformed record, and
///   inputs given out of stream order;
/// - from `ingest`: a malformed record that only the second pass can see, such
///   as an event with no readable type, and an event the graph rejects.
///
/// Unsupported records and duplicates are counted and printed, never fatal:
/// real traces are full of both.
///
/// A truncated read here is a decode error that ended the stream. Lenient, the
/// snapshot is written, marked truncated, and the summary says PARTIAL. A
/// `limit` that cuts the input does NOT mark it truncated: the limit is
/// recorded on its own and the summary says `CUT SHORT BY LIMIT`.
fn build_cadets(inputs: &[PathBuf], out: &Path, opts: BuildOptions) -> Result<String, CliError> {
    // Named rather than `..`, so a sixth option forces a decision here
    // instead of being silently ignored. `follow` is already refused for
    // CADETS by `build`, which is the only caller.
    let BuildOptions {
        strict,
        limit,
        schema,
        dedupe,
        follow: _,
    } = opts;
    let mut source = CadetsSource::open_limited(inputs, schema, limit)?;
    let index = source.index_counts();

    // Strict asserts "this input is clean". This is the index's half of it;
    // `ingest` holds the rest. Under `--limit` this judges only the first N
    // records, the same prefix both passes read.
    if strict {
        let bad = [
            // First: a decode error also counts as malformed, and "truncated"
            // is the more useful name for it.
            (u64::from(index.truncated), "truncated"),
            (index.kind_conflicts, "kind_conflicts"),
            (index.malformed, "malformed"),
            (u64::from(index.out_of_order.is_some()), "out_of_order"),
        ];
        if let Some((n, what)) = bad.iter().find(|(n, _)| *n > 0) {
            // A refusal that only says `malformed = 1` tells the operator the
            // input is damaged and nothing about how, while the index holds the
            // reason. Both of these causes populate it.
            let mut why = String::new();
            if matches!(*what, "truncated" | "malformed") {
                let mut rs: Vec<_> = source.index_malformed_reasons().iter().collect();
                rs.sort();
                for (reason, k) in rs {
                    let _ = write!(why, "; {k} x {reason}");
                }
            }
            return Err(CliError::Ingest(format!(
                "strict: {what} = {n} while indexing the input{why}"
            )));
        }
    }

    let inputs_recorded: Vec<InputRecord> = inputs
        .iter()
        .zip(source.input_record_counts())
        .map(|(p, &records)| InputRecord {
            // The file name, not the full path: a manifest is evidence about
            // the trace, not about one machine's directory layout.
            name: display_name(p).into(),
            records,
        })
        .collect();

    let Ingested {
        graph,
        reasons,
        drops_without_attribution,
        ..
    } = ingest_and_write(
        &mut source,
        out,
        CADETS_VERSION,
        strict,
        limit,
        index.truncated,
        |_| Ok(false),
        dedupe,
        inputs_recorded,
    )?;
    let r = graph.report();

    let mut s = render_head(out, &graph);
    let _ = writeln!(
        s,
        "pass one: records: {}   entities: {}   unsupported: {}   malformed: {}   \
         duplicates: {}   kind conflicts: {}",
        index.records,
        index.entities,
        index.unsupported,
        index.malformed,
        index.duplicates,
        index.kind_conflicts,
    );
    s.push_str(&render_attr_loss(&index.attrs_lost));
    s.push_str(&render_graph_report(&graph, drops_without_attribution));
    if let Some((a, b)) = index.out_of_order {
        let _ = writeln!(
            s,
            "INPUTS OUT OF ORDER: input {} ({}) begins before input {} ({}) ends. Record ordinals therefore point at the wrong records. Shell globbing sorts `.bin.10` before `.bin.2`; pass the parts in stream order.",
            b + 1,
            display_name(&inputs[b]),
            a + 1,
            display_name(&inputs[a]),
        );
    }
    // The two count lines describe two passes over the same input, and a reader
    // takes them for independent totals. Rather than restructure the counters,
    // say what they are.
    s.push_str(
        "note: `pass one` and `events seen` are two passes over the same input, not \
         independent totals: a record whose envelope is damaged is counted malformed by \
         both, so one damaged record can appear as `malformed: 1` on each line. \
         `events seen` counts CDM `Event` records plus the records pass two could not \
         identify, not every record in the trace.\n",
    );
    let mut entity_reasons: Vec<_> = source.index_unsupported_reasons().iter().collect();
    entity_reasons.sort();
    for (name, n) in entity_reasons {
        let _ = writeln!(s, "  unsupported entity records: {n} x {name}");
    }
    // `malformed` is three causes in one number -- a decode error, a CDM20
    // record contradicting its own union index, and an unrecognisable envelope
    // -- and pass two names each of them while pass one printed none. Silent on
    // a clean trace, where the map is empty.
    let mut malformed_reasons: Vec<_> = source.index_malformed_reasons().iter().collect();
    malformed_reasons.sort();
    for (reason, n) in malformed_reasons {
        let _ = writeln!(s, "  malformed records: {n} x {reason}");
    }
    s.push_str(&render_unsupported_reasons(&reasons));
    if let Some(n) = r.limit_applied {
        if index.cut_short {
            let _ = writeln!(
                s,
                "CUT SHORT BY LIMIT: stopped after {n} source records; both passes read only \
                 those, so counts describe the bounded run, not the whole trace. The entity \
                 set is bounded too: an event whose subject or object is defined after record \
                 {n} counts as \"never defined\", which is expected here and is not evidence \
                 of a damaged input."
            );
        } else {
            let _ = writeln!(s, "limit: {n} source records (not reached)");
        }
    }
    if index.truncated {
        s.push_str(
            "READ TRUNCATED: a decode error stopped the Avro stream; nothing after it, in that \
             input or any later one, was read. This graph is PARTIAL, and its last malformed event is that \
             error, not a bad record.\n",
        );
    } else if index.cut_short {
        // "complete" means no decode error; printed under the CUT SHORT line on
        // a bounded run it would read as "the whole trace was read".
        s.push_str("read: no decode error (bounded by --limit, see above)\n");
    } else {
        s.push_str("read: complete\n");
    }
    Ok(s)
}

/// Refuses a read that found no audit record in what it was given, and under
/// `strict` one with any line that is not a record. An input of no lines at all
/// is a log with nothing in it yet, and is not refused.
fn refuse_unreadable(a: &AuditdCounts, strict: bool) -> Result<(), CliError> {
    let unframed = a.stream_end == Some(StreamEnd::Unframed)
        || a.follow_end == Some(aetia_auditd::FollowEnd::Unframed);
    let why = if a.grouped_lines == 0 && a.lines > 0 {
        format!(
            "none of the {} lines read is an audit record, which starts with `type=`, or with \
             `node=` and the name of a machine. If a syslog header comes first, remove it",
            a.lines
        )
    } else if a.lines == 0 && unframed {
        format!(
            "no line end in the first {} bytes: this is not an audit log",
            aetia_auditd::MAX_UNFRAMED
        )
    } else if strict && a.unparseable_lines > 0 {
        format!(
            "strict: unparseable = {} while reading the input",
            a.unparseable_lines
        )
    } else {
        return Ok(());
    };
    Err(CliError::Ingest(why))
}

/// The auditd arm: one input, read one of three ways. A finished log is read
/// once, a log still being written is followed (`follow`), or a stream pushed
/// down a pipe is read from stdin (`-`).
///
/// Several inputs and `schema` are refused. `limit` caps framed LINES on all
/// three, and one audit event spans several. No input manifest is recorded.
///
/// An input with lines and no audit record in them is refused, and nothing is
/// written.
///
/// There is no pre-flight check here, so `strict` acts in and after the one
/// pass, where on all three it aborts on an event the graph rejects, a line that
/// is not a record and a `SYSCALL` read without an `arch=`. A damaged group is an
/// unsupported record and does not abort. Nor does a truncated read of any of
/// the three.
///
/// The snapshot is marked a truncated read, under `strict` as without it:
///
/// - a finished log, when `limit` cuts it short;
/// - a followed log, always, whatever stops the follow;
/// - a stream, when it stops on anything but its end: the `limit`, a read
///   error, or more than `MAX_UNFRAMED` bytes with no line terminator. A limit
///   equal to the stream's line count still counts as the limit stopping it.
///
/// The summary says `CUT SHORT BY LIMIT` for a finished log, and gives the stop
/// reason on a `follow:` or `stream:` line otherwise. It does not say PARTIAL.
///
/// A byte that is not UTF-8 fails the read of a finished log, strict or not. A
/// followed or streamed read rejects only that line, counting it unparseable.
fn build_auditd(inputs: &[PathBuf], out: &Path, opts: BuildOptions) -> Result<String, CliError> {
    let BuildOptions {
        strict,
        limit,
        schema,
        dedupe,
        follow,
    } = opts;
    if inputs.len() > 1 {
        return Err(CliError::Ingest(
            "--source auditd reads one input; it has no notion of a trace split across files. Pass a single log."
                .to_string(),
        ));
    }
    let input = &inputs[0];
    let piped = input.as_os_str() == "-";
    // A schema is a CADETS pre-flight concept this reader cannot honour, so
    // it is refused rather than silently given another meaning. `--limit` is
    // not one: it means the same thing on every path here, a cap on framed
    // LINES.
    if schema.is_some() {
        return Err(CliError::Ingest(
            "--schema is not supported for --source auditd: a schema describes an Avro datum stream"
                .to_string(),
        ));
    }

    let mut source = if piped {
        // Locked for the whole read: a build is the only reader of stdin, and
        // `StdinLock` implements `BufRead` without a second buffer.
        AuditdSource::stream(Box::new(std::io::stdin().lock()), limit)
    } else {
        match follow {
            None => AuditdSource::open_limited(input, limit)?,
            Some(idle_ms) => AuditdSource::follow(
                input,
                FollowBounds {
                    limit,
                    idle: std::time::Duration::from_millis(idle_ms),
                },
            )?,
        }
    };
    // Read BEFORE the pass, for the pre-pass flag below: the cap's effect on
    // a finished log is decided at open. On a fresh source this reports the
    // configured read rather than a consumed one, which is exactly the
    // question. A stream's stop is the late predicate's job instead.
    let cut_short = source.counts().read_capped;
    let Ingested {
        graph,
        reasons,
        drops_without_attribution,
        ..
    } = ingest_and_write(
        &mut source,
        out,
        AUDITD_VERSION,
        strict,
        limit,
        // A followed graph is partial by construction, and so is a read the
        // limit cut short. A limit the input never reached cuts nothing, and
        // marking that snapshot partial would be a permanent claim about a
        // complete read.
        follow.is_some() || cut_short,
        // Anything other than a clean end is truncated, `None` included: a
        // reader that never stopped is a case that should be unreachable, and
        // truncated is the safe direction for it. Non-stream inputs report
        // `stream_end: None` and so would be marked truncated by this
        // predicate -- which is why it only applies on the piped path.
        // A stream of exactly N lines under `--limit N` is deliberately
        // partial, unlike a file (`cut_short`): the reader cannot tell a cap
        // that cut it from one it ended on without blocking for a record that
        // may never arrive.
        |s: &AuditdSource| {
            let a = s.counts();
            refuse_unreadable(&a, strict)?;
            Ok(piped && a.stream_end != Some(StreamEnd::Eof))
        },
        dedupe,
        Vec::new(),
    )?;
    let a = source.counts();

    let mut s = render_head(out, &graph);
    s.push_str(&render_auditd_counts(a));
    s.push_str(&render_read_limit(&a, limit));
    s.push_str(&render_follow_end(&a));
    s.push_str(&render_stream_end(&a));
    s.push_str(&render_graph_report(&graph, drops_without_attribution));
    s.push_str(
        "note: `events unsupported` counts gaps and damaged groups together, because the model \
         has one unsupported-record variant. A gap lost no causal edge; damage did. The split \
         is the `gaps` and `damaged` counts on the groups line above.\n",
    );
    s.push_str(&render_unsupported_reasons(&reasons));
    Ok(s)
}

/// The Sysmon arm: `.evtx` files, counted in one pass and mapped in a second.
///
/// `schema` and `limit` are refused. A file that is not evtx fails the build,
/// strict or not.
///
/// With `strict`, these abort the build and no snapshot is written:
///
/// - from the counting pass, before anything is mapped: an unreadable record
///   or chunk;
/// - from `ingest`: a record that was read but cannot be mapped as it stands
///   (malformed), and an event the graph rejects.
///
/// Unsupported event IDs are counted and never fatal. There is no kind-conflict
/// or input-order check.
///
/// A file whose events are all of other programs is refused, and so are inputs
/// of which damage leaves no event at all. Nothing is written then.
///
/// Otherwise, lenient, an unreadable record is counted on the `unreadable` line and again
/// as `malformed`, and the read goes on. This arm never marks a snapshot a
/// truncated read, and its summary has no `read:` line.
fn build_sysmon(inputs: &[PathBuf], out: &Path, opts: BuildOptions) -> Result<String, CliError> {
    // `follow` is already refused for anything but auditd by `build`.
    let BuildOptions {
        strict,
        limit,
        schema,
        dedupe,
        follow: _,
    } = opts;
    // A schema describes an Avro datum stream, which an evtx file is not, so
    // the flag has no meaning here (auditd refuses it the same way).
    if schema.is_some() {
        return Err(CliError::Ingest(
            "--schema is not supported for --source sysmon: a schema describes an Avro datum stream"
                .to_string(),
        ));
    }
    // Refused rather than ignored: a cap that is accepted and then not
    // applied would let a caller believe the build was bounded.
    if limit.is_some() {
        return Err(CliError::Ingest(
            "--limit is not supported for --source sysmon yet".to_string(),
        ));
    }
    // A Sysmon `source_offset` is the record's own `EventRecordID`, which
    // restarts at 1 in every `.evtx`. Across two inputs the offsets collide,
    // and nothing in the snapshot says which file a given one came from: the
    // manifest records each input's record COUNT, and subtracting those walks
    // only ordinals that run on across files, which these do not. CADETS
    // offsets do run on -- its reader adds a per-input base -- so this is
    // Sysmon's alone.
    //
    // Strict asserts "this input is clean", and an offset that names no
    // single record cannot support the one claim an offset exists to make.
    // Refused before the read, so a refused build costs nothing and leaves no
    // snapshot behind. A lenient build is unaffected and still correct within
    // each file, which is why this is a strict trigger and not an error.
    if strict && inputs.len() > 1 {
        return Err(CliError::Ingest(format!(
            "strict: {} inputs, and a sysmon source offset is a per-file EventRecordID that \
             restarts at 1 in each one, so an offset names no single record. Build from one \
             input, or drop --strict to accept offsets that resolve only within their own file",
            inputs.len()
        )));
    }
    let mut source = SysmonSource::new(inputs).map_err(|e| CliError::Ingest(e.to_string()))?;
    let counts = source.input_counts().to_vec();
    let unreadable: u64 = counts.iter().map(|c| c.unreadable).sum();
    if strict && unreadable > 0 {
        return Err(CliError::Ingest(format!(
            "strict: unreadable = {unreadable} while reading the input"
        )));
    }
    let inputs_recorded: Vec<InputRecord> = inputs
        .iter()
        .zip(&counts)
        .map(|(p, c)| InputRecord {
            name: display_name(p).into(),
            // What the parser could read. Unreadable records are counted
            // beside it below, never folded into it.
            records: c.records,
        })
        .collect();
    let Ingested {
        graph,
        reasons,
        malformed,
        drops_without_attribution,
    } = ingest_and_write(
        &mut source,
        out,
        SYSMON_VERSION,
        strict,
        None,
        false,
        |s| match s.lost_to_damage() {
            // An empty graph would take the place of a sound snapshot.
            Some((damaged, first)) => Err(CliError::Ingest(format!(
                "no event could be read. Damaged records: {damaged}, the first: {first}"
            ))),
            None => Ok(false),
        },
        dedupe,
        inputs_recorded,
    )?;

    let mut s = render_head(out, &graph);
    let _ = writeln!(
        s,
        "records read: {}   unreadable: {}",
        counts.iter().map(|c| c.records).sum::<u64>(),
        unreadable,
    );
    s.push_str(&render_graph_report(&graph, drops_without_attribution));
    s.push_str(&malformed.render());
    s.push_str(&render_unsupported_reasons(&reasons));
    Ok(s)
}

/// Drive events into the builder. Returns the unsupported-event reasons,
/// counted verbatim (never parsed), and the malformed ones. The source bounds itself under `--limit`.
///
/// An unsupported record is counted, strict or not. Any other error counts as
/// malformed, and strict aborts on it and on an event the builder rejects.
/// This is a separate function so that the rejection, the build's own safety
/// net, can be pinned directly below.
fn ingest(
    events: impl Iterator<Item = Result<Event, SourceError>>,
    builder: &mut GraphBuilder,
    strict: bool,
) -> Result<(BTreeMap<String, u64>, Malformed), CliError> {
    let mut reasons: BTreeMap<String, u64> = BTreeMap::new();
    let mut malformed = Malformed::default();
    for item in events {
        match item {
            Ok(event) => {
                if let PushOutcome::Rejected(reason) = builder.push(event) {
                    if strict {
                        return Err(CliError::Ingest(format!("rejected event: {reason:?}")));
                    }
                }
            }
            Err(SourceError::UnsupportedRecord { kind, touched }) => {
                builder.note_drop(&touched, &kind);
                *reasons.entry(kind).or_default() += 1;
                builder.record_unsupported();
            }
            // Not damage: what the rest of the input holds is unknown.
            Err(e @ SourceError::Io(_)) => return Err(e.into()),
            Err(e) => {
                if strict {
                    return Err(CliError::Ingest(format!("malformed record: {e}")));
                }
                builder.record_malformed();
                malformed.note(e);
            }
        }
    }
    Ok((reasons, malformed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_fixtures::sysmon::{write_evtx, Field, Record, SYSMON};
    use aetia_model::{
        Attribution, EdgeKind, EntityId, EntityRef, Fidelity, FidelityError, NodeKind, Timestamp,
    };

    /// Dozens of call sites say `BuildOptions::default()` and mean "the
    /// plain build", so the default is a contract, not a convenience. Were
    /// a field's default to change, every one of those sites would quietly
    /// start asking for something else and most would still pass. Pinned
    /// here so the change has to be deliberate.
    ///
    /// `dedupe` is false on purpose: it is NOT the CLI's default, which is
    /// de-duplicating unless `--no-dedupe`. `main` names all five fields.
    #[test]
    fn the_default_build_is_lenient_unbounded_and_plain() {
        let d = BuildOptions::default();
        assert!(!d.strict, "default must not abort on a damaged input");
        assert_eq!(d.limit, None, "default must read the whole input");
        assert!(d.schema.is_none(), "default must use the writer's schema");
        assert!(!d.dedupe, "default must keep repeated edges");
        assert_eq!(d.follow, None, "default must not follow");
    }

    /// A Write edge whose endpoints are the wrong way round.
    fn swapped() -> Event {
        Event {
            ts: Timestamp(1),
            kind: EdgeKind::Write,
            src: EntityRef::new(EntityId(2), NodeKind::File),
            dst: EntityRef::new(EntityId(1), NodeKind::Process),
            source_offset: 0,
        }
    }

    #[test]
    fn strict_aborts_on_a_rejected_event_and_lenient_counts_it() {
        let mut b = GraphBuilder::new("t", "0");
        let err = ingest([Ok(swapped())].into_iter(), &mut b, true).unwrap_err();
        assert!(err.to_string().contains("rejected event"), "{err}");

        let mut b = GraphBuilder::new("t", "0");
        ingest([Ok(swapped())].into_iter(), &mut b, false).expect("lenient continues");
        assert_eq!(b.report().events_dropped, 1);
        assert_eq!(b.report().events_mapped, 0);
    }

    /// A source that yields one malformed record, so `ingest`'s own strict
    /// abort is reached with no adapter in front of it.
    ///
    /// CADETS and Sysmon each check for damage before `ingest` runs, so only
    /// what that check cannot see reaches this abort through them. `build`
    /// calls the auditd reader's `events()` once, where its `Err` is
    /// `UnsupportedRecord`, which is never fatal. (A library caller can reach
    /// the arm through auditd: a second `events()` pass over a followed or
    /// streamed source yields a `SourceError::Io` as the pass's only item.)
    struct OneMalformed {
        items: Vec<Result<Event, SourceError>>,
    }

    impl Source for OneMalformed {
        type Events<'a>
            = std::vec::Drain<'a, Result<Event, SourceError>>
        where
            Self: 'a;

        fn name(&self) -> &'static str {
            "one-malformed"
        }

        fn events(&mut self) -> Self::Events<'_> {
            self.items.drain(..)
        }

        fn severed(&self) -> impl Iterator<Item = (Attribution, &'static str)> {
            std::iter::empty()
        }

        fn fidelity(&self) -> Result<Fidelity, FidelityError> {
            Ok(Fidelity::unqualified())
        }
    }

    fn one_malformed() -> OneMalformed {
        OneMalformed {
            items: vec![Err(SourceError::Malformed {
                offset: 7,
                reason: "bad envelope".to_string(),
            })],
        }
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join("aetia-cli-build-unit").join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    const FOLLOW_TRACE: &str = "\
type=SYSCALL msg=audit(10.100:1): syscall=59 success=yes pid=10 ppid=1 exe=\"/bin/sh\"
type=PATH msg=audit(10.100:1): item=0 name=\"/bin/sh\" inode=3 dev=08:01 nametype=NORMAL
type=SYSCALL msg=audit(11.0:2): syscall=257 success=yes a2=1 pid=10 ppid=1
type=PATH msg=audit(11.0:2): item=0 name=\"/tmp/out\" inode=9 dev=08:01 nametype=NORMAL
";

    type NodeRow = (
        (
            u32,
            u8,
            u64,
            Option<u32>,
            Option<u32>,
            Option<String>,
            Option<String>,
        ),
        (i64, i64, bool, bool, Option<String>),
    );

    fn node_rows(g: &aetia_graph::Graph) -> Vec<NodeRow> {
        (0..g.counts().nodes as u32)
            .map(|i| {
                let n = g.node(aetia_model::NodeId(i));
                (
                    (
                        i,
                        n.kind() as u8,
                        n.entity().0 as u64,
                        n.pid(),
                        n.ppid(),
                        n.path().map(str::to_string),
                        n.exe_path().map(str::to_string),
                    ),
                    (
                        n.first_ts().0,
                        n.last_ts().0,
                        n.severed_inbound(),
                        n.severed_outbound(),
                        n.severance_reason().map(str::to_string),
                    ),
                )
            })
            .collect()
    }

    fn edge_rows(g: &aetia_graph::Graph) -> Vec<(u32, u32, u32, u8, i64, Vec<u64>)> {
        (0..g.counts().edges as u32)
            .map(|i| {
                let e = g.edge(aetia_model::EdgeId(i));
                (
                    i,
                    e.src().0,
                    e.dst().0,
                    e.kind() as u8,
                    e.ts().0,
                    e.source_offsets().to_vec(),
                )
            })
            .collect()
    }

    /// The seam did not change what the adapter means: same bytes, same
    /// graph, through two different readers. The REPORTS differ, because a
    /// follow always marks the read truncated and names a stop reason.
    #[test]
    fn a_followed_build_and_a_read_build_agree_on_the_graph() {
        let d = tmp("follow_equiv");
        let log = d.join("in.log");
        std::fs::write(&log, FOLLOW_TRACE).expect("write");

        let batch_out = d.join("batch.aetia");
        build_auditd(
            std::slice::from_ref(&log),
            &batch_out,
            BuildOptions::default(),
        )
        .expect("batch build");
        let follow_out = d.join("follow.aetia");
        build_auditd(
            &[log],
            &follow_out,
            BuildOptions {
                follow: Some(50),
                ..Default::default()
            },
        )
        .expect("follow build");

        let b = aetia_graph::Graph::open(&batch_out).expect("open batch");
        let f = aetia_graph::Graph::open(&follow_out).expect("open follow");
        assert_eq!(b.counts().nodes, f.counts().nodes);
        assert_eq!(b.counts().edges, f.counts().edges);
        assert_eq!(node_rows(&b), node_rows(&f), "same nodes, id for id");
        assert_eq!(edge_rows(&b), edge_rows(&f), "same edges, id for id");
        assert!(!b.report().truncated, "a read file is complete");
        assert!(f.report().truncated, "a follow is partial by construction");
    }

    /// `--limit` means a cap on framed LINES on both paths, so a read of a
    /// finished log accepts it as a follow always did. A cap that cuts makes
    /// the snapshot a partial read, exactly as a follow's is.
    #[test]
    fn a_bounded_read_build_is_accepted_and_marked_partial() {
        let d = tmp("read_limit_cut");
        let log = d.join("in.log");
        std::fs::write(&log, FOLLOW_TRACE).expect("write");
        let out = d.join("cut.aetia");

        let report = build_auditd(
            &[log],
            &out,
            BuildOptions {
                limit: Some(3),
                ..Default::default()
            },
        )
        .expect("a bounded read of a finished log");

        assert!(
            report.contains("CUT SHORT BY LIMIT: stopped after 3 lines"),
            "the report says the run was bounded:\n{report}"
        );
        let g = aetia_graph::Graph::open(&out).expect("open");
        assert!(
            g.report().truncated,
            "a cap that cut the read is a partial read"
        );
    }

    /// The cap firing and the log ending are different facts. A limit the
    /// log never reaches read everything, so marking that snapshot partial
    /// would be a permanent false claim about a complete read -- and the
    /// report has to say the limit went unreached rather than stay silent.
    #[test]
    fn a_limit_the_log_never_reaches_leaves_the_snapshot_complete() {
        let d = tmp("read_limit_uncut");
        let log = d.join("in.log");
        std::fs::write(&log, FOLLOW_TRACE).expect("write");
        let lines = FOLLOW_TRACE.lines().count() as u64;
        let out = d.join("whole.aetia");

        let report = build_auditd(
            &[log],
            &out,
            BuildOptions {
                limit: Some(lines),
                ..Default::default()
            },
        )
        .expect("a limit equal to the line count");

        assert!(
            report.contains(&format!("limit: {lines} lines (not reached)")),
            "the report accounts for the limit it was given:\n{report}"
        );
        assert!(!report.contains("CUT SHORT"), "nothing was cut:\n{report}");
        let g = aetia_graph::Graph::open(&out).expect("open");
        assert!(!g.report().truncated, "the whole log was read");
    }

    /// A bounded read and a bounded follow over the same log, stopped at the
    /// same line, must agree about the graph. They are two readers of one
    /// format and `--limit` is one concept; a divergence here would mean the
    /// flag had quietly acquired two meanings.
    #[test]
    fn a_bounded_read_and_a_bounded_follow_agree_at_the_same_cap() {
        let d = tmp("read_follow_limit");
        let log = d.join("in.log");
        std::fs::write(&log, FOLLOW_TRACE).expect("write");

        let read_out = d.join("read.aetia");
        build_auditd(
            std::slice::from_ref(&log),
            &read_out,
            BuildOptions {
                limit: Some(3),
                ..Default::default()
            },
        )
        .expect("bounded read");

        let follow_out = d.join("follow.aetia");
        build_auditd(
            &[log],
            &follow_out,
            BuildOptions {
                limit: Some(3),
                follow: Some(50),
                ..Default::default()
            },
        )
        .expect("a bounded follow is exactly what --limit means");

        let r = aetia_graph::Graph::open(&read_out).expect("open read");
        let f = aetia_graph::Graph::open(&follow_out).expect("open follow");
        assert_eq!(node_rows(&r), node_rows(&f), "same nodes, id for id");
        assert_eq!(edge_rows(&r), edge_rows(&f), "same edges, id for id");
        assert!(r.report().truncated && f.report().truncated, "both partial");
    }

    /// A measured zero has to be sayable, not inferred from a missing line.
    #[test]
    fn the_attribute_line_states_a_zero_instead_of_staying_silent() {
        let s = render_attr_loss(&AttrLoss::default());
        assert!(s.contains("every present value was usable"), "{s}");
        assert!(s.contains('0'), "{s}");
    }

    /// The line must name WHICH attributes went, and say the loss is invisible
    /// to the record counters: that is the whole reason it exists.
    #[test]
    fn the_attribute_line_names_each_lost_attribute_and_its_count() {
        let s = render_attr_loss(&AttrLoss {
            pid: 2,
            uid: 5,
            ..AttrLoss::default()
        });
        assert!(s.contains("ATTRIBUTES DROPPED: 7"), "the total: {s}");
        assert!(s.contains("pid: 2") && s.contains("uid: 5"), "{s}");
        assert!(
            !s.contains("port") && !s.contains("start_ts"),
            "an attribute that lost nothing is not listed: {s}"
        );
        assert!(
            s.contains("NO record counter"),
            "a reader must learn why no other count moved: {s}"
        );
    }

    /// Neither branch of the read-limit line may fire for a follow, which
    /// reports its stop as a `FollowEnd`. Driven with synthetic counts so
    /// both renderers stay unit-testable.
    #[test]
    fn the_read_limit_line_is_silent_for_a_follow_and_for_no_limit() {
        let capped = AuditdCounts {
            read_capped: true,
            ..auditd_counts()
        };
        assert_eq!(
            render_read_limit(&capped, None),
            "",
            "no limit, nothing to say"
        );
        assert_eq!(
            render_read_limit(&followed(aetia_auditd::FollowEnd::Limit), Some(3)),
            "",
            "a follow's stop belongs to render_follow_end"
        );
    }

    #[test]
    fn the_generic_tail_passes_strict_through_to_ingest() {
        let d = tmp("strict_through");

        let out = d.join("strict.aetia");
        let err = ingest_and_write(
            &mut one_malformed(),
            &out,
            "t-0",
            true,
            None,
            false,
            |_| Ok(false),
            false,
            Vec::new(),
        )
        .expect_err("strict must abort on a malformed record");
        assert!(err.to_string().contains("malformed record"), "{err}");
        assert!(
            !out.exists(),
            "and no snapshot is written for an aborted build"
        );

        let out = d.join("lenient.aetia");
        let Ingested { graph, .. } = ingest_and_write(
            &mut one_malformed(),
            &out,
            "t-0",
            false,
            None,
            false,
            |_| Ok(false),
            false,
            Vec::new(),
        )
        .expect("lenient counts it and continues");
        assert_eq!(graph.report().events_malformed, 1);
        assert!(out.exists());
    }

    /// Damage is counted and the rest is still a graph. A failed read is not
    /// damage: what is missing is unknown, so there is no graph to write.
    #[test]
    fn a_read_that_fails_refuses_the_build_and_keeps_the_old_snapshot() {
        let out = tmp("fails_midway").join("kept.aetia");
        std::fs::write(&out, "the old one").expect("write");
        for strict in [false, true] {
            let err = ingest_and_write(
                &mut OneMalformed {
                    items: vec![Err(SourceError::Io("a.bin: gone".into()))],
                },
                &out,
                "t-0",
                strict,
                None,
                false,
                |_| Ok(false),
                false,
                Vec::new(),
            )
            .expect_err("a failed read must refuse the build");
            assert_eq!(err.to_string(), "io error: a.bin: gone");
            assert_eq!(std::fs::read(&out).expect("read"), b"the old one");
        }
    }

    /// A source that reads cleanly but reports one record interpreted under a
    /// fallback assumption. The counter is shared by the adapters, so one
    /// source stands for both ways of reaching it: auditd reading a `SYSCALL`
    /// with no `arch=` against the x86_64 table, and Sysmon letting
    /// `SystemTime` stand in for a missing `UtcTime`.
    struct OneAssumed;

    impl Source for OneAssumed {
        type Events<'a>
            = std::iter::Empty<Result<Event, SourceError>>
        where
            Self: 'a;

        fn name(&self) -> &'static str {
            "one-assumed"
        }

        fn events(&mut self) -> Self::Events<'_> {
            std::iter::empty()
        }

        fn severed(&self) -> impl Iterator<Item = (Attribution, &'static str)> {
            std::iter::empty()
        }

        fn fidelity(&self) -> Result<Fidelity, FidelityError> {
            Fidelity::checked_from(0u64, 1u64, 0u64)
        }
    }

    /// Strict asserts the input is clean, and a guessed value is not a read
    /// one. The lenient half matters as much: the assumption must still be
    /// counted and the snapshot still written, because being visible in an
    /// ordinary build is what makes refusing it in strict the whole story.
    #[test]
    fn strict_aborts_on_an_assumed_record_and_lenient_records_it() {
        let d = tmp("strict_assumed");

        let out = d.join("strict.aetia");
        let err = ingest_and_write(
            &mut OneAssumed,
            &out,
            "t-0",
            true,
            None,
            false,
            |_| Ok(false),
            false,
            Vec::new(),
        )
        .expect_err("strict must refuse a record read under an assumption");
        assert!(err.to_string().contains("assumed_records = 1"), "{err}");
        assert!(
            !out.exists(),
            "and the check runs before the write, so no snapshot is left behind"
        );

        let out = d.join("lenient.aetia");
        let Ingested { graph, .. } = ingest_and_write(
            &mut OneAssumed,
            &out,
            "t-0",
            false,
            None,
            false,
            |_| Ok(false),
            false,
            Vec::new(),
        )
        .expect("lenient keeps the assumption and continues");
        assert_eq!(graph.report().assumed_records, 1);
        assert!(out.exists());
    }

    /// `AuditdCounts` derives no `Default`, so the literal is spelled out. It
    /// is worth the lines: `render_auditd_counts` takes the counts rather than
    /// a path, so these tests can reach an undrained pass, which no input file
    /// produces.
    fn auditd_counts() -> AuditdCounts {
        AuditdCounts {
            lines: 4,
            unparseable_lines: 1,
            grouped_lines: 3,
            groups: 2,
            mapped_groups: 1,
            gap_groups: 1,
            unsupported_groups: 0,
            reopened_serials: 0,
            // Two groups closed, and the gap group contributed the one
            // reason, so the retained line has something to show.
            machines: 3,
            closed_serials: 2,
            closed_ranges: 1,
            drop_reasons: 1,
            assumed_records: 0,
            weakly_keyed_entities: 0,
            pid_generations: 0,
            first_ts: None,
            last_ts: None,
            drained: true,
            read_capped: false,
            capped_mid_group: false,
            follow_end: None,
            stream_end: None,
            follow_records: 0,
            partial_line_at_stop: 0,
            invalid_utf8_lines: 0,
        }
    }

    fn streamed(end: StreamEnd) -> AuditdCounts {
        AuditdCounts {
            stream_end: Some(end),
            follow_records: 7,
            ..auditd_counts()
        }
    }

    #[test]
    fn the_read_limit_line_is_silent_for_a_stream_the_limit_stopped() {
        assert_eq!(
            render_read_limit(&streamed(StreamEnd::Limit), Some(7)),
            "",
            "a stream's stop belongs to render_stream_end"
        );
    }

    #[test]
    fn a_stream_that_stopped_under_the_cap_says_the_limit_was_not_reached() {
        for end in [StreamEnd::Eof, StreamEnd::Error, StreamEnd::Unframed] {
            assert_eq!(
                render_read_limit(&streamed(end), Some(9)),
                "limit: 9 lines (not reached)\n",
                "{}",
                end.as_str()
            );
        }
    }

    #[test]
    fn the_stream_block_is_empty_for_other_inputs() {
        assert_eq!(render_stream_end(&auditd_counts()), "");
        assert_eq!(
            render_stream_end(&followed(aetia_auditd::FollowEnd::Idle)),
            ""
        );
    }

    #[test]
    fn a_stream_that_ended_is_reported_complete() {
        assert_eq!(
            render_stream_end(&streamed(StreamEnd::Eof)),
            "stream: stopped (eof) after 7 lines; the stream ended, so the read is complete\n\
             read: complete\n"
        );
    }

    #[test]
    fn a_stream_stopped_early_is_reported_partial_and_never_complete() {
        for end in [StreamEnd::Limit, StreamEnd::Error, StreamEnd::Unframed] {
            let s = render_stream_end(&streamed(end));
            let head = format!(
                "stream: stopped ({}) after 7 lines; the snapshot is a partial read\n",
                end.as_str()
            );
            assert!(s.starts_with(&head), "{s}");
            assert!(!s.contains("read: complete"), "{s}");
            assert_eq!(
                s.contains("no line terminator"),
                end == StreamEnd::Unframed,
                "{s}"
            );
        }
    }

    #[test]
    fn the_stream_block_counts_undecodable_lines_only_when_there_are_any() {
        let a = AuditdCounts {
            invalid_utf8_lines: 2,
            ..streamed(StreamEnd::Eof)
        };
        assert!(render_stream_end(&a).contains("2 line(s) could not be decoded"));
        assert!(!render_stream_end(&streamed(StreamEnd::Eof)).contains("decoded"));
    }

    fn followed(end: aetia_auditd::FollowEnd) -> AuditdCounts {
        AuditdCounts {
            follow_end: Some(end),
            follow_records: 7,
            ..auditd_counts()
        }
    }

    #[test]
    fn a_read_build_has_no_follow_block() {
        assert_eq!(render_follow_end(&auditd_counts()), "");
    }

    #[test]
    fn an_idle_stop_names_the_reason_the_count_and_the_rotation_caveat() {
        let s = render_follow_end(&followed(aetia_auditd::FollowEnd::Idle));
        assert_eq!(
            s,
            "follow: stopped (idle) after 7 lines; the snapshot is a partial read\n  note: a rotation that renames the log rather than truncating it is indistinguishable from a quiet log, and stops here as `idle`.\n"
        );
    }

    /// Pins the ORDER of the lines, which no single-branch test can.
    #[test]
    fn partial_undecodable_and_idle_together_come_out_in_a_fixed_order() {
        let mut a = followed(aetia_auditd::FollowEnd::Idle);
        a.partial_line_at_stop = 1;
        a.invalid_utf8_lines = 2;
        assert_eq!(
            render_follow_end(&a),
            "follow: stopped (idle) after 7 lines; the snapshot is a partial read\n  a partial line was held when the read stopped, and discarded: it had no newline, so whether the writer had finished it is unknowable\n  2 line(s) could not be decoded and are counted unparseable. A read build rejects the whole file for one such byte; a followed build rejects the line.\n  note: a rotation that renames the log rather than truncating it is indistinguishable from a quiet log, and stops here as `idle`.\n"
        );
    }

    #[test]
    fn a_limit_stop_does_not_print_the_idle_only_rotation_caveat() {
        let s = render_follow_end(&followed(aetia_auditd::FollowEnd::Limit));
        assert_eq!(
            s,
            "follow: stopped (limit) after 7 lines; the snapshot is a partial read\n"
        );
    }

    /// The reason word alone does not tell an operator what happened, so
    /// the note carries the actual threshold. It reads it from the adapter's
    /// constant rather than restating the figure, so the two cannot drift.
    #[test]
    fn an_unframed_stop_names_the_threshold_it_hit() {
        let mut a = followed(aetia_auditd::FollowEnd::Unframed);
        a.partial_line_at_stop = 1;
        let s = render_follow_end(&a);
        assert!(s.contains("follow: stopped (unframed) after 7 lines"));
        assert!(
            s.contains(&aetia_auditd::MAX_UNFRAMED.to_string()),
            "the note states the bound, not a prose approximation: {s}"
        );
        assert!(s.contains("probably not an auditd log"));
        assert!(
            s.contains("a partial line was held"),
            "the held bytes are reported as discarded, as at every non-limit stop"
        );
    }

    #[test]
    fn a_rotation_stop_is_named_and_has_no_caveat() {
        let s = render_follow_end(&followed(aetia_auditd::FollowEnd::Rotation));
        assert_eq!(
            s,
            "follow: stopped (rotation) after 7 lines; the snapshot is a partial read\n"
        );
    }

    #[test]
    fn a_held_partial_line_is_reported_as_discarded() {
        let mut a = followed(aetia_auditd::FollowEnd::Limit);
        a.partial_line_at_stop = 1;
        let s = render_follow_end(&a);
        assert!(s.contains(
            "  a partial line was held when the read stopped, and discarded: it had no newline, \
             so whether the writer had finished it is unknowable\n"
        ));
        assert!(s.contains("after 7 lines"), "the count is follow_records");
    }

    #[test]
    fn undecodable_lines_are_reported_with_their_count() {
        let mut a = followed(aetia_auditd::FollowEnd::Limit);
        a.invalid_utf8_lines = 2;
        let s = render_follow_end(&a);
        assert!(s.contains(
            "  2 line(s) could not be decoded and are counted unparseable. A read build rejects \
             the whole file for one such byte; a followed build rejects the line.\n"
        ));
    }

    /// A measurement that could not be taken is reported as absent, never as
    /// zero. `0 .. 0` would read as the epoch — a measured instant. Only an
    /// input with no representable timestamp anywhere reaches this branch, so
    /// it is driven here with synthetic counts.
    /// The sizes of the two structures a follow or a stream can grow
    /// without end reach the report. Pinned as a line rather than as two
    /// numbers because the whole value of this is an operator SEEING it
    /// while a read is running.
    #[test]
    fn the_retained_sizes_are_reported() {
        let s = render_auditd_counts(auditd_counts());
        assert!(
            s.contains("retained: machines: 3   closed serials: 2 in 1 range   drop reasons: 1\n"),
            "{s}"
        );
        let s = render_auditd_counts(AuditdCounts {
            closed_ranges: 2,
            ..auditd_counts()
        });
        assert!(s.contains("closed serials: 2 in 2 ranges   drop"), "{s}");
    }

    #[test]
    fn an_absent_timestamp_range_is_none_not_zero_to_zero() {
        let s = render_auditd_counts(auditd_counts());
        assert!(
            s.contains("timestamp range: none (no group had a representable timestamp)\n"),
            "{s}"
        );
        assert!(
            !s.contains("timestamp range: 0"),
            "an unmeasurable range is never rendered as a number: {s}"
        );

        // The half-absent shapes the adapter cannot currently produce render
        // as absent too, rather than inventing the missing end of the range.
        let mut half = auditd_counts();
        half.first_ts = Some(Timestamp(5));
        assert!(
            render_auditd_counts(half).contains("timestamp range: none"),
            "half a range is not a range"
        );
    }

    /// The counters describe however much of the iterator was consumed, and a
    /// partial pass is internally consistent, so conservation cannot reveal
    /// the undercount. This line is what can — and it is unreachable through
    /// `build_auditd`, which always drains.
    #[test]
    fn an_undrained_pass_is_announced_as_incomplete() {
        let mut a = auditd_counts();
        a.drained = false;
        let s = render_auditd_counts(a);
        assert!(
            s.contains(
                "INCOMPLETE: the event stream was not read to the end, so every auditd count \
                 above describes only part of the input.\n"
            ),
            "{s}"
        );

        assert!(
            !render_auditd_counts(auditd_counts()).contains("INCOMPLETE"),
            "a drained pass says nothing"
        );
    }

    /// The regression net for a whole class of defect, not just for this line.
    ///
    /// The adapter built `Timestamp` in milliseconds against a nanosecond type
    /// for four tasks. Nothing caught it because every test asserted either
    /// relative ordering or a raw integer, and a uniform scale error is
    /// invariant under both. A rendered date is not: at the wrong scale this
    /// assertion reads `1970-01-01T00:29:55`.
    #[test]
    fn the_timestamp_range_is_rendered_as_a_date_not_a_bare_integer() {
        let mut a = auditd_counts();
        a.first_ts = Some(Timestamp(1_795_000_000_123_000_000));
        a.last_ts = Some(Timestamp(1_795_000_060_456_000_000));
        let s = render_auditd_counts(a);

        assert!(
            s.contains(
                "timestamp range: 2026-11-18T11:06:40.123000000Z .. \
                 2026-11-18T11:07:40.456000000Z (file order, not min and max; a reversed range \
                 means rotated files were concatenated newest-first)\n"
            ),
            "{s}"
        );
        assert!(
            !s.contains("1795000000123000000"),
            "an integer with no unit is unfalsifiable at a glance: {s}"
        );
    }

    #[test]
    fn a_sysmon_build_of_an_empty_evtx_succeeds_with_an_empty_graph_and_declared_fidelity() {
        let d = tmp("sysmon_empty");
        let log = d.join("in.evtx");
        aetia_sysmon::write_empty_evtx(&log).expect("fixture");
        let out = d.join("out.aetia");
        let summary = build(&[log], &out, SourceKind::Sysmon, BuildOptions::default())
            .expect("a build that maps no events still succeeds");
        assert!(summary.contains("nodes: 0   edges: 0"), "{summary}");
        assert!(
            summary.contains("records read: 0   unreadable: 0"),
            "{summary}"
        );
        let g = aetia_graph::Graph::open(&out).expect("snapshot opens");
        let r = g.report();
        assert_eq!(
            (r.values_dropped, r.assumed_records, r.weakly_keyed_entities),
            (0, 0, 0)
        );
    }

    #[test]
    fn follow_with_sysmon_is_refused_and_names_auditd_as_the_only_supported_source() {
        let d = tmp("sysmon_follow");
        let log = d.join("in.evtx");
        aetia_sysmon::write_empty_evtx(&log).expect("fixture");
        let err = build(
            &[log],
            &d.join("out.aetia"),
            SourceKind::Sysmon,
            BuildOptions {
                follow: Some(100),
                ..BuildOptions::default()
            },
        )
        .expect_err("--follow must be refused for sysmon");
        assert!(
            err.to_string()
                .contains("only supported for --source auditd"),
            "{err}"
        );
        assert!(!d.join("out.aetia").exists(), "no snapshot on a refusal");
    }

    #[test]
    fn a_sysmon_input_that_is_not_evtx_fails_the_build() {
        let d = tmp("sysmon_bad");
        let log = d.join("in.evtx");
        std::fs::write(&log, b"not an event log").expect("write");
        let err = build(
            &[log],
            &d.join("out.aetia"),
            SourceKind::Sysmon,
            BuildOptions::default(),
        )
        .expect_err("must fail");
        assert!(err.to_string().contains("in.evtx"), "{err}");
    }
    #[test]
    fn strict_aborts_on_an_unreadable_sysmon_record_and_lenient_counts_it() {
        let d = tmp("sysmon_damaged");
        let (log, sound) = (d.join("in.evtx"), d.join("sound.evtx"));
        aetia_sysmon::write_damaged_evtx(&log).expect("fixture");
        write_evtx(&sound, &[new_file(SYSMON)]).expect("fixture");
        let strict = BuildOptions {
            strict: true,
            ..BuildOptions::default()
        };
        let err = build(
            std::slice::from_ref(&log),
            &d.join("strict.aetia"),
            SourceKind::Sysmon,
            strict,
        )
        .expect_err("strict must abort");
        assert!(err.to_string().contains("unreadable = 2"), "{err}");
        assert!(!d.join("strict.aetia").exists());
        let summary = build(
            &[log, sound],
            &d.join("lenient.aetia"),
            SourceKind::Sysmon,
            BuildOptions::default(),
        )
        .expect("lenient succeeds");
        assert!(
            summary.contains("records read: 1   unreadable: 2"),
            "{summary}"
        );
        assert!(
            summary.contains("  malformed records: 2 x unreadable: "),
            "the two share a cause and the report names it: {summary}"
        );
        assert!(summary.contains("(first at record 1)"), "{summary}");
    }

    /// A record that `program` made a file.
    fn new_file(program: &str) -> Record<'_> {
        Record {
            program: Some(program),
            event_id: 11,
            system_time: 1_767_225_600,
            computer: None,
            data: vec![
                ("UtcTime", Field::Text("2026-01-01 00:00:00.000")),
                ("ProcessGuid", Field::Guid([1; 16])),
                ("TargetFilename", Field::Text("C:\\x")),
            ],
        }
    }

    #[test]
    fn a_sysmon_input_that_damage_leaves_nothing_of_is_refused_and_writes_nothing() {
        let d = tmp("sysmon_nothing_left");
        let (log, out) = (d.join("in.evtx"), d.join("out.aetia"));
        std::fs::write(&out, "an earlier snapshot").expect("write");
        let refused = |why: &[&str]| {
            let log = std::slice::from_ref(&log);
            let err = build(log, &out, SourceKind::Sysmon, BuildOptions::default());
            let err = err.expect_err("must fail").to_string();
            assert!(why.iter().all(|w| err.contains(w)), "{err}");
            let kept = std::fs::read_to_string(&out).expect("kept");
            assert_eq!(kept, "an earlier snapshot");
        };
        aetia_sysmon::write_damaged_evtx(&log).expect("fixture");
        refused(&["Damaged records: 2", "unreadable: "]);

        // As when every field is there under a name or type nobody knew of. The
        // one of a kind that is not read cannot make up for the rest.
        let lacking = |event_id| Record {
            event_id,
            data: vec![],
            ..new_file(SYSMON)
        };
        write_evtx(&log, &[lacking(5), lacking(11), lacking(11)]).expect("fixture");
        refused(&["Damaged records: 2", "event 11 has no EventData"]);
    }

    /// Nothing is wrong with it, so an empty graph is the answer.
    #[test]
    fn a_sound_sysmon_log_of_kinds_that_are_not_read_builds_an_empty_graph() {
        let d = tmp("sysmon_other_kinds");
        let log = d.join("in.evtx");
        let ended = Record {
            event_id: 5,
            ..new_file(SYSMON)
        };
        write_evtx(&log, &[ended]).expect("fixture");
        let strict = BuildOptions {
            strict: true,
            ..BuildOptions::default()
        };
        let summary = build(&[log], &d.join("out.aetia"), SourceKind::Sysmon, strict);
        let summary = summary.expect("builds");
        assert!(summary.contains("nodes: 0   edges: 0"), "{summary}");
    }

    #[test]
    fn strict_takes_a_log_that_other_programs_write_to_as_well() {
        let d = tmp("sysmon_mixed");
        let log = d.join("in.evtx");
        let clock = Record {
            event_id: 1,
            data: vec![],
            ..new_file("Microsoft-Windows-Kernel-General")
        };
        write_evtx(&log, &[clock, new_file(SYSMON)]).expect("fixture");
        let strict = BuildOptions {
            strict: true,
            ..BuildOptions::default()
        };
        let summary = build(&[log], &d.join("out.aetia"), SourceKind::Sysmon, strict);
        let summary = summary.expect("nothing in it is damaged");
        assert!(summary.contains("nodes: 2   edges: 1"), "{summary}");
        assert!(
            summary.contains("1 x an event of Microsoft-Windows-Kernel-General"),
            "{summary}"
        );
    }

    #[test]
    fn a_sysmon_build_keeps_two_unknown_parents_apart_and_says_what_is_missing() {
        use aetia_query::{default_observation_time, descendants, why, Budgets};
        let start = |child: u8, pid: u32, ppid: u32| Record {
            program: Some(SYSMON),
            event_id: 1,
            system_time: 1_767_225_600,
            computer: None,
            data: vec![
                ("UtcTime", Field::Text("2026-01-01 00:00:00.000")),
                ("ProcessGuid", Field::Guid([child; 16])),
                ("ProcessId", Field::U32(pid)),
                ("Image", Field::Text("C:\\x.exe")),
                ("User", Field::Text("CORP\\a")),
                ("ParentProcessGuid", Field::Guid([0; 16])),
                ("ParentProcessId", Field::U32(ppid)),
            ],
        };
        let d = tmp("sysmon_unknown_parents");
        let log = d.join("in.evtx");
        write_evtx(&log, &[start(1, 2000, 836), start(2, 3000, 1216)]).expect("fixture");
        let out = d.join("out.aetia");
        build(&[log], &out, SourceKind::Sysmon, BuildOptions::default()).expect("builds");
        let g = aetia_graph::Graph::open(&out).expect("open");
        let one = |pid| {
            let found = g.nodes_by_pid(pid);
            assert_eq!(found.len(), 1, "pid {pid}");
            found[0]
        };
        let (parent, child, other) = (one(836), one(2000), one(3000));
        one(1216);

        let at = default_observation_time(&g, child);
        let below = descendants(&g, parent, at, Budgets::unlimited());
        assert!(below.contains_node(child));
        assert!(!below.contains_node(other), "started by the other parent");
        assert!(!why(&g, child, at, Budgets::unlimited()).complete);
    }

    #[test]
    fn a_sysmon_build_reports_what_a_record_lacked() {
        let time = ("UtcTime", Field::Text("2026-01-01 00:00:00.000"));
        let process = ("ProcessGuid", Field::Guid([1; 16]));
        let record = |data: Vec<(&'static str, Field<'static>)>| Record {
            program: Some(SYSMON),
            event_id: 11,
            system_time: 1_767_225_600,
            computer: None,
            data,
        };
        let target = ("TargetFilename", Field::Text("C:\\x"));
        let d = tmp("sysmon_lacking");
        let log = d.join("in.evtx");
        write_evtx(
            &log,
            &[
                record(vec![time, process, target]),
                record(vec![time, process]),
                record(vec![time, process]),
            ],
        )
        .expect("fixture");
        let summary = build(
            &[log],
            &d.join("out.aetia"),
            SourceKind::Sysmon,
            BuildOptions::default(),
        )
        .expect("lenient succeeds");
        assert!(summary.contains("nodes: 2   edges: 1"), "{summary}");
        assert!(
            summary.contains(
                "  malformed records: 2 x event 11 has no TargetFilename (first at record 2)\n"
            ),
            "{summary}"
        );
    }

    #[test]
    fn a_reason_per_record_cannot_grow_the_report_without_end() {
        let mut m = Malformed::default();
        for i in 1..=1_000 {
            m.note(SourceError::Malformed {
                offset: i,
                reason: format!("reason {i}"),
            });
        }
        let s = m.render();
        assert_eq!(s.lines().count(), Malformed::MAX_REASONS + 1, "{s}");
        assert!(
            s.ends_with("  malformed records: 990 x other reasons\n"),
            "{s}"
        );
    }

    #[test]
    fn limit_for_sysmon_is_refused_rather_than_silently_unbounded() {
        let d = tmp("sysmon_limit");
        let log = d.join("in.evtx");
        aetia_sysmon::write_empty_evtx(&log).expect("fixture");
        let err = build(
            &[log],
            &d.join("out.aetia"),
            SourceKind::Sysmon,
            BuildOptions {
                limit: Some(10),
                ..BuildOptions::default()
            },
        )
        .expect_err("--limit is not implemented for sysmon");
        assert!(err.to_string().contains("--limit"), "{err}");
        assert!(!d.join("out.aetia").exists());
    }

    /// Two inputs make every Sysmon offset ambiguous, because EventRecordID
    /// restarts at 1 in each file. Strict refuses that; lenient still builds,
    /// since within one file the offsets are exact and useful. One input is
    /// never refused, however strict -- the ambiguity needs a second file.
    #[test]
    fn strict_refuses_several_sysmon_inputs_because_their_offsets_collide() {
        let d = tmp("sysmon_multi");
        let a = d.join("a.evtx");
        let b = d.join("b.evtx");
        aetia_sysmon::write_empty_evtx(&a).expect("fixture");
        aetia_sysmon::write_empty_evtx(&b).expect("fixture");

        let out = d.join("strict.aetia");
        let err = build(
            &[a.clone(), b.clone()],
            &out,
            SourceKind::Sysmon,
            BuildOptions {
                strict: true,
                ..BuildOptions::default()
            },
        )
        .expect_err("strict must refuse offsets that name no single record");
        let msg = err.to_string();
        assert!(msg.contains("strict: 2 inputs"), "{msg}");
        assert!(msg.contains("EventRecordID"), "{msg}");
        // Refused before the read, so nothing is left to mistake for a clean
        // build.
        assert!(!out.exists(), "a refused build must write no snapshot");

        // The same two inputs build lenient: the offsets are ambiguous, not
        // wrong, and the limitation documents them.
        let lenient = d.join("lenient.aetia");
        build(
            &[a.clone(), b],
            &lenient,
            SourceKind::Sysmon,
            BuildOptions::default(),
        )
        .expect("lenient must still build from several inputs");
        assert!(lenient.exists());

        // One input is unambiguous, so strict has nothing to refuse.
        let single = d.join("single.aetia");
        build(
            &[a],
            &single,
            SourceKind::Sysmon,
            BuildOptions {
                strict: true,
                ..BuildOptions::default()
            },
        )
        .expect("one input is never ambiguous");
        assert!(single.exists());
    }

    #[test]
    fn schema_for_sysmon_is_refused_because_an_evtx_file_is_not_an_avro_stream() {
        let d = tmp("sysmon_schema");
        let log = d.join("in.evtx");
        aetia_sysmon::write_empty_evtx(&log).expect("fixture");
        let schema = d.join("s.avsc");
        let err = build(
            &[log],
            &d.join("out.aetia"),
            SourceKind::Sysmon,
            BuildOptions {
                schema: Some(schema.as_path()),
                ..BuildOptions::default()
            },
        )
        .expect_err("--schema has no meaning for sysmon");
        assert!(err.to_string().contains("--schema"), "{err}");
    }
}
