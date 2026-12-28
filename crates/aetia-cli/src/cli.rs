use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use crate::bench_cmd::BenchWhat;

use crate::selector::{ResolveError, SelectorError};
use crate::time::TimeParseError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Text,
    Json,
    Dot,
    Graphml,
}

/// Which adapter reads the input. `cadets` is the DARPA TC CDM18 and CDM20
/// Avro reader; `auditd` is the Linux audit log reader; `sysmon` is the Windows
/// Sysmon reader over native `.evtx` files.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum SourceKind {
    #[default]
    Cadets,
    Auditd,
    Sysmon,
}

/// `inspect` reports counts and provenance of construction, which has no
/// graph structure to draw — so it accepts only the two formats it can
/// actually produce, and refuses `dot` at parse time rather than aliasing it
/// to text or failing at runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum InspectFormat {
    Text,
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitCode {
    Ok,
    Error,
    NoMatch,
    Incomplete,
}

impl ExitCode {
    pub fn code(self) -> i32 {
        match self {
            ExitCode::Ok => 0,
            ExitCode::Error => 1,
            ExitCode::NoMatch => 2,
            ExitCode::Incomplete => 3,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("{0}")]
    Snapshot(#[from] aetia_graph::SnapshotError),
    #[error("{0}")]
    Selector(#[from] SelectorError),
    #[error("{0}")]
    Resolve(#[from] ResolveError),
    #[error("{0}")]
    Time(#[from] TimeParseError),
    #[error("io error: {0}")]
    Io(String),
    #[error("{0}")]
    Source(#[from] aetia_model::SourceError),
    #[error("ingestion failed: {0}")]
    Ingest(String),
    #[error("{0}")]
    Labels(#[from] aetia_eval::LoadError),
}

impl CliError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            // "the query worked and found nothing" is a different answer from
            // "the query failed", and scripts need to tell them apart.
            CliError::Resolve(e) if e.found_nothing() => ExitCode::NoMatch,
            _ => ExitCode::Error,
        }
    }
}

/// Deterministic traversal limits, shared by every closure query.
#[derive(Clone, Copy, Debug, clap::Args)]
pub struct BudgetArgs {
    /// Stop after this many distinct nodes.
    #[arg(long)]
    pub max_nodes: Option<u32>,
    /// Stop after this many edges. A node budget alone cannot bound a
    /// two-node subgraph carrying forty thousand edges.
    #[arg(long)]
    pub max_edges: Option<u32>,
    /// Stop this many hops from the target.
    #[arg(long)]
    pub max_depth: Option<u32>,
}

#[derive(Parser, Debug)]
#[command(name = "aetia", about = "Query a provenance graph", version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Report a snapshot's shape and how it was built.
    Inspect {
        snapshot: PathBuf,
        /// Verify every section's checksum. Off by default: opening is O(1),
        /// and hashing gigabytes per query would destroy that.
        #[arg(long)]
        verify: bool,
        #[arg(long, value_enum, default_value_t = InspectFormat::Text)]
        format: InspectFormat,
    },
    /// Explain why an artifact exists: a backward closure with its terminals
    /// classified as roots or as a truncated frontier.
    Why {
        snapshot: PathBuf,
        selector: String,
        /// Narrow a selector that matches several nodes. Must name one of them.
        #[arg(long)]
        node: Option<u32>,
        /// Only what is on this host, by the name `aetia inspect` lists.
        #[arg(long)]
        host: Option<String>,
        /// Observation time; defaults to the target's last observed activity.
        #[arg(long)]
        at: Option<String>,
        #[command(flatten)]
        budgets: BudgetArgs,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// Exit 3 when the answer is not the whole story: a budget truncated
        /// the traversal, or a frontier was severed by records the adapter
        /// could not use.
        #[arg(long)]
        fail_on_truncated: bool,
        /// Verify every section's checksum before answering, and refuse if one
        /// fails. Off by default: it reads the whole snapshot, where a query
        /// alone reads only what it follows. The answer says either way whether
        /// this was done.
        #[arg(long)]
        verify: bool,
        /// Write timings to stderr. They never enter the output itself.
        #[arg(long)]
        stats: bool,
    },
    /// Everything that influenced an entity, terminals unlabelled.
    Ancestors {
        snapshot: PathBuf,
        selector: String,
        #[arg(long)]
        node: Option<u32>,
        /// Only what is on this host, by the name `aetia inspect` lists.
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        at: Option<String>,
        #[command(flatten)]
        budgets: BudgetArgs,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// Exit 3 when the answer is not the whole story: a budget truncated
        /// the traversal, or a frontier was severed by records the adapter
        /// could not use.
        #[arg(long)]
        fail_on_truncated: bool,
        /// Verify every section's checksum before answering, and refuse if one
        /// fails. Off by default: it reads the whole snapshot, where a query
        /// alone reads only what it follows. The answer says either way whether
        /// this was done.
        #[arg(long)]
        verify: bool,
        #[arg(long)]
        stats: bool,
    },
    /// Everything an entity influenced, terminals unlabelled.
    Descendants {
        snapshot: PathBuf,
        selector: String,
        #[arg(long)]
        node: Option<u32>,
        /// Only what is on this host, by the name `aetia inspect` lists.
        #[arg(long)]
        host: Option<String>,
        /// Observation time; defaults to the source's first observed activity.
        #[arg(long)]
        after: Option<String>,
        #[command(flatten)]
        budgets: BudgetArgs,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// Exit 3 when the answer is not the whole story: a budget truncated
        /// the traversal, or a frontier was severed by records the adapter
        /// could not use.
        #[arg(long)]
        fail_on_truncated: bool,
        /// Verify every section's checksum before answering, and refuse if one
        /// fails. Off by default: it reads the whole snapshot, where a query
        /// alone reads only what it follows. The answer says either way whether
        /// this was done.
        #[arg(long)]
        verify: bool,
        #[arg(long)]
        stats: bool,
    },
    /// Everything an entity influenced, with terminals classified.
    Impact {
        snapshot: PathBuf,
        selector: String,
        #[arg(long)]
        node: Option<u32>,
        /// Only what is on this host, by the name `aetia inspect` lists.
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        after: Option<String>,
        #[command(flatten)]
        budgets: BudgetArgs,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// Exit 3 when the answer is not the whole story: a budget truncated
        /// the traversal, or a frontier was severed by records the adapter
        /// could not use.
        #[arg(long)]
        fail_on_truncated: bool,
        /// Verify every section's checksum before answering, and refuse if one
        /// fails. Off by default: it reads the whole snapshot, where a query
        /// alone reads only what it follows. The answer says either way whether
        /// this was done.
        #[arg(long)]
        verify: bool,
        #[arg(long)]
        stats: bool,
    },
    /// One fewest-hop time-respecting route between two entities.
    Path {
        snapshot: PathBuf,
        from: String,
        to: String,
        /// Only what is on this host, by the name `aetia inspect` lists. Both ends must be.
        #[arg(long)]
        host: Option<String>,
        /// Required: a path has two endpoints and no natural observation time.
        #[arg(long)]
        after: String,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// Exit 3 when the answer is not the whole story: the search expanded
        /// a node whose outbound edges were dropped by records the adapter
        /// could not use. `path` takes no budgets, so truncation cannot arise
        /// for it and is not among the causes.
        #[arg(long)]
        fail_on_truncated: bool,
        /// Verify every section's checksum before answering, and refuse if one
        /// fails. Off by default: it reads the whole snapshot, where a query
        /// alone reads only what it follows. The answer says either way whether
        /// this was done.
        #[arg(long)]
        verify: bool,
    },
    /// Ingest a telemetry file into a snapshot.
    Build {
        /// The telemetry files, in stream order. For CADETS several are read
        /// as ONE logical trace: one entity index spans them all, so an event
        /// in a later file resolves an entity defined in an earlier one, and
        /// record ordinals continue across the boundaries. Order matters there
        /// -- shell globbing sorts `.bin.10` before `.bin.2`, and the wrong
        /// order yields a valid graph whose offsets point at wrong records.
        /// sysmon reads several files in turn into one graph, where a process
        /// or file named in two of them is one node, but each offset is the
        /// record's own EventRecordID and does not say which file it is from.
        /// auditd takes one log and refuses several. `-` reads the log from
        /// stdin, --source auditd only.
        #[arg(required = true, num_args = 1..)]
        inputs: Vec<PathBuf>,
        /// Where to write the snapshot.
        #[arg(short, long)]
        out: PathBuf,
        /// Which adapter to use.
        #[arg(long, value_enum, default_value_t = SourceKind::Cadets)]
        source: SourceKind,
        /// Fail unless the input is clean: aborts on a truncated read, an
        /// entity kind conflict, a malformed record, inputs given out of
        /// stream order, an event the graph rejects, or a record read under a
        /// fallback assumption. Unsupported records and
        /// duplicates are counted, never fatal. Under --limit it judges only
        /// the records read. An assumption is a value the adapter GUESSED
        /// where one it read should be -- a SYSCALL with no arch= read against
        /// the x86_64 table, or a Sysmon record whose SystemTime stood in for a
        /// missing UtcTime. A lenient build counts them and says so on the
        /// `fidelity:` line, which is the right default; this refuses them.
        /// It is the one trigger every --source shares. For --source sysmon
        /// only that, a malformed record (an
        /// unreadable one included), a rejected event and GIVING SEVERAL
        /// .evtx INPUTS can fire. That last is a property of the command
        /// rather than of the input, and is refused before a byte is read: a
        /// sysmon source offset is the record's own EventRecordID, which
        /// restarts at 1 in every file, so across two inputs an offset names
        /// no single record. Build from one input, or drop --strict to accept
        /// offsets that resolve only within their own file. For
        /// --source auditd only that and a rejected event can
        /// fire: that reader reports no malformed record, and its truncated
        /// reads are not held against --strict, which is there as the
        /// builder's own safety net against an event it rejects. A finished
        /// log read once is truncated only by a --limit that cuts it. Under
        /// --follow the read IS truncated, by the operator's own request
        /// rather than by damage, and that alone does not violate --strict. A
        /// streamed read (`-`) is truncated too when it stops on anything but
        /// the end of the stream (the --limit, a read error, or more than a
        /// MiB with no newline), and none of those violates --strict either:
        /// check the report's `stream:` line.
        #[arg(long)]
        strict: bool,
        /// Read only the first N source records of the whole logical trace
        /// (malformed ones count; the bound spans all inputs, not each file),
        /// for fast iteration over a large trace. For CADETS both passes read
        /// those N, so the entity set is bounded too and events that reference
        /// an entity defined later are reported as "never defined"; a cut is
        /// recorded as a limit and does not mark the snapshot a partial read.
        /// For auditd a source record is a log LINE, and one audit event spans
        /// several, however the log is read; the group still open where the cap
        /// lands is accounted for from the lines it got, so an event there can
        /// be thinner than the log supports. A cap that cuts an auditd log
        /// short marks the snapshot a partial read; one the log never reaches
        /// does not, though a followed log is marked partial either way. A
        /// streamed read (`-`) is the exception at the boundary: a cap reached
        /// exactly as the stream ends still marks it partial, because telling
        /// that apart from a cut would mean blocking for a record that may
        /// never come. Not supported for --source sysmon.
        #[arg(long)]
        limit: Option<u64>,
        /// Schema for a raw Avro datum stream, applied to every input. Not
        /// needed for a container file.
        #[arg(long)]
        schema: Option<PathBuf>,
        /// Follow the log instead of reading it once: read what is there,
        /// then keep reading as it is written, and freeze one snapshot when
        /// a bound fires. The snapshot is always marked a truncated read,
        /// because a followed input has no end. --source auditd only.
        #[arg(long)]
        follow: bool,
        /// Stop a --follow read after this many milliseconds with no new
        /// bytes. Milliseconds rather than a duration string, so that no
        /// dependency is needed to parse it. Measured from the last byte
        /// read, not from the last event produced.
        #[arg(long, default_value_t = 5_000, requires = "follow")]
        follow_idle: u64,
        /// Accepted for compatibility and ignored: collapsing identical edges
        /// is the default. Passing it changes nothing; passing it together
        /// with --no-dedupe is a usage error rather than a silent precedence
        /// rule.
        // Hidden rather than removed: an existing command line keeps working,
        // but a flag that does nothing has no place in the help a person reads
        // to decide something.
        #[arg(long, hide = true)]
        dedupe: bool,
        /// Keep every edge, including those identical in source, destination,
        /// kind AND timestamp. The default collapses such edges into one
        /// carrying every one of their source offsets: no record is discarded,
        /// edges differing in timestamp are never merged, and query answers
        /// (nodes, roots, severed frontiers, completeness) are unchanged -- but
        /// the number of edges a traversal visits drops, and a closure's
        /// reported edge count drops with it. On the DARPA E3 trace the default
        /// removes 72% of edges and 45% of the snapshot. Pass this to reproduce
        /// the pre-collapse graph, which is the baseline section 5 measures
        /// duplicate volume against.
        #[arg(long, conflicts_with = "dedupe")]
        no_dedupe: bool,
    },
    /// Measure labelled-entity recall against a ground-truth label file.
    ///
    /// Distinct from `bench`: benchmarking uses internally generated workloads
    /// controlled by --scale and --seed, while evaluation reads an externally
    /// supplied snapshot and label file. The two produce independently
    /// versioned result documents.
    ///
    /// Exits 1 in three cases: a scenario's anchor did not resolve, a label
    /// selector was malformed, or an evaluated scenario resolved no `present`
    /// label at all. Each is broken input or nothing measured, and neither must
    /// read as a result. A well-formed selector that matched no node is a
    /// finding about the trace and exits 0. The document is still written on a
    /// non-zero exit.
    Eval {
        /// The snapshot to evaluate. Required: there is no generated fallback.
        #[arg(long)]
        snapshot: PathBuf,
        /// The ground-truth label file. Required.
        #[arg(long)]
        labels: PathBuf,
        /// Where to write the JSON document. Omitted, only the chosen format
        /// is printed.
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = InspectFormat::Text)]
        format: InspectFormat,
    },
    /// Measure ingest, construction and query cost on a synthetic workload.
    Bench {
        #[arg(value_enum)]
        which: BenchWhat,
        /// Where to write the results document.
        #[arg(short, long)]
        out: PathBuf,
        /// Measure these CADETS inputs instead of a generated trace. Several
        /// are read as one logical trace, as `aetia build` reads them.
        /// --scale and --seed do not apply, and --baseline is refused: a real
        /// trace's deterministic metrics are not the synthetic baseline.
        #[arg(long)]
        input: Vec<PathBuf>,
        /// A query target for the query benchmark, by selector, repeatable.
        /// Only with --input: a generated trace reports its own targets, which
        /// is why its case set is fixed. Without any, --input runs no query
        /// benchmark rather than reporting zeros.
        #[arg(long, requires = "input")]
        target: Vec<String>,
        /// Event count. Entity counts derive from it at fixed ratios.
        #[arg(long, default_value_t = 100_000)]
        scale: u64,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long, default_value_t = 50)]
        iterations: u32,
        /// Small scale and few iterations: what CI runs. Overrides --scale
        /// and --iterations.
        #[arg(long)]
        quick: bool,
        /// Compare the deterministic tier against this committed baseline,
        /// failing on any difference. A missing baseline is an error;
        /// set UPDATE_BASELINE=1 to write or overwrite it. A baseline belongs to the command that
        /// blessed it: a `build` run does not match an `all` baseline, and
        /// --input is refused outright because a real trace's deterministic
        /// metrics are a different population from the generated workload's.
        #[arg(long, conflicts_with = "input")]
        baseline: Option<PathBuf>,
    },
}
