use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aetia_cadets::{CadetsSource, ADAPTER_VERSION};
use aetia_graph::{Graph, GraphBuilder, PushOutcome};
use aetia_model::{InputRecord, Source, SourceError};

use crate::rss::peak_rss_bytes;

/// The file name, or the full path only when there is none.
///
/// A copy of `aetia_cli::build`'s function of the same name, not a call to it:
/// this crate cannot depend on the CLI. The parity test is what keeps the two
/// in step, and it compares the manifests they produce rather than trusting
/// that the copy was made faithfully.
fn display_name(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string())
}

pub struct Ingested {
    pub graph: Graph,
    /// Wall time per stage in microseconds, so a zero means faster than a
    /// microsecond, not unmeasured.
    ///
    /// Parse is not a separate stage: the adapter decodes lazily as the push
    /// loop pulls from `events()`, so decoding is inside `decode_and_push`.
    pub stage_us: BTreeMap<String, u64>,
    /// Absent when no time was measured to divide by, never zero.
    pub events_per_sec: Option<f64>,
    pub mb_per_sec: Option<f64>,
    pub peak_rss_bytes: Option<u64>,
}

/// Ingest `inputs` into a snapshot at `snapshot_out`, timing each stage.
///
/// Several inputs are read as one logical trace, which is what `aetia build`
/// does and what a real dataset needs: DARPA E3 CADETS ships as three Avro
/// files of one topic. The byte total is the sum across them, so `mb_per_sec`
/// describes the whole read.
///
/// This mirrors the lenient path of `aetia_cli::build`'s loop and must stay in
/// step with it. The parity test in `aetia-cli` asserts that both produce an
/// identical graph, report and section layout for the same inputs.
///
/// The lenient path is the WHOLE of what is mirrored. `strict` and `--limit`
/// are deliberately absent: a benchmark that aborted partway through a trace
/// would be measuring the abort, and one that stopped at N records would be
/// measuring N rather than the trace. Their absence is the design, not a gap
/// to be closed by a later reader bringing the two loops into fuller
/// agreement.
pub fn ingest(inputs: &[PathBuf], snapshot_out: &Path) -> Result<Ingested, SourceError> {
    let bytes = inputs
        .iter()
        .try_fold(0u64, |acc, p| {
            std::fs::metadata(p).ok().map(|m| acc + m.len())
        })
        .filter(|_| !inputs.is_empty());
    let mut stage_us = BTreeMap::new();
    let mut total = Duration::ZERO;
    let mut stage = |name: &str, t: Instant| {
        let d = t.elapsed();
        total += d;
        stage_us.insert(name.to_string(), d.as_micros() as u64);
    };

    let t = Instant::now();
    let mut source = CadetsSource::open_limited(inputs, None, None)?;
    stage("open_and_index", t);

    let mut builder = GraphBuilder::new(source.name(), ADAPTER_VERSION);
    // The manifest `aetia build` records, built the same way: each input
    // zipped with its OWN record count, named by file name rather than full
    // path, because a manifest is evidence about the trace and not about one
    // machine's directory layout. `tests/bench_parity.rs` asserts the two
    // agree byte for byte, for one input and for several.
    builder.set_inputs(
        inputs
            .iter()
            .zip(source.input_record_counts())
            .map(|(p, &records)| InputRecord {
                name: display_name(p).into(),
                records,
            })
            .collect(),
    );
    let t = Instant::now();
    let mut mapped = 0u64;
    for item in source.events() {
        match item {
            Ok(ev) => {
                if let PushOutcome::Accepted(_) = builder.push(ev) {
                    mapped += 1;
                }
            }
            Err(SourceError::UnsupportedRecord { kind, touched }) => {
                builder.note_drop(&touched, &kind);
                builder.record_unsupported();
            }
            // As in build.rs, which refuses a failed read and counts every
            // other error as malformed.
            Err(e @ SourceError::Io(_)) => return Err(e),
            Err(_) => builder.record_malformed(),
        }
    }
    for (side, reason) in source.severed() {
        builder.note_severed(side, reason);
    }
    stage("decode_and_push", t);

    let t = Instant::now();
    // The read above went through the real CADETS adapter, so the snapshot
    // carries that adapter's own declaration rather than a claim that nothing
    // was qualified. `tests/bench_parity.rs` compares the two reports as whole
    // structs, which holds unconditionally only while both sides take fidelity
    // from the same place; with `unqualified()` here it held only for inputs
    // that dropped nothing.
    //
    // `SourceError::Io` is this crate's only general-purpose variant and
    // already carries the snapshot writer's failures below, so the refusal of
    // an overflowed counter travels out the same way.
    let graph = builder.freeze(
        source
            .fidelity()
            .map_err(|e| SourceError::Io(e.to_string()))?,
    );
    stage("freeze", t);

    let t = Instant::now();
    graph
        .write_snapshot(snapshot_out)
        .map_err(|e| SourceError::Io(e.to_string()))?;
    stage("serialize", t);

    let secs = total.as_secs_f64();
    let rate = |n: f64| (secs > 0.0).then(|| n / secs);

    Ok(Ingested {
        graph,
        stage_us,
        events_per_sec: rate(mapped as f64),
        mb_per_sec: bytes.and_then(|b| rate(b as f64 / 1_048_576.0)),
        peak_rss_bytes: peak_rss_bytes(),
    })
}
