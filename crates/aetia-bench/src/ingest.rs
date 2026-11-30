use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use aetia_cadets::{CadetsSource, ADAPTER_VERSION};
use aetia_graph::{Graph, GraphBuilder, PushOutcome};
use aetia_model::{InputRecord, Source, SourceError};

use crate::rss::peak_rss_bytes;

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

/// Ingest `input` into a snapshot at `snapshot_out`, timing each stage.
///
/// This mirrors the lenient path of `aetia_cli::build`'s loop and must stay in
/// step with it. The parity test in `aetia-cli` asserts that both produce an
/// identical graph, report and section layout for the same input.
pub fn ingest(input: &Path, snapshot_out: &Path) -> Result<Ingested, SourceError> {
    let bytes = std::fs::metadata(input).ok().map(|m| m.len());
    let mut stage_us = BTreeMap::new();
    let mut total = Duration::ZERO;
    let mut stage = |name: &str, t: Instant| {
        let d = t.elapsed();
        total += d;
        stage_us.insert(name.to_string(), d.as_micros() as u64);
    };

    let t = Instant::now();
    let mut source =
        CadetsSource::open_limited(std::slice::from_ref(&input.to_path_buf()), None, None)?;
    stage("open_and_index", t);

    let mut builder = GraphBuilder::new(source.name(), ADAPTER_VERSION);
    // The manifest `aetia build` records. `tests/bench_parity.rs` asserts the
    // two agree byte for byte for a single input, which is what the benchmark
    // measures; the bench gives every manifest row its one `input`, so for
    // several inputs the two would differ.
    builder.set_inputs(
        source
            .input_record_counts()
            .iter()
            .map(|&records| InputRecord {
                name: input
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| input.display().to_string()),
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
            // build.rs's lenient path counts every other error as malformed.
            Err(_) => builder.record_malformed(),
        }
    }
    stage("decode_and_push", t);

    let t = Instant::now();
    let graph = builder.freeze();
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
