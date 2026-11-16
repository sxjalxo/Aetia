use std::path::{Path, PathBuf};

use aetia_model::EntityId;

use crate::{envelope, envelope_event, envelope_process, uuid128, write_envelope};

/// xorshift64. Five lines, deterministic, and no dependency — `rand` would be
/// a new one. No statistical quality is claimed: this shapes a workload.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // Scramble first (the splitmix64 finalizer): `seed | 1` alone maps
        // seeds 42 and 43 to the same state, so adjacent seeds would give the
        // same trace. A zero state is a fixed point for xorshift, so also
        // never allow it.
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        Rng((z ^ (z >> 31)) | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    /// Uniform in [0, 1).
    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// A power-law-skewed index into `0..n`, concentrating on low indices:
    /// `u^3`, not the `u^2` first tried, which gave a files-only p99/p50 of 6.7
    /// against the required 8 (uniform gives 1.55).
    /// Real telemetry is heavy-tailed: a few processes touch thousands of
    /// files while most touch two or three. A uniform pick would give a
    /// degree distribution nothing like that, and query figures measured on
    /// it would not transfer to real data.
    fn skewed_index(&mut self, n: u64) -> u64 {
        let u = self.next_f64();
        let i = (u * u * u * n as f64) as u64;
        i.min(n.saturating_sub(1))
    }
}

/// The entity identities the generator chose for the cases a query benchmark
/// needs stable targets for. A synthetic trace has no named paths, so without
/// these a benchmark would either hardcode ids that drift with the generator
/// or pick arbitrary nodes whose latency means nothing.
///
/// `busiest_file` is file index 0 by construction of the skew, which peaks
/// there, not by measurement, so it barely varies with the seed. The seed test
/// is therefore carried by `deepest_tail`. `mid_depth_process` is a process at
/// half the deepest process's fork depth, rounded up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyntheticTargets {
    pub busiest_file: EntityId,
    pub deepest_tail: EntityId,
    pub mid_depth_process: EntityId,
}

/// A CDM trace of `scale` events through the real `TCCDMDatum` envelope.
///
/// Entity counts derive from `scale` at fixed ratios so the graph's shape is
/// constant as scale grows and figures at different scales stay comparable.
///
/// The emitted container's bytes are not identical between runs, because
/// `apache-avro` writes a random sync marker per file. No metric depends on
/// that: the file's size is stable, record order is the order emitted here,
/// and every deterministic metric is a function of content and read order.
pub fn synthetic_trace(
    dir: &Path,
    scale: u64,
    seed: u64,
) -> std::io::Result<(PathBuf, SyntheticTargets)> {
    let processes = (scale / 100).max(2);
    let files = (scale / 20).max(2);
    let mut rng = Rng::new(seed);

    // Entity uuids are allocated in blocks so ids of different kinds can never
    // collide.
    let proc_id = |i: u64| 0x1000_0000_0000_0000u128 + i as u128;
    let file_id = |i: u64| 0x2000_0000_0000_0000u128 + i as u128;
    let event_id = |i: u64| 0x3000_0000_0000_0000u128 + i as u128;

    // ponytail: every record is buffered before writing, which is gigabytes at
    // ten million events. Fine at the default 100_000 and `--quick` 5_000;
    // stream into the OCF writer if a larger scale is ever needed.
    let mut records = Vec::with_capacity((processes + files + scale) as usize);
    for i in 0..processes {
        records.push(envelope_process(proc_id(i), 1000 + i as i32, 1, "synth"));
    }
    for i in 0..files {
        records.push(envelope("FileObject", vec![("uuid", uuid128(file_id(i)))]));
    }

    // One fork per process after the first gives the graph depth; the parent
    // is a skewed pick, so the process tree is deep in a few places and flat
    // in most, like a real one. Timestamps start at 1 and never hit 0, which
    // the adapter would drop as damage.
    let mut ts: i64 = 1;
    let mut depth = vec![0u32; processes as usize];
    for child in 1..processes {
        let parent = rng.skewed_index(child);
        depth[child as usize] = depth[parent as usize] + 1;
        records.push(envelope_event(
            event_id(ts as u64),
            "EVENT_FORK",
            proc_id(parent),
            proc_id(child),
            ts,
            None,
        ));
        ts += 1;
    }

    let mut file_touches = vec![0u64; files as usize];
    for n in 0..scale {
        let p = rng.skewed_index(processes);
        let f = rng.skewed_index(files);
        file_touches[f as usize] += 1;
        // A path attaches only to a file object, which both of these touch.
        let (ty, path) = if n % 2 == 0 {
            ("EVENT_WRITE", Some(format!("/synth/{f}")))
        } else {
            ("EVENT_READ", None)
        };
        records.push(envelope_event(
            event_id(ts as u64),
            ty,
            proc_id(p),
            file_id(f),
            ts,
            path.as_deref(),
        ));
        ts += 1;
    }

    let busiest = file_touches
        .iter()
        .enumerate()
        .max_by_key(|(_, c)| **c)
        .map(|(i, _)| i as u64)
        .unwrap_or(0);
    let max_depth = depth.iter().copied().max().unwrap_or(0);
    let deepest = depth.iter().position(|d| *d == max_depth).unwrap_or(0) as u64;
    // The first process at half the deepest depth, rounded up. Every depth from
    // 0 to the maximum exists, because the deepest process's ancestors have them.
    let mid_depth = max_depth.div_ceil(2);
    let mid = depth.iter().position(|d| *d == mid_depth).unwrap_or(0) as u64;

    let path = write_envelope(dir, &format!("synthetic-{scale}-{seed}.bin"), &records)?;

    Ok((
        path,
        SyntheticTargets {
            busiest_file: EntityId(file_id(busiest)),
            deepest_tail: EntityId(proc_id(deepest)),
            mid_depth_process: EntityId(proc_id(mid)),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_model::Source;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join("aetia-synthetic").join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    /// The same seed must give the same logical trace. The Avro container's
    /// bytes are NOT stable — apache-avro writes a random sync marker — so
    /// this compares record counts and the chosen targets, which are what
    /// every deterministic metric derives from.
    #[test]
    fn the_same_seed_gives_the_same_trace() {
        let d = dir("the_same_seed_gives_the_same_trace");
        let (a, ta) = synthetic_trace(&d.join("a"), 2_000, 42).expect("a");
        let (b, tb) = synthetic_trace(&d.join("b"), 2_000, 42).expect("b");
        assert_eq!(
            std::fs::metadata(&a).unwrap().len(),
            std::fs::metadata(&b).unwrap().len(),
            "same seed, same size"
        );
        assert_eq!(ta.busiest_file, tb.busiest_file);
        assert_eq!(ta.deepest_tail, tb.deepest_tail);
        assert_eq!(ta.mid_depth_process, tb.mid_depth_process);
    }

    #[test]
    fn a_different_seed_gives_a_different_trace() {
        let d = dir("a_different_seed_gives_a_different_trace");
        let (_, ta) = synthetic_trace(&d.join("a"), 2_000, 42).expect("a");
        let (_, tb) = synthetic_trace(&d.join("b"), 2_000, 43).expect("b");
        assert_ne!(
            (ta.busiest_file, ta.deepest_tail),
            (tb.busiest_file, tb.deepest_tail),
            "the seed must actually steer the workload"
        );
    }

    /// Every event the adapter yields. An adapter error fails the test rather
    /// than reading as a shorter trace: a test about what the adapter produces
    /// must not quietly drop what it refuses to produce.
    fn read_events(
        path: &std::path::Path,
    ) -> (aetia_cadets::CadetsSource, Vec<aetia_model::Event>) {
        let mut src = aetia_cadets::CadetsSource::open(path, None).expect("open");
        let mut out = Vec::new();
        for ev in src.events() {
            out.push(ev.expect("the adapter must read every generated event"));
        }
        (src, out)
    }

    /// The whole point of the skew. A uniform workload has a completely
    /// different degree distribution from real telemetry, so query figures
    /// measured on one would not transfer. Asserted as a property rather than
    /// assumed, because nothing else would fail if the skew were lost.
    ///
    /// Measured over FILES only: processes see about five times the touches a
    /// file does, so pooling both would let the process/file split alone fake
    /// a spread. Probed against a uniform pick, which gives p50=20 p99=31 and fails.
    #[test]
    fn the_workload_is_heavy_tailed_not_uniform() {
        let d = dir("the_workload_is_heavy_tailed_not_uniform");
        let (path, _) = synthetic_trace(&d, 20_000, 7).expect("trace");

        // Count how many events touch each file by reading the trace back.
        let (_, events) = read_events(&path);
        let mut touches: std::collections::HashMap<EntityId, u64> =
            std::collections::HashMap::new();
        for ev in &events {
            for id in [ev.src.id, ev.dst.id] {
                if id.0 >> 60 == 2 {
                    *touches.entry(id).or_insert(0) += 1;
                }
            }
        }
        let mut counts: Vec<u64> = touches.into_values().collect();
        counts.sort_unstable();
        let p50 = counts[counts.len() / 2];
        let p99 = counts[counts.len() * 99 / 100];
        eprintln!("heavy-tail files p50={p50} p99={p99}");
        assert!(
            p99 >= p50 * 8,
            "p99/p50 must show a heavy tail, got p50={p50} p99={p99}"
        );
    }

    /// The entity ratios are the contract a later task relies on for
    /// comparability across scales, so assert them directly, counted through
    /// the adapter, rather than through a file-size proxy.
    #[test]
    fn entity_counts_follow_the_fixed_ratios_at_every_scale() {
        let d = dir("entity_counts_follow_the_fixed_ratios_at_every_scale");
        for scale in [10, 2_000, 20_000] {
            let (path, _) = synthetic_trace(&d.join(scale.to_string()), scale, 5).expect("trace");
            let (src, events) = read_events(&path);
            let processes = (scale / 100).max(2);
            let files = (scale / 20).max(2);
            // One fork per process after the first pins the process count.
            assert_eq!(events.len() as u64, scale + processes - 1, "scale {scale}");
            assert_eq!(
                src.index_counts().entities,
                processes + files,
                "scale {scale}: processes + files"
            );
        }
    }

    /// Ten times the events should be about ten times the bytes.
    #[test]
    fn file_size_grows_linearly_with_scale() {
        let d = dir("file_size_grows_linearly_with_scale");
        let (small, _) = synthetic_trace(&d.join("s"), 2_000, 5).expect("s");
        let (large, _) = synthetic_trace(&d.join("l"), 20_000, 5).expect("l");
        let ratio = std::fs::metadata(&large).unwrap().len() as f64
            / std::fs::metadata(&small).unwrap().len() as f64;
        assert!(
            (6.0..14.0).contains(&ratio),
            "ten times the events should be roughly ten times the bytes, got {ratio}"
        );
    }

    /// A timestamp of zero is counted as damage and the adapter drops the event
    /// before yielding it, so a generator that emitted one would just produce
    /// fewer events. Assert the exact count so a vanished event fails here.
    #[test]
    fn every_event_has_a_positive_timestamp() {
        let d = dir("every_event_has_a_positive_timestamp");
        let scale = 2_000;
        let (path, _) = synthetic_trace(&d, scale, 11).expect("trace");
        let (_, events) = read_events(&path);
        let processes = (scale / 100).max(2);
        assert_eq!(
            events.len() as u64,
            scale + processes - 1,
            "scale write/read events plus one fork per process after the first"
        );
        for ev in &events {
            assert!(ev.ts.0 > 0, "timestamp must be positive, got {}", ev.ts.0);
        }
    }

    /// The mid-depth target must really sit at half the tree's depth, not at an
    /// index that merely sounds central.
    #[test]
    fn the_mid_depth_target_sits_between_the_root_and_the_deepest_tail() {
        let d = dir("the_mid_depth_target_sits_between_the_root_and_the_deepest_tail");
        let (path, t) = synthetic_trace(&d, 20_000, 3).expect("trace");
        let (_, events) = read_events(&path);
        let mut parent = std::collections::HashMap::new();
        for ev in events
            .iter()
            .filter(|e| e.src.id.0 >> 60 == 1 && e.dst.id.0 >> 60 == 1)
        {
            parent.insert(ev.dst.id, ev.src.id);
        }
        let depth = |mut id: EntityId| {
            let mut n = 0u32;
            while let Some(p) = parent.get(&id) {
                id = *p;
                n += 1;
            }
            n
        };
        let (deep, mid) = (depth(t.deepest_tail), depth(t.mid_depth_process));
        assert!(deep >= 2, "the tree has depth, got {deep}");
        assert_eq!(mid, deep.div_ceil(2), "mid-depth is half the deepest depth");
    }
}
