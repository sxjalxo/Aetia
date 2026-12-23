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

/// What a process does and when. These two fields are what bound a backward
/// closure; the degree skew does not. Skew shapes the marginal degree
/// distribution, while closure size is governed by the correlation structure —
/// which process touches which file, and when.
struct Activity {
    start: i64,
    len: i64,
    files: Vec<u64>,
}

/// Files are not shared globally. Each process works in a neighbourhood of the
/// file range, so processes far apart never touch the same file, and the skew
/// applies INSIDE a neighbourhood — giving each one its own small hub instead
/// of one global hub that every process shares.
///
/// The width is an absolute count, deliberately NOT a fraction of `files`, so
/// the local structure stays fixed while the graph grows. `P·W/F = 3.2` counts
/// the processes whose neighbourhood COVERS a file, not the ones that TOUCH it,
/// and it overcounts: working-set sizes are skewed and deduped, the pick inside
/// a neighbourhood is skewed again, and only about 61% of declared files are
/// touched at all. Measured distinct process-to-file pairs per touched file are
/// 1.80 at 2k events, 1.78 at 5k, 1.58 at 20k and 1.58 at 100k: about half of
/// 3.2, and drifting 12% across scale rather than constant. A width
/// proportional to `files` would hold the closure fraction constant, which is
/// the bug this replaces.
const NEIGHBOURHOOD: u64 = 16;

/// Most processes touch two or three files; a few touch many. Skewing the
/// working-set SIZE rather than fixing it is what real process behaviour looks
/// like, and it keeps the heavy-tailed degree distribution as a consequence of
/// the locality model instead of a second mechanism tuned on its own.
fn working_set(rng: &mut Rng, files: u64) -> Vec<u64> {
    const MIN: u64 = 2;
    const MAX: u64 = 32;
    let width = NEIGHBOURHOOD.min(files);
    let home = if files > width {
        rng.next_u64() % (files - width + 1)
    } else {
        0
    };
    let w = MIN + rng.skewed_index(MAX - MIN + 1);
    let mut set: Vec<u64> = (0..w).map(|_| home + rng.skewed_index(width)).collect();
    // Deduplicated so a process's distinct file count is its real working set.
    // The dedup can shrink it, which is deterministic and fine.
    set.sort_unstable();
    set.dedup();
    set
}

/// The entity identities the generator chose for the cases a query benchmark
/// needs stable targets for. A synthetic trace has no named paths, so without
/// these a benchmark would either hardcode ids that drift with the generator
/// or pick arbitrary nodes whose latency means nothing.
///
/// Each process works in a file neighbourhood and the skew is local to it, so
/// `busiest_file` is wherever the neighbourhoods overlap most: a measured
/// outcome that varies with the seed, not a structural constant. The seed test
/// is carried by it, by `deepest_tail` and by `median_touched_file`. `mid_depth_process` is a process at
/// half the deepest process's fork depth, rounded up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyntheticTargets {
    pub busiest_file: EntityId,
    /// The median of the touched files by touch count, ties broken on file
    /// index. Touch count does NOT predict closure size in this workload:
    /// measured at 83 nodes against the hub's 82 at `--quick`, and 142 against
    /// 38 at 8,000 events. This is a second structurally different target, not
    /// a typical or small-closure one, and no ordering against `busiest_file`
    /// is asserted or implied.
    pub median_touched_file: EntityId,
    pub deepest_tail: EntityId,
    pub mid_depth_process: EntityId,
    /// The middle of the generated timeline. The generator owns the timeline,
    /// so it reports this rather than leaving the benchmark to infer one.
    pub mid_time: i64,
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
    // Entities that are never declared. A mappable event naming one is dropped
    // with an attribution, which is what produces severance; an unsupported
    // event TYPE would not, because `sides()` gives those `(Both, Both)` and the
    // adapter deliberately attributes nothing to a bookkeeping drop.
    let ghost_id = |i: u64| 0x9000_0000_0000_0000u128 + i as u128;

    // every record is buffered before writing, which is gigabytes at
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
    let span = scale.max(1) as i64;
    let mut act: Vec<Activity> = Vec::with_capacity(processes as usize);
    act.push(Activity {
        start: 1,
        len: span,
        files: working_set(&mut rng, files),
    });

    // A monotonic counter for event uuids. Timestamps are no longer unique once
    // they come from a window, so they cannot serve as identity.
    let mut ev_seq: u64 = 0;
    let mut depth = vec![0u32; processes as usize];
    for child in 1..processes {
        let parent = rng.skewed_index(child) as usize;
        depth[child as usize] = depth[parent] + 1;
        // The fork lands inside the parent's window, so ancestry is
        // time-respecting by construction: the parent's earlier events precede
        // the fork and the child's follow it.
        let start = act[parent].start + (rng.next_u64() % act[parent].len.max(1) as u64) as i64;
        // Skewed, so most children are short-lived and a few are not.
        let remaining = (span + 1 - start).max(1) as u64;
        let len = 1 + rng.skewed_index(remaining) as i64;
        act.push(Activity {
            start,
            len,
            files: working_set(&mut rng, files),
        });
        ev_seq += 1;
        records.push(envelope_event(
            event_id(ev_seq),
            "EVENT_FORK",
            proc_id(parent as u64),
            proc_id(child),
            start,
            None,
        ));
    }

    let mut file_touches = vec![0u64; files as usize];
    let mut first_read = vec![i64::MAX; files as usize];
    let mut first_write = vec![i64::MAX; files as usize];
    struct Ghost {
        at: usize,
        n: u64,
        seq: u64,
        ts: i64,
        process: u64,
    }
    let mut ghost_slots: Vec<Ghost> = Vec::new();
    for n in 0..scale {
        let p = rng.skewed_index(processes) as usize;
        let a = &act[p];
        let f = a.files[(rng.next_u64() % a.files.len() as u64) as usize];
        let ts = a.start + (rng.next_u64() % a.len.max(1) as u64) as i64;
        file_touches[f as usize] += 1;
        let first = if n % 2 == 0 {
            &mut first_write
        } else {
            &mut first_read
        };
        first[f as usize] = first[f as usize].min(ts);
        // A path attaches only to a file object, which both of these touch.
        let (ty, path) = if n % 2 == 0 {
            ("EVENT_WRITE", Some(format!("/synth/{f}")))
        } else {
            ("EVENT_READ", None)
        };
        ev_seq += 1;
        records.push(envelope_event(
            event_id(ev_seq),
            ty,
            proc_id(p as u64),
            file_id(f),
            ts,
            path.as_deref(),
        ));
        // Roughly one record in fifty is unmappable, interleaved rather than
        // appended so severance lands mid-trace where it affects traversals.
        // The record's slot is reserved now and filled once the loop has seen
        // which files were ever written (see below).
        if n % 50 == 49 {
            ev_seq += 1;
            ghost_slots.push(Ghost {
                at: records.len(),
                n,
                seq: ev_seq,
                ts,
                process: p as u64,
            });
            records.push(records[records.len() - 1].clone());
        }
    }

    // A backward `why` reports a severed frontier only at a node that lost
    // INBOUND data and has no inbound edge left at the time the walk arrives.
    // A file that is only ever written after it is read has exactly that
    // shape: a reader reaching it finds nothing earlier. Severing one is what an
    // input whose writer was lost looks like, and it is where the frontier
    // shows. Severing a file whose writers all precede every reader would change
    // nothing a traversal could see.
    let early_read: Vec<u64> = (0..files)
        .filter(|f| first_read[*f as usize] < first_write[*f as usize])
        .collect();
    for g in &ghost_slots {
        let (subject, object) = if g.n % 500 == 499 {
            // Both ends never declared: nothing mapped ever named them, so this
            // attribution cannot be placed and lands in unattributable_drops.
            (ghost_id(g.n), ghost_id(g.n + 1))
        } else if g.n % 100 == 49 || early_read.is_empty() {
            // A real process writing to a file that was never declared: the
            // severance is attributed to the process, on its OUTBOUND side.
            (proc_id(g.process), ghost_id(g.n))
        } else {
            // A never-declared writer onto a file that was read before it was first written:
            // the file loses the INBOUND edge a reader would have found.
            let f = early_read[(g.n / 100) as usize % early_read.len()];
            (ghost_id(g.n), file_id(f))
        };
        records[g.at] = envelope_event(event_id(g.seq), "EVENT_WRITE", subject, object, g.ts, None);
    }

    let busiest = file_touches
        .iter()
        .enumerate()
        .max_by_key(|(_, c)| **c)
        .map(|(i, _)| i as u64)
        .unwrap_or(0);
    let mut touched: Vec<(u64, u64)> = file_touches
        .iter()
        .enumerate()
        .filter(|(_, c)| **c > 0)
        .map(|(i, c)| (*c, i as u64))
        .collect();
    touched.sort_unstable();
    // Falls back to the busiest file only when nothing was touched at all.
    let median = touched.get(touched.len() / 2).map_or(busiest, |(_, i)| *i);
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
            median_touched_file: EntityId(file_id(median)),
            deepest_tail: EntityId(proc_id(deepest)),
            mid_depth_process: EntityId(proc_id(mid)),
            mid_time: 1 + span / 2,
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
        assert_eq!(ta.median_touched_file, tb.median_touched_file);
        assert_eq!(ta.deepest_tail, tb.deepest_tail);
        assert_eq!(ta.mid_depth_process, tb.mid_depth_process);
        assert_eq!(ta.mid_time, tb.mid_time);
        // Windows, fork starts and working sets decide the content, and none of
        // them shows in the file size or the targets, so compare the full
        // decoded sequence in record order.
        let seq = |p: &std::path::Path| -> Vec<(EntityId, EntityId, i64)> {
            read_events(p)
                .1
                .iter()
                .map(|e| (e.src.id, e.dst.id, e.ts.0))
                .collect()
        };
        let (sa, sb) = (seq(&a), seq(&b));
        assert!(!sa.is_empty());
        assert_eq!(sa, sb, "same seed, same event sequence");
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

    /// Every event the adapter yields. The generator deliberately emits records
    /// the adapter cannot map, so a helper that insisted every record mapped
    /// would panic on its own fixture.
    fn read_events(
        path: &std::path::Path,
    ) -> (aetia_cadets::CadetsSource, Vec<aetia_model::Event>) {
        let (src, events, _dropped) = read_events_and_drops(path);
        (src, events)
    }

    /// Mapped events, plus a count of the records the adapter refused.
    fn read_events_and_drops(
        path: &std::path::Path,
    ) -> (aetia_cadets::CadetsSource, Vec<aetia_model::Event>, u64) {
        let mut src =
            aetia_cadets::CadetsSource::open(std::slice::from_ref(&path.to_path_buf()), None)
                .expect("open");
        let mut out = Vec::new();
        let mut dropped = 0u64;
        for ev in src.events() {
            match ev {
                Ok(e) => out.push(e),
                Err(aetia_model::SourceError::UnsupportedRecord { .. }) => dropped += 1,
                // A malformed record in a generated fixture is a generator bug,
                // not a drop.
                Err(other) => {
                    panic!("the generator emitted a record the adapter calls damage: {other:?}")
                }
            }
        }
        (src, out, dropped)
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
            let (src, events, dropped) = read_events_and_drops(&path);
            let processes = (scale / 100).max(2);
            let files = (scale / 20).max(2);
            // One fork per process after the first pins the process count.
            // Two independently known quantities, asserted separately so a lost
            // normal event cannot be masked by a mapped ghost.
            assert_eq!(
                events.len() as u64,
                scale + processes - 1,
                "scale {scale}: every normal event maps"
            );
            assert_eq!(dropped, scale / 50, "scale {scale}: every ghost is dropped");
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

    /// Every `Event` record must carry its own uuid. The adapter ignores event
    /// uuids entirely (it skips events when indexing and never reads the field),
    /// so nothing else in the workspace would catch a collision, which is why
    /// this reads the container directly. The `ev_seq` counter is data hygiene
    /// for any other CDM consumer, not a fix for observable breakage: events
    /// once took their uuid from the timestamp, which windows make non-unique.
    #[test]
    fn every_event_record_has_a_distinct_uuid() {
        let d = dir("every_event_record_has_a_distinct_uuid");
        let (path, _) = synthetic_trace(&d, 4_000, 11).expect("trace");
        let mut uuids = std::collections::HashSet::new();
        let mut events = 0usize;
        for rec in aetia_cadets::RecordStream::open(&path, None).expect("open") {
            let value = rec.expect("record").1;
            let Some(("Event", inner)) =
                aetia_cadets::variant(&value, aetia_cadets::CdmVersion::V18)
            else {
                continue;
            };
            let apache_avro::types::Value::Record(fields) = inner else {
                panic!("an Event decodes to a record: {inner:?}");
            };
            let (_, uuid) = fields
                .iter()
                .find(|(k, _)| k == "uuid")
                .expect("an Event has a uuid");
            events += 1;
            uuids.insert(format!("{uuid:?}"));
        }
        assert!(events > 0, "the trace has events");
        assert_eq!(uuids.len(), events, "every Event needs its own uuid");
    }

    /// `mid_time` is what the benchmark's time-bounded query case uses. If it did
    /// not sit near the middle of the timeline, an `--at` bound there would prune
    /// everything or nothing, and the case would prove neither.
    #[test]
    fn mid_time_splits_the_trace_roughly_in_half() {
        let d = dir("mid_time_splits_the_trace_roughly_in_half");
        let (path, targets) = synthetic_trace(&d, 4_000, 11).expect("trace");
        let (_, events) = read_events(&path);
        let before = events.iter().filter(|e| e.ts.0 <= targets.mid_time).count();
        let frac = before as f64 / events.len() as f64;
        eprintln!("events at or before mid_time: {frac:.3}");
        assert!(
            (0.25..=0.75).contains(&frac),
            "mid_time must split the trace, got {frac:.3} before it"
        );
    }

    /// A child is forked while its parent is alive, so the fork edge's timestamp
    /// is inside the parent's window. Without this, ancestry chains would not be
    /// time-respecting and `why` could not walk them.
    #[test]
    fn a_fork_happens_while_the_parent_is_active() {
        let d = dir("a_fork_happens_while_the_parent_is_active");
        let (path, _) = synthetic_trace(&d, 4_000, 11).expect("trace");
        let (_, events) = read_events(&path);
        let forks: Vec<_> = events
            .iter()
            .filter(|e| e.kind == aetia_model::EdgeKind::Spawn)
            .collect();
        assert!(!forks.is_empty(), "the trace has a process tree");
        for f in &forks {
            let child_first = events
                .iter()
                .filter(|e| e.src == f.dst || e.dst == f.dst)
                .map(|e| e.ts.0)
                .min()
                .expect("the child appears at least in its own fork");
            assert!(
                child_first >= f.ts.0,
                "a child's first appearance {child_first} precedes its fork {}",
                f.ts.0
            );
        }
    }
}
