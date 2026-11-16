use aetia_model::Timestamp;
use aetia_query::{why, Budgets};

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join("aetia-locality").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// The fraction of the graph that a `why` on the busiest file reaches.
fn closure_fraction(name: &str, scale: u64, seed: u64) -> f64 {
    let d = dir(name);
    let (input, targets) = aetia_bench::synthetic_trace(&d, scale, seed).expect("trace");
    let snap = d.join("g.aetia");
    aetia_bench::ingest::ingest(&input, &snap).expect("ingest");
    let g = aetia_graph::Graph::open(&snap).expect("open");
    let n = g
        .node_by_entity(targets.busiest_file)
        .expect("the busiest file is in the graph");
    let sg = why(&g, n, Timestamp(i64::MAX), Budgets::default());
    sg.stats.nodes_in_result as f64 / g.counts().nodes as f64
}

/// The headline property of this plan, and it is a TREND, not a threshold.
///
/// Before locality, the fraction was 99.7% at 5k events and 99.1% at 100k:
/// flat across a 20x scale change, which is exactly why those query figures
/// did not transfer to a real trace. In real provenance a closure's size is
/// roughly independent of how long the trace ran, so a 10x longer trace must
/// make the closure a materially smaller fraction of it.
///
/// A bare `large < small` would pass on the 0.997 -> 0.991 drift the old
/// generator already produced, so the margin is what gives this teeth.
/// Measured at 2k and 20k, seed 7: small=0.6374 large=0.3055, ratio=0.4794.
/// The generator is deterministic, so the measurement is exact. FALL is 0.50:
/// the ratio rounded up to the next 0.05. The usual +0.10 headroom is
/// deliberately NOT added, because it would give 0.60 and a bound above 0.5
/// is the point at which the locality work has failed its purpose.
#[test]
fn the_closure_fraction_falls_as_scale_grows() {
    const FALL: f64 = 0.50;
    let small = closure_fraction("frac_small", 2_000, 7);
    let large = closure_fraction("frac_large", 20_000, 7);
    eprintln!(
        "closure fraction: 2k={small:.4}  20k={large:.4}  ratio={:.4}",
        large / small
    );
    assert!(
        large <= small * FALL,
        "a 10x longer trace must shrink the closure fraction to at most {FALL} of it:          2k={small:.4} 20k={large:.4}"
    );
}
