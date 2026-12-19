//! Lint: no crate may pretty-print a `serde_json::Value` directly.
//!
//! `serde_json` objects are ordered by the `preserve_order` feature, which any
//! dependency can switch on for the whole workspace (`evtx` does). A `Value`
//! rendered with a bare `serde_json::to_string_pretty` therefore changes key
//! order when a dependency changes, which is how the committed bench baseline
//! was nearly rewritten. Typed structs are unaffected (field order comes from
//! the declaration), so they are allowlisted by their argument expression.

use std::path::{Path, PathBuf};

/// Calls that take a derived struct, not a `Value`. Add one only after
/// checking that the argument really is a typed struct.
const TYPED_STRUCT_ARGUMENTS: &[&str] = &[
    "&results",    // aetia-cli bench_cmd: `BenchResults`
    "&evaluation", // aetia-cli eval_cmd: `Evaluation`
];

const BARE: &[&str] = &[
    "serde_json::to_string_pretty(",
    "serde_json::to_vec_pretty(",
    "serde_json::to_writer_pretty(",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Test modules sit at the end of each file in this repo, so non-test code is
/// everything before the first `#[cfg(test)]`.
fn non_test_code(text: &str) -> &str {
    text.split("#[cfg(test)]").next().unwrap()
}

#[test]
fn no_crate_pretty_prints_a_value_without_the_sorting_helper() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut offenders = Vec::new();
    for c in std::fs::read_dir(&crates).unwrap() {
        let c = c.unwrap().path();
        if c.file_name().is_some_and(|n| n == "aetia-json") || !c.join("src").is_dir() {
            continue;
        }
        let mut files = Vec::new();
        rust_files(&c.join("src"), &mut files);
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap();
            for pat in BARE {
                for (i, _) in non_test_code(&text).match_indices(pat) {
                    let rest = &non_test_code(&text)[i + pat.len()..];
                    let arg: String = rest
                        .chars()
                        .take_while(|c| *c != ')' && *c != ',')
                        .collect();
                    if !TYPED_STRUCT_ARGUMENTS.contains(&arg.trim()) {
                        offenders.push(format!("{}: {pat}{})", f.display(), arg.trim()));
                    }
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "render a Value through aetia_json::to_string_pretty_sorted instead:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn the_lint_sees_what_it_claims_to() {
    // The scan must find the two allowlisted typed-struct calls; if it found
    // nothing it would be passing vacuously.
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    rust_files(&crates.join("aetia-cli").join("src"), &mut files);
    let hits = files
        .iter()
        .map(|f| std::fs::read_to_string(f).unwrap())
        .filter(|t| non_test_code(t).contains("serde_json::to_string_pretty("))
        .count();
    assert_eq!(hits, 2, "expected the bench and eval typed-struct calls");
}
