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

/// Index just past the `}` that closes the `{` at `open`, skipping braces
/// inside comments, string literals (raw ones included) and char literals.
fn after_balanced_block(b: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 2;
                continue;
            }
            b'r' if matches!(b.get(i + 1), Some(b'"') | Some(b'#')) => {
                let mut j = i + 1;
                let mut hashes = 0;
                while b.get(j) == Some(&b'#') {
                    hashes += 1;
                    j += 1;
                }
                if b.get(j) == Some(&b'"') {
                    j += 1;
                    loop {
                        if j >= b.len() {
                            return None;
                        }
                        if b[j] == b'"' && b[j + 1..].iter().take(hashes).all(|c| *c == b'#') {
                            j += 1 + hashes;
                            break;
                        }
                        j += 1;
                    }
                    i = j;
                    continue;
                }
            }
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'\'' => {
                // A char literal, not a lifetime: `'x'` or `'\x'`.
                if b.get(i + 2) == Some(&b'\'') {
                    i += 2;
                } else if b.get(i + 1) == Some(&b'\\') {
                    i += 2;
                    while i < b.len() && b[i] != b'\'' {
                        i += 1;
                    }
                }
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    // Reached the end of the file without closing the block. Returning here
    // would drop the rest of the file from the scan without a word.
    None
}

/// The file with each `#[cfg(test)] mod name { ... }` block removed, however
/// many there are and wherever they sit. A `#[cfg(test)]` on anything that is
/// not a module (a field, a method, a constructor) removes nothing, so the
/// code after it is still scanned. Truncating at the first match instead hid
/// everything below an inner attribute, which is how the snapshot format
/// module and this branch's own source file went unscanned.
fn non_test_code(text: &str, name: &str) -> Result<String, String> {
    let b = text.as_bytes();
    let mut out = String::new();
    let mut from = 0;
    while let Some(rel) = text[from..].find("#[cfg(test)]") {
        let at = from + rel;
        let after = at + "#[cfg(test)]".len();
        let rest = text[after..].trim_start();
        let is_mod = rest.starts_with("mod ") || rest.starts_with("pub mod ");
        // `{` first is an inline module. `;` first is the external-file form
        // (`mod tests;`), which has no body here; the next `{` in the file
        // belongs to some other item and must not be consumed.
        let inline_brace = text[after..]
            .find(['{', ';'])
            .filter(|i| text.as_bytes()[after + i] == b'{');
        match (is_mod, inline_brace) {
            (true, Some(brace)) => {
                out.push_str(&text[from..at]);
                from = after_balanced_block(b, after + brace).ok_or_else(|| {
                    format!(
                        "{name}: a #[cfg(test)] mod at byte {at} never closes; the scanner \
                         cannot tell where test code ends, so it refuses to guess"
                    )
                })?;
            }
            _ => {
                out.push_str(&text[from..after]);
                from = after;
            }
        }
    }
    out.push_str(&text[from..]);
    Ok(out)
}

/// `non_test_code`, failing the test with the file's name if it cannot tell.
fn scanned(text: &str, name: &str) -> String {
    non_test_code(text, name).unwrap_or_else(|e| panic!("{e}"))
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
                let code = scanned(&text, &f.display().to_string());
                for (i, _) in code.match_indices(pat) {
                    let rest = &code[i + pat.len()..];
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
        .filter(|t| scanned(t, "aetia-cli").contains("serde_json::to_string_pretty("))
        .count();
    assert_eq!(hits, 2, "expected the bench and eval typed-struct calls");
}

/// Truncating at the first `#[cfg(test)]` is the bug this guards against, so
/// pin it on real files and on a synthetic one.
#[test]
fn the_scanner_reads_past_a_mid_file_cfg_test() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    // `SectionId` is the persisted snapshot section enum. It sits after a
    // `#[cfg(test)] mod` in the middle of format.rs, it is a stable name, and
    // it is the module a blind lint would matter most in.
    let format = std::fs::read_to_string(
        crates
            .join("aetia-graph")
            .join("src")
            .join("snapshot")
            .join("format.rs"),
    )
    .unwrap();
    let code = scanned(&format, "format.rs");
    assert!(code.contains("pub enum SectionId"), "scanner stopped early");
    assert!(
        !code.contains("mod report_block_size"),
        "a test module leaked in"
    );

    // An inner `#[cfg(test)]` on a method, then production code below it.
    let source =
        std::fs::read_to_string(crates.join("aetia-sysmon").join("src").join("source.rs")).unwrap();
    let code = scanned(&source, "source.rs");
    assert!(
        code.contains("impl Source for SysmonSource"),
        "scanner stopped early"
    );
    assert!(!code.contains("mod tests"), "a test module leaked in");

    // Braces inside strings and comments in a test module must not end it early.
    let synthetic =
        "fn a() {}\n#[cfg(test)]\nmod t {\n let s = \"}\"; // }\n fn x() {}\n}\nfn after() {}\n";
    let code = scanned(synthetic, "synthetic.rs");
    assert!(
        code.contains("fn after()") && !code.contains("fn x()"),
        "{code}"
    );
}

/// A guard that goes blind in silence is the failure it exists to prevent, so
/// a test module the scanner cannot close is an error naming the file.
#[test]
fn an_unterminated_test_module_fails_loudly_and_names_the_file() {
    let e = non_test_code("fn a() {}\n#[cfg(test)]\nmod t {\n fn x() {\n", "broken.rs")
        .expect_err("must not silently drop the tail");
    assert!(e.contains("broken.rs"), "{e}");
    // An unterminated string inside the module is the same failure.
    let e = non_test_code("#[cfg(test)]\nmod t { let s = \"oops; }\n", "str.rs").unwrap_err();
    assert!(e.contains("str.rs"), "{e}");
}

/// `mod tests;` has no body in this file. Treating the next `{` as its body
/// silently removed an unrelated production item from the scan, and the block
/// was balanced, so nothing failed.
#[test]
fn an_external_test_module_does_not_swallow_the_next_item() {
    let src = "#[cfg(test)]\nmod tests;\nfn production() { serde_json::to_string_pretty(&v); }\n";
    let code = scanned(src, "external.rs");
    assert!(
        code.contains("serde_json::to_string_pretty(&v)"),
        "the production fn was hidden: {code}"
    );
    // Same with `pub mod` and an attribute between.
    let src = "#[cfg(test)]\npub mod tests;\nfn p() { x(); }\n";
    assert!(scanned(src, "e2.rs").contains("fn p()"));
}
