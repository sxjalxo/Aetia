mod common;
use common::snapshot;

fn aetia() -> std::process::Command {
    std::process::Command::new(env!("CARGO_BIN_EXE_aetia"))
}

fn fixture_labels() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../eval/fixture-wget-drop.json")
}

/// A scratch directory per test, so concurrent tests never share a file.
fn scratch(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("aetia-eval-test-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The fixture label file with its anchor replaced by one that matches nothing.
fn labels_with_bad_anchor(dir: &std::path::Path) -> std::path::PathBuf {
    let text = std::fs::read_to_string(fixture_labels()).unwrap();
    let bad = text.replace(
        r#""anchors": [{ "kind": "why", "selector": "path:/tmp/vUgefal" }]"#,
        r#""anchors": [{ "kind": "why", "selector": "path:/tmp/no-such-anchor" }]"#,
    );
    assert_ne!(
        text, bad,
        "the fixture's anchor line changed; update this test"
    );
    let p = dir.join("bad-anchor.json");
    std::fs::write(&p, bad).unwrap();
    p
}

/// Labels built in-test rather than committed under eval/: a near-duplicate of
/// the fixture file there would sit beside real ground truth and could be
/// mistaken for it. Each scenario is (id, anchor selector, [(selector, outcome)]).
/// (id, anchor selector, [(entity selector, outcome)]).
type ScenarioSpec<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);

fn labels_file(dir: &std::path::Path, scenarios: &[ScenarioSpec]) -> std::path::PathBuf {
    let scenarios: Vec<serde_json::Value> = scenarios
        .iter()
        .map(|(id, anchor, entities)| scenario(id, anchor, entities))
        .collect();
    write_labels(dir, "labels.json", scenarios)
}

/// One scenario, covered: the default, so no `coverage` key is written at all.
fn scenario(id: &str, anchor: &str, entities: &[(&str, &str)]) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "date": "2018-04-06",
        "name": "in-test",
        "entities": entities.iter().map(|(sel, outcome)| serde_json::json!({
            "selector": sel, "as_written": sel, "role": "artifact", "outcome": outcome
        })).collect::<Vec<_>>(),
        "anchors": [{ "kind": "why", "selector": anchor }],
    })
}

/// One scenario declared outside the dataset's coverage. Its entities are
/// deliberately not empty: they must contribute to nothing.
fn uncovered_scenario(id: &str, anchor: &str, note: &str) -> serde_json::Value {
    let mut sc = scenario(id, anchor, &[(anchor, "present")]);
    let o = sc.as_object_mut().unwrap();
    o.insert("coverage".into(), "absent_from_dataset".into());
    o.insert("coverage_note".into(), note.into());
    sc
}

fn write_labels(
    dir: &std::path::Path,
    name: &str,
    scenarios: Vec<serde_json::Value>,
) -> std::path::PathBuf {
    let doc = serde_json::json!({
        "schema_version": 3,
        "dataset": { "name": "in-test", "source": "tests/eval.rs", "sections": [] },
        "scenarios": scenarios,
    });
    let p = dir.join(name);
    std::fs::write(&p, serde_json::to_string(&doc).unwrap()).unwrap();
    p
}

/// The lines one scenario emitted, from its own `scenario <id>` line up to the
/// next scenario or the aggregate. A document-wide absence check for the word
/// `recall` would be vacuous: the aggregate legitimately contains it.
fn scenario_block(text: &str, id: &str) -> String {
    let head = format!("scenario {id}");
    // `scenario 3.1` is a prefix of `scenario 3.13`, so the head line is
    // matched whole or up to its colon and never by prefix alone.
    let is_head = |l: &str| l == head || l.starts_with(&format!("{head}:"));
    let mut lines = text.lines().skip_while(|l| !is_head(l));
    let first = lines
        .next()
        .unwrap_or_else(|| panic!("no block for scenario {id} in:\n{text}"))
        .to_string();
    lines
        // The blank line before the aggregate ends the last scenario's block.
        .take_while(|l| !l.is_empty() && !l.starts_with("scenario "))
        .fold(first, |mut acc, l| {
            acc.push('\n');
            acc.push_str(l);
            acc
        })
}

const UNCOVERED_NOTE: &str = "zero occurrences in the published trace, counted over the raw inputs";

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

const GOOD_ANCHOR: &str = "path:/tmp/vUgefal";

fn run(labels: &std::path::Path, extra: &[&str]) -> std::process::Output {
    aetia()
        .arg("eval")
        .arg("--snapshot")
        .arg(snapshot("wget-drop"))
        .arg("--labels")
        .arg(labels)
        .args(extra)
        .output()
        .expect("run")
}

#[test]
fn eval_requires_both_a_snapshot_and_a_label_file() {
    for args in [
        vec!["eval"],
        vec!["eval", "--snapshot", "x.aetia"],
        vec!["eval", "--labels", "l.json"],
    ] {
        let out = aetia().args(&args).output().expect("run");
        assert_eq!(out.status.code(), Some(1), "clap usage error for {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("required"), "{stderr}");
    }
}

#[test]
fn a_missing_label_file_fails_rather_than_reporting_zero_recall() {
    let out = run(std::path::Path::new("does-not-exist.json"), &[]);
    assert_eq!(out.status.code(), Some(1), "must fail, with the error code");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("does-not-exist.json"), "{stderr}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("0 of"),
        "a failure must not print a recall figure: {stdout}"
    );
    assert!(stdout.is_empty(), "nothing on stdout: {stdout}");
}

#[test]
fn the_text_output_shows_both_terms_of_the_fraction_and_the_result_size() {
    let out = run(&fixture_labels(), &[]);
    assert!(out.status.success(), "{out:?}");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("labelled-entity recall: 2 of 2"), "{s}");
    assert!(s.contains("result size"), "{s}");
    assert!(
        !s.to_lowercase().contains("precision"),
        "no precision anywhere: {s}"
    );
}

#[test]
fn an_absent_selector_matching_nothing_is_a_success_not_a_defect() {
    let out = run(&fixture_labels(), &[]);
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("absent entities confirmed absent: 1 of 1"),
        "{s}"
    );
    assert!(
        s.contains("malformed selectors: 0"),
        "a well-formed selector matching nothing is not malformed: {s}"
    );
    assert!(
        !s.contains("expected absent yet present"),
        "a correct absence is not a false presence: {s}"
    );
}

#[test]
fn an_absent_entity_that_is_present_is_listed_by_name_and_is_not_a_failed_run() {
    let dir = scratch("falsepres");
    let labels = labels_file(
        &dir,
        &[(
            "s",
            GOOD_ANCHOR,
            &[("pid:4721", "present"), (GOOD_ANCHOR, "absent")],
        )],
    );
    let out = run(&labels, &[]);
    let s = stdout(&out);
    assert!(
        s.contains("expected absent yet present (false presences):"),
        "{s}"
    );
    assert!(s.contains("    path:/tmp/vUgefal"), "named: {s}");
    assert!(
        s.contains("absent entities confirmed absent: 0 of 1"),
        "{s}"
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "a retrieval finding, not a broken input: {s}"
    );
}

#[test]
fn the_recall_denominator_is_the_resolved_labels_and_the_unmatched_one_is_reported_not_fatal() {
    let dir = scratch("denominator");
    let labels = labels_file(
        &dir,
        &[(
            "s",
            GOOD_ANCHOR,
            &[
                (GOOD_ANCHOR, "present"),
                ("pid:4721", "present"),
                ("path:/tmp/ghost", "present"),
            ],
        )],
    );
    let out = run(&labels, &[]);
    let s = stdout(&out);
    // 3 present, 2 resolved: a denominator of present_total would print 2 of 3.
    assert!(
        s.contains(
            "  labelled-entity recall: 2 of 2
"
        ),
        "{s}"
    );
    assert!(!s.contains("2 of 3"), "{s}");
    assert!(
        s.contains("  present labels unresolved: 1 (well-formed, matched no node"),
        "{s}"
    );
    assert!(
        s.contains("1 of 3 present labels"),
        "label quality beside recall: {s}"
    );
    assert!(s.contains("    path:/tmp/ghost"), "named: {s}");
    assert_eq!(
        out.status.code(),
        Some(0),
        "a coverage finding, not a defect: {s}"
    );
}

#[test]
fn a_scenario_with_no_resolved_present_label_is_not_measurable_and_fails_the_run() {
    let dir = scratch("zero");
    let labels = labels_file(
        &dir,
        &[("s", GOOD_ANCHOR, &[("path:/tmp/ghost", "present")])],
    );
    let out = run(&labels, &[]);
    let s = stdout(&out);
    assert!(
        s.contains("labelled-entity recall: not measurable (no present label resolved)"),
        "{s}"
    );
    assert!(
        !s.contains("0 of 0"),
        "no fraction when nothing was measured: {s}"
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "nothing measured must not exit 0: {s}"
    );
}

#[test]
fn a_malformed_selector_is_a_label_defect_listed_by_name_and_fails_the_run() {
    let dir = scratch("malformed");
    let labels = labels_file(
        &dir,
        &[(
            "s",
            GOOD_ANCHOR,
            &[
                (GOOD_ANCHOR, "present"),
                ("pid:not-a-number", "present"),
                ("pid:also-bad", "absent"),
            ],
        )],
    );
    let out = run(&labels, &[]);
    let s = stdout(&out);
    assert!(
        s.contains(
            "  labelled-entity recall: 1 of 1
"
        ),
        "{s}"
    );
    assert!(
        s.contains("malformed selectors: 2 (label-file defects)"),
        "{s}"
    );
    assert!(
        s.contains("    pid:not-a-number") && s.contains("    pid:also-bad"),
        "{s}"
    );
    assert!(
        s.contains("present labels unresolved: 0 ("),
        "malformed is not unmatched: {s}"
    );
    assert_eq!(out.status.code(), Some(1), "{s}");
}

#[test]
fn a_mixed_run_says_it_is_not_a_result_and_aggregates_only_what_was_evaluated() {
    let dir = scratch("mixed");
    let labels = labels_file(
        &dir,
        &[
            (
                "good",
                GOOD_ANCHOR,
                &[(GOOD_ANCHOR, "present"), ("pid:4721", "present")],
            ),
            (
                "bad",
                "path:/tmp/no-such-anchor",
                &[("pid:4721", "present")],
            ),
        ],
    );
    let out = run(&labels, &[]);
    let s = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "{s}");
    assert!(s.contains("scenario bad: NOT EVALUATED: "), "{s}");
    assert!(
        s.contains("scenarios: 2 (1 evaluated, 1 NOT EVALUATED)"),
        "{s}"
    );
    assert!(s.contains("this run is not a result"), "{s}");
    // The failed scenario's label is not in the aggregate denominator.
    let aggregate = s.split("aggregate").nth(1).expect("aggregate block");
    assert!(aggregate.contains("labelled-entity recall: 2 of 2"), "{s}");
}

#[test]
fn an_anchor_that_resolves_to_nothing_fails_the_run_and_shows_no_figure() {
    let dir = scratch("anchor");
    let labels = labels_with_bad_anchor(&dir);
    let doc = dir.join("doc.json");
    let out = run(&labels, &["--out", doc.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let s = String::from_utf8_lossy(&out.stdout);

    let scenario = s
        .lines()
        .find(|l| l.starts_with("scenario fixture"))
        .expect("scenario line");
    assert!(
        scenario.contains("NOT EVALUATED") && scenario.contains("no-such-anchor"),
        "the error leads the scenario: {scenario}"
    );
    // Between the scenario line and the aggregate there must be no figure.
    let block: String = s
        .lines()
        .skip_while(|l| !l.starts_with("scenario fixture"))
        .take_while(|l| !l.starts_with("aggregate"))
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        block.lines().count(),
        2,
        "the failed scenario is its error line and its anchor, nothing more: {block}"
    );
    assert!(!block.contains(" of ") && !block.contains('%'), "{block}");
    // Nothing was evaluated at all, so the aggregate measures nothing either.
    assert!(
        s.contains("labelled-entity recall: not measurable"),
        "no fraction in the aggregate: {s}"
    );

    // The document is still written, and says the same.
    let written = std::fs::read_to_string(&doc).expect("the document is written");
    let v: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(v["scenarios"][0]["outcome"]["status"], "anchor_failed");
    assert_eq!(v["aggregate"]["scenarios_anchor_failed"], 1);
}

/// One evaluated scenario and three declared outside the dataset's coverage,
/// the shape the E3 gate's own finding has.
fn one_evaluated_three_uncovered(dir: &std::path::Path) -> std::path::PathBuf {
    write_labels(
        dir,
        "uncovered.json",
        vec![
            scenario("3.1", GOOD_ANCHOR, &[(GOOD_ANCHOR, "present")]),
            uncovered_scenario("3.8", "path:/tmp/grain", UNCOVERED_NOTE),
            uncovered_scenario("3.13", "path:/tmp/XIM", UNCOVERED_NOTE),
            uncovered_scenario("3.14", "path:/tmp/done.so", UNCOVERED_NOTE),
        ],
    )
}

#[test]
fn a_run_whose_only_unscored_scenarios_are_declared_uncovered_exits_zero() {
    // A declared gap is an expected operational state: the declaration held,
    // and nothing is broken. Fails if `NotCovered` reaches the exit rule.
    let dir = scratch("uncovered-exit");
    let out = run(&one_evaluated_three_uncovered(&dir), &[]);
    let s = stdout(&out);
    assert_eq!(out.status.code(), Some(0), "{s}");
}

#[test]
fn a_run_that_measured_one_scenario_of_four_still_says_it_is_not_a_result() {
    // The denominator must not shrink and the caveat must not go quiet: this
    // is precisely the overclaim the coverage field could have introduced.
    let dir = scratch("uncovered-text");
    let s = stdout(&run(&one_evaluated_three_uncovered(&dir), &[]));
    assert!(
        s.contains("  scenarios: 4 (1 evaluated, 0 NOT EVALUATED, 3 NOT COVERED)"),
        "{s}"
    );
    assert!(
        s.contains("  not covered (declared absent from this dataset): 3.8, 3.13, 3.14"),
        "the excluded scenarios must be named by id: {s}"
    );
    assert!(s.contains("this run is not a result"), "{s}");
    let aggregate = s.split("aggregate").nth(1).expect("aggregate block");
    assert!(aggregate.contains("labelled-entity recall: 1 of 1"), "{s}");
    assert!(
        aggregate.contains("present labels unresolved: 0 of 1 present labels"),
        "the three uncovered scenarios' labels are in no denominator: {s}"
    );
}

#[test]
fn an_uncovered_scenario_states_its_declaration_and_shows_no_figure() {
    let dir = scratch("uncovered-block");
    let s = stdout(&run(&one_evaluated_three_uncovered(&dir), &[]));
    let block = scenario_block(&s, "3.8");
    assert_eq!(
        block,
        format!("scenario 3.8: NOT COVERED: {UNCOVERED_NOTE}\n  anchor: why:path:/tmp/grain"),
        "the declaration first, the anchor, and nothing else: {s}"
    );
    assert!(
        !block.contains("recall") && !block.contains(" of "),
        "{block}"
    );
}

#[test]
fn a_contradicted_coverage_declaration_fails_the_run_and_names_the_resolving_anchor() {
    // The declaration is an assertion, not an exemption. A dataset that does
    // contain the scenario makes the label file wrong, and a label-file defect
    // is non-zero. Fails if a declaration can suppress its own scenario.
    let dir = scratch("contradicted");
    let labels = write_labels(
        &dir,
        "contradicted.json",
        vec![
            scenario("3.1", GOOD_ANCHOR, &[(GOOD_ANCHOR, "present")]),
            uncovered_scenario("3.8", GOOD_ANCHOR, UNCOVERED_NOTE),
        ],
    );
    let out = run(&labels, &[]);
    let s = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "{s}");
    let block = scenario_block(&s, "3.8");
    assert_eq!(
        block,
        format!(
            "scenario 3.8: COVERAGE DECLARATION CONTRADICTED: declared absent from this dataset, but the anchor why:path:/tmp/vUgefal resolves\n  anchor: why:path:/tmp/vUgefal\n  declared: {UNCOVERED_NOTE}"
        ),
        "{s}"
    );
    assert!(
        s.contains("  scenarios: 2 (1 evaluated, 0 NOT EVALUATED, 1 COVERAGE CONTRADICTED)"),
        "{s}"
    );
    assert!(s.contains("this run is not a result"), "{s}");
}

#[test]
fn the_document_tags_both_coverage_statuses_and_gives_neither_any_counts() {
    let dir = scratch("coverage-json");
    let labels = write_labels(
        &dir,
        "both.json",
        vec![
            scenario("3.1", GOOD_ANCHOR, &[(GOOD_ANCHOR, "present")]),
            uncovered_scenario("3.8", "path:/tmp/grain", UNCOVERED_NOTE),
            uncovered_scenario("3.13", GOOD_ANCHOR, UNCOVERED_NOTE),
        ],
    );
    let doc = dir.join("doc.json");
    let out = run(&labels, &["--out", doc.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&doc).unwrap()).unwrap();
    assert_eq!(v["scenarios"][0]["outcome"]["status"], "evaluated");
    assert_eq!(v["scenarios"][1]["outcome"]["status"], "not_covered");
    assert_eq!(v["scenarios"][1]["outcome"]["note"], UNCOVERED_NOTE);
    assert_eq!(
        v["scenarios"][2]["outcome"]["status"],
        "coverage_contradicted"
    );
    assert_eq!(
        v["scenarios"][2]["outcome"]["resolved_anchor"],
        "why:path:/tmp/vUgefal"
    );
    for i in [1, 2] {
        for k in [
            "present_total",
            "present_resolved",
            "present_found",
            "absent_total",
            "absent_confirmed",
            "result_size",
            "malformed",
            "misses",
        ] {
            assert!(
                v["scenarios"][i]["outcome"][k].is_null(),
                "scenario {i} must carry no {k}: {v}"
            );
        }
    }
    assert_eq!(v["aggregate"]["scenarios"], 3, "the total never shrinks");
    assert_eq!(v["aggregate"]["scenarios_not_covered"], 1);
    assert_eq!(v["aggregate"]["scenarios_coverage_contradicted"], 1);
    assert_eq!(v["aggregate"]["scenarios_anchor_failed"], 0);
}

#[test]
fn the_json_format_and_the_out_file_are_the_same_document() {
    let dir = scratch("json");
    let doc = dir.join("doc.json");
    let out = run(
        &fixture_labels(),
        &["--format", "json", "--out", doc.to_str().unwrap()],
    );
    assert!(out.status.success(), "{out:?}");
    let printed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json on stdout");
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&doc).unwrap()).unwrap();
    assert_eq!(printed, written);
    assert_eq!(printed["schema_version"], 4);
    assert_eq!(printed["aggregate"]["present_found"], 2);
    // The list and its count are one concept and must not differ only by word
    // order: the per-scenario key carries `_selectors`, the aggregate's count
    // does not, and the old `unresolved_present` spelling is gone from both.
    assert!(
        printed["scenarios"][0]["outcome"]["present_unresolved_selectors"].is_array(),
        "{printed}"
    );
    assert!(
        printed["aggregate"]["present_unresolved"].is_u64(),
        "{printed}"
    );
    assert!(
        !printed.to_string().contains("unresolved_present"),
        "the superseded key name must not appear: {printed}"
    );
    assert!(
        printed["inputs"]["snapshot_fingerprint"]
            .as_str()
            .unwrap()
            .starts_with("fnv1a64:"),
        "{printed}"
    );
}

#[test]
fn the_anchor_line_and_the_document_both_name_the_kind() {
    // A scenario may be anchored backward or forward, and the two measure
    // different closures of the same selector. The kind is the one thing a
    // reader needs to interpret the figure, so it must appear in the text
    // output and in the document. Fails if either renders the selector alone.
    let dir = scratch("anchor-kind");
    let text = std::fs::read_to_string(fixture_labels()).unwrap();
    let fwd = text.replace(r#""kind": "why""#, r#""kind": "descendants""#);
    assert_ne!(
        text, fwd,
        "the fixture's anchor kind changed; update this test"
    );
    let labels = dir.join("descendants.json");
    std::fs::write(&labels, fwd).unwrap();
    let doc = dir.join("doc.json");
    let s = stdout(&run(&labels, &["--out", doc.to_str().unwrap()]));
    assert!(s.contains("anchor: descendants:path:/tmp/vUgefal"), "{s}");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&doc).unwrap()).unwrap();
    let a = &v["scenarios"][0]["anchors"][0];
    assert_eq!(a["kind"], "descendants", "{v}");
    assert_eq!(a["selector"], "path:/tmp/vUgefal", "{v}");

    // The committed `why` anchor renders its own kind, so the two are told apart.
    let s = stdout(&run(&fixture_labels(), &[]));
    assert!(s.contains("anchor: why:path:/tmp/vUgefal"), "{s}");
}

#[test]
fn dot_is_refused_at_parse_time() {
    let out = run(&fixture_labels(), &["--format", "dot"]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn the_text_output_names_each_anchor_target_and_the_bound_it_walked_under() {
    // Section 11: a figure must be reproducible from the document. The text
    // surface carries the same provenance, with the time spelt twice — RFC
    // 3339 for the person reading it, and the nanosecond integer shown as the
    // flag that reissues the walk.
    let s = stdout(&run(&fixture_labels(), &[]));
    let line = s
        .lines()
        .find(|l| l.trim_start().starts_with("why:path:/tmp/vUgefal:"))
        .unwrap_or_else(|| panic!("no anchor target line: {s}"));
    assert!(line.contains("(--at "), "{line}");
    assert!(
        line.contains("Z (--at "),
        "an RFC 3339 instant precedes the integer: {line}"
    );
}

#[test]
fn the_document_states_the_budget_every_closure_ran_under() {
    // Unbudgeted is a methodology fact, constant by construction, and was
    // previously true but unreadable from the document (section 11).
    let dir = scratch("budgets");
    let doc = dir.join("doc.json");
    let out = run(&fixture_labels(), &["--out", doc.to_str().unwrap()]);
    assert!(out.status.success(), "{out:?}");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&doc).unwrap()).unwrap();
    assert_eq!(v["methodology"]["budgets"], "unlimited", "{v}");
    // The per-target bound is an integer, so it is a literal `--at` value and
    // the document keeps carrying no format-dependent figures.
    assert!(
        v["scenarios"][0]["anchors"][0]["targets"][0]["observed_at_ns"].is_i64(),
        "{v}"
    );
}

/// Both outputs say which host a label is on, and the document says so when
/// it is on none in particular.
#[test]
fn a_host_is_named_beside_each_anchor_and_label() {
    let dir = scratch("hosts");
    let eval = |host: &str| {
        let mut sc = scenario("s", "path:/etc/passwd", &[("path:/etc/passwd", "present")]);
        sc["anchors"][0]["host"] = "alpha".into();
        let mut there = sc["entities"][0].clone();
        sc["entities"][0]["host"] = "alpha".into();
        there["host"] = host.into();
        sc["entities"].as_array_mut().unwrap().push(there);
        let mut gone = sc["entities"][0].clone();
        gone["selector"] = "pid:7".into();
        gone.as_object_mut().unwrap().remove("host");
        sc["entities"].as_array_mut().unwrap().push(gone);
        let labels = write_labels(&dir, "labels.json", vec![sc]);
        let of = |format: &str| {
            let mut c = aetia();
            c.args(["eval", "--format", format, "--snapshot"]);
            c.arg(snapshot("two-hosts")).arg("--labels").arg(&labels);
            c.output().expect("run")
        };
        (of("text"), of("json"))
    };

    let (text, json) = eval("beta");
    assert_eq!(text.status.code(), Some(0), "{text:?}");
    let text = stdout(&text);
    assert!(
        text.contains("  anchor: why:path:/etc/passwd on alpha\n"),
        "{text}"
    );
    assert!(text.contains("recall: 1 of 2"), "{text}");
    assert!(text.contains("    path:/etc/passwd on beta\n"), "{text}");
    let v: serde_json::Value = serde_json::from_str(&stdout(&json)).expect("json");
    let sc = &v["scenarios"][0];
    assert_eq!(sc["anchors"][0]["host"], "alpha");
    let named = |selector: &str, host: serde_json::Value| serde_json::json!([{ "selector": selector, "host": host }]);
    assert_eq!(
        sc["outcome"]["misses"],
        named("path:/etc/passwd", "beta".into())
    );
    assert_eq!(
        sc["outcome"]["present_unresolved_selectors"],
        named("pid:7", serde_json::Value::Null)
    );

    let (text, json) = eval("gamma");
    assert_eq!(text.status.code(), Some(1));
    assert_eq!(json.status.code(), Some(1));
    let text = stdout(&text);
    assert!(text.contains("scenario s: NOT EVALUATED"), "{text}");
    assert!(
        text.contains("gamma") && text.contains("alpha, beta"),
        "{text}"
    );
}
