use aetia_cli::selector::{parse_uuid, resolve, ResolveError, Selector, SelectorError};
use aetia_model::EntityId;

#[test]
fn a_bare_argument_is_a_filesystem_path() {
    assert_eq!(
        Selector::parse("/tmp/vUgefal").unwrap(),
        Selector::Path("/tmp/vUgefal".into())
    );
}

#[test]
fn every_scheme_parses() {
    assert_eq!(
        Selector::parse("path:/tmp/x").unwrap(),
        Selector::Path("/tmp/x".into())
    );
    assert_eq!(Selector::parse("pid:4991").unwrap(), Selector::Pid(4991));
    assert_eq!(Selector::parse("node:12").unwrap(), Selector::Node(12));
    assert_eq!(
        Selector::parse("uuid:00000000-0000-0000-0000-000000000005").unwrap(),
        Selector::Uuid(5)
    );
}

#[test]
fn a_windows_style_path_is_not_mistaken_for_a_scheme() {
    // A bare argument is always a path, so a drive letter cannot be read as a
    // scheme even though it contains a colon.
    assert_eq!(
        Selector::parse("C:\\Windows\\System32\\cmd.exe").unwrap(),
        Selector::Path("C:\\Windows\\System32\\cmd.exe".into())
    );
}

#[test]
fn malformed_selectors_are_rejected_with_their_reason() {
    assert!(matches!(Selector::parse(""), Err(SelectorError::Empty)));
    assert!(matches!(
        Selector::parse("pid:not-a-number"),
        Err(SelectorError::BadPid(_))
    ));
    assert!(matches!(
        Selector::parse("node:-1"),
        Err(SelectorError::BadNodeId(_))
    ));
    assert!(matches!(
        Selector::parse("uuid:zzzz"),
        Err(SelectorError::BadUuid(_))
    ));
}

#[test]
fn uuids_parse_dashed_or_undashed() {
    assert_eq!(parse_uuid("00000000-0000-0000-0000-00000000000a"), Some(10));
    assert_eq!(parse_uuid("0000000000000000000000000000000a"), Some(10));
    assert_eq!(parse_uuid("0a"), None, "a UUID is 32 hex digits");
    assert_eq!(parse_uuid(""), None);
}

#[test]
fn a_path_resolves_to_every_node_that_carried_it() {
    let g = aetia_fixtures::recreated_path();
    let hits = resolve(&g, &Selector::Path("/tmp/vUgefal".into()), None).unwrap();
    assert_eq!(hits.len(), 2, "a re-created path is two entities, not one");
}

#[test]
fn a_selector_matching_nothing_is_an_error_not_an_empty_answer() {
    let g = aetia_fixtures::wget_drop();
    assert!(matches!(
        resolve(&g, &Selector::Path("/nonexistent".into()), None),
        Err(ResolveError::NoMatch(_))
    ));
    assert!(matches!(
        resolve(&g, &Selector::Pid(1), None),
        Err(ResolveError::NoMatch(_))
    ));
    assert!(matches!(
        resolve(&g, &Selector::Uuid(0xdead), None),
        Err(ResolveError::NoMatch(_))
    ));
}

#[test]
fn an_out_of_range_node_id_is_rejected_rather_than_panicking() {
    let g = aetia_fixtures::wget_drop();
    let over = g.counts().nodes as u32;
    assert!(matches!(
        resolve(&g, &Selector::Node(over), None),
        Err(ResolveError::NodeOutOfRange { .. })
    ));
}

#[test]
fn node_override_must_belong_to_the_selectors_own_resolution() {
    let g = aetia_fixtures::recreated_path();
    let both = resolve(&g, &Selector::Path("/tmp/vUgefal".into()), None).unwrap();
    let chosen = both[1].0;
    assert_eq!(
        resolve(&g, &Selector::Path("/tmp/vUgefal".into()), Some(chosen)).unwrap(),
        vec![both[1]]
    );

    let wget = g.nodes_by_pid(4991)[0].0;
    assert!(
        matches!(
            resolve(&g, &Selector::Path("/tmp/vUgefal".into()), Some(wget)),
            Err(ResolveError::NodeNotInSelection { .. })
        ),
        "--node must narrow the selector, never silently replace it"
    );
}

#[test]
fn resolution_is_sorted_by_node_id() {
    let g = aetia_fixtures::recreated_path();
    let hits = resolve(&g, &Selector::Path("/tmp/vUgefal".into()), None).unwrap();
    let mut sorted = hits.clone();
    sorted.sort_unstable();
    assert_eq!(hits, sorted);
}

#[test]
fn an_entity_selector_finds_exactly_one_node() {
    let g = aetia_fixtures::wget_drop();
    let hits = resolve(&g, &Selector::Uuid(aetia_fixtures::WGET), None).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(g.node(hits[0]).entity(), EntityId(aetia_fixtures::WGET));
}
