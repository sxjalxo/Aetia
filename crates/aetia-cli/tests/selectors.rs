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

// ---------------------------------------------------------------------------
// `addr:` — selecting a network endpoint.
//
// The eval resolver has had this scheme since retrieval evaluation shipped, so
// a label file could anchor on an address while the CLI could not query one:
// `addr:1.2.3.4` parsed as a *filesystem path* and reported no match. These
// tests pin the CLI to the same grammar and the same pairing rule.
// ---------------------------------------------------------------------------

#[test]
fn an_addr_selector_parses_with_and_without_a_port() {
    assert_eq!(
        Selector::parse("addr:9.9.9.9").unwrap(),
        Selector::Addr {
            ip: "9.9.9.9".into(),
            port: None
        }
    );
    assert_eq!(
        Selector::parse("addr:9.9.9.9:80").unwrap(),
        Selector::Addr {
            ip: "9.9.9.9".into(),
            port: Some(80)
        }
    );
}

#[test]
fn an_ipv6_addr_needs_brackets_to_carry_a_port() {
    // Bracketed, with and without a port.
    assert_eq!(
        Selector::parse("addr:[::1]").unwrap(),
        Selector::Addr {
            ip: "::1".into(),
            port: None
        }
    );
    assert_eq!(
        Selector::parse("addr:[::1]:80").unwrap(),
        Selector::Addr {
            ip: "::1".into(),
            port: Some(80)
        }
    );
    // Bare: the last group cannot be told from a port, so there is no port.
    assert_eq!(
        Selector::parse("addr:fe80::1").unwrap(),
        Selector::Addr {
            ip: "fe80::1".into(),
            port: None
        }
    );
}

#[test]
fn a_malformed_addr_is_an_error_not_a_path() {
    // Each of these would silently become `Selector::Path` if the scheme fell
    // through, and a path that matches nothing reads as "no such entity".
    for bad in [
        "addr:",
        "addr:9.9.9.9:99999",
        "addr:9.9.9.9:http",
        "addr:[::1",
    ] {
        assert!(
            matches!(Selector::parse(bad), Err(SelectorError::BadAddr(_))),
            "{bad:?} should be rejected as a bad address"
        );
    }
}

#[test]
fn an_addr_selector_describes_itself_as_written() {
    // `describe` feeds the no-match error and the eval document's anchor
    // strings, so it has to round-trip.
    for raw in [
        "addr:9.9.9.9",
        "addr:9.9.9.9:80",
        "addr:[::1]",
        "addr:[::1]:80",
    ] {
        assert_eq!(Selector::parse(raw).unwrap().describe(), raw);
    }
    // A bare IPv6 address is normalised to the bracketed form rather than
    // echoed, so what a reader sees is never ambiguous about where the
    // address ends. Documented in design.md section 7, so it is pinned here.
    assert_eq!(
        Selector::parse("addr:fe80::1").unwrap().describe(),
        "addr:[fe80::1]"
    );
}

#[test]
fn an_addr_matches_a_remote_address_and_a_local_one() {
    let g = aetia_fixtures::dual_addressed_endpoint();
    let remote = resolve(
        &g,
        &Selector::Addr {
            ip: "9.9.9.9".into(),
            port: None,
        },
        None,
    )
    .unwrap();
    assert_eq!(remote.len(), 1, "one endpoint has that remote address");

    let local = resolve(
        &g,
        &Selector::Addr {
            ip: "10.0.0.1".into(),
            port: None,
        },
        None,
    )
    .unwrap();
    assert_eq!(
        local.len(),
        2,
        "both endpoints share that local address, and all hits are returned"
    );
}

#[test]
fn an_addr_pairs_each_address_with_its_own_port() {
    // The fixture's endpoint is local 10.0.0.1:1234 and remote 9.9.9.9:80.
    // Fails if the port is compared against the node rather than against the
    // address it belongs to.
    let g = aetia_fixtures::dual_addressed_endpoint();
    let hit = |ip: &str, port: u16| {
        resolve(
            &g,
            &Selector::Addr {
                ip: ip.into(),
                port: Some(port),
            },
            None,
        )
        .map(|h| h.len())
    };

    assert_eq!(hit("10.0.0.1", 1234), Ok(1), "local address, its own port");
    assert_eq!(hit("9.9.9.9", 80), Ok(1), "remote address, its own port");
    assert_eq!(hit("10.0.0.1", 5678), Ok(1), "the sibling's local port");

    // The cross pairings: each half exists on the node, the combination does not.
    assert!(
        matches!(hit("10.0.0.1", 80), Err(ResolveError::NoMatch(_))),
        "a local address must not match the remote port"
    );
    assert!(
        matches!(hit("9.9.9.9", 1234), Err(ResolveError::NoMatch(_))),
        "a remote address must not match the local port"
    );
}

#[test]
fn an_addr_matching_nothing_is_an_error_like_every_other_selector() {
    let g = aetia_fixtures::dual_addressed_endpoint();
    let hits = resolve(
        &g,
        &Selector::Addr {
            ip: "203.0.113.1".into(),
            port: None,
        },
        None,
    );
    assert!(matches!(hits, Err(ResolveError::NoMatch(_))));
}

#[test]
fn the_cli_and_eval_resolvers_agree_on_every_addr_case() {
    // The grammar exists twice: section 1 forbids the dependency direction
    // that sharing it would need, so the uuid arm is already copied and this
    // one is too. Copied code drifts silently, so the two are pinned together
    // here rather than trusted to stay in step.
    let g = aetia_fixtures::dual_addressed_endpoint();
    for raw in [
        "addr:9.9.9.9",
        "addr:9.9.9.9:80",
        "addr:10.0.0.1",
        "addr:10.0.0.1:1234",
        "addr:10.0.0.1:5678",
        // Cross pairings and a miss: agreement on what does NOT match matters
        // more than agreement on what does.
        "addr:10.0.0.1:80",
        "addr:9.9.9.9:1234",
        "addr:203.0.113.1",
    ] {
        let mine = resolve(&g, &Selector::parse(raw).unwrap(), None)
            .map(|h| h.into_iter().map(|n| n.0).collect::<Vec<_>>())
            .unwrap_or_default();
        let theirs = aetia_eval::resolve_selector(&g, raw)
            .map(|h| h.into_iter().map(|n| n.0).collect::<Vec<_>>())
            .unwrap_or_default();
        assert_eq!(mine, theirs, "the two resolvers disagree on {raw:?}");
    }
}
