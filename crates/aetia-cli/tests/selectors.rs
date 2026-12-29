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
    let hits = resolve(&g, &Selector::Path("/tmp/vUgefal".into()), None, None).unwrap();
    assert_eq!(hits.len(), 2, "a re-created path is two entities, not one");
}

#[test]
fn a_selector_matching_nothing_is_an_error_not_an_empty_answer() {
    let g = aetia_fixtures::wget_drop();
    assert!(matches!(
        resolve(&g, &Selector::Path("/nonexistent".into()), None, None),
        Err(ResolveError::NoMatch(_))
    ));
    assert!(matches!(
        resolve(&g, &Selector::Pid(1), None, None),
        Err(ResolveError::NoMatch(_))
    ));
    assert!(matches!(
        resolve(&g, &Selector::Uuid(0xdead), None, None),
        Err(ResolveError::NoMatch(_))
    ));
}

#[test]
fn an_out_of_range_node_id_is_rejected_rather_than_panicking() {
    let g = aetia_fixtures::wget_drop();
    let over = g.counts().nodes as u32;
    assert!(matches!(
        resolve(&g, &Selector::Node(over), None, None),
        Err(ResolveError::NodeOutOfRange { .. })
    ));
}

#[test]
fn node_override_must_belong_to_the_selectors_own_resolution() {
    let g = aetia_fixtures::recreated_path();
    let both = resolve(&g, &Selector::Path("/tmp/vUgefal".into()), None, None).unwrap();
    let chosen = both[1].0;
    assert_eq!(
        resolve(
            &g,
            &Selector::Path("/tmp/vUgefal".into()),
            None,
            Some(chosen)
        )
        .unwrap(),
        vec![both[1]]
    );

    let wget = g.nodes_by_pid(4991)[0].0;
    assert!(
        matches!(
            resolve(&g, &Selector::Path("/tmp/vUgefal".into()), None, Some(wget)),
            Err(ResolveError::NodeNotInSelection { .. })
        ),
        "--node must narrow the selector, never silently replace it"
    );
}

#[test]
fn resolution_is_sorted_by_node_id() {
    let g = aetia_fixtures::recreated_path();
    let hits = resolve(&g, &Selector::Path("/tmp/vUgefal".into()), None, None).unwrap();
    let mut sorted = hits.clone();
    sorted.sort_unstable();
    assert_eq!(hits, sorted);
}

#[test]
fn an_entity_selector_finds_exactly_one_node() {
    let g = aetia_fixtures::wget_drop();
    let hits = resolve(&g, &Selector::Uuid(aetia_fixtures::WGET), None, None).unwrap();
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
        let mine = resolve(&g, &Selector::parse(raw).unwrap(), None, None)
            .map(|h| h.into_iter().map(|n| n.0).collect::<Vec<_>>())
            .unwrap_or_default();
        let theirs = aetia_eval::resolve_selector(&g, raw)
            .map(|h| h.into_iter().map(|n| n.0).collect::<Vec<_>>())
            .unwrap_or_default();
        assert_eq!(mine, theirs, "the two resolvers disagree on {raw:?}");
    }
}

/// Each search, and the entities it finds, in both copies of the grammar.
#[test]
fn a_windows_path_is_found_in_any_case_and_no_other_is() {
    let g = aetia_fixtures::windows_and_linux_files();
    for (path, want) in [
        // Both hosts have it, and neither spelling hides the other.
        (r"C:\Windows\System32\cmd.exe", vec![0x31, 0x32]),
        (r"c:\WINDOWS\system32\cmd.exe", vec![0x31, 0x32]),
        (r"c:\windows\system32\CMD.EXE", vec![0x31, 0x32]),
        (r"\\SRV\share\plan.TXT", vec![0x33]),
        (r"c:\temp\É.TXT", vec![0x34]),
        // Only ASCII letters are folded, as in the identity of the file.
        (r"C:\Temp\é.txt", vec![]),
        (r"C:\Windows\System32\cmd.ex", vec![]),
        (r"C:\Windows\System32\cmd.exe\", vec![]),
        ("System", vec![0x35]),
        ("system", vec![]),
        ("/tmp/A", vec![0x36]),
        ("/tmp/a", vec![0x37]),
        ("/TMP/a", vec![]),
        ("C:", vec![]),
        ("", vec![]),
    ] {
        let raw = format!("path:{path}");
        let ids = |hits: Vec<aetia_model::NodeId>| -> Vec<u128> {
            hits.iter().map(|n| g.node(*n).entity().0).collect()
        };
        let mine = resolve(&g, &Selector::parse(&raw).unwrap(), None, None);
        assert_eq!(ids(mine.unwrap_or_default()), want, "a query for {raw}");
        let theirs = aetia_eval::resolve_selector(&g, &raw).expect("a selector");
        assert_eq!(ids(theirs), want, "a label for {raw}");
    }
}

#[test]
fn a_host_narrows_a_windows_path_in_any_case() {
    let g = aetia_fixtures::windows_and_linux_files();
    let sel = Selector::parse(r"C:\Windows\System32\cmd.exe").unwrap();
    let hits = resolve(&g, &sel, Some("beta"), None).expect("on beta");
    assert_eq!(hits.len(), 1);
    assert_eq!(g.node(hits[0]).entity(), EntityId(0x32));
}

fn on_host(sel: &str, host: &str, node: Option<u32>) -> Result<Vec<u128>, ResolveError> {
    let g = aetia_fixtures::two_hosts();
    let hits = resolve(&g, &Selector::parse(sel).unwrap(), Some(host), node)?;
    Ok(hits.iter().map(|n| g.node(*n).entity().0).collect())
}

#[test]
fn a_host_narrows_what_a_selector_matched() {
    assert_eq!(on_host("/etc/passwd", "alpha", None).unwrap(), [0x21]);
    assert_eq!(on_host("/etc/passwd", "BETA", None).unwrap(), [0x24]);
    assert_eq!(on_host("pid:100", "beta", None).unwrap(), [0x25]);
}

#[test]
fn a_node_must_be_among_those_the_host_leaves() {
    let g = aetia_fixtures::two_hosts();
    let node = g.node_by_entity(EntityId(0x21)).unwrap().0;
    assert_eq!(on_host("/etc/passwd", "alpha", Some(node)).unwrap(), [0x21]);
    let refused = on_host("/etc/passwd", "beta", Some(node)).unwrap_err();
    assert!(!refused.found_nothing());
    // The selector does match the node, on another host.
    assert_eq!(
        refused.to_string(),
        format!("--node {node} is not among the nodes this selector matches on host beta")
    );
    let unnarrowed = resolve(
        &g,
        &Selector::parse("/tmp/alpha-only").unwrap(),
        None,
        Some(node),
    );
    assert_eq!(
        unnarrowed.unwrap_err().to_string(),
        format!("--node {node} is not among the nodes this selector matches")
    );
}

#[test]
fn a_host_that_leaves_nothing_says_where_to_look() {
    let said = |sel, host| {
        let e = on_host(sel, host, None).unwrap_err();
        assert!(e.found_nothing(), "{e}");
        e.to_string()
    };
    assert_eq!(
        said("/etc/passwd", "gamma"),
        "no host named \"gamma\" in this snapshot; it has: alpha, beta"
    );
    assert_eq!(
        said("/tmp/alpha-only", "Beta"),
        "no entity matches path:/tmp/alpha-only on host beta; it matches on: alpha"
    );
    // Nothing to do with the host, so the message says nothing about one.
    assert_eq!(said("/nowhere", "gamma"), "no entity matches path:/nowhere");

    let g = aetia_fixtures::wget_drop();
    let sel = Selector::parse("/tmp/vUgefal").unwrap();
    let e = resolve(&g, &sel, Some("alpha"), None).unwrap_err();
    assert!(e.found_nothing(), "{e}");
    assert_eq!(e.to_string(), "this snapshot names no hosts");
}

#[test]
fn a_long_list_of_hosts_is_cut_short_and_says_so() {
    use aetia_model::{EdgeKind, EntityRef, Event, Fidelity, NodeKind, Timestamp};
    let mut b = aetia_graph::GraphBuilder::new("test", "0.1.0");
    for n in 0..12u32 {
        let host = format!("h{n:02}");
        let mut f = EntityRef::new(EntityId(100 + u128::from(n)), NodeKind::File);
        f.attrs.path = Some("/x".into());
        f.attrs.host = Some(host.as_str().into());
        b.push(Event {
            ts: Timestamp(1),
            kind: EdgeKind::Write,
            src: EntityRef::new(EntityId(1), NodeKind::Process),
            dst: f,
            source_offset: u64::from(n),
        });
    }
    let g = b.freeze(Fidelity::unqualified());
    let e = resolve(&g, &Selector::parse("/x").unwrap(), Some("z"), None).unwrap_err();
    let e = e.to_string();
    assert!(e.ends_with("h08, h09 and 2 more"), "{e}");
}
