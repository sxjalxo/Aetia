use aetia_model::{EdgeKind, NodeKind};

/// The edge a CDM event produces, given what kind of thing its
/// `predicateObject` turned out to be.
///
/// The object's kind is a parameter because the event type alone does not
/// determine the edge: `EVENT_WRITE` to a file is a `Write`, the same event to
/// a socket is a `Send`. That ambiguity is why the adapter indexes entity
/// kinds in a first pass before emitting any event.
///
/// `None` means this adapter does not map that combination, and the caller
/// counts it as unsupported. Bookkeeping events — open, close, seek, dup and
/// the rest — are unmapped deliberately: they describe access, not influence,
/// and admitting them would inflate every graph with edges that carry no
/// causal claim.
///
/// Pipes have no mapping. No `EdgeKind` in this model has a `Pipe` endpoint
/// (see `docs/design.md` section 4), so pipe-mediated data flow is invisible
/// in v0.1 and pipe events are counted as unsupported.
pub fn edge_for(event_type: &str, object_kind: NodeKind) -> Option<EdgeKind> {
    use EdgeKind::*;
    use NodeKind::*;

    Some(match (event_type, object_kind) {
        ("EVENT_EXECUTE", File) => Exec,
        ("EVENT_MMAP" | "EVENT_LOADLIBRARY", File) => Mmap,
        ("EVENT_FORK" | "EVENT_CLONE", Process) => Spawn,

        ("EVENT_WRITE" | "EVENT_TRUNCATE", File) => Write,
        ("EVENT_READ", File) => Read,
        ("EVENT_CREATE_OBJECT", File) => Create,
        ("EVENT_UNLINK", File) => Delete,

        ("EVENT_CONNECT", NetworkEndpoint) => Connect,
        ("EVENT_ACCEPT", NetworkEndpoint) => Accept,
        ("EVENT_SENDTO" | "EVENT_SENDMSG" | "EVENT_WRITE", NetworkEndpoint) => Send,
        ("EVENT_RECVFROM" | "EVENT_RECVMSG" | "EVENT_READ", NetworkEndpoint) => Recv,

        ("EVENT_CHANGE_PRINCIPAL", User) => RunsAs,

        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_model::{EdgeKind, NodeKind};

    #[test]
    fn the_same_event_type_means_different_things_by_object_kind() {
        assert_eq!(
            edge_for("EVENT_WRITE", NodeKind::File),
            Some(EdgeKind::Write)
        );
        assert_eq!(
            edge_for("EVENT_WRITE", NodeKind::NetworkEndpoint),
            Some(EdgeKind::Send)
        );
        assert_eq!(edge_for("EVENT_READ", NodeKind::File), Some(EdgeKind::Read));
        assert_eq!(
            edge_for("EVENT_READ", NodeKind::NetworkEndpoint),
            Some(EdgeKind::Recv)
        );
    }

    #[test]
    fn the_spec_chain_maps_end_to_end() {
        assert_eq!(
            edge_for("EVENT_RECVFROM", NodeKind::NetworkEndpoint),
            Some(EdgeKind::Recv)
        );
        assert_eq!(
            edge_for("EVENT_FORK", NodeKind::Process),
            Some(EdgeKind::Spawn)
        );
        assert_eq!(
            edge_for("EVENT_EXECUTE", NodeKind::File),
            Some(EdgeKind::Exec)
        );
        assert_eq!(
            edge_for("EVENT_WRITE", NodeKind::File),
            Some(EdgeKind::Write)
        );
    }

    /// Known v0.1 limitation, pinned on purpose rather than by preference: no
    /// edge kind in the model has a Pipe endpoint, so pipe-mediated data flow
    /// is invisible and these events are counted as unsupported.
    #[test]
    fn pipe_objects_have_no_edge_kind_in_this_model() {
        assert_eq!(edge_for("EVENT_WRITE", NodeKind::Pipe), None);
        assert_eq!(edge_for("EVENT_READ", NodeKind::Pipe), None);
        assert_eq!(edge_for("EVENT_CREATE_OBJECT", NodeKind::Pipe), None);
    }

    #[test]
    fn mapped_edges_agree_with_the_models_direction_table() {
        for (ev, kind) in [
            ("EVENT_EXECUTE", NodeKind::File),
            ("EVENT_FORK", NodeKind::Process),
            ("EVENT_WRITE", NodeKind::File),
            ("EVENT_READ", NodeKind::File),
            ("EVENT_CREATE_OBJECT", NodeKind::File),
            ("EVENT_UNLINK", NodeKind::File),
            ("EVENT_CONNECT", NodeKind::NetworkEndpoint),
            ("EVENT_ACCEPT", NodeKind::NetworkEndpoint),
            ("EVENT_SENDTO", NodeKind::NetworkEndpoint),
            ("EVENT_RECVFROM", NodeKind::NetworkEndpoint),
            ("EVENT_MMAP", NodeKind::File),
            ("EVENT_CHANGE_PRINCIPAL", NodeKind::User),
        ] {
            let edge = edge_for(ev, kind).unwrap_or_else(|| panic!("{ev} on {kind:?} unmapped"));
            let (src, dst) = edge.endpoints();
            assert!(
                src == kind || dst == kind,
                "{ev} maps to {edge:?}, whose endpoints {src:?}->{dst:?} do not involve {kind:?}"
            );
            assert!(
                src == NodeKind::Process || dst == NodeKind::Process,
                "{edge:?} must have the subject process at one end"
            );
        }
    }

    /// Every mapping, for every object kind including Pipe, must put that
    /// object kind at one endpoint of the edge it produces.
    #[test]
    fn every_mapping_places_its_object_kind_at_an_endpoint() {
        let events = [
            "EVENT_EXECUTE",
            "EVENT_MMAP",
            "EVENT_LOADLIBRARY",
            "EVENT_FORK",
            "EVENT_CLONE",
            "EVENT_WRITE",
            "EVENT_TRUNCATE",
            "EVENT_READ",
            "EVENT_CREATE_OBJECT",
            "EVENT_UNLINK",
            "EVENT_CONNECT",
            "EVENT_ACCEPT",
            "EVENT_SENDTO",
            "EVENT_SENDMSG",
            "EVENT_RECVFROM",
            "EVENT_RECVMSG",
            "EVENT_CHANGE_PRINCIPAL",
        ];
        let kinds = [
            NodeKind::Process,
            NodeKind::File,
            NodeKind::NetworkEndpoint,
            NodeKind::Pipe,
            NodeKind::User,
        ];
        for ev in events {
            for kind in kinds {
                if let Some(edge) = edge_for(ev, kind) {
                    let (src, dst) = edge.endpoints();
                    assert!(
                        src == kind || dst == kind,
                        "{ev} on {kind:?} maps to {edge:?}, whose endpoints do not involve {kind:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn an_event_against_the_wrong_object_kind_is_unmapped() {
        assert_eq!(edge_for("EVENT_EXECUTE", NodeKind::NetworkEndpoint), None);
        assert_eq!(edge_for("EVENT_CONNECT", NodeKind::File), None);
        assert_eq!(edge_for("EVENT_FORK", NodeKind::File), None);
    }

    /// Opening a file is not an influence, and counting it as one would
    /// inflate every graph with edges carrying no causal claim.
    #[test]
    fn bookkeeping_events_are_unmapped_on_purpose() {
        for ev in [
            "EVENT_OPEN",
            "EVENT_CLOSE",
            "EVENT_LSEEK",
            "EVENT_FCNTL",
            "EVENT_DUP",
            "EVENT_EXIT",
            "EVENT_MPROTECT",
            "EVENT_CHECK_FILE_ATTRIBUTES",
            "EVENT_OTHER",
        ] {
            assert_eq!(edge_for(ev, NodeKind::File), None, "{ev}");
        }
    }

    #[test]
    fn an_unknown_event_symbol_is_unmapped_rather_than_a_panic() {
        assert_eq!(edge_for("EVENT_NOT_IN_CDM18", NodeKind::File), None);
        assert_eq!(edge_for("", NodeKind::File), None);
    }
}
