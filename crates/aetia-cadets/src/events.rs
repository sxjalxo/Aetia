use aetia_model::{EdgeKind, NodeKind};
use apache_avro::types::Value;

use crate::entity::UNKNOWN_PATH;
use crate::value::{as_str, as_uuid, attr, field, Acct};

/// A text entry of an event's `properties`, where CADETS puts what CDM has no
/// field for. An empty one is the producer having nothing to say: it reports an
/// ordinary `cc` with an empty `cmdLine`.
pub(crate) fn property<'v>(event: &'v Value, name: &str, acct: Acct<'_>) -> Option<&'v str> {
    attr(field(event, "properties")?, name)
        .read(acct, as_str)
        .filter(|s| !s.is_empty())
}

/// The audit event names a record carries, from whichever field its release
/// keeps them in.
///
/// CDM18 writes one `name`; CDM20 replaced it with `names`, an array, and §12's
/// inventory of the CDM20 additions recorded that as unread. Two things read
/// it, and both were silently inert on every CDM20 trace until this: the socket
/// pair a call made, and the identity a principal change moved to. E5 has
/// 389,354 of the second.
pub(crate) fn call_names(event: &Value) -> impl Iterator<Item = &str> {
    let one = field(event, "name").and_then(as_str);
    let many = match field(event, "names") {
        Some(Value::Array(items)) => items.as_slice(),
        _ => &[][..],
    };
    one.into_iter().chain(many.iter().filter_map(as_str))
}

/// The other name an event gave its file.
///
/// A rename says it of `predicateObject2`, which is the same file again. A
/// hard link gives both paths and, in E3 and E5, no second object at all: a
/// link names the same inode by definition, so there is nothing for it to
/// point at. Absent counts as the same file for that reason; a second object
/// naming ANOTHER file means the path is that file's and not this one's, and
/// the name is dropped as it always was.
pub(crate) fn new_name<'v>(event: &'v Value, acct: Acct<'_>) -> Option<&'v str> {
    let name = attr(event, "predicateObject2Path").read(acct, as_str);
    let file = |name| field(event, name).and_then(as_uuid);
    let second = file("predicateObject2");
    let same = second.is_none() || second == file("predicateObject");
    name.filter(|n| same && *n != UNKNOWN_PATH)
}

/// Whether an event takes data out of its object.
pub(crate) fn takes_data(event_type: &str) -> bool {
    matches!(
        event_type,
        "EVENT_READ" | "EVENT_RECVFROM" | "EVENT_RECVMSG"
    )
}

/// Whether an event moves data by naming a socket. CADETS uses these on network
/// and unix sockets alone, so a file they name is a unix socket.
pub(crate) fn is_message(event_type: &str) -> bool {
    matches!(
        event_type,
        "EVENT_SENDTO" | "EVENT_SENDMSG" | "EVENT_RECVFROM" | "EVENT_RECVMSG"
    )
}

/// The number the kernel gave the message an event sent or received. Both events
/// of one message carry it, which is all that says who received what was sent.
pub(crate) fn message_number(event_type: &str, event: &Value) -> Option<u64> {
    let properties = field(event, "properties").filter(|_| is_message(event_type))?;
    as_str(field(properties, "ret_msgid")?)?.parse().ok()
}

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
/// Pipe writes and reads map to `PipeWrite` and `PipeRead`, and a unix
/// socket's to `SocketWrite` and `SocketRead`. *Creation* of either does not
/// map: there is no `PipeCreate`, because the fork edge already carries the
/// causal link between processes sharing a pipe. A create event on one is
/// therefore an accounted gap, reported like any other unmapped combination.
pub(crate) fn edge_for(event_type: &str, object_kind: NodeKind) -> Option<EdgeKind> {
    use EdgeKind::*;
    use NodeKind::*;

    Some(match (event_type, object_kind) {
        ("EVENT_EXECUTE", File) => Exec,
        ("EVENT_MMAP" | "EVENT_LOADLIBRARY", File) => Mmap,
        ("EVENT_FORK" | "EVENT_CLONE", Process) => Spawn,

        ("EVENT_WRITE" | "EVENT_TRUNCATE", File) => Write,
        ("EVENT_READ", File) => Read,
        // A file used with the socket calls is a unix socket whose own record
        // has not been read yet, or never arrives: CADETS reports a descriptor
        // before it places it. One whose record IS read takes the `UnixSocket`
        // kind and the arms below.
        ("EVENT_SENDTO" | "EVENT_SENDMSG", File) => Write,
        ("EVENT_RECVFROM" | "EVENT_RECVMSG", File) => Read,
        ("EVENT_CREATE_OBJECT", File) => Create,
        // A pipe is used with the socket calls too: CDM gives a named pipe
        // and a socket pair the same event types, and which object it was is
        // the subtype's business, not the call's.
        ("EVENT_WRITE" | "EVENT_SENDTO" | "EVENT_SENDMSG", Pipe) => PipeWrite,
        ("EVENT_READ" | "EVENT_RECVFROM" | "EVENT_RECVMSG", Pipe) => PipeRead,
        // The same transit through a unix socket, which has had its own kind
        // since format 10 and its own transit edges since 13. `ConnectUnix` is
        // the auditd adapter's edge for a unix connect, and a CDM trace that
        // holds one means the same thing by it.
        ("EVENT_WRITE" | "EVENT_SENDTO" | "EVENT_SENDMSG", UnixSocket) => SocketWrite,
        ("EVENT_READ" | "EVENT_RECVFROM" | "EVENT_RECVMSG", UnixSocket) => SocketRead,
        ("EVENT_CONNECT", UnixSocket) => ConnectUnix,
        // A process binds a socket and another takes a connection on it. Both
        // are gaps for a `Pipe`, where a fork carries what sharing one means,
        // and neither is for a socket a process named: on E3 that was 324,854
        // creations and 10,691 accepts reported as gaps.
        ("EVENT_CREATE_OBJECT", UnixSocket) => SocketCreate,
        ("EVENT_ACCEPT", UnixSocket) => AcceptUnix,
        ("EVENT_UNLINK", File) => Delete,
        ("EVENT_RENAME", File) => Rename,
        ("EVENT_LINK", File) => Link,
        ("EVENT_SIGNAL", Process) => Signal,
        ("EVENT_MODIFY_FILE_ATTRIBUTES", File) => ChangeAttributes,

        ("EVENT_CONNECT", NetworkEndpoint) => Connect,
        ("EVENT_ACCEPT", NetworkEndpoint) => Accept,
        ("EVENT_SENDTO" | "EVENT_SENDMSG" | "EVENT_WRITE", NetworkEndpoint) => Send,
        ("EVENT_RECVFROM" | "EVENT_RECVMSG" | "EVENT_READ", NetworkEndpoint) => Recv,

        ("EVENT_CHANGE_PRINCIPAL", User) => RunsAs,
        // The gid half of the same call. Which of the two a record means is in
        // its `name` and its properties, and `identity_change` reads them: by
        // the time an object has either kind, the question is settled.
        ("EVENT_CHANGE_PRINCIPAL", Group) => RunsAsGroup,

        _ => return None,
    })
}

#[cfg(test)]
pub(crate) mod tests {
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
    fn a_property_that_is_not_text_is_counted_and_an_empty_one_is_not() {
        let given = [
            ("exec", Value::String("nginx".into())),
            ("empty", Value::String(String::new())),
            ("number", Value::Long(7)),
        ];
        let map = given.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        let event = Value::Record(vec![("properties".into(), Value::Map(map))]);
        let (mut lost, mut over) = (0, false);
        let mut read = |name| property(&event, name, Acct::Count(&mut lost, &mut over));
        assert_eq!(read("exec"), Some("nginx"));
        assert_eq!(read("empty"), None);
        assert_eq!(read("absent"), None);
        assert_eq!(read("number"), None);
        assert_eq!((lost, over), (1, false));
        let none = Value::Record(vec![]);
        assert_eq!(property(&none, "exec", Acct::Exempt("a test")), None);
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

    /// A pipe is a real flow endpoint. Creation is not: no `PipeCreate` exists,
    /// because the fork edge already carries the causal link between the
    /// processes that share the pipe, so a pipe-create event stays an
    /// accounted gap.
    #[test]
    fn pipe_reads_and_writes_map_but_creation_does_not() {
        assert_eq!(
            edge_for("EVENT_WRITE", NodeKind::Pipe),
            Some(EdgeKind::PipeWrite)
        );
        assert_eq!(
            edge_for("EVENT_READ", NodeKind::Pipe),
            Some(EdgeKind::PipeRead)
        );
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
            ("EVENT_CHANGE_PRINCIPAL", NodeKind::Group),
            ("EVENT_WRITE", NodeKind::Pipe),
            ("EVENT_READ", NodeKind::Pipe),
            ("EVENT_WRITE", NodeKind::UnixSocket),
            ("EVENT_READ", NodeKind::UnixSocket),
            ("EVENT_SENDMSG", NodeKind::UnixSocket),
            ("EVENT_RECVMSG", NodeKind::UnixSocket),
            ("EVENT_CONNECT", NodeKind::UnixSocket),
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

    /// Every mapped combination with its exact expected edge. Identity is
    /// pinned here, not just participation: a swapped arm such as Connect and
    /// Accept would still put the object kind at an endpoint, and would
    /// silently invert causality for every trace ingested.
    ///
    /// A new arm in `edge_for` requires a new row here. Rust cannot enumerate
    /// match arms, so nothing else will catch the omission.
    pub(crate) const EXPECTED: &[(&str, NodeKind, EdgeKind)] = &[
        ("EVENT_EXECUTE", NodeKind::File, EdgeKind::Exec),
        ("EVENT_MMAP", NodeKind::File, EdgeKind::Mmap),
        ("EVENT_LOADLIBRARY", NodeKind::File, EdgeKind::Mmap),
        ("EVENT_FORK", NodeKind::Process, EdgeKind::Spawn),
        ("EVENT_CLONE", NodeKind::Process, EdgeKind::Spawn),
        ("EVENT_WRITE", NodeKind::File, EdgeKind::Write),
        ("EVENT_TRUNCATE", NodeKind::File, EdgeKind::Write),
        ("EVENT_READ", NodeKind::File, EdgeKind::Read),
        ("EVENT_SENDTO", NodeKind::File, EdgeKind::Write),
        ("EVENT_SENDMSG", NodeKind::File, EdgeKind::Write),
        ("EVENT_RECVFROM", NodeKind::File, EdgeKind::Read),
        ("EVENT_RECVMSG", NodeKind::File, EdgeKind::Read),
        ("EVENT_CREATE_OBJECT", NodeKind::File, EdgeKind::Create),
        ("EVENT_UNLINK", NodeKind::File, EdgeKind::Delete),
        ("EVENT_RENAME", NodeKind::File, EdgeKind::Rename),
        (
            "EVENT_CONNECT",
            NodeKind::NetworkEndpoint,
            EdgeKind::Connect,
        ),
        ("EVENT_ACCEPT", NodeKind::NetworkEndpoint, EdgeKind::Accept),
        ("EVENT_SENDTO", NodeKind::NetworkEndpoint, EdgeKind::Send),
        ("EVENT_SENDMSG", NodeKind::NetworkEndpoint, EdgeKind::Send),
        ("EVENT_WRITE", NodeKind::NetworkEndpoint, EdgeKind::Send),
        ("EVENT_RECVFROM", NodeKind::NetworkEndpoint, EdgeKind::Recv),
        ("EVENT_RECVMSG", NodeKind::NetworkEndpoint, EdgeKind::Recv),
        ("EVENT_READ", NodeKind::NetworkEndpoint, EdgeKind::Recv),
        ("EVENT_CHANGE_PRINCIPAL", NodeKind::User, EdgeKind::RunsAs),
        (
            "EVENT_CHANGE_PRINCIPAL",
            NodeKind::Group,
            EdgeKind::RunsAsGroup,
        ),
        ("EVENT_WRITE", NodeKind::Pipe, EdgeKind::PipeWrite),
        ("EVENT_READ", NodeKind::Pipe, EdgeKind::PipeRead),
        ("EVENT_WRITE", NodeKind::UnixSocket, EdgeKind::SocketWrite),
        ("EVENT_READ", NodeKind::UnixSocket, EdgeKind::SocketRead),
        ("EVENT_SENDTO", NodeKind::UnixSocket, EdgeKind::SocketWrite),
        ("EVENT_RECVFROM", NodeKind::UnixSocket, EdgeKind::SocketRead),
        ("EVENT_CONNECT", NodeKind::UnixSocket, EdgeKind::ConnectUnix),
        ("EVENT_SENDTO", NodeKind::Pipe, EdgeKind::PipeWrite),
        ("EVENT_SENDMSG", NodeKind::Pipe, EdgeKind::PipeWrite),
        ("EVENT_RECVFROM", NodeKind::Pipe, EdgeKind::PipeRead),
        ("EVENT_RECVMSG", NodeKind::Pipe, EdgeKind::PipeRead),
    ];

    /// `sides()` must agree with `edge_for` for every mapped event type: the
    /// subject is the process end, so it lost an outbound edge when the edge
    /// runs process-to-object and an inbound one otherwise. A new `edge_for`
    /// arm missing from `sides()` would degrade to `Both` unnoticed; this fails
    /// it instead.
    #[test]
    fn sides_agrees_with_edge_for_on_every_mapped_event_type() {
        use crate::source::sides;
        use aetia_model::Severed::{Inbound, Outbound};
        for &(ev, _, edge) in EXPECTED {
            let want = if edge.endpoints().0 == NodeKind::Process {
                (Outbound, Inbound)
            } else {
                (Inbound, Outbound)
            };
            assert_eq!(sides(ev), want, "{ev} ({edge:?})");
        }
    }

    #[test]
    fn every_mapped_combination_yields_its_exact_edge() {
        for &(ev, kind, expected) in EXPECTED {
            assert_eq!(edge_for(ev, kind), Some(expected), "{ev} on {kind:?}");
            let (src, dst) = expected.endpoints();
            assert!(
                src == kind || dst == kind,
                "{ev} maps to {expected:?}, whose endpoints {src:?}->{dst:?} do not involve {kind:?}"
            );
            assert!(
                src == NodeKind::Process || dst == NodeKind::Process,
                "{expected:?} must have the subject process at one end"
            );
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
