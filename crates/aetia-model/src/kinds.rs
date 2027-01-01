/// Entity kinds. Closed on purpose: unmapped source records are dropped and
/// counted, never silently absorbed.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NodeKind {
    Process = 1,
    File = 2,
    NetworkEndpoint = 3,
    Pipe = 4,
    User = 5,
    Group = 6,
    UnixSocket = 7,
}

/// Relationship kinds. Direction is causal influence: `src` influenced `dst`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EdgeKind {
    Exec = 1,
    Spawn = 2,
    Write = 3,
    Read = 4,
    Create = 5,
    Delete = 6,
    Connect = 7,
    Accept = 8,
    Send = 9,
    Recv = 10,
    Mmap = 11,
    RunsAs = 12,
    PipeWrite = 13,
    PipeRead = 14,
    RunsAsGroup = 15,
    ConnectUnix = 16,
    Rename = 17,
    SocketWrite = 18,
    SocketRead = 19,
    SocketCreate = 20,
    AcceptUnix = 21,
    Link = 22,
    Signal = 23,
    ChangeAttributes = 24,
}

impl NodeKind {
    pub const COUNT: usize = 7;

    /// Stable wire spelling, independent of the Rust variant name.
    pub fn name(&self) -> &'static str {
        match self {
            NodeKind::Process => "Process",
            NodeKind::File => "File",
            NodeKind::NetworkEndpoint => "NetworkEndpoint",
            NodeKind::Pipe => "Pipe",
            NodeKind::User => "User",
            NodeKind::Group => "Group",
            NodeKind::UnixSocket => "UnixSocket",
        }
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => NodeKind::Process,
            2 => NodeKind::File,
            3 => NodeKind::NetworkEndpoint,
            4 => NodeKind::Pipe,
            5 => NodeKind::User,
            6 => NodeKind::Group,
            7 => NodeKind::UnixSocket,
            _ => return None,
        })
    }
}

impl EdgeKind {
    pub const COUNT: usize = 24;

    /// Stable wire spelling, independent of the Rust variant name.
    pub fn name(&self) -> &'static str {
        match self {
            EdgeKind::Exec => "Exec",
            EdgeKind::Spawn => "Spawn",
            EdgeKind::Write => "Write",
            EdgeKind::Read => "Read",
            EdgeKind::Create => "Create",
            EdgeKind::Delete => "Delete",
            EdgeKind::Connect => "Connect",
            EdgeKind::Accept => "Accept",
            EdgeKind::Send => "Send",
            EdgeKind::Recv => "Recv",
            EdgeKind::Mmap => "Mmap",
            EdgeKind::RunsAs => "RunsAs",
            EdgeKind::PipeWrite => "PipeWrite",
            EdgeKind::PipeRead => "PipeRead",
            EdgeKind::RunsAsGroup => "RunsAsGroup",
            EdgeKind::ConnectUnix => "ConnectUnix",
            EdgeKind::Rename => "Rename",
            EdgeKind::SocketWrite => "SocketWrite",
            EdgeKind::SocketRead => "SocketRead",
            EdgeKind::SocketCreate => "SocketCreate",
            EdgeKind::AcceptUnix => "AcceptUnix",
            EdgeKind::Link => "Link",
            EdgeKind::Signal => "Signal",
            EdgeKind::ChangeAttributes => "ChangeAttributes",
        }
    }

    pub const ALL: [EdgeKind; Self::COUNT] = [
        EdgeKind::Exec,
        EdgeKind::Spawn,
        EdgeKind::Write,
        EdgeKind::Read,
        EdgeKind::Create,
        EdgeKind::Delete,
        EdgeKind::Connect,
        EdgeKind::Accept,
        EdgeKind::Send,
        EdgeKind::Recv,
        EdgeKind::Mmap,
        EdgeKind::RunsAs,
        EdgeKind::PipeWrite,
        EdgeKind::PipeRead,
        EdgeKind::RunsAsGroup,
        EdgeKind::ConnectUnix,
        EdgeKind::Rename,
        EdgeKind::SocketWrite,
        EdgeKind::SocketRead,
        EdgeKind::SocketCreate,
        EdgeKind::AcceptUnix,
        EdgeKind::Link,
        EdgeKind::Signal,
        EdgeKind::ChangeAttributes,
    ];

    pub fn from_u8(v: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|k| *k as u8 == v)
    }

    /// `(src_kind, dst_kind)` — the only legal endpoints for this relation.
    pub fn endpoints(self) -> (NodeKind, NodeKind) {
        use EdgeKind::*;
        use NodeKind::*;
        match self {
            Exec => (File, Process),
            Spawn => (Process, Process),
            Write => (Process, File),
            Read => (File, Process),
            Create => (Process, File),
            Delete => (Process, File),
            Connect => (Process, NetworkEndpoint),
            Accept => (NetworkEndpoint, Process),
            Send => (Process, NetworkEndpoint),
            Recv => (NetworkEndpoint, Process),
            Mmap => (File, Process),
            RunsAs => (User, Process),
            PipeWrite => (Process, Pipe),
            PipeRead => (Pipe, Process),
            RunsAsGroup => (Group, Process),
            ConnectUnix => (Process, UnixSocket),
            Rename => (Process, File),
            // What goes THROUGH a unix socket, as `PipeWrite` and `PipeRead`
            // carry what goes through a pipe. CDM20 reports a socket pair as
            // an `IpcObject` whose events are reads and writes, and without
            // these the adapter had to call the object a `Pipe` to have an
            // edge for them: 16,157 of E5's 421,107 channel nodes are
            // sockets, and each rendered as a pipe. Emitted by the CADETS adapter
            // only, as `ConnectUnix` is by the auditd one: a unix `connect`
            // reaches the kernel in an audit log and its transit does not.
            SocketWrite => (Process, UnixSocket),
            SocketRead => (UnixSocket, Process),
            // A process making a unix socket, and one taking a connection on
            // it. `Create` carries the first for a file and `Accept` the
            // second for a network endpoint; a unix socket had neither, so on
            // E3 -- where four in five FileObject records are unix sockets --
            // 324,854 creations and 10,691 accepts were gaps. There is no
            // `PipeCreate` because a fork already carries what sharing a pipe
            // means; a unix socket is bound by a process that names it, which
            // no other edge says.
            SocketCreate => (Process, UnixSocket),
            AcceptUnix => (UnixSocket, Process),
            // A process gave the file another name. `Rename` says the same of
            // a rename, and is the wrong word here: a link leaves the first
            // name in place, so both are current and the file has two. §3's
            // promise that a file keeps every name it was seen under names a
            // hard link, and nothing read one until this.
            Link => (Process, File),
            // One process signalled another: `aue_kill` is every signal in E3
            // and E5. What the target does next follows in part from the
            // signal, which is why it points at the target.
            Signal => (Process, Process),
            // A process changed what may be done to the file later, by its
            // mode, its owner or its times. E3 holds six calls across the
            // three: `aue_chmod`, `aue_fchmod`, `aue_chown`, `aue_fchown`,
            // `aue_utimes` and `aue_futimes`, so the kind is named for what
            // they have in common and not for one of them.
            ChangeAttributes => (Process, File),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The direction table from the design spec, section 4. This test is the
    /// executable form of that table; it must never be "fixed" by editing the
    /// expectations to match an implementation.
    #[test]
    fn edge_endpoints_match_the_spec_table() {
        use EdgeKind::*;
        use NodeKind::*;
        let expected = [
            (Exec, File, Process),
            (Spawn, Process, Process),
            (Write, Process, File),
            (Read, File, Process),
            (Create, Process, File),
            (Delete, Process, File),
            (Connect, Process, NetworkEndpoint),
            (Accept, NetworkEndpoint, Process),
            (Send, Process, NetworkEndpoint),
            (Recv, NetworkEndpoint, Process),
            (Mmap, File, Process),
            (RunsAs, User, Process),
            (PipeWrite, Process, Pipe),
            (PipeRead, Pipe, Process),
            (RunsAsGroup, Group, Process),
            (ConnectUnix, Process, UnixSocket),
            (Rename, Process, File),
            (SocketWrite, Process, UnixSocket),
            (SocketRead, UnixSocket, Process),
            (SocketCreate, Process, UnixSocket),
            (AcceptUnix, UnixSocket, Process),
            (Link, Process, File),
            (Signal, Process, Process),
            (ChangeAttributes, Process, File),
        ];
        for (kind, src, dst) in expected {
            assert_eq!(kind.endpoints(), (src, dst), "wrong endpoints for {kind:?}");
        }
    }

    #[test]
    fn all_lists_every_edge_kind_exactly_once() {
        assert_eq!(EdgeKind::ALL.len(), EdgeKind::COUNT);
        let mut seen = EdgeKind::ALL.to_vec();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), EdgeKind::COUNT);
    }

    #[test]
    fn kind_discriminants_round_trip_through_u8() {
        for kind in EdgeKind::ALL {
            assert_eq!(EdgeKind::from_u8(kind as u8), Some(kind));
        }
        assert_eq!(EdgeKind::from_u8(0), None);
        assert_eq!(EdgeKind::from_u8(25), None);
        for kind in [
            NodeKind::Process,
            NodeKind::File,
            NodeKind::NetworkEndpoint,
            NodeKind::Pipe,
            NodeKind::User,
            NodeKind::Group,
            NodeKind::UnixSocket,
        ] {
            assert_eq!(NodeKind::from_u8(kind as u8), Some(kind));
        }
        assert_eq!(NodeKind::from_u8(0), None);
        assert_eq!(NodeKind::from_u8(8), None);
    }

    /// Six is the variant's discriminant, which is what makes this a
    /// round-trip test rather than a spelling test. It once also asserted
    /// that seven was nothing; seven is now `UnixSocket`, and the
    /// end-of-enum pin moved to
    /// `the_unix_socket_kind_round_trips_through_its_discriminant` rather
    /// than being dropped.
    #[test]
    fn the_group_kind_round_trips_through_its_discriminant() {
        assert_eq!(NodeKind::from_u8(6), Some(NodeKind::Group));
        assert_eq!(NodeKind::Group as u8, 6);
    }

    /// The wire spelling is independent of the Rust variant name, so it is
    /// pinned separately from the variant.
    #[test]
    fn the_group_kind_spells_itself_group() {
        assert_eq!(NodeKind::Group.name(), "Group");
    }

    /// A group transition starts at a group and lands on a process. This is
    /// the whole reason `RunsAsGroup` exists rather than a second endpoint
    /// shape on `RunsAs`.
    #[test]
    fn runs_as_group_goes_from_a_group_to_a_process() {
        assert_eq!(
            EdgeKind::RunsAsGroup.endpoints(),
            (NodeKind::Group, NodeKind::Process)
        );
        assert_eq!(
            EdgeKind::RunsAs.endpoints(),
            (NodeKind::User, NodeKind::Process)
        );
        assert_eq!(EdgeKind::RunsAsGroup as u8, 15);
    }

    #[test]
    fn pipe_edges_have_a_process_on_exactly_one_end() {
        assert_eq!(
            EdgeKind::PipeWrite.endpoints(),
            (NodeKind::Process, NodeKind::Pipe)
        );
        assert_eq!(
            EdgeKind::PipeRead.endpoints(),
            (NodeKind::Pipe, NodeKind::Process)
        );
    }

    #[test]
    fn pipe_edges_round_trip_their_discriminants_and_names() {
        assert_eq!(EdgeKind::PipeWrite as u8, 13);
        assert_eq!(EdgeKind::PipeRead as u8, 14);
        assert_eq!(EdgeKind::from_u8(13), Some(EdgeKind::PipeWrite));
        assert_eq!(EdgeKind::from_u8(14), Some(EdgeKind::PipeRead));
        assert_eq!(EdgeKind::PipeWrite.name(), "PipeWrite");
        assert_eq!(EdgeKind::PipeRead.name(), "PipeRead");
    }

    /// Every edge kind must name a `Pipe` on at most one end: a pipe-to-pipe
    /// edge has no meaning in this model, and an edge with no process on
    /// either end could not have been caused by anything the trace observed.
    #[test]
    fn no_edge_joins_two_pipes() {
        for k in EdgeKind::ALL {
            let (src, dst) = k.endpoints();
            assert!(
                !(src == NodeKind::Pipe && dst == NodeKind::Pipe),
                "{} joins two pipes",
                k.name()
            );
        }
    }
    /// Seven is the new variant's discriminant and eight is nothing, which is
    /// what makes this a round-trip test rather than a spelling test.
    /// `NodeKind::from_u8` is an explicit match rather than a lookup through
    /// an `ALL` array, so a variant can exist and still be unreachable by
    /// discriminant. That failure appears at READ time, long after the write
    /// that produced the snapshot looked fine.
    #[test]
    fn the_unix_socket_kind_round_trips_through_its_discriminant() {
        assert_eq!(NodeKind::from_u8(7), Some(NodeKind::UnixSocket));
        assert_eq!(NodeKind::UnixSocket as u8, 7);
        assert_eq!(NodeKind::from_u8(8), None);
    }

    /// The wire spelling is independent of the Rust variant name, so it is
    /// pinned separately from the variant.
    #[test]
    fn the_unix_socket_kind_spells_itself_unix_socket() {
        assert_eq!(NodeKind::UnixSocket.name(), "UnixSocket");
    }

    /// The socket is the DESTINATION, and this is the assertion that keeps it
    /// from becoming a transit node: for a socket to gain an out-edge, some
    /// edge kind would have to name it as `src`, and `Event::validate`
    /// rejects any event whose ends disagree with this table.
    ///
    /// `Connect` is asserted beside it because reusing `Connect` for a unix
    /// socket was the original design, and it does not work: see the test in
    /// `event.rs` that pins what `validate` does with it.
    #[test]
    fn connect_unix_goes_from_a_process_to_a_socket() {
        assert_eq!(
            EdgeKind::ConnectUnix.endpoints(),
            (NodeKind::Process, NodeKind::UnixSocket)
        );
        assert_eq!(
            EdgeKind::Connect.endpoints(),
            (NodeKind::Process, NodeKind::NetworkEndpoint)
        );
    }

    /// `EdgeKind::from_u8` reads through `ALL`, so a variant missing from
    /// `ALL` is unreachable by discriminant even though it compiles.
    #[test]
    fn connect_unix_is_listed_in_all() {
        assert_eq!(EdgeKind::from_u8(16), Some(EdgeKind::ConnectUnix));
        assert!(EdgeKind::ALL.contains(&EdgeKind::ConnectUnix));
    }
}
