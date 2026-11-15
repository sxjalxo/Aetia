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
}

impl NodeKind {
    pub const COUNT: usize = 5;

    /// Stable wire spelling, independent of the Rust variant name.
    pub fn name(&self) -> &'static str {
        match self {
            NodeKind::Process => "Process",
            NodeKind::File => "File",
            NodeKind::NetworkEndpoint => "NetworkEndpoint",
            NodeKind::Pipe => "Pipe",
            NodeKind::User => "User",
        }
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => NodeKind::Process,
            2 => NodeKind::File,
            3 => NodeKind::NetworkEndpoint,
            4 => NodeKind::Pipe,
            5 => NodeKind::User,
            _ => return None,
        })
    }
}

impl EdgeKind {
    pub const COUNT: usize = 14;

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
        assert_eq!(EdgeKind::from_u8(15), None);
        for kind in [
            NodeKind::Process,
            NodeKind::File,
            NodeKind::NetworkEndpoint,
            NodeKind::Pipe,
            NodeKind::User,
        ] {
            assert_eq!(NodeKind::from_u8(kind as u8), Some(kind));
        }
        assert_eq!(NodeKind::from_u8(0), None);
        assert_eq!(NodeKind::from_u8(6), None);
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
        assert_eq!(EdgeKind::from_u8(15), None);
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
}
