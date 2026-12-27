use aetia_graph::Graph;
use aetia_model::{EntityId, NodeId};

/// How the user names an entity on the command line.
///
/// `path:` here is a SELECTOR SCHEME naming a filesystem path. It has nothing
/// to do with the `path` graph query, which finds a temporal route between two
/// entities; the two are unrelated concepts that happen to share a word.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector {
    Path(String),
    Pid(u32),
    Uuid(u128),
    Node(u32),
    /// A network endpoint, by address and optionally the port paired with it.
    Addr {
        ip: String,
        port: Option<u16>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SelectorError {
    #[error("empty selector")]
    Empty,
    /// Unreachable today: `parse`'s fallthrough makes an unrecognised scheme
    /// a path, so that `C:\Windows` is a path rather than an error. Kept
    /// because that fallthrough is a deliberate choice that could be revisited,
    /// and its message is kept correct so it cannot ship stale.
    #[error("unknown selector scheme in {0:?}; expected path:, pid:, addr:, uuid: or node:")]
    UnknownScheme(String),
    #[error("{0:?} is not a process id")]
    BadPid(String),
    #[error("{0:?} is not a 32-hex-digit UUID")]
    BadUuid(String),
    #[error("{0:?} is not a node id")]
    BadNodeId(String),
    #[error("{0:?} is not an address; expected <ip>, <ip>:<port>, [<ip6>] or [<ip6>]:<port>")]
    BadAddr(String),
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    #[error("no entity matches {0}")]
    NoMatch(String),
    #[error("node id {id} is out of range; this graph has {nodes} nodes")]
    NodeOutOfRange { id: u32, nodes: u64 },
    #[error("--node {id} is not among the nodes this selector matches")]
    NodeNotInSelection { id: u32 },
}

/// Accepts a dashed or undashed 32-hex-digit UUID.
pub fn parse_uuid(s: &str) -> Option<u128> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(&hex, 16).ok()
}

/// Splits the text after `addr:` into an IP and an optional port.
///
/// `<ip>` and `<ip>:<port>` for IPv4, `[<ip6>]` and `[<ip6>]:<port>` for
/// IPv6. A bare IPv6 address (several colons, no brackets) is an IP with no
/// port, because its last group cannot be told from a port.
///
/// Mirrors `aetia_eval`'s function of the same name. It is copied, not shared:
/// `aetia-cli` depends on `aetia-eval`, so sharing would invert the dependency
/// direction design.md section 1 forbids, exactly as for `parse_uuid`. The two
/// are pinned together by a test that resolves the same cases through both.
pub fn parse_addr(rest: &str) -> Option<(String, Option<u16>)> {
    let (ip, port) = if let Some(inner) = rest.strip_prefix('[') {
        let (ip, after) = inner.split_once(']')?;
        match after {
            "" => (ip, None),
            _ => (ip, Some(after.strip_prefix(':')?)),
        }
    } else if rest.matches(':').count() == 1 {
        let (ip, port) = rest.split_once(':')?;
        (ip, Some(port))
    } else {
        (rest, None)
    };
    // Validating the IP is what keeps `addr:` from quietly accepting a word.
    ip.parse::<std::net::IpAddr>().ok()?;
    let port = match port {
        None => None,
        Some(p) => Some(p.parse::<u16>().ok()?),
    };
    Some((ip.to_string(), port))
}

impl Selector {
    pub fn parse(raw: &str) -> Result<Selector, SelectorError> {
        if raw.is_empty() {
            return Err(SelectorError::Empty);
        }
        let Some((scheme, rest)) = raw.split_once(':') else {
            return Ok(Selector::Path(raw.to_string()));
        };
        match scheme {
            "path" => Ok(Selector::Path(rest.to_string())),
            "pid" => rest
                .parse()
                .map(Selector::Pid)
                .map_err(|_| SelectorError::BadPid(rest.to_string())),
            "node" => rest
                .parse()
                .map(Selector::Node)
                .map_err(|_| SelectorError::BadNodeId(rest.to_string())),
            "addr" => parse_addr(rest)
                .map(|(ip, port)| Selector::Addr { ip, port })
                .ok_or_else(|| SelectorError::BadAddr(rest.to_string())),
            "uuid" => parse_uuid(rest)
                .map(Selector::Uuid)
                .ok_or_else(|| SelectorError::BadUuid(rest.to_string())),
            // A bare argument is always a filesystem path, so `C:\Windows` is
            // a path rather than an unknown scheme. Only a recognised prefix
            // that fails to parse is an error.
            _ => Ok(Selector::Path(raw.to_string())),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Selector::Path(p) => format!("path:{p}"),
            Selector::Pid(p) => format!("pid:{p}"),
            Selector::Uuid(u) => format!("uuid:{u:032x}"),
            Selector::Node(n) => format!("node:{n}"),
            Selector::Addr { ip, port } => {
                // An IPv6 address is bracketed whenever it is rendered, with a
                // port or without, so the text is never ambiguous. A bare
                // IPv6 input is therefore normalised rather than echoed.
                let shown = match ip.contains(':') {
                    true => format!("[{ip}]"),
                    false => ip.clone(),
                };
                match port {
                    Some(p) => format!("addr:{shown}:{p}"),
                    None => format!("addr:{shown}"),
                }
            }
        }
    }
}

/// Resolve a selector to every node it names, ascending by node id.
///
/// A filesystem path may legitimately name several nodes: node identity is the
/// telemetry source's object id, and a deleted-then-recreated path gets a new
/// one. All of them are returned, and the caller explains all of them.
pub fn resolve(
    g: &Graph,
    sel: &Selector,
    node_override: Option<u32>,
) -> Result<Vec<NodeId>, ResolveError> {
    let mut hits: Vec<NodeId> = match sel {
        Selector::Path(p) => g.nodes_by_path(p).to_vec(),
        Selector::Pid(p) => g.nodes_by_pid(*p).to_vec(),
        Selector::Uuid(u) => g.node_by_entity(EntityId(*u)).into_iter().collect(),
        Selector::Addr { ip, port } => {
            // Scanned rather than indexed: a selector is resolved once per
            // query, so one pass over the node columns costs less than a
            // snapshot section would. `aetia-eval` indexes instead because a
            // single run resolves tens of them against the same graph.
            let mut out = Vec::new();
            for i in 0..g.counts().nodes {
                let id = NodeId(i as u32);
                let n = g.node(id);
                // An address pairs with its OWN port, exactly as the eval
                // resolver's index does: a local address with the local port,
                // a remote address with the remote port. Testing the port
                // against the node instead would let `addr:<local>:<remote
                // port>` match a combination that names nothing.
                let matched = [
                    (n.local_addr(), n.local_port()),
                    (n.remote_addr(), n.remote_port()),
                ]
                .into_iter()
                .any(|(addr, p)| {
                    addr == Some(ip.as_str())
                        && match port {
                            None => true,
                            Some(want) => p == Some(*want),
                        }
                });
                if matched {
                    out.push(id);
                }
            }
            out
        }
        Selector::Node(n) => {
            // `Graph::node` panics on an out-of-range id and this is user
            // input, so the bound is checked here rather than trusted.
            let nodes = g.counts().nodes;
            if u64::from(*n) >= nodes {
                return Err(ResolveError::NodeOutOfRange { id: *n, nodes });
            }
            vec![NodeId(*n)]
        }
    };
    hits.sort_unstable();
    hits.dedup();
    // An index lookup has already refused an unreadable node; `addr:` and
    // `node:` have not. What is dropped here is noted on the graph, and the
    // command refuses rather than reporting "no match" for it.
    hits.retain(|&id| g.try_node(id).is_some());

    if hits.is_empty() {
        return Err(ResolveError::NoMatch(sel.describe()));
    }

    let Some(chosen) = node_override else {
        return Ok(hits);
    };
    // `--node` narrows a selector; it never replaces it. Allowing it to point
    // somewhere else would let a typo silently answer about another entity.
    if !hits.contains(&NodeId(chosen)) {
        return Err(ResolveError::NodeNotInSelection { id: chosen });
    }
    Ok(vec![NodeId(chosen)])
}
