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
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SelectorError {
    #[error("empty selector")]
    Empty,
    #[error("unknown selector scheme in {0:?}; expected path:, pid:, uuid: or node:")]
    UnknownScheme(String),
    #[error("{0:?} is not a process id")]
    BadPid(String),
    #[error("{0:?} is not a 32-hex-digit UUID")]
    BadUuid(String),
    #[error("{0:?} is not a node id")]
    BadNodeId(String),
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
