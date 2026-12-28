//! Resolving label selectors against a graph and scoring recall.
//!
//! Three outcomes look alike and must never be conflated:
//!
//! * a `present` label that resolves to a node inside the closure is **found**;
//! * one that resolves to a node outside the closure is a **miss**, a retrieval
//!   failure;
//! * one whose selector resolves to no node, or cannot be resolved at all, is
//!   **unresolved**: a defect in the label file, never blamed on retrieval.
//!
//! `absent` entities are the inverse: they are asserted absent. The outcome
//! is the entity's expected presence, not the operation's result: a failed
//! deletion leaves its file present.

use std::cell::{Cell, OnceCell};
use std::collections::{BTreeSet, HashMap};

use aetia_graph::Graph;
use aetia_model::{EntityId, NodeId, Timestamp};
use aetia_query::{
    ancestors, default_forward_observation_time, default_observation_time, descendants, impact,
    why, Budgets,
};
use serde::Serialize;

use crate::labels::{on_host, Anchor, AnchorKind, Coverage, Entity, Labels, Outcome, Scenario};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelectorError {
    #[error(
        "selector {selector:?} is not supported in a label file: use path:, pid:, addr: or uuid:. \
         A node: selector is refused deliberately, because node ids renumber on every rebuild \
         and a label keyed to one would silently rot"
    )]
    Unsupported { selector: String },
    #[error(
        "selector {selector:?} is malformed: expected path:<p>, pid:<n>, addr:<ip>[:<port>] or uuid:<32 hex digits>"
    )]
    Malformed { selector: String },
    #[error("no host is named {host:?} in this snapshot; it has {known}")]
    NoSuchHost { host: String, known: String },
    #[error("the label file names the host {host:?}, and this snapshot names no host")]
    NoHosts { host: String },
}

/// Nodes carrying an address, keyed both ways a selector can ask for one.
/// `Graph` has no address index and adding one would be a snapshot format
/// change, so this is built by one pass over the nodes.
struct AddrIndex {
    by_ip: HashMap<String, Vec<NodeId>>,
    by_ip_port: HashMap<(String, u16), Vec<NodeId>>,
}

impl AddrIndex {
    fn build(g: &Graph) -> Self {
        let mut by_ip: HashMap<String, Vec<NodeId>> = HashMap::new();
        let mut by_ip_port: HashMap<(String, u16), Vec<NodeId>> = HashMap::new();
        for i in 0..g.counts().nodes {
            let id = NodeId(i as u32);
            let Some(n) = g.try_node(id) else { continue };
            // An address pairs with its OWN port: a local address with the
            // local port, a remote address with the remote port.
            for (addr, port) in [
                (n.local_addr(), n.local_port()),
                (n.remote_addr(), n.remote_port()),
            ] {
                let Some(addr) = addr else { continue };
                let ids = by_ip.entry(addr.to_string()).or_default();
                if ids.last() != Some(&id) {
                    ids.push(id);
                }
                if let Some(port) = port {
                    let ids = by_ip_port.entry((addr.to_string(), port)).or_default();
                    if ids.last() != Some(&id) {
                        ids.push(id);
                    }
                }
            }
        }
        AddrIndex { by_ip, by_ip_port }
    }
}

/// Splits the text after `addr:` into an IP and an optional port.
///
/// `<ip>` and `<ip>:<port>` for IPv4, `[<ip6>]` and `[<ip6>]:<port>` for
/// IPv6. A bare IPv6 address (several colons, no brackets) is an IP with no
/// port, because its last group cannot be told from a port.
fn parse_addr(rest: &str) -> Option<(String, Option<u16>)> {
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
    ip.parse::<std::net::IpAddr>().ok()?;
    let port = match port {
        None => None,
        Some(p) => Some(p.parse::<u16>().ok()?),
    };
    Some((ip.to_string(), port))
}

/// Resolves selectors against one graph. The address map is built the first
/// time an `addr:` selector needs it and reused after that, so a run with 45
/// of them scans a 500,000-node graph once.
pub(crate) struct Resolver<'g> {
    g: &'g Graph,
    addrs: OnceCell<AddrIndex>,
    addr_builds: Cell<u32>,
}

impl<'g> Resolver<'g> {
    pub(crate) fn new(g: &'g Graph) -> Self {
        Resolver {
            g,
            addrs: OnceCell::new(),
            addr_builds: Cell::new(0),
        }
    }

    /// How many times the node scan ran. Exposed so a test can pin it.
    #[cfg(test)]
    pub(crate) fn addr_builds(&self) -> u32 {
        self.addr_builds.get()
    }

    fn addr_index(&self) -> &AddrIndex {
        self.addrs.get_or_init(|| {
            self.addr_builds.set(self.addr_builds.get() + 1);
            AddrIndex::build(self.g)
        })
    }

    /// The snapshot's own spelling of `host`, compared ignoring ASCII case, as
    /// `--host` compares it. An unknown host is an error and never an empty
    /// match: an empty match confirms an absence.
    fn known_host(&self, host: &str) -> Result<&'g str, SelectorError> {
        let hosts = &self.g.report().hosts;
        if let Some(h) = hosts.iter().find(|h| h.name.eq_ignore_ascii_case(host)) {
            return Ok(&h.name);
        }
        let host = host.to_string();
        if hosts.is_empty() {
            return Err(SelectorError::NoHosts { host });
        }
        // A forwarded log can hold hundreds.
        const LISTED: usize = 10;
        let shown: Vec<&str> = hosts.iter().take(LISTED).map(|h| h.name.as_str()).collect();
        let mut known = shown.join(", ");
        if hosts.len() > LISTED {
            known.push_str(&format!(" and {} more", hosts.len() - LISTED));
        }
        Err(SelectorError::NoSuchHost { host, known })
    }

    /// `resolve`, keeping what is on `host` where one is named. A node whose
    /// host is unknown is on none.
    fn resolve_on(&self, selector: &str, host: Option<&str>) -> Result<Vec<NodeId>, SelectorError> {
        let host = host.map(|h| self.known_host(h)).transpose()?;
        let mut nodes = self.resolve(selector)?;
        if let Some(host) = host {
            nodes.retain(|&n| {
                let on = self.g.try_node(n).and_then(|n| n.host());
                on.is_some_and(|h| h.eq_ignore_ascii_case(host))
            });
        }
        Ok(nodes)
    }

    fn anchor(&self, a: &Anchor) -> Result<Vec<NodeId>, SelectorError> {
        self.resolve_on(&a.selector, a.host.as_deref())
    }

    fn entity(&self, e: &Entity) -> Result<Vec<NodeId>, SelectorError> {
        self.resolve_on(&e.selector, e.host.as_deref())
    }

    /// The first host the scenario's labels name that this snapshot lacks.
    fn check_label_hosts(&self, sc: &Scenario) -> Result<(), SelectorError> {
        let mut named = sc.entities.iter().filter_map(|e| e.host.as_deref());
        named.try_for_each(|h| self.known_host(h).map(drop))
    }

    pub(crate) fn resolve(&self, selector: &str) -> Result<Vec<NodeId>, SelectorError> {
        let g = self.g;
        let malformed = || SelectorError::Malformed {
            selector: selector.to_string(),
        };
        let Some((scheme, rest)) = selector.split_once(':') else {
            return Err(malformed());
        };
        match scheme {
            "path" => Ok(g.nodes_by_path(rest).to_vec()),
            "pid" => {
                let pid: u32 = rest.parse().map_err(|_| malformed())?;
                Ok(g.nodes_by_pid(pid).to_vec())
            }
            // `addr:<ip>` matches a node whose local OR remote address is the
            // IP, at any port. `addr:<ip>:<port>` matches only when the
            // address and the port paired with it both match.
            "addr" => {
                let (ip, port) = parse_addr(rest).ok_or_else(malformed)?;
                let idx = self.addr_index();
                let found = match port {
                    None => idx.by_ip.get(&ip),
                    Some(port) => idx.by_ip_port.get(&(ip, port)),
                };
                Ok(found.cloned().unwrap_or_default())
            }
            "uuid" => {
                let hex: String = rest.chars().filter(|c| *c != '-').collect();
                if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(malformed());
                }
                let id = u128::from_str_radix(&hex, 16).map_err(|_| malformed())?;
                Ok(g.node_by_entity(EntityId(id)).into_iter().collect())
            }
            _ => Err(SelectorError::Unsupported {
                selector: selector.to_string(),
            }),
        }
    }
}

/// Resolve a label selector. An empty `Ok` means well-formed but matching
/// nothing, which is a different fact from `Err`.
///
/// One call builds its own `Resolver`, so an `addr:` selector scans the nodes
/// here. `score` shares one across the whole run instead.
// The uuid arm mirrors the CLI's `parse_uuid`. It is copied, not shared: sharing
// would invert the dependency direction design.md section 1 forbids.
pub fn resolve_selector(g: &Graph, selector: &str) -> Result<Vec<NodeId>, SelectorError> {
    Resolver::new(g).resolve(selector)
}

/// One anchor of a scenario, with the query it actually ran.
///
/// `kind` and `selector` say which closure was asked for. `targets` says what
/// the selector resolved to and the time bound each resolved node's walk ran
/// under, which is what makes a figure reproducible from the document: a
/// reader can reissue the query without the label file, and `--at` takes
/// `observed_at_ns` verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnchorRecord {
    pub kind: AnchorKind,
    pub selector: String,
    /// The host the label file confined it to, and `null` for every host.
    pub host: Option<String>,
    /// One entry per node the selector resolved to, in resolution order.
    ///
    /// Empty unless the scenario was evaluated. The document records the
    /// provenance of a *figure*, and a scenario that failed its anchors, or
    /// that declared itself outside the dataset's coverage, produced none —
    /// any closure taken before the failure was discarded, so reporting a
    /// target for it would imply a measurement that was never published.
    pub targets: Vec<AnchorTarget>,
}

impl AnchorRecord {
    /// The anchor as asked for, with no targets yet.
    pub fn bare(a: &Anchor) -> Self {
        AnchorRecord {
            kind: a.kind,
            selector: a.selector.clone(),
            host: a.host.clone(),
            targets: Vec::new(),
        }
    }

    /// Kind first, then selector. A scenario may be anchored backward or
    /// forward, and the recall figure means nothing without the direction the
    /// closure was taken in: `why:path:/x` and `descendants:path:/x` measure
    /// two different sets.
    pub fn one_line(&self) -> String {
        let selector = on_host(&self.selector, self.host.as_deref());
        format!("{}:{selector}", self.kind)
    }
}

/// One node an anchor selector resolved to, and the bound its walk ran under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnchorTarget {
    /// The entity id, 32 hex digits. Deliberately not the node id: node ids
    /// renumber on every rebuild, so a document keyed to one would not
    /// identify the same node after a rebuild of the same input.
    pub entity: String,
    /// Nanoseconds since the Unix epoch, as `--at` accepts them.
    ///
    /// An integer rather than RFC 3339, which is how the query document spells
    /// the same value: `format_rfc3339` lives in `aetia-cli`, which this crate
    /// must not depend on (section 1), and `aetia-model` holds data contracts
    /// only. The text renderer, which has the formatter, shows both.
    pub observed_at_ns: i64,
}

/// One scenario's result. The counts live inside `ScoreOutcome::Evaluated`, so
/// they cannot be read without first deciding what to do about a scenario that
/// was never scored: an anchor failure carries no counts to misread as `0 of 0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScenarioScore {
    pub id: String,
    pub anchors: Vec<AnchorRecord>,
    pub outcome: ScoreOutcome,
}

/// Serialized with an explicit `status` tag, so a reader sees at once whether a
/// scenario was scored, and an anchor failure has no count fields to misread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ScoreOutcome {
    Evaluated(Counts),
    /// An anchor did not resolve, or an anchor or a label names a host the
    /// snapshot lacks. The scenario was not evaluated at all.
    AnchorFailed {
        error: String,
    },
    /// Declared outside the dataset's coverage, and every anchor indeed
    /// resolves to no node. Scored by nothing: neither evaluated nor failed,
    /// and it does not affect the exit code. It is still reported, by id,
    /// because the scenario count it belongs to must not shrink.
    NotCovered {
        note: String,
    },
    /// Declared outside the dataset's coverage, yet an anchor resolved. The
    /// declaration is wrong about this dataset — a label-file defect, not a
    /// retrieval finding — so nothing is scored and the run exits non-zero.
    CoverageContradicted {
        note: String,
        resolved_anchor: String,
    },
}

impl ScenarioScore {
    /// Every anchor in one line, joined. Built from the records rather than
    /// stored beside them, so the text output and `resolved_anchor` cannot
    /// drift from the structure a reader reproduces the figure from.
    pub fn anchor_line(&self) -> String {
        self.anchors
            .iter()
            .map(AnchorRecord::one_line)
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// True when the scenario's anchor failed, and that alone. A scenario
    /// declared outside the dataset's coverage was also not evaluated and is
    /// deliberately not here: the exit rule lives in `eval_cmd.rs` and treats
    /// the two differently.
    pub fn failed(&self) -> bool {
        matches!(self.outcome, ScoreOutcome::AnchorFailed { .. })
    }
}

/// A label as the lists below name it. One selector can be labelled on several
/// hosts, so the selector alone would not say which label is meant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LabelRef {
    pub selector: String,
    /// `null` where the label names no host.
    pub host: Option<String>,
}

impl From<&Entity> for LabelRef {
    fn from(e: &Entity) -> Self {
        LabelRef {
            selector: e.selector.clone(),
            host: e.host.clone(),
        }
    }
}

impl std::fmt::Display for LabelRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&on_host(&self.selector, self.host.as_deref()))
    }
}

// The four selector lists are published on purpose: the spec (section 4)
// requires unresolved selectors reported by name and false presences never
// ignored. They carry label-file selectors, not host filesystem paths.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    /// Nodes the anchor query returned.
    pub result_size: u64,
    /// Every `present` label, resolved or not.
    pub present_total: u64,
    /// `present` labels that resolved to at least one node: the recall
    /// denominator. Label quality must not be folded into retrieval quality.
    pub present_resolved: u64,
    pub present_found: u64,
    pub absent_total: u64,
    pub absent_confirmed: u64,
    /// Well-formed `present` selectors that matched no node. A finding, not a
    /// defect: the trace may genuinely not contain an entity the ground truth
    /// records, which is the kind of coverage gap this evaluation exists to
    /// surface. Kept out of the recall denominator.
    ///
    /// Named for the aggregate's `present_unresolved`, which is the **count**
    /// of what this list holds. The `_selectors` suffix is the whole point: a
    /// list and a count of one concept must not differ only by word order.
    pub present_unresolved_selectors: Vec<LabelRef>,
    /// Selectors, `present` or `absent`, that could not be parsed. A
    /// label-file defect. (A well-formed `absent` selector matching nothing
    /// is not here: it is confirmed absent.)
    pub malformed: Vec<LabelRef>,
    /// Present, resolved, absent from the closure.
    pub misses: Vec<LabelRef>,
    /// Expected absent, yet present.
    pub false_presences: Vec<LabelRef>,
}

/// The nodes one anchor reaches, and the observation time the walk ran under.
///
/// Every direction takes the observation time that admits the whole walk in
/// that direction: a backward walk is bounded by when the target was last
/// active, a forward walk by when the source was first active. The wrong one
/// does not error; it returns an empty closure that reads as a retrieval
/// failure.
///
/// The time is returned rather than re-derived by the caller. A second
/// function switching on `AnchorKind` could disagree with this one about the
/// backward/forward split, and the document would then record a bound the
/// figure was not taken under — the one defect it exists to rule out.
fn reach(g: &Graph, kind: AnchorKind, t: NodeId) -> (Vec<NodeId>, Timestamp) {
    let b = Budgets::unlimited();
    match kind {
        AnchorKind::Why => {
            let at = default_observation_time(g, t);
            (why(g, t, at, b).nodes, at)
        }
        AnchorKind::Ancestors => {
            let at = default_observation_time(g, t);
            (ancestors(g, t, at, b).nodes, at)
        }
        AnchorKind::Descendants => {
            let at = default_forward_observation_time(g, t);
            (descendants(g, t, at, b).nodes, at)
        }
        AnchorKind::Impact => {
            let at = default_forward_observation_time(g, t);
            (impact(g, t, at, b).nodes, at)
        }
    }
}

pub fn score(g: &Graph, labels: &Labels) -> Vec<ScenarioScore> {
    score_with(&Resolver::new(g), labels)
}

fn score_with(resolver: &Resolver<'_>, labels: &Labels) -> Vec<ScenarioScore> {
    let g = resolver.g;
    labels
        .scenarios
        .iter()
        .map(|sc| {
            // The anchors with no targets: the shape every outcome that
            // published no figure carries. The evaluated arm below rebuilds
            // them, adding the targets it actually walked.
            let bare =
                || -> Vec<AnchorRecord> { sc.anchors.iter().map(AnchorRecord::bare).collect() };
            let failed = |error: String| ScenarioScore {
                id: sc.id.clone(),
                anchors: bare(),
                outcome: ScoreOutcome::AnchorFailed { error },
            };

            // A coverage declaration is an assertion, not an exemption: the
            // anchors are still resolved, before any closure is taken, so a
            // dataset that has since gained the scenario contradicts the
            // declaration instead of quietly going on being skipped. A
            // declaration excuses a dataset gap and never a broken selector,
            // so the resolver's `Err` is `AnchorFailed` exactly as it is below.
            if sc.coverage == Coverage::AbsentFromDataset {
                let note = sc.coverage_note.clone().expect(
                    "the loader refuses a coverage declaration with no note (CoverageNoteMissing)",
                );
                // Any one resolving anchor contradicts the declaration, where
                // every absent entity must hold for its own: the closure is a
                // UNION over the anchors, so one resolvable anchor means there
                // is a closure to take.
                let mut resolved_anchor = None;
                for a in &sc.anchors {
                    match resolver.anchor(a) {
                        Err(e) => return failed(e.to_string()),
                        Ok(targets) if targets.is_empty() => {}
                        Ok(_) => {
                            resolved_anchor = Some(AnchorRecord::bare(a).one_line());
                            break;
                        }
                    }
                }
                return ScenarioScore {
                    id: sc.id.clone(),
                    anchors: bare(),
                    outcome: match resolved_anchor {
                        Some(resolved_anchor) => ScoreOutcome::CoverageContradicted {
                            note,
                            resolved_anchor,
                        },
                        None => ScoreOutcome::NotCovered { note },
                    },
                };
            }

            // Before anything is counted: a misspelt host matches nothing, and
            // that would confirm an `absent` label nobody checked.
            if let Err(e) = resolver.check_label_hosts(sc) {
                return failed(e.to_string());
            }

            // Closure: the union over every anchor. Unlimited budgets, because
            // a budgeted anchor would truncate the closure and silently
            // depress recall.
            let mut closure: BTreeSet<NodeId> = BTreeSet::new();
            let mut anchors: Vec<AnchorRecord> = Vec::new();
            for a in &sc.anchors {
                let mut record = AnchorRecord::bare(a);
                match resolver.anchor(a) {
                    Err(e) => return failed(e.to_string()),
                    Ok(targets) if targets.is_empty() => {
                        return failed(format!(
                            "anchor {:?} matches no node in this graph",
                            on_host(&a.selector, a.host.as_deref())
                        ))
                    }
                    Ok(targets) => {
                        for t in targets {
                            let (nodes, at) = reach(g, a.kind, t);
                            closure.extend(nodes);
                            record.targets.push(AnchorTarget {
                                entity: format!("{:032x}", g.node(t).entity().0),
                                observed_at_ns: at.0,
                            });
                        }
                    }
                }
                anchors.push(record);
            }
            let mut c = Counts {
                result_size: closure.len() as u64,
                ..Counts::default()
            };

            // `any` is chosen on both arms. A `present` selector may match
            // several nodes (a re-created path has one per identity); reaching
            // one of them is a retrieval of an entity the analyst cares about.
            // Multiplicity of a partial match is deliberately not recorded.
            // An `absent` selector asserts absence from THIS scenario's
            // closure, so any one matching node inside the closure defeats
            // it, and a matching node outside the closure confirms it. Total
            // absence from the trace is not what this expresses and is
            // deferred (design.md section 11).
            for e in &sc.entities {
                let resolved = resolver.entity(e);
                match e.outcome {
                    Outcome::Present => {
                        c.present_total += 1;
                        match resolved {
                            Err(_) => c.malformed.push(e.into()),
                            Ok(nodes) if nodes.is_empty() => {
                                c.present_unresolved_selectors.push(e.into())
                            }
                            Ok(nodes) => {
                                c.present_resolved += 1;
                                if nodes.iter().any(|n| closure.contains(n)) {
                                    c.present_found += 1;
                                } else {
                                    c.misses.push(e.into());
                                }
                            }
                        }
                    }
                    Outcome::Absent => {
                        c.absent_total += 1;
                        match resolved {
                            // A selector that cannot be read cannot assert an absence.
                            Err(_) => c.malformed.push(e.into()),
                            // No node: confirmed absent.
                            Ok(nodes) if nodes.is_empty() => c.absent_confirmed += 1,
                            Ok(nodes) if nodes.iter().any(|n| closure.contains(n)) => {
                                c.false_presences.push(e.into())
                            }
                            Ok(_) => c.absent_confirmed += 1,
                        }
                    }
                }
            }
            ScenarioScore {
                id: sc.id.clone(),
                anchors,
                outcome: ScoreOutcome::Evaluated(c),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::labels::{Anchor, AnchorKind, Dataset, Entity, Role, Scenario};

    fn labels_of(entities: Vec<Entity>) -> Labels {
        Labels {
            schema_version: crate::labels::LABEL_SCHEMA_VERSION,
            dataset: Dataset {
                name: "in-memory".into(),
                source: "score.rs tests".into(),
                sections: vec![],
            },
            scenarios: vec![Scenario {
                id: "s".into(),
                date: "2018-04-06".into(),
                name: "in-memory".into(),
                entities,
                anchors: vec![Anchor {
                    kind: AnchorKind::Why,
                    selector: "path:/tmp/vUgefal".into(),
                    host: None,
                }],
                coverage: Coverage::Expected,
                coverage_note: None,
            }],
        }
    }

    /// The same label set with its one scenario declared outside the dataset's
    /// coverage, note and all, exactly as the loader would have admitted it.
    fn declared_uncovered(mut labels: Labels, note: &str) -> Labels {
        labels.scenarios[0].coverage = Coverage::AbsentFromDataset;
        labels.scenarios[0].coverage_note = Some(note.into());
        labels
    }

    fn entity(selector: &str, outcome: Outcome) -> Entity {
        Entity {
            selector: selector.into(),
            host: None,
            as_written: selector.into(),
            role: Role::Artifact,
            outcome,
            note: None,
            from_figure: false,
        }
    }

    fn with_anchors(mut labels: Labels, anchors: &[&str]) -> Labels {
        labels.scenarios[0].anchors = anchors
            .iter()
            .map(|a| Anchor {
                kind: AnchorKind::Why,
                selector: (*a).into(),
                host: None,
            })
            .collect();
        labels
    }

    fn counts(s: &ScenarioScore) -> &Counts {
        match &s.outcome {
            ScoreOutcome::Evaluated(c) => c,
            ScoreOutcome::AnchorFailed { error } => panic!("anchor failed: {error}"),
            ScoreOutcome::NotCovered { note } => panic!("declared not covered: {note}"),
            ScoreOutcome::CoverageContradicted {
                resolved_anchor, ..
            } => panic!("coverage declaration contradicted by {resolved_anchor}"),
        }
    }

    fn uuid(id: u128) -> String {
        format!("uuid:{id:032x}")
    }

    #[test]
    fn recall_counts_present_entities_and_ignores_absent_ones() {
        let g = aetia_fixtures::wget_drop();
        let labels = crate::labels::load(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../eval/fixture-wget-drop.json"),
        )
        .expect("fixture labels");

        let scores = score(&g, &labels);
        assert_eq!(scores.len(), 1);
        assert!(!scores[0].failed());
        let c = counts(&scores[0]);

        assert_eq!(c.present_total, 2, "present entities only");
        assert_eq!(c.present_resolved, 2, "the recall denominator");
        assert_eq!(
            c.present_found, 2,
            "both are in the why closure of /tmp/vUgefal"
        );
        assert_eq!(c.absent_total, 1);
        assert_eq!(c.absent_confirmed, 1);
        assert!(c.false_presences.is_empty(), "{:?}", c.false_presences);
        assert!(c.result_size > 0, "the closure must reach something");
        assert!(c.misses.is_empty(), "{:?}", c.misses);
        assert!(c.present_unresolved_selectors.is_empty() && c.malformed.is_empty());
    }

    #[test]
    fn an_absent_entity_that_is_present_is_reported_not_ignored() {
        // `path:/tmp/vUgefal` exists in the fixture. Labelling it `absent`
        // must surface as a false presence rather than passing quietly.
        let g = aetia_fixtures::wget_drop();
        let labels = labels_of(vec![
            entity("path:/tmp/vUgefal", Outcome::Absent),
            entity("pid:4721", Outcome::Present),
        ]);
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(shown(&c.false_presences), ["path:/tmp/vUgefal"]);
        assert_eq!(c.absent_confirmed, 0);
        assert_eq!(c.present_found, 1, "the present pid is in the closure");
        assert!(c.misses.is_empty());
    }

    #[test]
    fn a_selector_matching_no_node_is_reported_as_unresolved_not_as_a_miss() {
        // A `present` label that resolves to nothing is a defect in the LABEL
        // FILE, not a retrieval miss.
        let g = aetia_fixtures::wget_drop();
        let labels = labels_of(vec![
            entity("path:/tmp/not-in-this-graph", Outcome::Present),
            entity("pid:4721", Outcome::Present),
        ]);
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(
            shown(&c.present_unresolved_selectors),
            ["path:/tmp/not-in-this-graph"]
        );
        assert_eq!(c.present_total, 2, "all labels stay visible");
        assert_eq!(
            c.present_resolved, 1,
            "but only the resolved one is the denominator"
        );
        assert_eq!(c.present_found, 1);
        assert!(c.misses.is_empty(), "unresolved is not a miss");
    }

    #[test]
    fn an_unsupported_selector_form_is_rejected_by_name() {
        // `node:` is deliberately unsupported: ids renumber every rebuild.
        let g = aetia_fixtures::wget_drop();
        let err = resolve_selector(&g, "node:3").unwrap_err();
        assert!(matches!(err, SelectorError::Unsupported { .. }));
        assert!(err.to_string().contains("renumber"), "{err}");
    }

    #[test]
    fn a_malformed_selector_is_a_label_defect_never_a_miss() {
        let g = aetia_fixtures::wget_drop();
        let labels = labels_of(vec![
            entity("pid:not-a-number", Outcome::Present),
            entity("node:3", Outcome::Present),
            entity("pid:also-bad", Outcome::Absent),
        ]);
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(
            shown(&c.malformed),
            ["pid:not-a-number", "node:3", "pid:also-bad"],
            "present and absent alike"
        );
        assert!(
            c.present_unresolved_selectors.is_empty(),
            "malformed is not unmatched"
        );
        assert!(c.misses.is_empty());
        assert_eq!(c.present_resolved, 0);
        assert_eq!(c.present_found, 0);
        assert_eq!(
            c.absent_confirmed, 0,
            "a malformed selector asserts nothing"
        );
    }

    #[test]
    fn a_present_node_outside_the_closure_is_a_miss() {
        // `why` walks backward: anchored on nginx, the dropped file is a
        // descendant and not reachable.
        let g = aetia_fixtures::wget_drop();
        let labels = with_anchors(
            labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Present)]),
            &["pid:4721"],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(shown(&c.misses), ["path:/tmp/vUgefal"]);
        assert!(c.present_unresolved_selectors.is_empty());
        assert_eq!(c.present_resolved, 1, "a miss is in the denominator");
        assert_eq!(c.present_found, 0);
    }

    #[test]
    fn an_unresolvable_anchor_is_an_error_not_a_zero_score() {
        // Fails if the empty-anchor arm stops returning AnchorFailed.
        let g = aetia_fixtures::wget_drop();
        let labels = with_anchors(
            labels_of(vec![entity("pid:4721", Outcome::Present)]),
            &["path:/tmp/nope"],
        );
        let scores = score(&g, &labels);
        assert!(scores[0].failed());
        assert!(matches!(
            &scores[0].outcome,
            ScoreOutcome::AnchorFailed { error } if error.contains("matches no node")
        ));
    }

    #[test]
    fn an_unreadable_anchor_is_an_error_carrying_the_selector_error() {
        // Fails if the anchor `Err` arm is dropped, swallowed, or treated as empty.
        let g = aetia_fixtures::wget_drop();
        let labels = with_anchors(
            labels_of(vec![entity("pid:4721", Outcome::Present)]),
            &["node:3"],
        );
        let scores = score(&g, &labels);
        assert!(matches!(
            &scores[0].outcome,
            ScoreOutcome::AnchorFailed { error } if error.contains("renumber")
        ));
    }

    #[test]
    fn an_absent_entity_that_resolves_but_is_outside_the_closure_is_confirmed_absent() {
        // Fails if the final absent arm stops counting as absent (for
        // example if it became a false presence or an unresolved).
        let g = aetia_fixtures::wget_drop();
        let labels = with_anchors(
            labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Absent)]),
            &["pid:4721"],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.absent_confirmed, 1);
        assert!(c.false_presences.is_empty() && c.malformed.is_empty());
    }

    #[test]
    fn a_uuid_selector_resolves_to_the_node_with_that_entity_id() {
        // Fails if the uuid arm returns nothing, parses the wrong radix, or
        // rejects the dashed form.
        let g = aetia_fixtures::wget_drop();
        let by_path = g.nodes_by_path("/tmp/vUgefal").to_vec();
        assert_eq!(by_path.len(), 1);
        assert_eq!(
            resolve_selector(&g, &uuid(aetia_fixtures::DROPPED)).unwrap(),
            by_path
        );
        assert_eq!(
            resolve_selector(&g, "uuid:00000000-0000-0000-0000-000000000005").unwrap(),
            by_path
        );
        assert_eq!(resolve_selector(&g, &uuid(0xdead)).unwrap(), vec![]);
        assert!(matches!(
            resolve_selector(&g, "uuid:xyz"),
            Err(SelectorError::Malformed { .. })
        ));
    }

    #[test]
    fn a_present_selector_matching_several_nodes_is_found_if_any_is_in_the_closure() {
        // recreated-path: one path, two identities. Anchored on the second,
        // only the second is in the closure. Fails under `all`.
        let g = aetia_fixtures::recreated_path();
        assert_eq!(g.nodes_by_path("/tmp/vUgefal").len(), 2, "precondition");
        let labels = with_anchors(
            labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Present)]),
            &[&uuid(aetia_fixtures::SECOND_DROPPED)],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.present_found, 1);
        assert!(c.misses.is_empty());
    }

    #[test]
    fn an_absent_selector_is_a_false_presence_if_any_matching_node_is_present() {
        // Same graph and anchor. Absence must be total, so one present
        // identity defeats it. Fails under `all`.
        let g = aetia_fixtures::recreated_path();
        let labels = with_anchors(
            labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Absent)]),
            &[&uuid(aetia_fixtures::SECOND_DROPPED)],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(shown(&c.false_presences), ["path:/tmp/vUgefal"]);
        assert_eq!(c.absent_confirmed, 0);
    }

    #[test]
    fn several_anchors_are_unioned() {
        // Each anchor reaches one identity the other does not. Fails if only
        // the first, or only the last, anchor is used.
        let g = aetia_fixtures::recreated_path();
        let first = uuid(aetia_fixtures::DROPPED);
        let second = uuid(aetia_fixtures::SECOND_DROPPED);
        let labels = with_anchors(
            labels_of(vec![
                entity(&first, Outcome::Present),
                entity(&second, Outcome::Present),
            ]),
            &[&first, &second],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.present_found, 2, "{:?}", c.misses);
        assert_eq!(c.result_size, 3, "both files and the shared writer");
        assert_eq!(
            scores[0].anchor_line(),
            format!("why:{first}; why:{second}")
        );
    }

    #[test]
    fn the_anchor_string_names_the_kind_not_just_the_selector() {
        // The one thing needed to interpret a recall figure is the direction
        // the closure was taken in. Fails if the kind is dropped from the
        // display string, or if two anchors of different kinds render alike.
        let g = aetia_fixtures::wget_drop();
        let mut l = labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Present)]);
        l.scenarios[0].anchors = vec![
            Anchor {
                kind: AnchorKind::Descendants,
                selector: "path:/tmp/vUgefal".into(),
                host: None,
            },
            Anchor {
                kind: AnchorKind::Why,
                selector: "path:/tmp/vUgefal".into(),
                host: None,
            },
        ];
        let scores = score(&g, &l);
        assert_eq!(
            scores[0].anchor_line(),
            "descendants:path:/tmp/vUgefal; why:path:/tmp/vUgefal"
        );
    }

    #[test]
    fn the_recorded_observation_time_is_the_bound_the_walk_actually_ran_under() {
        // The document's whole purpose: a reader reissues the query with this
        // value and gets the set the figure was computed over. The two
        // directions take different bounds from the same node, so both are
        // checked here, and the test refuses to pass vacuously if the fixture
        // ever makes the two bounds equal.
        // Anchored on wget rather than the file it dropped: wget is active
        // twice (spawned, then writing), so its two bounds differ and the
        // assertions below can tell them apart. The dropped file has a single
        // timestamp and would make this test vacuous.
        let g = aetia_fixtures::wget_drop();
        let t = resolve_selector(&g, "pid:4991").unwrap()[0];
        let backward = default_observation_time(&g, t);
        let forward = default_forward_observation_time(&g, t);
        assert_ne!(
            backward, forward,
            "the anchor node now has a single timestamp, so this test can no \
             longer tell the backward bound from the forward one; anchor it \
             on a node that was active more than once"
        );

        for (kind, want) in [
            (AnchorKind::Why, backward),
            (AnchorKind::Ancestors, backward),
            (AnchorKind::Descendants, forward),
            (AnchorKind::Impact, forward),
        ] {
            let mut l = labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Present)]);
            l.scenarios[0].anchors = vec![Anchor {
                kind,
                selector: "pid:4991".into(),
                host: None,
            }];
            let scores = score(&g, &l);
            let targets = &scores[0].anchors[0].targets;
            assert_eq!(targets.len(), 1, "{kind}: {targets:?}");
            assert_eq!(targets[0].observed_at_ns, want.0, "{kind}");
            assert_eq!(
                targets[0].entity,
                format!("{:032x}", g.node(t).entity().0),
                "{kind}"
            );
        }
    }

    #[test]
    fn every_resolved_target_gets_its_own_record() {
        // One selector, two nodes. The bound is derived per node, so a single
        // record for the anchor would attribute one node's time to the
        // other's walk.
        let g = aetia_fixtures::dual_addressed_endpoint();
        let matched = resolve_selector(&g, "addr:10.0.0.1").unwrap();
        assert_eq!(
            matched.len(),
            2,
            "the fixture no longer shares one address across two nodes"
        );

        let l = with_anchors(
            labels_of(vec![entity("addr:10.0.0.1", Outcome::Present)]),
            &["addr:10.0.0.1"],
        );
        let scores = score(&g, &l);
        let targets = &scores[0].anchors[0].targets;
        assert_eq!(targets.len(), 2, "{targets:?}");
        let got: Vec<&str> = targets.iter().map(|t| t.entity.as_str()).collect();
        for n in matched {
            let want = format!("{:032x}", g.node(n).entity().0);
            assert!(got.contains(&want.as_str()), "{want} missing from {got:?}");
        }
    }

    #[test]
    fn a_scenario_that_published_no_figure_records_no_target() {
        // A target is the provenance of a figure. A scenario that produced no
        // figure must carry none, or a reader would take it for a measurement
        // that had been published. The anchors stay named in every case, so
        // what was asked for is still readable.
        let g = aetia_fixtures::wget_drop();

        // An anchor failure behind an anchor that did resolve: the closure
        // taken for the first one is discarded, so it must leave no trace.
        let failed = score(
            &g,
            &with_anchors(
                labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Present)]),
                &["path:/tmp/vUgefal", "path:/tmp/absent"],
            ),
        );
        assert!(failed[0].failed(), "{:?}", failed[0].outcome);
        for a in &failed[0].anchors {
            assert!(a.targets.is_empty(), "{a:?}");
        }
        assert_eq!(
            failed[0].anchor_line(),
            "why:path:/tmp/vUgefal; why:path:/tmp/absent"
        );

        // Declared outside the dataset's coverage: nothing resolved at all.
        let uncovered = score(
            &g,
            &declared_uncovered(
                with_anchors(
                    labels_of(vec![entity("pid:4721", Outcome::Present)]),
                    &["path:/tmp/absent-day"],
                ),
                GAP,
            ),
        );
        assert!(matches!(
            uncovered[0].outcome,
            ScoreOutcome::NotCovered { .. }
        ));
        assert!(uncovered[0].anchors.iter().all(|a| a.targets.is_empty()));

        // Declaration contradicted: an anchor did resolve, and still no target.
        let contradicted = score(
            &g,
            &declared_uncovered(
                labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Present)]),
                GAP,
            ),
        );
        assert!(matches!(
            contradicted[0].outcome,
            ScoreOutcome::CoverageContradicted { .. }
        ));
        assert!(contradicted[0].anchors.iter().all(|a| a.targets.is_empty()));
    }

    // ---- coverage declarations ---------------------------------------

    const GAP: &str = "zero occurrences of /tmp/absent-day in the published trace";

    #[test]
    fn a_declared_uncovered_scenario_whose_anchors_match_nothing_is_scored_by_nothing() {
        let g = aetia_fixtures::wget_drop();
        let labels = declared_uncovered(
            with_anchors(
                labels_of(vec![entity("pid:4721", Outcome::Present)]),
                &["path:/tmp/absent-day"],
            ),
            GAP,
        );
        let scores = score(&g, &labels);
        assert!(
            !scores[0].failed(),
            "a dataset gap is not an anchor failure"
        );
        assert!(
            matches!(&scores[0].outcome, ScoreOutcome::NotCovered { note } if note == GAP),
            "{:?}",
            scores[0].outcome
        );
    }

    #[test]
    fn a_declared_uncovered_scenario_whose_anchor_resolves_contradicts_its_declaration() {
        // The declaration is an assertion about the dataset, so a dataset that
        // does contain the scenario makes the declaration wrong. Fails if the
        // declaration is treated as an exemption that skips the scenario.
        let g = aetia_fixtures::wget_drop();
        let labels = declared_uncovered(
            labels_of(vec![entity("pid:4721", Outcome::Present)]),
            "claimed absent from this dataset",
        );
        assert!(
            matches!(
                &score(&g, &labels)[0].outcome,
                ScoreOutcome::CoverageContradicted { note, resolved_anchor }
                    if note == "claimed absent from this dataset"
                        && resolved_anchor == "why:path:/tmp/vUgefal"
            ),
            "the resolving anchor must be named with its kind: {:?}",
            score(&g, &labels)[0].outcome
        );
    }

    #[test]
    fn a_declared_uncovered_scenario_with_a_broken_anchor_selector_still_fails_its_anchor() {
        // A declaration excuses a dataset gap and nothing else. Fails if the
        // declaration swallows a selector the resolver could not read.
        let g = aetia_fixtures::wget_drop();
        for (bad, in_message) in [("node:3", "renumber"), ("pid:not-a-number", "malformed")] {
            let labels = declared_uncovered(
                with_anchors(
                    labels_of(vec![entity("pid:4721", Outcome::Present)]),
                    &[bad],
                ),
                GAP,
            );
            let scores = score(&g, &labels);
            assert!(scores[0].failed(), "{bad}: {:?}", scores[0].outcome);
            assert!(
                matches!(&scores[0].outcome, ScoreOutcome::AnchorFailed { error } if error.contains(in_message)),
                "{bad}: {:?}",
                scores[0].outcome
            );
        }
    }

    #[test]
    fn one_resolving_anchor_of_two_contradicts_the_declaration() {
        // Any, not all: the closure is a union over the anchors, so one
        // resolvable anchor means there is a closure to take. Fails if the
        // check requires every anchor to resolve.
        let g = aetia_fixtures::wget_drop();
        let labels = declared_uncovered(
            with_anchors(
                labels_of(vec![entity("pid:4721", Outcome::Present)]),
                &["path:/tmp/absent-day", "path:/tmp/vUgefal"],
            ),
            GAP,
        );
        assert!(
            matches!(
                &score(&g, &labels)[0].outcome,
                ScoreOutcome::CoverageContradicted { resolved_anchor, .. }
                    if resolved_anchor == "why:path:/tmp/vUgefal"
            ),
            "{:?}",
            score(&g, &labels)[0].outcome
        );
    }

    #[test]
    fn entities_in_an_uncovered_scenario_contribute_to_no_aggregate_field() {
        // Labels chosen to move every figure in the aggregate if they were
        // ever folded in: one found, one matching no node, one malformed and
        // one falsely present. The loader would refuse a file whose every
        // scenario is uncovered; this set is built in memory to put the
        // scoring of one such scenario under test on its own.
        let g = aetia_fixtures::wget_drop();
        let labels = declared_uncovered(
            with_anchors(
                labels_of(vec![
                    entity("path:/tmp/vUgefal", Outcome::Present),
                    entity("path:/tmp/ghost", Outcome::Present),
                    entity("pid:not-a-number", Outcome::Present),
                    entity("pid:4721", Outcome::Absent),
                ]),
                &["path:/tmp/absent-day"],
            ),
            GAP,
        );
        let a = crate::report::Aggregate::fold(&score(&g, &labels));
        assert_eq!(
            (a.scenarios, a.scenarios_not_covered, a.scenarios_evaluated),
            (1, 1, 0),
            "the scenario is counted, by id, and never as evaluated"
        );
        assert_eq!(
            (
                a.present_total,
                a.present_resolved,
                a.present_unresolved,
                a.present_found
            ),
            (0, 0, 0, 0)
        );
        assert_eq!(
            (
                a.absent_total,
                a.absent_confirmed,
                a.false_presences,
                a.malformed,
                a.result_size_total
            ),
            (0, 0, 0, 0, 0)
        );
    }

    // ---- anchors in every direction ----------------------------------

    use aetia_graph::GraphBuilder;
    use aetia_model::Fidelity;
    use aetia_model::{EdgeKind, EntityRef, Event, NodeAttrs, NodeKind, Timestamp};

    fn proc_ref(id: u128, pid: u32) -> EntityRef {
        let mut r = EntityRef::new(EntityId(id), NodeKind::Process);
        r.attrs = NodeAttrs {
            pid: Some(pid),
            ..NodeAttrs::default()
        };
        r
    }

    fn file_ref(id: u128, path: &str) -> EntityRef {
        let mut r = EntityRef::new(EntityId(id), NodeKind::File);
        r.attrs = NodeAttrs {
            path: Some(path.to_string()),
            ..NodeAttrs::default()
        };
        r
    }

    fn push(b: &mut GraphBuilder, ts: i64, kind: EdgeKind, src: EntityRef, dst: EntityRef) {
        b.push(Event {
            ts: Timestamp(ts),
            kind,
            src,
            dst,
            source_offset: ts as u64,
        });
    }

    /// pid 100 spawns 101 (t=1000) and 102 (t=2000); 101 writes /tmp/f (3000).
    /// pid 104 writes /tmp/g at 1000 and pid 105 writes it again at 4000.
    ///
    /// `why(/tmp/f)` reaches 101 and 100 but never 102, a sibling branch.
    /// The two observation times are told apart by the second tree: a
    /// forward walk from 100 begins at 1000, not at 2000, and a backward walk
    /// from /tmp/g ends at 4000, not at 1000.
    fn fan() -> Graph {
        let mut b = GraphBuilder::new("test", "fan");
        let r = || proc_ref(1, 100);
        push(&mut b, 1_000, EdgeKind::Spawn, r(), proc_ref(2, 101));
        push(&mut b, 2_000, EdgeKind::Spawn, r(), proc_ref(3, 102));
        push(
            &mut b,
            3_000,
            EdgeKind::Write,
            proc_ref(2, 101),
            file_ref(4, "/tmp/f"),
        );
        push(
            &mut b,
            1_000,
            EdgeKind::Write,
            proc_ref(5, 104),
            file_ref(6, "/tmp/g"),
        );
        push(
            &mut b,
            4_000,
            EdgeKind::Write,
            proc_ref(7, 105),
            file_ref(6, "/tmp/g"),
        );
        b.freeze(Fidelity::unqualified())
    }

    fn anchored(kind: AnchorKind, anchor: &str, entities: Vec<Entity>) -> Labels {
        let mut l = labels_of(entities);
        l.scenarios[0].anchors = vec![Anchor {
            kind,
            selector: anchor.into(),
            host: None,
        }];
        l
    }

    fn found_of(g: &Graph, labels: &Labels) -> (u64, u64) {
        let scores = score(g, labels);
        let c = counts(&scores[0]);
        (c.present_found, c.present_resolved)
    }

    #[test]
    fn a_descendants_anchor_reaches_a_sibling_that_why_cannot() {
        let g = fan();
        let sibling = || vec![entity("pid:102", Outcome::Present)];
        // Backward from /tmp/f: one ancestry chain, which never contains 102.
        let why_labels = anchored(AnchorKind::Why, "path:/tmp/f", sibling());
        assert_eq!(found_of(&g, &why_labels), (0, 1));
        // Forward from the common parent: 102 is a descendant.
        let fwd = anchored(AnchorKind::Descendants, "pid:100", sibling());
        assert_eq!(found_of(&g, &fwd), (1, 1));
    }

    #[test]
    fn every_anchor_kind_uses_the_observation_time_of_its_own_direction() {
        // A wrong time does not error: it yields a closure that is silently
        // too small, which reads as a retrieval failure.
        let g = fan();
        let cases = [
            // Backward: bounded by last activity, so the later write counts.
            (AnchorKind::Why, "path:/tmp/g", "pid:105"),
            (AnchorKind::Ancestors, "path:/tmp/g", "pid:105"),
            // Forward: bounded by first activity, so the earlier spawn counts.
            (AnchorKind::Descendants, "pid:100", "pid:101"),
            (AnchorKind::Impact, "pid:100", "pid:101"),
        ];
        for (kind, anchor, label) in cases {
            let l = anchored(kind, anchor, vec![entity(label, Outcome::Present)]);
            assert_eq!(found_of(&g, &l), (1, 1), "{kind:?} from {anchor}");
        }
    }

    // ---- address selectors -------------------------------------------

    fn endpoint_ref(
        id: u128,
        local: Option<(&str, u16)>,
        remote: Option<(&str, u16)>,
    ) -> EntityRef {
        let mut r = EntityRef::new(EntityId(id), NodeKind::NetworkEndpoint);
        r.attrs = NodeAttrs {
            local_addr: local.map(|(a, _)| a.to_string()),
            local_port: local.map(|(_, p)| p),
            remote_addr: remote.map(|(a, _)| a.to_string()),
            remote_port: remote.map(|(_, p)| p),
            ..NodeAttrs::default()
        };
        r
    }

    /// Four endpoints, ids 0x21..=0x24:
    /// 21 remote 10.0.0.1:80, 22 remote 10.0.0.1:443, 23 local 10.0.0.2:22,
    /// 24 local 10.0.0.1:1000 with remote 10.0.0.9:80.
    fn addresses() -> Graph {
        let mut b = GraphBuilder::new("test", "addresses");
        let sink = || proc_ref(0x30, 7);
        let ends = [
            endpoint_ref(0x21, None, Some(("10.0.0.1", 80))),
            endpoint_ref(0x22, None, Some(("10.0.0.1", 443))),
            endpoint_ref(0x23, Some(("10.0.0.2", 22)), None),
            endpoint_ref(0x24, Some(("10.0.0.1", 1000)), Some(("10.0.0.9", 80))),
        ];
        for (i, e) in ends.into_iter().enumerate() {
            push(&mut b, 1_000 + i as i64, EdgeKind::Recv, e, sink());
        }
        b.freeze(Fidelity::unqualified())
    }

    fn entities_of(g: &Graph, selector: &str) -> Vec<u128> {
        let mut v: Vec<u128> = resolve_selector(g, selector)
            .expect("well-formed")
            .into_iter()
            .map(|n| g.node(n).entity().0)
            .collect();
        v.sort_unstable();
        v
    }

    #[test]
    fn addr_without_a_port_matches_a_node_by_local_and_by_remote_address() {
        let g = addresses();
        // 10.0.0.1 is the remote address of 21 and 22 and the LOCAL address of 24.
        assert_eq!(entities_of(&g, "addr:10.0.0.1"), vec![0x21, 0x22, 0x24]);
        // 10.0.0.2 only as a local address, 10.0.0.9 only as a remote one.
        assert_eq!(entities_of(&g, "addr:10.0.0.2"), vec![0x23]);
        assert_eq!(entities_of(&g, "addr:10.0.0.9"), vec![0x24]);
        // Well-formed, matching nothing: empty, not an error.
        assert_eq!(entities_of(&g, "addr:10.9.9.9"), Vec::<u128>::new());
    }

    #[test]
    fn addr_with_a_port_does_not_match_the_same_ip_at_another_port() {
        let g = addresses();
        // 21 only: not 22 (same IP, port 443), and not 24, whose 10.0.0.1 is
        // its LOCAL address with port 1000; port 80 belongs to its remote side.
        assert_eq!(entities_of(&g, "addr:10.0.0.1:80"), vec![0x21]);
        assert_eq!(entities_of(&g, "addr:10.0.0.1:443"), vec![0x22]);
        assert_eq!(entities_of(&g, "addr:10.0.0.1:1000"), vec![0x24]);
        assert_eq!(entities_of(&g, "addr:10.0.0.9:80"), vec![0x24]);
        assert_eq!(entities_of(&g, "addr:10.0.0.2:80"), Vec::<u128>::new());
    }

    #[test]
    fn a_malformed_addr_selector_is_malformed_not_unmatched() {
        let g = addresses();
        for bad in [
            "addr:",
            "addr:not-an-ip",
            "addr:10.0.0.1:http",
            "addr:10.0.0.1:99999",
            "addr:10.0.0.1:",
        ] {
            assert!(
                matches!(
                    resolve_selector(&g, bad),
                    Err(SelectorError::Malformed { .. })
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn addr_selectors_can_name_ipv6_with_brackets() {
        assert_eq!(parse_addr("::1"), Some(("::1".into(), None)));
        assert_eq!(parse_addr("[::1]"), Some(("::1".into(), None)));
        assert_eq!(parse_addr("[::1]:80"), Some(("::1".into(), Some(80))));
        assert_eq!(parse_addr("[::1]80"), None);
        assert_eq!(parse_addr("1.2.3.4:80"), Some(("1.2.3.4".into(), Some(80))));
    }

    #[test]
    fn the_address_map_is_built_once_for_a_run_with_several_addr_selectors() {
        let g = addresses();
        let mut labels = anchored(
            AnchorKind::Why,
            "addr:10.0.0.1:80",
            vec![
                entity("addr:10.0.0.1", Outcome::Present),
                entity("addr:10.0.0.2", Outcome::Present),
                entity("addr:10.0.0.9:80", Outcome::Present),
                entity("addr:10.9.9.9", Outcome::Absent),
            ],
        );
        // A second scenario in the same run, with its own addr selectors.
        let mut second = labels.scenarios[0].clone();
        second.id = "t".into();
        second.anchors[0].selector = "addr:10.0.0.9".into();
        labels.scenarios.push(second);

        let resolver = Resolver::new(&g);
        assert_eq!(
            resolver.addr_builds(),
            0,
            "nothing scanned before it is needed"
        );
        let scores = score_with(&resolver, &labels);
        // 2 anchors + 8 entity selectors, and one scan between them.
        assert_eq!(resolver.addr_builds(), 1);
        // And the shared map still answers correctly in both scenarios.
        for s in &scores {
            let c = counts(s);
            assert_eq!(c.present_resolved, 3, "{}", s.id);
            assert_eq!(c.absent_confirmed, 1, "{}", s.id);
        }
    }

    #[test]
    fn a_run_with_no_addr_selector_never_scans_for_addresses() {
        let g = fan();
        let resolver = Resolver::new(&g);
        let l = anchored(
            AnchorKind::Why,
            "path:/tmp/f",
            vec![entity("pid:101", Outcome::Present)],
        );
        let _ = score_with(&resolver, &l);
        assert_eq!(resolver.addr_builds(), 0);
    }

    /// The two-host fixture, walked forward from `/etc/passwd`.
    fn on_two_hosts(anchor: Option<&str>, entities: Vec<Entity>) -> ScenarioScore {
        let mut l = labels_of(entities);
        l.scenarios[0].anchors = vec![Anchor {
            kind: AnchorKind::Descendants,
            selector: "path:/etc/passwd".into(),
            host: anchor.map(str::to_string),
        }];
        score(&aetia_fixtures::two_hosts(), &l).remove(0)
    }

    fn on(host: &str, selector: &str, outcome: Outcome) -> Entity {
        Entity {
            host: Some(host.into()),
            ..entity(selector, outcome)
        }
    }

    #[test]
    fn an_anchor_on_a_host_starts_from_that_host_alone() {
        let everywhere = on_two_hosts(None, vec![]);
        assert_eq!(everywhere.anchors[0].targets.len(), 2);
        assert_eq!(counts(&everywhere).result_size, 5);
        for name in ["alpha", "ALPHA"] {
            let one = on_two_hosts(Some(name), vec![]);
            assert_eq!(one.anchors[0].targets.len(), 1);
            assert_eq!(counts(&one).result_size, 3);
            assert_eq!(
                one.anchor_line(),
                format!("descendants:path:/etc/passwd on {name}")
            );
        }
    }

    #[test]
    fn a_label_on_a_host_is_met_by_that_host_alone() {
        let (passwd, copy) = ("path:/etc/passwd", "path:/tmp/alpha-only");
        let s = on_two_hosts(
            Some("alpha"),
            vec![
                on("Alpha", passwd, Outcome::Present),
                on("beta", passwd, Outcome::Present),
                on("beta", "pid:7", Outcome::Present),
                on("alpha", copy, Outcome::Absent),
                on("beta", copy, Outcome::Absent),
            ],
        );
        let c = counts(&s);
        assert_eq!((c.present_total, c.present_resolved), (3, 2));
        assert_eq!((c.present_found, c.absent_confirmed), (1, 1));
        assert_eq!(shown(&c.misses), ["path:/etc/passwd on beta"]);
        assert_eq!(shown(&c.present_unresolved_selectors), ["pid:7 on beta"]);
        assert_eq!(shown(&c.false_presences), ["path:/tmp/alpha-only on alpha"]);
    }

    /// A misspelt host matches nothing, which would confirm any absence.
    #[test]
    fn a_host_the_snapshot_lacks_leaves_the_scenario_unscored() {
        let passwd = "path:/etc/passwd";
        let refused = [
            on_two_hosts(Some("alhpa"), vec![]),
            on_two_hosts(None, vec![on("alhpa", passwd, Outcome::Present)]),
            on_two_hosts(None, vec![on("alhpa", passwd, Outcome::Absent)]),
        ];
        for s in &refused {
            let ScoreOutcome::AnchorFailed { error } = &s.outcome else {
                panic!("scored: {s:?}");
            };
            assert!(error.contains("\"alhpa\""), "{error}");
            assert!(error.contains("alpha, beta"), "{error}");
        }

        // Declared uncovered, it would confirm the declaration.
        let mut l = declared_uncovered(labels_of(vec![]), "a note");
        l.scenarios[0].anchors[0].host = Some("alhpa".into());
        let s = score(&aetia_fixtures::two_hosts(), &l).remove(0);
        assert!(s.failed(), "{s:?}");

        // And a snapshot that names no host has none of them.
        l.scenarios[0].coverage = Coverage::Expected;
        let s = score(&aetia_fixtures::wget_drop(), &l).remove(0);
        let ScoreOutcome::AnchorFailed { error } = &s.outcome else {
            panic!("scored: {s:?}");
        };
        assert!(error.contains("names no host"), "{error}");
    }

    /// Selectors with their hosts, as the text output prints them.
    fn shown(list: &[LabelRef]) -> Vec<String> {
        list.iter().map(LabelRef::to_string).collect()
    }
}
