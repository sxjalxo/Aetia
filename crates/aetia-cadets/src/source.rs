use std::collections::HashSet;
use std::path::{Path, PathBuf};

use aetia_model::{
    Attribution, EdgeKind, EntityId, EntityRef, Event, Fidelity, FidelityError, NodeAttrs,
    NodeKind, Severed, Source, SourceError, Timestamp,
};
use apache_avro::types::Value;

use crate::events::{call_names, edge_for, message_number, new_name, property, takes_data};
use crate::index::{host_of, IndexCounts, KindIndex};
use crate::reader::{CdmVersion, RecordStream};
use crate::value::{
    as_enum, as_i64, as_str, as_uuid, attr, branch_disagreement, field, variant, Acct,
};

pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Reads DARPA TC CDM Avro and emits canonical events.
///
/// Two passes: `open` indexes every entity's kind, and `events` re-reads the
/// file emitting one canonical event per mappable CDM event. The second read
/// is what buys bounded memory — a CDM event names its endpoints by bare UUID,
/// so without the index the adapter would have to buffer every unresolved
/// event on a stream that can run to tens of gigabytes.
pub struct CadetsSource {
    paths: Vec<PathBuf>,
    schema: Option<PathBuf>,
    index: KindIndex,
    /// The release every input read shares, which is what `name` reports.
    version: CdmVersion,
}

impl CadetsSource {
    pub fn open(paths: &[PathBuf], schema: Option<&Path>) -> Result<CadetsSource, SourceError> {
        CadetsSource::open_limited(paths, schema, None)
    }

    /// Like `open`, but both passes read only the first `limit` source records
    /// of the whole logical trace (malformed ones counted). An event in that
    /// prefix whose entity is defined later does not resolve, and is reported
    /// as "never defined". Several paths are read as one stream, in order.
    pub fn open_limited(
        paths: &[PathBuf],
        schema: Option<&Path>,
        limit: Option<u64>,
    ) -> Result<CadetsSource, SourceError> {
        let index = KindIndex::build_limited(paths, schema, limit)?;
        Ok(CadetsSource {
            version: index.release.as_ref().map_or(CdmVersion::V18, |(v, _)| *v),
            index,
            paths: paths.to_vec(),
            schema: schema.map(Path::to_path_buf),
        })
    }

    /// Source records read from each input, in the order given. Zero for an
    /// input the read never reached.
    pub fn input_record_counts(&self) -> &[u64] {
        &self.index.input_records
    }

    pub fn index_counts(&self) -> IndexCounts {
        self.index.counts()
    }

    /// `index_counts().unsupported`, broken down by CDM record type name.
    pub fn index_unsupported_reasons(&self) -> &std::collections::HashMap<String, u64> {
        self.index.unsupported_reasons()
    }

    /// Why pass one's `malformed` count is what it is, by cause.
    pub fn index_malformed_reasons(&self) -> &std::collections::HashMap<String, u64> {
        self.index.malformed_reasons()
    }
}

impl Source for CadetsSource {
    type Events<'a>
        = EventIter<'a>
    where
        Self: 'a;

    fn name(&self) -> &'static str {
        self.version.source_name()
    }

    /// One item per CDM `Event` record; entity records produce nothing.
    ///
    /// A decode error ends the stream with a final `Err` and nothing after it
    /// is read. That `Err` looks like a per-event `Malformed`;
    /// `index_counts().truncated` is how a caller tells them apart.
    ///
    /// Pass two reads each file for exactly the records pass one counted in
    /// it. If it gets fewer, the file changed or could not be read, and the
    /// final `Err` is an `Io`: the entities are those of the whole file, and
    /// some of its events are missing.
    fn events(&mut self) -> Self::Events<'_> {
        EventIter {
            index: &self.index,
            version: self.version,
            paths: &self.paths,
            schema: self.schema.as_deref(),
            next_file: 0,
            base: 0,
            stream: None,
            left: 0,
            sent: HashSet::new(),
        }
    }

    fn severed(&self) -> impl Iterator<Item = (Attribution, &'static str)> {
        let reason = "a unix socket whose other side the log does not name";
        self.index.cut_off().map(move |side| (side, reason))
    }

    fn fidelity(&self) -> Result<Fidelity, FidelityError> {
        // Both zeros are established, not unexamined. An undecodable UUID
        // rejects the entity and is counted `unsupported`, so no identity is
        // issued and nothing is keyed weakly; and this adapter makes no
        // fallback assumption of the kind `assumed_records` counts. Neither
        // is accumulated, so neither can overflow; the dropped values are,
        // and `AttrLoss::total` hands its overflow flag on for
        // `checked_from` to refuse.
        Fidelity::checked_from(self.index_counts().attrs_lost.total(), 0, 0)
    }
}

/// An entity with more text than this gives it to its first event only.
///
/// An event carries both its entities whole, and the graph keeps the first
/// value it is given, so repeating them is only a cost. With a command line of
/// megabytes, copied for every event of its process, it is the cost of the file
/// squared: 5 MB took six seconds, and 50 MB would have taken ten minutes.
const LONG_TEXT: usize = 4096;

pub struct EventIter<'a> {
    index: &'a KindIndex,
    /// Every input's release, which pass one held them all to.
    version: CdmVersion,
    paths: &'a [PathBuf],
    schema: Option<&'a Path>,
    next_file: usize,
    /// Records in the files already finished, so ordinals run on across a
    /// file boundary.
    base: u64,
    stream: Option<RecordStream>,
    /// Records pass one read from this file that are still to come.
    left: u64,
    /// Entities with long text that an event has already carried.
    sent: HashSet<EntityId>,
}

impl EventIter<'_> {
    /// Reads what identity a principal change moved a process to, if it is one
    /// this adapter can place.
    ///
    /// CDM reports the call in `name` and the new id as a string property,
    /// which is the whole of what the record says: its `predicateObject` is the
    /// process itself, so the identity has no object of its own and no
    /// `Principal` record names it.
    ///
    /// **The effective id is the one taken**, which is the rule the auditd
    /// adapter states for the same calls: `setuid` has one argument and
    /// `setreuid`/`setresuid` keep the effective id in the second, because the
    /// real id does not govern privilege and reading it would name the wrong
    /// identity on exactly the calls that drop privilege asymmetrically. So
    /// `aue_setresuid` is read from `arg_euid` and `aue_setresgid` from
    /// `arg_egid`, and the real and saved ids beside them are left.
    ///
    /// A call that failed is no transition, as a failed syscall is for auditd,
    /// and an id of `-1` is one the call deliberately left alone. Both stay
    /// unmapped, so they keep being counted where they always were.
    fn identity_change(
        ty: &str,
        record: &Value,
        object_kind: NodeKind,
    ) -> Option<(u128, NodeKind, NodeAttrs)> {
        if ty != "EVENT_CHANGE_PRINCIPAL" || object_kind != NodeKind::Process {
            return None;
        }
        let counted = "a present non-string property is already counted in pass one";
        let prop = |name: &str| property(record, name, Acct::Exempt(counted));
        // Succeeded, and said so: a record with no return value says nothing
        // about whether the identity moved.
        if prop("return_value") != Some("0") {
            return None;
        }
        let (field, group) = call_names(record).find_map(|call| match call {
            "aue_setuid" => Some(("arg_uid", false)),
            "aue_seteuid" => Some(("arg_euid", false)),
            "aue_setreuid" | "aue_setresuid" => Some(("arg_euid", false)),
            "aue_setgid" => Some(("arg_gid", true)),
            "aue_setegid" => Some(("arg_egid", true)),
            "aue_setregid" | "aue_setresgid" => Some(("arg_egid", true)),
            _ => None,
        })?;
        let id: u32 = prop(field)?.parse().ok()?;
        if id == u32::MAX {
            return None;
        }
        let mut attrs = NodeAttrs::default();
        Some(match group {
            true => {
                attrs.gid = Some(id);
                (crate::index::principal_group(id), NodeKind::Group, attrs)
            }
            false => {
                attrs.uid = Some(id);
                (crate::index::principal_user(id), NodeKind::User, attrs)
            }
        })
    }

    /// The entity as an event carries it: see `LONG_TEXT`. Only for an event
    /// that will be yielded, since the graph has to be given the text once.
    fn mention(&mut self, e: &EntityRef) -> EntityRef {
        if e.attrs.text_len() > LONG_TEXT && !self.sent.insert(e.id) {
            return EntityRef::new(e.id, e.kind);
        }
        e.clone()
    }

    /// Puts a read error's offset in trace coordinates, the same as every
    /// ordinal this iterator reports. `RecordStream` numbers records within
    /// one file, and its message names that local ordinal too, so both are
    /// rewritten or the text would contradict the number.
    fn rebase(&self, e: SourceError) -> SourceError {
        match e {
            SourceError::Malformed { offset, reason } if self.base > 0 => SourceError::Malformed {
                offset: self.base + offset,
                reason: reason.replace(
                    &format!("records after ordinal {offset} were not read"),
                    &format!("records after ordinal {} were not read", self.base + offset),
                ),
            },
            // A raw stream can end pass one on a read error, which its counts
            // say, as they do of a decode error.
            SourceError::Io(reason) => SourceError::Malformed {
                offset: self.base + self.records(self.next_file - 1) - 1,
                reason,
            },
            other => other,
        }
    }

    /// Ends the read, because the open file gave `read` records and pass one
    /// had more from it.
    fn short(&mut self, read: u64, why: &str) -> SourceError {
        let file = self.next_file - 1;
        self.next_file = self.paths.len();
        self.stream = None;
        SourceError::Io(format!(
            "{}: the build reads this input twice, and got {} records the first time and {read} the second: {why}",
            self.paths[file].display(),
            self.records(file),
        ))
    }

    /// The records pass one read from an input.
    fn records(&self, file: usize) -> u64 {
        self.index.input_records.get(file).copied().unwrap_or(0)
    }

    /// Whether the record just read is the last that pass one counted.
    fn at_the_end(&self) -> bool {
        self.left == 0 && (self.next_file..self.paths.len()).all(|f| self.records(f) == 0)
    }

    /// Opens the next input that pass one read any records from. Each file is
    /// taken for exactly the records pass one counted in it, which is what
    /// keeps a `limit` over the whole trace, not per file. Returns false when
    /// the inputs are exhausted.
    fn advance(&mut self) -> Result<bool, SourceError> {
        while let Some(path) = self.paths.get(self.next_file) {
            let count = self.records(self.next_file);
            self.next_file += 1;
            if count == 0 {
                continue;
            }
            match RecordStream::open(path, self.schema) {
                Ok(stream) => {
                    self.stream = Some(stream);
                    self.left = count;
                    return Ok(true);
                }
                Err(e) => return Err(self.short(0, &e.to_string())),
            }
        }
        Ok(false)
    }
}

impl Iterator for EventIter<'_> {
    type Item = Result<Event, SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let Some(stream) = self.stream.as_mut() else {
                match self.advance() {
                    Ok(true) => continue,
                    Ok(false) => return None,
                    Err(e) => return Some(Err(e)),
                }
            };
            let count = self.index.input_records[self.next_file - 1];
            if self.left == 0 {
                // This file is done; the next one numbers on from here.
                self.base += count;
                self.stream = None;
                continue;
            }
            self.left -= 1;
            let read = count - self.left - 1;
            let (ordinal, value) = match stream.next() {
                Some(Ok(pair)) => pair,
                // The error that ended pass one, at the last record it counted.
                Some(Err(e)) if self.index.counts().truncated && self.at_the_end() => {
                    return Some(Err(self.rebase(e)))
                }
                Some(Err(e)) => {
                    let why = match &e {
                        SourceError::Malformed { reason, .. } => reason
                            .split("; reading stops here")
                            .next()
                            .unwrap_or(reason),
                        SourceError::Io(reason) => reason,
                        _ => "it cannot be read",
                    };
                    return Some(Err(self.short(read, why)));
                }
                None => return Some(Err(self.short(read, "it ends there now"))),
            };
            let ordinal = self.base + ordinal;
            if let Some(reason) = branch_disagreement(&value, self.version) {
                return Some(Err(SourceError::Malformed {
                    offset: ordinal,
                    reason,
                }));
            }
            let Some((name, record)) = variant(&value, self.version) else {
                return Some(Err(SourceError::Malformed {
                    offset: ordinal,
                    reason: "datum is not a recognisable union branch".to_string(),
                }));
            };
            // A subject names the principal it runs under, which is an edge
            // and not a fact pass one can keep on a node: the user is an
            // entity of its own. One that names none asserted nothing -- CDM
            // makes the field optional, for a subject whose owner was not
            // known when it was reported -- so it is the entity record pass
            // one read and no dropped edge.
            if name == "Subject" {
                if field(record, "localPrincipal").and_then(as_uuid).is_none() {
                    continue;
                }
                return Some(self.runs_as(ordinal, host_of(&value, self.version), record));
            }
            // The other entity records were consumed by pass one.
            if name != "Event" {
                continue;
            }
            return Some(self.map_event(ordinal, host_of(&value, self.version), record));
        }
    }
}

/// Which way an edge of this event type would have run, as
/// `(subject_side, object_side)`. Derived from the event type alone, because
/// the direction an event implies does not depend on whether this model can
/// represent the edge it would have produced. Covers exactly the types
/// `edge_for` maps; anything else is `Both`.
pub(crate) fn sides(event_type: &str) -> (Severed, Severed) {
    match event_type {
        // Subject acts on object.
        "EVENT_WRITE"
        | "EVENT_TRUNCATE"
        | "EVENT_SENDTO"
        | "EVENT_SENDMSG"
        | "EVENT_CONNECT"
        | "EVENT_CREATE_OBJECT"
        | "EVENT_UNLINK"
        | "EVENT_RENAME"
        | "EVENT_FORK"
        | "EVENT_CLONE" => (Severed::Outbound, Severed::Inbound),
        // Object acts on subject.
        "EVENT_READ"
        | "EVENT_RECVFROM"
        | "EVENT_RECVMSG"
        | "EVENT_ACCEPT"
        | "EVENT_EXECUTE"
        | "EVENT_MMAP"
        | "EVENT_LOADLIBRARY"
        | "EVENT_CHANGE_PRINCIPAL" => (Severed::Inbound, Severed::Outbound),
        _ => (Severed::Both, Severed::Both),
    }
}

/// Event types this adapter models as a real flow and gives NO direction.
///
/// `splice`, `vmsplice` and `tee` move data between two descriptors. CDM names
/// the second one in `predicateObject2`, which is not read for them, so
/// which of the two `predicateObject` is -- the source or the sink -- is not
/// something the adapter knows. A direction picked here would put an edge the
/// wrong way round on half the records, and the direction of an edge is what
/// keeps a query from manufacturing a dependency.
///
/// So the flow is acknowledged without one: both endpoints are marked severed
/// BOTH ways. That over-attributes, which can make an answer look less complete
/// than it is and can never make one falsely complete. The alternative, which
/// this replaced, was to attribute nothing and let an answer claim to be whole
/// with a data transfer missing from it.
///
/// This cannot be said through `sides`, whose `(Both, Both)` is the sentinel
/// for "not a modelled flow", so `modelled_sides` answers it before consulting
/// `sides`. Keeping them out of `sides` also keeps
/// `sides_agrees_with_edge_for_on_every_mapped_event_type` true: `sides` covers
/// exactly the mapped types, and none of these three is mapped.
///
/// All three are CDM20-only event types, so no CDM18-sourced figure moves.
pub(crate) const UNDIRECTED_FLOWS: [&str; 3] = ["EVENT_SPLICE", "EVENT_VMSPLICE", "EVENT_TEE"];

/// `sides`, or `None` when this adapter does not model the event type as
/// influence at all.
///
/// `sides` returns a directional pair for exactly the types `edge_for` maps —
/// pinned by `sides_agrees_with_edge_for_on_every_mapped_event_type` — so
/// `(Both, Both)` is equivalent to "not a modelled flow": a bookkeeping event
/// such as `EVENT_OPEN`, `EVENT_CLOSE` or `EVENT_LSEEK`, which describes access
/// rather than influence. Dropping one loses no causal edge, so there is
/// nothing to attribute, whatever the reason for the drop. Attributing it
/// anyway would mark both endpoints severed on both sides, and on a real trace
/// those events touch nearly every process and file: every terminal would
/// become a severed frontier and `complete` would be false everywhere.
///
/// A flow whose direction the adapter cannot know is still a flow, and
/// `UNDIRECTED_FLOWS` holds the three. They are answered before `sides`,
/// because the value they need there is the one `sides` reserves for the
/// opposite meaning.
fn modelled_sides(event_type: &str) -> Option<(Severed, Severed)> {
    if UNDIRECTED_FLOWS.contains(&event_type) {
        return Some((Severed::Both, Severed::Both));
    }
    match sides(event_type) {
        (Severed::Both, Severed::Both) => None,
        directional => Some(directional),
    }
}

/// The attribution list for a dropped event between two known entities, empty
/// for an event type this adapter does not model as influence.
fn attribution_for(event_type: &str, subject: EntityId, object: EntityId) -> Vec<Attribution> {
    let Some((s, o)) = modelled_sides(event_type) else {
        return Vec::new();
    };
    vec![
        Attribution {
            entity: subject,
            severed: s,
        },
        Attribution {
            entity: object,
            severed: o,
        },
    ]
}

/// The attribution list for an event no edge kind can represent.
///
/// `edge_for` declining is not by itself a reason to attribute or to stay
/// silent: it covers two opposite cases, and only the object's kind tells them
/// apart.
///
/// - **Carried elsewhere.** The event is real, but its causal content is
///   already in the graph through another edge, so nothing is lost and nothing
///   is attributed. `EVENT_CREATE_OBJECT` on a `Pipe` read from CDM18 is this
///   and is the only member today: `docs/design.md` declines to model
///   `PipeCreate` precisely because the fork edge carries the link between
///   processes sharing a pipe.
/// - **Lost.** The event is a real flow this model cannot hold, so both ends
///   are marked and the answer stops claiming to be whole. Every other
///   *influence* event `edge_for` declines is this.
///
/// A third case needs no arm here: a non-influence event such as `EVENT_OPEN`,
/// `EVENT_CLOSE` or `EVENT_LSEEK` is also declined by `edge_for`, and
/// `attribution_for` already returns empty for it because `sides` classifies it
/// as bookkeeping. So an empty return does NOT imply the pair is the documented
/// exclusion — it means either that or a non-influence type.
///
/// Deliberately NOT derived from `edge_for`: both cases have no edge, so a
/// derivation would silence the second along with the first.
///
/// `inherited` is part of the discriminator. The fork-edge argument accounts for
/// a channel the processes inherited, never for one they reach by name. CDM18's
/// only pipe-like object is `UnnamedPipeObject`, which is not reachable by name,
/// so there every `Pipe` is inherited. CDM20's `IpcObject` maps six subtypes
/// onto `Pipe`, three of them named; the index keeps which of them are an
/// unnamed pipe or a socket pair, and any other falls through and attributes
/// both ends. That is over-attribution, which errs in this project's safe
/// direction, so this exclusion cannot be the reason an answer is falsely
/// complete. `EVENT_SPLICE`, `EVENT_VMSPLICE` and `EVENT_TEE` once undercut
/// that as a claim about the adapter, since they lose real causality and marked
/// nothing; they are now `UNDIRECTED_FLOWS` and mark both ends both ways, so
/// this exclusion is again the only combination in the adapter that may
/// attribute nothing. `docs/limitations.md` records what the three still do not
/// carry, and `map_event` gives the fuller account.
fn attribution_for_unrepresentable(
    inherited: bool,
    event_type: &str,
    object_kind: NodeKind,
    subject: EntityId,
    object: EntityId,
) -> Vec<Attribution> {
    match (inherited, event_type, object_kind) {
        // The fork edge already carries the link between processes sharing a
        // pipe, which is why there is no PipeCreate. Nothing was lost.
        (true, "EVENT_CREATE_OBJECT", NodeKind::Pipe) => Vec::new(),
        _ => attribution_for(event_type, subject, object),
    }
}

impl EventIter<'_> {
    /// Why an event could not be mapped, as a tally key. Mirrors the entity-side
    /// taxonomy on `unsupported_reason` in `entity.rs`; together the two cover
    /// every reason a build reports, and each is either a GAP (this adapter has
    /// no mapping; expected in v0.1, ignore it) or DAMAGE (the input is not what
    /// CDM says it should be; investigate it):
    /// - `<Type> on <Kind>`: GAP, no edge for that event type against that kind
    ///   of object — bookkeeping events like `EVENT_OPEN`, and pipe *creation*
    ///   (`EVENT_CREATE_OBJECT` on a `Pipe`), since there is no `PipeCreate`
    ///   edge. Pipe reads and writes do map, to `PipeRead` and `PipeWrite`,
    ///   unless they name a CDM20 channel that has two ends and not which one.
    /// - `<Type> from <Kind> to <Kind>`: GAP, the edge exists but neither
    ///   orientation of its endpoints accepts these two kinds.
    /// - `<Type> without a subject` / `without a predicate object`: GAP, the
    ///   event names no endpoint on that side. Both fields are `["null","UUID"]`
    ///   in CDM18, so a null is legal and common; an edge needs two endpoints,
    ///   so there is nothing here for this adapter to map.
    /// - `<Type> whose subject was never defined` / `whose object was never
    ///   defined`: DAMAGE, a dangling UUID — no record in the file defines it.
    ///   A truncated read also produces these, because pass one never reached the
    ///   defining records; `index_counts().truncated` tells the two apart. So
    ///   does an entity whose record was refused as a gap, which is not damage.
    /// - `<Type> with a timestamp of zero or less`: DAMAGE, `timestampNanos` is
    ///   not a time. The graph's time model is what keeps a query from
    ///   manufacturing a dependency, and an edge at or below zero would be
    ///   admissible as an ancestor of everything, invisibly.
    ///
    /// Every drop is counted and reported, but severance is ATTRIBUTED only
    /// for event types this adapter models as influence — the types `edge_for`
    /// maps, which are exactly the types `sides` gives a direction, plus the
    /// `UNDIRECTED_FLOWS` it models as a flow and cannot give one to. A
    /// bookkeeping drop (`EVENT_OPEN`, `EVENT_CLOSE`, `EVENT_LSEEK`) lost no
    /// causal edge, so it appears in the drop breakdown and marks no node, at
    /// every site above. A modelled flow whose object kind this model cannot
    /// represent — an `EVENT_WRITE` onto a `Process`, say — DOES attribute
    /// both ends: that drop lost a real edge.
    ///
    /// On that unrepresentable path the discriminator is the (inherited, type,
    /// object kind) combination, not the type alone. Exactly one combination
    /// attributes nothing: `EVENT_CREATE_OBJECT` on a `Pipe` that can only be
    /// inherited, because the fork edge already carries the link between the processes
    /// sharing the pipe. It was once left attributed on the ground that
    /// over-attribution errs in the safe direction. That no longer protects
    /// this combination, so the premise is load-bearing: if a created pipe does
    /// lose causality, answers now look complete when they are not. See
    /// `attribution_for_unrepresentable`. The damaged-timestamp site below
    /// never sees this pair: `edge_for` declines it first and returns, so a
    /// created pipe with `ts <= 0` takes the gated path like any other.
    ///
    /// `Pipe` is also what the CDM20 `IpcObject` pipe and socket subtypes map
    /// to. The fork edge accounts only for a channel the processes inherited: an
    /// unnamed pipe, a socket pair, arguably an unnamed socket. It does not
    /// account for one they reach by name: `IPC_OBJECT_PIPE_NAMED`,
    /// `IPC_OBJECT_SOCKET_PATHNAME` or `IPC_OBJECT_SOCKET_ABSTRACT`, which
    /// processes with no fork relationship can open. Excluding those would run
    /// in the unsafe direction — an answer reported complete with the
    /// creation's causality missing — so the exclusion takes the first two
    /// subtypes alone. Every CDM18 pipe is an `UnnamedPipeObject`, which is not
    /// reachable by name, so there the creator can only be a process that shares
    /// the pipe by inheritance or by receiving its descriptor over a channel
    /// whose own events attribute.
    ///
    /// A CDM20 event names one END of such a channel. What is written to an end
    /// is read from the other, so each end stands for what can be read from it,
    /// and a write goes to the peer's. Treating the channel as one node instead
    /// would let a process that only ever sent on a socket pair look like the
    /// source of what another process sent the same way.
    ///
    /// A unix socket recorded as a file is one end of a channel too. What is sent
    /// on it goes to the socket that received the message, or to the other of its
    /// pair, and to an end `KindIndex` made up when no record says where.
    /// The user a process runs as, from the subject's own record.
    ///
    /// Every `Subject` in E3 and E5 names a `localPrincipal`, and nothing read
    /// it: a process that never changed identity had no `RunsAs` edge at all,
    /// so the one question asked of a process first -- who was it running as
    /// -- had no answer unless it had changed identity mid-life. The principal
    /// is a record of its own, carrying the uid and often the name; the edge
    /// is made to the identity that uid IS, the node a privilege change makes,
    /// so a process that started as one user and became another has both edges
    /// to the two nodes and not to three.
    fn runs_as(
        &mut self,
        ordinal: u64,
        host: Option<u128>,
        record: &apache_avro::types::Value,
    ) -> Result<Event, SourceError> {
        let unsupported =
            |what: String, touched: Vec<Attribution>| SourceError::UnsupportedRecord {
                kind: what,
                touched,
            };
        let process = field(record, "uuid")
            .and_then(as_uuid)
            .map(EntityId)
            .ok_or_else(|| SourceError::Malformed {
                offset: ordinal,
                reason: "subject has no readable uuid".to_string(),
            })?;
        let index = self.index;
        let process = index
            .entity(host, process)
            .ok_or_else(|| unsupported("a subject that is not an entity".into(), Vec::new()))?;
        // The process is the end that loses the edge, whichever way it fails.
        let lost = || {
            vec![Attribution {
                entity: process.id,
                severed: Severed::Inbound,
            }]
        };
        // Checked by the caller, which skips a subject that names none.
        let Some(principal) = field(record, "localPrincipal")
            .and_then(as_uuid)
            .map(EntityId)
        else {
            return Err(unsupported("a subject naming no principal".into(), lost()));
        };
        let Some(known) = index.entity(host, principal) else {
            return Err(unsupported(
                "a subject whose principal was never defined".into(),
                lost(),
            ));
        };
        let Some(uid) = known.attrs.uid else {
            return Err(unsupported(
                "a subject whose principal has no uid".into(),
                lost(),
            ));
        };
        let ts = Timestamp(
            field(record, "startTimestampNanos")
                .and_then(as_i64)
                .ok_or_else(|| unsupported("a subject with no start time".into(), lost()))?,
        );
        // The same reading as an event's: a time at or before the epoch is not
        // one, and an edge carrying it would precede every real edge.
        if ts.0 <= 0 {
            return Err(unsupported(
                "a subject whose start time is zero or less".into(),
                lost(),
            ));
        }
        let user = EntityRef {
            id: index.scoped(host, crate::index::principal_user(uid)),
            kind: NodeKind::User,
            attrs: NodeAttrs {
                uid: Some(uid),
                username: known.attrs.username.clone(),
                host: known.attrs.host.clone(),
                ..NodeAttrs::default()
            },
        };
        let dst = self.mention(process);
        Ok(Event {
            ts,
            kind: EdgeKind::RunsAs,
            src: user,
            dst,
            source_offset: ordinal,
        })
    }

    fn map_event(
        &mut self,
        ordinal: u64,
        host: Option<u128>,
        record: &apache_avro::types::Value,
    ) -> Result<Event, SourceError> {
        let unsupported =
            |what: String, touched: Vec<Attribution>| SourceError::UnsupportedRecord {
                kind: what,
                touched,
            };

        let ty = field(record, "type")
            .and_then(as_enum)
            .ok_or_else(|| SourceError::Malformed {
                offset: ordinal,
                reason: "event has no readable type".to_string(),
            })?;

        let subject_id = field(record, "subject").and_then(as_uuid).map(EntityId);
        let object_id = field(record, "predicateObject")
            .and_then(as_uuid)
            .map(EntityId);
        let Some(subject_id) = subject_id else {
            // Only the object is known.
            let touched = object_id
                .zip(modelled_sides(ty))
                .map(|(entity, (_, o))| vec![Attribution { entity, severed: o }])
                .unwrap_or_default();
            return Err(unsupported(format!("{ty} without a subject"), touched));
        };
        let Some(object_id) = object_id else {
            let touched = modelled_sides(ty)
                .map(|(s, _)| {
                    vec![Attribution {
                        entity: subject_id,
                        severed: s,
                    }]
                })
                .unwrap_or_default();
            return Err(unsupported(
                format!("{ty} without a predicate object"),
                touched,
            ));
        };
        let index = self.index;
        // As the graph knows them, so that a drop lands on the node of the host
        // it happened on. One with no definition there keeps the UUID it has.
        let subject = index.entity(host, subject_id);
        let mut object = index.entity(host, object_id);
        let peer = index.peer(host, object_id);
        // What goes in at one end of a channel comes out at the other, so a
        // write is an edge into the end its readers name.
        let received_by = message_number(ty, record).and_then(|n| index.receiver(host, n));
        if sides(ty).1 == Severed::Inbound {
            // The call that made a pair is about the socket it names.
            let made = ty == "EVENT_CREATE_OBJECT" && index.is_paired(host, object_id);
            object = received_by.or(peer.filter(|_| !made)).or(object);
        } else if takes_data(ty) && received_by.is_none() {
            object = index.unknown_sender(host, object_id).or(object);
        }
        let subject_id = subject.map_or(subject_id, |e| e.id);
        let object_ref = object.map_or(object_id, |e| e.id);
        let attributed = || attribution_for(ty, subject_id, object_ref);

        let subject = subject.ok_or_else(|| {
            unsupported(
                format!("{ty} whose subject was never defined"),
                attributed(),
            )
        })?;
        let object = object.ok_or_else(|| {
            unsupported(format!("{ty} whose object was never defined"), attributed())
        })?;

        // A privilege transition names the process on both sides, so the
        // identity it moved to is in the event's properties and nowhere else.
        // Until this read it, E3 dropped 63,531 of them and E5 389,354, each
        // as `EVENT_CHANGE_PRINCIPAL on Process`: the one class of event an
        // analyst looks for first, and the only adapter that models it was
        // auditd.
        let identity;
        let object = match Self::identity_change(ty, record, object.kind) {
            Some((uuid, kind, attrs)) => {
                identity = EntityRef {
                    id: index.scoped(host, uuid),
                    kind,
                    attrs,
                };
                &identity
            }
            None => object,
        };

        // Both ends of this one are known, and the event names neither.
        let split = index.is_split(host, object_id);
        let kind = edge_for(ty, object.kind)
            .filter(|_| !split)
            .ok_or_else(|| {
                let inherited =
                    self.version == CdmVersion::V18 || index.is_inherited(host, object_id);
                let mut touched = attribution_for_unrepresentable(
                    inherited,
                    ty,
                    object.kind,
                    subject_id,
                    object.id,
                );
                // A flow of unknown direction may have gone either way.
                if let Some(p) = peer.filter(|_| UNDIRECTED_FLOWS.contains(&ty)) {
                    touched.push(Attribution {
                        entity: p.id,
                        severed: Severed::Both,
                    });
                }
                unsupported(format!("{ty} on {:?}", object.kind), touched)
            })?;

        let ts = Timestamp(
            field(record, "timestampNanos")
                .and_then(as_i64)
                .ok_or_else(|| SourceError::Malformed {
                    offset: ordinal,
                    reason: "event has no timestamp".into(),
                })?,
        );
        // Nothing upstream validates this. A zero or negative timestamp is not
        // a time, and the edge it would produce precedes every real event, so
        // it would be admissible as an ancestor of anything: a false dependency
        // manufactured from damaged input. Drop it where it can be counted.
        if ts.0 <= 0 {
            return Err(unsupported(
                format!("{ty} with a timestamp of zero or less"),
                attributed(),
            ));
        }

        // The edge kind already says which end is the subject, so direction
        // needs no second table.
        let (src_kind, dst_kind) = kind.endpoints();
        let subject_is_src = if src_kind == subject.kind && dst_kind == object.kind {
            true
        } else if src_kind == object.kind && dst_kind == subject.kind {
            false
        } else {
            return Err(unsupported(
                format!("{ty} from {:?} to {:?}", subject.kind, object.kind),
                attributed(),
            ));
        };

        let (from, to) = if subject_is_src {
            (subject, object)
        } else {
            (object, subject)
        };
        let mut src = self.mention(from);
        let mut dst = self.mention(to);

        // An event's path is the only route by which a file gets a name: neither
        // release's FileObject carries a path field. Pass one names a file whose
        // only named events are no edges. `Attr::read`
        // consults the accounting only when conversion fails, so this
        // exemption is reached only by a present non-string path, which pass
        // one already counted against `AttrLoss::event_path`. A valid path
        // dropped because the target is not a `File`, or already has one, is
        // a successful read discarded below, outside the gate, and so never
        // reaches the accounting at all.
        let path = attr(record, "predicateObjectPath").read(
            Acct::Exempt("a present non-string path is already counted in pass one, against AttrLoss::event_path"),
            as_str,
        );
        // `<unknown>` occupies the field a path would, and is the producer
        // saying there is none. `UNKNOWN_PATH` holds the measurement that
        // settles it. Filtered after the read, so a present non-string path is
        // still counted in pass one exactly as before.
        let path = path.filter(|p| *p != crate::entity::UNKNOWN_PATH);
        // A process is given the program it starts, and one that starts several
        // keeps the first, with the others counted as conflicts. Pass one names
        // those that no edge of this kind reaches.
        if kind == EdgeKind::Exec {
            if dst.attrs.exe_path.is_none() {
                dst.attrs.exe_path = path.map(str::to_string);
            }
            if dst.attrs.cmdline.is_none() {
                let counted = "a present non-string command line is already counted in pass one, against AttrLoss::cmdline";
                dst.attrs.cmdline =
                    property(record, "cmdLine", Acct::Exempt(counted)).map(str::to_string);
            }
        }
        let mut path = path;
        // A link gives the file another name and keeps the first, so both are
        // current: the graph takes the pair the same way it takes a rename's,
        // which is what `former_path` is for.
        if kind == EdgeKind::Rename || kind == EdgeKind::Link {
            let counted = "a present non-string new name is already counted in pass one, against AttrLoss::event_path";
            if let Some(new) = new_name(record, Acct::Exempt(counted)) {
                dst.attrs.former_path = path.map(Into::into);
                path = Some(new);
            }
        }
        if let Some(p) = path {
            let target = if subject_is_src { &mut dst } else { &mut src };
            // A unix socket's name comes from the same field and is the only
            // name it has. It was a `File` node until format 14.
            let named = matches!(target.kind, NodeKind::File | NodeKind::UnixSocket);
            if named && target.attrs.path.is_none() {
                target.attrs.path = Some(p.to_string());
            }
        }

        Ok(Event {
            ts,
            kind,
            src,
            dst,
            source_offset: ordinal,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A genuine sixteen-branch union in the cdm20 namespace, generated from
    /// the adapter's own tables. The map-of-map fixtures resolve by name, so
    /// only a union shows that both passes look the index up in the table for
    /// the stream's release and cross-check it: index 9 is a `NetFlowObject`
    /// and index 12 an `Event` under CDM20, and neither is under CDM18.
    #[test]
    fn both_passes_name_a_cdm20_union_and_count_a_contradiction_as_damage() {
        use apache_avro::types::Value;

        let branches: Vec<String> = crate::value::DATUM_BRANCHES_V20
            .iter()
            .map(|b| {
                format!(
                    r#"{{"type":"record","name":"{b}","fields":[
                        {{"name":"uuid","type":["null",{{"type":"fixed","name":"UUID_{b}","size":16}}]}},
                        {{"name":"type","type":["null","string"]}}]}}"#
                )
            })
            .collect();
        let symbols: Vec<String> = crate::value::RECORD_TYPES_V20
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect();
        let schema = apache_avro::Schema::parse_str(&format!(
            r#"{{"type":"record","name":"TCCDMDatum","namespace":"{}","fields":[
                {{"name":"datum","type":[{}]}},
                {{"name":"type","type":{{"type":"enum","name":"RecordType","symbols":[{}]}}}}]}}"#,
            crate::CDM20_NAMESPACE,
            branches.join(","),
            symbols.join(",")
        ))
        .expect("union schema");

        let record = |index: u32, declared: u32, ty: Option<&str>| {
            let inner = Value::Record(vec![
                (
                    "uuid".to_string(),
                    Value::Union(1, Box::new(Value::Fixed(16, vec![7; 16]))),
                ),
                (
                    "type".to_string(),
                    match ty {
                        Some(t) => Value::Union(1, Box::new(Value::String(t.to_string()))),
                        None => Value::Union(0, Box::new(Value::Null)),
                    },
                ),
            ]);
            let symbol = crate::value::RECORD_TYPES_V20[declared as usize];
            Value::Record(vec![
                ("datum".to_string(), Value::Union(index, Box::new(inner))),
                (
                    "type".to_string(),
                    Value::Enum(declared, symbol.to_string()),
                ),
            ])
        };

        let dir = std::env::temp_dir().join("aetia-cadets-source");
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("cdm20-union.bin");
        crate::write_ocf(
            &path,
            &[
                record(9, 9, None),
                record(12, 12, Some("EVENT_WRITE")),
                record(9, 12, None),
            ],
            &schema,
        )
        .expect("write");

        let mut source = CadetsSource::open(std::slice::from_ref(&path), None).expect("opens");
        let counts = source.index_counts();
        assert_eq!(counts.records, 3);
        assert_eq!(counts.entities, 1, "index 9 is a NetFlowObject");
        assert_eq!(counts.unsupported, 0);
        assert_eq!(counts.malformed, 1, "the contradiction is damage");
        // The count alone cannot tell this cause from a decode error or an
        // unrecognisable envelope, and pass two names all three.
        assert_eq!(
            source.index_malformed_reasons().values().sum::<u64>(),
            1,
            "pass one must say why, not only how many"
        );
        assert!(
            source
                .index_malformed_reasons()
                .keys()
                .any(|r| r.contains("contradicts union index 9")),
            "got {:?}",
            source.index_malformed_reasons()
        );

        let items: Vec<_> = source.events().collect();
        assert_eq!(items.len(), 2, "got {items:?}");
        assert!(
            matches!(&items[0], Err(SourceError::UnsupportedRecord { kind, .. })
                if kind == "EVENT_WRITE without a subject"),
            "index 12 is an Event: {items:?}"
        );
        assert!(
            matches!(&items[1], Err(SourceError::Malformed { offset: 2, reason })
                if reason.contains("contradicts union index 9")),
            "got {items:?}"
        );
    }

    /// The `attrs_lost` -> `values_dropped` wiring, end to end. A `userId` that
    /// is a non-numeric NAME is an unusable value; `"-1"` is the absence
    /// sentinel and is deliberately not a loss. A record carrying no `uuid` at
    /// all is rejected before its attributes are read, so it adds nothing to
    /// `values_dropped` and, issuing no identity, nothing to
    /// `weakly_keyed_entities`. Absent and undecodable are one case to
    /// `entity_from_record` -- both fail `as_uuid` and reach the same
    /// `with an undecodable uuid` reason -- and absent is the one a record
    /// written against the CDM fixture schema can express.
    #[test]
    fn the_cadets_source_declares_its_own_accounting() {
        use aetia_fixtures::{cdm_uuid, datum};
        use apache_avro::types::Value;

        let schema = apache_avro::Schema::parse_str(
            r#"{"type":"map","values":{"type":"map","values":["null","string","long",
               {"type":"fixed","name":"UUID","size":16}]}}"#,
        )
        .expect("fixture schema");
        let principal = |n: u8, user: &str| {
            datum(
                "Principal",
                vec![
                    ("uuid", cdm_uuid(n)),
                    ("userId", Value::String(user.into())),
                ],
            )
        };
        // Unusable present values: two non-numeric names, plus one local port
        // outside u16. Not losses: the "-1" sentinel and the last record,
        // which carries no `uuid` field at all and is rejected for it.
        let unusable: u64 = 2 + 1;
        let records = [
            principal(1, "daemon"),
            principal(2, "nobody"),
            principal(3, "-1"),
            datum(
                "NetFlowObject",
                vec![
                    ("uuid", cdm_uuid(4)),
                    ("localPort", Value::Long(70_000)),
                    ("remotePort", Value::Long(80)),
                ],
            ),
            datum("Principal", vec![("userId", Value::String("ghost".into()))]),
        ];
        let dir = std::env::temp_dir()
            .join("aetia-cadets-source")
            .join("the_cadets_source_declares_its_own_accounting");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("a.bin");
        crate::write_ocf(&path, &records, &schema).expect("write");

        let s = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
        assert_eq!(
            s.index_counts().unsupported,
            1,
            "the record with no uuid field"
        );
        // The control for that 1: the other four records did map. Without
        // this, a fixture that produced no entities at all would report the
        // same single rejection and read as though the uuid were the cause.
        assert_eq!(
            s.index_counts().entities,
            4,
            "the four records carrying a uuid became entities"
        );
        let f = s.fidelity().expect("in range");
        assert_eq!(f.values_dropped, unusable);
        assert_eq!(f.assumed_records, 0);
        assert_eq!(
            f.weakly_keyed_entities, 0,
            "a rejected entity is never a weak key"
        );
    }

    /// A dropped event names the entities it would have joined, and which side
    /// each one lost. An event type implies a direction even when the model
    /// cannot represent the edge: a write is always subject-to-object, so the
    /// subject lost an outbound edge and the object lost an inbound one.
    #[test]
    fn a_drop_with_a_derivable_direction_attributes_each_end() {
        let touched = attribution_for("EVENT_WRITE", EntityId(1), EntityId(2));
        assert_eq!(
            touched,
            vec![
                Attribution {
                    entity: EntityId(1),
                    severed: Severed::Outbound
                },
                Attribution {
                    entity: EntityId(2),
                    severed: Severed::Inbound
                },
            ]
        );
    }

    /// A read runs object-to-subject, so the sides swap.
    #[test]
    fn a_read_drop_attributes_the_opposite_sides() {
        let touched = attribution_for("EVENT_READ", EntityId(1), EntityId(2));
        assert_eq!(
            touched,
            vec![
                Attribution {
                    entity: EntityId(1),
                    severed: Severed::Inbound
                },
                Attribution {
                    entity: EntityId(2),
                    severed: Severed::Outbound
                },
            ]
        );
    }

    /// An event type this adapter does not model as influence attributes
    /// NOTHING. Its drop is still counted and reported; it just lost no causal
    /// edge, so there is no severance to place. `sides` returning `(Both, Both)`
    /// is what identifies such a type, and the drift test in `events.rs`
    /// guarantees it means "unmapped by `edge_for`".
    #[test]
    fn a_drop_of_an_unmodelled_event_type_attributes_nothing() {
        for ty in ["EVENT_OPEN", "EVENT_CLOSE", "EVENT_LSEEK", "EVENT_OTHER"] {
            assert!(
                attribution_for(ty, EntityId(1), EntityId(2)).is_empty(),
                "{ty}"
            );
            assert_eq!(modelled_sides(ty), None, "{ty}");
        }
    }

    /// A modelled flow attributes both ends unless its causal content is carried
    /// by another edge: `EVENT_WRITE` is influence even where `edge_for` has no
    /// edge for the object kind it landed on, and that drop did lose an edge. The
    /// only carried case is `EVENT_CREATE_OBJECT` on a `Pipe`; see
    /// `attribution_for_unrepresentable`.
    #[test]
    fn a_modelled_event_type_keeps_its_directional_attribution() {
        assert_eq!(
            modelled_sides("EVENT_WRITE"),
            Some((Severed::Outbound, Severed::Inbound))
        );
        assert_eq!(
            attribution_for("EVENT_WRITE", EntityId(1), EntityId(2)).len(),
            2
        );
    }

    /// The end-to-end pin for a non-string `predicateObjectPath`. The field is
    /// read on BOTH passes -- counted in pass one, read for use in pass two --
    /// and this drains `events()` through the public `Source` API to show the
    /// two agree: the path is counted once, and pass two's exempt read of the
    /// same value adds nothing to it. The permissive schema stands in for
    /// `build --schema`, the only way a non-string path can be admitted.
    #[test]
    fn a_non_string_event_path_is_counted_once_end_to_end() {
        use aetia_fixtures::{cdm_uuid, datum};
        use apache_avro::types::Value;

        let schema = apache_avro::Schema::parse_str(
            r#"{"type":"map","values":{"type":"map","values":["null","string","long",
               {"type":"fixed","name":"UUID","size":16}]}}"#,
        )
        .expect("fixture schema");
        let records = [
            datum(
                "Subject",
                vec![
                    ("uuid", cdm_uuid(1)),
                    ("type", Value::String("SUBJECT_PROCESS".into())),
                    ("cid", Value::Long(1)),
                    ("startTimestampNanos", Value::Long(1)),
                ],
            ),
            datum("FileObject", vec![("uuid", cdm_uuid(2))]),
            datum(
                "Event",
                vec![
                    ("uuid", cdm_uuid(3)),
                    ("type", Value::String("EVENT_WRITE".into())),
                    ("subject", cdm_uuid(1)),
                    ("predicateObject", cdm_uuid(2)),
                    ("timestampNanos", Value::Long(10)),
                    ("predicateObjectPath", Value::Long(7)),
                ],
            ),
        ];
        let dir = std::env::temp_dir()
            .join("aetia-cadets-source")
            .join("a_non_string_event_path_is_counted_once_end_to_end");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("a.bin");
        crate::write_ocf(&path, &records, &schema).expect("write");

        let mut s = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
        let items: Vec<_> = s.events().collect();
        assert_eq!(items.len(), 1, "the one event record");
        assert!(
            items[0].is_ok(),
            "an unusable path does not reject the event: {:?}",
            items[0]
        );
        assert_eq!(
            s.fidelity().expect("in range").values_dropped,
            1,
            "counted once, by pass one, and not again by pass two's read"
        );
    }

    /// The one combination whose causal content is already in the graph.
    /// `PipeCreate` does not exist because the fork edge carries the link
    /// between processes sharing a pipe, so this drop loses nothing and places
    /// no severance.
    #[test]
    fn a_created_inherited_pipe_attributes_nothing() {
        assert!(attribution_for_unrepresentable(
            true,
            "EVENT_CREATE_OBJECT",
            NodeKind::Pipe,
            EntityId(1),
            EntityId(2),
        )
        .is_empty());
    }

    /// The same pair can be a named channel — `IPC_OBJECT_PIPE_NAMED`,
    /// `IPC_OBJECT_SOCKET_PATHNAME` or `IPC_OBJECT_SOCKET_ABSTRACT` — which
    /// unrelated processes reach by name, so the fork-edge argument does not hold
    /// and the exclusion must not fire.
    #[test]
    fn a_created_named_pipe_still_attributes() {
        assert_eq!(
            attribution_for_unrepresentable(
                false,
                "EVENT_CREATE_OBJECT",
                NodeKind::Pipe,
                EntityId(1),
                EntityId(2),
            )
            .len(),
            2
        );
    }

    /// The discriminator is the PAIR, not the type. The same type on a file is a
    /// real `Create` edge, so if it ever reached this function it would still
    /// attribute. Pins that the exclusion did not widen to the whole type.
    #[test]
    fn the_same_type_on_a_file_still_attributes() {
        assert_eq!(
            attribution_for_unrepresentable(
                true,
                "EVENT_CREATE_OBJECT",
                NodeKind::File,
                EntityId(1),
                EntityId(2),
            )
            .len(),
            2
        );
    }

    /// The guard against deriving this from `edge_for`. No edge maps
    /// `("EVENT_MMAP", Pipe)` either, but that drop DOES lose a real flow, so it
    /// must still attribute. An implementation that asked `edge_for` whether to
    /// attribute would return empty here and fail this test.
    #[test]
    fn a_modelled_flow_a_pipe_has_no_edge_for_still_attributes() {
        assert_eq!(
            attribution_for_unrepresentable(
                true,
                "EVENT_MMAP",
                NodeKind::Pipe,
                EntityId(1),
                EntityId(2),
            )
            .len(),
            2
        );
    }

    /// Bookkeeping stays silent through the new path too: `sides` classifies
    /// `EVENT_OPEN` as non-influence, and routing through the pair-aware function
    /// must not start attributing for it.
    #[test]
    fn bookkeeping_still_attributes_nothing_through_the_new_path() {
        for inherited in [true, false] {
            for ty in ["EVENT_OPEN", "EVENT_CLOSE", "EVENT_LSEEK"] {
                assert!(
                    attribution_for_unrepresentable(
                        inherited,
                        ty,
                        NodeKind::Pipe,
                        EntityId(1),
                        EntityId(2)
                    )
                    .is_empty(),
                    "inherited {inherited} {ty}"
                );
            }
        }
    }

    /// The guard against the drift `design.md` warned about, and the reason this
    /// is not a hand-maintained table in the sense it warned about.
    ///
    /// The assertion is an EQUIVALENCE, not a disjunction: a directional pair
    /// returns an empty attribution **if and only if** it is the one documented
    /// exclusion, on a channel that can only be inherited. A weaker "mapped or
    /// attributed" form would be vacuous, since every directional type
    /// attributes by default through the `_` arm, so no new pair could ever
    /// fail it.
    ///
    /// Both answers to "can it only be inherited" are walked and the expectation
    /// differs between them: for one that can, `(EVENT_CREATE_OBJECT, Pipe)` is
    /// empty and nothing else is, and for one a process can reach by name nothing
    /// is.
    ///
    /// This catches all four ways the classifier can rot: widening (another pair
    /// goes empty), an `edge_for` derivation (many pairs go empty at once),
    /// narrowing (the exclusion stops being empty), and losing the condition (a
    /// named channel starts being excluded too).
    ///
    /// The lists it walks are held to the adapter's own. A type mapped in
    /// `EXPECTED` but missing from `DIRECTIONAL` fails here by name. What forces
    /// a new `NodeKind` variant to be dealt with is the exhaustive `match`
    /// below, which stops compiling until that match is revisited; `KINDS` is a
    /// second list and has to be extended by hand in the same place, which is
    /// why the two sit together. One gap remains: a type added to `sides` alone,
    /// with no `edge_for` arm and so no `EXPECTED` row, is not noticed, because
    /// match arms cannot be enumerated. That gap is parked rather than closed,
    /// and the fact that settles it is the direction of its error — such a type
    /// falls through the `_` arm to `attribution_for` and so OVER-attributes,
    /// which can make an answer look less complete than it is but can never
    /// produce a falsely complete one.
    /// A flow with no direction is still a flow. `Severed::Both` is what the
    /// model already documents as "what an adapter reports when it cannot
    /// derive the direction", and these three are the adapter's only users of
    /// it. The one thing they must never do is attribute nothing: that is what
    /// let an answer read as whole with a data transfer missing from it.
    #[test]
    fn an_undirected_flow_marks_both_ends_both_ways_for_every_kind() {
        const KINDS: [NodeKind; 7] = [
            NodeKind::Process,
            NodeKind::File,
            NodeKind::NetworkEndpoint,
            NodeKind::Pipe,
            NodeKind::User,
            NodeKind::Group,
            NodeKind::UnixSocket,
        ];
        for ty in UNDIRECTED_FLOWS {
            assert_eq!(
                sides(ty),
                (Severed::Both, Severed::Both),
                "{ty} must stay out of `sides`, which covers the mapped types alone"
            );
            assert!(
                !crate::events::tests::EXPECTED
                    .iter()
                    .any(|&(t, _, _)| t == ty),
                "{ty} has an edge now, so it is no longer an undirected flow: \
                 give it a direction in `sides` and take it off this list"
            );
            assert_eq!(
                modelled_sides(ty),
                Some((Severed::Both, Severed::Both)),
                "{ty} is a flow and must be modelled as one"
            );
            for inherited in [true, false] {
                for kind in KINDS {
                    assert_eq!(
                        attribution_for_unrepresentable(
                            inherited,
                            ty,
                            kind,
                            EntityId(1),
                            EntityId(2)
                        ),
                        vec![
                            Attribution {
                                entity: EntityId(1),
                                severed: Severed::Both,
                            },
                            Attribution {
                                entity: EntityId(2),
                                severed: Severed::Both,
                            },
                        ],
                        "(inherited {inherited}, {ty}, {kind:?})"
                    );
                }
            }
        }
    }

    #[test]
    fn a_directional_pair_is_empty_exactly_when_it_is_the_documented_exclusion() {
        const DIRECTIONAL: [&str; 18] = [
            "EVENT_RENAME",
            "EVENT_WRITE",
            "EVENT_TRUNCATE",
            "EVENT_SENDTO",
            "EVENT_SENDMSG",
            "EVENT_CONNECT",
            "EVENT_CREATE_OBJECT",
            "EVENT_UNLINK",
            "EVENT_FORK",
            "EVENT_CLONE",
            "EVENT_READ",
            "EVENT_RECVFROM",
            "EVENT_RECVMSG",
            "EVENT_ACCEPT",
            "EVENT_EXECUTE",
            "EVENT_MMAP",
            "EVENT_LOADLIBRARY",
            "EVENT_CHANGE_PRINCIPAL",
        ];
        // No wildcard arm: a new variant stops compiling here. Add it to this
        // match and to `KINDS` together.
        let _listed_below = |kind: NodeKind| match kind {
            NodeKind::Process
            | NodeKind::File
            | NodeKind::NetworkEndpoint
            | NodeKind::Pipe
            | NodeKind::User
            | NodeKind::Group
            | NodeKind::UnixSocket => (),
        };
        const KINDS: [NodeKind; 7] = [
            NodeKind::Process,
            NodeKind::File,
            NodeKind::NetworkEndpoint,
            NodeKind::Pipe,
            NodeKind::User,
            NodeKind::Group,
            NodeKind::UnixSocket,
        ];
        for &(ty, _, _) in crate::events::tests::EXPECTED {
            assert!(
                DIRECTIONAL.contains(&ty),
                "{ty} is mapped by edge_for but missing from DIRECTIONAL"
            );
        }
        for ty in DIRECTIONAL {
            assert!(
                modelled_sides(ty).is_some(),
                "{ty} is listed here as directional but sides() disagrees: the list \
                 and sides() have drifted apart"
            );
            for inherited in [true, false] {
                for kind in KINDS {
                    let empty = attribution_for_unrepresentable(
                        inherited,
                        ty,
                        kind,
                        EntityId(1),
                        EntityId(2),
                    )
                    .is_empty();
                    let is_the_exclusion =
                        inherited && ty == "EVENT_CREATE_OBJECT" && kind == NodeKind::Pipe;
                    assert_eq!(
                        empty, is_the_exclusion,
                        "(inherited {inherited}, {ty}, {kind:?}): attributes nothing = {empty}, but \
                         the only combination that may attribute nothing is (inherited, \
                         EVENT_CREATE_OBJECT, Pipe). Either classify this one \
                         deliberately and update this test with the reason, or report \
                         it: an unanticipated pair is a finding about the model, not a \
                         test to adjust."
                    );
                }
            }
        }
    }
}
