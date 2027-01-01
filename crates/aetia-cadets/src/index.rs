use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aetia_model::{Attribution, EntityId, EntityRef, NodeKind, Severed, SourceError};
use apache_avro::types::Value;

use crate::entity::{entity_from_record, UNKNOWN_PATH};
use crate::events::{
    call_names, edge_for, is_message, message_number, new_name, property, takes_data,
};
use crate::reader::{CdmVersion, RecordStream};
use crate::value::{
    as_enum, as_i64, as_str, as_uuid, attr, branch_disagreement, field, variant, Acct,
};

/// How much a file may put in the graph, as a multiple of its own size.
///
/// A container may be compressed, and a run of one letter or of one record
/// compresses a thousandfold, so 300 KB could fill a gigabyte. A genuine log
/// comes nowhere near: E3 shrinks 7.7 times in large deflated blocks, which is
/// 30 bytes or more for an average record, and what it keeps is a small part
/// of what it holds.
const MAX_GROWTH: u64 = 16;

/// What each record counts for besides its text. An event leaves an edge
/// however little it says, and any record takes time to decode.
const RECORD: usize = 64;

/// The longest a host's name may be. A domain name is at most 253, and every
/// node of the host repeats it in the output.
const LONGEST_NAME: usize = 255;

/// What a `KindIndex::build` pass saw, field by field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexCounts {
    /// Items the stream yielded, including the one that failed to decode.
    /// Counts attempts, not successes: `Event` records count here too.
    pub records: u64,
    /// Distinct entities defined, one per UUID and host.
    pub entities: u64,
    /// Entity-shaped records this adapter does not map, or whose UUID does not
    /// decode. `Event` records are never counted here.
    pub unsupported: u64,
    /// Items that could not be used: a decode error, or a record whose envelope
    /// does not resolve to a datum branch. A decode error also sets `truncated`.
    pub malformed: u64,
    /// True when a decode error ended the read early. `RecordStream` fuses after
    /// an error, so records after it were never seen and the index is partial.
    pub truncated: bool,
    /// Attributes dropped because a PRESENT value could not be used. Not a
    /// record counter: the record itself was read and used (an entity kept its
    /// node, an event went on to pass two), so this is the one loss class that
    /// does not appear in `records`, `unsupported` or `malformed`. The record
    /// can still be in one of those for its own reason: an event whose path
    /// counted here may be rejected in pass two, so this and `malformed` are
    /// not counts of distinct records. See `AttrLoss`.
    pub attrs_lost: crate::entity::AttrLoss,
    /// Records whose UUID the same host had already defined. The first record
    /// for a UUID wins; each later one is dropped and counted here.
    pub duplicates: u64,
    /// The subset of `duplicates` whose kind differs from the stored entity's.
    pub kind_conflicts: u64,
    /// True when a `limit` stopped the read with records still unread. A
    /// bounded index holds only the entities defined in those first records.
    pub cut_short: bool,
    /// Indices of the earlier and the later input whose time spans overlap:
    /// the later one holds an event stamped before the earlier one's last.
    /// `None` when the inputs run in stream order. An input with no timestamped
    /// event has no span and is never flagged. Only the first overlap is kept.
    pub out_of_order: Option<(usize, usize)>,
}

/// The host a record was collected on, where the release says so on every one.
///
/// CDM20 carries it on the envelope. CDM18 carries it on some records and not
/// others, and the one CDM18 trace read so far is of a single host, so there it
/// is not consulted.
pub(crate) fn host_of(envelope: &Value, version: CdmVersion) -> Option<u128> {
    match version {
        CdmVersion::V18 => None,
        CdmVersion::V20 => field(envelope, "hostId").and_then(as_uuid),
    }
}

/// A UUID as one host uses it, for a UUID more than one host defines. Distinct
/// for distinct hosts, because multiplying by an odd number loses nothing.
fn on_host(host: u128, uuid: u128) -> u128 {
    uuid.wrapping_add(host.wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835))
}

/// Names the user an identity change put a process under, when no `Principal`
/// record names it -- and in E3 and E5 none does: the object of an
/// `EVENT_CHANGE_PRINCIPAL` is the process itself, and the new id is a property
/// of the event. Distinct for distinct uids, and from any gid: the two
/// constants are what keeps uid 5 and gid 5 apart, as the auditd adapter's
/// `"user"` and `"group"` hash domains do.
pub(crate) fn principal_user(uid: u32) -> u128 {
    u128::from(uid).wrapping_add(0x3c6e_f372_fe94_f82b_a54f_f53a_5f1d_36f1)
}

/// The same for a unix group.
pub(crate) fn principal_group(gid: u32) -> u128 {
    u128::from(gid).wrapping_add(0x510e_527f_ade6_82d1_9b05_688c_2b3e_6c1f)
}

/// What a host is called when nothing better is known: its UUID, with dashes.
fn uuid_text(uuid: u128) -> Arc<str> {
    let h = format!("{uuid:032x}");
    let parts = [&h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]];
    parts.join("-").into()
}

/// Names the end where what is written to a unix socket comes out, when no record
/// does. Distinct for distinct sockets.
fn far_end(uuid: u128) -> u128 {
    uuid.wrapping_add(0xd1b5_4a32_d192_ed03_8f14_1c2b_7a6e_90f5)
}

/// Names what a unix socket received from no sender the log identifies, when it
/// also received from one that it does.
fn unknown_sender(uuid: u128) -> u128 {
    uuid.wrapping_add(0x6a09_e667_f3bc_c908_b2fb_1366_ea95_7d3f)
}

/// A CDM20 channel object, by what an event naming it can mean.
#[derive(Clone, Copy, Debug)]
struct Channel {
    /// Only a process that inherited it, or was handed its descriptor, can hold
    /// it: an unnamed pipe or a socket pair.
    inherited: bool,
    /// Its two ends are known, so an event on the object itself leaves out
    /// which way the data went.
    split: bool,
}

/// What a process ran, as far as the events so far say.
#[derive(Debug, Default)]
struct Program {
    /// The file it started, or until it starts one the bare name its events give.
    exe: Option<String>,
    cmdline: Option<String>,
    started: bool,
}

/// How often data went through an object that is a unix socket, or that no record
/// had defined yet, with nothing yet to say where it came from or went.
#[derive(Clone, Copy, Debug, Default)]
struct Traffic {
    reads: u64,
    writes: u64,
    /// Whether a message received here has its sender identified.
    linked: bool,
}

/// One side of a message: the process and the socket, by key, and when.
#[derive(Clone, Copy, Debug)]
struct Side {
    process: u128,
    socket: u128,
    ts: i64,
}

/// What the events of one message number say so far.
#[derive(Clone, Copy, Debug, Default)]
struct Message {
    sent: Option<Side>,
    received: Option<Side>,
    /// Another event of the same kind had the number, so neither end is certain.
    reused: bool,
}

/// What every entity in a trace is, built by reading the file once.
///
/// A CDM `Event` names its subject and object by bare UUID, and the same
/// `EventType` means different things depending on what the object turns out
/// to be — so events cannot be mapped until every entity's kind is known.
/// Holding one `EntityRef` per distinct entity is bounded by the number of
/// entities rather than the number of events, which is what makes a second
/// pass cheaper than buffering unresolved events.
#[derive(Debug, Default)]
pub struct KindIndex {
    /// Keyed by `KindIndex::key`, which tells one host's use of a UUID from
    /// another's. The entity's own `id` is what the graph sees.
    entities: HashMap<u128, EntityRef>,
    /// The first host seen, whose UUIDs are their own keys. `None` for a release
    /// that names no host.
    first_host: Option<u128>,
    /// Whether a second host was seen, which is when a UUID may be shared.
    many_hosts: bool,
    /// The UUID of each host an entity was defined on, as text: what the entity
    /// carries until every name is known. Emptied by `name_hosts`.
    host_ids: HashMap<u128, Arc<str>>,
    /// What each `Host` record calls its host, or `None` when no name it gives can
    /// be used. Emptied by `name_hosts`.
    host_names: HashMap<u128, Option<String>>,
    channels: HashMap<u128, Channel>,
    /// Each channel that names both its ends, as `(channel, end, end)`: the keys
    /// first, then the ends' own UUIDs. Emptied by `resolve_ends`.
    pairs: Vec<(u128, [(u128, u128); 2])>,
    /// From one end of a channel to the other, by key.
    peers: HashMap<u128, u128>,
    /// The files that are unix sockets, by key. Emptied by `open_sockets`, like
    /// `traffic`.
    sockets: HashSet<u128>,
    traffic: HashMap<u128, Traffic>,
    /// The sockets each `socketpair` call made, by key. Emptied by
    /// `open_sockets` too.
    socket_pairs: Vec<(u128, u128)>,
    /// By host and message number. Emptied by `link_messages`.
    messages: HashMap<(Option<u128>, u64), Message>,
    /// The key of the socket that received each message whose sender is known.
    receivers: HashMap<(Option<u128>, u64), u128>,
    /// From a socket to its end for what no sender explains, by key.
    unknown_senders: HashMap<u128, u128>,
    /// The key of each entity with a side no record names, and which side.
    cut_off: Vec<(u128, Severed)>,
    counts: IndexCounts,
    /// `counts.unsupported`, broken down by CDM record type name. Bounded by
    /// the number of distinct type names, not by the number of records.
    unsupported_reasons: HashMap<String, u64>,
    /// `counts.malformed`, broken down by cause. Three causes reach it and the
    /// bare total tells them apart from none of each other: a decode error, a
    /// CDM20 record whose `RecordType` contradicts its own union index, and an
    /// envelope that resolves to no datum branch. Bounded: a decode error ends
    /// the read so it contributes one key, and a contradiction's text names a
    /// record type and a branch index, both from fixed tables.
    malformed_reasons: HashMap<String, u64>,
    /// Source records read from each input, in the order given. Zero for an
    /// input the read never reached, or reached with nothing left of a limit.
    pub(crate) input_records: Vec<u64>,
    /// The release of the first input opened, and that input, which every
    /// later one must match. `None` when there were no inputs.
    pub(crate) release: Option<(CdmVersion, PathBuf)>,
    /// The first path an event gives each object, by key, or `None` once an event
    /// that can be an edge has given it one. Moved into the files among them by
    /// `name_files`.
    paths: HashMap<u128, Option<String>>,
    /// What each process that acted ran, by key. Moved into the processes among
    /// them by `name_processes`.
    programs: HashMap<u128, Program>,
    /// Each start of a program, as the keys of the process and of the file.
    starts: Vec<(u128, u128)>,
}

/// What one input may still put in the graph.
struct Room<'a> {
    path: &'a Path,
    left: u64,
}

impl Room<'_> {
    fn of(path: &Path) -> Result<Room<'_>, SourceError> {
        let len = std::fs::metadata(path)
            .map_err(|e| SourceError::Io(e.to_string()))?
            .len();
        Ok(Room {
            path,
            left: len.saturating_mul(MAX_GROWTH),
        })
    }

    /// Running out fails the build. No genuine log gets here, so there is no
    /// good part of the file to keep.
    fn take(&mut self, len: usize, offset: u64) -> Result<(), SourceError> {
        self.left = self
            .left
            .checked_sub(len as u64)
            .ok_or_else(|| SourceError::Malformed {
                offset,
                reason: format!(
                    "the records of {} up to here hold more than {MAX_GROWTH} times the size of the file, so it was built to expand and is refused",
                    self.path.display()
                ),
            })?;
        Ok(())
    }
}

impl KindIndex {
    #[cfg(test)]
    pub fn build(paths: &[PathBuf], schema: Option<&Path>) -> Result<KindIndex, SourceError> {
        KindIndex::build_limited(paths, schema, None)
    }

    /// Like `build`, but reads at most `limit` source records, malformed ones
    /// included, across the whole logical trace. Pass two must read the same
    /// prefix, or the two passes disagree.
    ///
    /// Several inputs are one stream: every file is indexed before any event is
    /// mapped, so an event in a later file resolves an entity defined in an
    /// earlier one.
    pub fn build_limited(
        paths: &[PathBuf],
        schema: Option<&Path>,
        limit: Option<u64>,
    ) -> Result<KindIndex, SourceError> {
        KindIndex::check_openable(paths, schema)?;
        let mut index = KindIndex::default();
        // The last input that had a span, and where that span ended.
        let mut prev: Option<(usize, i64)> = None;
        for (i, path) in paths.iter().enumerate() {
            let before = index.counts.records;
            // The limit bounds the whole logical trace, so each file gets what
            // is left of it. The first file reached with nothing left is still
            // opened and recorded with zero records. After that, or after a
            // decode error, the loop breaks: later files are not READ and are
            // recorded with zero. Every one of them was opened before this
            // loop, by `check_openable`, which is the whole point of it.
            if let Some((first, last)) = index.build_one(path, schema, limit)? {
                if let Some((p, p_last)) = prev {
                    if first < p_last && index.counts.out_of_order.is_none() {
                        index.counts.out_of_order = Some((p, i));
                    }
                }
                prev = Some((i, last));
            }
            index.input_records.push(index.counts.records - before);
            if index.counts.truncated || index.counts.cut_short {
                // One stream: a decode error or an exhausted bound stops the
                // rest. Remaining inputs are recorded with zero records.
                for _ in index.input_records.len()..paths.len() {
                    index.input_records.push(0);
                }
                break;
            }
        }
        index.resolve_ends();
        index.link_messages();
        index.open_sockets();
        index.name_files();
        index.name_processes();
        index.separate_hosts();
        index.name_hosts();
        Ok(index)
    }

    /// What `entities` files a UUID under. A UUID names one object on one host:
    /// CADETS derives a file's from the file, so machines installed from one
    /// image give different files the same one.
    fn key(&self, host: Option<u128>, uuid: u128) -> u128 {
        match host {
            Some(h) if self.first_host != Some(h) => on_host(h, uuid),
            _ => uuid,
        }
    }

    /// `key`, for an id this adapter derived rather than read: an identity a
    /// principal change names has no record of its own, and must still be one
    /// entity per host, as every uuid is.
    pub(crate) fn scoped(&self, host: Option<u128>, uuid: u128) -> EntityId {
        EntityId(self.key(host, uuid))
    }

    /// Makes the ends of a channel the objects its events flow through.
    ///
    /// CDM20 events name an end, never the channel, and an end has no record of
    /// a kind this adapter maps: it is a `SrcSinkObject`, or a `FileObject` when
    /// it was used before the channel was reported. Run once every record has
    /// been read, because either can come after the channel.
    fn resolve_ends(&mut self) {
        for (channel, ends) in std::mem::take(&mut self.pairs) {
            // Not an end if it is something else already: a process does not become
            // a pipe because a channel names it, and the end of one channel, or a
            // channel itself, is a pipe by now.
            let free = |(key, _): &(u128, u128)| {
                let known = self.entities.get(key);
                known.is_none_or(|e| KindIndex::socket_like(e.kind))
            };
            if ends[0].0 == ends[1].0 || !ends.iter().all(free) {
                continue;
            }
            // The ends ARE the channel, so each takes its kind: a socket's
            // ends are sockets and a pipe's are pipes. Hardcoded to `Pipe`
            // until format 13, which is where every E5 socket pair became a
            // pipe -- an event names an end and never the channel, so the
            // kind the object itself took was never the kind that reached a
            // graph. A channel with no entity of its own cannot happen
            // (`note_channel` runs as one is inserted); `Pipe` is the reading
            // that was there before, not a guess at a better one.
            let of_channel = self.entities.get(&channel);
            let kind = of_channel.map_or(NodeKind::Pipe, |e| e.kind);
            let host = of_channel.and_then(|e| e.attrs.host.clone());
            for (key, uuid) in ends {
                let mut end = EntityRef::new(EntityId(uuid), kind);
                end.attrs.host = host.clone();
                self.entities.insert(key, end);
            }
            self.peers.insert(ends[0].0, ends[1].0);
            self.peers.insert(ends[1].0, ends[0].0);
            if let Some(c) = self.channels.get_mut(&channel) {
                c.split = true;
            }
        }
    }

    /// Finds the socket that received each message sent on another.
    ///
    /// The two are different objects and only the message number is on both. One
    /// sent once, received once and not before it was sent has one reading. Any
    /// other is left as it was, with neither end known.
    ///
    /// So is one whose sender or receiver no record defines. It has no edge there,
    /// and an answer that found the socket's other messages would not say so.
    fn link_messages(&mut self) {
        for (number, message) in std::mem::take(&mut self.messages) {
            let (Some(sent), Some(received)) = (message.sent, message.received) else {
                continue;
            };
            let is = |key, kind| self.entities.get(&key).is_some_and(|e| e.kind == kind);
            // The sender's own socket is often in no record.
            let undefined = !self.entities.contains_key(&sent.socket);
            let socket_like =
                |key| (self.entities.get(&key)).is_some_and(|e| KindIndex::socket_like(e.kind));
            let known = (undefined || socket_like(sent.socket))
                && is(sent.process, NodeKind::Process)
                && is(received.process, NodeKind::Process)
                && socket_like(received.socket);
            if message.reused || received.ts < sent.ts || !known {
                continue;
            }
            self.receivers.insert(number, received.socket);
            if let Some(t) = self.traffic.get_mut(&sent.socket) {
                t.writes = t.writes.saturating_sub(1);
            }
            if let Some(t) = self.traffic.get_mut(&received.socket) {
                t.reads = t.reads.saturating_sub(1);
                t.linked = true;
            }
        }
    }

    /// Gives each unix socket its other side, or marks that no record names it.
    ///
    /// CADETS reports one as a file, and each side of a connection as its own.
    /// What is read from a socket was written to the other side, so its reader's
    /// own writes are not where it came from. Each node here stands for what can
    /// be read from it, as an end of a channel does.
    ///
    /// The call that makes a pair names both its sockets. For any other, what goes
    /// in leads to a far end made here if anything is read from the socket, and
    /// what comes out of it unexplained is kept apart from what a sender explains,
    /// or an answer that found the sender would seem to have found everything.
    fn open_sockets(&mut self) {
        let traffic = std::mem::take(&mut self.traffic);
        let sockets = std::mem::take(&mut self.sockets);
        let is_open = |index: &KindIndex, key: &u128| {
            // The end of a channel is a pipe by now, and its other end is known.
            sockets.contains(key)
                && !index.peers.contains_key(key)
                && (index.entities.get(key)).is_some_and(|e| KindIndex::socket_like(e.kind))
        };
        for (a, b) in std::mem::take(&mut self.socket_pairs) {
            let used = traffic.contains_key(&a) || traffic.contains_key(&b);
            if used && a != b && is_open(self, &a) && is_open(self, &b) {
                self.peers.insert(a, b);
                self.peers.insert(b, a);
            }
        }
        for (&key, used) in &traffic {
            if !is_open(self, &key) {
                continue;
            }
            let mut goes_in = key;
            if used.reads > 0 {
                let mut comes_out = key;
                if used.linked {
                    comes_out = self.add_end(key, unknown_sender);
                    self.unknown_senders.insert(key, comes_out);
                }
                self.cut_off.push((comes_out, Severed::Inbound));
            }
            if used.reads > 0 || used.linked {
                goes_in = self.add_end(key, far_end);
                self.peers.insert(key, goes_in);
            }
            if used.writes > 0 {
                self.cut_off.push((goes_in, Severed::Outbound));
            }
        }
    }

    /// Whether a kind is one the unix-socket linking may act on.
    ///
    /// It means "not a process, a pipe or a network endpoint". Before format
    /// 14 a CDM unix socket WAS a `File` and these guards said so; a socket
    /// whose own record has not been read is still reported as a file, which
    /// CADETS does for a descriptor it has not placed, so both kinds pass.
    fn socket_like(kind: NodeKind) -> bool {
        matches!(kind, NodeKind::UnixSocket | NodeKind::File)
    }

    /// Adds an end of the socket at `key` that no record names, and returns its key.
    fn add_end(&mut self, key: u128, name: fn(u128) -> u128) -> u128 {
        let socket = self.entities.get(&key);
        let id = socket.map_or(key, |e| e.id.0);
        // It stands for the other end of a unix socket, so it is one.
        let mut end = EntityRef::new(EntityId(name(id)), NodeKind::UnixSocket);
        end.attrs.host = socket.and_then(|e| e.attrs.host.clone());
        self.entities.insert(name(key), end);
        name(key)
    }

    /// Gives each file no edge will name the first path an event gave it. In a
    /// CDM20 trace that is the event opening it, which is no edge, and the reads
    /// and writes that are edges carry none.
    ///
    /// A unix socket is named the same way and from the same field. Its node
    /// was a `File` until format 14, so leaving this at `File` would have
    /// taken the name off every socket that has one.
    fn name_files(&mut self) {
        for (key, path) in std::mem::take(&mut self.paths) {
            if let Some(e) = self.entities.get_mut(&key) {
                if KindIndex::socket_like(e.kind) {
                    e.attrs.path = path;
                }
            }
        }
    }

    /// Gives each process no `Exec` edge will name the first program it started,
    /// or the name its events give if it started none. Most of a server's workers
    /// start none: they are forks that go on running their parent's program.
    fn name_processes(&mut self) {
        let is = |key: &u128, kind| self.entities.get(key).is_some_and(|e| e.kind == kind);
        let on_edge: HashSet<u128> = std::mem::take(&mut self.starts)
            .into_iter()
            .filter(|(_, file)| is(file, NodeKind::File))
            .map(|(process, _)| process)
            .collect();
        for (key, program) in std::mem::take(&mut self.programs) {
            if on_edge.contains(&key) {
                continue;
            }
            if let Some(e) = self.entities.get_mut(&key) {
                if e.kind == NodeKind::Process {
                    e.attrs.exe_path = program.exe;
                    // A process's own record can carry one, and it comes first.
                    if e.attrs.cmdline.is_none() {
                        e.attrs.cmdline = program.cmdline;
                    }
                }
            }
        }
    }

    /// Gives each host its own entity for a UUID that several define. One that
    /// a single host defines stays as the log has it, so it can be looked up.
    fn separate_hosts(&mut self) {
        let Some(first) = self.first_host.filter(|_| self.many_hosts) else {
            return;
        };
        let mut seen = HashSet::with_capacity(self.entities.len());
        let shared: HashSet<EntityId> = self
            .entities
            .values()
            .filter(|e| !seen.insert(e.id))
            .map(|e| e.id)
            .collect();
        for (key, e) in &mut self.entities {
            if shared.contains(&e.id) {
                // The first host's key is the UUID itself, which would leave the
                // name standing for one host's object as if it were the only one.
                e.id = EntityId(if *key == e.id.0 {
                    on_host(first, *key)
                } else {
                    *key
                });
            }
        }
    }

    /// Gives each entity the name of its host.
    ///
    /// Run last: a host's own record can come after thousands of others of it. One
    /// that no record names, or that shares its name with another, goes by its
    /// UUID, since a name that could be either is worse than none.
    ///
    /// CDM18 says the host on some records and not others, so there a name is given
    /// only when the input holds exactly one, and then to everything.
    fn name_hosts(&mut self) {
        let ids = std::mem::take(&mut self.host_ids);
        let named = std::mem::take(&mut self.host_names);
        let mut taken: HashMap<String, u32> = HashMap::new();
        for name in named.values().flatten() {
            *taken.entry(name.to_ascii_lowercase()).or_default() += 1;
        }
        // Nor may a name be the id another host goes by.
        for id in ids.values() {
            *taken.entry(id.to_string()).or_default() += 1;
        }
        let label = |uuid: u128| -> Arc<str> {
            let name = named.get(&uuid).and_then(Option::as_deref);
            match name.filter(|n| taken[&n.to_ascii_lowercase()] == 1) {
                Some(name) => name.into(),
                None => uuid_text(uuid),
            }
        };
        if matches!(self.release, Some((CdmVersion::V18, _))) {
            let mut hosts = named.keys();
            if let (Some(&only), None) = (hosts.next(), hosts.next()) {
                let host = label(only);
                for e in self.entities.values_mut() {
                    e.attrs.host = Some(host.clone());
                }
            }
            return;
        }
        let labels: HashMap<Arc<str>, Arc<str>> = ids
            .into_iter()
            .map(|(uuid, text)| (text, label(uuid)))
            .collect();
        for e in self.entities.values_mut() {
            if let Some(host) = &mut e.attrs.host {
                if let Some(name) = labels.get(host) {
                    *host = name.clone();
                }
            }
        }
    }

    /// Keeps what a `Host` record calls its host: the first name that can be used.
    /// Names are printed as they stand, so one with a control character, which
    /// could forge a line of output, is not. Returns the bytes kept.
    fn note_host(&mut self, record: &Value) -> usize {
        let Some(uuid) = field(record, "uuid").and_then(as_uuid) else {
            return 0;
        };
        let known = self.host_names.entry(uuid).or_default();
        if known.is_none() {
            *known = field(record, "hostName")
                .and_then(as_str)
                .filter(|n| !n.is_empty() && n.len() <= LONGEST_NAME)
                .filter(|n| !n.chars().any(char::is_control))
                .map(str::to_string);
            return known.as_ref().map_or(0, String::len);
        }
        0
    }

    /// Hold every input to the first one's release. A snapshot records one
    /// source name, so a mixed read would claim one release for a graph built
    /// from both. That is a wrong input rather than damage among good records,
    /// so it fails the build and is not counted.
    fn check_release(&mut self, path: &Path, found: CdmVersion) -> Result<(), SourceError> {
        let (expected, first) = self
            .release
            .get_or_insert_with(|| (found, path.to_path_buf()));
        if found == *expected {
            return Ok(());
        }
        Err(SourceError::Void(aetia_model::VoidRead {
            input: path.display().to_string(),
            reason: format!(
                "input {} is CDM {:?}, but input {} is CDM {:?}: one build reads one release, because the snapshot records a single source and would claim it for records of both, so the read stops here",
                path.display(),
                found.version_string(),
                first.display(),
                expected.version_string()
            ),
        }))
    }

    /// `e` with the input it is about in front of it, since a build may be
    /// given two dozen files and the reader's own errors name none of them.
    fn named(path: &Path, e: SourceError) -> SourceError {
        let at = path.display();
        match e {
            SourceError::Io(reason) => SourceError::Io(format!("{at}: {reason}")),
            SourceError::Malformed { offset, reason } => SourceError::Malformed {
                offset,
                reason: format!("{at}: {reason}"),
            },
            other => other,
        }
    }

    /// Opens every input before any of it is read, and names the one that
    /// will not open.
    ///
    /// Pass one reads the inputs in order, so a trace whose last file is not a
    /// container was read to the end of the one before it first: on the
    /// 24-file E5 trace a file that could not be opened cost 924 seconds
    /// before the refusal, and the message named no file, so which of the 24
    /// it was had to be found by hand. The Sysmon adapter has always opened
    /// every path at `new`.
    ///
    /// What each open costs is the container header and the schema in it,
    /// which is why this is affordable: no record is decoded. A file past a
    /// `--limit` is opened here too, where the read would never have reached
    /// it. That is deliberate -- the list is what the build was given, and a
    /// file in it that cannot be read is a defect in the arguments, not in the
    /// part that was read -- and it leaves the record counts as they were,
    /// since nothing is read.
    fn check_openable(paths: &[PathBuf], schema: Option<&Path>) -> Result<(), SourceError> {
        for path in paths {
            RecordStream::open(path, schema).map_err(|e| KindIndex::named(path, e))?;
        }
        Ok(())
    }

    fn build_one(
        &mut self,
        path: &Path,
        schema: Option<&Path>,
        limit: Option<u64>,
    ) -> Result<Option<(i64, i64)>, SourceError> {
        let mut stream = RecordStream::open(path, schema)?;
        self.check_release(path, stream.version())?;
        let mut room = Room::of(path)?;
        // First and last positive event timestamp in this file. Pass two drops
        // a zero or negative one, so it is no part of the span.
        let mut span: Option<(i64, i64)> = None;

        loop {
            if limit.is_some_and(|n| self.counts.records >= n) {
                self.counts.cut_short = stream.next().is_some();
                break;
            }
            let Some(item) = stream.next() else { break };
            self.counts.records += 1;
            let (ordinal, value) = match item {
                Ok(pair) => pair,
                Err(e) => {
                    // The stream fuses after an error, so nothing after this
                    // record is read. The partial index is still returned.
                    self.counts.malformed += 1;
                    self.counts.truncated = true;
                    *self
                        .malformed_reasons
                        .entry(format!("a record could not be decoded: {e}"))
                        .or_default() += 1;
                    break;
                }
            };
            room.take(RECORD, ordinal)?;
            let host = host_of(&value, stream.version());
            if let Some(h) = host {
                self.many_hosts |= *self.first_host.get_or_insert(h) != h;
            }

            // A CDM20 record that contradicts itself is damage, and neither of
            // its two names is believed. Pass two's error carries the reason.
            if let Some(reason) = branch_disagreement(&value, stream.version()) {
                self.counts.malformed += 1;
                *self.malformed_reasons.entry(reason).or_default() += 1;
                continue;
            }

            let Some((name, record)) = variant(&value, stream.version()) else {
                self.counts.malformed += 1;
                // The same words pass two uses for this record, so the two
                // passes name one defect one way.
                *self
                    .malformed_reasons
                    .entry("datum is not a recognisable union branch".to_string())
                    .or_default() += 1;
                continue;
            };

            // Events are relationships, not entities; they are pass two's job
            // and are neither indexed nor counted as unsupported here.
            if name == "Event" {
                if let Some(ts) = field(record, "timestampNanos")
                    .and_then(as_i64)
                    .filter(|&t| t > 0)
                {
                    span = Some((span.map_or(ts, |(f, _)| f), ts));
                }
                // The one attribute this adapter reads on the event path, and the
                // only name a file has. Read here for two things pass two cannot
                // do: account for a value that is present and cannot convert,
                // because `AttrLoss` is pass one's, and see the paths of events
                // that become no edge. Pass two reads it again for those that do.
                let path = attr(record, "predicateObjectPath").read(
                    Acct::Count(
                        &mut self.counts.attrs_lost.event_path,
                        &mut self.counts.attrs_lost.overflowed,
                    ),
                    as_str,
                );
                let path = path.filter(|p| *p != UNKNOWN_PATH);
                let object = field(record, "predicateObject").and_then(as_uuid);
                let ty = field(record, "type").and_then(as_enum);
                // Read for the count alone: pass two makes an edge of a rename
                // or a link, which carries the name. Both are read here, or
                // pass two's exemption would rest on a count never taken.
                if matches!(ty, Some("EVENT_RENAME" | "EVENT_LINK")) {
                    new_name(
                        record,
                        Acct::Count(
                            &mut self.counts.attrs_lost.event_path,
                            &mut self.counts.attrs_lost.overflowed,
                        ),
                    );
                }
                // Pass two makes no edge of an event without a time.
                let timed = field(record, "timestampNanos")
                    .and_then(as_i64)
                    .is_some_and(|t| t > 0);
                if let Some(o) = object.filter(|_| timed) {
                    self.note_traffic(host, self.key(host, o), record);
                }
                if let Some(s) = field(record, "subject").and_then(as_uuid) {
                    let process = self.key(host, s);
                    let started = ty == Some("EVENT_EXECUTE");
                    let kept = self.note_program(process, record, path, started);
                    room.take(kept, ordinal)?;
                    if let Some(o) = object.filter(|_| started && timed) {
                        self.starts.push((process, self.key(host, o)));
                    }
                }
                if let (Some(p), Some(o)) = (path, object) {
                    // An edge carries its own path, and the graph keeps the first,
                    // so a second one from here would only contradict it.
                    let on_edge = ty.is_some_and(|t| edge_for(t, NodeKind::File).is_some());
                    let known = self.paths.get(&self.key(host, o));
                    if known.is_none_or(|k| on_edge && k.is_some()) {
                        room.take(p.len(), ordinal)?;
                        let path = (!on_edge).then(|| p.to_string());
                        self.paths.insert(self.key(host, o), path);
                    }
                }
                continue;
            }

            // Still no entity, and counted as one this adapter does not map.
            if name == "Host" {
                let kept = self.note_host(record);
                room.take(kept, ordinal)?;
            }

            match entity_from_record(name, record, &mut self.counts.attrs_lost) {
                // First record for a UUID wins, matching how the graph builder
                // merges attributes. A later record is dropped and counted.
                Some(mut entity) => {
                    entity.attrs.host = host.map(|h| {
                        let id = self.host_ids.entry(h).or_insert_with(|| uuid_text(h));
                        id.clone()
                    });
                    let key = self.key(host, entity.id.0);
                    match self.entities.entry(key) {
                        Entry::Vacant(slot) => {
                            self.counts.entities += 1;
                            room.take(entity.attrs.text_len(), ordinal)?;
                            slot.insert(entity);
                            let ty = field(record, "type").and_then(as_enum);
                            // One used with the socket calls before it was defined
                            // is among them already.
                            if name == "FileObject" && ty == Some("FILE_OBJECT_UNIX_SOCKET") {
                                self.sockets.insert(key);
                            }
                            if name == "IpcObject" {
                                // Two entities more than the record itself.
                                room.take(2 * RECORD, ordinal)?;
                                self.note_channel(host, key, record);
                            }
                        }
                        Entry::Occupied(slot) => {
                            self.counts.duplicates += 1;
                            if slot.get().kind != entity.kind {
                                self.counts.kind_conflicts += 1;
                            }
                        }
                    }
                }
                None => {
                    self.counts.unsupported += 1;
                    let reason = crate::entity::unsupported_reason(name, record);
                    *self.unsupported_reasons.entry(reason).or_default() += 1;
                }
            }
        }

        // After the loop, not inside it: this catches the void whichever
        // `break` ended iteration — limit reached, decode error, or the
        // stream running out.
        if let Some(v) = stream.void() {
            return Err(SourceError::Void(v.clone()));
        }

        Ok(span)
    }

    /// Keeps which way data went through an object that is a unix socket, or that
    /// may turn out to be one, and what says where it came from or went.
    fn note_traffic(&mut self, host: Option<u128>, socket: u128, event: &Value) {
        let Some(ty) = field(event, "type").and_then(as_enum) else {
            return;
        };
        if (self.entities.get(&socket)).is_some_and(|e| !KindIndex::socket_like(e.kind)) {
            return;
        }
        if call_names(event).any(|n| n == "aue_socketpair") {
            if let Some(other) = field(event, "predicateObject2").and_then(as_uuid) {
                self.socket_pairs.push((socket, self.key(host, other)));
            }
            return;
        }
        if is_message(ty) {
            self.sockets.insert(socket);
        }
        let read = takes_data(ty);
        let write = matches!(ty, "EVENT_WRITE" | "EVENT_SENDTO" | "EVENT_SENDMSG");
        let other = self.entities.contains_key(&socket) && !self.sockets.contains(&socket);
        if !(read || write) || other {
            return;
        }
        let used = self.traffic.entry(socket).or_default();
        used.reads += u64::from(read);
        used.writes += u64::from(write);
        let process = field(event, "subject").and_then(as_uuid);
        let ts = field(event, "timestampNanos").and_then(as_i64);
        if let Some((number, (process, ts))) = message_number(ty, event).zip(process.zip(ts)) {
            let side = Side {
                process: self.key(host, process),
                socket,
                ts,
            };
            let message = self.messages.entry((host, number)).or_default();
            let end = if read {
                &mut message.received
            } else {
                &mut message.sent
            };
            message.reused |= end.replace(side).is_some();
        }
    }

    /// Keeps what an event says its process runs, if it says more than is known.
    /// Returns the bytes the event may put in the graph: a start's two texts go
    /// on its edge whether or not they are kept here.
    fn note_program(
        &mut self,
        process: u128,
        event: &Value,
        path: Option<&str>,
        started: bool,
    ) -> usize {
        let lost = &mut self.counts.attrs_lost;
        let acct = Acct::Count(&mut lost.cmdline, &mut lost.overflowed);
        if started {
            let line = property(event, "cmdLine", acct);
            let known = self.programs.entry(process).or_default();
            if !known.started {
                known.started = true;
                known.cmdline = line.map(str::to_string);
                if let Some(p) = path {
                    known.exe = Some(p.to_string());
                }
            }
            return line.map_or(0, str::len) + path.map_or(0, str::len);
        }
        if self.programs.contains_key(&process) {
            return 0;
        }
        let Some(name) = property(event, "exec", acct) else {
            return 0;
        };
        let program = Program {
            exe: Some(name.to_string()),
            ..Program::default()
        };
        self.programs.insert(process, program);
        name.len()
    }

    fn note_channel(&mut self, host: Option<u128>, key: u128, record: &Value) {
        let inherited = matches!(
            field(record, "type").and_then(as_enum),
            Some("IPC_OBJECT_PIPE_UNNAMED" | "IPC_OBJECT_SOCKET_PAIR")
        );
        let split = false;
        self.channels.insert(key, Channel { inherited, split });
        let end = |name| {
            let uuid = field(record, name).and_then(as_uuid)?;
            Some((self.key(host, uuid), uuid))
        };
        if let (Some(a), Some(b)) = (end("uuid1"), end("uuid2")) {
            self.pairs.push((key, [a, b]));
        }
    }

    /// The entity `host` means by `uuid`.
    pub fn entity(&self, host: Option<u128>, uuid: EntityId) -> Option<&EntityRef> {
        self.entities.get(&self.key(host, uuid.0))
    }

    /// The other end of the channel `uuid` is an end of. What is written to one
    /// end is read from the other.
    pub fn peer(&self, host: Option<u128>, uuid: EntityId) -> Option<&EntityRef> {
        self.entities.get(self.peers.get(&self.key(host, uuid.0))?)
    }

    /// The socket that received a message, if one is known to have.
    pub fn receiver(&self, host: Option<u128>, number: u64) -> Option<&EntityRef> {
        self.entities.get(self.receivers.get(&(host, number))?)
    }

    /// What stands for the data `uuid` received from no known sender, for a socket
    /// that also received some from a known one.
    pub fn unknown_sender(&self, host: Option<u128>, uuid: EntityId) -> Option<&EntityRef> {
        self.entities
            .get(self.unknown_senders.get(&self.key(host, uuid.0))?)
    }

    /// Whether `uuid` is one of two sockets that one call made.
    pub fn is_paired(&self, host: Option<u128>, uuid: EntityId) -> bool {
        (self.peers.get(&self.key(host, uuid.0))).is_some_and(|p| self.peers.contains_key(p))
    }

    /// Whether `uuid` is a channel whose events name its ends instead.
    pub fn is_split(&self, host: Option<u128>, uuid: EntityId) -> bool {
        self.channels
            .get(&self.key(host, uuid.0))
            .is_some_and(|c| c.split)
    }

    /// Whether `uuid` is a channel no process can reach by name.
    pub fn is_inherited(&self, host: Option<u128>, uuid: EntityId) -> bool {
        self.channels
            .get(&self.key(host, uuid.0))
            .is_some_and(|c| c.inherited)
    }

    /// Every entity with a side no record names.
    pub fn cut_off(&self) -> impl Iterator<Item = Attribution> + '_ {
        self.cut_off.iter().filter_map(|&(key, severed)| {
            let entity = self.entities.get(&key)?.id;
            Some(Attribution { entity, severed })
        })
    }

    pub fn counts(&self) -> IndexCounts {
        self.counts
    }

    /// Why `counts().unsupported` is what it is. The key is the CDM record
    /// type name or a more specific reason; see `entity::unsupported_reason`
    /// for the full list and which are gaps and which are damage.
    pub fn unsupported_reasons(&self) -> &HashMap<String, u64> {
        &self.unsupported_reasons
    }

    /// Why `counts().malformed` is what it is. Without this the count is three
    /// causes in one number: pass two returns each as a `SourceError::Malformed`
    /// carrying its reason, and pass one had nowhere to put it.
    pub fn malformed_reasons(&self) -> &HashMap<String, u64> {
        &self.malformed_reasons
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_model::{EntityId, NodeKind};

    fn kind_of(idx: &KindIndex, id: EntityId) -> Option<NodeKind> {
        idx.entity(None, id).map(|e| e.kind)
    }

    use aetia_fixtures::{cdm_uuid as uuid, datum, wrap};

    /// A permissive stand-in: the index only reads the datum branch, so the
    /// fixture schema needs to round-trip a record, not mirror all of CDM.
    const WRAPPER_SCHEMA_JSON: &str = r#"{"type":"map","values":{"type":"map","values":["null","string","long",
               {"type":"fixed","name":"UUID","size":16}]}}"#;

    fn wrapper_schema() -> apache_avro::Schema {
        apache_avro::Schema::parse_str(WRAPPER_SCHEMA_JSON).expect("fixture schema")
    }

    /// Each test writes under its own directory, named after the test, so
    /// parallel tests never share a fixture file.
    fn fixture_dir(test: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join("aetia-cadets-index").join(test);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn write(test: &str, name: &str, records: &[Value]) -> std::path::PathBuf {
        let path = fixture_dir(test).join(name);
        crate::write_ocf(&path, records, &wrapper_schema()).expect("write");
        path
    }

    /// A raw datum stream (no container header) plus the schema file it needs.
    /// Returns the data path and the schema path.
    fn write_raw(
        test: &str,
        name: &str,
        records: &[Value],
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = fixture_dir(test);
        let schema_path = dir.join("schema.avsc");
        std::fs::write(&schema_path, WRAPPER_SCHEMA_JSON).expect("schema file");
        let schema = wrapper_schema();
        let mut bytes = Vec::new();
        for r in records {
            bytes.extend(
                apache_avro::writer::datum::GenericDatumWriter::builder(&schema)
                    .build()
                    .and_then(|w| w.write_value_to_vec(r.clone()))
                    .expect("datum"),
            );
        }
        let data_path = dir.join(name);
        std::fs::write(&data_path, bytes).expect("raw data");
        (data_path, schema_path)
    }

    #[test]
    fn every_mapped_entity_is_indexed_with_its_kind() {
        let path = write(
            "every_mapped_entity_is_indexed_with_its_kind",
            "kinds.bin",
            &[
                datum(
                    "Subject",
                    vec![
                        ("uuid", uuid(1)),
                        ("type", Value::String("SUBJECT_PROCESS".into())),
                        ("cid", Value::Long(4991)),
                        ("startTimestampNanos", Value::Long(1000)),
                    ],
                ),
                datum("FileObject", vec![("uuid", uuid(2))]),
                datum(
                    "NetFlowObject",
                    vec![
                        ("uuid", uuid(3)),
                        ("localAddress", Value::String("10.0.0.5".into())),
                        ("localPort", Value::Long(1)),
                        ("remoteAddress", Value::String("81.49.200.166".into())),
                        ("remotePort", Value::Long(80)),
                    ],
                ),
            ],
        );

        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(kind_of(&idx, EntityId(1)), Some(NodeKind::Process));
        assert_eq!(kind_of(&idx, EntityId(2)), Some(NodeKind::File));
        assert_eq!(kind_of(&idx, EntityId(3)), Some(NodeKind::NetworkEndpoint));
        assert_eq!(kind_of(&idx, EntityId(99)), None);
        assert_eq!(idx.counts().entities, 3);
    }

    #[test]
    fn the_indexed_entity_keeps_the_attributes_from_its_record() {
        let path = write(
            "the_indexed_entity_keeps_the_attributes_from_its_record",
            "attrs.bin",
            &[datum(
                "Subject",
                vec![
                    ("uuid", uuid(1)),
                    ("type", Value::String("SUBJECT_PROCESS".into())),
                    ("cid", Value::Long(4991)),
                    ("startTimestampNanos", Value::Long(1000)),
                ],
            )],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        let e = idx.entity(None, EntityId(1)).expect("indexed");
        assert_eq!(e.attrs.pid, Some(4991));
    }

    #[test]
    fn events_are_not_entities_and_do_not_enter_the_index() {
        let path = write(
            "events_are_not_entities_and_do_not_enter_the_index",
            "withevent.bin",
            &[
                datum("FileObject", vec![("uuid", uuid(2))]),
                datum(
                    "Event",
                    vec![
                        ("uuid", uuid(50)),
                        ("type", Value::String("EVENT_WRITE".into())),
                        ("timestampNanos", Value::Long(10)),
                    ],
                ),
            ],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().entities, 1, "only the file is an entity");
        assert_eq!(kind_of(&idx, EntityId(50)), None);
        assert_eq!(idx.counts().records, 2);
        assert_eq!(
            idx.counts().unsupported,
            0,
            "an event is neither indexed nor unsupported"
        );
    }

    #[test]
    fn unmapped_record_types_are_counted_not_silently_skipped() {
        let path = write(
            "unmapped_record_types_are_counted_not_silently_skipped",
            "unmapped.bin",
            &[
                datum("MemoryObject", vec![("uuid", uuid(4))]),
                datum("SrcSinkObject", vec![("uuid", uuid(5))]),
                datum(
                    "Subject",
                    vec![
                        ("uuid", uuid(6)),
                        ("type", Value::String("SUBJECT_THREAD".into())),
                        ("cid", Value::Long(7)),
                        ("startTimestampNanos", Value::Long(1)),
                    ],
                ),
            ],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().entities, 0);
        assert_eq!(
            idx.counts().unsupported,
            3,
            "two record types plus a thread subject"
        );
    }

    #[test]
    fn a_mapped_record_with_an_undecodable_uuid_is_unsupported() {
        let path = write(
            "a_mapped_record_with_an_undecodable_uuid_is_unsupported",
            "baduuid.bin",
            &[datum(
                "FileObject",
                vec![("uuid", Value::String("not-a-uuid".into()))],
            )],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().entities, 0);
        assert_eq!(idx.counts().unsupported, 1);
        assert_eq!(idx.counts().malformed, 0);
    }

    #[test]
    fn a_repeated_uuid_keeps_the_first_record_seen() {
        let path = write(
            "a_repeated_uuid_keeps_the_first_record_seen",
            "repeat.bin",
            &[
                datum(
                    "Subject",
                    vec![
                        ("uuid", uuid(1)),
                        ("type", Value::String("SUBJECT_PROCESS".into())),
                        ("cid", Value::Long(111)),
                        ("startTimestampNanos", Value::Long(1)),
                    ],
                ),
                datum(
                    "Subject",
                    vec![
                        ("uuid", uuid(1)),
                        ("type", Value::String("SUBJECT_PROCESS".into())),
                        ("cid", Value::Long(222)),
                        ("startTimestampNanos", Value::Long(2)),
                    ],
                ),
            ],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().entities, 1);
        assert_eq!(idx.entity(None, EntityId(1)).unwrap().attrs.pid, Some(111));
        let c = idx.counts();
        assert_eq!(c.records, 2);
        assert_eq!(c.entities, 1);
        assert_eq!(c.duplicates, 1);
        assert_eq!(c.kind_conflicts, 0);
    }

    #[test]
    fn a_repeated_uuid_with_a_different_kind_is_a_conflict() {
        let path = write(
            "a_repeated_uuid_with_a_different_kind_is_a_conflict",
            "conflict.bin",
            &[
                datum(
                    "Subject",
                    vec![
                        ("uuid", uuid(1)),
                        ("type", Value::String("SUBJECT_PROCESS".into())),
                        ("cid", Value::Long(111)),
                        ("startTimestampNanos", Value::Long(1)),
                    ],
                ),
                datum("FileObject", vec![("uuid", uuid(1))]),
            ],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(
            kind_of(&idx, EntityId(1)),
            Some(NodeKind::Process),
            "first wins"
        );
        let c = idx.counts();
        assert_eq!(c.duplicates, 1);
        assert_eq!(c.kind_conflicts, 1);
    }

    #[test]
    fn a_record_whose_envelope_is_rejected_is_skipped_and_the_stream_continues() {
        // Two branches in one datum: variant() rejects the envelope. This is a
        // skip, not a decode error, so the next record must still be read.
        let two_branches = Value::Map(std::collections::HashMap::from([
            (
                format!("{}.FileObject", crate::CDM18_NAMESPACE),
                Value::Map(std::collections::HashMap::from([(
                    "uuid".to_string(),
                    wrap(uuid(8)),
                )])),
            ),
            (
                "extra".to_string(),
                Value::Map(std::collections::HashMap::new()),
            ),
        ]));
        let path = write(
            "a_record_whose_envelope_is_rejected_is_skipped_and_the_stream_continues",
            "envelope.bin",
            &[two_branches, datum("FileObject", vec![("uuid", uuid(9))])],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        let c = idx.counts();
        assert_eq!(c.malformed, 1);
        assert!(!c.truncated, "a skipped envelope does not end the read");
        assert_eq!(kind_of(&idx, EntityId(9)), Some(NodeKind::File));
        assert_eq!(c.records, 2);
    }

    #[test]
    fn a_truncated_file_keeps_the_entities_read_before_the_error() {
        let (path, schema) = write_raw(
            "a_truncated_file_keeps_the_entities_read_before_the_error",
            "truncated.bin",
            &[
                datum("FileObject", vec![("uuid", uuid(1))]),
                datum("FileObject", vec![("uuid", uuid(2))]),
                datum("FileObject", vec![("uuid", uuid(3))]),
            ],
        );
        // Drop the final byte: the last record's map terminator is gone, so the
        // decoder hits end-of-file inside that record.
        let mut bytes = std::fs::read(&path).expect("read back");
        bytes.pop();
        std::fs::write(&path, bytes).expect("truncate");

        let idx = KindIndex::build(std::slice::from_ref(&path), Some(&schema))
            .expect("partial index is Ok");
        let c = idx.counts();
        assert!(c.truncated);
        assert_eq!(c.malformed, 1);
        assert_eq!(c.records, 3);
        assert_eq!(kind_of(&idx, EntityId(1)), Some(NodeKind::File));
        assert_eq!(kind_of(&idx, EntityId(2)), Some(NodeKind::File));
        assert_eq!(
            kind_of(&idx, EntityId(3)),
            None,
            "read after the error: never seen"
        );
    }

    #[test]
    fn a_void_found_by_the_limit_probe_still_fails_the_build() {
        // With a limit of zero the only read is the probe for `cut_short`, so
        // it is the probe that latches the void and gets `None` back.
        let dir = fixture_dir("a_void_found_by_the_limit_probe_still_fails_the_build");
        let p = aetia_fixtures::cdm20_trace_declaring_version(&dir, "18").expect("fixture");
        let got = KindIndex::build_limited(&[p], None, Some(0));
        assert!(
            matches!(got, Err(SourceError::Void(_))),
            "got {:?}",
            got.err()
        );
    }

    #[test]
    fn the_raw_stream_path_indexes_the_same_way() {
        let (path, schema) = write_raw(
            "the_raw_stream_path_indexes_the_same_way",
            "raw.bin",
            &[
                datum(
                    "Subject",
                    vec![
                        ("uuid", uuid(1)),
                        ("type", Value::String("SUBJECT_PROCESS".into())),
                        ("cid", Value::Long(4991)),
                        ("startTimestampNanos", Value::Long(1000)),
                    ],
                ),
                datum("FileObject", vec![("uuid", uuid(2))]),
            ],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), Some(&schema)).expect("index");
        assert_eq!(kind_of(&idx, EntityId(1)), Some(NodeKind::Process));
        assert_eq!(kind_of(&idx, EntityId(2)), Some(NodeKind::File));
        assert_eq!(idx.entity(None, EntityId(1)).unwrap().attrs.pid, Some(4991));
        let c = idx.counts();
        assert_eq!(c.records, 2);
        assert!(!c.truncated);
        assert_eq!(c.malformed, 0);
    }

    #[test]
    fn an_empty_file_indexes_nothing_without_erroring() {
        let path = write(
            "an_empty_file_indexes_nothing_without_erroring",
            "empty.bin",
            &[],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert!((idx.counts().entities == 0));
        assert_eq!(idx.counts().records, 0);
    }

    #[test]
    fn unsupported_records_are_tallied_by_reason_with_gaps_kept_apart_from_damage() {
        let thread = |n: u8, ty: &str| {
            datum(
                "Subject",
                vec![("uuid", uuid(n)), ("type", Value::String(ty.into()))],
            )
        };
        let path = write(
            "unsupported_records_are_tallied_by_reason_with_gaps_kept_apart_from_damage",
            "t.bin",
            &[
                datum("FileObject", vec![("uuid", uuid(1))]),
                // Gaps: no mapping for the type.
                datum("SrcSinkObject", vec![("uuid", uuid(2))]),
                datum("SrcSinkObject", vec![("uuid", uuid(3))]),
                // A gap even with no uuid at all: the type has none in its schema.
                datum("TimeMarker", vec![]),
                datum("MemoryObject", vec![]),
                // Gap: a subject that is not a process.
                thread(4, "SUBJECT_THREAD"),
                thread(5, "SUBJECT_THREAD"),
                thread(6, "SUBJECT_UNIT"),
                // Damage: mapped types that are not what CDM says.
                datum("FileObject", vec![]),
                datum("Subject", vec![("uuid", uuid(7))]),
            ],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        let reasons = idx.unsupported_reasons();
        let want: [(&str, u64); 7] = [
            ("SrcSinkObject", 2),
            ("TimeMarker", 1),
            ("MemoryObject", 1),
            ("Subject of type SUBJECT_THREAD", 2),
            ("Subject of type SUBJECT_UNIT", 1),
            ("FileObject with an undecodable uuid", 1),
            ("Subject with a missing or unreadable type", 1),
        ];
        for (reason, n) in want {
            assert_eq!(reasons.get(reason), Some(&n), "{reason}: {reasons:?}");
        }
        assert_eq!(reasons.len(), want.len(), "{reasons:?}");
        assert_eq!(idx.counts().unsupported, 9);
        assert_eq!(
            reasons.values().sum::<u64>(),
            idx.counts().unsupported,
            "the breakdown accounts for every unsupported record"
        );
    }

    #[test]
    fn a_clean_trace_has_no_unsupported_reasons() {
        let path = write(
            "a_clean_trace_has_no_unsupported_reasons",
            "t.bin",
            &[datum("FileObject", vec![("uuid", uuid(1))])],
        );
        assert!(KindIndex::build(std::slice::from_ref(&path), None)
            .unwrap()
            .unsupported_reasons()
            .is_empty());
    }

    /// A present `predicateObjectPath` that is not a string is a value the
    /// event path read and could not convert. Pass one is the only pass
    /// holding an `AttrLoss`, so it is counted here. Unreachable under CDM's
    /// own schema, where the field is a `["null","string"]` union; reachable
    /// through `build --schema`, which this permissive fixture stands in for.
    #[test]
    fn a_non_string_event_path_is_counted() {
        let path = write(
            "a_non_string_event_path_is_counted",
            "badpath.bin",
            &[datum(
                "Event",
                vec![
                    ("uuid", uuid(50)),
                    ("type", Value::String("EVENT_WRITE".into())),
                    ("timestampNanos", Value::Long(10)),
                    ("predicateObjectPath", Value::Long(7)),
                ],
            )],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(
            idx.counts().attrs_lost.event_path,
            1,
            "the path was unusable"
        );
        assert_eq!(
            idx.counts().attrs_lost.total().value,
            1,
            "and it reaches the total the fidelity counter reads"
        );
        assert_eq!(
            idx.counts().unsupported,
            0,
            "an event is still neither indexed nor unsupported"
        );
    }

    /// An absent path loses nothing. The distinction the counter exists for:
    /// absence and an unusable value both reach the model as nothing.
    #[test]
    fn an_absent_event_path_is_not_counted() {
        let path = write(
            "an_absent_event_path_is_not_counted",
            "nopath.bin",
            &[datum(
                "Event",
                vec![
                    ("uuid", uuid(50)),
                    ("type", Value::String("EVENT_WRITE".into())),
                    ("timestampNanos", Value::Long(10)),
                ],
            )],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().attrs_lost.event_path, 0);
    }

    /// A null path is absence written down. `field` unwraps Avro unions, so a
    /// union-wrapped null arrives as `Some(&Value::Null)`; `Attr::read` filters
    /// it before the converter runs, which is what keeps it out of the count.
    #[test]
    fn a_null_event_path_is_not_counted() {
        let path = write(
            "a_null_event_path_is_not_counted",
            "nullpath.bin",
            &[datum(
                "Event",
                vec![
                    ("uuid", uuid(50)),
                    ("type", Value::String("EVENT_WRITE".into())),
                    ("timestampNanos", Value::Long(10)),
                    ("predicateObjectPath", Value::Null),
                ],
            )],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().attrs_lost.event_path, 0);
    }

    /// A usable path converted. Whether pass two then has anywhere to put it
    /// depends on the target's kind, which is pass two's business and not a
    /// conversion failure either way.
    #[test]
    fn a_usable_event_path_is_not_counted() {
        let path = write(
            "a_usable_event_path_is_not_counted",
            "goodpath.bin",
            &[datum(
                "Event",
                vec![
                    ("uuid", uuid(50)),
                    ("type", Value::String("EVENT_WRITE".into())),
                    ("timestampNanos", Value::Long(10)),
                    ("predicateObjectPath", Value::String("/etc/passwd".into())),
                ],
            )],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().attrs_lost.event_path, 0);
    }

    /// Counted per VALUE, matching `values_dropped`'s documented rule: two
    /// records carrying the same unusable path count twice.
    #[test]
    fn each_unusable_event_path_counts_again() {
        let bad = |u: u8| {
            datum(
                "Event",
                vec![
                    ("uuid", uuid(u)),
                    ("type", Value::String("EVENT_WRITE".into())),
                    ("timestampNanos", Value::Long(10)),
                    ("predicateObjectPath", Value::Long(7)),
                ],
            )
        };
        let path = write(
            "each_unusable_event_path_counts_again",
            "twobad.bin",
            &[bad(50), bad(51)],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().attrs_lost.event_path, 2);
    }

    #[test]
    fn a_cdm18_trace_is_on_its_host_when_it_names_exactly_one() {
        let host = |n: u8, name: &str| {
            let fields = vec![("uuid", uuid(n)), ("hostName", Value::String(name.into()))];
            datum("Host", fields)
        };
        let cases = [
            ("none", vec![], None),
            ("one", vec![host(90, "alpha")], Some("alpha")),
            (
                "twice",
                vec![host(90, "alpha"), host(90, "alpha")],
                Some("alpha"),
            ),
            ("two", vec![host(90, "alpha"), host(91, "beta")], None),
        ];
        for (name, mut records, want) in cases {
            records.push(datum("FileObject", vec![("uuid", uuid(2))]));
            let path = write(
                "a_cdm18_trace_is_on_its_host",
                &format!("{name}.bin"),
                &records,
            );
            let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
            let file = idx.entity(None, EntityId(2)).expect("indexed");
            assert_eq!(file.attrs.host.as_deref(), want, "{name}");
        }
    }
}
