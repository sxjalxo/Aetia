//! Writes `.evtx` files holding Sysmon records.
//!
//! No real log may be committed, so without this the Sysmon adapter's reader
//! had nothing to read but an empty file and a damaged one. These files are
//! built to the published EVTX layout and carry the value types Sysmon's
//! manifest declares, a GUID as sixteen bytes and a port as two, so what comes
//! back has been through the same conversions as a value Windows wrote.
//!
//! They are still built from a reading of the format, not by Windows. A test
//! over one shows that the adapter and that reading agree.

use std::path::Path;

/// One `EventData` value, by the EVTX type it is stored as.
#[derive(Clone, Copy, Debug)]
pub enum Field<'a> {
    Text(&'a str),
    /// The bytes as stored: the first three groups are little-endian.
    Guid([u8; 16]),
    U16(u16),
    U32(u32),
    Bool(bool),
    /// Stored once and written out this many times by the template. No log
    /// that Windows wrote does this; a file built to exhaust memory would.
    Repeated(&'a str, usize),
}

impl Field<'_> {
    fn stored(&self) -> (u8, Vec<u8>) {
        match self {
            Field::Text(s) | Field::Repeated(s, _) => (0x01, utf16(s)),
            Field::Guid(g) => (0x0f, g.to_vec()),
            Field::U16(n) => (0x06, n.to_le_bytes().to_vec()),
            Field::U32(n) => (0x08, n.to_le_bytes().to_vec()),
            Field::Bool(b) => (0x0d, u32::from(*b).to_le_bytes().to_vec()),
        }
    }

    fn times(&self) -> usize {
        match self {
            Field::Repeated(_, n) => *n,
            _ => 1,
        }
    }
}

/// How Sysmon names itself in its records.
pub const SYSMON: &str = "Microsoft-Windows-Sysmon";

#[derive(Clone, Debug)]
pub struct Record<'a> {
    /// `System/Provider/@Name`, the program that wrote the record. Windows
    /// always writes it.
    pub program: Option<&'a str>,
    pub event_id: u16,
    /// `TimeCreated/@SystemTime`, in seconds since the Unix epoch.
    pub system_time: u64,
    /// `System/Computer`. Windows always writes it.
    pub computer: Option<&'a str>,
    pub data: Vec<(&'a str, Field<'a>)>,
}

const CHUNK: usize = 64 * 1024;
const CHUNK_HEADER: usize = 512;

/// Write `records` as one log, numbered from 1, starting a new chunk whenever
/// the next record does not fit. Panics if one alone does not.
pub fn write_evtx(path: &Path, records: &[Record]) -> std::io::Result<()> {
    write(path, records, false)
}

/// As `write_evtx`, with the event and record numbers as text. That is how they
/// lie in the log of a machine that others forward to, so its fields should be
/// `Text` too.
pub fn write_forwarded_evtx(path: &Path, records: &[Record]) -> std::io::Result<()> {
    write(path, records, true)
}

fn write(path: &Path, records: &[Record], forwarded: bool) -> std::io::Result<()> {
    let mut chunks = vec![Chunk::new(1, forwarded)];
    for (i, r) in records.iter().enumerate() {
        let id = i as u64 + 1;
        if !chunks.last_mut().expect("one").push(id, r) {
            let mut fresh = Chunk::new(id, forwarded);
            assert!(fresh.push(id, r), "record {id} does not fit in a chunk");
            chunks.push(fresh);
        }
    }
    let mut out = vec![0u8; 4096];
    put(&mut out, 0, b"ElfFile\0");
    put(&mut out, 16, &(chunks.len() as u64 - 1).to_le_bytes()); // last chunk
    put(&mut out, 24, &(records.len() as u64 + 1).to_le_bytes()); // next record
    put(&mut out, 32, &128u32.to_le_bytes()); // header size
    put(&mut out, 36, &1u16.to_le_bytes()); // minor version
    put(&mut out, 38, &3u16.to_le_bytes()); // major version
    put(&mut out, 40, &4096u16.to_le_bytes()); // header block size
    put(&mut out, 42, &(chunks.len() as u16).to_le_bytes());
    put(&mut out, 120, &4u32.to_le_bytes()); // NO_CRC32
    for c in chunks {
        out.extend(c.finish());
    }
    std::fs::write(path, out)
}

fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
    buf[at..at + bytes.len()].copy_from_slice(bytes);
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// What decides a record's template: its program, whether it names its machine,
/// and its fields' names, types and repeats.
type Shape = (Option<String>, bool, Vec<(String, u8, usize)>);

struct Chunk {
    buf: Vec<u8>,
    forwarded: bool,
    first: u64,
    last: u64,
    last_at: usize,
    /// Where each template was defined. As in a real log, the first record of
    /// a shape defines it and later ones in the chunk refer back.
    templates: Vec<(Shape, u32)>,
}

impl Chunk {
    fn new(first: u64, forwarded: bool) -> Chunk {
        Chunk {
            buf: vec![0; CHUNK_HEADER],
            forwarded,
            first,
            last: first,
            last_at: 0,
            templates: Vec::new(),
        }
    }

    fn u16(&mut self, n: u16) {
        self.buf.extend(n.to_le_bytes());
    }

    fn u32(&mut self, n: u32) {
        self.buf.extend(n.to_le_bytes());
    }

    /// False, with nothing written, if the record does not fit.
    fn push(&mut self, id: u64, r: &Record) -> bool {
        let start = self.buf.len();
        let known = self.templates.len();
        self.u32(0x2a2a);
        self.u32(0); // size, below
        self.buf.extend(id.to_le_bytes());
        // Seconds between 1601 and 1970, then 100 ns units.
        let filetime = (r.system_time + 11_644_473_600) * 10_000_000;
        self.buf.extend(filetime.to_le_bytes());

        self.buf.extend([0x0f, 1, 1, 0, 0x0c, 1]);
        let shape: Shape = (
            r.program.map(str::to_string),
            r.computer.is_some(),
            r.data
                .iter()
                .map(|(n, f)| ((*n).to_string(), f.stored().0, f.times()))
                .collect(),
        );
        match self.templates.iter().find(|(s, _)| *s == shape) {
            Some(&(_, at)) => {
                self.u32(at);
                self.u32(at);
            }
            None => self.define(shape),
        }

        let mut values = vec![
            (0x06, r.event_id.to_le_bytes().to_vec()),
            (0x0a, id.to_le_bytes().to_vec()),
            (0x11, filetime.to_le_bytes().to_vec()),
        ];
        if self.forwarded {
            values[0] = (0x01, utf16(&r.event_id.to_string()));
            values[1] = (0x01, utf16(&id.to_string()));
        }
        values.extend(r.computer.map(|c| Field::Text(c).stored()));
        values.extend(r.data.iter().map(|(_, f)| f.stored()));
        self.u32(values.len() as u32);
        for (ty, v) in &values {
            self.u16(u16::try_from(v.len()).expect("a value is at most 64 KB"));
            self.buf.extend([*ty, 0]);
        }
        for (_, v) in &values {
            self.buf.extend(v);
        }
        self.buf.push(0);

        let size = (self.buf.len() + 4 - start).next_multiple_of(8);
        self.buf.resize(start + size - 4, 0);
        self.u32(size as u32);
        put(&mut self.buf, start + 4, &(size as u32).to_le_bytes());
        if self.buf.len() > CHUNK {
            self.buf.truncate(start);
            self.templates.truncate(known);
            return false;
        }
        (self.last, self.last_at) = (id, start);
        true
    }

    /// A template, inline where it is first used.
    fn define(&mut self, shape: Shape) {
        let at = self.buf.len() as u32 + 8;
        self.u32(at); // template id
        self.u32(at); // where the definition is: right here
        self.u32(0); // next template
        let mut guid = [0u8; 16];
        put(&mut guid, 0, &at.to_le_bytes());
        self.buf.extend(guid);
        let size_at = self.buf.len();
        self.u32(0);
        self.buf.extend([0x0f, 1, 1, 0]);
        self.open("Event", None);
        self.open("System", None);
        if let Some(program) = &shape.0 {
            self.open("Provider", Some("Name"));
            self.literal(program);
            self.buf.push(0x03);
        }
        let (event, number) = if self.forwarded {
            (0x01, 0x01)
        } else {
            (0x06, 0x0a)
        };
        self.element("EventID", 0, event);
        self.element("EventRecordID", 1, number);
        if shape.1 {
            self.element("Computer", 3, 0x01);
        }
        self.open("TimeCreated", Some("SystemTime"));
        self.substitute(2, 0x11);
        self.buf.extend([0x02, 0x04]);
        self.buf.push(0x04);
        self.open("EventData", None);
        for (i, (name, ty, times)) in shape.2.iter().enumerate() {
            self.open("Data", Some("Name"));
            self.literal(name);
            self.buf.push(0x02);
            for _ in 0..*times {
                self.substitute(3 + u16::from(shape.1) + i as u16, *ty);
            }
            self.buf.push(0x04);
        }
        self.buf.extend([0x04, 0x04, 0x00]);
        let size = (self.buf.len() - size_at - 4) as u32;
        put(&mut self.buf, size_at, &size.to_le_bytes());
        self.templates.push((shape, at));
    }

    /// An element start. With an attribute it is left open at the value, for
    /// the caller to write and close.
    fn open(&mut self, name: &str, attribute: Option<&str>) {
        self.buf.push(if attribute.is_some() { 0x41 } else { 0x01 });
        self.u16(0xffff); // no dependency
        self.u32(0);
        self.name(name);
        match attribute {
            Some(a) => {
                self.u32(0);
                self.buf.push(0x06);
                self.name(a);
            }
            None => self.buf.push(0x02),
        }
    }

    fn element(&mut self, name: &str, id: u16, ty: u8) {
        self.open(name, None);
        self.substitute(id, ty);
        self.buf.push(0x04);
    }

    /// Text that is the same in every record of the template.
    fn literal(&mut self, text: &str) {
        let text = utf16(text);
        self.buf.extend([0x05, 0x01]);
        self.u16((text.len() / 2) as u16);
        self.buf.extend(text);
    }

    fn substitute(&mut self, id: u16, ty: u8) {
        self.buf.push(0x0d);
        self.u16(id);
        self.buf.push(ty);
    }

    fn name(&mut self, name: &str) {
        let at = self.buf.len() as u32 + 4;
        self.u32(at);
        self.u32(0);
        self.u16(0); // hash: the reader does not check it
        self.u16(name.len() as u16);
        self.buf.extend(utf16(name));
        self.u16(0);
    }

    fn finish(mut self) -> Vec<u8> {
        let free = self.buf.len() as u32;
        self.buf.resize(CHUNK, 0);
        let (first, last, last_at) = (self.first, self.last, self.last_at as u32);
        put(&mut self.buf, 0, b"ElfChnk\0");
        for (at, n) in [(8, first), (16, last), (24, first), (32, last)] {
            put(&mut self.buf, at, &n.to_le_bytes());
        }
        put(&mut self.buf, 40, &128u32.to_le_bytes()); // header size
        put(&mut self.buf, 44, &last_at.to_le_bytes());
        put(&mut self.buf, 48, &free.to_le_bytes());
        self.buf
    }
}
