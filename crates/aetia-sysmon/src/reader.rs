use std::collections::VecDeque;
use std::sync::Arc;

use evtx::err::EvtxError;
use evtx::{EvtxParser, ParserSettings};

/// A record the reader could not turn into JSON. Iteration continues past it.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    #[error("evtx record {record_id} is unreadable: {detail}")]
    Unreadable { record_id: u64, detail: String },
    /// A failure the parser reported against no record id: a damaged record
    /// header, or a whole chunk that would not load. Never given an invented
    /// id, because a wrong id sends an investigator to the wrong record.
    #[error("evtx data is unreadable and has no record id: {detail}")]
    Unlocated { detail: String },
}

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("not a readable evtx file: {0}")]
    NotReadable(String),
}

/// The error and every cause beneath it. thiserror's top-level message for a
/// wrapper such as `FailedToReadRecordAt` omits its inner cause, which is the
/// part that says why the record was bad.
fn full_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

fn classify(e: EvtxError) -> RecordError {
    match e {
        EvtxError::FailedToParseRecord { record_id, source } => RecordError::Unreadable {
            record_id,
            detail: source.to_string(),
        },
        // The crate's catch-all for a construct it has not implemented; it
        // must be counted, not dropped.
        EvtxError::Unimplemented { name } => RecordError::Unlocated {
            detail: format!("unimplemented: {name}"),
        },
        other => RecordError::Unlocated {
            detail: full_chain(&other),
        },
    }
}

/// The one place the parser configuration is chosen, so a test can pin it.
fn parser_settings() -> ParserSettings {
    ParserSettings::default().separate_json_attributes(true)
}

/// Records as JSON values, in file order.
///
/// `separate_json_attributes(true)` keeps XML attributes addressable rather
/// than merged into their element, which the `EventID` pointer depends on.
///
/// The `evtx` record iterators borrow the parser, so they cannot be returned
/// from here. This walks the parser's owned chunk iterator instead and holds
/// one chunk's records at a time (a chunk is 64 KiB), so memory stays bounded
/// by the chunk rather than by the file.
///
/// A failure at chunk level (a chunk that will not load or parse) yields ONE
/// error for the whole chunk, which may have held many records. Callers that
/// count errors therefore count failures, not lost records: `unreadable` is a
/// lower bound on the records lost.
pub fn records(
    path: &std::path::Path,
) -> Result<impl Iterator<Item = Result<serde_json::Value, RecordError>>, OpenError> {
    let settings = parser_settings();
    let parser = EvtxParser::from_path(path)
        .map_err(|e| OpenError::NotReadable(e.to_string()))?
        .with_configuration(settings.clone());
    Ok(into_values(parser, Arc::new(settings)))
}

fn into_values(
    parser: EvtxParser<std::fs::File>,
    settings: Arc<ParserSettings>,
) -> impl Iterator<Item = Result<serde_json::Value, RecordError>> {
    let mut chunks = parser.into_chunks();
    let mut pending: VecDeque<Result<serde_json::Value, RecordError>> = VecDeque::new();
    std::iter::from_fn(move || loop {
        if let Some(item) = pending.pop_front() {
            return Some(item);
        }
        match chunks.next()? {
            Err(e) => pending.push_back(Err(classify(e))),
            Ok(mut data) => match data.parse(Arc::clone(&settings)) {
                Err(e) => pending.push_back(Err(RecordError::Unlocated {
                    detail: e.to_string(),
                })),
                Ok(mut chunk) => {
                    for rec in chunk.iter() {
                        pending.push_back(
                            rec.and_then(|r| r.into_json_value())
                                .map(|r| r.data)
                                .map_err(classify),
                        );
                    }
                }
            },
        }
    })
}

/// Writes the smallest file the parser accepts as evtx: a 4096-byte file
/// header and no chunks, so zero records.
///
/// Public as fixture and test support, like the CADETS `write_ocf`. It exists
/// so the build path can be exercised end to end without vendoring a real
/// log; real Sysmon logs are validated separately and never committed.
pub fn write_empty_evtx(path: &std::path::Path) -> std::io::Result<()> {
    let mut h = vec![0u8; 4096];
    h[..8].copy_from_slice(b"ElfFile\0");
    h[32..36].copy_from_slice(&128u32.to_le_bytes()); // header size
    h[36..38].copy_from_slice(&1u16.to_le_bytes()); // minor
    h[38..40].copy_from_slice(&3u16.to_le_bytes()); // major
    h[40..42].copy_from_slice(&4096u16.to_le_bytes()); // header block size
    h[120..124].copy_from_slice(&4u32.to_le_bytes()); // NO_CRC32
    std::fs::write(path, h)
}

/// Like `write_empty_evtx`, plus one chunk holding two records (ids 1 and 2)
/// whose headers are sound and whose BinXML is garbage. Two, so a reader that
/// stops at its first failure is distinguishable from one that continues. A chunk of zeros would not do:
/// the parser reads that as unallocated space, which is correct and counts
/// nothing.
pub fn write_damaged_evtx(path: &std::path::Path) -> std::io::Result<()> {
    write_empty_evtx(path)?;
    let mut bytes = std::fs::read(path)?;
    let mut chunk = vec![0u8; 65536];
    chunk[..8].copy_from_slice(b"ElfChnk\0");
    chunk[8..16].copy_from_slice(&1u64.to_le_bytes()); // first record number
    chunk[16..24].copy_from_slice(&2u64.to_le_bytes()); // last record number
    chunk[24..32].copy_from_slice(&1u64.to_le_bytes()); // first record id
    chunk[32..40].copy_from_slice(&2u64.to_le_bytes()); // last record id
    chunk[40..44].copy_from_slice(&128u32.to_le_bytes()); // header size
    chunk[44..48].copy_from_slice(&552u32.to_le_bytes()); // last record offset
    chunk[48..52].copy_from_slice(&592u32.to_le_bytes()); // free space offset
    for (n, at) in [(1u64, 512usize), (2, 552)] {
        let rec = &mut chunk[at..at + 40];
        rec[..4].copy_from_slice(&[0x2a, 0x2a, 0x00, 0x00]);
        rec[4..8].copy_from_slice(&40u32.to_le_bytes());
        rec[8..16].copy_from_slice(&n.to_le_bytes());
        rec[16..24].copy_from_slice(&132_000_000_000_000_000u64.to_le_bytes());
        rec[24..36].fill(0xEE);
        rec[36..40].copy_from_slice(&40u32.to_le_bytes());
    }
    bytes.extend(chunk);
    std::fs::write(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `events` reads `EventID` as a bare number and the record time from
    /// `TimeCreated_attributes`; both shapes exist only when attributes are
    /// separated. Merged, `EventID` becomes an object and every record would
    /// map as having no event id.
    #[test]
    fn attributes_are_separated_so_the_event_id_pointer_reads_a_number() {
        assert_eq!(
            parser_settings(),
            ParserSettings::default().separate_json_attributes(true)
        );
        assert_ne!(parser_settings(), ParserSettings::default());
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("aetia-sysmon-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d.join(name)
    }

    #[test]
    fn a_file_with_a_header_and_no_chunks_yields_no_records() {
        let p = tmp("empty.evtx");
        write_empty_evtx(&p).unwrap();
        assert_eq!(records(&p).expect("opens").count(), 0);
    }

    #[test]
    fn a_file_that_is_not_evtx_is_refused_rather_than_read_as_empty() {
        let p = tmp("not.evtx");
        std::fs::write(&p, b"this is plain text, not an event log").unwrap();
        assert!(matches!(records(&p), Err(OpenError::NotReadable(_))));
        assert!(records(&tmp("missing.evtx")).is_err());
    }

    #[test]
    fn a_record_that_fails_to_parse_carries_its_record_id() {
        let e = RecordError::Unreadable {
            record_id: 42,
            detail: "bad template".into(),
        };
        assert!(
            format!("{e}").contains("42"),
            "the id must reach the message: {e}"
        );
    }

    #[test]
    fn damaged_records_are_yielded_as_errors_with_their_ids_and_iteration_continues() {
        let p = tmp("damaged.evtx");
        write_damaged_evtx(&p).unwrap();
        let all: Vec<_> = records(&p).expect("opens").collect();
        assert_eq!(all.len(), 2, "the second record must still be reached");
        for (r, want) in all.iter().zip([1u64, 2]) {
            match r {
                Err(RecordError::Unreadable { record_id, .. }) if *record_id == want => {}
                other => panic!("expected Unreadable for record {want}, got {other:?}"),
            }
        }
    }

    #[derive(Debug, thiserror::Error)]
    #[error("outer failure")]
    struct Outer(#[source] Middle);

    #[derive(Debug, thiserror::Error)]
    #[error("middle failure")]
    struct Middle(#[source] std::io::Error);

    #[test]
    fn full_chain_joins_the_error_and_every_cause_beneath_it() {
        // Three levels, so a version that appends only the first `source()`
        // instead of looping to the end of the chain is caught.
        let e = Outer(Middle(std::io::Error::other("inner cause")));
        assert_eq!(full_chain(&e), "outer failure: middle failure: inner cause");
        // No cause: just the message.
        assert_eq!(full_chain(&std::io::Error::other("alone")), "alone");
    }
}
