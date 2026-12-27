//! Container files built to break the reader. Each is a few hundred bytes, or
//! a megabyte where the point is depth, and each used to crash the process or
//! make it allocate gigabytes. A stack overflow or a failed allocation aborts
//! the whole test binary, so finishing at all is half of what these check.

use aetia_cadets::RecordStream;
use aetia_model::SourceError;
use apache_avro::types::Value;

/// Avro's zigzag varint.
fn long(n: i64) -> Vec<u8> {
    let mut z = ((n << 1) ^ (n >> 63)) as u64;
    let mut out = Vec::new();
    while z > 127 {
        out.push(z as u8 | 128);
        z >>= 7;
    }
    out.push(z as u8);
    out
}

fn bytes(b: &[u8]) -> Vec<u8> {
    let mut out = long(b.len() as i64);
    out.extend(b);
    out
}

/// A container written by hand: no Avro writer would produce these.
fn open(name: &str, schema: &str, count: i64, block: &[u8]) -> Result<RecordStream, SourceError> {
    let mut f = b"Obj\x01".to_vec();
    f.extend(long(1));
    f.extend(bytes(b"avro.schema"));
    f.extend(bytes(schema.as_bytes()));
    f.extend(long(0));
    f.extend([b'S'; 16]);
    f.extend(long(count));
    f.extend(bytes(block));
    f.extend([b'S'; 16]);
    let dir = std::env::temp_dir().join("aetia-cadets-hostile");
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join(format!("{name}.bin"));
    std::fs::write(&path, f).expect("write");
    RecordStream::open(&path, None)
}

fn record(field: &str) -> String {
    format!(r#"{{"type":"record","name":"R","fields":[{{"name":"f","type":{field}}}]}}"#)
}

fn refused_at_open(name: &str, schema: &str, block: &[u8]) -> String {
    match open(name, schema, 1, block) {
        Err(SourceError::Malformed { reason, .. }) => reason,
        other => panic!("{name}: expected a refusal at open, got {other:?}"),
    }
}

/// The stream opens, its first record is an error, and nothing follows.
fn refused_on_read(name: &str, schema: &str, block: &[u8]) -> String {
    let mut s = open(name, schema, 1, block).expect("the schema itself is fine");
    let reason = match s.next() {
        Some(Err(SourceError::Malformed { reason, .. })) => reason,
        other => panic!("{name}: expected a malformed record, got {other:?}"),
    };
    assert!(s.next().is_none(), "{name}: the stream ends at the error");
    reason
}

#[test]
fn a_record_that_contains_itself_is_refused_before_a_record_is_read() {
    let e = refused_at_open("self", &record(r#""R""#), &[0]);
    assert!(e.contains("nests more than"), "{e}");
}

#[test]
fn a_million_nested_records_are_an_error_and_not_a_stack_overflow() {
    let mut block = [2].repeat(1_000_000); // branch 1, `R`, each time
    block.push(0);
    let e = refused_on_read("nested", &record(r#"["null","R"]"#), &block);
    assert!(e.contains("recursion depth"), "{e}");
}

#[test]
fn a_count_or_a_size_with_nothing_behind_it_allocates_nothing() {
    let mut block = long(1 << 29);
    block.push(0);
    let items = r#"{"type":"array","items":"null"}"#;
    let e = refused_at_open("nulls", &record(items), &block);
    assert!(e.contains("takes no bytes"), "{e}");
    let items = r#"{"type":"array","items":"long"}"#;
    refused_on_read("count", &record(items), &block);
    for size in [1u64 << 40, 1 << 62] {
        let fixed = format!(r#"{{"type":"fixed","name":"F","size":{size}}}"#);
        refused_on_read("fixed", &record(&fixed), &[0]);
    }
}

#[test]
fn a_string_cut_off_by_the_end_of_its_block_is_an_error_and_not_a_null() {
    let mut block = long(50);
    block.extend(b"abc");
    refused_on_read("cut", &record(r#""string""#), &block);
}

#[test]
fn a_record_may_not_ask_for_more_than_sixty_four_megabytes() {
    let mut block = long(65 << 20);
    block.extend(b"abc");
    let e = refused_on_read("large", &record(r#""string""#), &block);
    assert!(
        e.contains("67108864"),
        "the adapter's limit, not the decoder's: {e}"
    );
}

/// CDM's `Value` can hold an array of `Value`, so depth is something a genuine
/// schema permits. This is the same nesting a real record has around it: the
/// envelope, an event, its parameters, then `depth` values inside one another.
fn nested_values(name: &str, depth: usize) -> Option<Result<(u64, Value), SourceError>> {
    let value = r#"{"type":"record","name":"Value","fields":[
        {"name":"components","type":["null",{"type":"array","items":"Value"}]}]}"#;
    let event = format!(
        r#"{{"type":"record","name":"Event","fields":[
            {{"name":"parameters","type":["null",{{"type":"array","items":{value}}}]}}]}}"#
    );
    let schema = format!(
        r#"{{"type":"record","name":"TCCDMDatum","fields":[{{"name":"datum","type":[{event}]}}]}}"#
    );
    let mut block = vec![0]; // `Event`
    block.extend([2, 2].repeat(depth)); // branch 1, one item
    block.push(0); // the innermost value holds null
    block.extend([0].repeat(depth)); // the end of each array
    open(name, &schema, 1, &block).expect("opens").next()
}

#[test]
fn values_inside_values_are_read_to_six_deep() {
    let six = nested_values("six", 6).expect("one record");
    assert!(six.is_ok(), "{six:?}");
    let e = nested_values("ten", 10).expect("one record").unwrap_err();
    assert!(e.to_string().contains("recursion depth"), "{e}");
}
