use aetia_cadets::{variant, CadetsSource, CdmVersion, RecordStream};
use aetia_fixtures as fixtures;
use aetia_model::Source;
use apache_avro::types::Value;

fn tmpdir(name: &str) -> std::path::PathBuf {
    // Each test passes a unique name, so parallel tests never share a file.
    let dir = std::env::temp_dir().join("aetia-cadets-cdm20").join(name);
    std::fs::create_dir_all(&dir).expect("dir");
    dir
}

/// The union index under an envelope's `datum`, read off the decoded value
/// without consulting any branch table.
fn datum_index(envelope: &Value) -> u32 {
    let Value::Record(fields) = envelope else {
        panic!("expected an envelope record, got {envelope:?}");
    };
    match fields.iter().find(|(k, _)| k == "datum") {
        Some((_, Value::Union(index, _))) => *index,
        other => panic!("expected a union datum, got {other:?}"),
    }
}

#[test]
fn a_real_cdm20_union_resolves_by_index_not_by_name() {
    // The fixtures elsewhere are a map-of-map, so they name their branch in
    // the key and never touch the index table. This one is a genuine Avro
    // union, which is what an E5 container actually contains.
    let dir = tmpdir("cdm20-union");
    let p = fixtures::cdm20_minimal_trace(&dir).expect("fixture");
    let mut s = RecordStream::open(&p, None).expect("opens");
    assert_eq!(s.version(), CdmVersion::V20);

    let (_, v) = s.next().expect("a record").expect("decodes");
    assert_eq!(datum_index(&v), 11);
    let (name, _) = variant(&v, s.version()).expect("names its branch");
    // Index 11 under CDM20. If the CDM18 table were used this would read
    // "Event", which is exactly the silent misnaming the version gate exists
    // to prevent.
    assert_eq!(name, "SrcSinkObject");
}

#[test]
fn a_cdm20_source_names_itself_cadets20() {
    // The snapshot's source string is the only thing distinguishing an E5
    // build from an E3 one, since no schema version moves for this change.
    let dir = tmpdir("cdm20-name");
    let p = fixtures::cdm20_minimal_trace(&dir).expect("fixture");
    let s = CadetsSource::open(&[p], None).expect("opens");
    assert_eq!(s.name(), "cadets20");
}

#[test]
fn the_ipc_trace_decodes_to_the_records_it_claims() {
    // Every expected value here is written out, so a table that moved would
    // disagree with it rather than move it.
    let dir = tmpdir("cdm20-ipc-shape");
    let p = fixtures::cdm20_ipc_trace(&dir).expect("fixture");

    let records: Vec<(u32, String)> = RecordStream::open(&p, None)
        .expect("opens")
        .map(|r| {
            let (_, v) = r.expect("decodes");
            let (name, _) = variant(&v, CdmVersion::V20).expect("names its branch");
            (datum_index(&v), name.to_string())
        })
        .collect();
    let mut want = vec![(6, "IpcObject".to_string()); 9];
    want.push((4, "Subject".to_string()));
    want.push((12, "Event".to_string()));
    assert_eq!(records, want);

    // No record contradicts its own RecordType.
    let s = CadetsSource::open(&[p], None).expect("opens");
    assert_eq!(s.index_counts().records, 11);
    assert_eq!(s.index_counts().malformed, 0);
}
