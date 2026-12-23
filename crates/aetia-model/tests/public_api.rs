//! The public surface other crates depend on. A type that is `pub` inside a
//! private module is not reachable, and nothing inside the crate notices.

#[test]
fn a_void_read_can_be_named_and_built_from_outside_the_crate() {
    let v = aetia_model::VoidRead {
        input: "trace.avro".to_string(),
        reason: "the stream contradicted itself".to_string(),
    };
    let e = aetia_model::SourceError::Void(v);
    assert!(matches!(e, aetia_model::SourceError::Void(_)));
}
