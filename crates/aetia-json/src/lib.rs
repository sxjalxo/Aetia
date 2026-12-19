//! Key-sorted JSON rendering.
//!
//! aetia's machine output has always had alphabetically ordered object keys,
//! because `serde_json::Map` is a `BTreeMap` unless the `preserve_order`
//! feature is on. That feature is switched on workspace-wide by any crate that
//! asks for it, and `evtx` does, so the ordering was an accident of the
//! dependency graph. Rendering through here makes it a property of this
//! crate instead.
//!
//! This lives in its own small crate because two crates that cannot see each
//! other need it (`aetia-cli` for query and inspect output, `aetia-bench` for
//! the committed baseline), and `aetia-model` is reserved for data contracts.
//! `tests/no_bare_pretty_print.rs` fails if any other crate pretty-prints a
//! `Value` without going through here.
//!
//! Typed structs are unaffected either way: their field order comes from the
//! declaration.

use serde_json::{Map, Value};

fn sorted(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                out.insert(k.clone(), sorted(&m[k]));
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(sorted).collect()),
        other => other.clone(),
    }
}

/// Pretty JSON with every object's keys in sorted order, whatever the
/// `serde_json` feature set.
pub fn to_string_pretty_sorted(v: &Value) -> String {
    serde_json::to_string_pretty(&sorted(v)).expect("json")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins the helper's behaviour, not the feature: whatever order keys were
    /// inserted in, at two depths and inside an array, they render sorted.
    /// Whether an UNPROTECTED site exists is the job of the lint test in
    /// `tests/no_bare_pretty_print.rs`.
    #[test]
    fn keys_render_sorted_however_they_were_inserted() {
        let mut inner = Map::new();
        inner.insert("z".into(), Value::from(1));
        inner.insert("a".into(), Value::from(2));
        let mut top = Map::new();
        top.insert("m".into(), Value::Array(vec![Value::Object(inner)]));
        top.insert("b".into(), Value::from(true));
        let s = to_string_pretty_sorted(&Value::Object(top));
        let pos = |k: &str| s.find(&format!("\"{k}\"")).unwrap();
        assert!(pos("b") < pos("m"), "{s}");
        assert!(pos("a") < pos("z"), "{s}");
    }
}
