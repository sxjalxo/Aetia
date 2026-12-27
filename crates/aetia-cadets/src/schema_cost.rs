//! What a schema can make the decoder do without reading a byte.
//!
//! A container carries its own schema, so an attacker writes both halves of the
//! input. The decoder bounds what ONE record may allocate and how deep it may
//! nest. It does not bound a schema under which every record is that expensive:
//! a record type whose fields are two of the next, sixteen times over, holds
//! 65,536 values and occupies no input at all. A file of a few kilobytes could
//! then keep a read busy for days.
//!
//! So the ratio is settled once, at open: no point in the schema may demand
//! more than `MAX_COST` of work before the next byte is read. After that the
//! work is linear in the input.

use std::collections::HashSet;

use apache_avro::schema::{FixedSchema, NamesRef, ResolvedSchema};
use apache_avro::Schema;

/// Values built plus bytes of names copied, between one input byte and the
/// next. The schema the E3 files carry peaks at 217.
const MAX_COST: usize = 4 * 1024;

/// Records nested in records with nothing read in between. Also what stops a
/// record that contains itself, which no finite input could encode.
const MAX_NESTING: usize = 32;

/// Refuse a schema that asks for unbounded work. The error is the reason.
pub(crate) fn check(schema: &Schema) -> Result<(), String> {
    let resolved = ResolvedSchema::try_from(schema).map_err(|e| e.to_string())?;
    let mut walk = Walk {
        names: resolved.get_names(),
        pending: Vec::new(),
        seen: HashSet::new(),
    };
    walk.start(schema, None, true);
    while let Some(p) = walk.pending.pop() {
        let mut cost = 0;
        let reads = walk.visit(p.schema, p.namespace.as_deref(), 0, &mut cost)?;
        if p.must_read && !reads {
            return Err(
                "the schema has a record or an array item that takes no bytes, so a count alone could ask for any number of them".to_string(),
            );
        }
    }
    Ok(())
}

/// A place decoding arrives at having just read a byte.
struct Pending<'s> {
    schema: &'s Schema,
    namespace: Option<String>,
    /// It is repeated by a count, so each repetition has to take a byte.
    must_read: bool,
}

struct Walk<'s, 'n> {
    names: &'n NamesRef<'s>,
    pending: Vec<Pending<'s>>,
    /// By address, after following references: a schema is a finite tree and a
    /// name has one definition, so a type is visited once however many places
    /// refer to it, and a recursive one does not loop.
    seen: HashSet<(*const Schema, bool)>,
}

impl<'s> Walk<'s, '_> {
    fn start(&mut self, schema: &'s Schema, namespace: Option<&str>, must_read: bool) {
        // An undefined name stays as it is, for `visit` to refuse.
        if let Schema::Ref { name } = schema {
            let name = name.fully_qualified_name(namespace);
            if let Some(&target) = self.names.get(name.as_ref()) {
                return self.start(target, name.namespace(), must_read);
            }
        }
        if self.seen.insert((std::ptr::from_ref(schema), must_read)) {
            self.pending.push(Pending {
                schema,
                namespace: namespace.map(str::to_string),
                must_read,
            });
        }
    }

    /// Add up what `schema` costs before a byte must be read, and say whether
    /// decoding it reads one at all. What lies beyond a union's index or an
    /// array's count is left for its own visit, because those are a byte each.
    fn visit(
        &mut self,
        schema: &'s Schema,
        namespace: Option<&str>,
        nesting: usize,
        cost: &mut usize,
    ) -> Result<bool, String> {
        if nesting > MAX_NESTING {
            return Err(format!(
                "the schema nests more than {MAX_NESTING} records with nothing read in between"
            ));
        }
        let mut charge = |n: usize| {
            *cost = cost.saturating_add(n);
            if *cost > MAX_COST {
                return Err(format!(
                    "the schema asks for more than {MAX_COST} values and name bytes from a single input byte"
                ));
            }
            Ok(())
        };
        charge(1)?;
        match schema {
            Schema::Null | Schema::Fixed(FixedSchema { size: 0, .. }) => Ok(false),
            Schema::Union(u) => {
                for v in u.variants() {
                    self.start(v, namespace, false);
                }
                Ok(true)
            }
            Schema::Array(a) => {
                self.start(&a.items, namespace, true);
                Ok(true)
            }
            Schema::Map(m) => {
                // An entry's key is a string, which takes a byte by itself.
                self.start(&m.types, namespace, false);
                Ok(true)
            }
            Schema::Enum(e) => {
                charge(e.symbols.iter().map(String::len).max().unwrap_or(0))?;
                Ok(true)
            }
            Schema::Record(r) => {
                let name = r.name.fully_qualified_name(namespace);
                let mut reads = false;
                for f in &r.fields {
                    *cost = cost.saturating_add(f.name.len());
                    reads |= self.visit(&f.schema, name.namespace(), nesting + 1, cost)?;
                }
                Ok(reads)
            }
            Schema::Ref { name } => {
                let name = name.fully_qualified_name(namespace);
                let Some(&target) = self.names.get(name.as_ref()) else {
                    return Err(format!(
                        "the schema refers to {name}, which it never defines"
                    ));
                };
                self.visit(target, name.namespace(), nesting + 1, cost)
            }
            _ => Ok(true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(json: &str) -> Result<(), String> {
        check(&Schema::parse_str(json).expect("parses"))
    }

    fn record(name: &str, fields: &[(&str, &str)]) -> String {
        let f: Vec<String> = fields
            .iter()
            .map(|(n, t)| format!(r#"{{"name":"{n}","type":{t}}}"#))
            .collect();
        format!(
            r#"{{"type":"record","name":"{name}","namespace":"ns","fields":[{}]}}"#,
            f.join(",")
        )
    }

    #[test]
    fn a_record_that_doubles_at_every_level_is_refused() {
        let mut t = r#""null""#.to_string();
        for i in 0..16 {
            let again = if i == 0 {
                r#""null""#.to_string()
            } else {
                format!(r#""ns.R{}""#, i - 1)
            };
            t = record(&format!("R{i}"), &[("a", &t), ("b", &again)]);
        }
        let e = verdict(&record("Top", &[("n", r#""long""#), ("x", &t)])).unwrap_err();
        assert!(e.contains("single input byte"), "{e}");
    }

    #[test]
    fn a_record_that_contains_itself_is_refused_only_when_unconditional() {
        let e = verdict(&record("R", &[("n", r#""long""#), ("r", r#""ns.R""#)])).unwrap_err();
        assert!(e.contains("nests more than"), "{e}");
        // CDM's own `Value` has this shape: each level costs an index byte.
        let list = record("R", &[("r", r#"["null",{"type":"array","items":"ns.R"}]"#)]);
        assert_eq!(verdict(&list), Ok(()));
    }

    #[test]
    fn something_repeated_by_a_count_has_to_take_a_byte() {
        for zero in [r#""null""#, r#"{"type":"fixed","name":"F","size":0}"#] {
            let e = verdict(zero).unwrap_err();
            assert!(e.contains("takes no bytes"), "{e}");
            let array = format!(r#"{{"type":"array","items":{zero}}}"#);
            let e = verdict(&array).unwrap_err();
            assert!(e.contains("takes no bytes"), "{e}");
        }
        // A union branch is not repeated by a count, and a map has its keys.
        assert_eq!(verdict(r#"["null","long"]"#), Ok(()));
        assert_eq!(verdict(r#"{"type":"map","values":"null"}"#), Ok(()));
    }

    #[test]
    fn a_long_name_copied_into_every_record_is_refused() {
        let long = "n".repeat(MAX_COST);
        assert!(verdict(&record("R", &[(&long, r#""long""#)])).is_err());
        let e = format!(r#"{{"type":"enum","name":"E","symbols":["{long}"]}}"#);
        assert!(verdict(&e).is_err());
    }
}
