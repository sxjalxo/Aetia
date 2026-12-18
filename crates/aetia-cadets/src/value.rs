use apache_avro::types::Value;

/// Read through a union to the value inside. Optional CDM fields are all
/// unions of `null` and something, and no caller should have to care.
fn unwrap_union(v: &Value) -> &Value {
    match v {
        Value::Union(_, inner) => unwrap_union(inner),
        other => other,
    }
}

/// A record's field by name, with any union transparently unwrapped.
///
/// A null union reads as `Some(&Value::Null)`, not `None`. To test presence,
/// use `as_*(..).is_some()`, not `field(..).is_some()`.
pub(crate) fn field<'v>(v: &'v Value, name: &str) -> Option<&'v Value> {
    match unwrap_union(v) {
        Value::Record(fields) => fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, val)| unwrap_union(val)),
        Value::Map(entries) => entries.get(name).map(unwrap_union),
        _ => None,
    }
}

/// A record field being read AS AN ATTRIBUTE: something that fills a
/// `NodeAttrs` slot, as opposed to a STRUCTURAL read that decides the
/// record's fate.
///
/// The inner value is unreachable except through `read`, and that is the
/// point: an attribute read cannot be written without stating, in the same
/// call, how a lost value is accounted for (`Acct::Count` or a named
/// `Acct::Exempt`). Every attribute read in `entity.rs` goes through it.
///
/// What the type does NOT guarantee: it cannot stop a new site from calling
/// `field` directly and bypassing the gate, since `field` stays available for
/// structural reads. The guarantee is that reading through `Attr` is never
/// silent, not that every read goes through `Attr`.
pub(crate) struct Attr<'v>(Option<&'v Value>);

/// Read a field as an attribute. A structural read calls `field` directly:
/// `uuid` and `type` decide whether the record maps at all, and their failures
/// are already counted as `unsupported`. Counting those as dropped values
/// would make a refused record indistinguishable from a kept one that lost a
/// field.
pub(crate) fn attr<'v>(v: &'v Value, name: &str) -> Attr<'v> {
    Attr(field(v, name))
}

/// How an attribute read is accounted for. No `Default`, and no third
/// variant: every call site states one of these.
pub(crate) enum Acct<'a> {
    /// Counted into this adapter's `AttrLoss`, reaching `values_dropped`.
    /// The second field is the accounting's `overflowed` flag.
    Count(&'a mut u64, &'a mut bool),
    /// Deliberately not counted here, carrying the reason that is not a loss.
    /// Grepping for constructions of `Acct::Exempt(` outside tests yields the
    /// COMPLETE list of reads this gate does not count, each carrying why
    /// that is not a loss at this site, which is the property this enum
    /// exists to provide: no read goes unaccounted in silence. A site's
    /// reason may be that the failure is counted elsewhere, as the event
    /// path's is in pass one.
    Exempt(&'static str),
}

impl<'v> Attr<'v> {
    /// Absent or explicitly null is not a loss and never counts -- `field`
    /// unwraps unions, so a union-wrapped null arrives as `Some(&Value::Null)`
    /// and is filtered here, before `f` runs. A present, non-null value that
    /// `f` cannot convert is a dropped value, accounted for as `acct` says.
    pub(crate) fn read<T>(
        self,
        acct: Acct<'_>,
        f: impl FnOnce(&'v Value) -> Option<T>,
    ) -> Option<T> {
        let v = self.0.filter(|v| !matches!(v, Value::Null))?;
        let out = f(v);
        if out.is_none() {
            match acct {
                Acct::Count(n, over) => match n.checked_add(1) {
                    Some(next) => *n = next,
                    None => *over = true,
                },
                // An exemption must say why the value is not a loss. An empty
                // reason is an undocumented drop wearing the exemption's name,
                // and this catches it at every site in debug and test builds.
                Acct::Exempt(reason) => debug_assert!(
                    !reason.is_empty(),
                    "an exemption must state why the value is not a loss"
                ),
            }
        }
        out
    }
}

/// A CDM `UUID` is `fixed(16)`. Sixteen bytes big-endian is exactly a `u128`,
/// which is what `EntityId` holds — so this conversion is lossless, and a
/// width other than sixteen is a decode failure rather than something to pad.
pub(crate) fn as_uuid(v: &Value) -> Option<u128> {
    match unwrap_union(v) {
        Value::Fixed(16, bytes) if bytes.len() == 16 => {
            let arr: [u8; 16] = bytes.as_slice().try_into().ok()?;
            Some(u128::from_be_bytes(arr))
        }
        _ => None,
    }
}

pub(crate) fn as_str(v: &Value) -> Option<&str> {
    match unwrap_union(v) {
        Value::String(s) => Some(s.as_str()),
        _ => None,
    }
}

pub(crate) fn as_i64(v: &Value) -> Option<i64> {
    match unwrap_union(v) {
        Value::Long(n) => Some(*n),
        Value::Int(n) => Some(i64::from(*n)),
        _ => None,
    }
}

pub(crate) fn as_i32(v: &Value) -> Option<i32> {
    match unwrap_union(v) {
        Value::Int(n) => Some(*n),
        Value::Long(n) => i32::try_from(*n).ok(),
        _ => None,
    }
}

pub(crate) fn as_enum(v: &Value) -> Option<&str> {
    match unwrap_union(v) {
        Value::Enum(_, symbol) => Some(symbol.as_str()),
        Value::String(s) => Some(s.as_str()),
        _ => None,
    }
}

/// The TCCDMDatum union's branch order, from the CDM18 schema. A decoded
/// `Value::Union` carries only its index, so this is the only way to name the
/// branch without re-parsing the schema at runtime.
pub const DATUM_BRANCHES: [&str; 16] = [
    "Host",
    "Principal",
    "ProvenanceTagNode",
    "Subject",
    "FileObject",
    "UnnamedPipeObject",
    "RegistryKeyObject",
    "PacketSocketObject",
    "NetFlowObject",
    "MemoryObject",
    "SrcSinkObject",
    "Event",
    "UnitDependency",
    "TimeMarker",
    "StartMarker",
    "EndMarker",
];

/// The bare type name from a fully qualified key. A field name never contains
/// a dot, so a key without one is not a branch.
fn bare_branch(key: &str) -> Option<&str> {
    key.contains('.')
        .then(|| key.rsplit('.').next().unwrap_or(key))
}

/// The `datum` branch: its bare record name and value.
///
/// Three shapes resolve here, in this order:
///
/// 1. The real `TCCDMDatum` envelope: a record with a `datum` field beside
///    `CDMVersion` and `source`. The field is found by name, never by position
///    or field count, because Avro puts no constraint on either. Its value is
///    the union, which resolves by rule 2.
/// 2. A decoded `Value::Union`, named by its index against `DATUM_BRANCHES`,
///    the CDM18 branch order.
/// 3. A single-field record or single-entry map keyed by the fully qualified
///    branch name, which is stripped to the bare name. This is what a reduced
///    fixture schema produces, where the datum is a map rather than a union.
///
/// The inner value is returned as-is, not unwrapped, so callers rely on the
/// accessors to unwrap it.
pub fn variant(v: &Value) -> Option<(&str, &Value)> {
    // The envelope carries the union one level down. Unwrapping it first means
    // the arms below see exactly what a bare datum would be.
    if let Value::Record(fields) = v {
        if let Some((_, datum)) = fields.iter().find(|(k, _)| k == "datum") {
            return variant(datum);
        }
    }
    match v {
        Value::Union(index, inner) => {
            let name = DATUM_BRANCHES.get(*index as usize)?;
            Some((name, inner))
        }
        Value::Record(fields) if fields.len() == 1 => {
            let (key, value) = &fields[0];
            Some((bare_branch(key)?, value))
        }
        // Fixtures are written as a map, so both shapes resolve identically.
        Value::Map(entries) if entries.len() == 1 => {
            let (key, value) = entries.iter().next()?;
            Some((bare_branch(key)?, value))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apache_avro::types::Value;

    fn rec(fields: Vec<(&str, Value)>) -> Value {
        Value::Record(
            fields
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    #[test]
    fn a_field_is_found_by_name() {
        let r = rec(vec![
            ("a", Value::Long(1)),
            ("b", Value::String("x".into())),
        ]);
        assert_eq!(as_i64(field(&r, "a").unwrap()), Some(1));
        assert_eq!(as_str(field(&r, "b").unwrap()), Some("x"));
        assert!(field(&r, "missing").is_none());
    }

    /// Optional CDM fields are unions, and a caller should not have to care.
    #[test]
    fn a_union_wrapped_field_reads_through_transparently() {
        let r = rec(vec![(
            "cmdLine",
            Value::Union(1, Box::new(Value::String("wget http://host/x".into()))),
        )]);
        assert_eq!(
            as_str(field(&r, "cmdLine").unwrap()),
            Some("wget http://host/x")
        );
    }

    #[test]
    fn a_null_union_reads_as_absent() {
        let r = rec(vec![("cmdLine", Value::Union(0, Box::new(Value::Null)))]);
        assert_eq!(as_str(field(&r, "cmdLine").unwrap()), None);
    }

    #[test]
    fn a_sixteen_byte_fixed_decodes_big_endian() {
        let bytes: Vec<u8> = (1..=16).collect();
        let v = Value::Fixed(16, bytes.clone());
        let want = u128::from_be_bytes(bytes.try_into().unwrap());
        assert_eq!(as_uuid(&v), Some(want));
        assert_eq!(as_uuid(&v), Some(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10));
    }

    #[test]
    fn a_wrong_width_fixed_is_rejected_rather_than_padded() {
        assert_eq!(as_uuid(&Value::Fixed(8, vec![0; 8])), None);
        assert_eq!(as_uuid(&Value::Bytes(vec![0; 16])), None);
    }

    #[test]
    fn an_enum_reads_as_its_symbol() {
        assert_eq!(
            as_enum(&Value::Enum(3, "EVENT_WRITE".into())),
            Some("EVENT_WRITE")
        );
    }

    #[test]
    fn a_union_branch_reports_the_bare_record_name() {
        let inner = rec(vec![("uuid", Value::Fixed(16, vec![0; 16]))]);
        let datum = Value::Union(3, Box::new(inner.clone()));
        // Index 3 is `Subject` in the CDM18 datum branch order.
        let (name, _) = variant(&datum).expect("indexed branch");
        assert_eq!(name, "Subject");
        assert!(
            variant(&Value::Union(99, Box::new(inner.clone()))).is_none(),
            "out-of-range index"
        );

        let named = rec(vec![(
            "com.bbn.tc.schema.avro.cdm18.Subject",
            inner.clone(),
        )]);
        let (name, _) = variant(&named).expect("named branch");
        assert_eq!(name, "Subject", "the namespace is stripped");

        // A single-entry map resolves the same way, which is the shape the
        // fixtures use.
        let as_map = Value::Map(std::collections::HashMap::from([(
            "com.bbn.tc.schema.avro.cdm18.FileObject".to_string(),
            inner,
        )]));
        assert_eq!(variant(&as_map).expect("map branch").0, "FileObject");
    }

    /// The shape a real CDM18 file decodes to: a three-field `TCCDMDatum`
    /// record. Nothing may depend on the field count or on `datum` coming
    /// first — Avro constrains neither.
    #[test]
    fn the_real_three_field_envelope_resolves_to_its_datum_branch() {
        let inner = rec(vec![("uuid", Value::Fixed(16, vec![0; 16]))]);
        let datum = || Value::Union(11, Box::new(inner.clone()));
        let version = || Value::String("18".into());
        let source = || Value::Enum(3, "SOURCE_FREEBSD_DTRACE_CADETS".into());

        for fields in [
            vec![
                ("datum", datum()),
                ("CDMVersion", version()),
                ("source", source()),
            ],
            // Field order is not a decoding contract.
            vec![
                ("source", source()),
                ("CDMVersion", version()),
                ("datum", datum()),
            ],
        ] {
            let envelope = rec(fields);
            let (name, value) = variant(&envelope).expect("envelope");
            assert_eq!(name, "Event", "index 11 is Event");
            assert_eq!(value, &inner);
        }

        // A record with no `datum` field and more than one field is still not
        // a branch.
        assert!(variant(&rec(vec![("CDMVersion", version()), ("source", source())])).is_none());
    }

    #[test]
    fn a_single_field_record_without_a_qualified_key_is_not_a_branch() {
        let r = rec(vec![("uuid", Value::Fixed(16, vec![0; 16]))]);
        assert!(variant(&r).is_none());
        let m = Value::Map(std::collections::HashMap::from([(
            "uuid".to_string(),
            Value::Fixed(16, vec![0; 16]),
        )]));
        assert!(variant(&m).is_none());
    }

    /// `apache-avro` gives no type name for a union, so a reorder of the
    /// hand-copied constant would misname records silently. Pinning the
    /// positions that matter catches a transposition.
    #[test]
    fn the_datum_branch_order_is_pinned() {
        assert_eq!(DATUM_BRANCHES.len(), 16);
        let at = |name: &str| DATUM_BRANCHES.iter().position(|b| *b == name);
        assert_eq!(at("Host"), Some(0));
        assert_eq!(at("Subject"), Some(3));
        assert_eq!(at("FileObject"), Some(4));
        assert_eq!(at("NetFlowObject"), Some(8));
        assert_eq!(at("Event"), Some(11));
        assert_eq!(at("EndMarker"), Some(15));
    }

    /// Absence is not loss, in either of its two spellings: a field the record
    /// omits, and a field the producer wrote as null. `field` unwraps unions,
    /// so a union-wrapped null arrives here as `Some(&Value::Null)` and must
    /// be filtered before the converter ever runs.
    #[test]
    fn an_absent_or_null_attribute_is_not_counted() {
        let mut n = 0u64;
        let mut over = false;
        let r = rec(vec![("cmdLine", Value::Union(0, Box::new(Value::Null)))]);

        assert_eq!(
            attr(&r, "cmdLine").read(Acct::Count(&mut n, &mut over), as_str),
            None
        );
        assert_eq!(n, 0, "an explicit null is absence, not loss");

        assert_eq!(
            attr(&r, "noSuchField").read(Acct::Count(&mut n, &mut over), as_str),
            None
        );
        assert_eq!(n, 0, "an absent field is absence, not loss");
        assert!(!over);
    }

    /// A present, non-null value the converter cannot use is the one case that
    /// counts, and it counts once per read.
    #[test]
    fn a_present_unconvertible_attribute_counts_once_per_read() {
        let mut n = 0u64;
        let mut over = false;
        let r = rec(vec![("cmdLine", Value::Long(7))]);

        assert_eq!(
            attr(&r, "cmdLine").read(Acct::Count(&mut n, &mut over), as_str),
            None
        );
        assert_eq!(n, 1);

        assert_eq!(
            attr(&r, "cmdLine").read(Acct::Count(&mut n, &mut over), as_str),
            None
        );
        assert_eq!(n, 2, "each read of an unusable value is its own loss");
    }

    /// A value that converts is not a loss.
    #[test]
    fn a_usable_attribute_counts_nothing() {
        let mut n = 0u64;
        let mut over = false;
        let r = rec(vec![("cmdLine", Value::String("wget".into()))]);
        assert_eq!(
            attr(&r, "cmdLine").read(Acct::Count(&mut n, &mut over), as_str),
            Some("wget")
        );
        assert_eq!(n, 0);
    }

    /// An exemption touches no counter, which is the whole of what it does.
    /// It has no counter to touch, so this pins the value is still dropped.
    #[test]
    fn an_exempt_attribute_is_dropped_without_counting() {
        let r = rec(vec![("cmdLine", Value::Long(7))]);
        assert_eq!(
            attr(&r, "cmdLine").read(Acct::Exempt("test reason"), as_str),
            None
        );
    }

    /// The ceiling is the adapter's own, not a sentinel: an increment that
    /// cannot fit sets the flag instead of wrapping.
    #[test]
    fn an_increment_that_cannot_fit_sets_the_flag() {
        let mut n = u64::MAX;
        let mut over = false;
        let r = rec(vec![("cmdLine", Value::Long(7))]);
        let _ = attr(&r, "cmdLine").read(Acct::Count(&mut n, &mut over), as_str);
        assert!(over, "a wrapped count would be a stored lie");
        assert_eq!(n, u64::MAX, "the value is left alone, not wrapped");
    }
}
