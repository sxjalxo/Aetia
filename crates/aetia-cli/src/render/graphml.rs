//! GraphML output for a query answer.
//!
//! Unlike `dot.rs`, this is an interface: it carries its own document version,
//! declares typed keys, renders kinds through `name()` rather than `{:?}`, and
//! is byte-stable for a given answer. A change to what it emits is a change to
//! a published contract.

/// Escape the five XML entities and replace characters XML 1.0 cannot hold.
///
/// This is a single pass over `chars()`, and the output is never rescanned, so
/// an entity is never escaped twice. That guarantee comes from the structure of
/// the loop, not from the order of the arms.
///
/// The `Char` production of XML 1.0 is `#x9 | #xA | #xD | [#x20-#xD7FF] |
/// [#xE000-#xFFFD] | [#x10000-#x10FFFF]`. Surrogates (U+D800-U+DFFF) cannot
/// occur in a Rust `&str`, so the only scalars this function must replace are
/// the C0 controls other than tab, newline and carriage return, and U+FFFE and
/// U+FFFF. Each becomes U+FFFD and `replaced` counts it, because the value is
/// altered: a value changed in silence is the one thing this project treats as
/// a defect rather than a limitation. U+FFFD itself is legal and passes through
/// untouched, and scalars at or above U+10000 are legal and are never replaced.
// Task 2 is this function's first non-test caller; until then only tests use it.
#[allow(dead_code)]
fn xml_escape(s: &str, replaced: &mut u64) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(c),
            c if (c as u32) < 0x20 || c == '\u{fffe}' || c == '\u{ffff}' => {
                out.push('\u{fffd}');
                *replaced += 1;
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ampersand_is_escaped_before_everything_else() {
        let mut n = 0;
        // If `&` is replaced last, the `&` of `&lt;` is escaped again and the
        // output reads `&amp;lt;`. This is the classic hand-written-XML defect.
        assert_eq!(xml_escape("a&<b", &mut n), "a&amp;&lt;b");
        assert_eq!(n, 0);
    }

    #[test]
    fn all_five_entities_are_escaped() {
        let mut n = 0;
        assert_eq!(xml_escape("&<>\"'", &mut n), "&amp;&lt;&gt;&quot;&apos;");
        assert_eq!(n, 0);
    }

    #[test]
    fn a_c0_control_character_is_replaced_and_counted() {
        let mut n = 0;
        // XML 1.0 forbids this character outright: `&#x1;` is as invalid as the
        // raw byte, so escaping cannot help and the value must change.
        assert_eq!(xml_escape("/tmp/a\u{1}b", &mut n), "/tmp/a\u{fffd}b");
        assert_eq!(n, 1);
    }

    #[test]
    fn tab_newline_and_carriage_return_survive() {
        let mut n = 0;
        assert_eq!(xml_escape("a\tb\nc\rd", &mut n), "a\tb\nc\rd");
        assert_eq!(n, 0, "the three legal controls must not be counted");
    }

    #[test]
    fn the_counter_accumulates_across_calls() {
        let mut n = 0;
        xml_escape("\u{1}", &mut n);
        xml_escape("\u{2}\u{3}", &mut n);
        assert_eq!(n, 3, "one counter spans a whole document");
    }

    #[test]
    fn the_two_illegal_scalars_at_the_end_of_the_bmp_are_replaced() {
        let mut n = 0;
        // U+FFFE and U+FFFF are outside XML 1.0's Char production. U+FFFD is
        // inside it, so it is legal XML and must pass through unchanged.
        assert_eq!(
            xml_escape("a\u{fffe}b\u{ffff}c", &mut n),
            "a\u{fffd}b\u{fffd}c"
        );
        assert_eq!(n, 2);
        let mut m = 0;
        assert_eq!(xml_escape("a\u{fffd}b", &mut m), "a\u{fffd}b");
        assert_eq!(m, 0, "U+FFFD is legal XML and is not a replacement");
    }

    #[test]
    fn the_c0_boundary_is_exact_at_both_ends() {
        let mut n = 0;
        // U+0000 and U+001F are illegal; U+0020, the space, is the first legal
        // scalar and must survive. A `<= 0x20` guard would eat every space in
        // every command line this project renders.
        assert_eq!(
            xml_escape("\u{0}a\u{1f}b c", &mut n),
            "\u{fffd}a\u{fffd}b c"
        );
        assert_eq!(n, 2);
    }

    #[test]
    fn legal_scalars_above_the_bmp_survive() {
        let mut n = 0;
        // Everything from U+10000 up is legal in XML 1.0 in full, high
        // noncharacters included. Over-replacement discards a value the model
        // can hold, which is as wrong as emitting an illegal one.
        assert_eq!(
            xml_escape("a\u{10000}b\u{1fffe}c\u{10ffff}d", &mut n),
            "a\u{10000}b\u{1fffe}c\u{10ffff}d"
        );
        assert_eq!(n, 0);
    }

    #[test]
    fn the_legal_c1_range_and_the_surrogate_boundary_survive() {
        let mut n = 0;
        // U+007F to U+009F are discouraged in XML 1.0 but not excluded, and
        // U+D7FF and U+E000 sit either side of the surrogate block, which a
        // Rust &str cannot contain at all.
        assert_eq!(
            xml_escape("a\u{7f}b\u{9f}c\u{d7ff}d\u{e000}e", &mut n),
            "a\u{7f}b\u{9f}c\u{d7ff}d\u{e000}e"
        );
        assert_eq!(n, 0);
    }
}
