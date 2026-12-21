//! GraphML output for a query answer.
//!
//! Unlike `dot.rs`, this is an interface: it carries its own document version,
//! declares typed keys, renders kinds through `name()` rather than `{:?}`, and
//! is byte-stable for a given answer. A change to what it emits is a change to
//! a published contract.

/// Escape the five XML entities and replace characters XML 1.0 cannot hold.
///
/// `&` is replaced first: escaping it last would re-escape the `&` of every
/// entity already written.
///
/// XML 1.0 permits, below U+0020, only tab, newline and carriage return. Any
/// other C0 scalar is illegal in any form -- a numeric reference to it is
/// invalid too -- so it becomes U+FFFD and `replaced` counts it. The value is
/// altered, which is why the count reaches the document: a value changed in
/// silence is the one thing this project treats as a defect rather than a
/// limitation.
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
            c if (c as u32) < 0x20 => {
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
}
