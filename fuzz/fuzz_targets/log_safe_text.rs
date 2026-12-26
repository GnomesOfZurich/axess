// Fuzz `axess_factors::log_text::log_safe`, which every text a remote party
// or a request gave passes before it reaches a log line or an error.
//
// Invariant: what it answers holds no character that ends a line, reorders
// one or is drawn as nothing, whatever the text; it is no longer than the
// bound, or than the three dots of a cut; it is the text itself when nothing
// in it is escaped and it fits; and with a cut taken off it is the beginning
// of the text escaped whole, so a cut hides an end and changes nothing else.
// Made safe a second time under the same bound, it does not change.
//
// The input's first byte is the bound; the rest is the text.
#![no_main]

use axess_factors::log_text::{escapes, log_safe};
use libfuzzer_sys::fuzz_target;

/// Each character the module documentation names, by code point: the
/// controls, the separators, the bidirectional marks, the characters of no
/// width and the Hangul fillers.
fn is_unsafe(c: char) -> bool {
    matches!(u32::from(c),
        0x00..=0x1F | 0x7F..=0x9F | 0x61C | 0x115F | 0x1160 | 0x200B..=0x200F
        | 0x2028..=0x202E | 0x2060 | 0x2066..=0x2069 | 0x3164 | 0xFEFF | 0xFFA0)
}

fuzz_target!(|data: &[u8]| {
    let Some((&bound, text)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(text);
    let bound = usize::from(bound);
    for c in text.chars() {
        assert_eq!(escapes(c), is_unsafe(c), "{c:?}");
    }

    let whole: String = text
        .chars()
        .map(|c| {
            if is_unsafe(c) {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect();
    let safe = log_safe(&text, bound);
    assert!(!safe.chars().any(is_unsafe), "{text:?} gives {safe:?}");
    assert!(safe.len() <= bound.max(3), "{} over {bound}", safe.len());
    if whole.len() <= bound {
        assert_eq!(safe, whole);
    } else {
        let kept = safe.strip_suffix("...").expect("a cut is marked");
        assert!(whole.starts_with(kept), "{safe:?} of {whole:?}");
        // Nothing more would have fitted.
        let next = whole[kept.len()..].chars().next().expect("the text is cut");
        assert!(
            bound < 3 || kept.len() + next.len_utf8() + 3 > bound,
            "{safe:?} cut early at {bound}"
        );
    }
    assert_eq!(log_safe(&safe, bound), safe, "twice under {bound}");
});
