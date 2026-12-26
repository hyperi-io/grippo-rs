// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/closed.rs
// Purpose:   Stand in for a record that can't be masked safely, never pass it on
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A record that doesn't read, or can't be written back, is never handed back
//! as it came. A valid record of the same kind stands in for it.
//!
//! JSON keeps its brackets, commas and colons where they hold. Every name and
//! value is masked, and each name after the first is numbered, so none hides
//! another. Any other record is one masked value: a read that failed has
//! established no name or nesting, so a colon after a token is no proof it is
//! a name.

use std::fmt::NumBuffer;

use serde::de::IgnoredAny;

use crate::sub::core::UTF8_BOM as BOM;
use crate::sub::core::path::string_end;
use crate::sub::core::space::json_space;

/// What a record that fails closed is masked as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unread {
    Json,
    #[cfg(feature = "xml")]
    Xml,
    /// Neither: the record is the mask.
    #[cfg_attr(
        not(feature = "parse"),
        allow(
            dead_code,
            reason = "only a layered record reads as none of its formats"
        )
    )]
    Whole,
}

/// `bytes` masked as the kind `unread` names, and how many masks that took,
/// at least 1. `mask` holds no byte JSON or XML escapes.
pub(super) fn mask(unread: Unread, bytes: &[u8], mask: &str) -> (Vec<u8>, usize) {
    let (bom, bytes) = bytes.split_at(BOM.len() * usize::from(bytes.starts_with(BOM)));
    let masked = match unread {
        Unread::Json => {
            mask_json(bytes, mask).unwrap_or_else(|| match bytes.trim_ascii_start().first() {
                Some(b'{') => format!(r#"{{"{mask}":"{mask}"}}"#),
                Some(b'[') => format!(r#"["{mask}"]"#),
                _ => format!("\"{mask}\""),
            })
        }
        #[cfg(feature = "xml")]
        Unread::Xml => format!("<redacted>{mask}</redacted>"),
        Unread::Whole => mask.to_owned(),
    };
    let masks = masked.matches(mask).count();
    ([bom, masked.as_bytes()].concat(), masks)
}

/// `json` with every name, string, number and bare word replaced by `mask`,
/// each name after the first numbered, and the delimiters and white space
/// between them kept. `None` when that isn't JSON or masks nothing.
fn mask_json(json: &[u8], mask: &str) -> Option<String> {
    let mut out = String::with_capacity(json.len());
    let (mut at, mut names, mut digits) = (0, 0_usize, NumBuffer::new());
    while let Some(&b) = json.get(at) {
        if kept(b) {
            out.push(char::from(b));
            at += 1;
            continue;
        }
        at = if b == b'"' {
            string_end(json, at + 1).ok()?.0 + 1
        } else {
            at + json[at..].iter().take_while(|&&b| !kept(b)).count()
        };
        let name = json.get(at..)?.trim_ascii_start().first() == Some(&b':');
        names += usize::from(name);
        out.push('"');
        out.push_str(mask);
        if name && names > 1 {
            out.push('_');
            out.push_str(names.format_into(&mut digits));
        }
        out.push('"');
    }
    let reads = serde_json::from_str::<IgnoredAny>(&out).is_ok();
    (reads && out.contains(mask)).then_some(out)
}

/// Whether `b` is a delimiter or white space, which the mask keeps.
const fn kept(b: u8) -> bool {
    matches!(b, b'{' | b'}' | b'[' | b']' | b',' | b':') || json_space(b)
}
