// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok_crate/split.rs
// Purpose:   A definition cut into regex text and %{...} references, as the grok crate cuts it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

/// What is wrong with a `%{...}`, named as the grok crate's error text names it.
#[derive(Debug)]
#[allow(clippy::enum_variant_names, reason = "the names are the error text")]
pub(super) enum Broken {
    InvalidCharacter(#[allow(dead_code, reason = "Debug alone reads it")] char),
    InvalidPattern,
    InvalidPatternDefinition,
}

/// One piece of a definition.
pub(super) enum Piece<'t> {
    /// Regex text.
    Text(&'t str),
    /// `%{name:alias:extract=definition}`, a part left out being empty.
    Reference {
        name: &'t str,
        alias: &'t str,
        extract: &'t str,
        definition: &'t str,
    },
}

/// The piece `rest` starts with, taken off it.
pub(super) fn next_piece<'t>(rest: &mut &'t str) -> Result<Option<Piece<'t>>, Broken> {
    let text = *rest;
    let Some(first) = text.chars().next() else {
        return Ok(None);
    };
    if let Some(inner) = text.strip_prefix("%{") {
        return reference(inner, rest).map(Some);
    }
    // The character after a `%` never starts a reference.
    let mut from = first.len_utf8();
    if first == '%' {
        from += text[1..].chars().next().map_or(0, char::len_utf8);
    }
    let end = text[from..].find('%').map_or(text.len(), |at| from + at);
    *rest = &text[end..];
    Ok(Some(Piece::Text(&text[..end])))
}

/// The reference whose text after `%{` is `inner`, with what follows it left in `rest`.
fn reference<'t>(mut inner: &'t str, rest: &mut &'t str) -> Result<Piece<'t>, Broken> {
    let mut parts = [""; 3];
    let mut at = 0;
    loop {
        let more = if at == 0 { "_" } else { "_-[]." };
        let other = |c: char| !c.is_ascii_alphanumeric() && !more.contains(c);
        let end = inner.find(other).ok_or(Broken::InvalidPattern)?;
        let stop = inner[end..].chars().next().unwrap_or_default();
        if !matches!(stop, '}' | '=' | ':') {
            return Err(Broken::InvalidCharacter(stop));
        }
        if at == parts.len() || (at == 0 && end == 0) {
            return Err(Broken::InvalidPattern);
        }
        parts[at] = &inner[..end];
        inner = &inner[end + 1..];
        if at == 2 && end == 0 {
            return Err(Broken::InvalidPatternDefinition);
        }
        if stop == ':' {
            at += 1;
            continue;
        }
        let mut definition = "";
        if stop == '=' {
            let end = inner
                .find(['{', '}'])
                .filter(|&end| end > 0 && inner[end..].starts_with('}'))
                .ok_or(Broken::InvalidPatternDefinition)?;
            definition = &inner[..end];
            inner = &inner[end + 1..];
        }
        if at == 1 && parts[1].is_empty() {
            return Err(Broken::InvalidPatternDefinition);
        }
        *rest = inner;
        let [name, alias, extract] = parts;
        return Ok(Piece::Reference {
            name,
            alias,
            extract,
            definition,
        });
    }
}
