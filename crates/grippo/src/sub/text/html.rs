// Project:   grippo
// File:      crates/grippo/src/sub/text/html.rs
// Purpose:   The text of an HTML fragment with its markup removed
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The text of an HTML fragment with its markup removed, read the way a
//! search index's HTML character filter reads it: a newline for each block
//! element tag, nothing for an inline one, and character references decoded
//! once the tags are gone.

use std::borrow::Cow;
use std::ops::RangeInclusive;

use memchr::{memchr, memchr_iter};

use crate::sub::core::fold::lower_into;

/// The longest reference body [`entity`] resolves: `#1114111` and `thetasym`.
const MAX_ENTITY_BODY: usize = 8;

/// `text` with its markup removed and its character references decoded.
///
/// Text with no `<` or no `>` keeps its markup. Only its references decode,
/// and with none it comes back borrowed. Otherwise, in one pass over the tags:
///
/// - A block element's open or close tag becomes `\n`. An inline one's
///   (`a`, `b`, `span`, `img` and the rest of the HTML 4 inline list less
///   `applet`, `button`, `del`, `iframe`, `ins`, `map`, `object` and `param`)
///   becomes nothing.
/// - `script` and `style` drop their content and leave one `\n`.
/// - A comment, declaration or processing instruction is dropped, and a
///   CDATA section keeps its body.
/// - A `<` that starts no element name stays text, so `1 < 2 > 0` keeps both.
///
/// Then one pass decodes character references, so a reference split by a
/// removed tag still decodes: the 253 HTML 4 names with
/// `&apos;`, `&QUOT;`, `&COPY;`, `&GT;`, `&LT;`, `&REG;` and `&AMP;`, and
/// code points of up to 7 decimal or 5 hex digits. A surrogate pair written as
/// two references of 5 decimal or 4 hex digits is its character, and any
/// other surrogate is U+FFFD. A reference that ends the text needs no `;`.
/// `&nbsp;` is a space. Decoded text never opens a tag, and `&amp;lt;` gives
/// `&lt;`.
///
/// Where the text ends first: an unclosed comment or `script` drops the
/// rest, unclosed CDATA keeps its body, and any other unclosed tag stays
/// text. A `>` inside an attribute value quoted after `=` doesn't close the
/// tag, and a value whose quote never closes ends at the next `>`.
///
/// Time is linear in the length of `text`.
#[must_use]
pub fn strip_html(text: &str) -> Cow<'_, str> {
    if !text.contains('<') || !text.contains('>') {
        let bytes = text.as_bytes();
        let Some(first) = memchr_iter(b'&', bytes).find(|&amp| reference(bytes, amp, 0).is_some())
        else {
            return Cow::Borrowed(text);
        };
        let mut out = text.to_owned();
        decode_in_place(&mut out, 0, first);
        return Cow::Owned(out);
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(offset) = text[cursor..].find('<') {
        let open = cursor + offset;
        out.push_str(&text[cursor..open]);
        cursor = construct(text, open, &mut out);
    }
    let tail = out.len();
    out.push_str(&text[cursor..]);
    if let Some(first) = memchr(b'&', out.as_bytes()) {
        decode_in_place(&mut out, tail, first);
    }
    Cow::Owned(out)
}

/// Reads the construct whose `<` is at `open`, writes what stands in for it,
/// and gives the index to resume at, always past `open`.
fn construct(text: &str, open: usize, out: &mut String) -> usize {
    let after = open + 1;
    let rest = &text[after..];
    if let Some(body) = rest.strip_prefix("!--") {
        return body.find("-->").map_or(text.len(), |at| after + 3 + at + 3);
    }
    if let Some(body) = rest.strip_prefix("![CDATA[") {
        let Some(at) = body.find("]]>") else {
            out.push_str(body);
            return text.len();
        };
        out.push_str(&body[..at]);
        return after + 8 + at + 3;
    }
    if rest.starts_with(['!', '?']) {
        let Some(at) = rest.find('>') else {
            out.push_str(&text[open..]);
            return text.len();
        };
        return after + at + 1;
    }
    let closing = rest.starts_with('/');
    let name_at = skip_whitespace(text, after + usize::from(closing));
    let Some((name, name_end)) = element_name(text, name_at) else {
        out.push('<');
        return after;
    };
    if !closing && (name.eq_ignore_ascii_case("script") || name.eq_ignore_ascii_case("style")) {
        let Some(end) = raw_text_end(text, name, name_end) else {
            return text.len();
        };
        out.push('\n');
        return end;
    }
    let Some(end) = tag_end(text, name_end) else {
        out.push_str(&text[open..]);
        return text.len();
    };
    if !is_inline(name) {
        out.push('\n');
    }
    end + 1
}

/// The `>` that ends a tag whose attributes start at `from`. A value quoted
/// right after `=` hides a `>` inside it, and an unclosed quote ends the tag at
/// the first `>` after it.
fn tag_end(text: &str, from: usize) -> Option<usize> {
    let b = text.as_bytes();
    let mut at = from;
    while let Some(offset) = memchr::memchr3(b'>', b'"', b'\'', &b[at..]) {
        let hit = at + offset;
        let quote = b[hit];
        if quote == b'>' {
            return Some(hit);
        }
        at = hit + 1;
        if b[from..hit].iter().rev().find(|c| !c.is_ascii_whitespace()) == Some(&b'=') {
            // A quote that never closes has no later twin, so this misses at
            // most once per quote character in a text.
            let Some(close) = memchr::memchr(quote, &b[at..]) else {
                return memchr::memchr(b'>', &b[at..]).map(|o| at + o);
            };
            at += close + 1;
        }
    }
    None
}

/// Whether `name` is an inline element, in any ASCII case.
fn is_inline(name: &str) -> bool {
    let mut folded = [0_u8; 8];
    let Some(key) = lower_into(name.as_bytes(), &mut folded) else {
        return false;
    };
    matches!(
        key,
        b"a" | b"abbr"
            | b"acronym"
            | b"b"
            | b"basefont"
            | b"bdo"
            | b"big"
            | b"cite"
            | b"code"
            | b"dfn"
            | b"em"
            | b"font"
            | b"i"
            | b"img"
            | b"input"
            | b"kbd"
            | b"label"
            | b"q"
            | b"s"
            | b"samp"
            | b"select"
            | b"small"
            | b"span"
            | b"strike"
            | b"strong"
            | b"sub"
            | b"sup"
            | b"textarea"
            | b"tt"
            | b"u"
            | b"var"
    )
}

/// The index of the first non-whitespace character at or after `from`.
fn skip_whitespace(text: &str, from: usize) -> usize {
    text[from..]
        .char_indices()
        .find(|(_, ch)| !ch.is_whitespace())
        .map_or(text.len(), |(at, _)| from + at)
}

/// The element name at `from`, `[:_\p{Alphabetic}][-.:_\p{Alphanumeric}]*`,
/// and the index past it.
fn element_name(text: &str, from: usize) -> Option<(&str, usize)> {
    let rest = text.get(from..)?;
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if !(first.is_alphabetic() || matches!(first, '_' | ':')) {
        return None;
    }
    let end = chars
        .find(|(_, ch)| !(ch.is_alphanumeric() || matches!(ch, '-' | '.' | ':' | '_')))
        .map_or(rest.len(), |(at, _)| at);
    Some((&rest[..end], from + end))
}

/// The index past the tag that closes the `script` or `style` element whose
/// name ends at `name_end`, or `None` when nothing closes it.
fn raw_text_end(text: &str, name: &str, name_end: usize) -> Option<usize> {
    let mut from = tag_end(text, name_end)? + 1;
    while let Some(offset) = text[from..].find("</") {
        let at = from + offset;
        if let Some((found, found_end)) = element_name(text, skip_whitespace(text, at + 2))
            && found.eq_ignore_ascii_case(name)
        {
            // No `>` after this one means none after any later one either.
            return Some(found_end + text[found_end..].find('>')? + 1);
        }
        from = at + 2;
    }
    None
}

/// Decodes each character reference in `text` from the `&` at `first` on,
/// once, left to right, in place: a decoded character is never longer than the
/// reference it replaces.
fn decode_in_place(text: &mut String, tail: usize, first: usize) {
    let mut bytes = std::mem::take(text).into_bytes();
    let (mut read, mut write) = (first, first);
    while let Some(offset) = memchr(b'&', &bytes[read..]) {
        let amp = read + offset;
        bytes.copy_within(read..amp, write);
        write += amp - read;
        if let Some((ch, used)) = reference(&bytes, amp, tail) {
            write += ch.encode_utf8(&mut bytes[write..]).len();
            read = amp + used;
        } else {
            bytes[write] = b'&';
            write += 1;
            read = amp + 1;
        }
    }
    let tail = bytes.len() - read;
    bytes.copy_within(read.., write);
    bytes.truncate(write + tail);
    *text = String::from_utf8(bytes)
        .unwrap_or_else(|bad| String::from_utf8_lossy(bad.as_bytes()).into_owned());
}

/// The character the reference whose `&` is at `amp` stands for, and the bytes
/// it takes. One with no `;` decodes only when it ends the text at or after
/// `tail`, where the text after the last tag starts.
fn reference(bytes: &[u8], amp: usize, tail: usize) -> Option<(char, usize)> {
    let body = amp + 1;
    let window = &bytes[body..bytes.len().min(body + MAX_ENTITY_BODY + 1)];
    // A window shorter than the longest body runs to the end of the text.
    let at_end = amp >= tail && window.len() <= MAX_ENTITY_BODY;
    pair(&bytes[amp..]).or_else(|| {
        let (len, used) = match memchr(b';', window) {
            Some(len) => (len, len + 1),
            None if at_end => (window.len(), window.len()),
            None => return None,
        };
        let name = std::str::from_utf8(&bytes[body..body + len]).ok()?;
        Some((entity(name)?, 1 + used))
    })
}

/// The character `&<body>;` stands for.
fn entity(body: &str) -> Option<char> {
    let Some(number) = body.strip_prefix('#') else {
        return named(body);
    };
    // Lucene's hex limit counts the `x`, so 5 digits, not the 6 U+10FFFF needs.
    let point = match number.strip_prefix(['x', 'X']) {
        Some(hex) if digits(hex, 5, u8::is_ascii_hexdigit) => u32::from_str_radix(hex, 16).ok()?,
        None if digits(number, 7, u8::is_ascii_digit) => number.parse().ok()?,
        _ => return None,
    };
    if (0xD800..=0xDFFF).contains(&point) {
        return Some(char::REPLACEMENT_CHARACTER);
    }
    char::from_u32(point)
}

/// The character of a UTF-16 surrogate pair written as `&#..;&#..;` at the
/// start of `at`, and the bytes the pair takes. Each half is 4 hex or 5
/// decimal digits, the only forms Lucene pairs.
fn pair(at: &[u8]) -> Option<(char, usize)> {
    let half = |at: &[u8], range: RangeInclusive<u32>| {
        let rest = at.strip_prefix(b"&#")?;
        let len = rest.iter().take(6).position(|&b| b == b';')?;
        let body = std::str::from_utf8(&rest[..len]).ok()?;
        let unit = match body.strip_prefix(['x', 'X']) {
            Some(hex) if hex.len() == 4 && digits(hex, 4, u8::is_ascii_hexdigit) => {
                u32::from_str_radix(hex, 16).ok()?
            }
            None if body.len() == 5 && digits(body, 5, u8::is_ascii_digit) => body.parse().ok()?,
            _ => return None,
        };
        range.contains(&unit).then_some((unit, 2 + len + 1))
    };
    let (high, first) = half(at, 0xD800..=0xDBFF)?;
    let (low, second) = half(&at[first..], 0xDC00..=0xDFFF)?;
    let point = 0x1_0000 + ((high - 0xD800) << 10) + (low - 0xDC00);
    Some((char::from_u32(point)?, first + second))
}

/// Whether `text` is one to `max` bytes that all pass `class`.
fn digits(text: &str, max: usize, class: fn(&u8) -> bool) -> bool {
    (1..=max).contains(&text.len()) && text.bytes().all(|b| class(&b))
}

/// The HTML 4 named character references, as Lucene's
/// `HTMLCharacterEntities.jflex` lists them, sorted by name.
const NAMED: [(&str, char); 259] = [
    ("AElig", '\u{C6}'),
    ("AMP", '\u{26}'),
    ("Aacute", '\u{C1}'),
    ("Acirc", '\u{C2}'),
    ("Agrave", '\u{C0}'),
    ("Alpha", '\u{391}'),
    ("Aring", '\u{C5}'),
    ("Atilde", '\u{C3}'),
    ("Auml", '\u{C4}'),
    ("Beta", '\u{392}'),
    ("COPY", '\u{A9}'),
    ("Ccedil", '\u{C7}'),
    ("Chi", '\u{3A7}'),
    ("Dagger", '\u{2021}'),
    ("Delta", '\u{394}'),
    ("ETH", '\u{D0}'),
    ("Eacute", '\u{C9}'),
    ("Ecirc", '\u{CA}'),
    ("Egrave", '\u{C8}'),
    ("Epsilon", '\u{395}'),
    ("Eta", '\u{397}'),
    ("Euml", '\u{CB}'),
    ("GT", '\u{3E}'),
    ("Gamma", '\u{393}'),
    ("Iacute", '\u{CD}'),
    ("Icirc", '\u{CE}'),
    ("Igrave", '\u{CC}'),
    ("Iota", '\u{399}'),
    ("Iuml", '\u{CF}'),
    ("Kappa", '\u{39A}'),
    ("LT", '\u{3C}'),
    ("Lambda", '\u{39B}'),
    ("Mu", '\u{39C}'),
    ("Ntilde", '\u{D1}'),
    ("Nu", '\u{39D}'),
    ("OElig", '\u{152}'),
    ("Oacute", '\u{D3}'),
    ("Ocirc", '\u{D4}'),
    ("Ograve", '\u{D2}'),
    ("Omega", '\u{3A9}'),
    ("Omicron", '\u{39F}'),
    ("Oslash", '\u{D8}'),
    ("Otilde", '\u{D5}'),
    ("Ouml", '\u{D6}'),
    ("Phi", '\u{3A6}'),
    ("Pi", '\u{3A0}'),
    ("Prime", '\u{2033}'),
    ("Psi", '\u{3A8}'),
    ("QUOT", '\u{22}'),
    ("REG", '\u{AE}'),
    ("Rho", '\u{3A1}'),
    ("Scaron", '\u{160}'),
    ("Sigma", '\u{3A3}'),
    ("THORN", '\u{DE}'),
    ("Tau", '\u{3A4}'),
    ("Theta", '\u{398}'),
    ("Uacute", '\u{DA}'),
    ("Ucirc", '\u{DB}'),
    ("Ugrave", '\u{D9}'),
    ("Upsilon", '\u{3A5}'),
    ("Uuml", '\u{DC}'),
    ("Xi", '\u{39E}'),
    ("Yacute", '\u{DD}'),
    ("Yuml", '\u{178}'),
    ("Zeta", '\u{396}'),
    ("aacute", '\u{E1}'),
    ("acirc", '\u{E2}'),
    ("acute", '\u{B4}'),
    ("aelig", '\u{E6}'),
    ("agrave", '\u{E0}'),
    ("alefsym", '\u{2135}'),
    ("alpha", '\u{3B1}'),
    ("amp", '\u{26}'),
    ("and", '\u{2227}'),
    ("ang", '\u{2220}'),
    ("apos", '\u{27}'),
    ("aring", '\u{E5}'),
    ("asymp", '\u{2248}'),
    ("atilde", '\u{E3}'),
    ("auml", '\u{E4}'),
    ("bdquo", '\u{201E}'),
    ("beta", '\u{3B2}'),
    ("brvbar", '\u{A6}'),
    ("bull", '\u{2022}'),
    ("cap", '\u{2229}'),
    ("ccedil", '\u{E7}'),
    ("cedil", '\u{B8}'),
    ("cent", '\u{A2}'),
    ("chi", '\u{3C7}'),
    ("circ", '\u{2C6}'),
    ("clubs", '\u{2663}'),
    ("cong", '\u{2245}'),
    ("copy", '\u{A9}'),
    ("crarr", '\u{21B5}'),
    ("cup", '\u{222A}'),
    ("curren", '\u{A4}'),
    ("dArr", '\u{21D3}'),
    ("dagger", '\u{2020}'),
    ("darr", '\u{2193}'),
    ("deg", '\u{B0}'),
    ("delta", '\u{3B4}'),
    ("diams", '\u{2666}'),
    ("divide", '\u{F7}'),
    ("eacute", '\u{E9}'),
    ("ecirc", '\u{EA}'),
    ("egrave", '\u{E8}'),
    ("empty", '\u{2205}'),
    ("emsp", '\u{2003}'),
    ("ensp", '\u{2002}'),
    ("epsilon", '\u{3B5}'),
    ("equiv", '\u{2261}'),
    ("eta", '\u{3B7}'),
    ("eth", '\u{F0}'),
    ("euml", '\u{EB}'),
    ("euro", '\u{20AC}'),
    ("exist", '\u{2203}'),
    ("fnof", '\u{192}'),
    ("forall", '\u{2200}'),
    ("frac12", '\u{BD}'),
    ("frac14", '\u{BC}'),
    ("frac34", '\u{BE}'),
    ("frasl", '\u{2044}'),
    ("gamma", '\u{3B3}'),
    ("ge", '\u{2265}'),
    ("gt", '\u{3E}'),
    ("hArr", '\u{21D4}'),
    ("harr", '\u{2194}'),
    ("hearts", '\u{2665}'),
    ("hellip", '\u{2026}'),
    ("iacute", '\u{ED}'),
    ("icirc", '\u{EE}'),
    ("iexcl", '\u{A1}'),
    ("igrave", '\u{EC}'),
    ("image", '\u{2111}'),
    ("infin", '\u{221E}'),
    ("int", '\u{222B}'),
    ("iota", '\u{3B9}'),
    ("iquest", '\u{BF}'),
    ("isin", '\u{2208}'),
    ("iuml", '\u{EF}'),
    ("kappa", '\u{3BA}'),
    ("lArr", '\u{21D0}'),
    ("lambda", '\u{3BB}'),
    ("lang", '\u{2329}'),
    ("laquo", '\u{AB}'),
    ("larr", '\u{2190}'),
    ("lceil", '\u{2308}'),
    ("ldquo", '\u{201C}'),
    ("le", '\u{2264}'),
    ("lfloor", '\u{230A}'),
    ("lowast", '\u{2217}'),
    ("loz", '\u{25CA}'),
    ("lrm", '\u{200E}'),
    ("lsaquo", '\u{2039}'),
    ("lsquo", '\u{2018}'),
    ("lt", '\u{3C}'),
    ("macr", '\u{AF}'),
    ("mdash", '\u{2014}'),
    ("micro", '\u{B5}'),
    ("middot", '\u{B7}'),
    ("minus", '\u{2212}'),
    ("mu", '\u{3BC}'),
    ("nabla", '\u{2207}'),
    ("nbsp", '\u{20}'),
    ("ndash", '\u{2013}'),
    ("ne", '\u{2260}'),
    ("ni", '\u{220B}'),
    ("not", '\u{AC}'),
    ("notin", '\u{2209}'),
    ("nsub", '\u{2284}'),
    ("ntilde", '\u{F1}'),
    ("nu", '\u{3BD}'),
    ("oacute", '\u{F3}'),
    ("ocirc", '\u{F4}'),
    ("oelig", '\u{153}'),
    ("ograve", '\u{F2}'),
    ("oline", '\u{203E}'),
    ("omega", '\u{3C9}'),
    ("omicron", '\u{3BF}'),
    ("oplus", '\u{2295}'),
    ("or", '\u{2228}'),
    ("ordf", '\u{AA}'),
    ("ordm", '\u{BA}'),
    ("oslash", '\u{F8}'),
    ("otilde", '\u{F5}'),
    ("otimes", '\u{2297}'),
    ("ouml", '\u{F6}'),
    ("para", '\u{B6}'),
    ("part", '\u{2202}'),
    ("permil", '\u{2030}'),
    ("perp", '\u{22A5}'),
    ("phi", '\u{3C6}'),
    ("pi", '\u{3C0}'),
    ("piv", '\u{3D6}'),
    ("plusmn", '\u{B1}'),
    ("pound", '\u{A3}'),
    ("prime", '\u{2032}'),
    ("prod", '\u{220F}'),
    ("prop", '\u{221D}'),
    ("psi", '\u{3C8}'),
    ("quot", '\u{22}'),
    ("rArr", '\u{21D2}'),
    ("radic", '\u{221A}'),
    ("rang", '\u{232A}'),
    ("raquo", '\u{BB}'),
    ("rarr", '\u{2192}'),
    ("rceil", '\u{2309}'),
    ("rdquo", '\u{201D}'),
    ("real", '\u{211C}'),
    ("reg", '\u{AE}'),
    ("rfloor", '\u{230B}'),
    ("rho", '\u{3C1}'),
    ("rlm", '\u{200F}'),
    ("rsaquo", '\u{203A}'),
    ("rsquo", '\u{2019}'),
    ("sbquo", '\u{201A}'),
    ("scaron", '\u{161}'),
    ("sdot", '\u{22C5}'),
    ("sect", '\u{A7}'),
    ("shy", '\u{AD}'),
    ("sigma", '\u{3C3}'),
    ("sigmaf", '\u{3C2}'),
    ("sim", '\u{223C}'),
    ("spades", '\u{2660}'),
    ("sub", '\u{2282}'),
    ("sube", '\u{2286}'),
    ("sum", '\u{2211}'),
    ("sup", '\u{2283}'),
    ("sup1", '\u{B9}'),
    ("sup2", '\u{B2}'),
    ("sup3", '\u{B3}'),
    ("supe", '\u{2287}'),
    ("szlig", '\u{DF}'),
    ("tau", '\u{3C4}'),
    ("there4", '\u{2234}'),
    ("theta", '\u{3B8}'),
    ("thetasym", '\u{3D1}'),
    ("thinsp", '\u{2009}'),
    ("thorn", '\u{FE}'),
    ("tilde", '\u{2DC}'),
    ("times", '\u{D7}'),
    ("trade", '\u{2122}'),
    ("uArr", '\u{21D1}'),
    ("uacute", '\u{FA}'),
    ("uarr", '\u{2191}'),
    ("ucirc", '\u{FB}'),
    ("ugrave", '\u{F9}'),
    ("uml", '\u{A8}'),
    ("upsih", '\u{3D2}'),
    ("upsilon", '\u{3C5}'),
    ("uuml", '\u{FC}'),
    ("weierp", '\u{2118}'),
    ("xi", '\u{3BE}'),
    ("yacute", '\u{FD}'),
    ("yen", '\u{A5}'),
    ("yuml", '\u{FF}'),
    ("zeta", '\u{3B6}'),
    ("zwj", '\u{200D}'),
    ("zwnj", '\u{200C}'),
];

/// The character a named reference stands for, in its case as written.
fn named(name: &str) -> Option<char> {
    let at = NAMED.binary_search_by(|(key, _)| key.cmp(&name)).ok()?;
    NAMED.get(at).map(|&(_, ch)| ch)
}

#[cfg(test)]
mod tests;
