// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/field/skeleton.rs
// Purpose:   The form a credential name is compared in, for the field and the text path alike
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A name is matched against the credential terms through its skeleton, so
//! `p<U+0430>ssword` with a Cyrillic a, a full-width `password` and
//! `pass<U+200B>word` with a zero-width space all read as `password`.
//!
//! The skeleton is for matching only: the text a scrub writes is the text it
//! read, never the skeleton. It differs from UTS 39's in one way. ASCII is
//! never remapped, since UTS 39 would read `I` as `l` and `O` as `0`, and a
//! name that matches today has to match tomorrow. Every other character is
//! mapped by UTS 39's table with its case kept, a full-width form first folds
//! to its ASCII one, and characters that print nothing or only mark the one
//! before are dropped.

use std::borrow::Cow;
use std::ops::Range;
use std::sync::LazyLock;

use aho_corasick::packed;
use unicode_security::confusable_detection::skeleton as confusable;

use super::{InQuote, is_ignorable};
use crate::sub::core::space::skip_space;
use crate::sub::scrub::scrub::classes::{class_ranges, range_of};

/// The combining marks, which a skeleton drops.
static MARKS: LazyLock<Vec<(u32, u32)>> = LazyLock::new(|| class_ranges(r"\p{M}"));

/// Dash and connector punctuation, which join the words of a name as `-` and `_` do.
static JOINERS: LazyLock<Vec<(u32, u32)>> = LazyLock::new(|| class_ranges(r"[\p{Pd}\p{Pc}]"));

/// Whether `c` is a combining mark.
pub(in crate::sub::scrub::scrub) fn is_mark(c: char) -> bool {
    !c.is_ascii() && range_of(&MARKS, c).is_some()
}

/// Whether `c`, past ASCII, is a dash or a connector such as U+2011 or U+FF3F.
pub(super) fn is_joiner(c: char) -> bool {
    !c.is_ascii() && range_of(&JOINERS, c).is_some()
}

/// The ASCII character a full-width form stands for.
const fn narrow(c: char) -> Option<char> {
    match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0),
        _ => None,
    }
}

/// The four hex digits after a `\u` at the start of `rest`, as a UTF-16 code unit.
pub(super) fn code_unit(rest: &str) -> Option<u16> {
    let hex = rest.strip_prefix("\\u")?.get(..4)?;
    hex.bytes()
        .all(|b| b.is_ascii_hexdigit())
        .then(|| u16::from_str_radix(hex, 16).ok())
        .flatten()
}

/// The length of the `\uXXXX` escape ending `text`, or 0 when none does.
pub(super) fn escape_before(text: &str) -> usize {
    let at = text.len().saturating_sub(6);
    let escape = text.is_char_boundary(at)
        && code_unit(&text[at..]).is_some()
        && escapes(&text.as_bytes()[..=at]);
    usize::from(escape) * 6
}

/// Whether the `\` ending `bytes` escapes what follows it: of a run of `\`,
/// the last does only when the run is odd.
pub(super) fn escapes(bytes: &[u8]) -> bool {
    !super::backslash_run(bytes).is_multiple_of(2)
}

/// The length of the `\uXXXX` escape at the start of `text`, or 0.
pub(super) fn escape_len(text: &str) -> usize {
    usize::from(code_unit(text).is_some()) * 6
}

/// The length of the opening of a terminal code at the start of `bytes`:
/// `ESC [`, or that ESC as a JSON escape, `\u001b[` or `\u001B[`. 0 for none.
const fn code_open(bytes: &[u8]) -> usize {
    match bytes {
        [0x1b, b'[', ..] => 2,
        [b'\\', b'u', b'0', b'0', b'1', b'b' | b'B', b'[', ..] => 7,
        _ => 0,
    }
}

/// Whether `b` ends a control sequence. `\`, which no terminal uses, is left
/// out, so it never reads the start of a JSON-escaped ESC into the code before it.
const fn is_final(b: u8) -> bool {
    matches!(b, 0x40..=0x5b | 0x5d..=0x7e)
}

/// The length of the terminal code at the start of `bytes`, or 0: a complete
/// control sequence, which draws no text, as a colour `ESC [ 31 m` or an
/// erase `ESC [ K` is, its ESC raw or JSON-escaped.
#[inline]
pub(in crate::sub::scrub::scrub) fn code_len(bytes: &[u8]) -> usize {
    let open = code_open(bytes);
    if open == 0 {
        return 0;
    }
    let mut at = open;
    for held in [is_param, is_intermediate] {
        at += bytes[at..].iter().take_while(|&&b| held(b)).count();
    }
    match bytes.get(at) {
        Some(&b) if is_final(b) => at + 1,
        _ => 0,
    }
}

/// Whether `b` is a parameter byte of a control sequence, which come before
/// its intermediate bytes. `:` and `=` are left out, so a separator is never
/// read into a code.
const fn is_param(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b';' | b'<' | b'>' | b'?')
}

/// Whether `b` is an intermediate byte of a control sequence, which come before its final byte.
const fn is_intermediate(b: u8) -> bool {
    matches!(b, 0x20..=0x2f)
}

/// The length of the terminal code, as [`code_len`] reads one, ending `bytes`, or 0. In a `\"`
/// string inside another, as `quote` says, a `\\u001b[` the outer string doubles opens one too,
/// and the length counts from its last `\`.
#[inline]
pub(super) fn code_before(bytes: &[u8], quote: InQuote) -> usize {
    // A code's last two bytes are a `[`, parameter or intermediate byte, all
    // under 0x40 but `[`, and a final byte: a letter before a letter settles it.
    match *bytes {
        [.., before, last] if (before < 0x40 || before == b'[') && is_final(last) => {
            code_ending(bytes, quote)
        }
        _ => 0,
    }
}

/// [`code_before`] once its last two bytes may end a code.
#[inline(never)]
fn code_ending(bytes: &[u8], quote: InQuote) -> usize {
    let mut head = &bytes[..bytes.len() - 1];
    for held in [is_intermediate, is_param] {
        let run = head.iter().rev().take_while(|&&b| held(b)).count();
        head = &head[..head.len() - run];
    }
    let open = if head.ends_with(b"\x1b[") {
        2
    } else if head.ends_with(b"\\u001b[") || head.ends_with(b"\\u001B[") {
        let run = super::backslash_run(&head[..head.len() - 6]);
        let doubled = quote == InQuote::Escaped && super::escaped_when_decoded(run);
        if run.is_multiple_of(2) && !doubled {
            return 0;
        }
        7
    } else {
        return 0;
    };
    open + bytes.len() - head.len()
}

/// What a shadow blanks in `bytes`, in order: each terminal code, as
/// [`code_len`] reads one, and inside JSON each `\n`, `\r` or `\t` escape,
/// whose letter would sit against the word after it. In a `\"` string inside
/// another, a code or escape the outer string doubles, as `\\t`, counts too.
/// A plain-text `C:\temp` keeps its `\t`, beside JSON on its line or not, so
/// no word after a `\` loses its first letter.
fn blanks(bytes: &[u8]) -> impl Iterator<Item = Range<usize>> {
    let mut hits = memchr::memchr2_iter(0x1b, b'\\', bytes);
    let mut at = 0;
    let mut json = JsonSpans::new(bytes);
    std::iter::from_fn(move || {
        // One search over the text, so a path full of `\` costs no restart at each.
        for i in hits.by_ref() {
            if i < at {
                continue;
            }
            if bytes[i] == 0x1b {
                let len = code_len(&bytes[i..]);
                at = i + len.max(1);
                if len > 0 {
                    return Some(i..i + len);
                }
                continue;
            }
            let run = leading_run(&bytes[i..]);
            let last = i + run - 1;
            at = i + run;
            let len = code_len(&bytes[last..]);
            let letter = matches!(bytes.get(at), Some(b'n' | b'r' | b't'));
            // Of a run of `\`, the last escapes what follows when the run is odd,
            // and in a string inside another when the outer string doubles an escape.
            let escapes = (len > 0 || letter)
                && (!run.is_multiple_of(2)
                    || (super::escaped_when_decoded(run) && json.place(i) == Place::Nested));
            if !escapes {
                continue;
            }
            // A doubled escape goes with both its `\`, so none is left against the word after it.
            let from = if run.is_multiple_of(2) { i } else { last };
            if len > 0 {
                at = last + len;
                return Some(from..at);
            }
            if json.place(i) != Place::Text {
                at += 1;
                return Some(from..at);
            }
        }
        None
    })
}

/// How many backslashes open `bytes`.
fn leading_run(bytes: &[u8]) -> usize {
    bytes.iter().take_while(|&&b| b == b'\\').count()
}

/// Whether `bytes` holds JSON, as [`json_start`] finds it.
fn holds_json(bytes: &[u8]) -> bool {
    json_start(bytes, 0).is_some()
}

/// Where the first JSON object or array with a string in it opens at or after
/// `from`: `{"`, `["`, either with blanks before the `"`, or `[` and numbers,
/// literals or arrays of them before it, as `[1, "` and `[[], "` open.
fn json_start(bytes: &[u8], mut from: usize) -> Option<usize> {
    while let Some(found) = memchr::memchr2(b'{', b'[', &bytes[from..]) {
        match string_after(bytes, from + found, b"\"") {
            Ok(()) => return Some(from + found),
            Err(stop) => from = stop,
        }
    }
    None
}

/// Where the JSON object or array opening at `open` ends: past its close, or
/// at the end of `bytes` when it never closes.
fn json_end(bytes: &[u8], open: usize) -> usize {
    let mut depth = 0_usize;
    let mut at = open;
    while let Some(&b) = bytes.get(at) {
        match b {
            b'"' => at = string_close(bytes, at + 1),
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return at + 1;
                }
            }
            _ => {}
        }
        at += 1;
    }
    bytes.len()
}

/// Where the JSON string whose text starts at `from` closes: its unescaped
/// `"`, or the end of `bytes`.
fn string_close(bytes: &[u8], mut from: usize) -> usize {
    while let Some(found) = memchr::memchr2(b'"', b'\\', &bytes[from..]) {
        let at = from + found;
        if bytes[at] == b'"' {
            return at;
        }
        from = at + 2;
        if from >= bytes.len() {
            break;
        }
    }
    bytes.len()
}

/// Where a place in a text sits, as [`JsonSpans::place`] reads it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Outside any JSON.
    Text,
    /// In JSON, outside any string of JSON written into one of its strings.
    Json,
    /// In a `\"` string of JSON written into one of its strings, as `{\"m\":\"x\"}` holds.
    Nested,
}

/// The JSON objects and arrays of a text, found and walked in order as
/// [`blanks`] asks of later places, so the text is read once.
struct JsonSpans<'b> {
    bytes: &'b [u8],
    /// The last one found, or an empty span at the end once there are no more.
    span: Range<usize>,
    /// How far the walk of `span` has read, and whether it ended in a string,
    /// how many objects and arrays written into that string are open, and
    /// whether it ended in a `\"` string of theirs.
    walked: usize,
    in_string: bool,
    inner: usize,
    nested: bool,
}

impl<'b> JsonSpans<'b> {
    const fn new(bytes: &'b [u8]) -> Self {
        Self {
            bytes,
            span: 0..0,
            walked: 0,
            in_string: false,
            inner: 0,
            nested: false,
        }
    }

    /// Where `at`, the start of a run of `\` at or past every place asked
    /// before, sits.
    fn place(&mut self, at: usize) -> Place {
        while self.span.end <= at {
            let Some(open) = json_start(self.bytes, self.span.end) else {
                self.span = self.bytes.len()..self.bytes.len();
                break;
            };
            self.span = open..json_end(self.bytes, open);
            (self.walked, self.in_string, self.inner, self.nested) = (open, false, 0, false);
        }
        if !self.span.contains(&at) {
            return Place::Text;
        }
        self.walk_to(at);
        if self.nested {
            Place::Nested
        } else {
            Place::Json
        }
    }

    /// Reads the span on to `at`, taking each run of `\` and the byte it
    /// escapes whole, so a walk stops only at the start of a run.
    fn walk_to(&mut self, at: usize) {
        let bytes = self.bytes;
        while self.walked < at {
            let b = bytes[self.walked];
            self.walked += 1;
            if !self.in_string {
                self.in_string = b == b'"';
            } else if b == b'"' {
                (self.in_string, self.inner, self.nested) = (false, 0, false);
            } else if b == b'\\' {
                let run = 1 + leading_run(&bytes[self.walked..]);
                self.walked += run - 1;
                if !run.is_multiple_of(2) {
                    // In JSON written into the string, a `\"` it decodes to a bare `"`
                    // opens or closes a string of that JSON. A quoted path is no JSON.
                    if self.inner > 0
                        && bytes.get(self.walked) == Some(&b'"')
                        && super::closes_inner_string(run)
                    {
                        self.nested = !self.nested;
                    }
                    self.walked += 1;
                }
            } else if !self.nested && matches!(b, b'{' | b'[') {
                // Inside held JSON every bracket counts, so its `]` or `}` closes only itself.
                self.inner += usize::from(
                    self.inner > 0 || string_after(bytes, self.walked - 1, b"\\\"").is_ok(),
                );
            } else if !self.nested && matches!(b, b'}' | b']') {
                self.inner = self.inner.saturating_sub(1);
            }
        }
    }
}

/// Reads on from the `{` or `[` at `open` to its first string, opening with
/// `quote`, through the numbers, literals, empty objects and arrays of them an
/// array may hold before it, or into an object it holds. `Err` holds where the read stopped, past `open`, so a search goes
/// on from there and reads each byte at most twice. JSON held in a string opens
/// its strings with `\"`.
fn string_after(bytes: &[u8], open: usize, quote: &[u8]) -> Result<(), usize> {
    let mut at = skip_space(bytes, open + 1);
    // Arrays opened past `open` and not yet closed.
    let mut depth = 0_usize;
    loop {
        // At a value.
        let after = match bytes.get(at) {
            _ if bytes[at..].starts_with(quote) => return Ok(()),
            _ if bytes[open] == b'{' => return Err(at),
            // An object in the array opens with its first key, a string, else it is empty.
            Some(b'{') => {
                let inside = skip_space(bytes, at + 1);
                if bytes[inside..].starts_with(quote) {
                    return Ok(());
                }
                if bytes.get(inside) != Some(&b'}') {
                    return Err(at);
                }
                inside + 1
            }
            Some(b'[') => {
                depth += 1;
                at = skip_space(bytes, at + 1);
                continue;
            }
            // The close of an empty array.
            Some(b']') if depth > 0 => {
                depth -= 1;
                at + 1
            }
            _ => match scalar_len(&bytes[at..]) {
                0 => return Err(at),
                len => at + len,
            },
        };
        // After a value: each `]` closes a nested array, then `,` leads to the next value.
        at = skip_space(bytes, after);
        while depth > 0 && bytes.get(at) == Some(&b']') {
            depth -= 1;
            at = skip_space(bytes, at + 1);
        }
        if bytes.get(at) != Some(&b',') {
            return Err(at);
        }
        at = skip_space(bytes, at + 1);
    }
}

/// The length of the JSON number, `true`, `false` or `null` at the start of `bytes`, or 0.
fn scalar_len(bytes: &[u8]) -> usize {
    match bytes {
        [b't', b'r', b'u', b'e', ..] | [b'n', b'u', b'l', b'l', ..] => 4,
        [b'f', b'a', b'l', b's', b'e', ..] => 5,
        [b'-' | b'0'..=b'9', ..] => bytes
            .iter()
            .take_while(|b| matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
            .count(),
        _ => 0,
    }
}

/// The pairs every blank [`blanks`] reads opens with: an ESC and its `[`, and a
/// `\` and the `u` of a JSON-escaped ESC or the letter of a `\n`, `\r` or `\t`.
/// `None` on a target with no Teddy.
static MAY_BLANK: LazyLock<Option<packed::Searcher>> = LazyLock::new(|| {
    packed::Config::new()
        .builder()
        .extend([&b"\x1b["[..], b"\\u", b"\\n", b"\\r", b"\\t"])
        .build()
});

/// Whether a shadow of `bytes` differs from them: they hold what [`blanks`]
/// reads. `first` is where their first ESC or `\` sits. From there, one vector
/// search for the pairs a blank opens with settles most texts, a Windows path's
/// `\` and a JSON string's `\"` among them, so only a text holding one walks
/// its `\` and ESC bytes. A `\n`, `\r` or `\t` blanks only in JSON, so one in a
/// Windows path, as `\temp` is, leads to no walk.
pub(in crate::sub::scrub::scrub) fn shadows(bytes: &[u8], first: usize) -> bool {
    let Some(pairs) = MAY_BLANK.as_ref() else {
        return blanks(bytes).next().is_some();
    };
    let mut json = None;
    pairs.find_iter(&bytes[first..]).any(|found| {
        found.pattern().as_usize() < 2 || *json.get_or_insert_with(|| holds_json(bytes))
    }) && blanks(bytes).next().is_some()
}

/// What a shadow stands in for, in order: each code or escape as its place in
/// the latest text, empty for a dropped code, and its bytes in the text read.
pub(in crate::sub::scrub::scrub) type Codes = Vec<(Range<usize>, Range<usize>)>;

/// How a shadow reads a terminal code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::sub::scrub::scrub) enum Form {
    /// Dropped, as a terminal shows it, so a word a code splits reads whole.
    Dropped,
    /// Blanked to as many spaces, so a word a code sets apart reads apart.
    Blanked,
}

/// A text a layer reads through its shadow: the text with each terminal code
/// read as its [`Form`] says, and in JSON each `\n`, `\r` or `\t` escape
/// blanked to two spaces, so a value next to one reads as it would after a blank.
pub(in crate::sub::scrub::scrub) trait Shadowed: ToOwned {
    /// The shadow and what it stands in for. `None` when there is none.
    /// `blanks` keeps what [`blanks`] read of the last text, so the same text
    /// shadowed again, in another form or by a later layer, isn't read again.
    fn shadow(&self, form: Form, blanks: &mut BlankCache) -> Option<(Self::Owned, Codes)>;

    /// Put each code and escape of `self` back into `out` where `codes` says it sits.
    fn restore(&self, out: &mut Self::Owned, codes: &Codes);
}

/// What [`blanks`] read of the last text a shadow was built from: the text, and
/// each blank in it with whether it is a terminal code, which the dropped form drops.
/// The text and its blanks are only ever kept or dropped together.
#[derive(Debug, Default)]
pub(in crate::sub::scrub::scrub) struct BlankCache {
    text: Vec<u8>,
    spans: Vec<(Range<usize>, bool)>,
}

impl Clone for BlankCache {
    /// An empty cache: a copy of the state it sits in reads its texts afresh.
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl BlankCache {
    /// Drops both buffers once either has grown past [`crate::sub::core::lease::KEEP_BYTES`].
    pub(in crate::sub::scrub::scrub) fn trim(&mut self) {
        let room = self.text.capacity() + self.spans.capacity() * size_of::<(Range<usize>, bool)>();
        if room > crate::sub::core::lease::KEEP_BYTES {
            *self = Self::default();
        }
    }

    /// The blanks of `bytes`, read once for as long as the cache holds those bytes.
    fn of(&mut self, bytes: &[u8]) -> &[(Range<usize>, bool)] {
        if self.text != bytes {
            self.text.clear();
            self.text.extend_from_slice(bytes);
            self.spans.clear();
            self.spans.extend(blanks(bytes).map(|span| {
                // A doubled code opens at the last `\` of its run.
                let lead = leading_run(&bytes[span.clone()]);
                let code = code_len(&bytes[span.start + lead.saturating_sub(1)..]) > 0;
                (span, code)
            }));
        }
        &self.spans
    }
}

impl Shadowed for [u8] {
    fn shadow(&self, form: Form, blanks: &mut BlankCache) -> Option<(Vec<u8>, Codes)> {
        let spans = blanks.of(self);
        if spans.is_empty() {
            return None;
        }
        let mut codes = Codes::with_capacity(spans.len());
        let mut shadow = Vec::with_capacity(self.len());
        let mut copied = 0;
        for (span, code) in spans {
            shadow.extend_from_slice(&self[copied..span.start]);
            let at = shadow.len();
            if form == Form::Blanked || !code {
                shadow.resize(at + span.len(), b' ');
            }
            codes.push((at..shadow.len(), span.clone()));
            copied = span.end;
        }
        shadow.extend_from_slice(&self[copied..]);
        Some((shadow, codes))
    }

    fn restore(&self, out: &mut Vec<u8>, codes: &Codes) {
        let mut built = Vec::with_capacity(out.len() + self.len());
        let mut copied = 0;
        for (place, from) in codes {
            built.extend_from_slice(&out[copied..place.start]);
            built.extend_from_slice(&self[from.clone()]);
            copied = place.end;
        }
        built.extend_from_slice(&out[copied..]);
        *out = built;
    }
}

impl Shadowed for str {
    fn shadow(&self, form: Form, blanks: &mut BlankCache) -> Option<(String, Codes)> {
        let (shadow, codes) = self.as_bytes().shadow(form, blanks)?;
        // A code and a blank are ASCII, so the shadow is as valid as the text.
        Some((String::from_utf8(shadow).ok()?, codes))
    }

    fn restore(&self, out: &mut String, codes: &Codes) {
        let mut built = String::with_capacity(out.len() + self.len());
        let mut copied = 0;
        for (place, from) in codes {
            built.push_str(&out[copied..place.start]);
            built.push_str(&self[from.clone()]);
            copied = place.end;
        }
        built.push_str(&out[copied..]);
        *out = built;
    }
}

/// The codes a shadow dropped, each with the bytes dropped before it.
fn dropped(codes: &Codes) -> Vec<(&Range<usize>, &Range<usize>, usize)> {
    let mut before = 0;
    codes
        .iter()
        .filter(|(place, _)| place.is_empty())
        .map(|(place, from)| {
            before += from.len();
            (place, from, before - from.len())
        })
        .collect()
}

/// Moves `spans`, places in a text, to where they sit in its shadow, `codes`
/// as [`Shadowed::shadow`] gave them. A place inside a dropped code lands where it was.
pub(in crate::sub::scrub::scrub) fn into_shadow<'s>(
    codes: &Codes,
    spans: impl IntoIterator<Item = &'s mut Range<usize>>,
) {
    let mut spans = spans.into_iter().peekable();
    if spans.peek().is_none() {
        return;
    }
    let dropped = dropped(codes);
    if dropped.is_empty() {
        return;
    }
    let moved = |p: usize| {
        let i = dropped.partition_point(|(_, from, _)| from.end <= p);
        let total = dropped
            .last()
            .map_or(0, |(_, from, before)| before + from.len());
        match dropped.get(i) {
            Some((_, from, before)) => p - before - p.saturating_sub(from.start),
            None => p - total,
        }
    };
    for span in spans {
        *span = moved(span.start)..moved(span.end);
    }
}

/// Moves `spans`, places in a shadow's latest text, to where they sit once
/// [`Shadowed::restore`] puts `codes` back: a code at a span's start goes
/// before it, and one at its end after it.
pub(in crate::sub::scrub::scrub) fn out_of_shadow<'s>(
    codes: &Codes,
    spans: impl IntoIterator<Item = &'s mut Range<usize>>,
) {
    let mut spans = spans.into_iter().peekable();
    if spans.peek().is_none() {
        return;
    }
    let dropped = dropped(codes);
    if dropped.is_empty() {
        return;
    }
    let put = |n: usize| {
        n.checked_sub(1)
            .map_or(0, |i| dropped[i].2 + dropped[i].1.len())
    };
    for span in spans {
        let start =
            span.start + put(dropped.partition_point(|(place, ..)| place.start <= span.start));
        let end = span.end + put(dropped.partition_point(|(place, ..)| place.start < span.end));
        *span = start..end.max(start);
    }
}

/// Whether `text` holds a byte that may start an escape or a terminal code, a `\u` or an ESC.
pub(super) fn may_escape(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(found) = memchr::memchr2(b'\\', 0x1b, &bytes[at..]) {
        let i = at + found;
        if bytes[i] == 0x1b || bytes.get(i + 1) == Some(&b'u') {
            return true;
        }
        at = i + 1;
    }
    false
}

/// `name` with each JSON `\uXXXX` escape read as the character it writes, a
/// surrogate pair as one character and a lone surrogate as U+FFFD, and each
/// terminal code dropped.
fn unescape(name: &str) -> Cow<'_, str> {
    if !may_escape(name) {
        return Cow::Borrowed(name);
    }
    let mut out = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(c) = rest.chars().next() {
        let code = code_len(rest.as_bytes());
        if code > 0 {
            rest = &rest[code..];
            continue;
        }
        let Some(unit) = code_unit(rest) else {
            out.push(c);
            rest = &rest[c.len_utf8()..];
            continue;
        };
        rest = &rest[6..];
        let low = code_unit(rest).filter(|l| (0xdc00..0xe000).contains(l));
        match (unit, low) {
            (0xd800..0xdc00, Some(low)) => {
                rest = &rest[6..];
                let pair = [unit, low];
                out.extend(char::decode_utf16(pair).map(|c| c.unwrap_or('\u{fffd}')));
            }
            _ => out.push(char::from_u32(u32::from(unit)).unwrap_or('\u{fffd}')),
        }
    }
    Cow::Owned(out)
}

/// `name` as it is compared, borrowed when it is ASCII with no escape in it
/// and so is its own skeleton.
pub(in crate::sub::scrub::scrub) fn skeleton(name: &str) -> Cow<'_, str> {
    let name = unescape(name);
    if name.is_ascii() {
        return name;
    }
    let name = name.as_ref();
    let mut out = String::with_capacity(name.len());
    let mut utf8 = [0; 4];
    for c in name.chars() {
        if c.is_ascii() {
            out.push(c);
        } else if is_ignorable(c) || is_mark(c) {
            // Prints nothing, or only marks the character before.
        } else if let Some(ascii) = narrow(c) {
            out.push(ascii);
        } else if c.is_uppercase() {
            // UTS 39 maps lower-case letters, so an upper-case one is mapped by
            // its lower-case form and its case put back: `P` and `p` in Cyrillic
            // then differ as `P` and `p` do.
            for lower in c.to_lowercase() {
                let mapped = confusable(lower.encode_utf8(&mut utf8));
                out.extend(mapped.filter(|&m| !is_mark(m)).flat_map(char::to_uppercase));
            }
        } else {
            out.extend(confusable(c.encode_utf8(&mut utf8)).filter(|&m| !is_mark(m)));
        }
    }
    Cow::Owned(out)
}
