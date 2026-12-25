// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/lex.rs
// Purpose:   Tokens of CEL text, with literal values decoded
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Tokens of CEL text, read as cel's grammar (`CEL.g4`) reads them.

use std::borrow::Cow;
use std::ops::Range;

use super::parse::too_long;

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Token<'a> {
    pub(super) tok: Tok<'a>,
    pub(super) span: Range<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Tok<'a> {
    Ident(&'a str),
    /// The text inside a backtick-quoted identifier, which cel takes only as
    /// a field selected after a `.`.
    Quoted(&'a str),
    Str(Cow<'a, str>),
    /// A bytes literal, which no lowered form takes.
    Bytes,
    Int(i64),
    Uint(u64),
    Double(f64),
    OrOr,
    AndAnd,
    Not,
    EqEq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Minus,
    Dot,
    Comma,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Question,
    Colon,
    Plus,
    /// `*`, `/` or `%`.
    Mul,
    LBrace,
    RBrace,
    /// A span cel's lexer rejects.
    Other,
}

impl Tok<'_> {
    /// Whether it opens a bracket of any kind or closes one, `None` for neither.
    pub(super) const fn opens(&self) -> Option<bool> {
        match self {
            Self::LParen | Self::LBracket | Self::LBrace => Some(true),
            Self::RParen | Self::RBracket | Self::RBrace => Some(false),
            _ => None,
        }
    }

    /// Whether it ends a value, so a `.` after it selects and a `-` subtracts.
    pub(super) fn ends_value(&self) -> bool {
        match self {
            Self::Ident(word) => *word != "in",
            Self::Quoted(_)
            | Self::Str(_)
            | Self::Bytes
            | Self::Int(_)
            | Self::Uint(_)
            | Self::Double(_) => true,
            _ => self.opens() == Some(false),
        }
    }
}

pub(super) fn tok<'t, 'a>(tokens: &'t [Token<'a>], at: usize) -> Option<&'t Tok<'a>> {
    tokens.get(at).map(|t| &t.tok)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LexError {
    pub(super) span: Range<usize>,
    pub(super) why: &'static str,
}

/// `text` lexed once. `tokens` reads each span cel's lexer rejects as one
/// [`Tok::Other`] and goes on, so no name inside a broken literal is read: a
/// one-line literal ends at its line break and a lone backtick is one byte.
/// `error` is the first of those spans, where cel's lexer stops.
pub(super) struct Lexed<'a> {
    pub(super) text: &'a str,
    pub(super) tokens: Vec<Token<'a>>,
    pub(super) error: Option<LexError>,
}

pub(super) fn tokens(text: &str) -> Result<Vec<Token<'_>>, LexError> {
    let lexed = lex(text);
    lexed.error.map_or(Ok(lexed.tokens), Err)
}

/// The index after the run of names joined by dots, as in `a.b.c`, that starts at `at`, and
/// whether a `{` follows it, which makes the run a message's type name, reserved words in it or
/// not.
#[inline]
pub(super) fn dotted_run(tokens: &[Token<'_>], at: usize) -> (usize, bool) {
    let mut end = at + 1;
    while let (Some(Tok::Dot), Some(Tok::Ident(_))) = (tok(tokens, end), tok(tokens, end + 1)) {
        end += 2;
    }
    (end, tok(tokens, end) == Some(&Tok::LBrace))
}

/// The `{` of a text still open, each a message literal's or a map's.
#[derive(Default)]
pub(super) struct Braces(Vec<bool>);

impl Braces {
    /// Takes in the token at `at`: a `{` opens a message literal's after a
    /// type name, as [`dotted_run`] reads one, and a map's after anything
    /// else, the operator `in` included. A `}` closes the last.
    #[inline]
    pub(super) fn note(&mut self, tokens: &[Token<'_>], at: usize) {
        match tok(tokens, at) {
            Some(Tok::LBrace) => self.0.push(follows_type_name(tokens, at)),
            Some(Tok::RBrace) => _ = self.0.pop(),
            _ => {}
        }
    }

    /// Whether the name at `at`, quoted or not, labels a field of the message
    /// literal it's in: it follows that literal's `{` or a comma, and a colon
    /// follows it.
    #[inline]
    pub(super) fn labels(&self, tokens: &[Token<'_>], at: usize) -> bool {
        let before = at.checked_sub(1).and_then(|j| tok(tokens, j));
        self.0.last() == Some(&true)
            && matches!(tok(tokens, at), Some(Tok::Ident(_) | Tok::Quoted(_)))
            && tok(tokens, at + 1) == Some(&Tok::Colon)
            && matches!(before, Some(Tok::Comma | Tok::LBrace))
    }
}

/// Whether the token before the `{` at `at` ends a type name: an identifier,
/// and `in` only as a part after a dot, as in `pkg.in{}`. After any other `in`
/// it's the operator and the `{` opens a map.
#[inline]
fn follows_type_name(tokens: &[Token<'_>], at: usize) -> bool {
    let before = |back: usize| at.checked_sub(back).and_then(|j| tok(tokens, j));
    match before(1) {
        Some(Tok::Ident("in")) => before(2) == Some(&Tok::Dot),
        name => matches!(name, Some(Tok::Ident(_))),
    }
}

/// `text` lexed once. No tokens for text too long to parse.
pub(super) fn lex(text: &str) -> Lexed<'_> {
    if too_long(text) {
        return Lexed {
            text,
            tokens: Vec::new(),
            error: None,
        };
    }
    lex_whole(text)
}

/// [`lex`] with no length limit, for text grippo wrote itself.
pub(super) fn lex_whole(text: &str) -> Lexed<'_> {
    let bytes = text.as_bytes();
    // Most texts have under one token per two bytes, so one allocation holds them.
    let mut out = Vec::with_capacity((text.len() / 2 + 1).min(256));
    let mut error = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let start = i;
        if is_space(b) {
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"//") {
            i = memchr::memchr(b'\n', &bytes[i..]).map_or(bytes.len(), |n| i + n);
            continue;
        }
        let step = if is_quote(b) {
            string(text, i, Quoting::Escaped, Kind::Text, &mut error)
        } else if b.is_ascii_digit()
            || (b == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit))
        {
            number(
                text,
                i,
                out.last().is_some_and(|t: &Token<'_>| t.tok == Tok::Minus),
            )
        } else if is_ident_start(b) {
            let mut end = i;
            while end < bytes.len() && is_ident_char(bytes[end]) {
                end += 1;
            }
            let word = &text[start..end];
            match bytes.get(end) {
                Some(&q) if is_quote(q) && LITERAL_PREFIXES.contains(&word) => {
                    let has = |c: u8| word.bytes().any(|w| w.eq_ignore_ascii_case(&c));
                    let quoting = if has(b'r') {
                        Quoting::Raw
                    } else {
                        Quoting::Escaped
                    };
                    let kind = if has(b'b') { Kind::Bytes } else { Kind::Text };
                    string(text, end, quoting, kind, &mut error)
                }
                _ => Ok((Tok::Ident(word), end)),
            }
        } else if b == b'`' {
            let body = bytes[i + 1..]
                .iter()
                .take_while(|c| is_escaped_ident_byte(**c))
                .count();
            if body == 0 || bytes.get(i + 1 + body) != Some(&b'`') {
                Err(LexError {
                    span: i..i + 1,
                    why: "a backtick that opens no quoted identifier",
                })
            } else {
                Ok((Tok::Quoted(&text[start + 1..i + 1 + body]), i + body + 2))
            }
        } else {
            punct(&bytes[i..]).map_or_else(
                || {
                    let n = text[i..].chars().next().map_or(1, char::len_utf8);
                    Err(LexError {
                        span: i..i + n,
                        why: "a character cel's grammar has no token for",
                    })
                },
                |(tok, n)| Ok((tok, i + n)),
            )
        };
        let (tok, end) = step.unwrap_or_else(|e| {
            let end = e.span.end.max(start + 1);
            error.get_or_insert(e);
            (Tok::Other, end)
        });
        i = end;
        out.push(Token {
            tok,
            span: start..i,
        });
    }
    Lexed {
        text,
        tokens: out,
        error,
    }
}

/// The operator or punctuation `rest` starts with, and its length. `None`
/// for a character `CEL.g4` has no token for, a vertical tab among them.
fn punct(rest: &[u8]) -> Option<(Tok<'static>, usize)> {
    match rest.get(..2).unwrap_or_default() {
        b"||" => return Some((Tok::OrOr, 2)),
        b"&&" => return Some((Tok::AndAnd, 2)),
        b"==" => return Some((Tok::EqEq, 2)),
        b"!=" => return Some((Tok::Ne, 2)),
        b"<=" => return Some((Tok::Le, 2)),
        b">=" => return Some((Tok::Ge, 2)),
        _ => {}
    }
    let tok = match rest.first()? {
        b'!' => Tok::Not,
        b'<' => Tok::Lt,
        b'>' => Tok::Gt,
        b'-' => Tok::Minus,
        b'.' => Tok::Dot,
        b',' => Tok::Comma,
        b'(' => Tok::LParen,
        b')' => Tok::RParen,
        b'[' => Tok::LBracket,
        b']' => Tok::RBracket,
        b'?' => Tok::Question,
        b':' => Tok::Colon,
        b'+' => Tok::Plus,
        b'*' | b'/' | b'%' => Tok::Mul,
        b'{' => Tok::LBrace,
        b'}' => Tok::RBrace,
        _ => return None,
    };
    Some((tok, 1))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quoting {
    Escaped,
    Raw,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Text,
    Bytes,
}

/// The literal whose opening quote is at `at`, and the index after it. A bad
/// escape goes to `error` and the literal reads as one [`Tok::Other`].
fn string<'a>(
    text: &'a str,
    at: usize,
    quoting: Quoting,
    kind: Kind,
    error: &mut Option<LexError>,
) -> Result<(Tok<'a>, usize), LexError> {
    let bytes = text.as_bytes();
    let quote = bytes[at];
    let triple = bytes[at..].starts_with(&[quote; 3]);
    let open = if triple { 3 } else { 1 };
    let body_start = at + open;
    let mut i = body_start;
    let mut escaped = false;
    let body_end = loop {
        let Some(&b) = bytes.get(i) else {
            if triple {
                // cel reads an unclosed `"""` as an empty literal, then a new
                // one opening at the third quote.
                let empty = if kind == Kind::Bytes {
                    Tok::Bytes
                } else {
                    Tok::Str(Cow::Borrowed(""))
                };
                return Ok((empty, at + 2));
            }
            return Err(LexError {
                span: at..bytes.len(),
                why: "a string literal with no closing quote",
            });
        };
        if triple && bytes[i..].starts_with(&[quote; 3]) || !triple && b == quote {
            break i;
        }
        if !triple && (b == b'\n' || b == b'\r') {
            return Err(LexError {
                span: at..i,
                why: "a line break inside a one-line string literal",
            });
        }
        if quoting == Quoting::Escaped && b == b'\\' {
            escaped = true;
            i += 2;
        } else {
            i += 1;
        }
    };
    let end = body_end + open;
    let body = &text[body_start..body_end.min(bytes.len())];
    if !escaped {
        if kind == Kind::Bytes {
            return Ok((Tok::Bytes, end));
        }
        let value = if body.contains('\r') {
            Cow::Owned(body.replace("\r\n", "\n").replace('\r', "\n"))
        } else {
            Cow::Borrowed(body)
        };
        return Ok((Tok::Str(value), end));
    }
    match unescape(body, body_start, kind) {
        Ok(_) if kind == Kind::Bytes => Ok((Tok::Bytes, end)),
        Ok(s) => Ok((Tok::Str(Cow::Owned(s)), end)),
        Err(e) => {
            error.get_or_insert(e);
            Ok((Tok::Other, end))
        }
    }
}

/// A string literal's body with CEL's escapes decoded, and each CRLF or lone
/// CR written as LF, as cel writes a line break in a literal. Of a bytes
/// literal's only the error counts, since no form reads its value.
fn unescape(body: &str, offset: usize, kind: Kind) -> Result<String, LexError> {
    let mut out = String::with_capacity(body.len());
    let mut chars = body.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if c == '\r' {
            if chars.peek().is_none_or(|&(_, n)| n != '\n') {
                out.push('\n');
            }
            continue;
        }
        if c != '\\' {
            out.push(c);
            continue;
        }
        let escaped = chars.clone().next().map_or(0, |(_, e)| e.len_utf8());
        let bad = |why| LexError {
            span: offset + at..offset + at + 1 + escaped,
            why,
        };
        let Some((_, e)) = chars.next() else {
            return Err(bad("a backslash at the end of a string literal"));
        };
        let simple = match e {
            '\\' | '?' | '"' | '\'' | '`' => Some(e),
            'a' => Some('\x07'),
            'b' => Some('\x08'),
            'f' => Some('\x0c'),
            'n' => Some('\n'),
            'r' => Some('\r'),
            't' => Some('\t'),
            'v' => Some('\x0b'),
            _ => None,
        };
        if let Some(s) = simple {
            out.push(s);
            continue;
        }
        let (digits, radix, mut value) = match e {
            'x' | 'X' => (2, 16, 0),
            'u' if kind == Kind::Text => (4, 16, 0),
            'U' if kind == Kind::Text => (8, 16, 0),
            '0'..='3' => (2, 8, e.to_digit(8).unwrap_or(0)),
            _ => return Err(bad("an escape CEL doesn't define")),
        };
        for _ in 0..digits {
            let Some(d) = chars.next().and_then(|(_, d)| d.to_digit(radix)) else {
                return Err(bad("an escape with too few digits"));
            };
            value = value * radix + d;
        }
        let Some(ch) = char::from_u32(value) else {
            return Err(bad("an escape naming no Unicode scalar value"));
        };
        out.push(ch);
    }
    Ok(out)
}

/// The number literal at `at` and the index after it. After a `-`, the
/// magnitude 2^63 is `i64::MIN`, as cel reads `-9223372036854775808`.
fn number(text: &str, at: usize, negated: bool) -> Result<(Tok<'_>, usize), LexError> {
    let bytes = text.as_bytes();
    let bad = |end: usize, why| LexError { span: at..end, why };
    if bytes[at..].starts_with(b"0x") {
        let digits = bytes[at + 2..]
            .iter()
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        let end = at + 2 + digits;
        let v = u64::from_str_radix(&text[at + 2..end], 16)
            .map_err(|_| bad(end, "a hex literal with no digits or out of range"))?;
        return int_token(v, bytes.get(end), end, negated)
            .ok_or_else(|| bad(end, "an int literal out of range"));
    }
    let digits = |mut i: usize| {
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        i
    };
    let mut i = digits(at);
    let mut double = false;
    if bytes.get(i) == Some(&b'.') && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
        double = true;
        i = digits(i + 1);
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(bytes.get(i + 1), Some(b'+' | b'-')));
        if bytes.get(i + 1 + sign).is_some_and(u8::is_ascii_digit) {
            double = true;
            i = digits(i + 1 + sign);
        }
    }
    if double {
        let v: f64 = text[at..i]
            .parse()
            .map_err(|_| bad(i, "a malformed double literal"))?;
        if v.is_infinite() {
            return Err(bad(i, "a double literal out of range"));
        }
        return Ok((Tok::Double(v), i));
    }
    let v: u64 = text[at..i]
        .parse()
        .map_err(|_| bad(i, "an int literal out of range"))?;
    int_token(v, bytes.get(i), i, negated).ok_or_else(|| bad(i, "an int literal out of range"))
}

/// An int or, with a `u` suffix, a uint, and the index after it.
/// [`Tok::Int`] holds `i64::MIN` for the magnitude 2^63 after a `-`, which
/// the parser's negation leaves as it is.
fn int_token(
    v: u64,
    next: Option<&u8>,
    end: usize,
    negated: bool,
) -> Option<(Tok<'static>, usize)> {
    if matches!(next, Some(b'u' | b'U')) {
        return Some((Tok::Uint(v), end + 1));
    }
    if negated && v == i64::MIN.unsigned_abs() {
        return Some((Tok::Int(i64::MIN), end));
    }
    i64::try_from(v).ok().map(|n| (Tok::Int(n), end))
}

const fn is_quote(b: u8) -> bool {
    b == b'"' || b == b'\''
}

/// Whole names that open a literal when a quote follows directly: cel's
/// bytes prefix comes before its raw prefix.
const LITERAL_PREFIXES: &[&str] = &["r", "R", "b", "B", "br", "bR", "Br", "BR"];

/// Whitespace as cel's grammar reads it: `WHITESPACE` in cel-rust 0.16.1's
/// `CEL.g4` takes no vertical tab.
const fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0c')
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const fn is_escaped_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'/' | b' ')
}
