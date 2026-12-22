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

/// One token and the byte range of the text it was read from.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Token<'a> {
    pub(super) tok: Tok<'a>,
    pub(super) span: Range<usize>,
}

/// What a token is.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Tok<'a> {
    /// An identifier.
    Ident(&'a str),
    /// The text inside a backtick-quoted identifier, which cel takes only as
    /// a field selected after a `.`.
    Quoted(&'a str),
    /// A string literal's value.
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
    /// Any other operator or punctuation: `*`, `/`, `%`, `{` and `}`.
    Other,
}

/// Text cel's lexer rejects, and where.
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

impl<'a> Lexed<'a> {
    /// The tokens cel's lexer reads, or the error it stops at.
    pub(super) fn strict(&self) -> Result<&[Token<'a>], &LexError> {
        self.error.as_ref().map_or(Ok(&self.tokens), Err)
    }
}

/// Every token of `text`, or the first error.
pub(super) fn tokens(text: &str) -> Result<Vec<Token<'_>>, LexError> {
    let lexed = lex(text);
    lexed.error.map_or(Ok(lexed.tokens), Err)
}

/// A run of names joined by dots, `Ident(.Ident)*`, as in `a.b.c`.
pub(super) struct DottedRun {
    /// The index of the token after the run.
    pub(super) end: usize,
    /// Whether a `{` follows it, which makes the run a message's type name,
    /// reserved words in it or not.
    pub(super) message: bool,
}

/// The run of names from the identifier at `at`.
#[inline]
pub(super) fn dotted_run(tokens: &[Token<'_>], at: usize, bytes: &[u8]) -> DottedRun {
    let mut end = at + 1;
    while let Some(
        [
            Token { tok: Tok::Dot, .. },
            Token {
                tok: Tok::Ident(_), ..
            },
        ],
    ) = tokens.get(end..end + 2)
    {
        end += 2;
    }
    let message = tokens
        .get(end)
        .is_some_and(|t| t.tok == Tok::Other && bytes[t.span.start] == b'{');
    DottedRun { end, message }
}

/// The `{` of a text still open, each a message literal's or a map's.
#[derive(Default)]
pub(super) struct Braces(Vec<bool>);

impl Braces {
    /// Takes in the token at `at`: a `{` opens a message literal's after a
    /// type name, as [`dotted_run`] reads one, and a map's after anything
    /// else, the operator `in` included. A `}` closes the last.
    #[inline]
    pub(super) fn note(&mut self, tokens: &[Token<'_>], text: &str, at: usize) {
        match other_byte(tokens, text, at) {
            Some(b'{') => self.0.push(follows_type_name(tokens, at)),
            Some(b'}') => {
                self.0.pop();
            }
            _ => {}
        }
    }

    /// Whether the name at `at`, quoted or not, labels a field of the message
    /// literal it's in: it follows that literal's `{` or a comma, and a colon
    /// follows it.
    #[inline]
    pub(super) fn labels(&self, tokens: &[Token<'_>], text: &str, at: usize) -> bool {
        self.0.last() == Some(&true)
            && matches!(
                tokens.get(at).map(|t| &t.tok),
                Some(Tok::Ident(_) | Tok::Quoted(_))
            )
            && tokens.get(at + 1).is_some_and(|t| t.tok == Tok::Colon)
            && at.checked_sub(1).is_some_and(|j| {
                tokens.get(j).is_some_and(|t| t.tok == Tok::Comma)
                    || other_byte(tokens, text, j) == Some(b'{')
            })
    }
}

/// Whether the token before the `{` at `at` ends a type name: an identifier,
/// and `in` only as a part after a dot, as in `pkg.in{}`. After any other `in`
/// it's the operator and the `{` opens a map.
#[inline]
fn follows_type_name(tokens: &[Token<'_>], at: usize) -> bool {
    let before = |back: usize| at.checked_sub(back).and_then(|j| tokens.get(j));
    match before(1) {
        Some(Token {
            tok: Tok::Ident(w), ..
        }) if *w != "in" => true,
        Some(Token {
            tok: Tok::Ident(_), ..
        }) => before(2).is_some_and(|t| t.tok == Tok::Dot),
        _ => false,
    }
}

/// The byte of the [`Tok::Other`] at `at`.
fn other_byte(tokens: &[Token<'_>], text: &str, at: usize) -> Option<u8> {
    tokens
        .get(at)
        .filter(|t| t.tok == Tok::Other)
        .map(|t| text.as_bytes()[t.span.start])
}

/// `text` lexed once.
pub(super) fn lex(text: &str) -> Lexed<'_> {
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
        b'*' | b'/' | b'%' | b'{' | b'}' => Tok::Other,
        _ => return None,
    };
    Some((tok, 1))
}

/// Whether a literal's backslashes are escapes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quoting {
    Escaped,
    Raw,
}

/// Whether a literal is a string or bytes.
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
    if kind == Kind::Bytes {
        return Ok((Tok::Bytes, end));
    }
    let body = &text[body_start..body_end.min(bytes.len())];
    if !escaped {
        let value = if body.contains('\r') {
            Cow::Owned(body.replace("\r\n", "\n").replace('\r', "\n"))
        } else {
            Cow::Borrowed(body)
        };
        return Ok((Tok::Str(value), end));
    }
    match unescape(body, body_start) {
        Ok(s) => Ok((Tok::Str(Cow::Owned(s)), end)),
        Err(e) => {
            error.get_or_insert(e);
            Ok((Tok::Other, end))
        }
    }
}

/// A string literal's body with CEL's escapes decoded, and each CRLF or lone
/// CR written as LF, as cel writes a line break in a literal.
fn unescape(body: &str, offset: usize) -> Result<String, LexError> {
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
            '\\' => Some('\\'),
            '?' => Some('?'),
            '"' => Some('"'),
            '\'' => Some('\''),
            '`' => Some('`'),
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
            'u' => (4, 16, 0),
            'U' => (8, 16, 0),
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
