// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/logfp.rs
// Purpose:   LogFP: log values a check would wrongly take for PII or a secret
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `LogFP`, log false positives: values common in logs that a check would
//! wrongly take for PII or a secret, such as a millisecond timestamp, which
//! passes a card's Luhn check one time in ten.
//!
//! A policy leaves every member but [`LogFp::DigitColumns`] alone by
//! default, counting each as [`super::FindKind::LogFp`], and checks a member
//! it opts into as it checks any other value. `DigitColumns` is checked by
//! default and left only by opting out, as a row's widths can't prove a card
//! isn't one. A key or word that anchors the check beats every member, and
//! so does one anywhere in the member's unit: the text a call scrubs, or a
//! record's every name and value. So does a credential's name at any word
//! of a name there, as in `password_sha256`. Text in the unit that looks
//! like a token grippo writes is read as any other.
//!
//! A member is read whole: a value is one only when its whole token parses as
//! the member, set apart by a blank, a quote, a bracket or a separator. A
//! value joined to more text by a dash, a dot, a slash or a letter is none.

use std::borrow::Borrow;
use std::cell::{Cell, RefCell};
use std::fmt;
use std::ops::Range;
use std::str::FromStr;

use super::field::CredentialMatcher;
use super::pii::{self, Pii};
use super::written::Held;

/// One kind of log value a check would wrongly take for PII or a secret.
/// Config names it as [`LogFp::name`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum LogFp {
    /// A bare 10-digit number from 1,000,000,000 to 1,999,999,999: epoch
    /// seconds.
    Epoch,
    /// A bare 13-digit number from 1e12 to 2e12: epoch milliseconds, which
    /// pass the card check's Luhn 1 time in 10.
    EpochMs,
    /// A bare 16-digit number from 1e15 to 2e15: epoch microseconds.
    EpochUs,
    /// A bare 19-digit number from 1e18 to 2e18: epoch nanoseconds, as in
    /// OTLP's `timeUnixNano`.
    EpochNs,
    /// A digest a generic secret rule takes for a key: 32, 40 or 64 hex
    /// digits under a field name made of `hash`, `sha`, `md5`, `digest`,
    /// `fingerprint`, `checksum` or `thumbprint` and words naming what was
    /// hashed, such as `file` or `content`, or a value right after `SHA256:`
    /// or `MD5:`, found by a rule whose config sets `logFpDigest = true`, as
    /// the bundled `generic-api-key` does. No other rule's find is skipped,
    /// whatever its id.
    Digest,
    /// A token that is exactly one of a fixed list of SSH algorithm names the
    /// email check reads as an address, such as
    /// `chacha20-poly1305@openssh.com`. A mailbox at the same domain is
    /// checked.
    SshAlgo,
    /// A card read inside a row of six or more digit columns of one width
    /// and one kind of gap, such as fan speeds, with no card word before it. A card beside its
    /// expiry and CVV is no row. Checked by default, as a real card can sit
    /// in numeric columns: [`super::PolicyBuilder::skip_log_fp`] leaves it.
    DigitColumns,
    /// A card read in a GUID whose last two groups are all digits: 8, 4, 4,
    /// 4 and 12 hex digits joined by `-`.
    UuidTail,
    /// A 17 to 19 digit integer that fits a signed 64-bit one: an HDFS block
    /// id after `blk_` or `blk_-`, or a bare one outside the epoch ranges
    /// under a name for an id, a count or a size, as `bytes=` is.
    Int64,
    /// The sub-authorities of a Windows SID, `S-1-5-21-...`, as MS-DTYP
    /// section 2.4.2.1 writes one.
    WinSid,
    /// A bare `YYYYMMDD` date from 1990 to 2039.
    Date8,
}

impl LogFp {
    /// Every member, epoch first.
    pub const ALL: &'static [Self] = &[
        Self::Epoch,
        Self::EpochMs,
        Self::EpochUs,
        Self::EpochNs,
        Self::Digest,
        Self::SshAlgo,
        Self::DigitColumns,
        Self::UuidTail,
        Self::Int64,
        Self::WinSid,
        Self::Date8,
    ];

    /// Its name in config and in grippo-py: `epoch`, `epoch_ms`, `epoch_us`,
    /// `epoch_ns`, `digest`, `ssh_algo`, `digit_columns`, `uuid_tail`,
    /// `int64`, `win_sid`, `date8`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Epoch => "epoch",
            Self::EpochMs => "epoch_ms",
            Self::EpochUs => "epoch_us",
            Self::EpochNs => "epoch_ns",
            Self::Digest => "digest",
            Self::SshAlgo => "ssh_algo",
            Self::DigitColumns => "digit_columns",
            Self::UuidTail => "uuid_tail",
            Self::Int64 => "int64",
            Self::WinSid => "win_sid",
            Self::Date8 => "date8",
        }
    }

    const fn bit(self) -> u16 {
        1 << self as u16
    }
}

impl fmt::Display for LogFp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A name that is no [`LogFp`] member.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no LogFP member is named {0:?}")]
pub struct UnknownLogFp(pub String);

impl FromStr for LogFp {
    type Err = UnknownLogFp;

    fn from_str(name: &str) -> Result<Self, UnknownLogFp> {
        Self::ALL
            .iter()
            .copied()
            .find(|m| m.name() == name)
            .ok_or_else(|| UnknownLogFp(name.to_owned()))
    }
}

/// The members a policy checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LogFps(u16);

impl Default for LogFps {
    /// [`LogFp::DigitColumns`] alone.
    fn default() -> Self {
        Self(LogFp::DigitColumns.bit())
    }
}

impl LogFps {
    pub(super) fn with<M: Borrow<LogFp>>(self, members: impl IntoIterator<Item = M>) -> Self {
        Self(
            members
                .into_iter()
                .fold(self.0, |bits, m| bits | m.borrow().bit()),
        )
    }

    pub(super) fn without<M: Borrow<LogFp>>(self, members: impl IntoIterator<Item = M>) -> Self {
        Self(
            members
                .into_iter()
                .fold(self.0, |bits, m| bits & !m.borrow().bit()),
        )
    }

    pub(super) const fn has(self, member: LogFp) -> bool {
        self.0 & member.bit() != 0
    }
}

/// Where an exemption looks for a sensitive word.
#[derive(Clone, Copy)]
pub(super) enum UnitOf<'u> {
    /// The text the call scrubs.
    Text,
    /// A record's names and values.
    Record(&'u RecordUnit<'u>),
    /// Nowhere: every word counts as there, so no member is exempt.
    Sensitive,
}

/// A record's names and values, written out the first time an exemption
/// asks, and what each question found there.
pub(super) struct RecordUnit<'f> {
    fill: &'f dyn Fn(&mut String),
    text: RefCell<Option<String>>,
    seen: Cell<Seen>,
    /// Values an exemption left in the value scrubbed last, for a record walk
    /// to settle once every value's tokens are known. `None` settles them in
    /// the value.
    held: Option<RefCell<Vec<Held>>>,
}

impl<'f> RecordUnit<'f> {
    /// The unit `fill` writes out.
    pub(super) fn new(fill: &'f dyn Fn(&mut String)) -> Self {
        Self {
            fill,
            text: RefCell::new(None),
            seen: Cell::new(Seen::default()),
            held: None,
        }
    }

    /// [`RecordUnit::new`], its values' exemptions left to the walk:
    /// [`RecordUnit::take_held`] has each value's.
    pub(super) fn deferred(fill: &'f dyn Fn(&mut String)) -> Self {
        Self {
            held: Some(RefCell::default()),
            ..Self::new(fill)
        }
    }

    /// The values an exemption left in the value scrubbed last.
    pub(super) fn take_held(&self) -> Vec<Held> {
        self.held
            .as_ref()
            .map_or_default(|held| std::mem::take(&mut *held.borrow_mut()))
    }
}

/// The questions asked of a unit, a bit each, and those answered yes.
#[derive(Debug, Clone, Copy, Default)]
struct Seen {
    asked: u64,
    yes: u64,
}

impl Seen {
    fn answer(&mut self, bit: u64, ask: impl FnOnce() -> bool) -> bool {
        if self.asked & bit == 0 {
            self.asked |= bit;
            if ask() {
                self.yes |= bit;
            }
        }
        self.yes & bit != 0
    }
}

/// The unit of one scrub call, each question read once.
pub(super) struct Unit<'u> {
    of: UnitOf<'u>,
    /// The call's text, for [`UnitOf::Text`].
    text: &'u [u8],
    seen: Seen,
}

/// The question bit for whether a credential's name is in the unit, apart
/// from the PII checks' bits.
const CREDENTIAL: u64 = 1 << 63;

impl<'u> Unit<'u> {
    pub(super) const fn new(of: UnitOf<'u>, text: &'u [u8]) -> Self {
        Self {
            of,
            text,
            seen: Seen { asked: 0, yes: 0 },
        }
    }

    /// Whether PII check `k`, `check`, finds a word that anchors it.
    pub(super) fn anchors(&mut self, k: usize, check: &Pii) -> bool {
        self.has(1 << k, |text| check.sensitive_in(text))
    }

    /// Whether a name `credentials` reads as a credential's is in the unit.
    pub(super) fn names_credential(&mut self, credentials: &CredentialMatcher) -> bool {
        self.has(CREDENTIAL, |text| names_credential(text, credentials))
    }

    /// Moves `held` to the record walk when it settles them, leaving it
    /// empty. Any other unit leaves `held` alone.
    pub(super) fn defer(&self, held: &mut Vec<Held>) {
        if let UnitOf::Record(RecordUnit { held: Some(to), .. }) = self.of {
            to.borrow_mut().append(held);
        }
    }

    fn has(&mut self, bit: u64, ask: impl FnOnce(&str) -> bool) -> bool {
        match self.of {
            UnitOf::Sensitive => true,
            UnitOf::Text => self
                .seen
                .answer(bit, || ask(&String::from_utf8_lossy(self.text))),
            UnitOf::Record(record) => {
                let mut seen = record.seen.get();
                let yes = seen.answer(bit, || {
                    let mut text = record.text.borrow_mut();
                    ask(text.get_or_insert_with(|| {
                        let mut out = String::new();
                        (record.fill)(&mut out);
                        out
                    }))
                });
                record.seen.set(seen);
                yes
            }
        }
    }
}

/// The most names a key can hold, set apart by blanks or other separators,
/// as in `API key`, `Telegram API hash` or `client:key_hash`.
const KEY_NAMES: usize = 4;

/// The longest key [`names_credential`] reads. A longer one holds a
/// credential's name, so no exemption reads it, and the read stays linear.
const KEY_LIMIT: usize = 256;

/// Whether a name in `text`, a run of [`pii::is_name_char`]s, holds a
/// credential's name at any word. A name is read into its words by
/// [`super::field::joined_words`] with the names after it on its line, up to
/// [`KEY_NAMES`], whatever sets them apart, and `credentials` matches it up
/// to each word, so `password_sha256`, `token_checksum`, `api key` and
/// `signing/key` hold one. Text that looks like a token is read as any other.
/// A name is cut as `joined_words` reads it: a `\uXXXX` escape is the
/// character it writes, and a colour sequence prints nothing, so a name
/// with a letter written as an escape is one name.
pub(super) fn names_credential(text: &str, credentials: &CredentialMatcher) -> bool {
    // Each name, and whether it is on the line of the one before.
    let mut names: Vec<(&str, bool)> = Vec::new();
    let (mut start, mut last, mut i) = (None, 0, 0);
    loop {
        let (len, in_name) = text[i..]
            .chars()
            .next()
            .map_or((0, Some(false)), |c| name_piece(&text[i..], c));
        match (in_name, start) {
            (Some(true), None) => start = Some(i),
            (Some(false), Some(from)) => {
                start = None;
                let same_line = !text[last..from].contains(['\n', '\r']);
                names.push((&text[from..i], !names.is_empty() && same_line));
                last = i;
            }
            _ => {}
        }
        if len == 0 {
            break;
        }
        i += len;
    }
    (0..names.len()).any(|i| {
        let mut key = names[i].0.to_owned();
        for &(name, _) in names[i + 1..]
            .iter()
            .take(KEY_NAMES - 1)
            .take_while(|(_, same_line)| *same_line)
        {
            key.push(' ');
            key.push_str(name);
        }
        if key.len() > KEY_LIMIT {
            return true;
        }
        let words = super::field::joined_words(&key);
        let ends = words.match_indices('_').map(|(at, _)| at);
        ends.chain(std::iter::once(words.len()))
            .any(|end| credentials.matches(&words[..end], ""))
    })
}

/// The bytes `c`, at the start of `rest`, takes and whether it's a name's
/// character, read as [`super::field::joined_words`] reads a name: a JSON
/// `\uXXXX` escape, a surrogate pair as one, is the character it writes, and
/// an ANSI colour sequence is `None`, neither in a name nor apart from one.
fn name_piece(rest: &str, c: char) -> (usize, Option<bool>) {
    let unit = |at: usize| {
        let hex = rest.get(at..)?.strip_prefix("\\u")?.get(..4)?;
        let hex = hex.bytes().all(|b| b.is_ascii_hexdigit()).then_some(hex)?;
        u16::from_str_radix(hex, 16).ok()
    };
    match c {
        '\\' => {
            if let Some(high) = unit(0) {
                let low = unit(6).filter(|l| (0xdc00..0xe000).contains(l));
                let (len, decoded) = match (high, low) {
                    (0xd800..0xdc00, Some(low)) => (
                        12,
                        char::decode_utf16([high, low]).next().and_then(Result::ok),
                    ),
                    _ => (6, char::from_u32(u32::from(high))),
                };
                return (len, Some(decoded.is_some_and(pii::is_name_char)));
            }
        }
        '\x1b' => {
            let bytes = rest.as_bytes();
            let params = bytes
                .get(2..)
                .unwrap_or_default()
                .iter()
                .take_while(|&&b| b.is_ascii_digit() || b == b';')
                .count();
            if bytes.get(1) == Some(&b'[') && bytes.get(2 + params) == Some(&b'm') {
                return (3 + params, None);
            }
        }
        _ => {}
    }
    (c.len_utf8(), Some(pii::is_name_char(c)))
}

/// The epoch member a bare run of `digits` is, by length and value.
fn epoch(digits: &str) -> Option<LogFp> {
    let (member, low) = match digits.len() {
        10 => (LogFp::Epoch, 1_000_000_000_u64),
        13 => (LogFp::EpochMs, 1_000_000_000_000),
        16 => (LogFp::EpochUs, 1_000_000_000_000_000),
        19 => (LogFp::EpochNs, 1_000_000_000_000_000_000),
        _ => return None,
    };
    let value: u64 = digits.parse().ok()?;
    (low..low * 2).contains(&value).then_some(member)
}

/// Whether `digits` is a `YYYYMMDD` date from 1990 to 2039.
fn date8(digits: &str) -> bool {
    let num = |r: Range<usize>| digits.get(r).and_then(|s| s.parse::<u32>().ok());
    let (8, Some(year), Some(month), Some(day)) = (digits.len(), num(0..4), num(4..6), num(6..8))
    else {
        return false;
    };
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return false,
    };
    (1990..=2039).contains(&year) && (1..=days).contains(&day)
}

/// The member a number of ASCII digits alone is: an epoch, a date or a long
/// integer, the last only when `counted` says it is an id, a count or a
/// size. `None` for one written with any other character.
pub(super) fn number(digits: &str, counted: bool) -> Option<LogFp> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    epoch(digits)
        .or_else(|| date8(digits).then_some(LogFp::Date8))
        .or_else(|| (counted && int64(digits, false)).then_some(LogFp::Int64))
}

/// The [`number`] member `text[m]` is when it is a token of its own. Joined
/// to HDFS's `blk_` or `blk_-` before it, it is a block id, so
/// [`LogFp::Int64`] or nothing.
pub(super) fn bare(text: &str, m: &Range<usize>, counted: bool) -> Option<LogFp> {
    let before = &text[..m.start];
    let digits = &text[m.clone()];
    let block = before
        .strip_suffix("blk_-")
        .map(|b| (b.len(), true))
        .or_else(|| before.strip_suffix("blk_").map(|b| (b.len(), false)));
    match block {
        Some((start, negative)) => {
            (alone(text, &(start..m.end)) && int64(digits, negative)).then_some(LogFp::Int64)
        }
        None => alone(text, m).then(|| number(digits, counted)).flatten(),
    }
}

/// Whether `digits`, 17 to 19 ASCII digits, fit a signed 64-bit integer,
/// negative when `negative` says so.
fn int64(digits: &str, negative: bool) -> bool {
    let limit = 1_u64 << 63;
    (17..=19).contains(&digits.len())
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits
            .parse::<u64>()
            .is_ok_and(|v| if negative { v <= limit } else { v < limit })
}

/// What sets a token apart besides a blank and the text's edge: a quote, a
/// bracket, an escape's `\`, as in JSON's `\"`, or a key's or a list's
/// separator.
const APART: &str = "\"'`\\=:,;()[]{}<>|";

/// Whether `c`, the character beside a token or `None` at the text's edge,
/// sets it apart, so a value joined by a dash, a dot, a slash or a letter is
/// read whole with what it is joined to.
fn apart(c: Option<char>) -> bool {
    c.is_none_or(|c| c.is_whitespace() || APART.contains(c))
}

/// Whether `text[m]` is a token of its own, [`apart`] at both ends.
fn alone(text: &str, m: &Range<usize>) -> bool {
    apart(text[..m.start].chars().next_back()) && apart(text[m.end..].chars().next())
}

/// The character `b` starts with, U+FFFD when its first byte starts none.
/// Only the first 4 bytes are decoded, so m values on a line cost linear work.
pub(super) fn first_char(b: &[u8]) -> Option<char> {
    let chunk = b[..b.len().min(4)].utf8_chunks().next()?;
    #[cfg(test)]
    KEY_BYTES.with(|n| n.set(n.get() + chunk.valid().len() + chunk.invalid().len()));
    Some(
        chunk
            .valid()
            .chars()
            .next()
            .unwrap_or(char::REPLACEMENT_CHARACTER),
    )
}

/// Words a field's name holds when its number is an id, a count or a size.
pub(super) const COUNT_WORDS: [&str; 10] = [
    "id", "ids", "count", "counter", "bytes", "size", "offset", "seq", "sequence", "total",
];

/// Whether `words`, a name's words joined by `_`, name an id, a count or a
/// size.
pub(super) fn counts(words: &str) -> bool {
    words.split('_').any(|w| COUNT_WORDS.contains(&w))
}

/// Whether the text `before` a number ends with HDFS's `blk_` block prefix,
/// or with a name that [`counts`] and a `=` or `:`.
pub(super) fn counted_after(before: &str) -> bool {
    if before.ends_with("blk_") || before.ends_with("blk_-") {
        return true;
    }
    let name = before.trim_end_matches([' ', '"', '\'']);
    let Some(name) = name.strip_suffix(['=', ':']) else {
        return false;
    };
    let name = name.trim_end_matches([' ', '"', '\'']);
    let start = name
        .trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        .len();
    counts(&super::field::joined_words(&name[start..]))
}

/// The run around `m` in `b` of the bytes `part` accepts.
fn token(b: &[u8], m: &Range<usize>, part: impl Fn(u8) -> bool) -> Range<usize> {
    let start = b[..m.start]
        .iter()
        .rposition(|&c| !part(c))
        .map_or(0, |i| i + 1);
    let end = b[m.end..]
        .iter()
        .position(|&c| !part(c))
        .map_or(b.len(), |i| m.end + i);
    start..end
}

/// The run around `m` in `b` of the bytes `part` accepts, when it is at most
/// `max` long, read no further than that.
fn token_within(
    b: &[u8],
    m: &Range<usize>,
    part: impl Fn(u8) -> bool,
    max: usize,
) -> Option<Range<usize>> {
    let room = max.checked_sub(m.len())?;
    let back = b[m.start.saturating_sub(room + 1)..m.start]
        .iter()
        .rev()
        .take_while(|&&c| part(c))
        .count();
    let ahead = b[m.end..b.len().min(m.end + room + 1)]
        .iter()
        .take_while(|&&c| part(c))
        .count();
    (back + ahead <= room).then(|| m.start - back..m.end + ahead)
}

/// Whether `token` parses whole as a Windows SID, as MS-DTYP section 2.4.2.1
/// writes one: `S-1-`, an identifier authority in decimal below 2^32 or `0x`
/// and 12 hex digits at or above it, then 1 to 15 decimal sub-authorities
/// that fit in 32 bits. A decimal has at most 10 digits and no leading zero.
fn is_sid(token: &[u8]) -> bool {
    let Some(rest) = token
        .get(..4)
        .filter(|s| s.eq_ignore_ascii_case(b"S-1-"))
        .map(|_| &token[4..])
    else {
        return false;
    };
    let mut parts = rest.split(|&c| c == b'-');
    let hex = |a: &[u8]| {
        a.len() == 14
            && a[..2].eq_ignore_ascii_case(b"0x")
            && a[2..].iter().all(u8::is_ascii_hexdigit)
            && std::str::from_utf8(&a[2..])
                .ok()
                .and_then(|h| u64::from_str_radix(h, 16).ok())
                .is_some_and(|v| v >= 1 << 32)
    };
    let authority = parts.next().is_some_and(|a| decimal_u32(a) || hex(a));
    let mut subs = 0;
    let fits = parts.all(|p| {
        subs += 1;
        decimal_u32(p)
    });
    authority && fits && (1..=15).contains(&subs)
}

/// Whether `p` is a SID's decimal: 1 to 10 digits, no leading zero, and a
/// value that fits in 32 bits.
fn decimal_u32(p: &[u8]) -> bool {
    matches!(p, [b'0'] | [b'1'..=b'9', ..])
        && p.len() <= 10
        && p.iter().all(u8::is_ascii_digit)
        && std::str::from_utf8(p).is_ok_and(|s| s.parse::<u32>().is_ok())
}

/// A GUID's length, hex in five groups set apart by `-`.
const GUID_LEN: usize = 36;

/// Whether `token` is a GUID: 8, 4, 4, 4 and 12 hex digits joined by `-`.
fn is_guid(token: &[u8]) -> bool {
    token.len() == GUID_LEN
        && token.iter().enumerate().all(|(i, &c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// The member `text[m]`, a number a check took, sits in: a GUID, a SID or a
/// row of digit columns, each a token of its own. A GUID is read no further
/// than its length, and a SID's and a row's bounds once each, so a long row
/// costs linear time.
pub(super) fn around(text: &str, m: &Range<usize>, rows: &mut Rows) -> Option<LogFp> {
    let b = text.as_bytes();
    let guid = token_within(b, m, |c| c.is_ascii_hexdigit() || c == b'-', GUID_LEN);
    if guid.is_some_and(|g| is_guid(&b[g.clone()]) && alone(text, &g)) {
        return Some(LogFp::UuidTail);
    }
    if rows.sid(text, m) {
        return Some(LogFp::WinSid);
    }
    rows.row(text, m).map(|_| LogFp::DigitColumns)
}

/// The groups a row of digit columns needs, so a card with its expiry and
/// CVV, six groups of two widths, is no row.
const ROW_GROUPS: usize = 6;

/// A space, tab or dash between two digit columns.
const fn is_gap(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'-')
}

/// The rows of digit columns one text's candidates sit in, each row read
/// once however many candidates it holds. Candidates come in order, each
/// starting and ending at a digit group's edge.
#[derive(Debug, Default)]
pub(super) struct Rows {
    /// A run whose every group end reads forward to the run's end.
    ahead: Option<Range<usize>>,
    /// A run whose every group start reads back to the run's start.
    behind: Option<Range<usize>>,
    /// The last row's bounds and whether it was one.
    last: Option<(Range<usize>, bool)>,
    /// The last run of letters, digits and `-` read, and whether it is a SID.
    sid: Option<(Range<usize>, bool)>,
}

impl Rows {
    /// Whether `span` sits in a Windows SID, `S-1-...`, a token of its own,
    /// its run of letters, digits and `-` read once however many candidates
    /// it holds.
    pub(super) fn sid(&mut self, text: &str, span: &Range<usize>) -> bool {
        if let Some((run, sid)) = &self.sid
            && run.start <= span.start
            && span.end <= run.end
        {
            return *sid;
        }
        let bytes = text.as_bytes();
        let run = token(bytes, span, |c| c.is_ascii_alphanumeric() || c == b'-');
        let sid = is_sid(&bytes[run.clone()]) && alone(text, &run);
        self.sid = Some((run, sid));
        sid
    }

    /// The row of digit columns `span` sits in: groups of digits set apart
    /// by one space, tab or dash, the same one throughout, at least
    /// [`ROW_GROUPS`] of them, all one width, the row a token of its own.
    pub(super) fn row(&mut self, text: &str, span: &Range<usize>) -> Option<Range<usize>> {
        let bytes = text.as_bytes();
        let end = match &self.ahead {
            Some(run) if (run.start..=run.end).contains(&span.end) => run.end,
            _ => {
                let mut end = span.end;
                while end + 1 < bytes.len() && is_gap(bytes[end]) && bytes[end + 1].is_ascii_digit()
                {
                    end += 1;
                    while bytes.get(end).is_some_and(u8::is_ascii_digit) {
                        end += 1;
                    }
                }
                self.ahead = Some(span.end..end);
                end
            }
        };
        let start = match &self.behind {
            Some(run) if (run.start..=run.end).contains(&span.start) => run.start,
            _ => {
                let mut start = span.start;
                while start >= 2 && is_gap(bytes[start - 1]) && bytes[start - 2].is_ascii_digit() {
                    start -= 1;
                    while start > 0 && bytes[start - 1].is_ascii_digit() {
                        start -= 1;
                    }
                }
                self.behind = Some(start..span.start);
                start
            }
        };
        // A span of digit groups alone joins the runs on either side, so the
        // later candidates in it read neither way again.
        let inner = &bytes[span.clone()];
        let joined = inner.first().is_some_and(u8::is_ascii_digit)
            && inner.last().is_some_and(u8::is_ascii_digit)
            && inner
                .windows(2)
                .all(|w| w[0].is_ascii_digit() || (is_gap(w[0]) && w[1].is_ascii_digit()));
        if joined {
            self.ahead = Some(start..end);
            self.behind = Some(start..end);
        }
        let row = match &self.last {
            Some((at, row)) if *at == (start..end) => *row,
            _ => {
                let run = &bytes[start..end];
                let gap = run.iter().find(|&&c| is_gap(c));
                let mut widths = run.split(|&c| is_gap(c)).map(<[u8]>::len);
                let first = widths.next().unwrap_or(0);
                let (count, even) =
                    widths.fold((1, true), |(n, even), w| (n + 1, even && w == first));
                let row = count >= ROW_GROUPS
                    && even
                    && first > 0
                    && run.iter().all(|c| !is_gap(*c) || Some(c) == gap)
                    && alone(text, &(start..end));
                self.last = Some((start..end, row));
                row
            }
        };
        row.then_some(start..end)
    }
}

/// SSH algorithm and extension names written as `name@domain`. IANA's SSH
/// Protocol Parameters registry
/// (<https://www.iana.org/assignments/ssh-parameters/ssh-parameters.xhtml>)
/// names the standard ones without `@`, so none of those is an address.
/// RFC 4251 section 6 leaves `name@domain` to the domain's owner, and these
/// are the ones OpenSSH's PROTOCOL files and source tables
/// (<https://github.com/openssh/openssh-portable/blob/master/PROTOCOL>),
/// libssh (RFC 8731) and LSH define.
const SSH_ALGORITHMS: [&str; 64] = [
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
    "associated-certs-v00@openssh.com",
    "cancel-streamlocal-forward@openssh.com",
    "chacha20-poly1305@openssh.com",
    "curve25519-sha256@libssh.org",
    "direct-streamlocal@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "eow@openssh.com",
    "expand-path@openssh.com",
    "ext-info-in-auth@openssh.com",
    "forwarded-streamlocal@openssh.com",
    "fstatvfs@openssh.com",
    "fsync@openssh.com",
    "hardlink@openssh.com",
    "hmac-md5-96-etm@openssh.com",
    "hmac-md5-etm@openssh.com",
    "hmac-sha1-96-etm@openssh.com",
    "hmac-sha1-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "hostkeys-00@openssh.com",
    "hostkeys-prove-00@openssh.com",
    "keepalive@openssh.com",
    "kex-strict-c-v00@openssh.com",
    "kex-strict-s-v00@openssh.com",
    "limits@openssh.com",
    "lsetstat@openssh.com",
    "no-more-sessions@openssh.com",
    "ping@openssh.com",
    "posix-rename@openssh.com",
    "publickey-hostbound-v00@openssh.com",
    "publickey-hostbound@openssh.com",
    "restrict-destination-v00@openssh.com",
    "rijndael-cbc@lysator.liu.se",
    "rsa-sha2-256-cert-v01@openssh.com",
    "rsa-sha2-512-cert-v01@openssh.com",
    "session-bind@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp384@openssh.com",
    "sk-provider@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "sk-ssh-ed25519@openssh.com",
    "sntrup761x25519-sha512@openssh.com",
    "ssh-dss-cert-v01@openssh.com",
    "ssh-ed25519-cert-v01@openssh.com",
    "ssh-rsa-cert-v01@openssh.com",
    "statvfs@openssh.com",
    "streamlocal-forward@openssh.com",
    "tun@openssh.com",
    "umac-128-etm@openssh.com",
    "umac-128@openssh.com",
    "umac-64-etm@openssh.com",
    "umac-64@openssh.com",
    "users-groups-by-id@openssh.com",
    "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
    "webauthn-sk-ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "webauthn-sk-ecdsa-sha2-nistp384@openssh.com",
    "zlib@openssh.com",
];

/// Whether `text[m]`, an address the email check took, is exactly one of the
/// listed SSH algorithm names as a whole token: a public constant, never a
/// person's mailbox, and never a mailbox at the same domain.
pub(super) fn ssh_algo(text: &str, m: &Range<usize>) -> bool {
    alone(text, m)
        && SSH_ALGORITHMS
            .iter()
            .any(|a| text[m.clone()].eq_ignore_ascii_case(a))
}

/// The hex lengths a digest named by the field-name part `word` has: its
/// algorithm's own, or MD5's, SHA-1's and SHA-256's for a name that gives
/// none. `None` for a word that names no digest.
fn digest_lengths(word: &str) -> Option<&'static [usize]> {
    Some(match word {
        "md5" | "md5sum" => &[32],
        "sha1" | "sha1sum" => &[40],
        "sha256" | "sha256sum" => &[64],
        "sha384" | "sha384sum" => &[96],
        "sha512" | "sha512sum" => &[128],
        "sha" | "hash" | "digest" | "checksum" | "fingerprint" | "thumbprint" => &[32, 40, 64],
        _ => return None,
    })
}

/// Words a digest's field name may hold beside the digest's own, naming what
/// was hashed, as `file_hash`, `content_sha256` and `key_fingerprint` do.
const DIGEST_SUBJECTS: [&str; 16] = [
    "artifact",
    "authenticode",
    "blob",
    "body",
    "commit",
    "content",
    "data",
    "file",
    "host",
    "image",
    "key",
    "object",
    "package",
    "parent",
    "public",
    "value",
];

#[cfg(test)]
thread_local! {
    /// The bytes [`digest`] has read on this thread for keys and for the
    /// character after a value.
    pub(super) static KEY_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether the secret `text[secret]`, the value of the rule's match at
/// `matched`, is a whole digest: 32 hex digits right after `MD5:`, 64 hex
/// digits or OpenSSH's 43 base64 characters right after `SHA256:`, or a
/// value whose key, the whole of the match before it, blanks included, read
/// into its words, names a digest and that algorithm's length, as `md5`
/// gives 32 and `checksum` 32, 40 or 64, and holds no word but those and
/// [`DIGEST_SUBJECTS`]. A prefix counts only after a key of those words, so
/// `api_hash`, `API Hash`, `api_key_sha256` and `api SHA256:` name no
/// digest, and nor does a value joined to more text.
pub(super) fn digest(text: &[u8], matched: &Range<usize>, secret: &Range<usize>) -> bool {
    let value = &text[secret.clone()];
    let hex = |len: usize| value.len() == len && value.iter().all(u8::is_ascii_hexdigit);
    let base64 = value.len() == 43
        && value
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/');
    let prefix = [(&b"MD5:"[..], hex(32)), (b"SHA256:", hex(64) || base64)]
        .into_iter()
        .find(|(p, _)| {
            secret
                .start
                .checked_sub(p.len())
                .is_some_and(|at| text[at..secret.start].eq_ignore_ascii_case(p))
        });
    let name_end = secret.start - prefix.map_or(0, |(p, _)| p.len());
    // Only the key and the character before the name's end are read, so m
    // digests on one line cost linear work.
    let from = matched.start.min(name_end);
    let last = match text[..name_end]
        .iter()
        .rev()
        .take(4)
        .position(|b| b & 0xC0 != 0x80)
    {
        Some(i) => name_end - i - 1,
        None if name_end == 0 => 0,
        None => return false,
    };
    let start = from.min(last);
    #[cfg(test)]
    KEY_BYTES.with(|n| n.set(n.get() + name_end - start));
    let Ok(before) = std::str::from_utf8(&text[start..name_end]) else {
        return false;
    };
    if !apart(before.chars().next_back()) || !apart(first_char(&text[secret.end..])) {
        return false;
    }
    let key = before
        .get(from - start..)
        .unwrap_or_default()
        .trim_end_matches(|c: char| c.is_whitespace() || "=:\"'`>|,?".contains(c));
    let words = super::field::joined_words(key);
    let parts: Vec<&str> = words.split('_').filter(|p| !p.is_empty()).collect();
    let mut lengths: Option<&[usize]> = None;
    // Every word of the key so far names a digest or what was hashed.
    let mut clean = true;
    let mut i = 0;
    while i < parts.len() {
        // A run of digits is its own word, so `sha256sum` reads as `sha`, `256`, `sum`.
        let found = (1..=3.min(parts.len() - i))
            .rev()
            .find_map(|n| digest_lengths(&parts[i..i + n].concat()).map(|own| (own, n)));
        match found {
            Some((own, n)) => {
                lengths = Some(lengths.map_or(own, |seen| if seen == own { own } else { &[] }));
                i += n;
            }
            None if DIGEST_SUBJECTS.contains(&parts[i]) => i += 1,
            None => {
                (lengths, clean) = (None, false);
                break;
            }
        }
    }
    match prefix {
        // The prefix names the digest, and the key before it has its say.
        Some((_, whole)) => whole && clean,
        None => lengths.is_some_and(|lens| lens.iter().any(|&n| hex(n))),
    }
}
