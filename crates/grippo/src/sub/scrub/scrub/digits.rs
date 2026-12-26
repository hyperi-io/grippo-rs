// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/digits.rs
// Purpose:   Cards, IBANs, tax numbers and phone numbers found from one read of their digits
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The numbers of the PII layer.
//!
//! A number starts where a run of digits does. Its digits, their ends and the
//! gaps between them are read once into a fixed window, and every check reads
//! the window. A window holds the longest number at most, so a text costs
//! linear time.

use std::ops::{Deref, Range};
use std::sync::LazyLock;

use crate::sub::kernel::kernel::ByteClass;

use super::classes::{class_ranges, range_of};
use super::config::CheckDigit;
use super::pii::{Row, after_code, decimal};

/// The ranges of the dashes.
static DASHES: LazyLock<Vec<(u32, u32)>> = LazyLock::new(|| class_ranges(r"\p{Pd}"));

/// The letters and digits of the longest IBAN.
const IBAN_MOST: usize = 34;

/// Those of the shortest one a country issues.
const IBAN_LEAST: usize = 15;

/// The digits of the longest card, the longest number here with no letter.
pub(super) const CARD_MOST: usize = 19;

/// Every ASCII byte but the digits.
static NO_DIGIT: ByteClass = ByteClass::new(!(0x3FF << b'0'));

/// The ASCII digits and gaps.
static IN_RUN: ByteClass =
    ByteClass::new(0x3FF << b'0' | 1 << b' ' | 1 << b'\t' | 1 << b'-' | 1 << b'.' | 1 << b'_');

/// The bytes a run is read ahead to learn that it holds no number.
const AHEAD: usize = 64;

/// How a row finds its candidates.
#[derive(Debug)]
pub(super) enum Find {
    /// From the starts the address scan picks.
    Email,
    Iban,
    #[cfg(feature = "scrub-phone")]
    Phone,
    Number(Number),
}

impl Find {
    /// The fewest digits and the fewest bytes a find holds.
    pub(super) fn least(&self) -> (usize, usize) {
        match self {
            Self::Email => (0, 0),
            Self::Iban => (2, IBAN_LEAST),
            #[cfg(feature = "scrub-phone")]
            Self::Phone => (2, 9),
            Self::Number(n) => n.digits.last().map_or((1, 1), |&least| (least, least)),
        }
    }
}

/// A number of decimal digits of any script.
#[derive(Debug)]
pub(super) struct Number {
    /// How many it holds, the most first.
    pub digits: Vec<usize>,
    /// A bit for each digit that one of the separators may sit before, or
    /// `None` for a card, which takes any gap [`Read`] does anywhere.
    pub gaps: Option<(u64, String)>,
    pub check: CheckDigit,
}

/// The letters and digits from one start, each at most three of a space
/// separator, a dash, a tab, `.` or `_` after the last.
struct Read {
    /// Where the first character unread is, the last one read, and how many
    /// gap characters it ends.
    next: usize,
    last: Option<char>,
    gap: u32,
    len: usize,
    value: [u8; IBAN_MOST],
    starts: [usize; IBAN_MOST],
    ends: [usize; IBAN_MOST],
    /// A bit for each with a gap before it, the first apart.
    gaps: u64,
    /// A bit for each digit with a digit straight after it.
    split: u64,
    /// A bit for each ASCII one with an ASCII letter, digit or `_` straight
    /// after it.
    joined: u64,
}

impl Read {
    /// Nothing read yet, from `next`.
    const fn from(next: usize) -> Self {
        Self {
            next,
            last: None,
            gap: 0,
            len: 0,
            value: [0; IBAN_MOST],
            starts: [0; IBAN_MOST],
            ends: [0; IBAN_MOST],
            gaps: 0,
            split: 0,
            joined: 0,
        }
    }

    /// Reads on until there are `most` characters that `value` gives a value.
    fn fill(&mut self, text: &str, most: usize, value: impl Fn(char) -> Option<u8>) {
        for c in text[self.next..].chars() {
            let v = value(c);
            if self.gap == 0 && self.len > 0 {
                let bit = 1 << (self.len - 1);
                if self.last.is_some_and(is_digit) && is_digit(c) {
                    self.split |= bit;
                }
                if is_ascii_word(self.last) && is_ascii_word(Some(c)) {
                    self.joined |= bit;
                }
            }
            let end = self.next + c.len_utf8();
            if let Some(v) = v.filter(|_| self.len < most) {
                if self.gap > 0 {
                    self.gaps |= 1 << self.len;
                }
                self.value[self.len] = v;
                self.starts[self.len] = self.next;
                self.ends[self.len] = end;
                self.len += 1;
                self.gap = 0;
            } else if self.gap < 3 && is_gap(c) {
                self.gap += 1;
            } else {
                return;
            }
            self.last = Some(c);
            self.next = end;
        }
    }

    /// Drops the first `n`, and the gap after them.
    fn drop_first(&mut self, n: usize) {
        self.value.copy_within(n..self.len, 0);
        self.starts.copy_within(n..self.len, 0);
        self.ends.copy_within(n..self.len, 0);
        self.len -= n;
        self.gaps = self.gaps >> n & !1;
        self.split >>= n;
        self.joined >>= n;
    }

    /// Whether the first `len` digits are a `number`.
    fn is(&self, text: &str, number: &Number, len: usize) -> bool {
        let gaps = self.gaps & ((1 << len) - 1);
        let one_of = |i: usize, separators: &str| {
            let gap = &text[self.ends[i - 1]..self.starts[i]];
            let mut gap = gap.chars().map(|c| match c {
                '\t' | '.' | '_' => c,
                _ if is_space(c) => ' ',
                _ => '-',
            });
            gap.next().is_some_and(|c| separators.contains(c)) && gap.next().is_none()
        };
        len <= self.len
            && (self.split | self.joined) >> (len - 1) & 1 == 0
            && number.gaps.as_ref().is_none_or(|(at, separators)| {
                gaps & !at == 0 && (1..len).all(|i| gaps >> i & 1 == 0 || one_of(i, separators))
            })
            && number.check.passes(&self.value[..len])
    }

    /// Whether the first `len` digits are grouped as a card is printed:
    /// 4-4-4-4, 4-6-5 or 4-6-4, with the same gap of space separators, tabs
    /// or dashes throughout.
    fn grouped(&self, text: &str, len: usize) -> bool {
        let gaps = self.gaps & ((1 << len) - 1);
        let gap = |i: usize| &text[self.ends[i - 1]..self.starts[i]];
        matches!((len, gaps), (16, 0x1110) | (14 | 15, 0x410))
            && !gap(4).contains(['.', '_'])
            && (5..len).all(|i| gaps >> i & 1 == 0 || gap(i) == gap(4))
    }
}

/// Calls `on` with the bit of each of `finds` a number in `text` passes, the
/// number, and whether it is grouped as a card is printed.
///
/// Numbers come by start, the longest from a start first, and none starts or
/// ends inside a run of digits. An ASCII digit at either end has no ASCII
/// letter, digit or `_` beside it, so a number set straight after a word of a
/// script written without spaces, or after a `\uXXXX` escape, is found.
/// Without `parse`, a phone number is any run of the marks and digits one is
/// written in.
#[cfg_attr(
    not(feature = "scrub-phone"),
    expect(unused_variables, reason = "`parse` is a phone number's alone")
)]
pub(super) fn numbers(
    text: &str,
    finds: &[(u32, impl Deref<Target = Row>)],
    parse: bool,
    mut on: impl FnMut(u32, Range<usize>, bool),
) {
    let least = finds
        .iter()
        .filter(|(_, row)| matches!(row.find, Find::Number(_)))
        .map(|(_, row)| row.find.least().0)
        .min()
        .unwrap_or(usize::MAX);
    let bytes = text.as_bytes();
    let mut next = 0;
    while let Some(at) = next_run(text, next) {
        let before = text[..at].chars().next_back();
        for (bit, row) in finds {
            let whole = match (&row.find, before) {
                (Find::Iban, Some('A'..='Z' | 'a'..='z')) => iban(text, at),
                #[cfg(feature = "scrub-phone")]
                (Find::Phone, Some(plus @ ('+' | '\u{ff0b}'))) => {
                    phone(text, at - plus.len_utf8(), at, parse)
                }
                _ => None,
            };
            if let Some(m) = whole {
                on(*bit, m, false);
            }
        }
        let ahead = &bytes[at..bytes.len().min(at + AHEAD)];
        let run = IN_RUN.run_by_table(ahead);
        next = at + run;
        if run < AHEAD
            && bytes.get(next).is_none_or(u8::is_ascii)
            && ahead[..run].iter().filter(|b| b.is_ascii_digit()).count() < least
        {
            continue;
        }
        let mut read = Read::from(at);
        loop {
            read.fill(text, CARD_MOST, decimal);
            // The later groups of a run too short for every check are shorter still.
            let group = read.gaps.trailing_zeros() as usize;
            next = read.ends[read.len - 1];
            if read.len < least {
                break;
            }
            let at = read.starts[0];
            let before = text[..at].chars().next_back();
            let joined = is_ascii_word(before) && bytes[at].is_ascii() && !after_code(bytes, at);
            for (bit, row) in finds {
                if let Find::Number(n) = &row.find
                    && !joined
                    && (n.gaps.is_none() || !is_plus(before))
                {
                    for &len in n.digits.iter().filter(|len| read.is(text, n, **len)) {
                        on(*bit, at..read.ends[len - 1], read.grouped(text, len));
                    }
                }
            }
            if group >= read.len {
                break;
            }
            read.drop_first(group);
        }
    }
}

/// Where the first run of digits that starts at `at` or after it does.
fn next_run(text: &str, mut at: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    loop {
        at += NO_DIGIT.run(&bytes[at..]);
        // Most runs are of ASCII digits, after a byte no escape holds.
        if let [.., before, c] = bytes.get(..=at)?
            && c.is_ascii_digit()
            && before.is_ascii()
            && *before != b'u'
            && !before.is_ascii_hexdigit()
        {
            return Some(at);
        }
        let c = text[at..].chars().next()?;
        let before = text[..at].chars().next_back();
        // The digits of an escape, as the `08` of `\uff08`, are no number's.
        let within = before.is_some_and(|c| c == 'u' || c.is_ascii_hexdigit());
        if within && let Some(n) = (1..=4).find(|n| after_code(bytes, at + n)) {
            at += n;
        } else if is_digit(c) && (!before.is_some_and(is_digit) || after_code(bytes, at)) {
            return Some(at);
        } else {
            at += c.len_utf8();
        }
    }
}

/// The character before `at`, or `None` where a `\uXXXX` escape ends.
fn char_before(text: &str, at: usize) -> Option<char> {
    let before = text[..at].chars().next_back();
    before.filter(|_| !after_code(text.as_bytes(), at))
}

/// The longest IBAN whose check digits start at `at`: two ASCII letters no
/// ASCII letter, digit or `_` joins, two digits, and 11 to 30 letters and
/// digits. It may end before a letter, so a word after it doesn't hide it.
fn iban(text: &str, at: usize) -> Option<Range<usize>> {
    let start = at.checked_sub(2)?;
    if !text.as_bytes()[start..at]
        .iter()
        .all(u8::is_ascii_alphabetic)
    {
        return None;
    }
    let before = char_before(text, start);
    if is_ascii_word(before) || is_plus(before) || before.is_some_and(is_digit) {
        return None;
    }
    let mut read = Read::from(start);
    read.fill(text, IBAN_MOST, |c| {
        c.to_digit(36).and_then(|d| u8::try_from(d).ok())
    });
    let v = read.value.map(u32::from);
    if read.len < IBAN_LEAST || read.gaps & 0b1110 != 0 || v[3] > 9 {
        return None;
    }
    // ISO 13616 reads the first four last, and the whole is 1 mod 97.
    let head = (v[0] * 100 + v[1]) * 100 + v[2] * 10 + v[3];
    let (mut rest, mut passes) = (0, 0_u64);
    for (i, d) in v.into_iter().enumerate().take(read.len).skip(4) {
        rest = (rest * if d > 9 { 100 } else { 10 } + d) % 97;
        if (rest * 1_000_000 + head) % 97 == 1 {
            passes |= 1 << i;
        }
    }
    passes &= !read.split;
    let upper = read
        .value
        .map(|d| if d > 9 { d - 10 + b'A' } else { d + b'0' });
    (IBAN_LEAST..=read.len)
        .rev()
        .filter(|len| passes >> (len - 1) & 1 == 1)
        .find(|&len| {
            std::str::from_utf8(&upper[..len]).is_ok_and(|s| s.parse::<iban::Iban>().is_ok())
        })
        .map(|len| start..read.ends[len - 1])
}

/// The longest phone number with its `+` at `start` and first digit at `at`,
/// no digit or `+` before it: 8 to 22 digits, blanks, `-`, `.`, `(` and `)`.
/// With no default region it is one a carrier could assign.
#[cfg(feature = "scrub-phone")]
fn phone(text: &str, start: usize, at: usize, parse: bool) -> Option<Range<usize>> {
    use rlibphonenumber::PHONE_NUMBER_UTIL;
    let before = char_before(text, start);
    if is_plus(before) || before.is_some_and(is_digit) {
        return None;
    }
    let len = text[at..]
        .chars()
        .take(22)
        .take_while(|&c| is_digit(c) || matches!(c, ' ' | '-' | '.' | '(' | ')'))
        .map(char::len_utf8)
        .sum::<usize>();
    let read = text[at..at + len].trim_end_matches(|c| !is_digit(c));
    if read.chars().count() < 8 {
        return None;
    }
    read.char_indices()
        .rev()
        .filter(|&(_, c)| is_digit(c))
        .map(|(i, c)| at + i + c.len_utf8())
        .filter(|&end| !text[end..].chars().next().is_some_and(is_digit))
        .find(|&end| {
            !parse
                || PHONE_NUMBER_UTIL
                    .parse(&text[start..end], None)
                    .is_ok_and(|n| PHONE_NUMBER_UTIL.is_valid_number(&n))
        })
        .map(|end| start..end)
}

/// Whether `c` is a decimal digit of any script.
fn is_digit(c: char) -> bool {
    decimal(c).is_some()
}

fn is_ascii_word(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whether `c` is the sign that opens a phone number.
const fn is_plus(c: Option<char>) -> bool {
    matches!(c, Some('+' | '\u{ff0b}'))
}

/// Whether `c` is a space separator, `\p{Zs}`.
const fn is_space(c: char) -> bool {
    c == ' '
        || (!c.is_ascii() && c.is_whitespace() && !matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}'))
}

/// Whether `c` may sit between the digits of a card or an IBAN.
fn is_gap(c: char) -> bool {
    matches!(c, '\t' | '.' | '_' | '-')
        || is_space(c)
        || (!c.is_ascii() && range_of(&DASHES, c).is_some())
}

impl CheckDigit {
    /// Whether the digits `d` pass.
    pub(super) fn passes(&self, d: &[u8]) -> bool {
        match self {
            Self::None => true,
            Self::Luhn => luhn(d),
            Self::Weighted {
                weights,
                modulus,
                remainder,
            } => weighed(d, weights) % u64::from(*modulus) == u64::from(*remainder),
            Self::Mod97 => (d.iter()).fold(0, |rest, &n| (rest * 10 + u32::from(n)) % 97) == 1,
            Self::Own(check) => check(d),
        }
    }
}

/// Whether the digits `d` pass Luhn.
pub(super) fn luhn(d: &[u8]) -> bool {
    const DOUBLED: [u8; 10] = [0, 2, 4, 6, 8, 1, 3, 5, 7, 9];
    let sum: u32 = d
        .rchunks(2)
        .map(|pair| match *pair {
            [a, b] => u32::from(DOUBLED[usize::from(a)] + b),
            _ => u32::from(pair[0]),
        })
        .sum();
    sum.is_multiple_of(10)
}

/// The sum of the digits `d`, each by its weight.
fn weighed(d: &[u8], weights: &[u32]) -> u64 {
    let each = d.iter().zip(weights);
    each.map(|(&n, &w)| u64::from(n) * u64::from(w)).sum()
}

/// The ATO's mod 89 check over 11 digits, with 1 off the first. The first two
/// are 11 or more.
pub(super) fn au_abn(d: &[u8]) -> bool {
    (d[0], d[1]) > (1, 0)
        && (weighed(d, &[10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19]) - 10).is_multiple_of(89)
}

/// The Medicare check digit over 10 or 11 digits. Digit 10 is the card's
/// issue number and 11 the person's on it, neither 0.
pub(super) fn au_medicare(d: &[u8]) -> bool {
    (2..=6).contains(&d[0])
        && !d[9..].contains(&0)
        && weighed(d, &[1, 3, 7, 9, 1, 3, 7, 9]) % 10 == u64::from(d[8])
}

/// The ATO's mod 11 check over 9 digits, or 8 by any of the three weightings
/// published sources give, since the ATO publishes none.
pub(super) fn au_tfn(d: &[u8]) -> bool {
    const EIGHT: [[u32; 8]; 3] = [
        [1, 4, 3, 7, 5, 8, 6, 9],
        [4, 3, 7, 5, 8, 6, 9, 10],
        [10, 7, 8, 4, 6, 3, 5, 1],
    ];
    if d.len() == 9 {
        weighed(d, &[1, 4, 3, 7, 5, 8, 6, 9, 10]).is_multiple_of(11)
    } else {
        EIGHT.iter().any(|w| weighed(d, w).is_multiple_of(11))
    }
}
