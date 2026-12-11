// Project:   grippo
// File:      crates/grippo/src/sub/field/steps.rs
// Purpose:   The steps a strptime format compiles to, the table of fields they read, and the digit readers
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One table of the numeric fields of a date and time, with the digits and values each takes. The
//! strptime walker reads by it, the Java reader bounds its numbers by it, and the date matcher's
//! regex is written from it, so the three can't disagree about what a month is.
//!
//! A format compiles once into [`Step`]s. A step is read natively where jiff's reading is a few
//! lines, and handed back to jiff one directive at a time otherwise.

use crate::sub::field::field::{MONTHS, WEEKDAYS, abbreviation};

/// A number built from ASCII digits.
pub trait Digit: Copy + From<u8> {
    /// `self` with `digit` as its last decimal digit, saturating.
    fn push(self, digit: u8) -> Self;
}

impl Digit for i64 {
    fn push(self, digit: u8) -> Self {
        self.saturating_mul(10).saturating_add(Self::from(digit))
    }
}

impl Digit for i128 {
    fn push(self, digit: u8) -> Self {
        self.saturating_mul(10).saturating_add(Self::from(digit))
    }
}

/// ASCII digits as a number. The caller has checked they are digits.
#[must_use]
pub fn decimal<T: Digit>(digits: &[u8]) -> T {
    digits.iter().fold(T::from(0), |n, &d| n.push(d - b'0'))
}

/// Why [`read_number`] took no number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumberError {
    /// No digit where one was due.
    Missing,
    /// More than an `i64` holds.
    TooBig,
}

/// Up to `max` digits after any ASCII white space, as jiff's strptime reads a number: the number
/// and the bytes taken, white space included.
///
/// # Errors
///
/// [`NumberError::Missing`] with no digit, [`NumberError::TooBig`] past an `i64`.
#[inline]
pub fn read_number(rest: &[u8], max: usize) -> Result<(i64, usize), NumberError> {
    let mut lead = 0;
    while rest.get(lead).is_some_and(u8::is_ascii_whitespace) {
        lead += 1;
    }
    // 18 digits never pass an `i64`, so a wider number checks only the digits past them.
    let cap = lead + max.min(18);
    let mut n: i64 = 0;
    let mut end = lead;
    while let Some(&b) = rest.get(end)
        && b.is_ascii_digit()
        && end < cap
    {
        n = n * 10 + i64::from(b - b'0');
        end += 1;
    }
    if end == lead {
        return Err(NumberError::Missing);
    }
    if max > 18 && end == cap {
        let more = rest[end..].iter().take(max - 18);
        for &b in more.take_while(|b| b.is_ascii_digit()) {
            n = n
                .checked_mul(10)
                .and_then(|n| n.checked_add(i64::from(b - b'0')))
                .ok_or(NumberError::TooBig)?;
            end += 1;
        }
    }
    Ok((n, end))
}

/// A numeric field of a date or time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Field {
    Year,
    /// A year of two digits.
    Year2,
    Month,
    Day,
    DayOfYear,
    /// The hour, 0 to 23.
    Hour,
    /// Java's `k`, 1 to 24.
    ClockHour,
    /// The hour on a 12-hour clock, 1 to 12.
    Hour12,
    Minute,
    /// Second 60 is a leap second, which a reader takes as 59.
    Second,
    /// A week of the year from a Sunday or a Monday.
    Week,
    IsoWeek,
    /// 1 for Monday to 7.
    WeekdayMon,
    /// 0 for Sunday to 6.
    WeekdaySun,
    Century,
    /// Seconds since 1970, which has no width of its own.
    Epoch,
    /// The digits after a second's decimal point.
    Fraction,
}

/// The digits and values a [`Field`] takes, and the regexes for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spec {
    /// The most digits read.
    pub digits: u8,
    /// The lowest value.
    pub lo: i64,
    /// The highest value.
    pub hi: i64,
    /// A regex for the values in as many digits as are written, up to `digits`.
    pub free: &'static str,
    /// The same at the full `digits`, for where a digit can follow. None where the field takes
    /// any count of digits, so a digit after it can't be told from its own.
    pub fixed: Option<&'static str>,
}

const fn spec(
    digits: u8,
    (lo, hi): (i64, i64),
    free: &'static str,
    fixed: Option<&'static str>,
) -> Spec {
    Spec {
        digits,
        lo,
        hi,
        free,
        fixed,
    }
}

impl Field {
    /// What the field reads.
    #[inline]
    #[must_use]
    pub const fn spec(self) -> Spec {
        match self {
            Self::Year => spec(4, (0, 9999), "[+-]?[0-9]{1,4}", Some("[+-]?[0-9]{4}")),
            Self::Year2 => spec(2, (0, 99), "[0-9]{1,2}", Some("[0-9]{2}")),
            Self::Month | Self::Hour12 => spec(2, (1, 12), "1[0-2]|0?[1-9]", Some("1[0-2]|0[1-9]")),
            Self::Day => spec(
                2,
                (1, 31),
                "3[01]|[12][0-9]|0?[1-9]",
                Some("3[01]|[12][0-9]|0[1-9]"),
            ),
            Self::DayOfYear => spec(
                3,
                (1, 366),
                "36[0-6]|3[0-5][0-9]|[12][0-9]{2}|0?[1-9][0-9]|0{0,2}[1-9]",
                Some("36[0-6]|3[0-5][0-9]|[12][0-9]{2}|0[1-9][0-9]|00[1-9]"),
            ),
            Self::Hour => spec(2, (0, 23), "2[0-3]|[01]?[0-9]", Some("2[0-3]|[01][0-9]")),
            Self::ClockHour => spec(
                2,
                (1, 24),
                "2[0-4]|1[0-9]|0?[1-9]",
                Some("2[0-4]|1[0-9]|0[1-9]"),
            ),
            Self::Minute => spec(2, (0, 59), "[0-5]?[0-9]", Some("[0-5][0-9]")),
            Self::Second => spec(2, (0, 60), "60|[0-5]?[0-9]", Some("60|[0-5][0-9]")),
            Self::Week => spec(2, (0, 53), "5[0-3]|[0-4]?[0-9]", Some("5[0-3]|[0-4][0-9]")),
            Self::IsoWeek => spec(
                2,
                (1, 53),
                "5[0-3]|[1-4][0-9]|0?[1-9]",
                Some("5[0-3]|[1-4][0-9]|0[1-9]"),
            ),
            Self::WeekdayMon => spec(1, (1, 7), "[1-7]", Some("[1-7]")),
            Self::WeekdaySun => spec(1, (0, 6), "[0-6]", Some("[0-6]")),
            Self::Century => spec(2, (0, 99), "[+-]?[0-9]{1,2}", Some("[+-]?[0-9]{2}")),
            Self::Epoch => spec(11, (0, 99_999_999_999), "[+-]?[0-9]{1,11}", None),
            Self::Fraction => spec(9, (0, 999_999_999), "[0-9]{1,9}", None),
        }
    }

    /// What an error calls the field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Year | Self::Year2 => "year",
            Self::Month => "month",
            Self::Day => "day",
            Self::DayOfYear => "day of the year",
            Self::Hour | Self::ClockHour | Self::Hour12 => "hour",
            Self::Minute => "minute",
            Self::Second => "second",
            Self::Week | Self::IsoWeek => "week",
            Self::WeekdayMon | Self::WeekdaySun => "weekday",
            Self::Century => "century",
            Self::Epoch => "count of seconds",
            Self::Fraction => "fraction",
        }
    }

    /// `n` as `T`, where it lies in the field's values.
    #[inline]
    #[must_use]
    pub fn check<T: TryFrom<i64>>(self, n: i64) -> Option<T> {
        let spec = self.spec();
        (spec.lo..=spec.hi)
            .contains(&n)
            .then(|| T::try_from(n).ok())
            .flatten()
    }
}

impl Spec {
    /// The regex where no digit can follow, or with `fixed` where one can. A field with no fixed
    /// form takes any count of digits, so its one regex stands for both.
    #[must_use]
    pub fn regex(&self, fixed: bool) -> &'static str {
        if fixed {
            self.fixed.unwrap_or(self.free)
        } else {
            self.free
        }
    }

    /// The one-digit values as a regex class, or none where the field has none.
    fn single(&self) -> Option<String> {
        let (lo, hi) = (self.lo.max(0), self.hi.min(9));
        (lo <= hi).then(|| format!("[{lo}-{hi}]"))
    }
}

/// A set of words a directive reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Names {
    Meridiem,
    Month { full: bool },
    Weekday { full: bool },
}

impl Names {
    /// The words, in the order they are tried.
    #[must_use]
    pub fn words(self) -> Vec<&'static str> {
        let table = |names: &'static [&'static str], full: bool| {
            names
                .iter()
                .map(|n| if full { *n } else { abbreviation(n) })
                .collect()
        };
        match self {
            Self::Meridiem => vec!["am", "pm"],
            Self::Month { full } => table(&MONTHS, full),
            Self::Weekday { full } => table(&WEEKDAYS, full),
        }
    }
}

/// Three letters in lower case, as one number.
const fn key([a, b, c]: [u8; 3]) -> u32 {
    u32::from_le_bytes([
        a.to_ascii_lowercase(),
        b.to_ascii_lowercase(),
        c.to_ascii_lowercase(),
        0,
    ])
}

/// The [`key`] of each name's first three letters.
const fn keys<const N: usize>(names: &[&str; N]) -> [u32; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        let b = names[i].as_bytes();
        out[i] = key([b[0], b[1], b[2]]);
        i += 1;
    }
    out
}

const MONTH_KEYS: [u32; 12] = keys(&MONTHS);
const WEEKDAY_KEYS: [u32; 7] = keys(&WEEKDAYS);

/// The index and length of the month or weekday name the text starts with, in any ASCII case,
/// read by its first three letters or in full as `names` says. None for the meridiem.
#[inline]
#[must_use]
pub fn word(rest: &[u8], names: Names) -> Option<(usize, usize)> {
    let (keys, table, full): (&[u32], &[&str], bool) = match names {
        Names::Month { full } => (&MONTH_KEYS, &MONTHS, full),
        Names::Weekday { full } => (&WEEKDAY_KEYS, &WEEKDAYS, full),
        Names::Meridiem => return None,
    };
    let head = key(*rest.first_chunk::<3>()?);
    let i = keys.iter().position(|&k| k == head)?;
    if !full {
        return Some((i, 3));
    }
    let name = table[i];
    rest.get(..name.len())
        .filter(|head| head.eq_ignore_ascii_case(name.as_bytes()))
        .map(|_| (i, name.len()))
}

/// What a directive's modifiers said, between its `%` and its letter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Ext {
    /// The first flag: `-`, `_`, `0`, `^` or `#`.
    pub flag: Option<char>,
    /// The width after the flags, past 255 as 256.
    pub width: Option<u16>,
    /// How many colons, past 3 as 4.
    pub colons: u8,
    /// A `.` came before the letter.
    pub dot: bool,
    /// jiff reads the modifiers: one flag, a width up to 255 and no more than 3 colons. A `0`
    /// after the first flag is a digit of the width.
    pub strict: bool,
    /// The width as jiff reads it.
    pub jiff_width: Option<u16>,
}

/// A piece of a format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    Lit(char),
    /// White space, which a reader takes any count of, none included.
    Space,
    Dir(Ext, char),
}

/// `format` as literals, white space and directives, or none where a `%` ends it.
#[must_use]
pub fn tokens(format: &str) -> Option<Vec<Token>> {
    let mut out = Vec::new();
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(if c.is_ascii_whitespace() {
                Token::Space
            } else {
                Token::Lit(c)
            });
            continue;
        }
        let mut ext = Ext::default();
        let mut run = String::new();
        while let Some(flag) = chars.next_if(|c| matches!(c, '-' | '_' | '0' | '^' | '#')) {
            run.push(flag);
        }
        ext.flag = run.chars().next();
        let mut digits = String::new();
        while let Some(d) = chars.next_if(char::is_ascii_digit) {
            digits.push(d);
        }
        let value = |text: &str| {
            text.bytes().filter(u8::is_ascii_digit).fold(0_u16, |n, b| {
                n.saturating_mul(10)
                    .saturating_add(u16::from(b - b'0'))
                    .min(256)
            })
        };
        ext.width = (!digits.is_empty()).then(|| value(&digits));
        // jiff takes the first flag only, so a `0` after it starts the width.
        let after_first = run.get(1..).unwrap_or_default();
        let zeros = after_first.chars().all(|c| c == '0');
        let width = format!("{after_first}{digits}");
        ext.jiff_width = (!width.is_empty()).then(|| value(&width));
        while chars.next_if_eq(&':').is_some() {
            ext.colons = ext.colons.saturating_add(1).min(4);
        }
        ext.strict = zeros && ext.jiff_width.is_none_or(|w| w <= 255) && ext.colons <= 3;
        ext.dot = chars.next_if_eq(&'.').is_some();
        if ext.dot {
            let mut precision = String::new();
            while let Some(d) = chars.next_if(char::is_ascii_digit) {
                precision.push(d);
            }
            ext.strict &= value(&precision) <= 255;
        }
        out.push(Token::Dir(ext, chars.next()?));
    }
    Some(out)
}

/// What the digits of a number step are told apart by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Number {
    pub field: Field,
    /// A blank may stand for the first digit, as `%e`, `%k` and `%l` write one.
    pub blank: bool,
    /// The most digits read: the field's, or the width where that is more.
    pub digits: u8,
}

/// A directive jiff reads, handed back to it one at a time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Hand {
    pub kind: HandKind,
    /// The directive as jiff reads it.
    pub text: Box<str>,
}

/// What a [`Hand`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HandKind {
    Number(Field),
    /// `%z` with this many colons.
    Offset(u8),
    /// `%Q`: an offset or a zone name.
    Zone,
}

/// One step of a compiled format.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Step {
    Lit(char),
    /// White space in the format, which takes any count of it, none included.
    Space,
    /// `%n` and `%t`: the same, but not at the end of the text.
    Break,
    Number(Number),
    Name(Names),
    /// `%f` and `%N`: up to 9 digits.
    Fraction,
    /// `%.f`: a dot and up to 9 digits, or nothing. `bare` is no modifier before the dot.
    DotFraction {
        bare: bool,
    },
    Hand(Hand),
}

impl Step {
    /// It can start with a digit.
    #[must_use]
    pub const fn digit_first(&self) -> bool {
        match self {
            Self::Number(_) | Self::Fraction => true,
            Self::Hand(hand) => matches!(hand.kind, HandKind::Number(_)),
            _ => false,
        }
    }

    /// It can match nothing.
    #[must_use]
    pub const fn can_be_empty(&self) -> bool {
        matches!(self, Self::DotFraction { .. })
    }

    /// jiff reads it only at the end of the text.
    #[must_use]
    pub const fn ends_text(&self) -> bool {
        matches!(
            self,
            Self::Hand(Hand {
                kind: HandKind::Offset(3),
                ..
            })
        )
    }

    /// The regexes where no digit can follow and where one can, or none where the step has no
    /// matcher. A step with no second regex can't be followed by a digit.
    #[must_use]
    pub fn regexes(&self) -> Option<(String, Option<String>)> {
        let number = |field: Field, blank: bool| {
            let spec = field.spec();
            let mut free = spec.free.to_owned();
            if let Some(one) = spec.single().filter(|_| blank) {
                free = format!("{free}| {one}");
            }
            (free, spec.fixed.map(str::to_owned))
        };
        Some(match self {
            Self::Number(n) => number(n.field, n.blank),
            Self::Fraction => number(Field::Fraction, false),
            Self::DotFraction { .. } => (r"(?:\.[0-9]{1,9})?".to_owned(), None),
            Self::Hand(hand) => match hand.kind {
                HandKind::Number(field) => number(field, false),
                HandKind::Offset(colons) => {
                    let re = offset_regex(colons).to_owned();
                    (re.clone(), (colons > 0).then_some(re))
                }
                HandKind::Zone => return None,
            },
            _ => return None,
        })
    }
}

/// jiff reads seconds after `+HHMM` whenever a digit follows, and anything but `:` straight after
/// the hours of `%:::z` is an error.
const fn offset_regex(colons: u8) -> &'static str {
    match colons {
        0 => "[+-](?:[01][0-9]|2[0-5])[0-5][0-9](?:[0-5][0-9])?",
        1 => "[+-](?:[01][0-9]|2[0-5]):[0-5][0-9](?::[0-5][0-9])?",
        2 => "[+-](?:[01][0-9]|2[0-5]):[0-5][0-9]:[0-5][0-9]",
        _ => "[+-](?:[01][0-9]|2[0-5])(?::[0-5][0-9](?::[0-5][0-9])?)?",
    }
}

/// The steps for the directive `letter` with `ext`, or none where jiff has no such directive.
/// Modifiers jiff would refuse, such as two flags, are left to [`compile`].
pub fn directive(ext: Ext, letter: char, out: &mut Vec<Step>) -> Option<()> {
    let digits = |field: Field| {
        let default = field.spec().digits;
        let plain = !matches!(ext.flag, Some('_' | '-'));
        let width = ext
            .width
            .filter(|_| plain)
            .map_or(0, |w| u8::try_from(w).unwrap_or(0));
        default.max(width)
    };
    let number = |field: Field, blank: bool| {
        Step::Number(Number {
            field,
            blank,
            digits: digits(field),
        })
    };
    let hand = |kind: HandKind| {
        let flag = ext.flag.map(String::from).unwrap_or_default();
        let width = ext.jiff_width.map(|w| w.to_string()).unwrap_or_default();
        let colons = ":".repeat(usize::from(ext.colons));
        Step::Hand(Hand {
            kind,
            text: format!("%{flag}{width}{colons}{letter}").into_boxed_str(),
        })
    };
    if ext.dot {
        if letter != 'f' {
            return None;
        }
        out.push(Step::DotFraction {
            bare: ext.flag.is_none() && ext.width.is_none() && ext.colons == 0,
        });
        return Some(());
    }
    let named = |names: Names| Step::Name(names);
    let compound = |format: &str, out: &mut Vec<Step>| {
        for token in tokens(format).unwrap_or_default() {
            match token {
                Token::Lit(c) => out.push(Step::Lit(c)),
                Token::Space => out.push(Step::Space),
                Token::Dir(ext, letter) => {
                    directive(ext, letter, out);
                }
            }
        }
    };
    match letter {
        '%' => out.push(Step::Lit('%')),
        'n' | 't' => out.push(Step::Break),
        'D' => compound("%m/%d/%y", out),
        'F' => compound("%Y-%m-%d", out),
        'R' => compound("%H:%M", out),
        'T' => compound("%H:%M:%S", out),
        'Y' => out.push(number(Field::Year, false)),
        'y' => out.push(number(Field::Year2, false)),
        'm' => out.push(number(Field::Month, false)),
        'd' => out.push(number(Field::Day, false)),
        'e' => out.push(number(Field::Day, true)),
        'H' => out.push(number(Field::Hour, false)),
        'k' => out.push(number(Field::Hour, true)),
        'I' => out.push(number(Field::Hour12, false)),
        'l' => out.push(number(Field::Hour12, true)),
        'M' => out.push(number(Field::Minute, false)),
        'S' => out.push(number(Field::Second, false)),
        'j' => out.push(number(Field::DayOfYear, false)),
        'p' | 'P' => out.push(named(Names::Meridiem)),
        'b' | 'h' => out.push(named(Names::Month { full: false })),
        'B' => out.push(named(Names::Month { full: true })),
        'a' => out.push(named(Names::Weekday { full: false })),
        'A' => out.push(named(Names::Weekday { full: true })),
        'f' | 'N' => out.push(Step::Fraction),
        'C' => out.push(hand(HandKind::Number(Field::Century))),
        'G' => out.push(hand(HandKind::Number(Field::Year))),
        'g' => out.push(hand(HandKind::Number(Field::Year2))),
        'U' | 'W' => out.push(hand(HandKind::Number(Field::Week))),
        'V' => out.push(hand(HandKind::Number(Field::IsoWeek))),
        'u' => out.push(hand(HandKind::Number(Field::WeekdayMon))),
        'w' => out.push(hand(HandKind::Number(Field::WeekdaySun))),
        's' => out.push(hand(HandKind::Number(Field::Epoch))),
        'z' => out.push(hand(HandKind::Offset(ext.colons))),
        'Q' if ext.colons <= 1 => out.push(hand(HandKind::Zone)),
        _ => return None,
    }
    Some(())
}

/// `format` as steps, or none where jiff doesn't read it: a directive it has no letter for, a
/// zone name (`%Z`), a locale form (`%c`), more than one flag, a width past 255 or a 4th colon.
#[must_use]
pub fn compile(format: &str) -> Option<Box<[Step]>> {
    let mut steps = Vec::new();
    for token in tokens(format)? {
        match token {
            Token::Lit(c) => steps.push(Step::Lit(c)),
            Token::Space => steps.push(Step::Space),
            Token::Dir(ext, letter) => {
                if !ext.strict {
                    return None;
                }
                directive(ext, letter, &mut steps)?;
            }
        }
    }
    Some(steps.into_boxed_slice())
}
