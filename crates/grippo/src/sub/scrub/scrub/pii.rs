// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/pii.rs
// Purpose:   Personal data found by pattern and confirmed by its own check
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The PII layer.
//!
//! Each validator is a row of [`ROWS`]. It finds candidates with its pattern,
//! then keeps one only when its check passes and, for a card not grouped as
//! cards are printed or a region's national id, one of its words sits in the
//! 30 characters before it. Validators run in a fixed order, each over the
//! text the last one wrote, so a token one writes is never a candidate for
//! the next. A region's rows run only once the build names it.
//!
//! A number's digits are decimal digits of any script and its groups are set
//! apart by any space separator, in the pattern that finds it and in the check
//! that confirms it, so full-width and Arabic-Indic digits read as ASCII ones.

use std::borrow::Cow;
use std::ops::Range;
use std::sync::LazyLock;

use regex_automata::meta::{BuildError, Regex};
use regex_automata::{Anchored, Input, MatchKind, PatternSet};
use regex_syntax::hir::{Class, Hir, HirKind, Look, Repetition};

use crate::sub::strmatch::strmatch::scan::Walker;

use super::ScrubError;
use super::classes::{class_ranges, range_of};
use super::field::{is_ignorable, is_mark};
use super::logfp::{self, LogFp};

/// The ranges of the decimal digits, each a run of ten from a zero.
static DECIMALS: LazyLock<Vec<(u32, u32)>> = LazyLock::new(|| class_ranges(r"\d"));

/// The ranges of the dashes.
static DASHES: LazyLock<Vec<(u32, u32)>> = LazyLock::new(|| class_ranges(r"\p{Pd}"));

/// The value of `c` when it is a decimal digit of any script.
pub(super) fn decimal(c: char) -> Option<u8> {
    if let Some(d) = c.to_digit(10) {
        return u8::try_from(d).ok();
    }
    if c.is_ascii() {
        return None;
    }
    match c {
        '\u{2070}' => return Some(0),
        '\u{b9}' => return Some(1),
        '\u{b2}' => return Some(2),
        '\u{b3}' => return Some(3),
        '\u{2074}'..='\u{2079}' => return u8::try_from(u32::from(c) - 0x2070).ok(),
        _ => {}
    }
    let (lo, _) = range_of(&DECIMALS, c)?;
    u8::try_from((u32::from(c) - lo) % 10).ok()
}

/// Characters before a candidate searched for a keyword.
const PROXIMITY: usize = 30;

/// How a row finds its candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scan {
    /// From the starts the address scan picks, which is the row's gate.
    Email,
    /// Every card the pattern reads whole, nested and overlapping ones included.
    Cards,
    /// Each match, cut back to the longest end the check accepts.
    Ids,
}

/// What a candidate needs beside a passing check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Anchor {
    /// Nothing more.
    None,
    /// One of the row's words before it, or a key they anchor.
    Word,
    /// As [`Anchor::Word`], or grouped as cards are printed.
    WordOrGrouped,
}

/// The [`LogFp`] member a confirmed candidate is, from its text, its span,
/// whether its key counts, and the digit rows read before it.
type LogFpOf = fn(&str, &Range<usize>, bool, &mut logfp::Rows) -> Option<LogFp>;

/// One PII check.
#[derive(Debug)]
pub(super) struct Row {
    pub id: &'static str,
    /// The region whose opt-in turns the row on, `None` for a default row.
    pub region: Option<&'static str>,
    pattern: fn() -> &'static str,
    scan: Scan,
    check: fn(&str) -> bool,
    anchor: Anchor,
    /// Words that anchor a candidate before it or as a key, each as whole
    /// words or their plural, and leave no [`LogFp`] member exempt anywhere
    /// in its record. A word may hold spaces.
    words: &'static [&'static str],
    /// The [`SCRIPT_CARD_WORDS`] anchor as `words` do.
    script: bool,
    log_fp: LogFpOf,
}

/// How a row reads its words in a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spelling {
    /// A default row's: a key holds a word exactly, a name in text a word or
    /// its plural, and a kind or a switch is the word.
    Whole,
    /// A region's: a run of words, plural included, read across separators,
    /// so `tf_no` and `TFNs` hold `tfno` and `tfn`.
    Across,
}

impl Row {
    const fn spelling(&self) -> Spelling {
        if self.region.is_some() {
            Spelling::Across
        } else {
            Spelling::Whole
        }
    }

    /// Whether a name whose words are `words`, lower-cased and joined by `_`
    /// as a credential name's are, holds one of this row's words.
    fn keyed_by(&self, words: &str) -> bool {
        match self.spelling() {
            Spelling::Whole => words.split('_').any(|w| self.words.contains(&w)),
            Spelling::Across => self.words.iter().any(|w| holds_words(words, w)),
        }
    }

    /// Whether `value`, a member naming its object's kind, anchors this row.
    fn kind_of(&self, value: &str) -> bool {
        match self.spelling() {
            Spelling::Whole => is_one_of(value, self.words),
            Spelling::Across => self.keyed_by(&super::field::joined_words(value)),
        }
    }
}

/// Whether `value`, without case, spaces, `_` or `-`, is one of `words`,
/// with `debit card` read as `card`.
fn is_one_of(value: &str, words: &[&str]) -> bool {
    if value.len() > 24 {
        return false;
    }
    let is = |word: &str| {
        value
            .chars()
            .filter(|c| !matches!(c, ' ' | '_' | '-'))
            .flat_map(char::to_lowercase)
            .eq(word.chars())
    };
    if is("debitcard") {
        words.contains(&"card")
    } else {
        words.iter().any(|w| is(w))
    }
}

/// A row no [`LogFp`] member exempts.
const NO_LOG_FP: LogFpOf = |_, _, _, _| None;

/// An AU row: found as an id and anchored by one of `words` before it or as
/// a key. A confirmed one always had its anchor, so no [`LogFp`] member
/// exempts it.
const fn au(
    id: &'static str,
    pattern: fn() -> &'static str,
    check: fn(&str) -> bool,
    words: &'static [&'static str],
) -> Row {
    Row {
        id,
        region: Some("au"),
        pattern,
        scan: Scan::Ids,
        check,
        anchor: Anchor::Word,
        words,
        script: false,
        log_fp: NO_LOG_FP,
    }
}

/// Every check, in the order they run.
pub(super) static ROWS: &[Row] = &[
    Row {
        id: "credit-card",
        region: None,
        pattern: || CARD_PATTERN.as_str(),
        scan: Scan::Cards,
        check: luhn,
        anchor: Anchor::WordOrGrouped,
        words: &CARD_WORDS,
        script: true,
        log_fp: |text, m, counted, rows| {
            logfp::bare(text, m, counted).or_else(|| logfp::around(text, m, rows))
        },
    },
    Row {
        id: "iban",
        region: None,
        pattern: || r"(?-u:\b)[A-Za-z]{2}\d{2}(?:[\p{Zs}\p{Pd}\t._]{0,3}[A-Za-z0-9]){11,30}",
        scan: Scan::Ids,
        check: iban,
        anchor: Anchor::None,
        words: &[],
        script: false,
        log_fp: NO_LOG_FP,
    },
    Row {
        id: "email",
        region: None,
        pattern: || EMAIL_BODY,
        scan: Scan::Email,
        check: |candidate| !systemd_unit(candidate),
        anchor: Anchor::None,
        words: &EMAIL_WORDS,
        script: false,
        log_fp: |text, m, _, _| logfp::ssh_algo(text, m).then_some(LogFp::SshAlgo),
    },
    #[cfg(feature = "scrub-phone")]
    Row {
        id: "phone",
        region: None,
        pattern: || r"[+\x{ff0b}]\d[\d \-.()]{6,20}\d",
        scan: Scan::Ids,
        check: phone,
        anchor: Anchor::None,
        words: &[],
        script: false,
        log_fp: NO_LOG_FP,
    },
    au(
        "au-abn",
        || AU_ABN.as_str(),
        au_abn,
        &["abn", "australian business number"],
    ),
    au(
        "au-acn",
        || AU_ACN.as_str(),
        au_acn,
        &["acn", "australian company number"],
    ),
    au(
        "au-medicare",
        || AU_MEDICARE.as_str(),
        au_medicare,
        &["medicare"],
    ),
    au(
        "au-tfn",
        || AU_TFN.as_str(),
        au_tfn,
        &["tfn", "tfno", "tax file number", "tax file no"],
    ),
];

/// Each region a row names, once, in row order.
pub(super) fn regions() -> impl Iterator<Item = &'static str> {
    let mut seen: Vec<&str> = Vec::new();
    ROWS.iter().filter_map(move |row| {
        let region = row.region.filter(|r| !seen.contains(r))?;
        seen.push(region);
        Some(region)
    })
}

/// What a candidate is read with beside its text.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Context<'a> {
    /// The field's key anchors the check, as a word before the candidate does.
    pub keyed: bool,
    /// The field's key names an id, a count or a size, as [`LogFp::Int64`]
    /// needs.
    pub counted: bool,
    /// Where tokens earlier layers wrote sit in the text.
    pub tokens: Tokens<'a>,
}

/// Where the tokens this call's earlier layers wrote sit in a text, in order,
/// each read as one character of a keyword's window and, in that read,
/// holding no keyword. Text spelled as a token that no layer wrote is read
/// as any other text.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Tokens<'a> {
    spans: &'a [Range<usize>],
}

impl<'a> Tokens<'a> {
    /// The tokens at `spans`.
    pub(super) const fn written(spans: &'a [Range<usize>]) -> Self {
        Self { spans }
    }

    /// The token that ends at `end`.
    fn ending_at(self, end: usize) -> Option<Range<usize>> {
        let i = self.spans.partition_point(|s| s.end < end);
        self.spans.get(i).filter(|s| s.end == end).cloned()
    }

    /// Whether byte `at` sits in a token.
    fn holds(self, at: usize) -> bool {
        let i = self.spans.partition_point(|s| s.end <= at);
        self.spans.get(i).is_some_and(|s| s.start <= at)
    }
}

/// One validator: a row and its compiled pattern.
#[derive(Debug)]
pub(super) struct Pii {
    regex: Regex,
    row: &'static Row,
}

/// The email body, found from a start the scanner has already checked. A
/// domain's labels part at any dot IDNA reads as one, and its last label
/// holds a letter.
const EMAIL_BODY: &str = r"[\w.+\-]+(?:'[\w.+\-]+|%(?:25)?2[Bb][\w.+\-]*)*(?:@|%(?:25)?40)[\w\-]+(?:[.\x{3002}\x{ff0e}\x{ff61}][\w\-]+)*[.\x{3002}\x{ff0e}\x{ff61}][\w\-]*\p{L}[\w\-]*\b";

/// Characters that print nothing, as [`super::field::is_ignorable`] reads them.
const IGNORABLE: &str = r"\x{ad}\x{34f}\x{61c}\x{115f}\x{1160}\x{17b4}\x{17b5}\x{180b}-\x{180f}\x{200b}-\x{200f}\x{202a}-\x{202e}\x{2060}-\x{206f}\x{3164}\x{fe00}-\x{fe0f}\x{feff}\x{ffa0}\x{fff0}-\x{fff8}\x{e0000}-\x{e0fff}";

/// The combining-mark blocks any script uses: diacritical marks with their
/// extension and supplement, marks for symbols, the keycap among them, and
/// half marks. All of `\p{Mn}` makes [`CARD_PATTERN`] too large to scan fast.
const MARKS: &str =
    r"\x{300}-\x{36f}\x{1ab0}-\x{1aff}\x{1dc0}-\x{1dff}\x{20d0}-\x{20ff}\x{fe20}-\x{fe2f}";

/// Superscript digits, which [`decimal`] reads as the digits they raise.
const SUPERSCRIPTS: &str = r"\x{b2}\x{b3}\x{b9}\x{2070}\x{2074}-\x{2079}";

/// 13 to 19 decimal or superscript digits of any script, each followed by at
/// most three of a space separator, a dash, a tab, `.` or `_`, with
/// characters that print nothing or mark the digit before on either side.
///
/// An ASCII digit at either end needs no ASCII letter, digit or `_` beside it,
/// so a card set straight after a word of a script written without spaces is
/// found. A digit of another script at an end needs nothing, since a word
/// boundary reads it as no word character.
static CARD_PATTERN: LazyLock<String> = LazyLock::new(|| {
    let quiet = format!("[{IGNORABLE}{MARKS}]*");
    let gap = format!(r"{quiet}[\p{{Zs}}\p{{Pd}}\t._]{{0,3}}{quiet}");
    digit_run(&format!(r"(?:{gap}[\d{SUPERSCRIPTS}]){{11,17}}{gap}"))
});

/// `body` between a first and a last decimal digit whose ends hold as
/// [`CARD_PATTERN`]'s do.
fn digit_run(body: &str) -> String {
    format!(
        r"(?:(?-u:\b)[0-9]|[\d--[0-9]]|[{SUPERSCRIPTS}]){body}(?:[0-9](?-u:\b)|[\d--[0-9]]|[{SUPERSCRIPTS}])"
    )
}

/// The ABN's pattern, 11 digits, its ends as a card's.
static AU_ABN: LazyLock<String> =
    LazyLock::new(|| digit_run(r"\d\p{Zs}?\d{3}\p{Zs}?\d{3}\p{Zs}?\d{2}"));

/// The ACN's pattern, 9 digits.
static AU_ACN: LazyLock<String> = LazyLock::new(|| digit_run(r"\d{2}\p{Zs}?\d{3}\p{Zs}?\d{2}"));

/// The Medicare number's pattern, 10 or 11 digits.
static AU_MEDICARE: LazyLock<String> =
    LazyLock::new(|| digit_run(r"\d{3}\p{Zs}?\d{5}\p{Zs}?(?:\d\p{Zs}?)?"));

/// The TFN's pattern, 8 or 9 digits.
static AU_TFN: LazyLock<String> = LazyLock::new(|| digit_run(r"\d{2}\p{Zs}?\d{3}\p{Zs}?\d{1,2}"));

/// The validators of the default rows and those of `regions`, in the order
/// they run.
pub(super) fn defaults<S: AsRef<str>>(regions: &[S]) -> Result<Vec<Pii>, Box<BuildError>> {
    ROWS.iter()
        .filter(|row| {
            row.region
                .is_none_or(|region| regions.iter().any(|r| r.as_ref() == region))
        })
        .map(|row| {
            Ok(Pii {
                regex: Regex::new((row.pattern)()).map_err(Box::new)?,
                row,
            })
        })
        .collect()
}

/// Every validator's pattern in one search, so a text is read once to learn
/// which validators have a candidate in it at all.
#[derive(Debug)]
pub(super) struct Gate {
    any: Regex,
    /// The same patterns with their word boundaries left out, for a text
    /// past ASCII. It matches wherever they do and in a few places more, and
    /// its DFA never meets a boundary at a character past ASCII, which
    /// sends the whole text to a far slower engine.
    loose: Regex,
    /// The validator each of `any`'s patterns belongs to.
    validators: Vec<usize>,
    /// Validators `any` leaves out, which run on every text.
    always: u32,
    /// Those of `always` that check emails, which need an `@` or `%`.
    email: u32,
    /// What every match of each pattern holds, so a text short of it never
    /// runs the search.
    least: Vec<Least>,
    /// The first word of each word a key counts or anchors a check by, the
    /// [`logfp::COUNT_WORDS`] first, so an ASCII key holding none of them is
    /// read no further.
    key_words: Option<Walker>,
    /// Each check a word anchors, as its bit and its row, in check order.
    kinds: Box<[(u32, &'static Row)]>,
}

/// The longest member naming its object's kind that [`Gate::kind_anchors`]
/// reads, which is longer than every row's words.
const KIND_MAX: usize = 40;

/// The most letters and digits of a key with separators that [`Gate::key_may`]
/// reads across them, past which it may anchor.
const KEY_LETTERS: usize = 64;

/// What a key's words may do, from [`Gate::key_may`].
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct KeyMay {
    /// Anchor a check, as [`Pii::keyed_by`] reads them.
    pub anchor: bool,
    /// Name a count, as [`logfp::counts`] reads them.
    pub count: bool,
}

/// What every match of a pattern holds.
#[derive(Debug, Clone, Copy)]
struct Least {
    /// The fewest ASCII digits, in ASCII text.
    digits: usize,
    /// The fewest bytes.
    bytes: usize,
}

impl Least {
    fn of(hir: &Hir) -> Self {
        Self {
            digits: least_digits(hir),
            bytes: hir.properties().minimum_len().unwrap_or(0),
        }
    }
}

/// The ranges of a class, clipped to ASCII.
fn ascii_ranges(class: &Class) -> Vec<(u32, u32)> {
    match class {
        Class::Unicode(c) => c
            .iter()
            .map(|r| (u32::from(r.start()), u32::from(r.end()).min(0x7F)))
            .filter(|&(lo, hi)| lo <= hi)
            .collect(),
        Class::Bytes(c) => c
            .iter()
            .map(|r| (u32::from(r.start()), u32::from(r.end()).min(0x7F)))
            .filter(|&(lo, hi)| lo <= hi)
            .collect(),
    }
}

/// The fewest ASCII digits any match of `hir` holds in ASCII text. A class
/// counts only when every ASCII character in it is a digit.
fn least_digits(hir: &Hir) -> usize {
    match hir.kind() {
        HirKind::Literal(lit) => lit.0.iter().filter(|b| b.is_ascii_digit()).count(),
        HirKind::Class(c) => {
            let ranges = ascii_ranges(c);
            let digits = |&(lo, hi): &(u32, u32)| lo >= u32::from(b'0') && hi <= u32::from(b'9');
            usize::from(!ranges.is_empty() && ranges.iter().all(digits))
        }
        HirKind::Capture(c) => least_digits(&c.sub),
        HirKind::Repetition(r) => {
            least_digits(&r.sub).saturating_mul(usize::try_from(r.min).unwrap_or(usize::MAX))
        }
        HirKind::Concat(parts) => parts.iter().map(least_digits).sum(),
        // A branch with no ASCII character can't match in ASCII text.
        HirKind::Alternation(parts) => parts
            .iter()
            .filter(|part| !matches!(part.kind(), HirKind::Class(c) if ascii_ranges(c).is_empty()))
            .map(least_digits)
            .min()
            .unwrap_or(0),
        HirKind::Empty | HirKind::Look(_) => 0,
    }
}

/// `hir` with every word boundary taken out, which matches wherever `hir`
/// does.
fn without_boundaries(hir: &Hir) -> Hir {
    let each = |parts: &[Hir]| parts.iter().map(without_boundaries).collect();
    match hir.kind() {
        HirKind::Look(Look::WordUnicode | Look::WordAscii) => Hir::empty(),
        HirKind::Capture(c) => without_boundaries(&c.sub),
        HirKind::Repetition(r) => Hir::repetition(Repetition {
            sub: Box::new(without_boundaries(&r.sub)),
            ..r.clone()
        }),
        HirKind::Concat(parts) => Hir::concat(each(parts)),
        HirKind::Alternation(parts) => Hir::alternation(each(parts)),
        _ => hir.clone(),
    }
}

impl Gate {
    /// A gate over `pii`. The email validator stays out: its pattern is tried
    /// from starts its own scan picks, and that scan is its gate.
    ///
    /// # Errors
    ///
    /// [`ScrubError::TooManyPiiChecks`] past [`u32::BITS`] checks, which a
    /// check's bit can't tell apart, and [`ScrubError::Builtin`] when the
    /// search doesn't build.
    pub(super) fn new(pii: &[Pii]) -> Result<Self, ScrubError> {
        let most = u32::BITS as usize;
        if pii.len() > most {
            return Err(ScrubError::TooManyPiiChecks {
                checks: pii.len(),
                most,
            });
        }
        let (mut exact, mut loose) = (Vec::new(), Vec::new());
        let mut validators = Vec::new();
        let mut always = 0_u32;
        let mut email = 0_u32;
        let mut least = Vec::new();
        for (k, validator) in pii.iter().enumerate() {
            // A pattern left out of the search runs on every text.
            let is_email = validator.row.scan == Scan::Email;
            match regex_syntax::parse((validator.row.pattern)()) {
                Ok(hir) if !is_email => {
                    least.push(Least::of(&hir));
                    loose.push(without_boundaries(&hir));
                    exact.push(hir);
                    validators.push(k);
                }
                _ => {
                    always |= 1 << k;
                    if is_email {
                        email |= 1 << k;
                    }
                }
            }
        }
        // Every pattern that matches, not only the first at each position.
        let build = |hirs: &[Hir]| {
            Regex::builder()
                .configure(Regex::config().match_kind(MatchKind::All))
                .build_many_from_hir(hirs)
                .map_err(|e| ScrubError::Builtin {
                    source: Box::new(e),
                })
        };
        let first_words = pii
            .iter()
            .flat_map(|v| v.row.words)
            .filter_map(|w| w.split(' ').next());
        let key_words = Walker::words(logfp::COUNT_WORDS.into_iter().chain(first_words));
        let kinds = pii
            .iter()
            .zip(0_u32..)
            .filter(|(v, _)| v.row.anchor != Anchor::None && !v.row.words.is_empty())
            .map(|(v, k)| (1 << k, v.row))
            .collect();
        Ok(Self {
            any: build(&exact)?,
            loose: build(&loose)?,
            validators,
            always,
            email,
            least,
            key_words,
            kinds,
        })
    }

    /// A bit for each check that `value`, a member naming its object's kind,
    /// anchors as the check's [`Spelling`] reads it: `Debit Card` is `card`,
    /// and with `au` on `Medicare Card` holds `medicare`. `0` for a value
    /// longer than [`KIND_MAX`].
    pub(super) fn kind_anchors(&self, value: &str) -> u32 {
        if value.len() > KIND_MAX {
            return 0;
        }
        self.kinds
            .iter()
            .filter(|(_, row)| row.kind_of(value))
            .fold(0, |bits, (bit, _)| bits | bit)
    }

    /// The word a kind puts above a value for each check of `bits`, from
    /// [`Self::kind_anchors`]: the check's first word.
    pub(super) fn anchor_words(&self, bits: u32) -> impl Iterator<Item = &'static str> + '_ {
        self.kinds
            .iter()
            .filter(move |(bit, _)| bits & bit != 0)
            .filter_map(|(_, row)| row.words.first().copied())
    }

    /// What `key`, a field's or a flag's, may do as [`Pii::keyed_by`] and
    /// [`logfp::counts`] read its words. Each part is `false` only when no
    /// word of theirs starts where one of the key's words can, an anchor's
    /// word read across the key's separators too. A key that
    /// isn't [`super::field::is_plain`], past ASCII or holding `\` or ESC, may
    /// do both, since its skeleton may spell a word its bytes don't.
    pub(super) fn key_may(&self, key: &str) -> KeyMay {
        let b = key.as_bytes();
        let Some(ac) = self
            .key_words
            .as_ref()
            .filter(|_| super::field::is_plain(b))
        else {
            return KeyMay {
                anchor: true,
                count: true,
            };
        };
        // A word starts after a separator, at a case or digit change, and at
        // an acronym's last capital before a lower-case letter.
        let starts = |i: usize| {
            let Some(&prev) = i.checked_sub(1).and_then(|p| b.get(p)) else {
                return true;
            };
            let (cur, next) = (b[i], b.get(i + 1).copied().unwrap_or(0));
            !prev.is_ascii_alphanumeric()
                || prev.is_ascii_digit() != cur.is_ascii_digit()
                || (prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
                || (prev.is_ascii_uppercase()
                    && cur.is_ascii_uppercase()
                    && next.is_ascii_lowercase())
        };
        let mut may = KeyMay::default();
        ac.each_overlapping(b, |word, at| {
            if starts(at.start) {
                if word < logfp::COUNT_WORDS.len() {
                    may.count = true;
                } else {
                    may.anchor = true;
                }
            }
            !(may.anchor && may.count)
        });
        // A check's word may run across separators, as `tf_no` spells `tfno`.
        if !may.anchor && !b.iter().all(u8::is_ascii_alphanumeric) {
            let (mut letters, mut from) = ([0_u8; KEY_LETTERS], [0_usize; KEY_LETTERS]);
            let mut n = 0;
            for (i, &c) in b
                .iter()
                .enumerate()
                .filter(|(_, c)| c.is_ascii_alphanumeric())
            {
                if n == KEY_LETTERS {
                    may.anchor = true;
                    return may;
                }
                (letters[n], from[n]) = (c, i);
                n += 1;
            }
            ac.each_overlapping(&letters[..n], |word, at| {
                may.anchor = word >= logfp::COUNT_WORDS.len() && starts(from[at.start]);
                !may.anchor
            });
        }
        may
    }

    pub(super) fn memory_usage(&self) -> usize {
        self.any.memory_usage()
            + self.loose.memory_usage()
            + self.key_words.as_ref().map_or(0, Walker::memory_usage)
    }

    /// A set for [`Self::candidates`] to reuse.
    pub(super) fn scratch(&self) -> PatternSet {
        PatternSet::new(self.any.pattern_len())
    }

    /// `false` only when no validator can find anything in `text`, read
    /// without its UTF-8 checked.
    pub(super) fn may_find(&self, text: &[u8]) -> bool {
        if text.len() < super::field::TINY {
            use super::field::TinyBytes;
            let held = TinyBytes::of(text);
            let digits = if held.has(TinyBytes::WIDE) {
                usize::MAX
            } else {
                held.digits()
            };
            return self.always & !self.email != 0
                || (self.email != 0 && held.has(TinyBytes::MAIL))
                || self
                    .least
                    .iter()
                    .any(|l| digits >= l.digits && text.len() >= l.bytes);
        }
        let digits = if text.is_ascii() {
            text.iter().filter(|b| b.is_ascii_digit()).count()
        } else {
            usize::MAX
        };
        self.always & !self.email != 0
            || (self.email != 0 && memchr::memchr2(b'@', b'%', text).is_some())
            || self
                .least
                .iter()
                .any(|l| digits >= l.digits && text.len() >= l.bytes)
    }

    /// A bit for each validator whose pattern matches somewhere in `text`,
    /// or that the gate doesn't cover.
    pub(super) fn candidates(&self, text: &str, seen: &mut PatternSet) -> u32 {
        if seen.capacity() != self.any.pattern_len() {
            *seen = self.scratch();
        }
        seen.clear();
        let ascii = text.is_ascii();
        // Past ASCII, `\d` reads digits this count leaves out.
        let digits = if ascii {
            text.bytes().filter(u8::is_ascii_digit).count()
        } else {
            usize::MAX
        };
        let possible = self
            .least
            .iter()
            .any(|l| digits >= l.digits && text.len() >= l.bytes);
        if !possible {
            return self.always;
        }
        let gate = if ascii { &self.any } else { &self.loose };
        gate.which_overlapping_matches(&Input::new(text), seen);
        seen.iter().fold(self.always, |mask, pattern| {
            mask | 1 << self.validators[pattern.as_usize()]
        })
    }
}

impl Pii {
    /// The check's rule id.
    pub(super) const fn id(&self) -> &'static str {
        self.row.id
    }

    pub(super) fn memory_usage(&self) -> usize {
        self.regex.memory_usage()
    }

    /// The candidates in `text` this validator confirms, overlapping ones merged
    /// into the span they cover, left to right.
    pub(super) fn confirmed(&self, text: &str, cx: Context<'_>, mut on: impl FnMut(Range<usize>)) {
        for m in merge_spans(self.confirmed_each(text, cx)) {
            on(m);
        }
    }

    /// Each candidate in `text` this validator confirms on its own, left to
    /// right by start. Cards may overlap, so a caller that exempts a candidate
    /// merges the ones it keeps with [`merge_spans`].
    pub(super) fn confirmed_each(&self, text: &str, cx: Context<'_>) -> Vec<Range<usize>> {
        match self.row.scan {
            Scan::Email => {
                let mut found = Vec::new();
                email_candidates(&self.regex, text, &mut |m| {
                    if self.accepts(text, &m, cx) {
                        found.push(m);
                    }
                });
                found
            }
            Scan::Cards => self.cards(text, cx),
            Scan::Ids => self.shortened(text, cx),
        }
    }

    /// The [`LogFp`] member a candidate this check confirmed is, as each
    /// member's own rustdoc reads it: a bare number for a numeric check, its
    /// neighbours for a card, its domain for an address.
    ///
    /// Sensitive context beats every member: a candidate under a key, or
    /// after a word, that anchors this check is no member, nor is one whose
    /// row of digit columns has a card word before it. The caller reads the
    /// rest of the unit with [`Pii::sensitive_in`]. `rows` holds the rows read
    /// for the candidates before `m` in `text`.
    pub(super) fn log_fp(
        &self,
        text: &str,
        m: &Range<usize>,
        cx: Context<'_>,
        rows: &mut logfp::Rows,
    ) -> Option<LogFp> {
        let worded = |at: usize| self.worded(text, at, cx.tokens);
        if cx.keyed || worded(m.start) {
            return None;
        }
        let counted = cx.counted || logfp::counted_after(&text[..m.start]);
        let member = (self.row.log_fp)(text, m, counted, rows);
        if member == Some(LogFp::DigitColumns)
            && rows.row(text, m).is_none_or(|row| worded(row.start))
        {
            return None;
        }
        member
    }

    /// Whether a word that anchors this check sits before `at`, as
    /// [`anchored`] reads one, or for a card a [`SCRIPT_CARD_WORDS`] word.
    fn worded(&self, text: &str, at: usize, tokens: Tokens<'_>) -> bool {
        let row = self.row;
        (!row.words.is_empty() && anchored(text, at, row, tokens))
            || (row.script
                && (has_script_word(text, at, tokens)
                    || has_script_word(text, at, Tokens::default())))
    }

    /// Whether a word that anchors this check sits anywhere in `unit`, the
    /// whole text or record a candidate came from, as a word or in a name,
    /// which leaves no [`LogFp`] member of it exempt.
    pub(super) fn sensitive_in(&self, unit: &str) -> bool {
        let row = self.row;
        (!row.words.is_empty() && word_in(unit, row)) || (row.script && script_word_in(unit))
    }

    /// Whether a field whose key reads as `words`, lower-cased and joined by
    /// `_` as a credential name's are, holds one of this check's words as a
    /// run of whole words or their plural, as `TFNs` and `TaxFileNumbers` do.
    pub(super) fn keyed_by(&self, words: &str) -> bool {
        self.row.keyed_by(words)
    }

    /// Each candidate in `text` this validator accepts, by start.
    ///
    /// A read the check rejects is tried again at each shorter end that
    /// closes a letter or a run of digits, longest first, so a word or a
    /// number written after a valid id doesn't hide it, as in
    /// `IBAN GB82WEST12345698765432 100 EUR`. A rejected start is followed
    /// by one a character later, and a start inside a run of digits is none.
    fn shortened(&self, text: &str, cx: Context<'_>) -> Vec<Range<usize>> {
        let bytes = text.as_bytes();
        let mut found = Vec::new();
        let mut at = 0;
        while let Some(m) = self.regex.find(Input::new(bytes).range(at..)) {
            let wide = m.range();
            let before = text[..wide.start].chars().next_back();
            let inside = before.is_some_and(|c| is_digit(c) || matches!(c, '+' | '\u{ff0b}'));
            let end = (!inside)
                .then(|| {
                    id_ends(text, wide.clone())
                        .find(|&end| self.accepts(text, &(wide.start..end), cx))
                })
                .flatten();
            let next = wide.start + text[wide.start..].chars().next().map_or(1, char::len_utf8);
            at = end.map_or(next, |end| {
                found.push(wide.start..end);
                end
            });
        }
        found
    }

    /// Whether the candidate `m` of `text` passes this validator's anchor and
    /// check. A key that anchors the check anchors every candidate under it.
    fn accepts(&self, text: &str, m: &Range<usize>, cx: Context<'_>) -> bool {
        // Characters that print nothing are no part of a card's digits or grouping.
        let candidate = if self.row.scan == Scan::Cards {
            without_ignorable(&text[m.clone()])
        } else {
            Cow::Borrowed(&text[m.clone()])
        };
        // A Luhn-valid digit run alone is too often an id or an epoch.
        let anchored = match self.row.anchor {
            Anchor::None => true,
            Anchor::Word => cx.keyed || self.worded(text, m.start, cx.tokens),
            Anchor::WordOrGrouped => {
                cx.keyed || card_grouped(&candidate) || self.worded(text, m.start, cx.tokens)
            }
        };
        anchored && (self.row.check)(&candidate)
    }

    /// Each card in `text` the pattern reads whole and this validator accepts, by
    /// start then end, nested and overlapping ones included.
    ///
    /// Every start is tried in turn, and from each the longest read is taken apart
    /// at every end of a run of digits that leaves 13 digits or more. No card starts
    /// or ends inside a run of digits. A caller that exempts a card can't lose a
    /// shorter one inside it, and the work for a start is bounded by its 19 digits.
    fn cards(&self, text: &str, cx: Context<'_>) -> Vec<Range<usize>> {
        let bytes = text.as_bytes();
        let mut found = Vec::new();
        let mut at = 0;
        while let Some(m) = self.regex.find(Input::new(bytes).range(at..)) {
            let wide = m.range();
            at = wide.start + text[wide.start..].chars().next().map_or(1, char::len_utf8);
            if text[..wide.start].chars().next_back().is_some_and(is_digit) {
                continue;
            }
            let mut digits = 0;
            for (i, c) in text[wide.clone()].char_indices() {
                if !is_digit(c) {
                    continue;
                }
                digits += 1;
                let end = wide.start + i + c.len_utf8();
                if digits >= 13 && ends_a_card(text, end, c, end == wide.end) {
                    let card = wide.start..end;
                    if self.accepts(text, &card, cx) {
                        found.push(card);
                    }
                }
            }
        }
        found
    }
}

/// systemd's unit types that are no top-level domain. `target` is left out,
/// as `.target` is a delegated one.
const UNIT_TYPES: [&str; 10] = [
    "service",
    "socket",
    "device",
    "mount",
    "automount",
    "swap",
    "path",
    "timer",
    "slice",
    "scope",
];

/// `true` for a templated systemd unit such as `user@1000.service`, which the
/// email body also matches.
fn systemd_unit(candidate: &str) -> bool {
    candidate
        .rsplit_once('.')
        .is_some_and(|(_, last)| UNIT_TYPES.contains(&last))
}

/// Labels that make an address one, so no `LogFP` member exempts it.
const EMAIL_WORDS: [&str; 6] = ["email", "mail", "mailbox", "mailto", "recipient", "sender"];

/// Whether a switch's name is a card word, so it keeps the card checks
/// rather than naming a credential term it starts. `--card-co` isn't one and
/// starts `card_code`.
pub(super) fn names_card(name: &str) -> bool {
    is_one_of(name, &CARD_WORDS)
}

/// Whether `words`, a name's words joined by `_`, holds a run of whole words
/// that spells `word` with its blanks and their `_` left out, the last with a
/// plural's `s` or `es` or none, so `tf_no` holds `tfno`.
fn holds_words(words: &str, word: &str) -> bool {
    let w = words.as_bytes();
    let ends = |at: usize| w.get(at).is_none_or(|&c| c == b'_');
    (0..w.len()).any(|i| {
        (i == 0 || w[i - 1] == b'_')
            && spelled_to(w, i, word.as_bytes(), |c| c == b'_').is_some_and(|end| {
                ends(end)
                    || (w.get(end) == Some(&b's') && ends(end + 1))
                    || (w.get(end..end + 2) == Some(b"es") && ends(end + 2))
            })
    })
}

/// Where `word`'s letters, in any ASCII case and with its blanks left out,
/// end when `text` spells them from `at` with `sep` bytes between them left
/// out, or `None` when it doesn't.
fn spelled_to(text: &[u8], at: usize, word: &[u8], sep: impl Fn(u8) -> bool) -> Option<usize> {
    let mut i = at;
    for &c in word.iter().filter(|&&c| c != b' ') {
        while i > at && text.get(i).is_some_and(|&t| sep(t)) {
            i += 1;
        }
        if !text.get(i).is_some_and(|t| t.eq_ignore_ascii_case(&c)) {
            return None;
        }
        i += 1;
    }
    Some(i)
}

/// Words that make a Luhn-valid number a card, wherever it is grouped.
const CARD_WORDS: [&str; 11] = [
    "card",
    "creditcard",
    "cc",
    "pan",
    "visa",
    "mastercard",
    "amex",
    "ccnum",
    "ccno",
    "cardno",
    "cardnum",
];

/// Whether a card can end at `end`, after the digit `last`: no digit follows, and the
/// pattern's word boundary holds, as it does at the end of the longest read.
fn ends_a_card(text: &str, end: usize, last: char, longest: bool) -> bool {
    let next = text[end..].chars().next();
    if next.is_some_and(is_digit) {
        return false;
    }
    longest
        || !last.is_ascii_digit()
        || !next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Each end in `wide` an id can close at, longest first: after a letter or a
/// digit, and never inside a run of digits.
fn id_ends(text: &str, wide: Range<usize>) -> impl Iterator<Item = usize> + '_ {
    text[wide.clone()]
        .char_indices()
        .rev()
        .map(move |(i, c)| (c, wide.start + i + c.len_utf8()))
        .filter(|&(c, end)| {
            c.is_alphanumeric()
                && !(is_digit(c) && text[end..].chars().next().is_some_and(is_digit))
        })
        .map(|(_, end)| end)
}

/// `spans` sorted, with the ones that overlap merged into the span they cover.
pub(super) fn merge_spans(mut spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
    spans.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(spans.len());
    for span in spans {
        match merged.last_mut() {
            Some(last) if span.start < last.end => last.end = last.end.max(span.end),
            _ => merged.push(span),
        }
    }
    merged
}

/// Whether `c` is a decimal digit of any script.
fn is_digit(c: char) -> bool {
    decimal(c).is_some()
}

/// Card words in scripts written without spaces between words, matched
/// lower-cased anywhere in the window: Chinese, Japanese, Korean and Russian.
const SCRIPT_CARD_WORDS: [&str; 8] = [
    "\u{5361}\u{53f7}",
    "\u{4fe1}\u{7528}\u{5361}",
    "\u{94f6}\u{884c}\u{5361}",
    "\u{30ab}\u{30fc}\u{30c9}",
    "\u{ce74}\u{b4dc}",
    "\u{43a}\u{430}\u{440}\u{442}\u{430}",
    "\u{43a}\u{430}\u{440}\u{442}\u{44b}",
    "\u{43a}\u{430}\u{440}\u{442}\u{443}",
];

/// `true` when a [`SCRIPT_CARD_WORDS`] word sits in the [`PROXIMITY`] characters before `at`.
fn has_script_word(text: &str, at: usize, tokens: Tokens<'_>) -> bool {
    script_word_in(&text[window_start(text, at, tokens)..at])
}

/// `true` when a [`SCRIPT_CARD_WORDS`] word sits anywhere in `text`.
fn script_word_in(text: &str) -> bool {
    !text.is_ascii() && {
        let lower = text.to_lowercase();
        SCRIPT_CARD_WORDS.iter().any(|word| lower.contains(word))
    }
}

/// `candidate` without the characters that print nothing, borrowed when it has none.
fn without_ignorable(candidate: &str) -> Cow<'_, str> {
    let quiet = |c: char| is_ignorable(c) || is_mark(c);
    if candidate.is_ascii() || !candidate.chars().any(quiet) {
        return Cow::Borrowed(candidate);
    }
    Cow::Owned(candidate.chars().filter(|&c| !quiet(c)).collect())
}

/// The most characters a window reads, those [`window_start`] doesn't count included.
const PROXIMITY_READ: usize = PROXIMITY * 4;

/// Where the [`PROXIMITY`] characters before `at` start. A combining mark or
/// a character that prints nothing isn't counted, and at most
/// [`PROXIMITY_READ`] characters are read. A token an earlier layer wrote
/// counts as one character, so a mask longer than its value never moves a
/// keyword out of the window.
fn window_start(text: &str, at: usize, tokens: Tokens<'_>) -> usize {
    let (mut i, mut counted) = (at, 0);
    for _ in 0..PROXIMITY_READ {
        let Some(c) = text[..i].chars().next_back() else {
            return 0;
        };
        i = tokens
            .ending_at(i)
            .map_or_else(|| i - c.len_utf8(), |t| t.start);
        if !(is_mark(c) || is_ignorable(c)) {
            counted += 1;
        }
        if counted == PROXIMITY {
            break;
        }
    }
    i
}

/// Whether one of `words` anchors a candidate at `at`: as [`has_word`] reads
/// one with `tokens` each one character, or with none, the tokens' own words
/// then counting. Each read only adds to the other, so neither anchor is
/// narrower.
fn anchored(text: &str, at: usize, row: &Row, tokens: Tokens<'_>) -> bool {
    has_word(text, at, row, tokens) || has_word(text, at, row, Tokens::default())
}

/// `true` when a word sits in the [`PROXIMITY`] characters before `at`,
/// compared lower-cased, with no digit or letter with case either side of
/// it but a plural's `s` or `es`, so `cc` in `access` and `pan` in `panel`
/// or in a word with an accented letter after it don't count, and `cc` in
/// `cc_number` and `cards` do. A letter of a script with no case, written
/// without spaces, doesn't join the word. A name there counts as a structured
/// key of that name does ([`name_between`]). A word in one of `tokens` holds
/// no keyword.
fn has_word(text: &str, at: usize, row: &Row, tokens: Tokens<'_>) -> bool {
    let window = window_start(text, at, tokens);
    word_between(text, window, at, row.words, tokens) || name_between(text, window, at, row, tokens)
}

/// `true` when one of `words` sits anywhere in `text`, as a word or in a
/// name, as [`has_word`] reads one.
fn word_in(text: &str, row: &Row) -> bool {
    let tokens = Tokens::default();
    word_between(text, 0, text.len(), row.words, tokens)
        || name_between(text, 0, text.len(), row, tokens)
}

/// `true` when one of `words` sits in `text[from..at]` as a whole word, as
/// [`has_word`] reads one.
fn word_between(text: &str, from: usize, at: usize, words: &[&str], tokens: Tokens<'_>) -> bool {
    let b = text.as_bytes();
    let joins =
        |c: Option<char>| c.is_some_and(|c| c.is_numeric() || c.is_lowercase() || c.is_uppercase());
    (from..at).any(|i| {
        words.iter().any(|w| {
            let Some(end) = b
                .get(i..i + w.len())
                .filter(|s| i + w.len() <= at && s.eq_ignore_ascii_case(w.as_bytes()))
                .map(|_| plural_end(b, i + w.len(), at))
            else {
                return false;
            };
            !joins(text[..i].chars().next_back())
                && !joins(text[end..].chars().next())
                && !tokens.holds(i)
        })
    })
}

/// Where a word ending at `end` ends with a plural's `s` or `es` after it,
/// within `at`.
fn plural_end(b: &[u8], end: usize, at: usize) -> usize {
    let tail = &b[end..at];
    if tail.len() >= 2 && tail[..2].eq_ignore_ascii_case(b"es") {
        end + 2
    } else if tail.first().is_some_and(|c| c.eq_ignore_ascii_case(&b's')) {
        end + 1
    } else {
        end
    }
}

/// Whether `word` is `w` or its plural with `s` or `es`.
fn plural_of(word: &str, w: &str) -> bool {
    word.strip_prefix(w)
        .is_some_and(|tail| matches!(tail, "" | "s" | "es"))
}

/// The most bytes read back past a window's start to the start of the name
/// it cuts.
const NAME_READ: usize = 64;

/// A character of a name in text, as a structured key's: a letter or digit,
/// `_`, `-`, `.`, a combining mark or a character that prints nothing.
pub(super) fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.') || is_mark(c) || is_ignorable(c)
}

/// `true` when a name in `text[window..at]`, read into its words as a
/// structured key's is ([`super::field::joined_words`]), holds one of the
/// row's words or its plural, as its [`Spelling`] reads them. So
/// `creditCardNumber`, `ccNum` and `emails` give `card`, `cc` and `email`,
/// and for a region `taxFileNumber` gives `tax file number`. A name the
/// window cuts is read whole to split its words, and only the words wholly
/// inside the window count. A name in one of `tokens` is none.
fn name_between(text: &str, window: usize, at: usize, row: &Row, tokens: Tokens<'_>) -> bool {
    let words = row.words;
    let mut start = window;
    let floor = window.saturating_sub(NAME_READ);
    while let Some(c) = text[..start]
        .chars()
        .next_back()
        .filter(|&c| is_name_char(c))
    {
        if start - c.len_utf8() < floor {
            break;
        }
        start -= c.len_utf8();
    }
    let holds = |spelled: &str| match row.spelling() {
        Spelling::Whole => spelled
            .split('_')
            .any(|word| words.iter().any(|w| plural_of(word, w))),
        Spelling::Across => words.iter().any(|w| holds_words(spelled, w)),
    };
    // Only a name that could spell a word's first word is read into its words.
    // A name with no separator spells one only as a plain run of its letters.
    // Separators are read out first, so a word spelled across them is a run of letters.
    let may = |name: &str| {
        if !name.is_ascii() {
            return true;
        }
        let sep = |c: u8| matches!(c, b'_' | b'-' | b'.');
        let (mut letters, mut n) = ([0_u8; KEY_LETTERS], 0);
        for &c in name.as_bytes().iter().filter(|&&c| !sep(c)) {
            if n == KEY_LETTERS {
                let b = name.as_bytes();
                return words.iter().any(|w| {
                    let first = w.split(' ').next().unwrap_or(w).as_bytes();
                    (0..b.len()).any(|i| spelled_to(b, i, first, sep).is_some())
                });
            }
            letters[n] = c;
            n += 1;
        }
        let letters = &letters[..n];
        words.iter().any(|w| {
            let first = w.split(' ').next().unwrap_or(w).as_bytes();
            letters
                .windows(first.len())
                .any(|s| s.eq_ignore_ascii_case(first))
        })
    };
    let mut next = start;
    for name in text[start..at].split(|c: char| !is_name_char(c)) {
        let from = next;
        let end = from + name.len();
        next = end + text[end..].chars().next().map_or(0, char::len_utf8);
        if name.is_empty() || !may(name) || tokens.holds(from) {
            continue;
        }
        let whole = super::field::joined_words(name);
        let spelled = if from < window {
            let inside = super::field::joined_words(&text[window..end]);
            if whole == inside || whole.ends_with(&format!("_{inside}")) {
                inside
            } else {
                inside
                    .split_once('_')
                    .map_or_else(String::new, |(_, rest)| rest.to_owned())
            }
        } else {
            whole
        };
        if holds(&spelled) {
            return true;
        }
    }
    false
}

/// `true` when `candidate` is grouped as a card is printed: 4-4-4-4, 4-6-5 or
/// 4-6-4 decimal digits, with the same gap of space separators, tabs or dashes
/// of any script throughout.
fn card_grouped(candidate: &str) -> bool {
    let mut lens = [0_usize; 4];
    let (mut n, mut gap, mut rest) = (0, None, candidate);
    loop {
        let len = rest.find(|c: char| !is_digit(c)).unwrap_or(rest.len());
        if n == lens.len() || len == 0 {
            return false;
        }
        lens[n] = rest[..len].chars().count();
        n += 1;
        rest = &rest[len..];
        if rest.is_empty() {
            break;
        }
        let len = rest.find(is_digit).unwrap_or(rest.len());
        let this = &rest[..len];
        if !this.chars().all(is_group_separator) || gap.is_some_and(|g| g != this) {
            return false;
        }
        gap = Some(this);
        rest = &rest[len..];
    }
    gap.is_some() && matches!(lens[..n], [4, 4, 4, 4] | [4, 6, 5 | 4])
}

const fn is_hex(b: Option<&u8>) -> bool {
    matches!(b, Some(b) if b.is_ascii_hexdigit())
}

/// `true` when the three bytes before `at` are `%` and two hex digits.
fn after_escape(b: &[u8], at: usize) -> bool {
    at >= 3 && b[at - 3] == b'%' && is_hex(b.get(at - 2)) && is_hex(b.get(at - 1))
}

/// Where an address may start: a word
/// boundary not inside a `%XX` escape, the end of an escape that doesn't
/// open `%25XX`, or the end of a double-encoded `%25XX`.
fn email_may_start(text: &str, at: usize) -> bool {
    let b = text.as_bytes();
    let hex_follows = is_hex(b.get(at)) && is_hex(b.get(at + 1));
    let word = |c: Option<char>| c.is_some_and(is_word);
    let boundary = word(text[..at].chars().next_back()) != word(text[at..].chars().next());
    let in_escape = at >= 1 && b[at - 1] == b'%' && hex_follows;
    let opens_double = at >= 3 && &b[at - 3..at] == b"%25" && hex_follows;
    let after_double =
        at >= 5 && &b[at - 5..at - 2] == b"%25" && is_hex(b.get(at - 2)) && is_hex(b.get(at - 1));
    (boundary && !in_escape) || (after_escape(b, at) && !opens_double) || after_double
}

/// Addresses in `text`, each the leftmost body match from a permitted start.
///
/// A body holds an at sign, plain or escaped, where its local part ends, so
/// only the text that runs up to one is read.
fn email_candidates(body: &Regex, text: &str, on: &mut impl FnMut(Range<usize>)) {
    let bytes = text.as_bytes();
    // Where the last address ended: no later one starts before it.
    let mut done = 0;
    let mut search = 0;
    while let Some(found) = memchr::memchr2(b'@', b'%', &bytes[search..]) {
        let sign = search + found;
        search = sign + 1;
        let rest = &bytes[sign..];
        let is_sign = rest[0] == b'@' || rest.starts_with(b"%40") || rest.starts_with(b"%2540");
        if !is_sign || sign < done {
            continue;
        }
        // Every start whose local part ends at `sign` lies after the last
        // byte before it that `local_part_end` stops at.
        let mut at = sign;
        while at > done {
            match text[..at].chars().next_back() {
                Some(c) if is_local(c) => at -= c.len_utf8(),
                Some('%') if escaped_plus_len(&bytes[at - 1..]).is_some() => at -= 1,
                Some('\'') if inner_quote(text, at - 1) => at -= 1,
                _ => break,
            }
        }
        while let Some(c) = text[at..sign].chars().next() {
            if !(is_local(c) && email_may_start(text, at)) {
                at += c.len_utf8();
                continue;
            }
            let end = local_part_end(text, at);
            if end != sign {
                // It ends at an earlier sign, tried when that one was read,
                // or at a `%` that opens no escape.
                at = end.max(at + c.len_utf8());
                continue;
            }
            let input = Input::new(bytes).range(at..).anchored(Anchored::Yes);
            if let Some(m) = body.find(input) {
                on(m.range());
                done = m.end();
                search = search.max(done);
            }
            // A body from any later start in this local part would extend to
            // one from `at`, so none matches.
            break;
        }
    }
}

fn is_local(c: char) -> bool {
    is_word(c) || matches!(c, '.' | '+' | '-')
}

/// `\w` as the patterns read it, with ASCII answered without the tables.
fn is_word(c: char) -> bool {
    if c.is_ascii() {
        c.is_ascii_alphanumeric() || c == '_'
    } else {
        regex_syntax::is_word_character(c)
    }
}

/// Where the body's local part `[\w.+\-]+(?:%(?:25)?2[Bb][\w.+\-]*)*` can
/// run to from `start`, at its longest.
fn local_part_end(text: &str, start: usize) -> usize {
    let mut at = start;
    loop {
        at += text[at..]
            .chars()
            .take_while(|&c| is_local(c))
            .map(char::len_utf8)
            .sum::<usize>();
        match escaped_plus_len(&text.as_bytes()[at..]) {
            Some(n) => at += n,
            None if inner_quote(text, at) => at += 1,
            None => return at,
        }
    }
}

/// The length of the `%2B` or double-encoded `%252B` at the start of `rest`,
/// a `+` a local part may hold.
fn escaped_plus_len(rest: &[u8]) -> Option<usize> {
    [3, 5].into_iter().find(|&n| {
        rest.len() >= n
            && rest[0] == b'%'
            && (n == 3 || &rest[1..3] == b"25")
            && rest[n - 2] == b'2'
            && matches!(rest[n - 1], b'B' | b'b')
    })
}

/// `true` when the byte at `at` is an apostrophe between two local-part
/// characters, as in `o'brien`, never one that quotes the address.
fn inner_quote(text: &str, at: usize) -> bool {
    text.as_bytes().get(at) == Some(&b'\'')
        && text[..at].chars().next_back().is_some_and(is_local)
        && text[at + 1..].chars().next().is_some_and(is_local)
}

/// Whether `c` sets the digit groups of a number apart: a space separator or a
/// dash of any script, as the patterns' `\p{Zs}` and `\p{Pd}` read them.
fn is_group_separator(c: char) -> bool {
    c.is_whitespace() || range_of(&DASHES, c).is_some()
}

/// Whether `c` sits between the groups of a card or account number: a group
/// separator, `.` or `_`.
fn is_number_separator(c: char) -> bool {
    matches!(c, '.' | '_') || is_group_separator(c)
}

/// `candidate` without the characters `drop` accepts, when what is left is
/// all decimal digits.
fn digits(candidate: &str, drop: impl Fn(char) -> bool) -> Option<Digits> {
    let mut d = Digits {
        buf: [0; 24],
        len: 0,
    };
    for c in candidate.chars().filter(|&c| !drop(c)) {
        let digit = decimal(c)?;
        *d.buf.get_mut(d.len)? = digit;
        d.len += 1;
    }
    Some(d)
}

/// Up to 24 digit values, held without allocating. Every check here needs 19
/// at most.
struct Digits {
    buf: [u8; 24],
    len: usize,
}

impl std::ops::Deref for Digits {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Parse with no default region, then check the number is one a carrier
/// could assign. With no region the parser takes only a number with a plus,
/// so a candidate without one is refused before the parser allocates.
#[cfg(feature = "scrub-phone")]
fn phone(candidate: &str) -> bool {
    use rlibphonenumber::PHONE_NUMBER_UTIL;
    if !candidate.contains(['+', '\u{ff0b}']) {
        return false;
    }
    PHONE_NUMBER_UTIL
        .parse(candidate, None)
        .is_ok_and(|n| PHONE_NUMBER_UTIL.is_valid_number(&n))
}

fn luhn(candidate: &str) -> bool {
    let Some(d) = digits(candidate, is_number_separator) else {
        return false;
    };
    if !(13..=19).contains(&d.len()) {
        return false;
    }
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &n)| {
            let n = u32::from(n);
            if i % 2 == 1 {
                let x = n * 2;
                x / 10 + x % 10
            } else {
                n
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// An IBAN is at most 34 ASCII letters and digits once its separators go.
fn iban(candidate: &str) -> bool {
    let mut buf = [0u8; 34];
    let mut len = 0;
    for c in candidate.chars().filter(|&c| !is_number_separator(c)) {
        let Some(slot) = buf.get_mut(len).filter(|_| c.is_ascii_alphanumeric()) else {
            return false;
        };
        *slot = c.to_ascii_uppercase() as u8;
        len += 1;
    }
    std::str::from_utf8(&buf[..len]).is_ok_and(|s| s.parse::<iban::Iban>().is_ok())
}

/// The ATO's mod 89 check over 11 digits.
fn au_abn(candidate: &str) -> bool {
    let Some(d) = digits(candidate, is_group_separator) else {
        return false;
    };
    if d.len() != 11 {
        return false;
    }
    let weights: [i64; 9] = [3, 5, 7, 9, 11, 13, 15, 17, 19];
    let s: i64 = weights
        .iter()
        .zip(&d[2..])
        .map(|(w, &n)| -w * i64::from(n))
        .sum();
    let check = 11 + (s - 1).rem_euclid(89);
    check == i64::from(d[0]) * 10 + i64::from(d[1])
}

/// The ASIC check digit over 9 digits.
fn au_acn(candidate: &str) -> bool {
    let Some(d) = digits(candidate, is_group_separator) else {
        return false;
    };
    if d.len() != 9 {
        return false;
    }
    let s: i64 = d[..8]
        .iter()
        .zip(-8_i64..)
        .map(|(&n, w)| i64::from(n) * w)
        .sum();
    s.rem_euclid(10) == i64::from(d[8])
}

/// The ATO's mod 11 check over 9 digits, or 8 by any of the three weightings
/// published sources give, since the ATO publishes none.
fn au_tfn(candidate: &str) -> bool {
    const NINE: [u32; 9] = [1, 4, 3, 7, 5, 8, 6, 9, 10];
    const EIGHT: [[u32; 8]; 3] = [
        [1, 4, 3, 7, 5, 8, 6, 9],
        [4, 3, 7, 5, 8, 6, 9, 10],
        [10, 7, 8, 4, 6, 3, 5, 1],
    ];
    let Some(d) = digits(candidate, is_group_separator) else {
        return false;
    };
    let weighs = |weights: &[u32]| {
        let s: u32 = weights
            .iter()
            .zip(d.iter())
            .map(|(w, &n)| w * u32::from(n))
            .sum();
        s.is_multiple_of(11)
    };
    match d.len() {
        9 => weighs(&NINE),
        8 => EIGHT.iter().any(|weights| weighs(weights)),
        _ => false,
    }
}

/// The Medicare check digit over 10 or 11 digits.
fn au_medicare(candidate: &str) -> bool {
    let Some(d) = digits(candidate, is_group_separator) else {
        return false;
    };
    if d.len() != 10 && d.len() != 11 {
        return false;
    }
    // Digit 10 is the card's issue number and 11 the person's on it, neither 0.
    if !(2..=6).contains(&d[0]) || d[9] == 0 || d.get(10) == Some(&0) {
        return false;
    }
    let weights = [1, 3, 7, 9, 1, 3, 7, 9];
    let s: u32 = weights
        .iter()
        .zip(d.iter())
        .map(|(w, &n)| w * u32::from(n))
        .sum();
    s % 10 == u32::from(d[8])
}

#[cfg(test)]
#[path = "pii_tests.rs"]
mod tests;
