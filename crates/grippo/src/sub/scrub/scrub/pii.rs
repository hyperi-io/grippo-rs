// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/pii.rs
// Purpose:   Personal data found and confirmed by its own check
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The PII layer.
//!
//! Each validator is a row of [`ROWS`]. It keeps a number or an address only
//! when its check passes and, for a card not grouped as cards are printed or a
//! region's national id, one of its words sits in the 30 characters before
//! it. Validators run in a fixed order, each over the text the last one wrote,
//! so a token one writes is never a candidate for the next, and where two
//! overlap the earlier wins. A region's rows run only once the build names it.
//! A [`NumberCheck`], a region's or a caller's, is a row as data.
//!
//! A number's digits are decimal digits of any script and its groups are set
//! apart by any space separator, so full-width and Arabic-Indic digits read as
//! ASCII ones.

use std::cell::LazyCell;
use std::ops::Range;
use std::sync::{Arc, LazyLock};

use regex_automata::meta::{BuildError, Regex};
use regex_automata::{Anchored, Input};

use crate::sub::core::hex::pair;
use crate::sub::strmatch::strmatch::scan::Walker;

use super::classes::{class_ranges, range_of};
use super::config::{CheckDigit, NumberCheck, RuleConfig};
use super::digits::{self, CARD_MOST, Find, Number};
use super::field::{is_ignorable, is_mark};
use super::logfp::{self, LogFp};
use super::{FIELD_RULE, ScrubError};

/// The ranges of the decimal digits, each a run of ten from a zero.
static DECIMALS: LazyLock<Vec<(u32, u32)>> = LazyLock::new(|| class_ranges(r"\d"));

/// The value of `c` when it is a decimal digit of any script.
pub(super) fn decimal(c: char) -> Option<u8> {
    if let Some(d) = c.to_digit(10) {
        return u8::try_from(d).ok();
    }
    if c.is_ascii() {
        return None;
    }
    let (lo, _) = range_of(&DECIMALS, c)?;
    u8::try_from((u32::from(c) - lo) % 10).ok()
}

/// Characters before a candidate searched for a keyword.
const PROXIMITY: usize = 30;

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

/// One PII check.
#[derive(Debug)]
pub(super) struct Row {
    pub id: String,
    /// The region whose opt-in turns the row on, `None` for one that always
    /// runs.
    pub region: Option<&'static str>,
    pub find: Find,
    anchor: Anchor,
    /// Words that anchor a candidate before it or as a key, each as whole
    /// words or their plural, and leave no [`LogFp`] member exempt anywhere
    /// in its record. A word may hold spaces.
    words: Vec<String>,
    spelling: Spelling,
}

/// How a row reads its words in a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spelling {
    /// A default row's: a key holds a word exactly, a name in text a word or
    /// its plural, and a kind or a switch is the word.
    Whole,
    /// A [`NumberCheck`]'s: a run of words, plural included, read across
    /// separators, so `tf_no` and `TFNs` hold `tfno` and `tfn`.
    Across,
}

impl Row {
    /// The row `check` describes, on with `region` or, with none, always.
    fn of(check: &NumberCheck, region: Option<&'static str>) -> Self {
        let mut digits = check.digits.clone();
        digits.sort_unstable_by(|a, b| b.cmp(a));
        digits.dedup();
        let gaps = check.gaps.iter().fold(0, |bits, at| bits | 1 << at);
        let separators = match &*check.separators {
            "" => " ".to_owned(),
            given => given.to_owned(),
        };
        let anchored = !check.words.is_empty();
        Self {
            id: check.id.clone(),
            region,
            find: Find::Number(Number {
                digits,
                gaps: Some((gaps, separators)),
                check: check.check.clone(),
            }),
            anchor: [Anchor::None, Anchor::Word][usize::from(anchored)],
            words: check.words.clone(),
            spelling: Spelling::Across,
        }
    }

    /// Whether a name whose words are `words`, lower-cased and joined by `_`
    /// as a credential name's are, holds one of this row's words.
    fn keyed_by(&self, words: &str) -> bool {
        match self.spelling {
            Spelling::Whole => {
                words.split('_').any(|w| self.words.iter().any(|x| x == w))
                    || (self.anchor == Anchor::WordOrGrouped
                        && !words.is_ascii()
                        && SCRIPT_CARD_WORDS.iter().any(|w| words.contains(w)))
            }
            Spelling::Across => {
                (0..words.len()).any(|at| spelled(words, at, &self.words, true).is_some())
            }
        }
    }
}

/// Whether `value`, without case, spaces, `_` or `-`, is one of `words`,
/// with `debit card` read as `card`.
fn is_one_of(value: &str, words: &[impl AsRef<str>]) -> bool {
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
        words.iter().any(|w| w.as_ref() == "card")
    } else {
        words.iter().any(|w| is(w.as_ref()))
    }
}

/// Every check of ours, in the order they run.
pub(super) static ROWS: LazyLock<Vec<Arc<Row>>> = LazyLock::new(|| {
    let ours = |id: &str, find, anchor, words: &[&str]| Row {
        id: id.to_owned(),
        region: None,
        find,
        anchor,
        words: words.iter().map(|&w| w.to_owned()).collect(),
        spelling: Spelling::Whole,
    };
    let card = Find::Number(Number {
        digits: (13..=CARD_MOST).rev().collect(),
        gaps: None,
        check: CheckDigit::Luhn,
    });
    let default = [
        ours("credit-card", card, Anchor::WordOrGrouped, &CARD_WORDS),
        ours("iban", Find::Iban, Anchor::None, &[]),
        ours("email", Find::Email, Anchor::None, &EMAIL_WORDS),
        #[cfg(feature = "scrub-phone")]
        ours("phone", Find::Phone, Anchor::None, &[]),
    ];
    let au = au().map(|check| Row::of(&check, Some("au")));
    default.into_iter().chain(au).map(Arc::new).collect()
});

/// Region `au`'s checks.
fn au() -> [NumberCheck; 4] {
    let check = |id: &str, digits: &[usize], gaps: &[usize], words: &str, check| NumberCheck {
        id: id.to_owned(),
        digits: digits.to_vec(),
        gaps: gaps.to_vec(),
        words: words.split(", ").map(str::to_owned).collect(),
        check,
        ..NumberCheck::default()
    };
    let abn = "abn, australian business number";
    let acn = "acn, australian company number";
    let tfn = "tfn, tfno, tax file number, tax file no";
    // The ASIC check digit.
    let asic = CheckDigit::Weighted {
        weights: vec![8, 7, 6, 5, 4, 3, 2, 1, 1],
        modulus: 10,
        remainder: 0,
    };
    let own = CheckDigit::Own;
    let medicare = own(digits::au_medicare);
    [
        check("au-abn", &[11], &[2, 5, 8], abn, own(digits::au_abn)),
        check("au-acn", &[9], &[3, 6], acn, asic),
        check("au-medicare", &[10, 11], &[4, 9, 10], "medicare", medicare),
        check("au-tfn", &[8, 9], &[3, 6], tfn, own(digits::au_tfn)),
    ]
}

/// The row of a caller's `check`, or [`ScrubError::Check`] when it can't run
/// as written.
fn own(check: &NumberCheck) -> Result<Arc<Row>, ScrubError> {
    let most = check.digits.iter().copied().max().unwrap_or(0);
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
    let letters = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphabetic());
    // Its plural and a `: ` after it fit the window too.
    let word = |w: &String| w.len() + "es: ".len() <= PROXIMITY && w.split(' ').all(letters);
    let reason = if check.id.is_empty() || !check.id.chars().all(plain) {
        "an id is letters, digits, `-` and `_`"
    } else if check.digits.is_empty() || check.digits.contains(&0) || most > CARD_MOST {
        "`digits` holds counts from 1 to 19"
    } else if !check.gaps.iter().all(|at| (1..most).contains(at)) {
        "a gap sits between two digits"
    } else if !check.separators.chars().all(|c| " \t-._".contains(c)) {
        "a separator is a blank, a tab, `-`, `.` or `_`"
    } else if !check.words.iter().all(word) {
        "a word is ASCII letters and single blanks, 26 characters at most"
    } else if check.check == CheckDigit::None && check.words.is_empty() {
        "with no check digit it needs words"
    } else if let CheckDigit::Weighted {
        weights,
        modulus,
        remainder,
    } = &check.check
        && (weights.len() != most || *modulus < 2 || remainder >= modulus)
    {
        "a weighted sum has a weight for each digit and a remainder under its modulus"
    } else {
        return Ok(Arc::new(Row::of(check, None)));
    };
    Err(ScrubError::Check(check.id.clone(), reason))
}

/// Every check there is with `config`, in the order they run: ours, each
/// replaced one in its place, then those added.
pub(super) fn table(config: &RuleConfig) -> Result<Vec<Arc<Row>>, ScrubError> {
    let mut rows = ROWS.clone();
    for check in &config.pii.add {
        let id = &check.id;
        if id == FIELD_RULE
            || rows.iter().any(|row| row.id == *id)
            || config.rules.iter().any(|rule| rule.id == *id)
        {
            return Err(ScrubError::Taken(id.clone()));
        }
        rows.push(own(check)?);
    }
    for check in &config.pii.replace {
        let held = rows.iter_mut().find(|row| row.id == check.id);
        *held.ok_or_else(|| ScrubError::Missing(check.id.clone()))? = own(check)?;
    }
    Ok(rows)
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

/// One validator: a row, and the compiled body of the email one.
#[derive(Debug)]
pub(super) struct Pii {
    email: Option<Regex>,
    row: Arc<Row>,
}

/// The email body, found from a start the scanner has already checked. A
/// domain's labels part at any dot IDNA reads as one, and its last label
/// holds a letter.
const EMAIL_BODY: &str = r"[\w.+\-]+(?:'[\w.+\-]+|(?:%(?:25)?|\\{1,2}u00)2[Bb][\w.+\-]*)*(?:@|%(?:25)?40)[\w\-]+(?:[.\x{3002}\x{ff0e}\x{ff61}][\w\-]+)*[.\x{3002}\x{ff0e}\x{ff61}][\w\-]*\p{L}[\w\-]*\b";

/// The validators of `rows`, a region's only once `regions` names it.
pub(super) fn validators<S: AsRef<str>>(
    rows: Vec<Arc<Row>>,
    regions: &[S],
) -> Result<Vec<Pii>, Box<BuildError>> {
    rows.into_iter()
        .filter(|row| {
            row.region
                .is_none_or(|region| regions.iter().any(|r| r.as_ref() == region))
        })
        .map(|row| {
            let is_email = matches!(row.find, Find::Email);
            let email = is_email.then(|| Regex::new(EMAIL_BODY).map_err(Box::new));
            Ok(Pii {
                email: email.transpose()?,
                row,
            })
        })
        .collect()
}

/// Every validator's numbers in one read, so a text is read once to learn
/// which validators have a candidate in it at all.
#[derive(Debug)]
pub(super) struct Gate {
    /// Each check but the email one, by its bit.
    finds: Vec<(u32, Arc<Row>)>,
    /// What [`Find::least`] says of each of `finds`, read for every text.
    least: Vec<(usize, usize)>,
    /// The bit of the email check, which needs an `@` or `%`.
    email: u32,
    /// The first word of each word a key counts or anchors a check by, the
    /// [`logfp::COUNT_WORDS`] first, so an ASCII key holding none of them is
    /// read no further.
    key_words: Option<Walker>,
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

impl Gate {
    /// A gate over `pii`. The email validator's own scan is its gate.
    ///
    /// # Errors
    ///
    /// [`ScrubError::TooManyPiiChecks`] past [`u32::BITS`] checks, which a
    /// check's bit can't tell apart.
    pub(super) fn new(pii: &[Pii]) -> Result<Self, ScrubError> {
        let most = u32::BITS as usize;
        if pii.len() > most {
            return Err(ScrubError::TooManyPiiChecks {
                checks: pii.len(),
                most,
            });
        }
        let bits = || {
            pii.iter()
                .zip(0_u32..)
                .map(|(v, k)| (1 << k, Arc::clone(&v.row)))
        };
        let is_email = |row: &Row| matches!(row.find, Find::Email);
        let first_words = pii
            .iter()
            .flat_map(|v| &v.row.words)
            .filter_map(|w| w.split(' ').next());
        let key_words = Walker::words(logfp::COUNT_WORDS.into_iter().chain(first_words));
        let finds: Vec<_> = bits().filter(|(_, row)| !is_email(row)).collect();
        Ok(Self {
            least: finds.iter().map(|(_, row)| row.find.least()).collect(),
            finds,
            email: bits()
                .filter(|(_, row)| is_email(row))
                .fold(0, |email, (bit, _)| email | bit),
            key_words,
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
        let words = LazyCell::new(|| super::field::joined_words(value));
        let anchors = |row: &Row| match row.spelling {
            Spelling::Whole => {
                is_one_of(value, &row.words) || (!value.is_ascii() && row.keyed_by(&words))
            }
            Spelling::Across => row.keyed_by(&words),
        };
        self.finds
            .iter()
            .filter(|(_, row)| row.anchor != Anchor::None && anchors(row))
            .fold(0, |bits, (bit, _)| bits | bit)
    }

    /// The word a kind puts above a value for each check of `bits`, from
    /// [`Self::kind_anchors`]: the check's first word.
    pub(super) fn anchor_words(&self, bits: u32) -> impl Iterator<Item = &str> {
        self.finds
            .iter()
            .filter(move |(bit, _)| bits & bit != 0)
            .filter_map(|(_, row)| row.words.first().map(String::as_str))
    }

    /// What `key`, a field's or a flag's, may do as [`Pii::keyed_by`] and
    /// [`logfp::counts`] read its words. Each part is `false` only when no
    /// word of theirs starts where one of the key's words can, an anchor's
    /// word read across the key's separators too. A key that
    /// isn't [`super::field::is_plain`], past ASCII or holding `\` or ESC, may
    /// do both.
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
        let mut may = KeyMay::default();
        ac.each_overlapping(b, |word, at| {
            if parts(key, at.start) {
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
                may.anchor = word >= logfp::COUNT_WORDS.len() && parts(key, from[at.start]);
                !may.anchor
            });
        }
        may
    }

    pub(super) fn memory_usage(&self) -> usize {
        self.key_words.as_ref().map_or(0, Walker::memory_usage)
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
            return self.may_hold(digits, text.len())
                || (self.email != 0 && held.has(TinyBytes::MAIL));
        }
        // Past ASCII there are digits this count leaves out.
        let digits = if text.is_ascii() {
            text.iter().filter(|b| b.is_ascii_digit()).count()
        } else {
            usize::MAX
        };
        self.may_hold(digits, text.len())
            || (self.email != 0 && memchr::memchr2(b'@', b'%', text).is_some())
    }

    /// `false` only when that many digits and bytes are short of what every
    /// number holds.
    fn may_hold(&self, digits: usize, bytes: usize) -> bool {
        let mut least = self.least.iter();
        least.any(|least| digits >= least.0 && bytes >= least.1)
    }

    /// Whether a number in `text` passes a check from its first byte, its words unread.
    pub(super) fn starts(&self, text: &[u8]) -> bool {
        let mut starts = false;
        let text = text.utf8_chunks().next().map_or("", |chunk| chunk.valid());
        digits::numbers(text, &self.finds, true, |_, m, _| starts |= m.start == 0);
        starts
    }

    /// The email check's bit, and one for each validator whose check a number
    /// in `text` passes, its words unread and a phone number unparsed.
    pub(super) fn candidates(&self, text: &str) -> u32 {
        let mut found = self.email;
        digits::numbers(text, &self.finds, false, |bit, _, _| found |= bit);
        found
    }
}

impl Pii {
    /// The check's rule id.
    pub(super) fn id(&self) -> &str {
        &self.row.id
    }

    pub(super) fn memory_usage(&self) -> usize {
        self.email.as_ref().map_or(0, Regex::memory_usage)
    }

    /// The candidates in `text` this validator confirms, overlapping ones merged
    /// into the span they cover, left to right.
    pub(super) fn confirmed(&self, text: &str, cx: Context<'_>, mut on: impl FnMut(Range<usize>)) {
        for m in merge_spans(self.confirmed_each(text, cx)) {
            on(m);
        }
    }

    /// Each candidate in `text` this validator confirms on its own, left to
    /// right by start. Numbers may overlap, so a caller that exempts a candidate
    /// merges the ones it keeps with [`merge_spans`].
    pub(super) fn confirmed_each(&self, text: &str, cx: Context<'_>) -> Vec<Range<usize>> {
        let row = &*self.row;
        let mut found: Vec<Range<usize>> = Vec::new();
        if let Some(body) = &self.email {
            email_candidates(body, text, &mut |m| {
                if !systemd_unit(&text[m.clone()]) {
                    found.push(m);
                }
            });
            return found;
        }
        let mut near = Near::default();
        digits::numbers(text, &[(1, row)], true, |_, m, grouped| {
            if row.anchor == Anchor::None
                || cx.keyed
                || (row.anchor == Anchor::WordOrGrouped && grouped)
                || near.anchors(row, text, m.start, cx.tokens)
            {
                found.push(m);
            }
        });
        found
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
        let worded = |near: &mut Near, at| near.anchors(&self.row, text, at, cx.tokens);
        if cx.keyed || worded(&mut rows.near, m.start) {
            return None;
        }
        let counted = cx.counted || logfp::counted_after(&text[..m.start]);
        let member = match (&self.row.find, self.row.anchor) {
            (Find::Email, _) => logfp::ssh_algo(text, m).then_some(LogFp::SshAlgo),
            (_, Anchor::WordOrGrouped) => {
                logfp::bare(text, m, counted).or_else(|| logfp::around(text, m, rows))
            }
            _ => None,
        };
        if member == Some(LogFp::DigitColumns)
            && rows
                .row(text, m)
                .is_none_or(|row| worded(&mut rows.near_row, row.start))
        {
            return None;
        }
        member
    }

    /// Whether a word that anchors this check sits anywhere in `unit`, the
    /// whole text or record a candidate came from, as a word or in a name,
    /// which leaves no [`LogFp`] member of it exempt.
    pub(super) fn sensitive_in(&self, unit: &str) -> bool {
        (0..unit.len()).any(|at| word_at(unit, at, &self.row).is_some())
    }

    /// Whether a field whose key reads as `words`, lower-cased and joined by
    /// `_` as a credential name's are, holds one of this check's words as a
    /// run of whole words or their plural, as `TFNs` and `TaxFileNumbers` do.
    pub(super) fn keyed_by(&self, words: &str) -> bool {
        self.row.keyed_by(words)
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

/// Where one of `words`, in any ASCII case, or its plural with `s` or `es`
/// ends when `text` spells it from `at` and it is no part of a longer word. A
/// blank in a word may be left out. `across` reads one over a name's
/// separators, so `tf_no` spells `tfno`.
fn spelled(text: &str, at: usize, words: &[String], across: bool) -> Option<usize> {
    let bytes = text.as_bytes();
    if !bytes[at].is_ascii_alphabetic() || !parts(text, at) {
        return None;
    }
    let spells = |word: &str| {
        let mut i = at;
        for w in word.bytes() {
            if w == b' ' {
                i += usize::from(bytes.get(i) == Some(&b' '));
                continue;
            }
            while across
                && i > at
                && let Some(c) = text[i..].chars().next()
                && is_name_char(c)
                && !c.is_alphanumeric()
            {
                i += c.len_utf8();
            }
            if !bytes.get(i)?.eq_ignore_ascii_case(&w) {
                return None;
            }
            i += 1;
        }
        ["", "s", "es"].iter().find_map(|plural| {
            let end = i + plural.len();
            let tail = bytes.get(i..end)?;
            (tail.eq_ignore_ascii_case(plural.as_bytes()) && parts(text, end)).then_some(end)
        })
    };
    words.iter().find_map(|word| spells(word))
}

/// Whether a word may start or end at `at`: anywhere but between two letters
/// with case, and there only at a capital after a small letter or before one,
/// as [`super::field::joined_words`] parts a name.
fn parts(text: &str, at: usize) -> bool {
    let mut after = text[at..].chars();
    let (Some(a), Some(b)) = (text[..at].chars().next_back(), after.next()) else {
        return true;
    };
    let cased = |c: char| c.is_lowercase() || c.is_uppercase();
    !(cased(a) && cased(b))
        || after_code(text.as_bytes(), at)
        || (b.is_uppercase() && (a.is_lowercase() || after.next().is_some_and(char::is_lowercase)))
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

/// `spans`, which come by start, with the ones that overlap merged into the span they cover.
pub(super) fn merge_spans(mut spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
    spans.dedup_by(|span, last| {
        let joins = span.start < last.end;
        if joins {
            last.end = last.end.max(span.end);
        }
        joins
    });
    spans
}

/// Card words in scripts written without spaces between words, matched
/// lower-cased anywhere in the window or a key: Chinese, Japanese, Korean and Russian.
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

/// Where a word that anchors `row` ends when one starts at `at` in `text`.
/// `cc` in `access` and `pan` in `panel` are none, and `cards`, `cc_number`
/// and `creditCardNumber` hold one. A letter of a script with no case doesn't
/// join a word.
fn word_at(text: &str, at: usize, row: &Row) -> Option<usize> {
    if text.as_bytes()[at].is_ascii() {
        let across = row.spelling == Spelling::Across;
        return spelled(text, at, &row.words, across);
    }
    if row.anchor != Anchor::WordOrGrouped || !text.is_char_boundary(at) {
        return None;
    }
    SCRIPT_CARD_WORDS.iter().find_map(|word| {
        let mut lower = text[at..].chars().flat_map(char::to_lowercase);
        (word.chars().all(|w| lower.next() == Some(w))).then_some(at + word.len())
    })
}

/// The words that anchor a row before starts that only move forward, so a text
/// is read for them once.
#[derive(Debug, Default)]
pub(super) struct Near {
    /// The last start asked about, and whether a word anchors it.
    at: usize,
    anchored: bool,
    /// Where the last word before `at` starts.
    last: Option<usize>,
    /// Where the last one that no token holds does.
    outside: Option<usize>,
}

impl Near {
    /// Whether a word that anchors `row` sits in the [`PROXIMITY`] characters
    /// before `at`, with each of `tokens` one character that holds no word, or
    /// with each read as any other text.
    fn anchors(&mut self, row: &Row, text: &str, at: usize, tokens: Tokens<'_>) -> bool {
        if at == self.at || row.words.is_empty() {
            return self.anchored;
        }
        // No window past this many bytes back starts after the last one.
        let near = at - self.at <= PROXIMITY;
        let from = if near {
            self.at
        } else {
            self.at.max(window_start(text, at, tokens))
        };
        for i in from..at {
            if word_at(text, i, row).is_some_and(|end| end <= at) {
                self.last = Some(i);
                if !tokens.holds(i) {
                    self.outside = Some(i);
                }
            }
        }
        self.at = at;
        self.anchored = self
            .outside
            .is_some_and(|word| word >= window_start(text, at, tokens))
            || self
                .last
                .is_some_and(|word| word >= window_start(text, at, Tokens::default()));
        self.anchored
    }
}

/// Where the [`PROXIMITY`] characters before `at` start. A token an earlier
/// layer wrote counts as one character, so a mask longer than its value never
/// moves a keyword out of the window.
fn window_start(text: &str, at: usize, tokens: Tokens<'_>) -> usize {
    let mut i = at;
    for _ in 0..PROXIMITY {
        let Some(c) = text[..i].chars().next_back() else {
            return 0;
        };
        i = tokens
            .ending_at(i)
            .map_or_else(|| i - c.len_utf8(), |t| t.start);
    }
    i
}

/// A character of a name in text, as a structured key's: a letter or digit,
/// `_`, `-`, `.`, a combining mark or a character that prints nothing.
pub(super) fn is_name_char(c: char) -> bool {
    c.is_alphanumeric()
        || matches!(c, '_' | '-' | '.')
        || !c.is_ascii() && (is_mark(c) || is_ignorable(c))
}

/// `true` when a `%XX` or a `\uXXXX` escape ends at `at`.
fn after_escape(b: &[u8], at: usize) -> bool {
    at >= 3 && b[at - 3] == b'%' && pair(&b[at - 2..]).is_some() || after_code(b, at)
}

/// `true` when a `\uXXXX` escape ends at `at`.
pub(super) fn after_code(b: &[u8], at: usize) -> bool {
    at >= 6
        && b.get(at - 6) == Some(&b'\\')
        && (b.get(at - 5..at))
            .is_some_and(|c| c[0] == b'u' && c[1..].iter().all(u8::is_ascii_hexdigit))
}

/// Where an address may start: a word boundary not inside an escape, the end
/// of an escape that doesn't open `%25XX`, or the end of a double-encoded
/// `%25XX`. A `\uXXXX` that ends the local part is a letter of it.
fn email_may_start(text: &str, at: usize) -> bool {
    let b = text.as_bytes();
    let hex_follows = pair(&b[at..]).is_some();
    let word = |c: Option<char>| c.is_some_and(is_word);
    let boundary = word(text[..at].chars().next_back()) != word(text[at..].chars().next());
    let in_escape = (at >= 1 && b[at - 1] == b'%' && hex_follows)
        || (after_code(b, at + 5) && text[at + 5..].starts_with(is_local));
    let opens_double = at >= 3 && &b[at - 3..at] == b"%25" && hex_follows;
    let after_double = at >= 5 && &b[at - 5..at - 2] == b"%25" && pair(&b[at - 2..]).is_some();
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
                Some('%' | '\\') if escaped_plus_len(&bytes[at - 1..]).is_some() => at -= 1,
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
                on(whole_code(text, at)..m.end());
                done = m.end();
                search = search.max(done);
            }
            // A body from any later start in this local part would extend to
            // one from `at`, so none matches.
            break;
        }
    }
}

/// `at`, or where the backslashes of the `\uXXXX` whose `u` it is start.
fn whole_code(text: &str, at: usize) -> usize {
    if after_code(text.as_bytes(), at + 5) {
        text[..at].trim_end_matches('\\').len()
    } else {
        at
    }
}

fn is_local(c: char) -> bool {
    is_word(c) || matches!(c, '.' | '+' | '-')
}

/// `\w` as the email body reads it, with ASCII answered without the tables.
fn is_word(c: char) -> bool {
    if c.is_ascii() {
        c.is_ascii_alphanumeric() || c == '_'
    } else {
        regex_syntax::is_word_character(c)
    }
}

/// Where the body's local part can run to from `start`, at its longest.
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

/// The length of the `%2B` or `\u002B` at the start of `rest`, or of either
/// encoded twice, a `+` a local part may hold.
fn escaped_plus_len(rest: &[u8]) -> Option<usize> {
    if !matches!(rest.first(), Some(b'%' | b'\\')) {
        return None;
    }
    let opens = [&b"%2"[..], b"%252", b"\\u002", b"\\\\u002"].into_iter();
    let mut opens = opens.filter(|open| rest.starts_with(open)).map(<[u8]>::len);
    opens.find_map(|n| matches!(rest.get(n), Some(b'B' | b'b')).then_some(n + 1))
}

/// `true` when the byte at `at` is an apostrophe between two local-part
/// characters, as in `o'brien`, never one that quotes the address.
fn inner_quote(text: &str, at: usize) -> bool {
    text.as_bytes().get(at) == Some(&b'\'')
        && text[..at].chars().next_back().is_some_and(is_local)
        && text[at + 1..].chars().next().is_some_and(is_local)
}

#[cfg(test)]
#[path = "pii_tests.rs"]
mod tests;
