// Project:   grippo
// File:      crates/grippo/src/sub/core/fp.rs
// Purpose:   The false-positive estimate each check is labelled with
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! How often a check is wrong when it accepts, beside what it [costs](crate::sub::core::cost).
//!
//! The estimate is one number from 0 to 100: of 100 things the check accepts on
//! our reference mix, about that many aren't the thing it names. Higher is
//! worse. It belongs to the check and was fixed when it was counted, so it
//! isn't a confidence in one match, and your data will differ from ours.
//! `docs/false-positives.md` has the mixes the counts use, the four ways a
//! figure is found and the four things a check relies on.
//!
//! ```
//! use grippo::fp::{self, Basis, FpEstimate, Method};
//!
//! for (name, estimate) in fp::all() {
//!     assert_eq!(fp::of(name), Some(estimate));
//! }
//! assert!(fp::of("field.no-such-scanner").is_none());
//! let class = FpEstimate::new(100, (Method::Judged, Basis::NONE), (0, 0), "", "2026-12-06", "a class");
//! assert!(class.to_string().starts_with("fp 100 (judged, "));
//! ```

use std::collections::HashMap;
use std::fmt;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// How a figure was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Method {
    /// Counted over a corpus whose values carry a label for what they are.
    Labelled,
    /// Counted over a corpus by a person reviewing a sample of the finds.
    Reviewed,
    /// Worked out from the check's own arithmetic, such as a checksum's
    /// chance of passing a wrong number.
    Worked,
    /// Set by judgement, with the reason in the note.
    Judged,
}

impl Method {
    /// The method's name as the table and the docs write it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Labelled => "labelled",
            Self::Reviewed => "reviewed",
            Self::Worked => "worked",
            Self::Judged => "judged",
        }
    }

    /// The method named `name`, as [`Method::name`] writes it.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Labelled, Self::Reviewed, Self::Worked, Self::Judged]
            .into_iter()
            .find(|m| m.name() == name)
    }
}

/// What a check relies on to tell its thing from the rest: a set of a
/// checksum, a distinct format, a keyword before it, and the entropy of the
/// value. Empty for a check that names a character class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Basis(u8);

impl Basis {
    /// Relies on nothing: a character class.
    pub const NONE: Self = Self(0);
    /// A check digit or checksum the value must pass.
    pub const CHECKSUM: Self = Self(1);
    /// A form other text rarely takes, such as a dotted quad or a fixed prefix.
    pub const FORMAT: Self = Self(2);
    /// A word that must sit near the value, such as `card` before a number.
    pub const KEYWORD: Self = Self(4);
    /// How random the value reads.
    pub const ENTROPY: Self = Self(8);

    /// Each part with its name, in the order the table writes them.
    const PARTS: [(Self, &'static str); 4] = [
        (Self::CHECKSUM, "checksum"),
        (Self::FORMAT, "format"),
        (Self::KEYWORD, "keyword"),
        (Self::ENTROPY, "entropy"),
    ];

    /// Both sets together.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every part of `other` is in this set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether the set holds no part.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The name of each part in the set, in the order the table writes them.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        Self::PARTS
            .into_iter()
            .filter(move |(part, _)| self.contains(*part))
            .map(|(_, name)| name)
    }

    /// The set the table cell `cell` writes: part names joined by `+`, or
    /// `-` for none. `None` for a name it doesn't know.
    #[must_use]
    pub fn from_cell(cell: &str) -> Option<Self> {
        if cell == "-" {
            return Some(Self::NONE);
        }
        cell.split('+').try_fold(Self::NONE, |set, name| {
            let (part, _) = Self::PARTS.into_iter().find(|(_, n)| *n == name)?;
            Some(set.union(part))
        })
    }
}

impl std::ops::BitOr for Basis {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        self.union(other)
    }
}

/// The names joined by ` + `, as `checksum + keyword`, and nothing for none.
impl fmt::Display for Basis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, name) in self.names().enumerate() {
            if at > 0 {
                f.write_str(" + ")?;
            }
            f.write_str(name)?;
        }
        Ok(())
    }
}

/// How often one check is wrong when it accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FpEstimate {
    /// From 0 to 100: of 100 things the check accepts, how many aren't the
    /// thing it names.
    pub value: u8,
    /// How the figure was found.
    pub method: Method,
    /// What the check relies on.
    pub basis: Basis,
    /// What was counted: `wrong` of `counted`. Both 0 for a worked or judged
    /// figure, and for a reviewed one with no find.
    pub wrong: u32,
    /// What was counted, as above.
    pub counted: u32,
    /// The corpus it was counted on, as `t1+t2@9f3a2c1e`: the tiers and the
    /// first 8 hex of the manifest's sha256. Empty for a worked or judged
    /// figure.
    pub corpus: &'static str,
    /// The date of the count, as `2026-12-06`.
    pub date: &'static str,
    /// The worst confusion, or the reason for a worked or judged figure.
    pub note: &'static str,
}

impl FpEstimate {
    /// An estimate of `value` found by `method` for a check relying on
    /// `basis`, from `wrong` of `counted`, on `corpus` at `date`.
    #[must_use]
    pub const fn new(
        value: u8,
        (method, basis): (Method, Basis),
        (wrong, counted): (u32, u32),
        corpus: &'static str,
        date: &'static str,
        note: &'static str,
    ) -> Self {
        Self {
            value,
            method,
            basis,
            wrong,
            counted,
            corpus,
            date,
            note,
        }
    }

    /// Whether the estimate is over `threshold`: higher than it, so a
    /// threshold equal to the estimate keeps the check.
    ///
    /// ```
    /// use grippo::fp::{self, Basis, FpEstimate, Method};
    ///
    /// let class = FpEstimate::new(100, (Method::Judged, Basis::NONE), (0, 0), "", "2026-12-06", "");
    /// assert!(class.over_estimate(99));
    /// assert!(!class.over_estimate(fp::NO_THRESHOLD));
    /// ```
    #[must_use]
    pub const fn over_estimate(&self, threshold: u8) -> bool {
        self.value > threshold
    }
}

/// The threshold no estimate is over: every estimate is 100 or less.
pub const NO_THRESHOLD: u8 = 100;

/// The one line `explain` and the docs print: `fp 8 (worked, checksum +
/// keyword, 6 Dec 2026): mod 11, 1 wrong number in 11 passes`.
impl fmt::Display for FpEstimate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fp {} ({}", self.value, self.method.name())?;
        if !self.basis.is_empty() {
            write!(f, ", {}", self.basis)?;
        }
        if self.counted > 0 {
            write!(f, ", {} of {}", grouped(self.wrong), grouped(self.counted))?;
        }
        write!(f, ", {})", long_date(self.date))?;
        if !self.note.is_empty() {
            write!(f, ": {}", self.note)?;
        }
        Ok(())
    }
}

/// `n` with a comma between each three digits.
fn grouped(n: u32) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// The months a date is written with.
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `2026-12-06` as `6 Dec 2026`, and any other text as it is.
fn long_date(date: &str) -> String {
    let mut parts = date.splitn(3, '-');
    let (Some(year), Some(month), Some(day)) = (parts.next(), parts.next(), parts.next()) else {
        return date.to_owned();
    };
    let named = month
        .parse::<usize>()
        .ok()
        .and_then(|m| MONTHS.get(m.checked_sub(1)?));
    match (named, day.parse::<u8>()) {
        (Some(month), Ok(day)) => format!("{day} {month} {year}"),
        _ => date.to_owned(),
    }
}

/// The hash a row keeps of the definition it was counted on, the row's
/// identity key.
///
/// A definition is a field's regex, or a scrub rule's parts joined by a
/// newline. The table writes it as 16 hex digits. It names what was counted
/// and doesn't prove the figure fresh: each lane's recount test does that, by
/// counting the committed corpus again and failing on any count that moved.
#[must_use]
pub const fn definition_hash(text: &str) -> u64 {
    xxhash_rust::const_xxh3::xxh3_64(text.as_bytes())
}

/// One row of the table.
struct Row {
    name: &'static str,
    estimate: FpEstimate,
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "a test holds each row to its check's definition")
    )]
    definition: Option<u64>,
}

/// The rows in file order, and where each check's row is by kind and name.
struct Table {
    rows: Vec<Row>,
    index: HashMap<&'static str, HashMap<&'static str, usize>>,
}

/// Each lane's table, in the order `all` gives them: one writer a file.
const FILES: [&str; 3] = [
    include_str!("fp/field.tsv"),
    include_str!("fp/parser.tsv"),
    include_str!("fp/scrub.tsv"),
];

/// How many times a check's estimate has been read, so a test can show the
/// match path reads none.
static LOOKUPS: AtomicU64 = AtomicU64::new(0);

/// The tables the counting runs wrote. A cell of `-` is empty.
static TABLE: LazyLock<Table> = LazyLock::new(|| {
    let rows: Vec<Row> = FILES
        .iter()
        .flat_map(|file| file.lines().skip(1))
        .filter_map(row)
        .collect();
    let mut index: HashMap<&'static str, HashMap<&'static str, usize>> = HashMap::new();
    for (at, r) in rows.iter().enumerate() {
        if let Some((kind, name)) = r.name.split_once('.') {
            index.entry(kind).or_default().insert(name, at);
        }
    }
    Table { rows, index }
});

/// The row in `line`, `None` for a line that doesn't read: one without
/// exactly ten cells, a figure or count that isn't a number, a method or basis
/// it doesn't name, or a definition that isn't 16 hex digits.
fn row(line: &'static str) -> Option<Row> {
    let mut cells = line.split('\t');
    let name = cells.next()?;
    let value = cells.next()?.parse().ok()?;
    let method = Method::from_name(cells.next()?)?;
    let basis = Basis::from_cell(cells.next()?)?;
    let wrong = cells.next()?.parse().ok()?;
    let counted = cells.next()?.parse().ok()?;
    let mut text = || cells.next().map(|cell| if cell == "-" { "" } else { cell });
    let (corpus, date, definition, note) = (text()?, text()?, text()?, text()?);
    if cells.next().is_some() {
        return None;
    }
    let definition = match definition {
        "" => None,
        hex if hex.len() == 16 => Some(u64::from_str_radix(hex, 16).ok()?),
        _ => return None,
    };
    Some(Row {
        name,
        estimate: FpEstimate::new(value, (method, basis), (wrong, counted), corpus, date, note),
        definition,
    })
}

/// The row of `name` of the kind `kind`, counted as one lookup.
fn find(kind: &str, name: &str) -> Option<&'static Row> {
    LOOKUPS.fetch_add(1, Ordering::Relaxed);
    let table = &*TABLE;
    let at = *table.index.get(kind)?.get(name)?;
    table.rows.get(at)
}

/// The estimate of the check `name`.
///
/// A name is a kind, a dot and the check: a field scanner as `field.IPV4`, a
/// stock parser as `parser.syslog`, what `auto` picks as `auto.syslog`, or a
/// scrub rule as `scrub.credit-card`. `None` means not estimated: a pattern or a
/// rule of the caller's, or a parser built from settings.
#[must_use]
pub fn of(name: &str) -> Option<FpEstimate> {
    let (kind, name) = name.split_once('.')?;
    of_in(kind, name)
}

/// [`of`] with the kind apart, as `of_in("field", "IPV4")`, so a check's own
/// accessor builds no string.
#[must_use]
pub fn of_in(kind: &str, name: &str) -> Option<FpEstimate> {
    find(kind, name).map(|r| r.estimate)
}

/// Every check the table holds with its estimate, fields then parsers then
/// scrub rules, each in file order, for the docs.
pub fn all() -> impl Iterator<Item = (&'static str, FpEstimate)> {
    LOOKUPS.fetch_add(1, Ordering::Relaxed);
    TABLE.rows.iter().map(|r| (r.name, r.estimate))
}

/// The [`definition_hash`] the check `name` of kind `kind` was counted on.
/// `None` where the table has no row or the row has no definition.
#[cfg(test)]
#[must_use]
pub fn definition(kind: &str, name: &str) -> Option<u64> {
    find(kind, name)?.definition
}

/// How many lookups the table has served in this process.
#[cfg(test)]
#[must_use]
pub fn lookups() -> u64 {
    LOOKUPS.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests;
