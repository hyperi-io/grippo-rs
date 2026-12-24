// Project:   grippo
// File:      crates/grippo/src/sub/core/score.rs
// Purpose:   The score out of 10 of the job each primitive does
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Whether a primitive earns its place in grippo, as three marks from 0 to 10.
//!
//! - `common`: how many public projects that match text do the job.
//! - `faster`: grippo's instructions against the fastest of what people use today.
//! - `small`: the lines the job adds.
//!
//! A score belongs to a job, such as reading an IP address, and the fields and
//! functions that do the job share it. `docs/data/scores.tsv` holds the count,
//! the bench rows and the lines behind each mark, and the bands that turn one
//! into the other.
//!
//! ```
//! use grippo::score;
//!
//! for job in score::all() {
//!     println!("{}: {}", job.name, job.score);
//!     assert!(job.readers.iter().all(|name| score::of(name) == Some(job.score)));
//! }
//! assert_eq!(score::of("field.NO_SUCH_FIELD"), None);
//! ```

use std::fmt;
use std::sync::LazyLock;

/// The least each mark may be. The one for `common` is higher, so a fast part
/// few people need doesn't get in on speed and size. Its own overall means
/// nothing, as [`PASS`] is the least for that.
pub const FLOOR: Score = Score::new(Some(4), Some(3), Some(1));

/// The least [`Score::overall`] may be.
pub const PASS: u8 = 5;

/// Three marks from 0 to 10, `None` for one nobody has counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Score {
    /// How many public projects that match text do the job.
    pub common: Option<u8>,
    /// How much less work it is than the fastest of what people use today.
    pub faster: Option<u8>,
    /// How few lines the job adds.
    pub small: Option<u8>,
}

impl Score {
    /// A score of these marks.
    ///
    /// ```
    /// use grippo::score::Score;
    ///
    /// let score = Score::new(Some(9), Some(7), None);
    /// assert_eq!((score.overall(), score.passes()), (Some(8), None));
    /// assert_eq!(score.to_string(), "common 9, faster 7, small not counted, overall 8");
    /// ```
    #[must_use]
    pub const fn new(common: Option<u8>, faster: Option<u8>, small: Option<u8>) -> Self {
        Self {
            common,
            faster,
            small,
        }
    }

    /// The average of the marks that were counted, to the nearest whole mark
    /// and a half upward. `None` where none was.
    #[must_use]
    pub fn overall(self) -> Option<u8> {
        let (mut sum, mut marks) = (0_u16, 0_u16);
        for mark in self.marks().into_iter().flatten() {
            (sum, marks) = (sum + u16::from(mark), marks + 1);
        }
        u8::try_from((2 * sum + marks).checked_div(2 * marks)?).ok()
    }

    /// Whether each mark is at least [`FLOOR`]'s and the overall at least
    /// [`PASS`]. `None` where a mark that isn't counted leaves it open.
    #[must_use]
    pub fn passes(self) -> Option<bool> {
        let pairs = || self.marks().into_iter().zip(FLOOR.marks());
        if pairs().any(|(mark, floor)| mark.is_some() && mark < floor) {
            return Some(false);
        }
        let counted = pairs().all(|(mark, _)| mark.is_some());
        counted.then(|| self.overall() >= Some(PASS))
    }

    const fn marks(self) -> [Option<u8>; 3] {
        [self.common, self.faster, self.small]
    }
}

impl fmt::Display for Score {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = ["common", "faster", "small", "overall"];
        let [common, faster, small] = self.marks();
        let marks = [common, faster, small, self.overall()];
        for (at, (name, mark)) in names.into_iter().zip(marks).enumerate() {
            f.write_str(if at == 0 { "" } else { ", " })?;
            match mark {
                Some(mark) => write!(f, "{name} {mark}")?,
                None => write!(f, "{name} not counted")?,
            }
        }
        Ok(())
    }
}

/// One job, with what does it in this build.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Job {
    /// What the job is, such as `IP address`.
    pub name: &'static str,
    /// The fields and functions that do it, each a module and a name as
    /// `field.IPV4` or `text.expand_vars`.
    pub readers: Vec<&'static str>,
    /// Its marks.
    pub score: Score,
}

/// The table `scripts/scores.py` writes from the evidence.
static JOBS: LazyLock<Vec<Job>> = LazyLock::new(|| {
    let rows = include_str!("score/marks.tsv").lines().skip(1);
    rows.filter_map(job).collect()
});

/// The job a row of the table holds, `None` where this build has no part of it.
fn job(row: &'static str) -> Option<Job> {
    let mut cells = row.split('\t');
    let (name, readers) = (cells.next()?, cells.next()?);
    let readers: Vec<_> = readers.split(' ').filter(|name| built(name)).collect();
    // A cell of `-` is a mark nobody has counted.
    let mut mark = || cells.next()?.parse().ok();
    let score = Score::new(mark(), mark(), mark());
    (!readers.is_empty()).then_some(Job {
        name,
        readers,
        score,
    })
}

/// Whether this build has the reader `name`.
fn built(name: &str) -> bool {
    let module = name.split('.').next().unwrap_or_default();
    let on = [
        ("text", true),
        ("field", cfg!(feature = "field")),
        ("ip", cfg!(feature = "field")),
        ("time", cfg!(feature = "time")),
        ("convert", cfg!(feature = "convert")),
        (
            "number",
            cfg!(any(feature = "parse", feature = "record", feature = "time")),
        ),
        ("uri", cfg!(feature = "uri")),
        ("domain", cfg!(feature = "domain")),
        ("html", cfg!(feature = "html")),
        ("windows", cfg!(feature = "windows")),
        ("ua", cfg!(feature = "ua")),
        ("strmatch", cfg!(feature = "strmatch")),
        ("format", cfg!(feature = "format-kv")),
    ];
    on.contains(&(module, true)) && (name != "uri.whatwg" || cfg!(feature = "uri-whatwg"))
}

/// Every job this build does, with its score.
pub fn all() -> impl Iterator<Item = &'static Job> {
    JOBS.iter()
}

/// The score of the job the reader `name` does, a module and a name as
/// `field.IPV4`. `None` for a name grippo has no reader of in this build.
#[must_use]
pub fn of(name: &str) -> Option<Score> {
    let (module, name) = name.split_once('.')?;
    of_in(module, name)
}

/// [`of`] with the module apart, so a field's own call builds no string.
pub(crate) fn of_in(module: &str, name: &str) -> Option<Score> {
    let named = |reader: &&str| reader.split_once('.') == Some((module, name));
    let job = all().find(|job| job.readers.iter().any(named))?;
    Some(job.score)
}

#[cfg(test)]
mod tests;
