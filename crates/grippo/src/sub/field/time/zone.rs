// Project:   grippo
// File:      crates/grippo/src/sub/field/time/zone.rs
// Purpose:   Zone text read into a zone: names, abbreviations and offsets
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Zone text read into a [`TimeZone`] from one table of names and two lookups.
//!
//! [`ZoneNames::zone`] reads a setting or a record field. [`ZoneNames::abbreviation`]
//! reads zone text inside a stamp, which names the offset in force when the stamp was
//! written. The call site picks the lookup, so `CET` never changes meaning with the
//! constructor.

use std::sync::{Arc, LazyLock};

use jiff::tz::{Offset, TimeZone, TimeZoneDatabase};
use thiserror::Error;

use crate::sub::tzdb;

use super::kernel::two;
use super::windows_zones::WINDOWS_ZONES;

/// Zone text past this many bytes is [`ZoneError::Unknown`] before any lookup.
const MAX_ZONE_TEXT: usize = 64;

/// Java's bound on an offset, 18 hours either way.
pub(super) const JAVA_OFFSET_LIMIT: i64 = 18 * 3600;

/// What an abbreviation stands for.
pub(super) enum Meaning {
    /// One offset, in minutes east of UTC.
    Fixed(i32),
    /// A name RFC 5322 section 4.3 gives a US offset, in minutes east of UTC, whatever
    /// zones elsewhere call by it.
    Us(i32),
    /// More than one zone uses the name, each at its own offset.
    Ambiguous(&'static [&'static str]),
}

use Meaning::{Ambiguous, Fixed, Us};

/// Abbreviations by their upper-case text, sorted for binary search.
pub(super) const ABBREVIATIONS: &[(&str, Meaning)] = &[
    ("ACDT", Fixed(630)),
    ("ACST", Fixed(570)),
    ("AEDT", Fixed(660)),
    ("AEST", Fixed(600)),
    ("AKDT", Fixed(-480)),
    ("AKST", Fixed(-540)),
    (
        "AST",
        Ambiguous(&["America/Halifax -04:00", "Asia/Riyadh +03:00"]),
    ),
    ("AWST", Fixed(480)),
    ("BST", Fixed(60)),
    ("CDT", Us(-300)),
    ("CEST", Fixed(120)),
    ("CET", Fixed(60)),
    ("CST", Us(-360)),
    ("EDT", Us(-240)),
    ("EEST", Fixed(180)),
    ("EET", Fixed(120)),
    ("EST", Us(-300)),
    ("HKT", Fixed(480)),
    ("HST", Fixed(-600)),
    (
        "IST",
        Ambiguous(&[
            "Asia/Kolkata +05:30",
            "Asia/Jerusalem +02:00",
            "Europe/Dublin +01:00",
        ]),
    ),
    ("JST", Fixed(540)),
    ("KST", Fixed(540)),
    ("MDT", Us(-360)),
    ("MSK", Fixed(180)),
    ("MST", Us(-420)),
    ("NZDT", Fixed(780)),
    ("NZST", Fixed(720)),
    ("PDT", Us(-420)),
    ("PKT", Fixed(300)),
    ("PST", Us(-480)),
    ("SAST", Fixed(120)),
    ("SGT", Fixed(480)),
    ("WAT", Fixed(60)),
    ("WEST", Fixed(60)),
    ("WET", Fixed(0)),
];

/// The most bytes an abbreviation in the table has, so a longer name, such as an id with a
/// region, skips the search.
pub(super) const LONGEST_ABBREVIATION: usize = 4;

/// Up to four bytes of a name as one number, first byte highest and zero padded, which sorts
/// as the names do.
#[allow(clippy::cast_lossless, reason = "u32::from isn't const")]
const fn pack(name: &[u8]) -> u32 {
    let mut key = 0_u32;
    let mut i = 0;
    while i < LONGEST_ABBREVIATION {
        key = key << 8 | if i < name.len() { name[i] as u32 } else { 0 };
        i += 1;
    }
    key
}

/// [`ABBREVIATIONS`]' names packed, for a search that compares one integer a step.
pub(super) static KEYS: [u32; ABBREVIATIONS.len()] = {
    let mut keys = [0; ABBREVIATIONS.len()];
    let mut i = 0;
    while i < keys.len() {
        keys[i] = pack(ABBREVIATIONS[i].0.as_bytes());
        i += 1;
    }
    keys
};

/// The table's row for `upper`, an upper-case name.
fn row(upper: &[u8]) -> Option<&'static (&'static str, Meaning)> {
    if upper.len() > LONGEST_ABBREVIATION {
        return None;
    }
    let at = KEYS.binary_search(&pack(upper)).ok()?;
    // Zero padding makes a name and the same name followed by NUL share a key.
    let found = &ABBREVIATIONS[at];
    (found.0.len() == upper.len()).then_some(found)
}

/// The offset a row's name stands for, or the error naming its meanings.
fn row_offset(&(name, ref meaning): &(&'static str, Meaning)) -> Result<Offset, ZoneError> {
    match *meaning {
        Fixed(minutes) | Us(minutes) => {
            Offset::from_seconds(minutes * 60).map_err(|_| ZoneError::Unknown)
        }
        Ambiguous(meanings) => Err(ZoneError::Ambiguous { name, meanings }),
    }
}

/// The offset of an abbreviation with one, for the Java dialect's own reading:
/// exact upper-case text, and none for an ambiguous name.
pub(super) fn fixed_abbreviation(name: &str) -> Option<Offset> {
    row(name.as_bytes()).and_then(|r| row_offset(r).ok())
}

/// Why zone text didn't read as a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ZoneError {
    /// The text names no zone, or is longer than 64 bytes.
    #[error("unknown time zone")]
    Unknown,
    /// [`ZoneFallback::System`] on a host with no system zone to read, or on wasm32.
    ///
    /// [`ZoneFallback::System`]: super::ZoneFallback::System
    #[error("no system time zone")]
    NoSystemZone,
    /// An abbreviation that more than one zone uses at different offsets, such as
    /// `IST`. An alias settles it.
    #[error("{name} is ambiguous: {}", .meanings.join(", "))]
    Ambiguous {
        /// The abbreviation.
        name: &'static str,
        /// The zones that use it, each with its offset.
        meanings: &'static [&'static str],
    },
}

/// One table of zone names and two lookups, chosen by where the text sits.
///
/// [`ZoneNames::zone`] reads a setting or a record field, where `CET` is the zone
/// with its daylight saving. [`ZoneNames::abbreviation`] reads zone text inside a
/// stamp, where `CET` is the fixed +01:00 that was in force when it was written.
/// Zone ids come from the tz database jiff bundles, so every host reads them the same. It
/// needs the `time-tz` feature: with only `time` it is empty and ids don't resolve.
#[derive(Debug, Clone)]
pub struct ZoneNames {
    /// The host's own database for [`ZoneNames::with_database`], else the bundle's shared table.
    database: Option<TimeZoneDatabase>,
    /// Upper-case names, sorted.
    aliases: Arc<Vec<(Box<str>, TimeZone)>>,
    /// Whether [`ZoneNames::zone`] reads Windows zone names.
    windows: bool,
}

static DEFAULT: LazyLock<ZoneNames> = LazyLock::new(|| ZoneNames {
    database: None,
    aliases: Arc::default(),
    windows: false,
});

/// The names [`ZoneNames::new`] gives, built once.
pub(super) fn default_names() -> &'static ZoneNames {
    &DEFAULT
}

impl Default for ZoneNames {
    fn default() -> Self {
        Self::new()
    }
}

impl ZoneNames {
    /// The names of the tz database jiff bundles, with no aliases.
    #[must_use]
    pub fn new() -> Self {
        DEFAULT.clone()
    }

    /// The names of `database`, for a host that wants its own zoneinfo.
    #[must_use]
    pub fn with_database(database: TimeZoneDatabase) -> Self {
        Self {
            database: Some(database),
            aliases: Arc::default(),
            windows: false,
        }
    }

    /// [`ZoneNames::zone`] also reads a Windows zone name, such as `AUS Eastern Standard
    /// Time`, ahead of a POSIX string. Each name is the tz database zone CLDR's
    /// windowsZones table gives it for territory 001, in any ASCII case. A tz database
    /// id or an alias of the same name wins.
    #[must_use]
    pub const fn with_windows_names(mut self) -> Self {
        self.windows = true;
        self
    }

    /// `name` reads as `zone` in both lookups, ahead of every built-in name and
    /// whatever its ASCII case. A second alias of the same name replaces the first.
    #[must_use]
    pub fn alias(mut self, name: &str, zone: TimeZone) -> Self {
        let key: Box<str> = name.to_ascii_uppercase().into();
        let aliases = Arc::make_mut(&mut self.aliases);
        match aliases.binary_search_by(|(known, _)| known.cmp(&key)) {
            Ok(at) => aliases[at].1 = zone,
            Err(at) => aliases.insert(at, (key, zone)),
        }
        self
    }

    /// The zone a setting or a record field names: an alias, then `Z`, `UTC`, `GMT`
    /// or `UT` or an offset (`+h`, `+hh`, `+hhmm`, `+hh:mm`, `+hhmmss` or `+hh:mm:ss`,
    /// after an optional `UTC`, `GMT` or `UT`), then a tz database id or link such
    /// as `CET`, `EST` or `US/Eastern`, then a Windows name where
    /// [`ZoneNames::with_windows_names`] asked for them, then a POSIX TZ string such as
    /// `EST5EDT,M3.2.0,M11.1.0`. It reads as `ZoneId.of` does, so `EDT`, `PST` and
    /// other abbreviations fail unless an alias names them.
    ///
    /// # Errors
    ///
    /// [`ZoneError::Unknown`] for text that names none of them.
    pub fn zone(&self, text: &[u8]) -> Result<TimeZone, ZoneError> {
        let mut buf = [0; MAX_ZONE_TEXT];
        let (name, upper) = prepare(text, &mut buf)?;
        if let Some(zone) = self.aliased(upper) {
            return Ok(zone);
        }
        if let Some(zone) = utc_or_offset(name.as_bytes()) {
            return Ok(zone);
        }
        if let Some(zone) = self.database_zone(name) {
            return Ok(zone);
        }
        if self.windows
            && let Some(zone) = windows_zone(upper).and_then(|id| self.database_zone(id))
        {
            return Ok(zone);
        }
        // `UTC+19` is out of range, and as a POSIX string it would be 19 hours west.
        let after = after_utc(name.as_bytes());
        if after.len() < name.len()
            && let Some((b'+' | b'-', offset)) = after.split_first()
            && offset.iter().all(|b| b.is_ascii_digit() || *b == b':')
        {
            return Err(ZoneError::Unknown);
        }
        TimeZone::posix(name).map_err(|_| ZoneError::Unknown)
    }

    /// The zone text inside a stamp names: an alias, then the abbreviation table as
    /// a fixed offset, then `Z`, `UTC`, `GMT`, `UT` or an offset as in
    /// [`ZoneNames::zone`], then a tz database id. `CET` is +01:00 here. Case of an
    /// abbreviation, `Z`, `UTC`, `GMT` and `UT` doesn't matter, and an id's does.
    ///
    /// # Errors
    ///
    /// [`ZoneError::Ambiguous`] for an abbreviation that zones use at different
    /// offsets, and [`ZoneError::Unknown`] for text that names none.
    pub fn abbreviation(&self, text: &[u8]) -> Result<TimeZone, ZoneError> {
        let mut buf = [0; MAX_ZONE_TEXT];
        let (name, upper) = prepare(text, &mut buf)?;
        if let Some(zone) = self.aliased(upper) {
            return Ok(zone);
        }
        if let Some(found) = row(upper) {
            return row_offset(found).map(TimeZone::fixed);
        }
        if let Some(zone) = utc_or_offset(upper) {
            return Ok(zone);
        }
        self.database_zone(name).ok_or(ZoneError::Unknown)
    }

    /// No alias and the bundled database, so [`ZoneNames::abbreviation`] reads as
    /// [`ZoneNames::new`]'s does.
    pub(super) fn is_bundled(&self) -> bool {
        self.aliases.is_empty() && self.database.is_none()
    }

    pub(super) fn has_aliases(&self) -> bool {
        !self.aliases.is_empty()
    }

    /// The zone an alias gives `text`, in any ASCII case.
    pub(super) fn alias_of(&self, text: &[u8]) -> Option<TimeZone> {
        let mut buf = [0; MAX_ZONE_TEXT];
        let (_, upper) = prepare(text, &mut buf).ok()?;
        self.aliased(upper)
    }

    fn aliased(&self, upper: &[u8]) -> Option<TimeZone> {
        self.aliases
            .binary_search_by(|(known, _)| known.as_bytes().cmp(upper))
            .ok()
            .map(|at| self.aliases[at].1.clone())
    }

    /// The database's zone or link spelled exactly `name`, as Java reads ids.
    fn database_zone(&self, name: &str) -> Option<TimeZone> {
        let zone = match &self.database {
            None => tzdb::exact(name)?,
            Some(database) => database
                .get(name)
                .ok()
                .filter(|zone| zone.iana_name() == Some(name))?,
        };
        (!zone.is_unknown()).then_some(zone)
    }
}

/// The tz database id CLDR gives the Windows zone name `upper`, in upper case.
fn windows_zone(upper: &[u8]) -> Option<&'static str> {
    WINDOWS_ZONES
        .binary_search_by(|(known, _)| known.as_bytes().cmp(upper))
        .ok()
        .map(|at| WINDOWS_ZONES[at].1)
}

/// `text` as UTF-8 within the length cap, and its upper-case copy in `buf`.
fn prepare<'t, 'b>(
    text: &'t [u8],
    buf: &'b mut [u8; MAX_ZONE_TEXT],
) -> Result<(&'t str, &'b [u8]), ZoneError> {
    if text.is_empty() || text.len() > MAX_ZONE_TEXT {
        return Err(ZoneError::Unknown);
    }
    let name = std::str::from_utf8(text).map_err(|_| ZoneError::Unknown)?;
    let upper = &mut buf[..text.len()];
    upper.copy_from_slice(text);
    upper.make_ascii_uppercase();
    Ok((name, upper))
}

/// `Z`, `UTC`, `GMT` and `UT`, or an offset after an optional one of the last
/// three.
fn utc_or_offset(name: &[u8]) -> Option<TimeZone> {
    if matches!(name, b"Z" | b"UTC" | b"GMT" | b"UT") {
        return Some(TimeZone::UTC);
    }
    whole_offset(after_utc(name)).map(TimeZone::fixed)
}

/// `name` after a leading `UTC`, `GMT` or `UT`, or all of it.
fn after_utc(name: &[u8]) -> &[u8] {
    [&b"UTC"[..], b"GMT", b"UT"]
        .iter()
        .find_map(|prefix| name.strip_prefix(*prefix))
        .unwrap_or(name)
}

/// The whole of `text` as `+h`, `+hh`, `+hhmm`, `+hh:mm`, `+hhmmss` or `+hh:mm:ss`,
/// the forms `ZoneOffset.of` reads, up to 18:00.
fn whole_offset(text: &[u8]) -> Option<Offset> {
    let (&sign, digits) = text.split_first()?;
    let negative = match sign {
        b'+' => false,
        b'-' => true,
        _ => return None,
    };
    let (hours, minutes, seconds) = match *digits {
        [h] if h.is_ascii_digit() => (i64::from(h - b'0'), 0, 0),
        [h1, h2] => (two(h1, h2)?, 0, 0),
        [h1, h2, m1, m2] | [h1, h2, b':', m1, m2] => (two(h1, h2)?, two(m1, m2)?, 0),
        [h1, h2, m1, m2, s1, s2] | [h1, h2, b':', m1, m2, b':', s1, s2] => {
            (two(h1, h2)?, two(m1, m2)?, two(s1, s2)?)
        }
        _ => return None,
    };
    checked_offset(negative, hours, minutes, seconds, JAVA_OFFSET_LIMIT)
}

/// An offset from its parts, or `None` where minutes or seconds pass 59 or the
/// whole passes `limit` seconds.
#[inline]
pub(super) fn checked_offset(
    negative: bool,
    hours: i64,
    minutes: i64,
    seconds: i64,
    limit: i64,
) -> Option<Offset> {
    if minutes > 59 || seconds > 59 {
        return None;
    }
    let whole = hours * 3600 + minutes * 60 + seconds;
    if whole > limit {
        return None;
    }
    let secs = i32::try_from(if negative { -whole } else { whole }).ok()?;
    Offset::from_seconds(secs).ok()
}

/// Whether the RFC 2822 stamp `s`, which jiff read as UTC, might end in a zone name jiff
/// didn't read: not in a digit, as a numeric offset ends, nor in ` GMT` or ` UTC`, which
/// are UTC. Other endings need three letters at the end, or a trailing space or comment to
/// look past.
#[inline]
pub(super) const fn may_end_in_zone_name(s: &[u8]) -> bool {
    match s {
        [.., last] if last.is_ascii_digit() => false,
        [.., b' ', b'G', b'M', b'T'] | [.., b' ', b'U', b'T', b'C'] => false,
        [.., b')' | b' ' | b'\t' | b'\r' | b'\n'] => true,
        [.., x, y, z] => {
            x.is_ascii_alphabetic() && y.is_ascii_alphabetic() && z.is_ascii_alphabetic()
        }
        _ => false,
    }
}

/// The zone name that closes the RFC 2822 stamp `s`, where jiff reads it as UTC
/// whatever it says: three or more letters other than `GMT`.
pub(super) fn rfc2822_zone_name(s: &str) -> Option<&str> {
    rfc2822_zone_word(s).filter(|word| word.len() >= 3 && !word.eq_ignore_ascii_case("GMT"))
}

/// The zone that closes the RFC 2822 stamp `s` where it is letters, as an alias may name it.
///
/// `s` has read, so its zone is the last word, or the word after the clock where a
/// trailing comment follows it.
pub(super) fn rfc2822_zone_word(s: &str) -> Option<&str> {
    let text = s.trim_end_matches(|c: char| c.is_ascii_whitespace());
    let word = if text.ends_with(')') {
        let clock = text.find(':')?;
        let after = text[clock..].trim_start_matches(|c: char| {
            c == ':' || c.is_ascii_digit() || c.is_ascii_whitespace()
        });
        after.split(|c: char| c.is_ascii_whitespace()).next()?
    } else {
        text.rsplit(|c: char| c.is_ascii_whitespace()).next()?
    };
    (!word.is_empty() && word.bytes().all(|b| b.is_ascii_alphabetic())).then_some(word)
}
