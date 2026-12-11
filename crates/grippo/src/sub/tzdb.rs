// Project:   grippo
// File:      crates/grippo/src/sub/tzdb.rs
// Purpose:   The one tz database every zone name resolves through
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The tz database jiff bundles, so a zone name means the same on every host
//! for one jiff-tzdb version, whatever zoneinfo the host has.

use std::cell::RefCell;
use std::sync::LazyLock;

use jiff::tz::{TimeZone, TimeZoneDatabase};

/// Built once. jiff caches each zone it has read.
static BUNDLED: LazyLock<TimeZoneDatabase> = LazyLock::new(TimeZoneDatabase::bundled);

/// The bundled database. Empty without jiff's `tzdb-bundle-always`, which
/// `time-tz` and `expr-cel` turn on.
pub(crate) fn database() -> &'static TimeZoneDatabase {
    &BUNDLED
}

/// The zone or link named `name`, in any ASCII case.
pub(crate) fn zone(name: &str) -> Result<TimeZone, jiff::Error> {
    BUNDLED.get(name)
}

/// The zones a stream of records read last, so one that cycles through a few zone names finds
/// each by comparing bytes, where a lookup by name takes a lock and hashes. A scan beats a hash
/// at this size, and the last hit is tried first.
#[derive(Debug)]
pub(crate) struct RecentZones {
    slots: [Option<(Box<[u8]>, TimeZone)>; Self::SLOTS],
    /// The slot the last lookup found.
    last: usize,
    /// The slot a miss fills next.
    next: usize,
}

impl RecentZones {
    pub(crate) const SLOTS: usize = 16;

    pub(crate) const fn new() -> Self {
        Self {
            slots: [const { None }; Self::SLOTS],
            last: 0,
            next: 0,
        }
    }

    /// The zone kept under `key`.
    pub(crate) fn find(&mut self, key: &[u8]) -> Option<TimeZone> {
        let at = std::iter::once(self.last)
            .chain(0..Self::SLOTS)
            .find(|&i| self.slots[i].as_ref().is_some_and(|(k, _)| **k == *key))?;
        self.last = at;
        self.slots[at].as_ref().map(|(_, zone)| zone.clone())
    }

    /// Keep `zone` under `key`, in the slot that has gone longest without a miss filling it.
    pub(crate) fn keep(&mut self, key: &[u8], zone: &TimeZone) {
        let at = self.next;
        self.slots[at] = Some((key.into(), zone.clone()));
        self.last = at;
        self.next = (at + 1) % Self::SLOTS;
    }

    #[cfg(test)]
    pub(crate) fn holds(&self, key: &[u8]) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|(k, _)| **k == *key)
            .count()
    }
}

thread_local! {
    static RECENT: RefCell<RecentZones> = const { RefCell::new(RecentZones::new()) };
}

/// How closely `name` must match the database's spelling.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Spelling {
    /// As the database writes it, as Java reads zone ids.
    Exact,
    /// In any ASCII case.
    AnyCase,
}

/// [`zone`] through the thread's recent zones. A zone read under another case than the
/// database's isn't kept, so a hit is always an exact spelling.
pub(crate) fn recent_zone(name: &str, spelling: Spelling) -> Result<TimeZone, jiff::Error> {
    if let Some(zone) = RECENT.with_borrow_mut(|recent| recent.find(name.as_bytes())) {
        return Ok(zone);
    }
    let tz = BUNDLED.get(name)?;
    if tz.iana_name() == Some(name) {
        RECENT.with_borrow_mut(|recent| recent.keep(name.as_bytes(), &tz));
    } else if spelling == Spelling::Exact {
        return Err(jiff::Error::from_args(format_args!(
            "{name} isn't spelled as the tz database spells a zone"
        )));
    }
    Ok(tz)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "time-tz")]
    #[test]
    fn recent_zones_hit_by_exact_name_and_evict_past_the_slots() {
        let hits = |name: &str| RECENT.with_borrow(|r| r.holds(name.as_bytes()));
        let sydney = recent_zone("Australia/Sydney", Spelling::Exact).unwrap();
        assert_eq!(hits("Australia/Sydney"), 1);
        assert_eq!(
            recent_zone("Australia/Sydney", Spelling::Exact).unwrap(),
            sydney
        );
        assert_eq!(hits("Australia/Sydney"), 1);
        // Another case is a miss for Exact, and AnyCase reads it without keeping it.
        assert!(recent_zone("australia/sydney", Spelling::Exact).is_err());
        let lower = recent_zone("australia/sydney", Spelling::AnyCase).unwrap();
        assert_eq!(lower.iana_name(), Some("Australia/Sydney"));
        assert_eq!(hits("australia/sydney"), 0);
        // Twenty more zones push the first out, and it reads again.
        let names: Vec<String> = BUNDLED
            .available()
            .map(|n| n.as_str().to_owned())
            .filter(|n| n.starts_with("Etc/GMT"))
            .take(RecentZones::SLOTS + 4)
            .collect();
        assert_eq!(names.len(), RecentZones::SLOTS + 4);
        for name in &names {
            recent_zone(name, Spelling::Exact).unwrap();
        }
        assert_eq!(hits("Australia/Sydney"), 0);
        assert_eq!(
            recent_zone("Australia/Sydney", Spelling::Exact).unwrap(),
            sydney
        );
        assert!(recent_zone("Nowhere/Atlantis", Spelling::Exact).is_err());
    }
}
