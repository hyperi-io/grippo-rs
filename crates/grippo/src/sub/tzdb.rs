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

/// The zones a thread read last, so a record stream that cycles through a few zone names
/// finds each by comparing bytes, where jiff's own lookup takes a lock and hashes.
const RECENT_SLOTS: usize = 16;

struct Recent {
    /// Zones under the spelling the database gives them.
    slots: [Option<(Box<str>, TimeZone)>; RECENT_SLOTS],
    /// The slot the last lookup found, tried first.
    last: usize,
    /// The slot a miss fills next.
    next: usize,
}

thread_local! {
    static RECENT: RefCell<Recent> = const {
        RefCell::new(Recent {
            slots: [const { None }; RECENT_SLOTS],
            last: 0,
            next: 0,
        })
    };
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
    let hit = RECENT.with_borrow_mut(|recent| {
        let at = std::iter::once(recent.last)
            .chain(0..RECENT_SLOTS)
            .find(|&i| recent.slots[i].as_ref().is_some_and(|(n, _)| **n == *name))?;
        recent.last = at;
        recent.slots[at].as_ref().map(|(_, tz)| tz.clone())
    });
    if let Some(tz) = hit {
        return Ok(tz);
    }
    let tz = BUNDLED.get(name)?;
    if tz.iana_name() == Some(name) {
        RECENT.with_borrow_mut(|recent| {
            let at = recent.next;
            recent.slots[at] = Some((name.into(), tz.clone()));
            recent.last = at;
            recent.next = (at + 1) % RECENT_SLOTS;
        });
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
        let hits = |name: &str| {
            RECENT.with_borrow(|r| {
                r.slots
                    .iter()
                    .flatten()
                    .filter(|(n, _)| &**n == name)
                    .count()
            })
        };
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
            .take(RECENT_SLOTS + 4)
            .collect();
        assert_eq!(names.len(), RECENT_SLOTS + 4);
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
