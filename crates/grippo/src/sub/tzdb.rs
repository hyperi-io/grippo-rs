// Project:   grippo
// File:      crates/grippo/src/sub/tzdb.rs
// Purpose:   The one tz database every zone name resolves through
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The tz database jiff bundles, so a zone name means the same on every host
//! for one jiff-tzdb version, whatever zoneinfo the host has.

#![forbid(unsafe_code)]

use std::sync::LazyLock;

use jiff::tz::{TimeZone, TimeZoneDatabase};

#[cfg(feature = "time")]
pub(crate) use table::{Spelling, exact, named_zone};

/// Built once. jiff caches each zone it has read.
static BUNDLED: LazyLock<TimeZoneDatabase> = LazyLock::new(TimeZoneDatabase::bundled);

/// The zone or link named `name`, in any ASCII case.
pub(crate) fn zone(name: &str) -> Result<TimeZone, jiff::Error> {
    BUNDLED.get(name)
}

#[cfg(feature = "time")]
mod table {
    use std::collections::HashMap;
    use std::sync::{LazyLock, OnceLock};

    use jiff::tz::TimeZone;

    use super::BUNDLED;

    /// Every id and link the bundle holds, each read from it the first time it is asked for. The
    /// keys are the bundle's and never change, so readers on every thread share the table with no
    /// lock and a name reads by one hash and one compare. The seeds are fixed because no input
    /// can add a key.
    static TABLE: LazyLock<HashMap<Box<str>, OnceLock<Option<TimeZone>>, ahash::RandomState>> =
        LazyLock::new(|| {
            let mut table = HashMap::with_hasher(ahash::RandomState::with_seeds(1, 2, 3, 4));
            for name in BUNDLED.available() {
                table.insert(Box::from(name.as_str()), OnceLock::new());
            }
            table
        });

    /// The zone or link the bundle spells exactly `name`.
    pub(crate) fn exact(name: &str) -> Option<TimeZone> {
        TABLE
            .get(name)?
            .get_or_init(|| BUNDLED.get(name).ok())
            .clone()
    }

    /// How closely `name` must match the database's spelling.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Spelling {
        /// As the database writes it, as Java reads zone ids.
        Exact,
        /// In any ASCII case.
        AnyCase,
    }

    /// The zone `name` spells, from the shared table where it is spelled as the database spells
    /// it.
    pub(crate) fn named_zone(name: &str, spelling: Spelling) -> Result<TimeZone, jiff::Error> {
        if let Some(zone) = exact(name) {
            return Ok(zone);
        }
        let zone = BUNDLED.get(name)?;
        if spelling == Spelling::Exact {
            return Err(jiff::Error::from_args(format_args!(
                "{name} isn't spelled as the tz database spells a zone"
            )));
        }
        Ok(zone)
    }

    #[cfg(all(test, feature = "time-tz"))]
    mod tests {
        use super::*;

        #[test]
        fn every_bundled_name_reads_by_its_own_spelling() {
            let mut count = 0;
            for name in BUNDLED.available() {
                let zone = named_zone(name.as_str(), Spelling::Exact)
                    .unwrap_or_else(|e| panic!("{}: {e}", name.as_str()));
                assert_eq!(zone.iana_name(), Some(name.as_str()));
                count += 1;
            }
            assert!(count > 400, "{count} names");
            assert_eq!(TABLE.len(), count);
        }

        #[test]
        fn a_name_reads_as_its_spelling_allows() {
            // The iana name each row reads as, none for an error.
            let rows = [
                (
                    "Australia/Sydney",
                    Spelling::Exact,
                    Some("Australia/Sydney"),
                ),
                (
                    "Australia/Sydney",
                    Spelling::AnyCase,
                    Some("Australia/Sydney"),
                ),
                ("australia/sydney", Spelling::Exact, None),
                (
                    "australia/sydney",
                    Spelling::AnyCase,
                    Some("Australia/Sydney"),
                ),
                ("US/Pacific", Spelling::Exact, Some("US/Pacific")),
                ("Nowhere/Atlantis", Spelling::Exact, None),
                ("Nowhere/Atlantis", Spelling::AnyCase, None),
                ("", Spelling::AnyCase, None),
            ];
            for (name, spelling, want) in rows {
                let got = named_zone(name, spelling);
                assert_eq!(
                    got.as_ref().ok().and_then(TimeZone::iana_name),
                    want,
                    "{name:?}"
                );
            }
        }

        #[test]
        fn threads_read_one_zone_through_the_table() {
            let first = exact("Europe/Berlin").unwrap();
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| assert_eq!(exact("Europe/Berlin").unwrap(), first));
                }
            });
        }
    }
}
