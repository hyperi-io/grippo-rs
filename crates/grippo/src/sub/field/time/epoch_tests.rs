// Project:   grippo
// File:      crates/grippo/src/sub/field/time/epoch_tests.rs
// Purpose:   Counts from other epochs, exponent and `+` text, and the Windows zone names
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use super::windows_zones::WINDOWS_ZONES;
use super::*;
use crate::sub::field::shared_tests::corpus::{Tally, for_each_record_of};

fn utc(text: &str) -> Timestamp {
    text.parse().unwrap()
}

const DAY_NS: i128 = 86_400_000_000_000;

/// The UTC instant of `YYYY-MM-DD`, with a ` ` or `T` and a clock after it, or none where
/// it is past what a `Timestamp` holds. A year may be negative.
fn civil(text: &str) -> Option<Timestamp> {
    let text = text.replace('T', " ");
    let (date, clock) = text.split_once(' ').unwrap_or((&text, "00:00:00"));
    let (neg, date) = date.strip_prefix('-').map_or((false, date), |d| (true, d));
    let mut d = date.split('-');
    let year: i16 = d.next()?.parse().ok()?;
    let month: i8 = d.next()?.parse().ok()?;
    let day: i8 = d.next()?.parse().ok()?;
    let (clock, frac) = clock.split_once('.').unwrap_or((clock, ""));
    let mut c = clock.split(':').map(|n| n.parse::<i8>().unwrap());
    let (hour, minute, second) = (c.next()?, c.next()?, c.next()?);
    let nanos: i32 = format!("{frac:0<9}")[..9].parse().ok()?;
    let at = jiff::civil::date(if neg { -year } else { year }, month, day)
        .at(hour, minute, second, nanos);
    TimeZone::UTC.to_timestamp(at).ok()
}

fn read(unit: EpochUnit, text: &str) -> Result<Timestamp, TimeError> {
    parse(
        &TimeFormat::Epoch(unit),
        text.as_bytes(),
        &TimeDefaults::default(),
    )
    .map(|stamp| stamp.timestamp)
}

fn within(a: Timestamp, b: Timestamp, nanos: i128) -> bool {
    (a.as_nanosecond() - b.as_nanosecond()).abs() <= nanos
}

/// Each count the real tests of dfdatetime, xlrd, SQLite and jdcal pair with a date reads
/// as that date. Each source says how close its text is: dfdatetime and jdcal write the
/// whole count and date, xlrd's dates stop at milliseconds, SQLite prints a Julian day to
/// 8 places, and dfdatetime's OLE counts are doubles that hold a microsecond. HFS+ counts
/// whole seconds, so its text is cut to them. A date past what `Timestamp` holds is an
/// error. xlrd reads Excel's 1900 system, where serials below 61 are one day later than an
/// OLE date's.
#[test]
fn counts_from_other_epochs_read_as_the_corpus_writes_them() {
    let mut tally = Tally::default();
    for_each_record_of(&["epoch-pairs"], |r| {
        let line = std::str::from_utf8(r.bytes).expect("corpus lines are text");
        let f: Vec<&str> = line.split('\t').collect();
        let (unit, count, text, slack) = match (r.source, f.as_slice()) {
            ("dfdatetime-tests", [class, count, text]) => match *class {
                "WebKitTime" => (EpochUnit::WebKit, *count, *text, 0),
                "CocoaTime" => (EpochUnit::Cocoa, *count, *text, 0),
                "HFSTime" => (EpochUnit::HfsPlus, *count, *text, 0),
                "OLEAutomationDate" => (EpochUnit::OleDate, *count, *text, 1_000),
                other => panic!("{}: dfdatetime class {other}", r.at()),
            },
            ("xlrd-tests", ["1900", count, text]) => (EpochUnit::OleDate, *count, *text, 500_000),
            ("xlrd-tests", ["1904", count, text]) => (EpochUnit::Excel1904, *count, *text, 500_000),
            ("sqlite-date-tests", [text, count]) => {
                (EpochUnit::JulianDay, *count, *text, 1_000_000)
            }
            ("jdcal-tests", [text, _, mjd]) => (EpochUnit::ModifiedJulianDay, *mjd, *text, 0),
            other => panic!("{}: a line of an unknown shape: {other:?}", r.at()),
        };
        let got = read(unit, count);
        let want = match (civil(text), unit) {
            (Some(at), EpochUnit::HfsPlus) => Timestamp::from_second(at.as_second()).ok(),
            (at, _) => at,
        };
        let ok = match (&got, want) {
            (Ok(got), Some(want)) => {
                let day = i128::from(r.source == "xlrd-tests" && unit == EpochUnit::OleDate)
                    * i128::from(count.parse::<f64>().is_ok_and(|n| n < 61.0))
                    * DAY_NS;
                let got = Timestamp::from_nanosecond(got.as_nanosecond() + day).unwrap();
                within(got, want, slack)
            }
            (Err(_), None) => true,
            _ => false,
        };
        if !ok {
            tally.problem(
                "epoch",
                r,
                &format!("{unit:?} {count} read as {got:?}, not {text}"),
            );
        }
        tally.count("epoch", r, ok);
    });
    tally.finish("epoch");
}

/// The origin of each unit is the date its name says.
#[test]
fn each_epoch_starts_where_its_name_says() {
    for (unit, origin) in [
        (EpochUnit::WebKit, "1601-01-01"),
        (EpochUnit::Cocoa, "2001-01-01"),
        (EpochUnit::HfsPlus, "1904-01-01"),
        (EpochUnit::Excel1904, "1904-01-01"),
        (EpochUnit::JulianDay, "-4713-11-24 12:00:00"),
        (EpochUnit::ModifiedJulianDay, "1858-11-17"),
        (EpochUnit::OleDate, "1899-12-30"),
    ] {
        assert_eq!(read(unit, "0").unwrap(), civil(origin).unwrap(), "{unit:?}");
    }
    // The two Julian counts name the same instant 2400000.5 days apart.
    assert_eq!(
        read(EpochUnit::JulianDay, "2451544.5").unwrap(),
        read(EpochUnit::ModifiedJulianDay, "51544").unwrap()
    );
}

/// A `+`, an exponent, and the rules each unit holds its count to.
#[test]
fn an_epoch_count_reads_with_a_plus_an_exponent_and_each_units_rules() {
    let at = |text: &str| civil(text).unwrap();
    let rows: &[(EpochUnit, &str, Result<Timestamp, ()>)] = &[
        // The count of seconds is the same count in each spelling.
        (
            EpochUnit::Seconds,
            "1700000000",
            Ok(at("2023-11-14 22:13:20")),
        ),
        (
            EpochUnit::Seconds,
            "+1700000000",
            Ok(at("2023-11-14 22:13:20")),
        ),
        (
            EpochUnit::Seconds,
            "1.700000001e9",
            Ok(at("2023-11-14 22:13:21")),
        ),
        (EpochUnit::Seconds, "1.7E+9", Ok(at("2023-11-14 22:13:20"))),
        (EpochUnit::Seconds, "17e8", Ok(at("2023-11-14 22:13:20"))),
        (
            EpochUnit::Seconds,
            "170000000.0e1",
            Ok(at("2023-11-14 22:13:20")),
        ),
        (
            EpochUnit::Seconds,
            "1.5e-3",
            Ok(at("1970-01-01 00:00:00.0015")),
        ),
        (
            EpochUnit::Seconds,
            "-1.5e0",
            Ok(at("1969-12-31 23:59:58.5")),
        ),
        (EpochUnit::Seconds, "+0.5", Ok(at("1970-01-01 00:00:00.5"))),
        (EpochUnit::Millis, "1.7e12", Ok(at("2023-11-14 22:13:20"))),
        (
            EpochUnit::Millis,
            "1700000000123.5",
            Ok(at("2023-11-14 22:13:20.1235")),
        ),
        (EpochUnit::Auto, "1.7e12", Ok(at("2023-11-14 22:13:20"))),
        (EpochUnit::Nanos, "1.7e18", Ok(at("2023-11-14 22:13:20"))),
        // Below a nanosecond reads as none, as digits past the ninth do.
        (EpochUnit::Seconds, "1e-30", Ok(at("1970-01-01"))),
        (
            EpochUnit::Seconds,
            "1.0000000019",
            Ok(at("1970-01-01 00:00:01.000000001")),
        ),
        // Text that is no number, an exponent that is none and a count too long.
        (EpochUnit::Seconds, "1e", Err(())),
        (EpochUnit::Seconds, "e5", Err(())),
        (EpochUnit::Seconds, "1e+", Err(())),
        (EpochUnit::Seconds, "1e1000", Err(())),
        (EpochUnit::Seconds, "1e40", Err(())),
        (EpochUnit::Seconds, "1.5e3x", Err(())),
        (EpochUnit::Seconds, "+-5", Err(())),
        (EpochUnit::Seconds, "-+5", Err(())),
        (EpochUnit::Seconds, ".5e3", Err(())),
        (EpochUnit::Seconds, "", Err(())),
        // WebKit and HFS+ count whole units, and Excel 1904 has no negative serial.
        (
            EpochUnit::WebKit,
            "12926120791546875",
            Ok(at("2010-08-12 21:06:31.546875")),
        ),
        (
            EpochUnit::WebKit,
            "1.2926120791546875e16",
            Ok(at("2010-08-12 21:06:31.546875")),
        ),
        (
            EpochUnit::WebKit,
            "12926120791546875.0",
            Ok(at("2010-08-12 21:06:31.546875")),
        ),
        (EpochUnit::WebKit, "12926120791546875.5", Err(())),
        (
            EpochUnit::HfsPlus,
            "3458215528",
            Ok(at("2013-08-01 15:25:28")),
        ),
        (EpochUnit::HfsPlus, "-1", Ok(at("1903-12-31 23:59:59"))),
        (EpochUnit::HfsPlus, "0.5", Err(())),
        // However small the fraction, it is one.
        (EpochUnit::WebKit, "1e-19", Err(())),
        (EpochUnit::HfsPlus, "0.0000000000000000001", Err(())),
        (EpochUnit::HfsPlus, "1e-99", Err(())),
        (EpochUnit::Excel1904, "-1e-19", Err(())),
        (
            EpochUnit::Excel1904,
            "0.0000000000000115741",
            Ok(at("1904-01-01 00:00:00.000000001")),
        ),
        (EpochUnit::Excel1904, "-1", Err(())),
        (EpochUnit::Excel1904, "-0", Ok(at("1904-01-01"))),
        (EpochUnit::Excel1904, "0.5", Ok(at("1904-01-01 12:00:00"))),
        // Cocoa and the Julian days take a sign and a fraction.
        (EpochUnit::Cocoa, "-0.25", Ok(at("2000-12-31 23:59:59.75"))),
        (
            EpochUnit::Cocoa,
            "3.95011845546875e8",
            Ok(at("2013-07-08 21:30:45.546875")),
        ),
        (EpochUnit::JulianDay, "2.4515445e6", Ok(at("2000-01-01"))),
        (EpochUnit::JulianDay, "-1", Ok(at("-4713-11-23 12:00:00"))),
        (EpochUnit::JulianDay, "1e9", Err(())),
        (EpochUnit::ModifiedJulianDay, "-1", Ok(at("1858-11-16"))),
        // An OLE date's fraction is the time of day whatever the sign, and Excel's own
        // serials below 61 are a day past it.
        (EpochUnit::OleDate, "-1.25", Ok(at("1899-12-29 06:00:00"))),
        (EpochUnit::OleDate, "-0.25", Ok(at("1899-12-30 06:00:00"))),
        (EpochUnit::OleDate, "-12.5", Ok(at("1899-12-18 12:00:00"))),
        (
            EpochUnit::OleDate,
            "4.3044480556E4",
            Ok(at("2017-11-05 11:32:00.0384")),
        ),
        (EpochUnit::OleDate, "1e12", Err(())),
    ];
    for (unit, text, want) in rows {
        let got = read(*unit, text);
        match want {
            Ok(want) => assert_eq!(got.as_ref().ok(), Some(want), "{unit:?} {text:?}: {got:?}"),
            Err(()) => assert!(got.is_err(), "{unit:?} {text:?} read as {got:?}"),
        }
    }
}

/// A count a record holds as a number reads as its digits do.
#[test]
fn a_typed_count_reads_as_its_digits_do() {
    let defaults = TimeDefaults::default();
    let read = |unit, value: &Value<'_>| {
        parse_value(&TimeFormat::Epoch(unit), value, &defaults).map(|s| s.timestamp)
    };
    let at = |text: &str| civil(text).unwrap();
    assert_eq!(
        read(EpochUnit::HfsPlus, &Value::UInt(3_458_215_528)).unwrap(),
        at("2013-08-01 15:25:28")
    );
    assert_eq!(
        read(EpochUnit::Cocoa, &Value::Int(-1)).unwrap(),
        at("2000-12-31 23:59:59")
    );
    assert_eq!(
        read(EpochUnit::OleDate, &Value::Float(43_044.480_556)).unwrap(),
        at("2017-11-05 11:32:00.0384")
    );
    assert_eq!(
        read(EpochUnit::OleDate, &Value::Float(-1.25)).unwrap(),
        at("1899-12-29 06:00:00")
    );
    assert!(read(EpochUnit::Excel1904, &Value::Int(-1)).is_err());
    assert!(read(EpochUnit::WebKit, &Value::Float(1.5)).is_err());
}

/// Each Windows zone name CLDR gives for territory 001 reads as the zone it gives, in any
/// ASCII case, and only where the pack is on.
#[cfg(feature = "time-tz")]
#[test]
fn windows_names_read_as_the_zone_cldr_gives() {
    let on = ZoneNames::new().with_windows_names();
    let off = ZoneNames::new();
    let mut tally = Tally::default();
    let rows = for_each_record_of(&["windows-zones"], |r| {
        let line = std::str::from_utf8(r.bytes).expect("corpus lines are text");
        let (name, id) = line.split_once('\t').expect("a name and an id");
        let want = tzdb::zone(id).unwrap_or_else(|e| panic!("{}: {id}: {e}", r.at()));
        let read = |names: &ZoneNames, text: &str| names.zone(text.as_bytes());
        let mut ok = true;
        for text in [
            name.to_owned(),
            name.to_ascii_lowercase(),
            name.to_ascii_uppercase(),
        ] {
            let got = read(&on, &text);
            // A name of the form `UTC-11` is a numeric offset first, and reads as the same one.
            let same = got.as_ref().is_ok_and(|zone| {
                zone.iana_name() == Some(id) || {
                    let spring = utc("2026-01-15T00:00:00Z");
                    let autumn = utc("2026-07-15T00:00:00Z");
                    zone.to_offset(spring) == want.to_offset(spring)
                        && zone.to_offset(autumn) == want.to_offset(autumn)
                }
            });
            if !same {
                tally.problem("windows", r, &format!("{text:?} read as {got:?}"));
                ok = false;
            }
            if text == name && read(&off, &text).is_ok() != name.starts_with("UTC") {
                tally.problem("windows", r, &format!("{text:?} with the pack off"));
                ok = false;
            }
        }
        tally.count("windows", r, ok);
    });
    assert_eq!(
        rows,
        WINDOWS_ZONES.len(),
        "the table is not the corpus rows"
    );
    tally.finish("windows");
}

#[cfg(feature = "time-tz")]
#[test]
fn windows_names_yield_to_the_names_that_come_first() {
    let names = ZoneNames::new().with_windows_names();
    let sydney = |names: &ZoneNames, text: &str| {
        names
            .zone(text.as_bytes())
            .map(|z| z.iana_name().map(str::to_owned))
    };
    assert_eq!(
        sydney(&names, "AUS Eastern Standard Time")
            .unwrap()
            .as_deref(),
        Some("Australia/Sydney")
    );
    // An alias outranks the pack, and a tz database id and a numeric offset outrank it.
    let aliased = names.clone().alias(
        "aus eastern standard time",
        TimeZone::fixed(Offset::from_seconds(3600).unwrap()),
    );
    assert_eq!(
        aliased
            .zone(b"AUS Eastern Standard Time")
            .unwrap()
            .iana_name(),
        None
    );
    assert_eq!(
        sydney(&names, "Asia/Tokyo").unwrap().as_deref(),
        Some("Asia/Tokyo")
    );
    // Text in a stamp isn't a setting, and a name CLDR lacks is unknown.
    assert!(names.abbreviation(b"AUS Eastern Standard Time").is_err());
    assert!(matches!(
        names.zone(b"Atlantis Standard Time"),
        Err(ZoneError::Unknown)
    ));
    // A pack set on one value doesn't change the shared default.
    assert!(ZoneNames::new().zone(b"AUS Eastern Standard Time").is_err());
}
