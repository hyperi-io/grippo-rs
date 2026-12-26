// Project:   grippo
// File:      crates/grippo/src/sub/field/time/reader_tests.rs
// Purpose:   TimeReader's zone chain, scopes and error precedence
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use super::*;

fn utc(s: &str) -> Timestamp {
    s.parse().unwrap()
}

#[cfg(feature = "time-tz")]
fn zone(name: &str) -> TimeZone {
    tzdb::zone(name).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn iso() -> TimeFormat {
    TimeFormat::Iso(IsoProfile::GROK)
}

fn java(pattern: &str) -> TimeFormat {
    TimeFormat::strptime(StrptimeDialect::Java, pattern).unwrap()
}

fn jiff_format(format: &str) -> TimeFormat {
    TimeFormat::strptime(StrptimeDialect::Jiff, format).unwrap()
}

fn make(formats: impl IntoIterator<Item = TimeFormat>, options: ReadOptions) -> TimeReader {
    TimeReader::new(formats, options).unwrap()
}

const NONE: RecordContext<'static> = RecordContext {
    zone: None,
    year: None,
    date: None,
};

/// A text zone beats the record's, the record's the batch's, the batch's the reader's and the
/// reader's the fallback's, and `from` names the one that placed the stamp. A reader and a
/// batch reader read a row the same, on the first read and the cached ones.
#[cfg(feature = "time-tz")]
#[test]
fn a_stamp_takes_the_first_zone_of_the_chain_that_names_one() {
    use ZoneFrom::{Batch, Fallback, Reader, Record, Text};

    // record zone, batch zone, reader zone, the text's zone, the instant, the zone that placed
    // it and its offset
    type Row = (
        Option<&'static str>,
        Option<&'static str>,
        Option<&'static str>,
        &'static str,
        &'static str,
        ZoneFrom,
        i32,
    );
    let rows: &[Row] = &[
        (None, None, None, "", "2026-12-09T12:00:00Z", Fallback, 0),
        (
            None,
            None,
            Some("America/New_York"),
            "",
            "2026-12-09T17:00:00Z",
            Reader,
            -18_000,
        ),
        (
            None,
            Some("Europe/Berlin"),
            Some("America/New_York"),
            "",
            "2026-12-09T11:00:00Z",
            Batch,
            3600,
        ),
        (
            Some("Asia/Tokyo"),
            Some("Europe/Berlin"),
            Some("America/New_York"),
            "",
            "2026-12-09T03:00:00Z",
            Record,
            32_400,
        ),
        (
            Some("+05:30"),
            None,
            None,
            "",
            "2026-12-09T06:30:00Z",
            Record,
            19_800,
        ),
        (
            Some("Asia/Tokyo"),
            Some("Europe/Berlin"),
            Some("America/New_York"),
            "+02:00",
            "2026-12-09T10:00:00Z",
            Text,
            7200,
        ),
        // An empty record zone is unset, as a template over a missing field renders.
        (
            Some(""),
            Some("Europe/Berlin"),
            None,
            "",
            "2026-12-09T11:00:00Z",
            Batch,
            3600,
        ),
    ];
    for &(record, batch, own, text, want, from, effective) in rows {
        let mut options = ReadOptions::default();
        if let Some(name) = own {
            options = options.with_zone(zone(name));
        }
        let mut context = BatchContext::default();
        if let Some(name) = batch {
            context = context.with_zone(zone(name));
        }
        let mut rec = RecordContext::default();
        if let Some(text) = record {
            rec = rec.with_zone(text.as_bytes());
        }
        let input = format!("2026-12-09T12:00:00{text}");
        let reader = make([iso()], options);
        let batch_reader = reader.batch(&context);
        let mut got = vec![
            batch_reader.read(input.as_bytes(), &rec),
            batch_reader.read(input.as_bytes(), &rec),
        ];
        // A reader with no batch has no batch zone to read under.
        if batch.is_none() {
            got.push(reader.read(input.as_bytes(), &rec));
        }
        for got in got {
            let got = got.unwrap_or_else(|e| panic!("{record:?} {batch:?} {own:?} {text}: {e}"));
            assert_eq!(
                (got.timestamp, got.from, got.effective.seconds()),
                (utc(want), from, effective),
                "{record:?} {batch:?} {own:?} {text}"
            );
        }
    }
}

/// A batch's zone ends with the batch, and a count is UTC whatever the chain says.
#[cfg(feature = "time-tz")]
#[test]
fn a_batch_ends_with_its_batch_and_a_count_skips_the_chain() {
    let reader = make(
        [TimeFormat::Epoch(EpochUnit::Seconds), iso()],
        ReadOptions::default(),
    );
    let tokyo = BatchContext::default().with_zone(zone("Asia/Tokyo"));
    let local = b"2026-12-09T12:00:00";
    let first = reader.batch(&tokyo);
    let second = reader.batch(&BatchContext::default());
    assert_eq!(
        first.read(local, &NONE).unwrap().timestamp,
        utc("2026-12-09T03:00:00Z")
    );
    assert_eq!(
        second.read(local, &NONE).unwrap().timestamp,
        utc("2026-12-09T12:00:00Z")
    );
    let record = RecordContext::default().with_zone(b"Asia/Tokyo");
    let count = first.read(b"1796817600", &record).unwrap();
    assert_eq!(count.timestamp, utc("2026-12-09T12:00:00Z"));
    assert_eq!(
        (count.from, count.effective),
        (ZoneFrom::Format, Offset::UTC)
    );
    let typed = first
        .read_value(&Value::Int(1_796_817_600), &record)
        .unwrap();
    assert_eq!(typed, count);
    let text = Value::Str(String::from_utf8_lossy(local));
    let text = reader.read_value(&text, &NONE).unwrap();
    assert_eq!(text.from, ZoneFrom::Fallback);
}

/// A record zone that names none is an error where the text names no zone, and ignored where
/// it does. An alias settles an ambiguous name for a record zone and an RFC 2822 stamp alike.
#[cfg(feature = "time-tz")]
#[test]
fn a_record_zone_that_names_none_fails_only_a_stamp_that_needs_it() {
    let reader = make([iso(), TimeFormat::Rfc2822], ReadOptions::default());
    let count = make(
        [TimeFormat::Epoch(EpochUnit::Seconds)],
        ReadOptions::default(),
    );
    let ist = b"Wed, 09 Dec 2026 12:00:00 IST";
    let local = b"2026-12-09T12:00:00";
    let offset = b"2026-12-09T12:00:00+02:00";
    // the record zone, the text, whether the read fails, and the reader
    let rows: &[(&[u8], &[u8], bool, &TimeReader)] = &[
        (b"Nowhere/Atlantis", local, true, &reader),
        (b"Nowhere/Atlantis", offset, false, &reader),
        (b"IST", local, true, &reader),
        (b"IST", offset, false, &reader),
        (b"Nowhere/Atlantis", b"1796817600", false, &count),
        (b"Asia/Tokyo", ist, true, &reader),
    ];
    for &(zone, input, fails, reader) in rows {
        let rec = RecordContext::default().with_zone(zone);
        let got = reader.read(input, &rec);
        let name = String::from_utf8_lossy(zone);
        if fails {
            assert!(matches!(got, Err(TimeError::Zone(_))), "{name}: {got:?}");
        } else {
            assert!(got.is_ok(), "{name}: {got:?}");
        }
    }
    let alias = ZoneNames::new().alias(
        "IST",
        TimeZone::fixed(Offset::from_seconds(19_800).unwrap()),
    );
    let settled = make(
        [iso(), TimeFormat::Rfc2822],
        ReadOptions::default().with_names(alias),
    );
    let rec = RecordContext::default().with_zone(b"IST");
    let got = settled.read(local, &rec).unwrap();
    assert_eq!(
        (got.timestamp, got.from, got.effective.seconds()),
        (utc("2026-12-09T06:30:00Z"), ZoneFrom::Record, 19_800)
    );
    let got = settled.read(ist, &NONE).unwrap();
    assert_eq!(
        (got.timestamp, got.from),
        (utc("2026-12-09T06:30:00Z"), ZoneFrom::Text)
    );
    assert!(matches!(
        reader.read(ist, &NONE),
        Err(TimeError::Zone(ZoneError::Ambiguous { .. }))
    ));
}

/// An alias wins over the offset jiff gives an obsolete US name or `GMT` in an RFC 2822 stamp,
/// and the bundled names read as `parse` does.
#[cfg(feature = "time-tz")]
#[test]
fn v4_rfc2822_alias_wins_over_an_obsolete_us_name() {
    // the alias, its zone, the stamp, its instant and the offset it reads at
    let rows: &[(&str, &str, &[u8], &str, i32)] = &[
        (
            "EST",
            "Australia/Sydney",
            b"Thu, 01 Jan 2026 00:00:00 EST",
            "2025-12-31T13:00:00Z",
            11 * 3600,
        ),
        (
            "GMT",
            "Europe/London",
            b"Wed, 01 Jul 2026 00:00:00 GMT",
            "2026-06-30T23:00:00Z",
            3600,
        ),
        (
            "ut",
            "Asia/Tokyo",
            b"Wed, 01 Jul 2026 00:00:00 UT",
            "2026-06-30T15:00:00Z",
            9 * 3600,
        ),
    ];
    let bundled = make([TimeFormat::Rfc2822], ReadOptions::default());
    for &(name, id, input, instant, offset) in rows {
        let names = ZoneNames::new().alias(name, zone(id));
        let reader = make(
            [TimeFormat::Rfc2822],
            ReadOptions::default().with_names(names),
        );
        let got = reader.read(input, &NONE).unwrap();
        assert_eq!(
            (got.timestamp, got.effective.seconds()),
            (utc(instant), offset),
            "{got:?}"
        );
        let want = parse(&TimeFormat::Rfc2822, input, &TimeDefaults::default()).unwrap();
        let got = bundled.read(input, &NONE).unwrap();
        assert_eq!(
            (got.timestamp, got.offset),
            (want.timestamp, want.offset),
            "{name}"
        );
    }
}

/// A year comes from the record, else the batch, else `now` in the zone that places the stamp.
#[cfg(feature = "time-tz")]
#[test]
fn a_stamp_with_no_year_takes_it_from_the_chain() {
    let options = ReadOptions::default().with_year_rule(YearRule::ThisYear);
    let reader = make(
        [
            jiff_format("%b %d %H:%M:%S"),
            jiff_format("%b %d %H:%M:%S %z"),
        ],
        options,
    );
    let year_of = |stamp: Stamp| TimeZone::UTC.to_datetime(stamp.timestamp).year();
    let new_year_eve = utc("2026-12-31T18:00:00Z");
    let a = reader.batch(&BatchContext::default().with_now(utc("2026-06-01T00:00:00Z")));
    let b = reader.batch(&BatchContext::default().with_now(utc("2027-06-01T00:00:00Z")));
    assert_eq!(year_of(a.read(b"Jan 01 00:30:00", &NONE).unwrap()), 2026);
    assert_eq!(year_of(b.read(b"Jan 01 00:30:00", &NONE).unwrap()), 2027);
    // A year the batch or the record gives wins over `now`.
    let year = reader.batch(
        &BatchContext::default()
            .with_year(2020)
            .with_now(new_year_eve),
    );
    assert_eq!(year_of(year.read(b"Jan 01 00:30:00", &NONE).unwrap()), 2020);
    let record = RecordContext::default().with_year(2021);
    assert_eq!(
        year_of(year.read(b"Jan 01 00:30:00", &record).unwrap()),
        2021
    );
    // At 18:00 UTC on 31 December it is already 2027 at +11:00, where the text was written.
    let eve = reader.batch(&BatchContext::default().with_now(new_year_eve));
    let stamp = eve.read(b"Jan 01 00:30:00 +1100", &NONE).unwrap();
    assert_eq!(stamp.timestamp, utc("2026-12-31T13:30:00Z"));
}

/// A time with no date takes the record's date, then the batch's. With neither the dialect
/// keeps its own answer: Java reads 1 January of the year, and strptime has no date to read.
#[test]
fn a_time_of_day_takes_the_date_of_its_record_or_batch() {
    // the format, the text, the record's date, the batch's date and the instant
    type Row<'a> = (
        TimeFormat,
        &'a [u8],
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
    );
    let date = |s: &str| s.parse::<Date>().unwrap();
    let rows: Vec<Row<'_>> = vec![
        (
            java("HH:mm:ss"),
            b"10:20:30",
            Some("2026-03-04"),
            Some("2026-05-06"),
            Some("2026-03-04T10:20:30Z"),
        ),
        (
            java("HH:mm:ss"),
            b"10:20:30",
            None,
            Some("2026-05-06"),
            Some("2026-05-06T10:20:30Z"),
        ),
        (
            java("HH:mm:ss"),
            b"10:20:30",
            None,
            None,
            Some("2026-01-01T10:20:30Z"),
        ),
        (
            jiff_format("%H:%M:%S"),
            b"10:20:30",
            Some("2026-03-04"),
            Some("2026-05-06"),
            Some("2026-03-04T10:20:30Z"),
        ),
        (
            jiff_format("%H:%M:%S"),
            b"10:20:30",
            None,
            Some("2026-05-06"),
            Some("2026-05-06T10:20:30Z"),
        ),
        (jiff_format("%H:%M:%S"), b"10:20:30", None, None, None),
        // A text with a date keeps it.
        (
            jiff_format("%G-W%V-%u %H:%M"),
            b"2020-W01-1 12:00",
            Some("2026-01-05"),
            None,
            Some("2019-12-30T12:00:00Z"),
        ),
        (
            java("MM-dd HH:mm:ss"),
            b"07-08 10:20:30",
            Some("2026-03-04"),
            None,
            Some("2026-07-08T10:20:30Z"),
        ),
    ];
    for (format, input, record, batch, want) in rows {
        let mut rec = RecordContext::default();
        if let Some(d) = record {
            rec = rec.with_date(date(d));
        }
        let mut context = BatchContext::default().with_year(2026);
        if let Some(d) = batch {
            context = context.with_date(date(d));
        }
        let reader = make([format.clone()], ReadOptions::default());
        let got = reader
            .batch(&context)
            .read(input, &rec)
            .map(|stamp| stamp.timestamp);
        assert_eq!(got.ok(), want.map(utc), "{format:?} {record:?} {batch:?}");
    }
    // The date reaches only the read it is for.
    let scoped = make([java("HH:mm:ss")], ReadOptions::default());
    let rec = RecordContext::default().with_date(date("2026-03-04"));
    scoped.read(b"10:20:30", &rec).unwrap();
    assert_eq!(scope(), Scope::DEFAULT);
}

/// The rule for a gap or fold comes from the options, and sets `resolution`.
#[cfg(feature = "time-tz")]
#[test]
fn the_options_rule_picks_the_instant_of_a_gap_or_fold() {
    use DstRule::{Compatible, Earlier, Later, Reject};

    type Row = (&'static str, Resolution, [Option<(&'static str, i32)>; 4]);
    let rows: &[Row] = &[
        (
            "2026-10-04T02:30:00",
            Resolution::Gap,
            [
                Some(("2026-10-03T16:30:00Z", 39_600)),
                Some(("2026-10-03T15:30:00Z", 36_000)),
                Some(("2026-10-03T16:30:00Z", 39_600)),
                None,
            ],
        ),
        (
            "2026-04-05T02:30:00",
            Resolution::Fold,
            [
                Some(("2026-04-04T15:30:00Z", 39_600)),
                Some(("2026-04-04T15:30:00Z", 39_600)),
                Some(("2026-04-04T16:30:00Z", 36_000)),
                None,
            ],
        ),
        (
            "2026-07-15T02:30:00",
            Resolution::Unique,
            [Some(("2026-07-14T16:30:00Z", 36_000)); 4],
        ),
    ];
    for &(local, resolution, wants) in rows {
        for (rule, want) in [Compatible, Earlier, Later, Reject].into_iter().zip(wants) {
            let options = ReadOptions::default()
                .with_zone(zone("Australia/Sydney"))
                .with_dst(rule);
            let reader = make([iso()], options);
            let got = reader.read(local.as_bytes(), &NONE);
            match want {
                Some((instant, effective)) => {
                    let stamp = got.unwrap_or_else(|e| panic!("{local} {rule:?}: {e}"));
                    assert_eq!(
                        (stamp.timestamp, stamp.effective.seconds(), stamp.resolution),
                        (utc(instant), effective, resolution),
                        "{local} {rule:?}"
                    );
                }
                None => assert!(
                    matches!(got, Err(TimeError::Dst(r)) if r == resolution),
                    "{local} {rule:?}: {got:?}"
                ),
            }
            // The rule ends with the read.
            assert_eq!(scope(), Scope::DEFAULT);
        }
    }
}

/// A context error stops `parse_any`, a reader and a Java optional section. A shape or range
/// miss passes to the next format, so `13/02/2026` fails `%m/%d` on the month and reads `%d/%m`.
#[cfg(feature = "time-tz")]
#[test]
fn a_context_error_stops_the_formats_and_a_shape_miss_passes_on() {
    let formats = [jiff_format("%m/%d/%Y"), jiff_format("%d/%m/%Y")];
    let want = utc("2026-02-13T00:00:00Z");
    let defaults = TimeDefaults::default();
    assert_eq!(
        parse_any(&formats, b"13/02/2026", &defaults)
            .unwrap()
            .timestamp,
        want
    );
    let reader = make(formats, ReadOptions::default());
    assert_eq!(reader.read(b"13/02/2026", &NONE).unwrap().timestamp, want);

    // An ambiguous or unknown zone fits the text, so the literal reading after it never runs.
    let text = b"Wed, 09 Dec 2026 12:00:00 IST";
    let literal = jiff_format("%a, %d %b %Y %H:%M:%S IST");
    assert!(parse(&literal, text, &defaults).is_ok());
    let pair = [TimeFormat::Rfc2822, literal];
    let ambiguous = |got: Result<Stamp, TimeError>| {
        matches!(got, Err(TimeError::Zone(ZoneError::Ambiguous { .. })))
    };
    assert!(ambiguous(parse_any(&pair, text, &defaults)));
    assert!(ambiguous(
        make(pair, ReadOptions::default()).read(text, &NONE)
    ));
    let unknown = b"2026-12-09 12:00 Nowhere/Atlantis";
    let literal = java("yyyy-MM-dd HH:mm 'Nowhere/Atlantis'");
    assert!(parse(&literal, unknown, &defaults).is_ok());
    let pair = [jiff_format("%Y-%m-%d %H:%M %Q"), literal];
    let got = parse_any(&pair, unknown, &defaults);
    assert!(
        matches!(got, Err(TimeError::Zone(ZoneError::Unknown))),
        "{got:?}"
    );
    // A gap the rule rejects stops a Java optional section, where the reading without the
    // section would have failed on the seconds left over.
    let sydney = ReadOptions::default()
        .with_zone(zone("Australia/Sydney"))
        .with_dst(DstRule::Reject);
    let section = make([java("yyyy-MM-dd HH:mm[:ss]")], sydney);
    let got = section.read(b"2026-10-04 02:30:00", &NONE);
    assert!(
        matches!(got, Err(TimeError::Dst(Resolution::Gap))),
        "{got:?}"
    );
    // A year the defaults lack stops the list, where the next format would have read the text.
    let no_year = [TimeFormat::Syslog, java("MMM d HH:mm:ss")];
    let got = parse_any(&no_year, b"Dec  9 12:00:00", &defaults);
    assert!(matches!(got, Err(TimeError::NoYear)), "{got:?}");
    // With no stop the last format's error comes back, and no formats is a shape error.
    let miss = [jiff_format("%m/%d/%Y"), jiff_format("%d.%m.%Y")];
    assert!(matches!(
        parse_any(&miss, b"nonsense", &defaults),
        Err(TimeError::Syntax(_))
    ));
    assert!(matches!(
        make([], ReadOptions::default()).read(b"x", &NONE),
        Err(TimeError::Shape(_))
    ));
}

/// The host fallback reads the host's zone once, and wasm32 and a host with none are an
/// error. A reader with a zone never asks.
#[test]
fn the_system_fallback_reads_the_host_zone_once() {
    let options = ReadOptions::default().with_fallback(ZoneFallback::System);
    match TimeZone::try_system() {
        Ok(system) if !cfg!(target_arch = "wasm32") => {
            let reader = make([iso()], options.clone());
            let stamp = reader.read(b"2026-12-09T12:00:00", &NONE).unwrap();
            assert_eq!(stamp.from, ZoneFrom::Fallback);
            assert_eq!(stamp.effective, system.to_offset(stamp.timestamp));
        }
        _ => assert_eq!(
            TimeReader::new([iso()], options.clone()).err(),
            Some(ZoneError::NoSystemZone)
        ),
    }
    let pinned = options.with_zone(TimeZone::UTC);
    assert!(TimeReader::new([iso()], pinned).is_ok());
}

/// A reader is `Send + Sync`, and a clone reads as the original does.
#[test]
fn a_reader_is_shared_between_threads() {
    fn shared<T: Send + Sync>() {}
    shared::<TimeReader>();
    let reader = make([iso()], ReadOptions::default());
    let copy = reader.clone();
    let text = b"2026-12-09T12:00:00Z";
    let from_thread = std::thread::spawn(move || copy.read(text, &NONE).unwrap());
    assert_eq!(
        from_thread.join().unwrap(),
        reader.read(text, &NONE).unwrap()
    );
}

/// The typed entry for the number `value` holds, alone and in a batch, against `read_value` of the
/// same reader. A value that isn't a number has no typed entry.
fn assert_typed_reads_as_value(
    reader: &TimeReader,
    in_batch: &BatchReader<'_>,
    value: &Value<'_>,
    record: &RecordContext<'_>,
    case: &str,
) {
    let n = match *value {
        Value::Int(n) => CoreNumber::Int(n),
        Value::UInt(n) => CoreNumber::UInt(n),
        Value::Float(f) => CoreNumber::Float(f),
        _ => return,
    };
    let (alone, batched) = (
        reader.read_number(n, record),
        in_batch.read_number(n, record),
    );
    let want = reader.read_value(value, record);
    assert_eq!(format!("{alone:?}"), format!("{want:?}"), "{case}");
    let want = in_batch.read_value(value, record);
    assert_eq!(
        format!("{batched:?}"),
        format!("{want:?}"),
        "{case} in a batch"
    );
}

/// A reader whose first format is a count of one unit reads a number and the digits of a count as
/// `parse_value` and `parse` read them, whatever the record and batch zone, and a value the count
/// leaves goes on to the rest of the list. The typed entries read every number as `read_value`
/// does, under every unit and under a list a count isn't first in.
#[test]
fn a_count_reader_reads_as_the_free_functions_read() {
    let defaults = TimeDefaults::default();
    let values = [
        Value::Int(0),
        Value::Int(-1),
        Value::Int(1_700_000_000),
        Value::Int(1_700_000_000_123),
        Value::Int(1_700_000_000_123_456),
        Value::Int(1_700_000_000_123_456_789),
        Value::Int(100_000_000_000_000_000),
        Value::Int(i64::MIN),
        Value::UInt(1_700_000_000),
        Value::UInt(u64::MAX),
        Value::Float(1_700_000_000.5),
        Value::Float(1_700_000_000_123.5),
        Value::Float(-1.5),
        Value::Float(-0.0),
        Value::Float(0.1 + 0.2),
        Value::Float(1_700_000_000.123_456_7),
        Value::Float(f64::NAN),
        Value::Float(1e300),
        Value::Str("1700000000".into()),
        Value::Str("1700000000123".into()),
        Value::Str("1700000000123456789".into()),
        Value::Str("1700000000.5".into()),
        Value::Str("-1".into()),
        Value::Str("2026-12-09T12:00:00Z".into()),
        Value::Bool(true),
        Value::Null,
        // Each reader reads the list in turn, so a count after every other kind.
        Value::Int(1_700_000_001),
    ];
    let record = RecordContext::default().with_zone(b"Nowhere/Atlantis");
    let batch = BatchContext::default().with_zone(TimeZone::fixed(jiff::tz::offset(9)));
    for unit in [
        EpochUnit::Seconds,
        EpochUnit::Millis,
        EpochUnit::Micros,
        EpochUnit::Nanos,
        EpochUnit::Auto,
        EpochUnit::FileTime,
        EpochUnit::DotNetTicks,
        EpochUnit::WebKit,
        EpochUnit::Cocoa,
        EpochUnit::HfsPlus,
        EpochUnit::Excel1904,
        EpochUnit::JulianDay,
        EpochUnit::ModifiedJulianDay,
        EpochUnit::OleDate,
    ] {
        let format = TimeFormat::Epoch(unit);
        let reader = make([format.clone()], ReadOptions::default());
        let in_batch = reader.batch(&batch);
        // A tick count is local time, so it takes the batch's zone and the reader says where the
        // zone came from. Only its instant is the free function's.
        let local = unit == EpochUnit::DotNetTicks;
        let show = |read: Result<Stamp, TimeError>| match read {
            Ok(stamp) if local => format!("{} {:?}", stamp.timestamp, stamp.offset),
            read => format!("{read:?}"),
        };
        let records: &[&RecordContext] = if local { &[&NONE] } else { &[&NONE, &record] };
        for value in &values {
            let want = show(parse_value(&format, value, &defaults));
            for rec in [&NONE, &record] {
                let case = format!("{unit:?} {value:?} {rec:?}");
                assert_typed_reads_as_value(&reader, &in_batch, value, rec, &case);
            }
            for &rec in records {
                assert_eq!(
                    show(reader.read_value(value, rec)),
                    want,
                    "{unit:?} {value:?}"
                );
                if !local {
                    let got = show(in_batch.read_value(value, rec));
                    assert_eq!(got, want, "{unit:?} {value:?} in a batch");
                }
            }
            if let Value::Str(text) = value {
                let want = show(parse(&format, text.as_bytes(), &defaults));
                let got = show(reader.read(text.as_bytes(), &NONE));
                assert_eq!(got, want, "{unit:?} {text}");
                if !local {
                    let got = show(in_batch.read(text.as_bytes(), &record));
                    assert_eq!(got, want, "{unit:?} {text} in a batch");
                }
            }
        }
    }
    let listed = make(
        [TimeFormat::Epoch(EpochUnit::Seconds), iso()],
        ReadOptions::default(),
    );
    let text = Value::Str("2026-12-09T12:00:00Z".into());
    let at = listed.read_value(&text, &NONE).unwrap();
    assert_eq!(at.timestamp, utc("2026-12-09T12:00:00Z"));
    // A number the count refuses falls to the next format, so the error is that format's.
    let nan = Value::Float(f64::NAN);
    let first = parse_value(&TimeFormat::Epoch(EpochUnit::Seconds), &nan, &defaults);
    let second = parse_value(&iso(), &nan, &defaults);
    assert_ne!(format!("{first:?}"), format!("{second:?}"));
    assert_eq!(
        format!("{:?}", listed.read_value(&nan, &NONE)),
        format!("{second:?}")
    );
    // A number the first format refuses as text it prints, and a list with no formats, reach the
    // same error by a typed entry as by a value.
    let iso_first = make(
        [iso(), TimeFormat::Epoch(EpochUnit::Millis)],
        ReadOptions::default(),
    );
    let no_formats: [TimeFormat; 0] = [];
    let empty = make(no_formats, ReadOptions::default());
    for reader in [&listed, &iso_first, &empty] {
        let in_batch = reader.batch(&batch);
        for value in &values {
            let case = format!("{value:?} under a list");
            assert_typed_reads_as_value(reader, &in_batch, value, &NONE, &case);
        }
    }
}
