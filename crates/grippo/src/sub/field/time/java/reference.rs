// Project:   grippo
// File:      crates/grippo/src/sub/field/time/java/reference.rs
// Purpose:   The expand-and-try Java pattern reader the one-pass reader is tested against
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Every reading of a pattern's optional sections, lowered to jiff strtime runs
//! and tried fullest first. It holds the one-pass reader to the same answers.

use jiff::Timestamp;
use jiff::fmt::strtime::{self, BrokenDownTime, Meridiem};
use jiff::tz::{Offset, TimeZone};
use proptest::prelude::{ProptestConfig, Strategy, TestCaseError, prop, prop_oneof, proptest};

use super::{
    Clock, JavaPattern, MAX_READINGS, Node, Tok, Year, ZoneRead, ZoneText, Zulu, civil, noon_side,
    number, text_zone, tree, year_digits,
};
use crate::sub::field::time::{
    FormatError, RangeError, Stamp, TextZone, TimeDefaults, TimeError, TimeFormat, num,
    parse as read_as, place, resolve_named, run,
};
use crate::sub::tzdb::Spelling;

/// One way through the pattern's optional sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::sub::field::time) struct Reading {
    pieces: Vec<Piece>,
    year: Year,
    clock: Clock,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    /// Directives and literals for jiff's strtime reader.
    Strtime(String),
    Zone(ZoneText),
    Skip {
        min: usize,
        max: usize,
    },
    Nanos,
    /// `N`: nanoseconds since midnight.
    DayNanos,
    /// `k`: 1 to 24, which jiff has no directive for.
    ClockHour,
    /// `G`: `AD` or `BC`.
    Era,
    /// `yy`: base 2000, where jiff's `%y` reads 69 to 99 as 19xx.
    Year2,
    /// `y` or `u` other than `yy`, read as the one-pass reader reads it, so `yyyy` knows how many
    /// digits it had.
    Year,
    /// `H` beside an `a`, kept as read so a meridiem that disagrees is refused.
    HourOfDay,
}

/// The distinct readings of `pattern`, fullest first.
pub(in crate::sub::field::time) fn build(pattern: &str) -> Result<Vec<Reading>, FormatError> {
    let refuse = |part: String| FormatError::Pattern {
        pattern: pattern.to_owned(),
        part,
    };
    let nodes = tree(pattern).map_err(|part| refuse(part.to_owned()))?;
    let sequences = expand(&nodes, vec![Vec::new()])
        .ok_or_else(|| refuse(format!("more than {MAX_READINGS} optional readings")))?;
    let mut readings: Vec<Reading> = Vec::with_capacity(sequences.len());
    for sequence in &sequences {
        let reading = lower(sequence).map_err(refuse)?;
        if !readings.contains(&reading) {
            readings.push(reading);
        }
    }
    Ok(readings)
}

/// The first reading that takes the whole of `input`.
pub(in crate::sub::field::time) fn parse(
    readings: &[Reading],
    input: &[u8],
    d: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    let mut last = TimeError::Shape("a timestamp in the Java pattern");
    for reading in readings {
        match reading.parse(input, d) {
            Ok(ts) => return Ok(ts),
            Err(e) => last = e,
        }
    }
    Err(last)
}

impl Reading {
    fn parse(&self, input: &[u8], d: &TimeDefaults) -> Result<Stamp, TimeError> {
        let mut tm = BrokenDownTime::default();
        let mut zone = None;
        let mut bc = false;
        let mut digits = 0;
        let mut hour_of_day = None;
        let mut nano_time = None;
        if let [Piece::Strtime(fmt)] = self.pieces.as_slice() {
            tm = strtime::parse(fmt, input).map_err(TimeError::read)?;
        } else {
            let mut rest = input;
            for piece in &self.pieces {
                let used = match piece {
                    Piece::Strtime(fmt) => {
                        let (part, used) =
                            BrokenDownTime::parse_prefix(fmt, rest).map_err(TimeError::read)?;
                        merge(&mut tm, &part).map_err(TimeError::read)?;
                        // The last hour read stands, as in the one-pass reader.
                        if part.hour().is_some() {
                            hour_of_day = None;
                        }
                        used
                    }
                    Piece::Zone(kind) => {
                        let (z, used) = text_zone(rest, *kind)
                            .ok_or(TimeError::Shape("a zone the Java pattern reads"))?;
                        zone = Some(z);
                        used
                    }
                    Piece::Skip { min, max } => {
                        let n = run(rest, 0).min(*max);
                        if n < *min {
                            return Err(TimeError::Shape("a timestamp in the Java pattern"));
                        }
                        n
                    }
                    Piece::Era => {
                        bc = match rest.get(..2) {
                            Some(b"AD") => false,
                            Some(b"BC") => true,
                            _ => return Err(TimeError::Shape("a timestamp in the Java pattern")),
                        };
                        2
                    }
                    Piece::ClockHour => {
                        let (n, used) = number(rest, 2).map_err(TimeError::from)?;
                        if !(1..=24).contains(&n) {
                            return Err(TimeError::Shape("a timestamp in the Java pattern"));
                        }
                        let hour = i8::try_from(n % 24).map_err(|_| TimeError::Shape("an hour"))?;
                        tm.set_hour(Some(hour)).map_err(TimeError::read)?;
                        hour_of_day = Some(hour);
                        used
                    }
                    Piece::HourOfDay => {
                        let (n, used) = number(rest, 2).map_err(TimeError::from)?;
                        let hour = i8::try_from(n)
                            .ok()
                            .filter(|hour| (0..24).contains(hour))
                            .ok_or(TimeError::Range(RangeError::Hour))?;
                        tm.set_hour(Some(hour)).map_err(TimeError::read)?;
                        hour_of_day = Some(hour);
                        used
                    }
                    Piece::Year => {
                        let sign = usize::from(matches!(rest.first(), Some(b'+' | b'-')));
                        let (n, used) = number(&rest[sign..], 4).map_err(TimeError::from)?;
                        let year = i16::try_from(n).map_err(|_| TimeError::Shape("a year"))?;
                        let year = if rest.first() == Some(&b'-') {
                            -year
                        } else {
                            year
                        };
                        tm.set_year(Some(year)).map_err(TimeError::read)?;
                        digits = year_digits(&rest[sign..sign + used]);
                        sign + used
                    }
                    Piece::Year2 => {
                        let (n, used) = number(rest, 2).map_err(TimeError::from)?;
                        let year =
                            i16::try_from(n + 2000).map_err(|_| TimeError::Shape("a year"))?;
                        tm.set_year(Some(year)).map_err(TimeError::read)?;
                        used
                    }
                    Piece::DayNanos => {
                        let n = run(rest, 0).min(18);
                        if n == 0 {
                            return Err(TimeError::Shape("a timestamp in the Java pattern"));
                        }
                        let of_day = jiff::SignedDuration::from_nanos(num(&rest[..n]));
                        let time = jiff::civil::Time::midnight()
                            .checked_add(of_day)
                            .map_err(|_| TimeError::Range(RangeError::Hour))?;
                        if nano_time.replace(time).is_some_and(|held| held != time) {
                            return Err(TimeError::Shape("a timestamp in the Java pattern"));
                        }
                        n
                    }
                    Piece::Nanos => {
                        let n = run(rest, 0).min(9);
                        if n == 0 {
                            return Err(TimeError::Shape("a timestamp in the Java pattern"));
                        }
                        let ns = i32::try_from(num(&rest[..n]))
                            .map_err(|_| TimeError::Shape("a timestamp in the Java pattern"))?;
                        tm.set_subsec_nanosecond(Some(ns))
                            .map_err(TimeError::read)?;
                        n
                    }
                };
                rest = &rest[used..];
            }
            if !rest.is_empty() {
                return Err(TimeError::Shape("a timestamp in the Java pattern"));
            }
            if bc {
                tm.set_year(tm.year().map(|year| 1 - year))
                    .map_err(TimeError::read)?;
            }
        }
        if let Some(time) = nano_time {
            take_day_nanos(&mut tm, time, hour_of_day)?;
            hour_of_day = Some(time.hour());
        }
        if let (Some(hour), Some(m)) = (hour_of_day, tm.meridiem())
            && (hour >= 12) != (m == Meridiem::PM)
        {
            return Err(TimeError::Range(RangeError::Impossible));
        }
        let named;
        let zone = match zone {
            None => None,
            Some(ZoneRead::Fixed(off)) => Some(TextZone::Fixed(off)),
            Some(ZoneRead::Named(name)) => {
                named = resolve_named(name, Spelling::Exact)?;
                Some(TextZone::Named(&named))
            }
        };
        let dt = civil(&mut tm, (d, zone), (self.year, digits), self.clock)?;
        place(dt, zone, d)
    }
}

/// Gives `tm` the time `N` read, refusing a clock field that read another. With no `a`, an hour
/// `H` and `k` didn't read is the 12-hour clock's.
fn take_day_nanos(
    tm: &mut BrokenDownTime,
    time: jiff::civil::Time,
    hour_of_day: Option<i8>,
) -> Result<(), TimeError> {
    let twelve = hour_of_day.is_none() && tm.meridiem().is_none();
    let read = match (hour_of_day, tm.meridiem()) {
        (None, Some(m)) => tm.hour().map(|hour| noon_side(m, hour)),
        _ => tm.hour(),
    };
    let differs = read.is_some_and(|h| h != time.hour() && !(twelve && h % 12 == time.hour() % 12))
        || tm
            .meridiem()
            .is_some_and(|m| (time.hour() >= 12) != (m == Meridiem::PM))
        || tm.minute().is_some_and(|m| m != time.minute())
        || tm.second().is_some_and(|s| s != time.second())
        || tm
            .subsec_nanosecond()
            .is_some_and(|ns| ns != time.subsec_nanosecond());
    if differs {
        return Err(TimeError::Shape("a timestamp in the Java pattern"));
    }
    // Without the `AM` or `PM` jiff gives a time.
    let mut part = BrokenDownTime::from(time);
    part.set_meridiem(None);
    merge(tm, &part).map_err(TimeError::read)
}

/// Copy what one strtime run read into the fields read so far.
fn merge(into: &mut BrokenDownTime, from: &BrokenDownTime) -> Result<(), jiff::Error> {
    if from.year().is_some() {
        into.set_year(from.year())?;
    }
    if from.month().is_some() {
        into.set_month(from.month())?;
    }
    if from.day().is_some() {
        into.set_day(from.day())?;
    }
    if from.day_of_year().is_some() {
        into.set_day_of_year(from.day_of_year())?;
    }
    if from.meridiem().is_some() {
        into.set_meridiem(from.meridiem());
    }
    if from.hour().is_some() {
        into.set_hour(from.hour())?;
    }
    if from.minute().is_some() {
        into.set_minute(from.minute())?;
    }
    if from.second().is_some() {
        into.set_second(from.second())?;
    }
    if from.subsec_nanosecond().is_some() {
        into.set_subsec_nanosecond(from.subsec_nanosecond())?;
    }
    Ok(())
}

/// Every reading of `nodes` after each of `prefixes`, a section present
/// before it is absent. `None` past [`MAX_READINGS`].
fn expand(nodes: &[Node], prefixes: Vec<Vec<Tok>>) -> Option<Vec<Vec<Tok>>> {
    let mut seqs = prefixes;
    for node in nodes {
        match node {
            Node::Tok(t) => seqs.iter_mut().for_each(|s| s.push(*t)),
            Node::Optional(body) => {
                let options = expand(body, vec![Vec::new()])?;
                let total = seqs.len().checked_mul(options.len() + 1)?;
                if total > MAX_READINGS {
                    return None;
                }
                let mut next = Vec::with_capacity(total);
                for s in seqs {
                    for o in &options {
                        let mut with = s.clone();
                        with.extend_from_slice(o);
                        next.push(with);
                    }
                    next.push(s);
                }
                seqs = next;
            }
        }
    }
    Some(seqs)
}

/// One reading's tokens as strtime runs and pieces, or the part it can't read.
fn lower(toks: &[Tok]) -> Result<Reading, String> {
    let has = |set: &[char]| {
        toks.iter()
            .any(|t| matches!(t, Tok::Letter(c, _) if set.contains(c)))
    };
    let calendar_year = has(&['y', 'u']);
    let week = has(&['Y']);
    if week && calendar_year {
        return Err("letter Y beside y or u".to_owned());
    }
    let week_only = |c: char| "YMLdDwWFHkmsS".contains(c);
    if let Some(Tok::Letter(c, n)) = toks
        .iter()
        .find(|t| week && matches!(t, Tok::Letter(c, _) if !week_only(*c)))
    {
        return Err(format!("letter {} beside Y", c.to_string().repeat(*n)));
    }
    let meridiem = has(&['a']);
    let mut pieces = Vec::new();
    let mut fmt = String::new();
    for &tok in toks {
        let (c, n) = match tok {
            Tok::Lit('%') => {
                fmt.push_str("%%");
                continue;
            }
            Tok::Lit(c) => {
                fmt.push(c);
                continue;
            }
            Tok::Letter(c, n) => (c, n),
        };
        let piece = match (c, n) {
            ('M' | 'L' | 'd' | 'D' | 'w' | 'W' | 'F', _) if week => Some(if n == 1 {
                Piece::Skip { min: 1, max: 10 }
            } else {
                Piece::Skip { min: n, max: n }
            }),
            ('n', _) => Some(Piece::Nanos),
            ('N', _) => Some(Piece::DayNanos),
            ('y' | 'u' | 'Y', 2) => Some(Piece::Year2),
            ('y' | 'u', _) => Some(Piece::Year),
            ('H', 1 | 2) if meridiem || has(&['N']) => Some(Piece::HourOfDay),
            ('k', 1 | 2) => Some(Piece::ClockHour),
            ('G', 1..=3) => Some(Piece::Era),
            ('z' | 'v' | 'V', _) | ('Z', 4) => Some(Piece::Zone(ZoneText::Name)),
            ('X', 1..=5) | ('Z', 5) => Some(Piece::Zone(ZoneText::Offset(Zulu::Accepted))),
            ('x', 1..=5) | ('Z', 1..=3) => Some(Piece::Zone(ZoneText::Offset(Zulu::Refused))),
            _ => None,
        };
        if let Some(piece) = piece {
            if !fmt.is_empty() {
                pieces.push(Piece::Strtime(std::mem::take(&mut fmt)));
            }
            pieces.push(piece);
            continue;
        }
        fmt.push_str(match (c, n) {
            ('y' | 'u' | 'Y', _) => "%Y",
            ('M' | 'L', 1 | 2) => "%m",
            ('M' | 'L', 3) => "%b",
            ('M' | 'L', 4) => "%B",
            ('d', 1 | 2) => "%d",
            ('D', 1..=3) => "%j",
            ('E', 1..=3) => "%a",
            ('E', 4) => "%A",
            ('a', 1) => "%p",
            ('h', 1 | 2) if meridiem => "%I",
            ('H' | 'h', 1 | 2) => "%H",
            ('m', 1 | 2) => "%M",
            ('s', 1 | 2) => "%S",
            ('S', 1..=9) => "%f",
            _ => return Err(format!("letter {}", c.to_string().repeat(n))),
        });
    }
    if !fmt.is_empty() {
        pieces.push(Piece::Strtime(fmt));
    }
    let hour = has(&['H', 'k', 'h', 'N']);
    let (minute, second) = (has(&['m', 'N']), has(&['s', 'N']));
    let fraction = has(&['S', 'n']);
    let gap = hour && (second || fraction) && !(minute && second);
    let clock = if !has(&['N']) && (gap || (has(&['h']) && !meridiem)) {
        Clock::Dropped
    } else {
        Clock::Kept
    };
    let year = if week {
        Year::WeekBased
    } else if toks
        .iter()
        .any(|t| matches!(t, Tok::Letter('y' | 'u', n) if *n >= 4))
    {
        Year::Wide
    } else if calendar_year {
        Year::Plain
    } else {
        Year::Absent
    };
    Ok(Reading {
        pieces,
        year,
        clock,
    })
}

type Pieces = &'static [(&'static str, &'static [&'static str])];

/// Pattern pieces, each with the text it reads first and then texts that
/// test its edges or miss.
const PIECES: Pieces = &[
    ("yyyy", &["2026", "0999", "26", "+2026", "-0044"]),
    ("yy", &["26", "99", "2026"]),
    ("uuuu", &["2024", "24"]),
    ("y", &["2026"]),
    ("MM", &["11", "1", "13", " 7"]),
    ("M", &["7", "12", "0"]),
    ("MMM", &["Nov", "jan", "Foo", "No"]),
    ("MMMM", &["November", "may", "Mayday"]),
    ("dd", &["30", "05", " 5", "32"]),
    ("d", &["5", "31", "29"]),
    ("DDD", &["060", "366", "367"]),
    ("EEE", &["Mon", "tue", "Xyz"]),
    ("EEEE", &["Monday", "friday", "Fri"]),
    ("HH", &["10", "00", "23", "24"]),
    ("H", &["7"]),
    ("kk", &["10"]),
    ("hh", &["04", "12", "13", "00"]),
    ("h", &["4", "11"]),
    ("a", &["PM", "am", "XM", "P"]),
    ("mm", &["00", "59", "60"]),
    ("ss", &["01", "60", "61"]),
    ("SSS", &["123", "5", "1234567890"]),
    ("S", &["7"]),
    ("n", &["9196243", "x"]),
    ("N", &["3600000000005", "86400000000000", "7"]),
    ("XXX", &["+11:00", "Z", "-0530", "+19:00"]),
    ("X", &["Z", "+05"]),
    ("xx", &["+1100", "Z"]),
    ("Z", &["+0000", "-0500"]),
    ("ZZZZ", &["GMT+08:00", "UTC"]),
    ("z", &["UTC", "AEST", "GMT+01:00", "XYZ"]),
    ("VV", &["+09:00", "UTC"]),
    ("G", &["AD", "BC"]),
    ("YYYY", &["2020"]),
    ("'T'", &["T", "t"]),
    ("''", &["'"]),
    ("'%H'", &["%H"]),
    ("-", &["-", "/"]),
    (":", &[":", ""]),
    (" ", &[" ", "  ", ""]),
    (".", &["."]),
    (",", &[","]),
    ("/", &["/"]),
];

/// Pieces a week-based year allows beside it, and a few it doesn't.
const WEEK_PIECES: Pieces = &[
    ("YYYY", &["2020", "20"]),
    ("YY", &["20"]),
    ("MM", &["01", "1"]),
    ("M", &["1", "123"]),
    ("MMM", &["003", "Jan"]),
    ("MMMMM", &["01234"]),
    ("dd", &["16", "6"]),
    ("d", &["6", "16"]),
    ("DDD", &["060"]),
    ("ww", &["05", "5"]),
    ("HH", &["08"]),
    ("kk", &["08"]),
    ("mm", &["00"]),
    ("ss", &["31"]),
    ("SSS", &["123"]),
    ("yyyy", &["2020"]),
    ("EEE", &["Mon"]),
    ("-", &["-"]),
    (" ", &[" "]),
    (":", &[":"]),
];

#[derive(Debug, Clone)]
enum Gen {
    Piece(&'static str, &'static [&'static str]),
    Section(Vec<Self>),
}

fn patterns(pieces: Pieces) -> impl Strategy<Value = Vec<Gen>> {
    let leaf = prop::sample::select(pieces).prop_map(|(piece, texts)| Gen::Piece(piece, texts));
    let node = leaf.prop_recursive(3, 16, 3, |inner| {
        prop::collection::vec(inner, 1..4).prop_map(Gen::Section)
    });
    prop::collection::vec(node, 1..7)
}

fn write(nodes: &[Gen], out: &mut String) {
    for node in nodes {
        match node {
            Gen::Piece(piece, _) => out.push_str(piece),
            Gen::Section(body) => {
                out.push('[');
                write(body, out);
                out.push(']');
            }
        }
    }
}

/// A text for one way through `nodes`, mostly the one each piece reads.
fn render(nodes: &[Gen], picks: &mut impl Iterator<Item = usize>, out: &mut String) {
    for node in nodes {
        let pick = picks.next().unwrap_or(0);
        match node {
            Gen::Piece(_, texts) => {
                out.push_str(texts[(pick % (texts.len() + 2)).saturating_sub(2)]);
            }
            Gen::Section(body) if !pick.is_multiple_of(3) => render(body, picks, out),
            Gen::Section(_) => {}
        }
    }
}

/// Drop a character, or put a digit or a space in, now and then.
fn mutate(text: &mut String, picks: &mut impl Iterator<Item = usize>) {
    let (kind, at) = (picks.next().unwrap_or(0), picks.next().unwrap_or(0));
    let Some((i, _)) = text.char_indices().nth(at % text.chars().count().max(1)) else {
        return;
    };
    match kind % 8 {
        0 => {
            text.remove(i);
        }
        1 => text.insert(i, '1'),
        2 => text.insert(i, ' '),
        _ => {}
    }
}

/// Patterns from the Java tables, each with a text one of its readings takes.
const ROWS: &[(&str, &str)] = &[
    (
        "[EEE, ]MMM [ ]d[, yyyy] HH:mm:ss[.SSS][ z]",
        "Sun, Mar 14, 2021 19:26:53.5 AEST",
    ),
    (
        "dd-MM-yyyy HH:mm:ss[.SSSSSSSSS][.SSSSSSSS][.SSSSSSS][.SSSSSS][.SSSSS][.SSSS][.SSS][.SS][.S]X",
        "29-02-2024 10:17:36.125-0700",
    ),
    ("yyyy-MM-dd[[ HH]:mm]", "2026-01-15 10:30"),
    ("yyyy-MM-dd[ HH", "2026-01-15 10"),
    ("yyyy-MM-dd hh:mm[ a]", "2026-11-30 04:12 PM"),
    ("[a ]hh:mm", "PM 04:12"),
    ("[YYYY-]MM-dd HH:mm", "2020-01-16 08:00"),
    ("MM-dd[ YYYY] HH:mm", "01-16 2020 08:00"),
    (
        "yyyy-MM-dd'T'HH:mm:ss[.SSSSSS]x",
        "2024-01-15T10:30:00.123456+1100",
    ),
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4_000))]

    #[test]
    fn one_pass_reads_what_trying_every_reading_reads(
        nodes in prop_oneof![patterns(PIECES), patterns(WEEK_PIECES)],
        picks in prop::collection::vec(0_usize..1000, 80),
        year in prop::option::of(1990_i16..2040),
        hours in -12_i8..=14,
    ) {
        let mut pattern = String::new();
        write(&nodes, &mut pattern);
        let (walk, readings) = match (JavaPattern::build(&pattern, false), build(&pattern)) {
            (Ok(walk), Ok(readings)) => (walk, readings),
            (
                Err(FormatError::Pattern { part: got, .. }),
                Err(FormatError::Pattern { part: want, .. }),
            ) => {
                proptest::prop_assert_eq!(got, want, "{}", pattern);
                return Ok(());
            }
            (got, want) => {
                return Err(TestCaseError::fail(format!("{pattern}: {got:?}, want {want:?}")));
            }
        };
        let mut picks = picks.into_iter();
        let mut text = String::new();
        render(&nodes, &mut picks, &mut text);
        mutate(&mut text, &mut picks);
        let d = TimeDefaults {
            zone: TimeZone::fixed(Offset::from_hours(hours).unwrap()),
            year,
            now: Some(Timestamp::from_second(1_764_460_800).unwrap()),
            ..TimeDefaults::default()
        };
        let got = read_as(&TimeFormat::Java(walk), text.as_bytes(), &d).ok();
        let want = parse(&readings, text.as_bytes(), &d).ok();
        proptest::prop_assert_eq!(got, want, "{} {:?}", pattern, text);
    }

    #[test]
    fn one_pass_reads_the_table_patterns_as_trying_every_reading_does(
        row in 0..ROWS.len(),
        picks in prop::collection::vec(0_usize..1000, 6),
        hours in -12_i8..=14,
    ) {
        let (pattern, hit) = ROWS[row];
        let walk = TimeFormat::Java(JavaPattern::build(pattern, false).unwrap());
        let readings = build(pattern).unwrap();
        let mut picks = picks.into_iter();
        let mut text = hit.to_owned();
        for _ in 0..3 {
            mutate(&mut text, &mut picks);
        }
        let d = TimeDefaults {
            zone: TimeZone::fixed(Offset::from_hours(hours).unwrap()),
            year: Some(2026),
            now: None,
            ..TimeDefaults::default()
        };
        for input in [hit, text.as_str()] {
            let got = read_as(&walk, input.as_bytes(), &d).ok();
            let want = parse(&readings, input.as_bytes(), &d).ok();
            proptest::prop_assert_eq!(got, want, "{} {:?}", pattern, input);
        }
    }
}

/// Inputs where the two readers disagreed: pattern, text, the default year and whether
/// the defaults hold a clock.
const FOUND: &[(&str, &str, Option<i16>, bool)] = &[
    // A region id that names no zone, read by the zone section, leaves the rest to `X/`.
    ("[[ZZZZ]][X/][dd]", "Z/30", Some(1990), true),
    // With no year to default to, the month and day section gives way to the year one.
    ("[MMdd][yyyy]", "1112", None, false),
    ("[MMdd][yyyy][ a] hh", "1112 04", None, false),
    // An `hh` read after `H` stands, so the `a` between them moves it rather than refuting `H`.
    ("[[XXXH][[a]]][hh]", "+11:007PM04", None, true),
];

#[test]
fn one_pass_reads_the_found_inputs_as_trying_every_reading_does() {
    for &(pattern, text, year, clock) in FOUND {
        let walk = JavaPattern::build(pattern, false).unwrap();
        let readings = build(pattern).unwrap();
        let d = TimeDefaults {
            zone: TimeZone::UTC,
            year,
            now: clock.then(|| Timestamp::from_second(1_764_460_800).unwrap()),
            ..TimeDefaults::default()
        };
        let want = parse(&readings, text.as_bytes(), &d).ok();
        assert!(want.is_some(), "{pattern} {text:?}");
        let walk = crate::sub::field::time::TimeFormat::Java(walk);
        assert_eq!(
            crate::sub::field::time::parse(&walk, text.as_bytes(), &d).ok(),
            want,
            "{pattern} {text:?}"
        );
    }
}
