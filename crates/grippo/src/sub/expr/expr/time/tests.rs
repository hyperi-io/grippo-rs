// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/time/tests.rs
// Purpose:   Tests for CEL timestamps and durations against cel's chrono feature
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Timestamps and durations against cel 0.16.1's chrono feature, the oracle,
//! and against cel-spec's conformance cases: `timestamps.textproto` of
//! <https://github.com/cel-expr/cel-conformance> (Apache-2.0), committed under
//! `crates/grippo-bench/benches/instr/fixtures/cel-conformance`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use proptest::prelude::*;
use serde_json::Value as Json;

use crate::sub::expr::expr::{EvalError, Fallback, Options, Value, ValueProgram};
use crate::sub::expr::shared_tests::corpus;

/// What an expression gave, in a form both engines map to.
#[derive(Debug, Clone, PartialEq)]
enum Answer {
    Int(i64),
    Uint(u64),
    Float(u64),
    Str(String),
    Bool(bool),
    Error(EvalError),
    /// Text the engine doesn't compile.
    Refused,
    Other(String),
}

fn options() -> Options {
    Options {
        fallback: Fallback::Cel,
        ..Options::default()
    }
}

/// `text` on grippo's fallback over the JSON object `record`.
fn ours(text: &str, record: &[u8]) -> Answer {
    let Ok(program) = ValueProgram::compile_with(text, &options()) else {
        return Answer::Refused;
    };
    match program.eval(record) {
        Ok(Value::Int(n)) => Answer::Int(n),
        Ok(Value::UInt(n)) => Answer::Uint(n),
        Ok(Value::Float(n)) => Answer::Float(n.to_bits()),
        Ok(Value::Str(s)) => Answer::Str(s.into_owned()),
        Ok(Value::Bool(b)) => Answer::Bool(b),
        Ok(other) => Answer::Other(format!("{other:?}")),
        Err(kind) => Answer::Error(kind),
    }
}

/// `text` on the oracle, each root field of `record` a variable.
fn oracle(text: &str, record: &[u8]) -> Answer {
    let Ok(program) = cel_oracle::Program::compile(text) else {
        return Answer::Refused;
    };
    let mut ctx = cel_oracle::Context::default();
    if let Ok(Json::Object(roots)) = serde_json::from_slice::<Json>(record) {
        for (k, v) in roots {
            let value = match v {
                Json::String(s) => cel_oracle::Value::String(s.into()),
                Json::Number(n) if n.is_i64() => cel_oracle::Value::Int(n.as_i64().unwrap_or(0)),
                other => panic!("no oracle value for {other}"),
            };
            ctx.add_variable_from_value(k, value);
        }
    }
    match program.execute(&ctx) {
        Ok(cel_oracle::Value::Int(n)) => Answer::Int(n),
        Ok(cel_oracle::Value::UInt(n)) => Answer::Uint(n),
        Ok(cel_oracle::Value::Float(n)) => Answer::Float(n.to_bits()),
        Ok(cel_oracle::Value::String(s)) => Answer::Str(s.to_string()),
        Ok(cel_oracle::Value::Bool(b)) => Answer::Bool(b),
        // The fallback's value of a timestamp or a duration, which grippo's
        // Value doesn't hold.
        Ok(cel_oracle::Value::Timestamp(_) | cel_oracle::Value::Duration(_)) => {
            Answer::Error(EvalError::TypeMismatch)
        }
        Ok(other) => Answer::Other(format!("{other:?}")),
        Err(e) => Answer::Error(reference_error(&e)),
    }
}

/// The [`EvalError`] the fallback gives for the reference's error, as
/// `fallback::error_kind` maps cel's.
fn reference_error(error: &cel_oracle::ExecutionError) -> EvalError {
    use cel_oracle::ExecutionError as E;
    match error {
        E::UndeclaredReference(_) => EvalError::Undeclared,
        E::NoSuchKey(_) => EvalError::MissingField,
        E::Overflow(..) => EvalError::Overflow,
        E::FunctionError { message, .. }
            if matches!(
                message.as_str(),
                "integer overflow" | "unsigned integer overflow"
            ) =>
        {
            EvalError::Overflow
        }
        E::FunctionError { function, message }
            if matches!(function.as_str(), "int" | "uint" | "double")
                && message.contains("parse error") =>
        {
            EvalError::Conversion
        }
        E::NoSuchOverload(_)
        | E::UnsupportedTargetType { .. }
        | E::NotSupportedAsMethod { .. }
        | E::UnexpectedType { .. }
        | E::ValuesNotComparable(..)
        | E::UnsupportedBinaryOperator(..)
        | E::UnsupportedIndex(..)
        | E::UnsupportedKeyType(_)
        | E::InvalidArgumentCount { .. }
        | E::MissingArgumentOrTarget => EvalError::TypeMismatch,
        E::DivisionByZero(_) | E::RemainderByZero(_) | E::IndexOutOfBounds(_) => {
            EvalError::OutOfRange
        }
        E::FunctionError { .. } => EvalError::Function,
        E::DuplicateKey(_) => EvalError::DuplicateKey,
        _ => EvalError::Other,
    }
}

/// One conformance case: its name, its text and what it must give.
#[derive(Debug)]
struct Case {
    name: String,
    expr: String,
    want: Want,
    /// A `google.protobuf.Duration` bound to `x`, as seconds and nanoseconds.
    binding: Option<(i64, i64)>,
}

#[derive(Debug, PartialEq)]
enum Want {
    Value(Answer),
    /// A duration value, as seconds and nanoseconds.
    Duration(i64, i64),
    Error,
}

/// The string value of a `"..."` textproto field on `line`.
fn quoted(line: &str) -> Option<String> {
    let start = line.find('"')? + 1;
    let end = line.rfind('"')?;
    Some(line[start..end].replace("\\\"", "\"").replace("\\\\", "\\"))
}

/// The integer after `key:` on `line`.
fn number_after(line: &str, key: &str) -> Option<i64> {
    let at = line.find(key)? + key.len();
    let rest = line[at..].trim_start_matches([':', ' ']);
    let end = rest
        .find(|c: char| !(c == '-' || c.is_ascii_digit()))
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

/// Each case of the committed `timestamps.textproto`. A duration's
/// `seconds:` and `nanos:` lines inside `bindings` are the bound value, and
/// elsewhere the expected one.
fn conformance() -> Vec<Case> {
    let files: Vec<_> = corpus::files("cel-time").collect();
    assert_eq!(files.len(), 1, "one timestamps file");
    let text = String::from_utf8(files[0].2.clone()).expect("UTF-8");
    let mut cases = Vec::new();
    let mut case: Option<Case> = None;
    let mut in_bindings = false;
    for line in text.lines().map(str::trim) {
        if line == "test {" {
            cases.extend(case.take());
            case = Some(Case {
                name: String::new(),
                expr: String::new(),
                want: Want::Error,
                binding: None,
            });
            in_bindings = false;
            continue;
        }
        let Some(c) = case.as_mut() else { continue };
        let duration = |c: &mut Case, s: Option<i64>, n: Option<i64>, bound: bool| {
            let (old_s, old_n) = if bound {
                c.binding.unwrap_or((0, 0))
            } else if let Want::Duration(s, n) = c.want {
                (s, n)
            } else {
                (0, 0)
            };
            let new = (s.unwrap_or(old_s), n.unwrap_or(old_n));
            if bound {
                c.binding = Some(new);
            } else {
                c.want = Want::Duration(new.0, new.1);
            }
        };
        if line.starts_with("name:") && c.name.is_empty() {
            c.name = quoted(line).expect("a name");
        } else if line.starts_with("expr:") {
            c.expr = quoted(line).expect("an expr");
        } else if line.starts_with("bindings") {
            in_bindings = true;
        } else if line.contains("int64_value:") {
            let n = number_after(line, "int64_value").expect("int");
            c.want = Want::Value(Answer::Int(n));
            in_bindings = false;
        } else if line.contains("string_value:") || line.contains("type_value:") {
            c.want = Want::Value(Answer::Str(quoted(line).expect("string")));
        } else if line.contains("bool_value:") {
            c.want = Want::Value(Answer::Bool(line.contains("true")));
        } else if line.starts_with("seconds:") {
            duration(c, number_after(line, "seconds"), None, in_bindings);
        } else if line.starts_with("nanos:") {
            duration(c, None, number_after(line, "nanos"), in_bindings);
        } else if line.starts_with("eval_error") {
            c.want = Want::Error;
        }
    }
    cases.extend(case.take());
    cases
}

/// A duration's text as `string()` writes it.
fn duration_text(seconds: i64, nanos: i64) -> String {
    let sign = if seconds < 0 || nanos < 0 { "-" } else { "" };
    let frac = if nanos == 0 {
        String::new()
    } else {
        format!(".{:09}", nanos.unsigned_abs())
            .trim_end_matches('0')
            .to_owned()
    };
    format!("{sign}{}{frac}s", seconds.unsigned_abs())
}

/// The case's text as the fallback runs it, and what it must give: a
/// duration's value through `string()`, and a bound duration written in place
/// of its variable, since a record's field holds no duration.
fn runnable(case: &Case) -> (String, Option<Answer>) {
    let mut expr = case.expr.clone();
    if let Some((s, n)) = case.binding {
        expr = expr.replace('x', &format!("duration('{}')", duration_text(s, n)));
    }
    match &case.want {
        Want::Value(answer) => (expr, Some(answer.clone())),
        Want::Duration(s, n) => (
            format!("string({expr})"),
            Some(Answer::Str(duration_text(*s, *n))),
        ),
        Want::Error => (expr, None),
    }
}

/// The cases the oracle answers differently, each with why: cel 0.16 gives a
/// duration's whole milliseconds, and cel-spec its part below a second.
const ORACLE_DIFFERS: &[&str] = &["get_milliseconds"];

/// Every timestamp and duration case of cel-spec gives its answer on the
/// fallback, and the oracle's, but where cel 0.16 itself departs from the spec.
#[test]
fn cel_spec_conformance_cases_pass() {
    let cases = conformance();
    assert_eq!(cases.len(), 94, "every case of timestamps.textproto");
    let mut failed = Vec::new();
    let mut oracle_differs = BTreeSet::new();
    for case in &cases {
        let (expr, want) = runnable(case);
        let got = ours(&expr, b"{}");
        let pass = want
            .as_ref()
            .map_or_else(|| matches!(got, Answer::Error(_)), |answer| got == *answer);
        if !pass {
            failed.push(format!("{}: {expr} gave {got:?}, want {want:?}", case.name));
        }
        if oracle(&expr, b"{}") != got {
            oracle_differs.insert(case.name.as_str());
        }
    }
    println!(
        "cel-spec timestamps: {} of {} cases pass",
        cases.len() - failed.len(),
        cases.len()
    );
    assert!(failed.is_empty(), "{failed:#?}");
    let expected: BTreeSet<&str> = ORACLE_DIFFERS.iter().copied().collect();
    assert_eq!(oracle_differs, expected);
}

/// `(text, record, ours, the oracle's)`: rows at the edges of the range and
/// of jiff's, before the epoch, in a zone's gap and overlap, and the
/// differences from the oracle that are on purpose.
#[allow(clippy::too_many_lines, reason = "one table")]
fn fixed_rows() -> Vec<(&'static str, &'static str, Answer, Answer)> {
    use Answer::{Bool, Error, Int, Str};
    let f = Error(EvalError::Function);
    let o = Error(EvalError::Overflow);
    let same = |text, ours: Answer| (text, "{}", ours.clone(), ours);
    vec![
        // CEL's last instant and its first.
        same(
            "string(timestamp('9999-12-31T23:59:59.999999999Z'))",
            Str("9999-12-31T23:59:59.999999999Z".into()),
        ),
        same(
            "int(timestamp('9999-12-31T23:59:59.999999999Z'))",
            Int(253_402_300_799),
        ),
        same(
            "timestamp('9999-12-31T23:59:59.999999999Z').getDayOfYear()",
            Int(364),
        ),
        same(
            "timestamp('9999-12-31T23:59:59.999999999Z').getDayOfWeek()",
            Int(5),
        ),
        same(
            "timestamp('9999-12-31T23:59:59.999999999Z') + duration('1ns')",
            o.clone(),
        ),
        same("timestamp('0001-01-01T00:00:00Z').getDayOfWeek()", Int(1)),
        same(
            "int(timestamp('0001-01-01T00:00:00Z'))",
            Int(-62_135_596_800),
        ),
        same("timestamp('0001-01-01T00:00:00Z') - duration('1ns')", o),
        same(
            "timestamp(253402300799) == timestamp('9999-12-31T23:59:59Z')",
            Bool(true),
        ),
        same("timestamp(253402300800)", f.clone()),
        same("timestamp(-62135596801)", f.clone()),
        // Past jiff's last instant, 9999-12-30T22:00:00.999999999Z, by a second.
        same(
            "string(timestamp('9999-12-30T22:00:01Z'))",
            Str("9999-12-30T22:00:01Z".into()),
        ),
        same("timestamp('9999-12-30T22:00:01Z').getHours()", Int(22)),
        same(
            "timestamp(0).getHours('No/Such/overflow')",
            Answer::Error(EvalError::Function),
        ),
        same(
            "timestamp('9999-12-30T22:00:01Z').getDate('+05:00')",
            Int(31),
        ),
        same(
            "timestamp('9999-12-31T22:00:01Z').getFullYear('+14:00')",
            Int(10_000),
        ),
        same(
            "timestamp('9999-12-31T22:00:01Z').getDayOfYear('+14:00')",
            Int(0),
        ),
        same(
            "string(timestamp('9999-12-30T22:00:00Z') + duration('1s'))",
            Str("9999-12-30T22:00:01Z".into()),
        ),
        same(
            "timestamp('0001-01-01T00:00:00Z').getFullYear('-01:00')",
            Int(0),
        ),
        // Fractional instants before the epoch floor to the second below.
        same("int(timestamp('1969-12-31T23:59:59.5Z'))", Int(-1)),
        same(
            "string(timestamp('1969-12-31T23:59:59.5Z'))",
            Str("1969-12-31T23:59:59.5Z".into()),
        ),
        same(
            "timestamp('1969-12-31T23:59:59.5Z').getMilliseconds()",
            Int(500),
        ),
        same("timestamp('1969-12-31T23:59:59.5Z').getSeconds()", Int(59)),
        same(
            "string(timestamp('1970-01-01T00:00:00Z') - duration('0.5s'))",
            Str("1969-12-31T23:59:59.5Z".into()),
        ),
        same(
            "string(timestamp('1969-12-31T23:59:59.25Z') - timestamp('1970-01-01T00:00:00.75Z'))",
            Str("-1.5s".into()),
        ),
        same(
            "int(timestamp('0001-01-01T00:00:00.999999999Z'))",
            Int(-62_135_596_800),
        ),
        // New York's clocks jump from 02:00 to 03:00 on 2026-03-08, and fall
        // from 02:00 back to 01:00 on 2026-11-01.
        same(
            "timestamp('2026-03-08T06:59:59Z').getHours('America/New_York')",
            Int(1),
        ),
        same(
            "timestamp('2026-03-08T07:00:00Z').getHours('America/New_York')",
            Int(3),
        ),
        same(
            "timestamp('2026-11-01T05:30:00Z').getHours('America/New_York')",
            Int(1),
        ),
        same(
            "timestamp('2026-11-01T06:30:00Z').getHours('America/New_York')",
            Int(1),
        ),
        same(
            "timestamp('2026-11-01T06:30:00Z').getMinutes('America/New_York')",
            Int(30),
        ),
        // A name no zone has, one in the wrong case, and the empty one, UTC.
        same(
            "timestamp('2026-01-01T00:00:00Z').getHours('Mars/Olympus_Mons')",
            f.clone(),
        ),
        same(
            "timestamp('2026-01-01T00:00:00Z').getHours('america/new_york')",
            f.clone(),
        ),
        same(
            "timestamp('2026-01-01T00:00:00Z').getHours('Etc/Unknown')",
            f.clone(),
        ),
        same("timestamp('2026-01-01T00:00:00Z').getHours('')", Int(0)),
        // Accessors with no zone read UTC, as cel-spec has it. cel 0.16 read
        // the offset the text was written in.
        (
            "timestamp('2026-01-01T23:30:00+05:00').getHours()",
            "{}",
            Int(18),
            Int(23),
        ),
        same(
            "timestamp('2026-01-01T23:30:00+05:00').getHours('UTC')",
            Int(18),
        ),
        same(
            "timestamp('2026-01-01T23:30:00+05:00').getHours('+05:00')",
            Int(23),
        ),
        (
            "(timestamp('2026-01-01T23:30:00+05:00') + duration('1h')).getDate()",
            "{}",
            Int(1),
            Int(2),
        ),
        (
            "timestamp(timestamp('2026-01-01T23:30:00-05:00')).getHours()",
            "{}",
            Int(4),
            Int(23),
        ),
        same("timestamp(0).getHours()", Int(0)),
        // The duration text cel 0.16 reads, its quirks kept.
        same("string(duration('1h-30m'))", Str("1800s".into())),
        same("string(duration('--5s'))", Str("5s".into())),
        same("string(duration('1e3s'))", Str("1000s".into())),
        same("string(duration('1s and the rest'))", Str("1s".into())),
        same("duration('infs-infs')", f.clone()),
        // cel's reader takes no sign on `inf` or `nan`, so the text ends before one.
        same("string(duration('1s-infs'))", Str("1s".into())),
        same("string(duration('1s+nans'))", Str("1s".into())),
        same("duration('+infs')", f.clone()),
        same("string(duration('infs-315576000001s'))", Str("0s".into())),
        same("duration('infs')", f.clone()),
        same("duration('nans')", f.clone()),
        same("duration('1es')", f.clone()),
        same("duration('s')", f.clone()),
        same("string(duration('-0'))", Str("0s".into())),
        same("duration('1h').getMinutes()", Int(60)),
        same("duration('-90m').getHours()", Int(-1)),
        // Where the answers differ on purpose. cel-spec gives a duration's
        // milliseconds below the second, and cel 0.16 gave all of them.
        (
            "duration('123.321456789s').getMilliseconds()",
            "{}",
            Int(321),
            Int(123_321),
        ),
        ("duration('2s').getMilliseconds()", "{}", Int(0), Int(2000)),
        // cel-spec has no leap second. chrono read 23:59:60.
        (
            "string(timestamp('2016-12-31T23:59:60Z'))",
            "{}",
            f,
            Str("2016-12-31T23:59:60Z".into()),
        ),
        // jiff keeps New York's daylight saving past 2099, and chrono-tz's
        // table ends there, in standard time.
        (
            "timestamp('2150-07-01T00:00:00Z').getHours('America/New_York')",
            "{}",
            Int(20),
            Int(19),
        ),
        // Fields hold timestamps' text.
        (
            "timestamp(t).getDayOfYear(z)",
            r#"{"t":"2024-12-31T23:00:00Z","z":"Asia/Tokyo"}"#,
            Int(0),
            Int(0),
        ),
        (
            "timestamp(t) < timestamp(u)",
            r#"{"t":"1969-12-31T23:59:59.999Z","u":"1970-01-01T00:00:00+00:01"}"#,
            Bool(false),
            Bool(false),
        ),
    ]
}

#[test]
fn fixed_rows_hold_on_both_engines() {
    let mut failed = Vec::new();
    for (text, record, want, theirs) in fixed_rows() {
        let got = ours(text, record.as_bytes());
        let said = oracle(text, record.as_bytes());
        if got != want || said != theirs {
            failed.push(format!(
                "{text}: ours {got:?} want {want:?}, oracle {said:?} want {theirs:?}"
            ));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The one name jiff-tzdb holds and chrono-tz 0.10.4 doesn't, which grippo
/// refuses as chrono-tz does.
const ONLY_JIFF_TZDB: &[&str] = &["Factory"];

/// Every zone name resolves on both engines or on neither: the two tz
/// databases hold the same names, but `Factory`.
#[test]
fn zone_names_match_the_oracles() {
    let chrono: BTreeSet<&str> = chrono_tz::TZ_VARIANTS.iter().map(|tz| tz.name()).collect();
    let jiff: BTreeSet<&str> = jiff_tzdb::available().collect();
    let only_chrono: Vec<&str> = chrono.difference(&jiff).copied().collect();
    let only_jiff: Vec<&str> = jiff.difference(&chrono).copied().collect();
    assert_eq!(
        (only_chrono.as_slice(), only_jiff.as_slice()),
        (&[][..], ONLY_JIFF_TZDB)
    );
    let mut failed = Vec::new();
    for name in chrono.union(&jiff) {
        let text = format!("timestamp('2000-01-01T00:00:00Z').getMinutes('{name}')");
        let resolves = |a: &Answer| matches!(a, Answer::Int(_));
        let (got, said) = (ours(&text, b"{}"), oracle(&text, b"{}"));
        if resolves(&got) != chrono.contains(name) || got != said {
            failed.push(format!("{name}: ours {got:?}, oracle {said:?}"));
        }
    }
    println!("zone names: {} on both", chrono.len());
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The zones whose offsets differ between chrono-tz 0.10.4's tz database,
/// 2025b, and jiff-tzdb's, 2026f in its rearguard form, and the first and
/// last years a sample differs in: rule changes since 2025b, corrected
/// history, and the rearguard form's own `EST5EDT` and kin, where 2025b
/// links them to a city.
const HISTORY_DIFFERS: &[(&str, i16, i16)] = &[
    ("Africa/Casablanca", 2026, 2099),
    ("Africa/El_Aaiun", 2026, 2099),
    ("America/Edmonton", 2026, 2099),
    ("America/Ensenada", 1953, 1975),
    ("America/Havana", 2026, 2027),
    ("America/Inuvik", 2026, 2099),
    ("America/Rainy_River", 2026, 2099),
    ("America/Santa_Isabel", 1953, 1975),
    ("America/Tijuana", 1953, 1975),
    ("America/Vancouver", 2026, 2099),
    ("America/Winnipeg", 2026, 2099),
    ("America/Yellowknife", 2026, 2099),
    ("CST6CDT", 1, 1966),
    ("Canada/Central", 2026, 2099),
    ("Canada/Mountain", 2026, 2099),
    ("Canada/Pacific", 2026, 2099),
    ("Cuba", 2026, 2027),
    ("EST5EDT", 1, 1966),
    ("Eire", 1925, 1925),
    ("Europe/Chisinau", 2042, 2053),
    ("Europe/Dublin", 1925, 1925),
    ("Europe/Tiraspol", 2042, 2053),
    ("MST7MDT", 1, 1966),
    ("Mexico/BajaNorte", 1953, 1975),
    ("PST8PDT", 1, 1966),
];

/// The UTC offset in seconds of `tz` at `second`, as chrono-tz has it.
fn chrono_tz_offset(tz: chrono_tz::Tz, second: i64) -> i32 {
    use chrono::{Offset as _, TimeZone as _};
    let utc = chrono::DateTime::from_timestamp(second, 0)
        .expect("in chrono's range")
        .naive_utc();
    tz.offset_from_utc_datetime(&utc).fix().local_minus_utc()
}

/// Each zone gives chrono-tz's offset at CEL's first instant, in 1800, and
/// every 6 days and 7 hours from 1850 to the end of 2099, but in the zones
/// and years where the two tz databases' data differs.
#[test]
fn zone_offsets_match_the_oracles_but_where_the_data_differs() {
    const START: i64 = -3_786_825_600; // 1850-01-01T00:00:00Z
    const END: i64 = 4_102_444_800; // 2100-01-01T00:00:00Z
    let mut seconds = vec![-62_135_596_800, -5_364_662_400];
    seconds.extend((START..END).step_by(6 * 86_400 + 7 * 3_600));
    let year = |second: i64| {
        let at = jiff::Timestamp::from_second(second).expect("in jiff's range");
        jiff::tz::Offset::UTC.to_datetime(at).year()
    };
    let mut found: Vec<(&str, i16, i16)> = Vec::new();
    for tz in chrono_tz::TZ_VARIANTS {
        let ours = super::zone(tz.name()).expect("in jiff-tzdb");
        let mut differs: Option<(i16, i16)> = None;
        for &second in &seconds {
            let at = jiff::Timestamp::from_second(second).expect("in jiff's range");
            let offset = ours.to_offset(at).seconds();
            // The span a zone keeps from its last read gives the same offset.
            assert_eq!(super::named_offset(tz.name(), at), Some(offset), "{tz}");
            if offset != chrono_tz_offset(tz, second) {
                let y = year(second);
                differs = Some(differs.map_or((y, y), |(first, _)| (first, y)));
            }
        }
        if let Some((first, last)) = differs {
            found.push((tz.name(), first, last));
        }
    }
    println!(
        "zone offsets: {} zones, {} samples each, {} differ",
        chrono_tz::TZ_VARIANTS.len(),
        seconds.len(),
        found.len()
    );
    assert_eq!(found, HISTORY_DIFFERS);
}

/// A zone read at CEL's last instant, which jiff reads at its own last
/// second, keeps no span past it: summer and winter after it read as each.
#[test]
fn a_zone_read_at_the_last_instant_spans_nothing_after() {
    let hours = |at: &str| {
        let text = format!("timestamp('{at}').getHours('America/New_York')");
        ours(&text, b"{}")
    };
    assert_eq!(hours("9999-12-31T23:59:59.999999999Z"), Answer::Int(18));
    assert_eq!(hours("2026-07-01T12:00:00Z"), Answer::Int(8));
    assert_eq!(hours("2026-01-01T12:00:00Z"), Answer::Int(7));
}

/// Every zone jiff-tzdb holds, `Factory` aside, each with its zone.
static ALL_ZONES: LazyLock<Vec<(&'static str, jiff::tz::TimeZone)>> = LazyLock::new(|| {
    jiff_tzdb::available()
        .filter_map(|name| Some((name, super::zone(name)?)))
        .collect()
});

/// A second CEL holds, its first and last and jiff's last often among them.
fn any_second() -> impl Strategy<Value = i64> {
    let jiff_max = jiff::Timestamp::MAX.as_second();
    prop_oneof![
        6 => -62_135_596_800_i64..=253_402_300_799,
        2 => -2_208_988_800_i64..=4_102_444_800,
        1 => Just(-62_135_596_800_i64),
        1 => Just(253_402_300_799_i64),
        1 => Just(jiff_max),
        1 => jiff_max - 2..=jiff_max,
    ]
}

proptest! {
    /// Reads of random zones at random seconds, in any order on one thread,
    /// CEL's first and last seconds among the first, give jiff's offset with
    /// no span kept.
    #[test]
    fn a_zone_kept_gives_the_offset_jiff_gives(
        first in proptest::collection::vec((0..1_000_usize, prop_oneof![
            Just(-62_135_596_800_i64),
            Just(253_402_300_799_i64),
        ]), 0..3),
        reads in proptest::collection::vec((0..1_000_usize, any_second()), 1..40),
    ) {
        let jiff_max = jiff::Timestamp::MAX.as_second();
        for (pick, second) in first.into_iter().chain(reads) {
            let (name, tz) = &ALL_ZONES[pick % ALL_ZONES.len()];
            let at = jiff::Timestamp::from_second(second.min(jiff_max)).expect("in range");
            let kept = super::named_offset(name, at);
            prop_assert_eq!(kept, Some(tz.to_offset(at).seconds()), "{} at {}", name, second);
        }
    }
}

/// The zone names both databases hold, with the same offsets.
static ZONES: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    let chrono: BTreeSet<&str> = chrono_tz::TZ_VARIANTS.iter().map(|tz| tz.name()).collect();
    jiff_tzdb::available()
        .filter(|n| chrono.contains(n) && !HISTORY_DIFFERS.iter().any(|(z, ..)| z == n))
        .collect()
});

/// RFC 3339 text, mostly well formed: any year CEL holds and a little past,
/// a fraction of up to twelve digits, and an offset in any of the forms
/// chrono reads, with a few malformed ones. No leap second, which differs on
/// purpose.
fn rfc3339() -> impl Strategy<Value = String> {
    let year = prop_oneof![
        4 => 0..=9999_u32,
        1 => Just(1_u32),
        1 => Just(9999_u32),
        1 => 1965..=1975_u32,
        1 => Just(0_u32),
    ];
    let month = prop_oneof![8 => 1..=12_u32, 1 => 0..=13_u32];
    let day = prop_oneof![8 => 1..=28_u32, 2 => 28..=31_u32, 1 => 0..=32_u32];
    let hour = prop_oneof![8 => 0..=23_u32, 1 => 0..=24_u32];
    let minute = prop_oneof![8 => 0..=59_u32, 1 => Just(60_u32)];
    let second = prop_oneof![8 => 0..=59_u32, 1 => Just(59_u32)];
    let separator = prop_oneof![8 => Just('T'), 1 => Just('t'), 1 => Just(' '), 1 => Just('x')];
    let fraction = prop_oneof![
        3 => Just(String::new()),
        3 => "\\.[0-9]{1,12}",
        1 => Just(".".to_owned()),
    ];
    let offset = prop_oneof![
        4 => Just("Z".to_owned()),
        1 => Just("z".to_owned()),
        4 => (prop_oneof![Just('+'), Just('-'), Just('\u{2212}')], 0..=25_u32, 0..=61_u32)
            .prop_map(|(sign, h, m)| format!("{sign}{h:02}:{m:02}")),
        1 => prop_oneof![Just("+0500"), Just("+05"), Just(""), Just("Zx"), Just("+05:00x")]
            .prop_map(str::to_owned),
    ];
    (
        (year, month, day, separator),
        (hour, minute, second, fraction, offset),
    )
        .prop_map(|((y, mo, d, sep), (h, mi, s, frac, off))| {
            format!("{y:04}-{mo:02}-{d:02}{sep}{h:02}:{mi:02}:{s:02}{frac}{off}")
        })
}

/// Duration text cel 0.16 reads, and some it doesn't.
fn duration() -> impl Strategy<Value = String> {
    let number = prop_oneof![
        6 => (0..100_000_u64).prop_map(|n| n.to_string()),
        2 => "[0-9]{1,13}\\.[0-9]{0,10}",
        1 => "\\.[0-9]{1,4}",
        1 => "[0-9]{1,3}[eE][+-]?[0-9]{1,2}",
        1 => "[+-][0-9]{1,6}",
        1 => prop_oneof![Just("inf"), Just("nan"), Just("INF"), Just("315576000000")]
            .prop_map(str::to_owned),
    ];
    let unit = prop_oneof![
        Just("h"),
        Just("m"),
        Just("s"),
        Just("ms"),
        Just("us"),
        Just("ns"),
        Just("x"),
    ];
    let part = (number, unit).prop_map(|(n, u)| format!("{n}{u}"));
    prop_oneof![
        10 => (any::<bool>(), proptest::collection::vec(part, 1..4))
            .prop_map(|(neg, parts)| format!("{}{}", if neg { "-" } else { "" }, parts.concat())),
        1 => prop_oneof![Just("0"), Just("-0"), Just(""), Just("1"), Just("1sx")]
            .prop_map(str::to_owned),
    ]
}

/// A zone argument: a name both databases hold, a fixed offset in the forms
/// cel 0.16 reads, or one it doesn't.
fn zone() -> impl Strategy<Value = String> {
    let odd = prop_oneof![
        Just(""),
        Just("UTC"),
        Just("utc"),
        Just("Mars/Base"),
        Just("05"),
        Just("+5:3"),
        Just("1:2:3"),
    ];
    prop_oneof![
        6 => (0..ZONES.len()).prop_map(|i| ZONES[i].to_owned()),
        3 => (prop_oneof![Just(""), Just("+"), Just("-")], 0..=25_i32, 0..=61_i32)
            .prop_map(|(sign, h, m)| format!("{sign}{h:02}:{m:02}")),
        1 => odd.prop_map(str::to_owned),
    ]
}

const FIELDS: [&str; 10] = [
    "getFullYear",
    "getMonth",
    "getDayOfYear",
    "getDayOfMonth",
    "getDate",
    "getDayOfWeek",
    "getHours",
    "getMinutes",
    "getSeconds",
    "getMilliseconds",
];

/// 2099-01-01T00:00:00Z, the year chrono-tz's table stops following daylight
/// saving in.
const CHRONO_TZ_END: i64 = 4_070_908_800;

/// Whether `text` reads a named zone's field of a timestamp from 2099 on.
fn past_chrono_tz(text: &str) -> bool {
    let Some(at) = text.rfind(".get") else {
        return false;
    };
    let named = ZONES.iter().any(|z| text[at..].contains(&format!("'{z}'")));
    named
        && matches!(
            ours(&format!("int({})", &text[..at]), b"{}"),
            Answer::Int(second) if second >= CHRONO_TZ_END
        )
}

/// `text` as the oracle reads it to give grippo's answer: a timestamp's
/// field with no zone asks for UTC, which cel 0.16 read in the offset the
/// text was written in.
fn in_utc(text: &str) -> String {
    match text.strip_suffix("()") {
        Some(call) if text.starts_with("timestamp(") => format!("{call}('UTC')"),
        _ => text.to_owned(),
    }
}

/// One expression over generated text: a field with and without a zone,
/// `string()` and `int()`, arithmetic and comparisons, and a duration's
/// conversions but its milliseconds, which differ on purpose.
fn expression() -> impl Strategy<Value = String> {
    let t = || rfc3339().prop_map(|s| format!("timestamp('{s}')"));
    let d = || duration().prop_map(|s| format!("duration('{s}')"));
    let cmp = || {
        prop_oneof![
            Just("<"),
            Just("<="),
            Just("=="),
            Just("!="),
            Just(">"),
            Just(">=")
        ]
    };
    let units = ["getHours", "getMinutes", "getSeconds"];
    prop_oneof![
        (t(), 0..FIELDS.len()).prop_map(|(t, f)| format!("{t}.{}()", FIELDS[f])),
        (t(), 0..FIELDS.len(), zone()).prop_map(|(t, f, z)| format!("{t}.{}('{z}')", FIELDS[f])),
        t().prop_map(|t| format!("string({t})")),
        t().prop_map(|t| format!("int({t})")),
        d().prop_map(|d| format!("string({d})")),
        (d(), 0..units.len()).prop_map(move |(d, f)| format!("{d}.{}()", units[f])),
        (t(), d()).prop_map(|(t, d)| format!("string({t} + {d})")),
        (d(), t()).prop_map(|(d, t)| format!("string({d} + {t})")),
        (t(), d()).prop_map(|(t, d)| format!("string({t} - {d})")),
        (t(), t()).prop_map(|(a, b)| format!("string({a} - {b})")),
        (d(), d()).prop_map(|(a, b)| format!("string({a} + {b})")),
        (d(), d()).prop_map(|(a, b)| format!("string({a} - {b})")),
        (t(), cmp(), t()).prop_map(|(a, c, b)| format!("{a} {c} {b}")),
        (d(), cmp(), d()).prop_map(|(a, c, b)| format!("{a} {c} {b}")),
        any::<i64>().prop_map(|n| format!("string(timestamp({}))", n % 300_000_000_000)),
        (t(), d(), 0..FIELDS.len(), zone())
            .prop_map(|(t, d, f, z)| format!("({t} + {d}).{}('{z}')", FIELDS[f])),
        (t(), d()).prop_map(|(t, d)| format!("{t} == {d}")),
        (t(), d()).prop_map(|(t, d)| format!("{t} < {d}")),
    ]
}

proptest! {
    /// Each generated expression gives the oracle's answer, but a named zone
    /// from 2099 on, where chrono-tz's table ends. `PROPTEST_CASES` sets the
    /// count.
    #[test]
    fn every_expression_gives_the_oracles_answer(text in expression()) {
        if !past_chrono_tz(&text) {
            let theirs = in_utc(&text);
            prop_assert_eq!(ours(&text, b"{}"), oracle(&theirs, b"{}"), "{}", text);
        }
    }

    /// A timestamp and a zone read from a record's fields give the oracle's
    /// answer.
    #[test]
    fn fields_give_the_oracles_answer(t in rfc3339(), z in zone(), f in 0..FIELDS.len()) {
        let text = format!("timestamp(t).{}(z)", FIELDS[f]);
        let record = serde_json::to_vec(&serde_json::json!({"t": t, "z": z})).expect("JSON");
        let late = t.get(..4).and_then(|y| y.parse::<u32>().ok()).is_some_and(|y| y >= 2099);
        if !(late && ZONES.contains(&z.as_str())) {
            prop_assert_eq!(ours(&text, &record), oracle(&text, &record), "{} {:?} {:?}", text, t, z);
        }
    }
}

/// Whether `s` starts as a date and time do, `2026-01-02?03:04`, and can sit
/// in a single-quoted CEL string as it is.
fn dated(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 19
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[7] == b'-'
        && b[13] == b':'
        && !s.contains(['\'', '\\', '\n', '\r'])
}

/// Each string in `json` that [`dated`] holds.
fn dated_strings(json: &Json, out: &mut Vec<String>) {
    match json {
        Json::String(s) if dated(s) => out.push(s.clone()),
        Json::Array(items) => items.iter().for_each(|v| dated_strings(v, out)),
        Json::Object(map) => map.values().for_each(|v| dated_strings(v, out)),
        _ => {}
    }
}

/// An environment that holds `timestamp()` before grippo's registers, as
/// cel's standard one does with its chrono feature on, is a fault that names
/// that feature. A new standard environment has none.
#[test]
fn cels_own_timestamps_are_a_fault() {
    use crate::sub::expr::expr::fallback::{CHRONO_ON, build};

    let mut chrono_like = cel::Env::stdlib();
    super::register(&mut chrono_like).expect("registers in a new environment");
    assert_eq!(build(chrono_like).1.as_deref(), Some(CHRONO_ON));
    assert_eq!(build(cel::Env::stdlib()).1, None);
}

/// Every timestamp the corpus holds, in its JSON records and its date
/// examples, gives the oracle's answer for each field: with no zone, read in
/// UTC, and in a few zones.
#[test]
fn corpus_timestamps_give_the_oracles_answer() {
    let mut texts: Vec<String> = Vec::new();
    corpus::for_each_record_of(
        &["json", "ndjson", "time"],
        |r| match serde_json::from_slice::<Json>(r.bytes) {
            Ok(json) => dated_strings(&json, &mut texts),
            Err(_) => texts.extend(
                std::str::from_utf8(r.bytes)
                    .ok()
                    .map(str::trim)
                    .filter(|s| dated(s))
                    .map(str::to_owned),
            ),
        },
    );
    texts.sort();
    texts.dedup();
    assert!(texts.len() > 20, "{} timestamps", texts.len());
    let mut failed: BTreeMap<String, (Answer, Answer)> = BTreeMap::new();
    let mut runs = 0;
    for s in &texts {
        for field in FIELDS {
            for zone in [
                "",
                "'UTC'",
                "'Australia/Sydney'",
                "'America/St_Johns'",
                "'-09:30'",
            ] {
                let text = format!("timestamp('{s}').{field}({zone})");
                let (got, said) = (ours(&text, b"{}"), oracle(&in_utc(&text), b"{}"));
                runs += 1;
                if got != said {
                    failed.insert(text, (got, said));
                }
            }
        }
    }
    println!(
        "corpus timestamps: {} texts, {runs} expressions",
        texts.len()
    );
    assert!(failed.is_empty(), "{} of {runs}: {failed:#?}", failed.len());
}

/// The RFC 3339 reader holds to cel 0.16's on text one byte from what it
/// accepts: each byte replaced, or one inserted.
#[test]
fn edits_of_valid_text_read_as_the_oracle_reads_them() {
    let seeds = [
        "2026-03-04T05:06:07.123456789+05:30",
        "0001-01-01T00:00:00Z",
        "9999-12-31T23:59:59.999999999Z",
    ];
    let bytes = b"0123456789-:.+TtZz eE";
    let mut runs = 0;
    for seed in seeds {
        for at in 0..=seed.len() {
            for &b in bytes {
                for insert in [false, true] {
                    let mut text = seed.as_bytes().to_vec();
                    if insert || at == text.len() {
                        text.insert(at, b);
                    } else {
                        text[at] = b;
                    }
                    let text = String::from_utf8(text).expect("ASCII");
                    // A leap second differs on purpose: see `fixed_rows`.
                    if text.get(16..19) == Some(":60") {
                        continue;
                    }
                    let expr = format!("string(timestamp('{text}'))");
                    assert_eq!(ours(&expr, b"{}"), oracle(&expr, b"{}"), "{expr}");
                    runs += 1;
                }
            }
        }
    }
    assert!(runs > 2_000, "{runs}");
}
