// Project:   grippo
// File:      crates/grippo/examples/instr_w2.rs
// Purpose:   W2, a transform: grok, two gsubs, three converts, a date read and written, two conditions
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A web server's access log lines through the steps a pipeline transform runs,
//! over the corpus's access logs that the common log format reads:
//!
//! - `grok`: `COMMONAPACHELOG`, into a reused `Fields`.
//! - `gsub`: the grok, then two substitutions on the request: its digit runs to
//!   `N`, and its query string dropped.
//! - `convert`: the grok, then the response and bytes as integers and the HTTP
//!   version as a float.
//! - `date`: the grok, then the timestamp read as `%d/%b/%Y:%H:%M:%S %z` and
//!   written as RFC 3339 with milliseconds in UTC.
//! - `conditions`: the grok, then `int(response) >= 400` and `verb == "GET"`.
//! - `all`: every step.
//!
//! Run `instr_w2 all 200000` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_w2`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]
#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "a grok pattern names its captures in braces"
)]

use grippo_testkit::corpus;
#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use grippo::convert::{self, Width};
use grippo::expr::{Outcome, Program};
use grippo::grok::Grok;
use grippo::parse::{Fields, Parsed, Parser};
use grippo::strmatch::{ReplaceSyntax, Replacement, StrMatcher};
use grippo::time::{
    Fraction, RenderFormat, StrptimeDialect, TimeDefaults, TimeFormat, parse, render_into,
};
use instr::{Arm, Iteration};
use jiff::tz::TimeZone;

const PATTERN: &str = "^%{COMMONAPACHELOG}$";

/// The corpus's access log lines the pattern reads.
fn lines(grok: &Grok) -> &'static [Vec<u8>] {
    let mut out = Vec::new();
    corpus::for_each_record("access", |r| {
        let mut fields = Fields::new();
        if matches!(grok.parse(r.bytes, &mut fields), Ok(Parsed::Done)) {
            out.push(r.bytes.to_vec());
        }
    });
    assert!(!out.is_empty(), "the corpus has no common log line");
    Vec::leak(out)
}

/// Everything the transform steps hold.
struct Steps {
    digits: StrMatcher,
    to_n: Replacement,
    query: StrMatcher,
    nothing: Replacement,
    time: TimeFormat,
    defaults: TimeDefaults,
    out: RenderFormat,
    zone: TimeZone,
    failed: Program,
    get: Program,
}

impl Steps {
    fn new() -> Self {
        let digits = StrMatcher::new("[0-9]+").unwrap();
        let query = StrMatcher::new(r"\?.*$").unwrap();
        Self {
            to_n: digits.replacement("N", ReplaceSyntax::Rust),
            nothing: query.replacement("", ReplaceSyntax::Rust),
            digits,
            query,
            time: TimeFormat::strptime(StrptimeDialect::Jiff, "%d/%b/%Y:%H:%M:%S %z").unwrap(),
            defaults: TimeDefaults::default(),
            out: RenderFormat::Rfc3339(Fraction::Digits(3)),
            zone: TimeZone::UTC,
            failed: Program::compile("int(response) >= 400").unwrap(),
            get: Program::compile(r#"verb == "GET""#).unwrap(),
        }
    }

    fn gsubs(&self, fields: &Fields<'_>, buf: &mut String) -> u64 {
        let Some(request) = fields.get("request") else {
            return 0;
        };
        let text = std::str::from_utf8(&request.bytes).unwrap_or_default();
        let shaped = self.digits.replace_all_str(text, &self.to_n);
        let bare = self.query.replace_all_str(&shaped, &self.nothing);
        buf.clear();
        buf.push_str(&bare);
        buf.len() as u64
    }

    fn converts(fields: &Fields<'_>) -> u64 {
        let int = |name: &str| {
            fields
                .get(name)
                .and_then(|v| {
                    let t = std::str::from_utf8(&v.bytes).ok()?;
                    convert::parse_int(t).ok()
                })
                .unwrap_or(0)
        };
        let version = fields
            .get("httpversion")
            .and_then(|v| {
                let t = std::str::from_utf8(&v.bytes).ok()?;
                convert::parse_float(t, Width::Double).ok()
            })
            .unwrap_or(0.0);
        int("response").cast_unsigned() ^ int("bytes").cast_unsigned() ^ version.to_bits()
    }

    fn date(&self, fields: &Fields<'_>, buf: &mut String) -> u64 {
        let Some(stamp) = fields.get("timestamp") else {
            return 0;
        };
        let Ok(ts) = parse(&self.time, &stamp.bytes, &self.defaults).map(|s| s.timestamp) else {
            return 0;
        };
        buf.clear();
        render_into(ts, &self.out, &self.zone, buf).unwrap();
        buf.len() as u64
    }

    fn conditions(&self, fields: &Fields<'static>) -> u64 {
        u64::from(self.failed.eval_record(fields) == Outcome::True)
            + u64::from(self.get.eval_record(fields) == Outcome::True)
    }
}

fn arm(name: &'static str) -> Arm {
    Arm::new(name, move || {
        let grok = Grok::builder("w2").pattern(PATTERN).build().unwrap();
        let recs = lines(&grok);
        let steps = Steps::new();
        let mut fields: Fields<'static> = Fields::new();
        let mut buf = String::with_capacity(64);
        let iteration: Iteration = Box::new(move |i: usize| {
            fields.clear();
            let parsed = grok.parse(&recs[i % recs.len()], &mut fields);
            let mut sum = u64::from(matches!(parsed, Ok(Parsed::Done)));
            if matches!(name, "gsub" | "all") {
                sum += steps.gsubs(&fields, &mut buf);
            }
            if matches!(name, "convert" | "all") {
                sum ^= Steps::converts(&fields);
            }
            if matches!(name, "date" | "all") {
                sum += steps.date(&fields, &mut buf);
            }
            if matches!(name, "conditions" | "all") {
                sum += steps.conditions(&fields);
            }
            sum
        });
        iteration
    })
}

fn main() -> ExitCode {
    let arms: Vec<Arm> = ["grok", "gsub", "convert", "date", "conditions", "all"]
        .into_iter()
        .map(arm)
        .collect();
    instr::run("instr_w2", &arms)
}
