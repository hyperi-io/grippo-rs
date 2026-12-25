// Project:   grippo
// File:      crates/grippo-bench/benches/instr/w2.rs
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

#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "a grok pattern names its captures in braces"
)]

use grippo::convert::{self, Width};
use grippo::expr::{Outcome, Program};
use grippo::grok::Grok;
use grippo::parse::{Fields, Parsed, Parser};
use grippo::strmatch::{ReplaceSyntax, Replacement, StrMatcher};
use grippo::time::{
    Fraction, RenderFormat, StrptimeDialect, TimeDefaults, TimeFormat, parse, render_into,
};
use jiff::tz::TimeZone;

use crate::sizes;
use bench_harness::Arm;

const PATTERN: &str = "^%{COMMONAPACHELOG}$";

/// The corpus's access log lines the pattern reads.
fn lines(grok: &Grok) -> Vec<Vec<u8>> {
    sizes::pick(&["access"], |line| {
        let parsed = grok.parse(line, &mut Fields::new());
        matches!(parsed, Ok(Parsed::Done)).then(|| line.to_vec())
    })
}

/// Everything the transform steps hold, and what they made of the last line.
struct Steps {
    grok: Grok,
    fields: Fields<'static>,
    /// The request the substitutions left, then the date written.
    text: String,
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
    fn new(grok: Grok) -> Self {
        let digits = StrMatcher::new("[0-9]+").unwrap();
        let query = StrMatcher::new(r"\?.*$").unwrap();
        Self {
            grok,
            fields: Fields::new(),
            text: String::with_capacity(64),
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

    fn gsubs(&mut self) -> u64 {
        let Some(request) = self.fields.get("request") else {
            return 0;
        };
        let text = std::str::from_utf8(&request.bytes).unwrap_or_default();
        let shaped = self.digits.replace_all_str(text, &self.to_n);
        let bare = self.query.replace_all_str(&shaped, &self.nothing);
        self.text.clear();
        self.text.push_str(&bare);
        self.text.len() as u64
    }

    /// The response, the bytes and the bits of the version.
    fn converts(&self) -> [u64; 3] {
        let int = |name: &str| {
            self.fields
                .get(name)
                .and_then(|v| {
                    let t = std::str::from_utf8(&v.bytes).ok()?;
                    convert::parse_int(t).ok()
                })
                .unwrap_or(0)
                .cast_unsigned()
        };
        let version = self
            .fields
            .get("httpversion")
            .and_then(|v| {
                let t = std::str::from_utf8(&v.bytes).ok()?;
                convert::parse_float(t, Width::Double).ok()
            })
            .unwrap_or(0.0);
        [int("response"), int("bytes"), version.to_bits()]
    }

    fn date(&mut self) -> u64 {
        let Some(stamp) = self.fields.get("timestamp") else {
            return 0;
        };
        let Ok(ts) = parse(&self.time, &stamp.bytes, &self.defaults).map(|s| s.timestamp) else {
            return 0;
        };
        self.text.clear();
        render_into(ts, &self.out, &self.zone, &mut self.text).unwrap();
        self.text.len() as u64
    }

    fn conditions(&self) -> [bool; 2] {
        [&self.failed, &self.get].map(|rule| rule.eval_record(&self.fields) == Outcome::True)
    }

    /// `line` through the steps the arm `name` runs.
    fn run(&mut self, name: &str, line: &'static [u8]) -> u64 {
        self.fields.clear();
        let parsed = self.grok.parse(line, &mut self.fields);
        let mut sum = u64::from(matches!(parsed, Ok(Parsed::Done)));
        if matches!(name, "gsub" | "all") {
            sum += self.gsubs();
        }
        if matches!(name, "convert" | "all") {
            let [response, bytes, version] = self.converts();
            sum ^= response ^ bytes ^ version;
        }
        if matches!(name, "date" | "all") {
            sum += self.date();
        }
        if matches!(name, "conditions" | "all") {
            let [failed, get] = self.conditions();
            sum += u64::from(failed) + u64::from(get);
        }
        sum
    }
}

/// Each step on its own after the grok, and all of them.
#[must_use]
pub fn arms() -> Vec<Arm> {
    ["grok", "gsub", "convert", "date", "conditions", "all"]
        .into_iter()
        .map(|name| {
            sizes::batch("W2", name, move || {
                let grok = Grok::builder("w2").pattern(PATTERN).build().unwrap();
                let recs = sizes::inputs(lines(&grok));
                let run = move |steps: &mut Steps, i: usize| steps.run(name, &recs[i]);
                sizes::pass(recs.len(), Steps::new(grok), run, |steps, _, shown| {
                    shown.fields(&steps.fields);
                    shown.text(&steps.text);
                    steps.text.clear();
                    shown.text(format!("{:?} {:?}", steps.converts(), steps.conditions()));
                })
            })
        })
        .collect()
}
