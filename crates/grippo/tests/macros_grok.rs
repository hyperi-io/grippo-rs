// Project:   grippo
// File:      crates/grippo/tests/macros_grok.rs
// Purpose:   grok! held to the regex its pattern expands to
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each compiled pattern gives the fields the expanded regex captures, on
//! lines built to hit, miss and land on every boundary.

#![allow(
    clippy::unwrap_used,
    reason = "a test pattern that fails to build is a test bug"
)]
#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok patterns, not format strings"
)]

use grippo::__private::Steps;
use grippo::field::Edge;
use grippo::grok::Compiled;
use grippo::grok::{Dialect, Library, expand};
use grippo::parse::{FieldSink, FieldValue, Parsed, Parser, SinkMark};
use proptest::prelude::*;

/// Fields as written, in order.
#[derive(Default)]
struct Fields(Vec<(String, Vec<u8>)>);

impl<'a> FieldSink<'a> for Fields {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        self.0.push((name.to_owned(), value.bytes.to_vec()));
    }
    fn push_prefix(&mut self, _prefix: &str) {}
    fn pop_prefix(&mut self) {}
    fn mark(&self) -> SinkMark {
        SinkMark(self.0.len())
    }
    fn rollback(&mut self, mark: SinkMark) {
        self.0.truncate(mark.0);
    }
}

const CRI: &str =
    "^%{TIMESTAMP_ISO8601:timestamp} (?<stream>stdout|stderr) (?<flag>[FP]) %{GREEDYDATA:message}$";
const SYSLOG: &str = "^<%{NONNEGINT:pri}>%{NONNEGINT:version} %{TIMESTAMP_ISO8601:timestamp} %{NOTSPACE:hostname} %{NOTSPACE:appname} %{NOTSPACE:procid} %{NOTSPACE:msgid} - %{GREEDYDATA:message}$";
const KV: &str = "^(?<k>[a-z]+)=%{INT:v} %{DATA:rest};";
const IPS: &str = "^%{IP:src}:%{POSINT:port} %{WORD:verb}";
const EITHER: &str = "^(?:%{INT:n}|%{WORD:w})-%{WORD:x}$";
const ALB: &str = "^%{ALB_ACCESS_LOG}$";
const KLOG: &str = "^%{KLOG}$";
const NGINX: &str = "^%{NGINX_ERROR}$";
const OPT: &str = "^%{WORD:a}(?: %{INT:n})? %{WORD:b}$";
const QUOTED: &str =
    r#"^\[%{WORD:id}(?<params>(?: [a-z]+="(?:\\.|[^"\\])*")*)\] %{GREEDYDATA:rest}$"#;
const DATED: &str = "^(?<date>[0-9]{4}-[0-9]{2}-[0-9]{2}) (?<lvl>[A-Z]{4,5}) %{GREEDYDATA:msg}$";

/// Each pattern beside the parser `grok!` built for it.
fn compiled() -> [(&'static str, &'static Compiled); 11] {
    [
        (NGINX, grippo_macros::grok!("^%{NGINX_ERROR}$")),
        (
            OPT,
            grippo_macros::grok!("^%{WORD:a}(?: %{INT:n})? %{WORD:b}$"),
        ),
        (KLOG, grippo_macros::grok!("^%{KLOG}$")),
        (
            DATED,
            grippo_macros::grok!(
                "^(?<date>[0-9]{4}-[0-9]{2}-[0-9]{2}) (?<lvl>[A-Z]{4,5}) %{GREEDYDATA:msg}$"
            ),
        ),
        (
            CRI,
            grippo_macros::grok!(
                "^%{TIMESTAMP_ISO8601:timestamp} (?<stream>stdout|stderr) (?<flag>[FP]) %{GREEDYDATA:message}$"
            ),
        ),
        (
            SYSLOG,
            grippo_macros::grok!(
                "^<%{NONNEGINT:pri}>%{NONNEGINT:version} %{TIMESTAMP_ISO8601:timestamp} %{NOTSPACE:hostname} %{NOTSPACE:appname} %{NOTSPACE:procid} %{NOTSPACE:msgid} - %{GREEDYDATA:message}$"
            ),
        ),
        (
            KV,
            grippo_macros::grok!("^(?<k>[a-z]+)=%{INT:v} %{DATA:rest};"),
        ),
        (
            IPS,
            grippo_macros::grok!("^%{IP:src}:%{POSINT:port} %{WORD:verb}"),
        ),
        (
            EITHER,
            grippo_macros::grok!("^(?:%{INT:n}|%{WORD:w})-%{WORD:x}$"),
        ),
        (ALB, grippo_macros::grok!("^%{ALB_ACCESS_LOG}$")),
        (
            QUOTED,
            grippo_macros::grok!(
                r#"^\[%{WORD:id}(?<params>(?: [a-z]+="(?:\\.|[^"\\])*")*)\] %{GREEDYDATA:rest}$"#
            ),
        ),
    ]
}

/// The fields the expanded regex captures, in capture order.
fn by_regex(pattern: &str, line: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let expanded = expand(pattern, &Library::default(), Dialect::Rust).unwrap();
    // Its lookarounds out, for the regex crate: they hold on every line tested here.
    let re = regex::bytes::Regex::new(&Edge::relaxed(&expanded.regex)).unwrap();
    let caps = re.captures(line)?;
    Some(
        expanded
            .captures
            .iter()
            .enumerate()
            .filter_map(|(i, c)| {
                let m = caps.name(&format!("g{i}"))?;
                Some((c.field.clone(), m.as_bytes().to_vec()))
            })
            .collect(),
    )
}

fn by_code(parser: &Compiled, line: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let mut out = Fields::default();
    match parser.parse(line, &mut out).unwrap() {
        Parsed::NoMatch => None,
        _ => Some(out.0),
    }
}

#[test]
fn compiled_patterns_give_the_regex_fields() {
    let rows: [(usize, &[u8]); 16] = [
        (1, b"up 7 down"),
        (1, b"up down"),
        (1, b"up 7"),
        (0, b"2026/11/27 13:55:36 [warn] 1#0: no connection here"),
        (4, b"2026-11-27T13:55:36.123Z stdout F hello world"),
        (4, b"2026-11-27T13:55:36.123Z stderr P {\"a\":1}"),
        (4, b"2026-11-27T13:55:36.123Z stdin F x"),
        (4, b"2026-11-27T13:55:36.123Z stdout F caf\xc3\xa9"),
        (4, b"2026-11-27T13:55:36.123Z stdout F bad \xff"),
        (
            5,
            b"<34>1 2026-11-27T13:55:36Z web-01 app 1234 ID47 - started",
        ),
        (
            5,
            b"<34>1 2026-11-27T13:55:36Z web-01 app 1234 ID47 started",
        ),
        (6, b"key=12 the rest;"),
        (6, b"key=12 one; two;"),
        (6, b"Key=12 x;"),
        (7, b"10.1.2.3:443 GET /"),
        (7, b"::1:443 GET"),
    ];
    let all = compiled();
    // These lines the code settles alone, with no regex.
    for which in [0, 1, 2, 3, 8, 9, 10] {
        assert_eq!(
            all[which].1.steps(HITS[which].as_bytes()),
            Steps::Matched,
            "{}",
            HITS[which]
        );
    }
    for (which, line) in [
        rows[4], rows[5], rows[7], rows[9], rows[11], rows[12], rows[14],
    ] {
        let line_text = String::from_utf8_lossy(line);
        assert_eq!(all[which].1.steps(line), Steps::Matched, "{line_text}");
    }
    for (which, line) in [rows[6], rows[10], rows[13]] {
        let line_text = String::from_utf8_lossy(line);
        assert_eq!(all[which].1.steps(line), Steps::NoMatch, "{line_text}");
    }
    for (which, line) in rows {
        let (pattern, parser) = all[which];
        assert_eq!(
            by_code(parser, line),
            by_regex(pattern, line),
            "{pattern} on {:?}",
            String::from_utf8_lossy(line)
        );
    }
}

/// A `\b` between a blank and a word always holds, so the code leaves it out.
#[test]
fn a_boundary_after_a_blank_compiles() {
    let parser = grippo_macros::grok!("^x %{VPC_FLOW_V2}$");
    let line = b"x 2 123 eni 10.0.0.1 10.0.0.2 1 2 6 3 4 5 6 ACCEPT OK";
    assert_eq!(parser.steps(line), Steps::Matched);
    assert_eq!(by_code(parser, line), by_regex("^x %{VPC_FLOW_V2}$", line));
}

/// A stock `WORD`, `HOSTNAME` or `IPV6` scan asked right after a byte that
/// isn't UTF-8 matches where its regex doesn't. Compiled code that reaches one
/// there leaves the line to the regex.
#[test]
fn a_scan_after_a_byte_that_is_not_utf8_never_decides() {
    let parsers = [
        ("^[^ ]%{WORD:v}", grippo_macros::grok!("^[^ ]%{WORD:v}")),
        ("^[^ ]%{WORD:v}!$", grippo_macros::grok!("^[^ ]%{WORD:v}!$")),
        (
            "^[^ ]%{HOSTNAME:v} ",
            grippo_macros::grok!("^[^ ]%{HOSTNAME:v} "),
        ),
        ("^[^ ]%{IPV6:v} ", grippo_macros::grok!("^[^ ]%{IPV6:v} ")),
        (
            "^[^a-z]*%{WORD:v} ",
            grippo_macros::grok!("^[^a-z]*%{WORD:v} "),
        ),
        (
            "^(?:-|[^ ])%{WORD:v} ",
            grippo_macros::grok!("^(?:-|[^ ])%{WORD:v} "),
        ),
    ];
    let lines: [&[u8]; 6] = [
        b"\x80ab y",
        b"\x80ab!",
        b"\xffab.cd y",
        b"\x80:: y",
        b"\xc3:: y",
        b"\xffab",
    ];
    for (pattern, parser) in parsers {
        let clean = parser.steps(b"-ab y");
        let decided = matches!(clean, Steps::Matched | Steps::NoMatch);
        assert!(decided, "{pattern}: {clean:?}");
        for line in lines {
            let text = line.escape_ascii();
            assert_eq!(parser.steps(line), Steps::Unsure, "{pattern} on {text}");
            assert_eq!(
                by_code(parser, line),
                by_regex(pattern, line),
                "{pattern} on {text}"
            );
        }
    }
}

/// Runs that overlap give back every end to the next, so on a line that
/// fails late the generated code would try every split: the work grows with
/// the line to a power of the runs. It spends a budget and leaves the line to
/// the regex, as the steps do.
#[test]
fn overlapping_runs_on_a_long_failing_line_stay_within_a_work_bound() {
    const OVERLAP: &str = "^[a-z]*[a-z]*[a-z]*[a-z]*[a-z]*[a-z]*!$";
    let parser = grippo_macros::grok!("^[a-z]*[a-z]*[a-z]*[a-z]*[a-z]*[a-z]*!$");
    let line = "a".repeat(400);
    let (tx, rx) = std::sync::mpsc::channel();
    {
        let line = line.clone();
        std::thread::spawn(move || {
            let steps = parser.steps(line.as_bytes());
            let code = by_code(parser, line.as_bytes());
            let _ = tx.send((steps, code));
        });
    }
    let (steps, code) = rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("the compiled code finished within 20 s");
    assert_eq!(steps, Steps::Spent);
    assert_eq!(code, by_regex(OVERLAP, line.as_bytes()));
    assert_eq!(code, None);
    assert_eq!(parser.steps(b"aaa!"), Steps::Matched);
    // A short line that fails is settled by the code or, past its small cap,
    // by the regex, and the fields agree either way.
    assert!(matches!(
        parser.steps(b"aaa"),
        Steps::NoMatch | Steps::Spent
    ));
    assert_eq!(by_code(parser, b"aaa"), by_regex(OVERLAP, b"aaa"));
}

/// Each pass of a repeated group calls the next, so past a fixed number of
/// passes the code leaves the line to the regex and the stack stays shallow.
/// A held loop with one end a pass runs its passes in turn, on any length.
#[test]
fn a_compiled_loop_over_a_long_line_leaves_the_regex_to_decide() {
    let nested = grippo_macros::grok!("^(?:[a-z]+ )+[a-z]+$");
    let held = grippo_macros::grok!("^(?:[a-z]+ )+$");
    assert_eq!(held.steps(b"ab c d "), Steps::Matched);
    assert_eq!(held.steps(b"ab c d"), Steps::NoMatch);
    for (parser, pattern, tail, want) in [
        (nested, "^(?:[a-z]+ )+[a-z]+$", "a", Steps::Unsure),
        (held, "^(?:[a-z]+ )+$", "", Steps::Matched),
    ] {
        let line = "a ".repeat(500_000) + tail;
        let (steps, code, regex) = std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || {
                (
                    parser.steps(line.as_bytes()),
                    by_code(parser, line.as_bytes()),
                    by_regex(pattern, line.as_bytes()),
                )
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(steps, want, "{pattern}");
        assert_eq!(code, regex, "{pattern}");
        assert!(code.is_some(), "{pattern}");
    }
    // A branch that fails closes its passes, so the next has the whole cap.
    let either =
        grippo_macros::grok!("^(?:(?:abcdefghijklmnopqrst)+aX|(?:abcdefghijklmnopqrst)+aY)$");
    let line = "abcdefghijklmnopqrst".repeat(70) + "aY";
    assert_eq!(either.steps(line.as_bytes()), Steps::Matched);
    // The passes of a second loop open inside those of the first.
    let two = grippo_macros::grok!("^(?:ab)+ab(?:cd)+cd$");
    let line = |n| "ab".repeat(n) + &"cd".repeat(n);
    assert_eq!(two.steps(line(60).as_bytes()), Steps::Matched);
    assert_eq!(two.steps(line(100).as_bytes()), Steps::Unsure);
    assert_eq!(by_code(two, line(100).as_bytes()), Some(Vec::new()));
}

/// Rust reads a binding as a constant where one of that name is in scope.
#[test]
#[allow(
    dead_code,
    non_upper_case_globals,
    reason = "the names the macros bind"
)]
fn a_callers_constants_change_no_match() {
    const b: u8 = b'x';
    const at: usize = 0;
    const c: usize = 0;
    const e: usize = 0;
    const end: usize = 0;
    const h: &[u8] = b"";
    const i: usize = 0;
    const m: usize = 0;
    const n: usize = 0;
    const p: usize = 0;
    const s: usize = 0;
    const w: usize = 0;
    let parsers = [
        ("^[a-z]+$", grippo_macros::grok!("^[a-z]+$")),
        ("^[a-z]+c$", grippo_macros::grok!("^[a-z]+c$")),
        ("^.*?c$", grippo_macros::grok!("^.*?c$")),
    ];
    for (pattern, parser) in parsers {
        assert_eq!(parser.steps(b"abc"), Steps::Matched, "{pattern}");
    }
    assert!(grippo_macros::pattern!("abc|abd").is_match(b"abc"));
    assert!(grippo_macros::glob!("*.log").is_match(b"app.log"));
}

/// A lazy run inside a repeated group ends at the first literal it reaches,
/// and a pass that misses after it is one the regex would retry with the run
/// extended to the next literal, so the code can't end the loop there.
#[test]
fn a_pass_that_misses_after_a_lazy_run_agrees_with_the_regex() {
    const OPEN: &str = "^(?:x.*?,%{INT})+%{GREEDYDATA:rest}$";
    const HELD: &str = "^(?:x.*?,%{INT})+$";
    const LAZY: &str = "^(?:x.*?,%{INT})+?%{GREEDYDATA:rest}$";
    let rows: [(&str, &Compiled, &[&[u8]]); 3] = [
        (
            OPEN,
            grippo_macros::grok!("^(?:x.*?,%{INT})+%{GREEDYDATA:rest}$"),
            &[
                b"x,1x,a,2",
                b"x,1x,2",
                b"x,1x,a",
                b"x,a,1x,b,c,2tail",
                b"x,1",
                b"x,a",
                b"",
            ],
        ),
        (
            HELD,
            grippo_macros::grok!("^(?:x.*?,%{INT})+$"),
            &[b"x,1x,a,2", b"x,1x,2", b"x,1x,a", b"x,a,1", b"x,1,", b"x"],
        ),
        (
            LAZY,
            grippo_macros::grok!("^(?:x.*?,%{INT})+?%{GREEDYDATA:rest}$"),
            &[b"x,1x,a,2", b"x,a,1", b"x,a", b"y"],
        ),
    ];
    for (pattern, parser, lines) in rows {
        for &line in lines {
            assert_eq!(
                by_code(parser, line),
                by_regex(pattern, line),
                "{pattern} on {:?}",
                String::from_utf8_lossy(line)
            );
        }
    }
}

/// `grok!` reads an inline definition as the builder does, one that names no
/// field included.
#[test]
fn a_compiled_inline_definition_is_the_one_written() {
    let named = grippo_macros::grok!("^%{GREEDYDATA:x=abc}$");
    let bare = grippo_macros::grok!("^%{GREEDYDATA:=abc}$");
    assert_eq!(
        by_code(named, b"abc"),
        Some(vec![("x".to_owned(), b"abc".to_vec())])
    );
    assert_eq!(by_code(bare, b"abc"), Some(Vec::new()));
    for parser in [named, bare] {
        assert_eq!(by_code(parser, b"xyz"), None);
        assert_eq!(parser.steps(b"xyz"), Steps::NoMatch);
    }
}

/// A recorder that sums each counter by name and labels.
#[cfg(feature = "metrics")]
#[derive(Default)]
struct Sums(
    std::sync::Mutex<
        std::collections::BTreeMap<String, std::sync::Arc<std::sync::atomic::AtomicU64>>,
    >,
);

#[cfg(feature = "metrics")]
impl Sums {
    fn read(&self) -> std::collections::BTreeMap<String, u64> {
        let held = self.0.lock().unwrap();
        held.iter()
            .map(|(key, sum)| (key.clone(), sum.load(std::sync::atomic::Ordering::Relaxed)))
            .filter(|(_, sum)| *sum > 0)
            .collect()
    }
}

#[cfg(feature = "metrics")]
impl metrics::Recorder for Sums {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let labels: Vec<String> = key
            .labels()
            .map(|l| format!("{}={}", l.key(), l.value()))
            .collect();
        let name = format!("{}{{{}}}", key.name(), labels.join(","));
        let sum = std::sync::Arc::clone(self.0.lock().unwrap().entry(name).or_default());
        metrics::Counter::from_arc(sum)
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// A record the generated code decides is counted against the steps' tier,
/// whether one at a time or in a batch's held counts.
#[cfg(feature = "metrics")]
#[test]
fn compiled_code_counts_the_records_it_decides() {
    use grippo::parse::ParserCounts;

    fn decides(_: &[u8], _: &mut [(usize, usize)]) -> Steps {
        Steps::Matched
    }
    let sums = Sums::default();
    metrics::with_local_recorder(&sums, || {
        let compiled = Compiled::new("grok:counted", "^%{WORD:w}$", decides).unwrap();
        compiled.parse(b"abc", &mut Fields::default()).unwrap();
        compiled.parse(b"abc", &mut Fields::default()).unwrap();
        let mut held = ParserCounts::new();
        compiled
            .parse_counted(b"abc", &mut Fields::default(), &mut held)
            .unwrap();
        held.publish();
    });
    let counted: u64 = sums
        .read()
        .iter()
        .filter(|(key, _)| key.contains("parse_tier_total") && key.contains("tier=field"))
        .map(|(_, n)| *n)
        .sum();
    assert_eq!(counted, 3, "{:?}", sums.read());
}

/// A pattern under the tier asked for is warned about, and counted as a regex fallback only where a
/// regex engine runs it.
#[cfg(feature = "metrics")]
#[test]
fn the_fallback_counter_counts_regex_matchers_alone() {
    use grippo::strmatch::{OnBelowMin, StrMatcher, Tier};

    for (pattern, min, counted) in [
        ("AKIA", Tier::Byte, 0),
        ("AKIA", Tier::Literal, 0),
        (r"\bword\b.*x", Tier::Byte, 1),
    ] {
        let sums = Sums::default();
        metrics::with_local_recorder(&sums, || {
            let warned = StrMatcher::builder().on_below_min(OnBelowMin::Warn);
            warned.min_tier(min).build(pattern).unwrap();
        });
        assert_eq!(sums.read().values().sum::<u64>(), counted, "{pattern}");
    }
}

/// Pieces lines are built from: each pattern's own literals and fields, and
/// bytes that land on their boundaries.
fn pieces() -> Vec<&'static str> {
    vec![
        "2026-11-27T13:55:36.123Z",
        "2026-11-27T13:55:36Z",
        " ",
        "stdout",
        "stderr",
        "F",
        "P",
        "<34>",
        "1",
        "web-01",
        "-",
        "key",
        "=",
        "12",
        ";",
        "10.1.2.3",
        ":",
        "443",
        "GET",
        "x",
        "\u{e9}",
        "\n",
        "{",
        "\"",
        "\\",
        "\\\"",
        "]",
        "[a ",
    ]
}

/// A line each pattern matches, to edit.
const HITS: [&str; 11] = [
    "2026/11/27 13:55:36 [error] 1234#0: *5 open() failed",
    "up 7 down",
    "I1103 11:57:31.739339   24395 google.cc:2341] Command line: ./some_prog",
    "2026-11-27 WARN disk at 91%",
    "2026-11-27T13:55:36.123Z stdout F hello world",
    "<34>1 2026-11-27T13:55:36Z web-01 app 1234 ID47 - started",
    "key=12 the rest;",
    "10.1.2.3:443 GET /",
    "12-up",
    // AWS's example: <https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html>.
    concat!(
        "http 2018-07-02T22:23:00.186641Z app/my-loadbalancer/50dc6c495c0c9188 ",
        "192.168.131.39:2817 10.0.0.1:80 0.000 0.001 0.000 200 200 34 366 ",
        "\"GET http://www.example.com:80/ HTTP/1.1\" \"curl/7.46.0\" - - ",
        "arn:aws:elasticloadbalancing:us-east-2:123456789012:targetgroup/my-targets/73e2d6bc24d8a067 ",
        "\"Root=1-58337262-36d228ad5d99923122bbe354\" \"-\" \"-\" ",
        "0 2018-07-02T22:22:48.364000Z \"forward\" \"-\" \"-\" \"10.0.0.1:80\" \"200\" \"-\" \"-\" ",
        "TID_1234abcd5678ef90 \"-\" \"-\" \"-\""
    ),
    r#"[a key="say \"hi\" \] C:\\" x="1"] rest"#,
];

/// `line` with each edit applied: a piece put in, or a char taken out, at a
/// place given as a fraction of the length.
fn edited(line: &str, edits: &[(f64, usize, bool)]) -> String {
    let pieces = pieces();
    let mut chars: Vec<char> = line.chars().collect();
    for &(at, piece, insert) in edits {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss,
            reason = "a fraction of a short length"
        )]
        let at = ((chars.len() as f64) * at) as usize;
        if insert {
            let piece = pieces[piece % pieces.len()];
            chars.splice(at..at, piece.chars());
        } else if at < chars.len() {
            chars.remove(at);
        }
    }
    chars.into_iter().collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn edited_hits_agree_with_the_regex(
        which in 0..11usize,
        edits in prop::collection::vec((0.0..1.0f64, 0..64usize, any::<bool>()), 0..3),
    ) {
        let (pattern, parser) = compiled()[which];
        let line = edited(HITS[which], &edits);
        prop_assert_eq!(by_code(parser, line.as_bytes()), by_regex(pattern, line.as_bytes()), "{}", line);
    }

    #[test]
    fn compiled_code_agrees_with_the_regex(
        which in 0..11usize,
        body in prop::collection::vec(prop::sample::select(pieces()), 0..12),
    ) {
        let (pattern, parser) = compiled()[which];
        let line = body.concat();
        prop_assert_eq!(by_code(parser, line.as_bytes()), by_regex(pattern, line.as_bytes()), "{}", line);
    }
}

/// A line of up to 4 KB over a small alphabet that makes every adversarial
/// pattern backtrack: the work stays inside the line's budget, and the
/// answer is the regex's.
fn adversarial(which: usize, line: &str) -> Result<(), String> {
    const PATTERNS: [&str; 3] = [
        "^[a-z]*[a-z]*[a-z]*[a-z]*[a-z]*!$",
        "^%{DATA:a},%{DATA:b},%{DATA:c},%{DATA:d}!$",
        "^(?:[a-z]+ )?(?:[a-z]+ )?(?:[a-z]+ )?(?:[a-z]+ )?[a-z]+!$",
    ];
    let parsers = [
        grippo_macros::grok!("^[a-z]*[a-z]*[a-z]*[a-z]*[a-z]*!$"),
        grippo_macros::grok!("^%{DATA:a},%{DATA:b},%{DATA:c},%{DATA:d}!$"),
        grippo_macros::grok!("^(?:[a-z]+ )?(?:[a-z]+ )?(?:[a-z]+ )?(?:[a-z]+ )?[a-z]+!$"),
    ];
    let started = std::time::Instant::now();
    let steps = parsers[which].steps(line.as_bytes());
    let took = started.elapsed();
    // A hang guard: a line of 4 KB that needs seconds has lost its budget.
    if took > std::time::Duration::from_secs(5) {
        return Err(format!(
            "{} bytes took {took:?} on {}",
            line.len(),
            PATTERNS[which]
        ));
    }
    if !matches!(
        steps,
        Steps::Matched | Steps::NoMatch | Steps::Unsure | Steps::Spent
    ) {
        return Err(format!("{steps:?}"));
    }
    let (code, regex) = (
        by_code(parsers[which], line.as_bytes()),
        by_regex(PATTERNS[which], line.as_bytes()),
    );
    if code == regex {
        Ok(())
    } else {
        Err(format!(
            "{} on {:?}: code {code:?}, regex {regex:?}",
            PATTERNS[which], line
        ))
    }
}

/// A greedy run, then a field that reads the rest of the run before it misses,
/// at every place the run gives back to. Each field scan that misses pays for
/// the bytes it read, so the work stays linear in the line.
const SCAN_PATTERNS: [&str; 6] = [
    "^[a-z]*%{EMAILADDRESS}!$",
    "^[a-z0-9.-]*%{HOSTNAME}!$",
    "^[a-f0-9:]*%{IPV6}!$",
    "^[a-z0-9]*%{MAC}!$",
    "^[a-z0-9]*%{NUMBER}!$",
    "^[a-z0-9./]*%{UNIXPATH}!$",
];

/// The bytes scanners may be handed and charged for on a line: 5 a byte and
/// 1,024 over. The record's budget is 2 a byte plus 16 units a try on the
/// pattern's size, and a charge that would pass it stops the line. A miss
/// counts twice, as the slice its scanner got and as the run its charge read,
/// and the first scan of a run counts once more.
#[cfg(feature = "grok-meter")]
const READ_PER_BYTE: usize = 5;
#[cfg(feature = "grok-meter")]
const READ_SPARE: usize = 1024;

fn scan_parsers() -> [&'static Compiled; 6] {
    [
        grippo_macros::grok!("^[a-z]*%{EMAILADDRESS}!$"),
        grippo_macros::grok!("^[a-z0-9.-]*%{HOSTNAME}!$"),
        grippo_macros::grok!("^[a-f0-9:]*%{IPV6}!$"),
        grippo_macros::grok!("^[a-z0-9]*%{MAC}!$"),
        grippo_macros::grok!("^[a-z0-9]*%{NUMBER}!$"),
        grippo_macros::grok!("^[a-z0-9./]*%{UNIXPATH}!$"),
    ]
}

/// Decide `line` on pattern `which` with the regex's answer. With the `grok-meter`
/// feature, scanners are handed slices cut one byte past the run they are
/// charged for, and the bytes of those slices and of the charges' own runs
/// stay inside 5 a byte and 1,024 over.
fn scan_row(which: usize, line: &str) -> Result<(), String> {
    let parser = scan_parsers()[which];
    #[cfg(feature = "grok-meter")]
    grippo::__private::meter_reset();
    let steps = parser.steps(line.as_bytes());
    #[cfg(feature = "grok-meter")]
    {
        let read = grippo::__private::meter_read();
        let bound = READ_PER_BYTE * line.len() + READ_SPARE;
        if read > bound {
            return Err(format!(
                "{} bytes charged {read} bytes of reads on {} ({steps:?}), bound {bound}",
                line.len(),
                SCAN_PATTERNS[which]
            ));
        }
    }
    let (code, regex) = (
        by_code(parser, line.as_bytes()),
        by_regex(SCAN_PATTERNS[which], line.as_bytes()),
    );
    if code == regex {
        Ok(())
    } else {
        Err(format!(
            "{} on {} bytes: code {code:?}, regex {regex:?}, steps {steps:?}",
            SCAN_PATTERNS[which],
            line.len()
        ))
    }
}

/// The email case: 64 KB of letters with no `@`, where every give-back of the
/// run scans the rest of it for one.
#[test]
fn a_field_that_misses_after_a_long_read_pays_for_it() {
    for which in 0..SCAN_PATTERNS.len() {
        for unit in ["a", "a.", "1", "a-", "a:"] {
            let line = unit.repeat(65_536 / unit.len());
            scan_row(which, &line).unwrap_or_else(|e| panic!("{e}"));
        }
    }
}

/// A scan that succeeds at every give-back, with a continuation that fails:
/// the run of hex digits gives back one byte at a time and BASE16NUM matches from
/// each place to the end of the line, so the scans repeat and succeed. The
/// matches are counted first, so a pattern whose scans don't happen fails the
/// test, and then the bytes the scanners were handed are held to the bound.
#[cfg(feature = "grok-meter")]
#[test]
fn a_scan_that_succeeds_at_every_give_back_stays_in_the_bound() {
    const PATTERN: &str = "^[a-f]*%{BASE16NUM}!$";
    let parser = grippo_macros::grok!("^[a-f]*%{BASE16NUM}!$");
    let line = "a".repeat(8_000);
    grippo::__private::meter_reset();
    let steps = parser.steps(line.as_bytes());
    let matched = grippo::__private::meter_matched();
    let read = grippo::__private::meter_read();
    assert!(
        matched >= 100,
        "{matched} scans matched on {PATTERN} ({steps:?}), too few to bound"
    );
    let bound = READ_PER_BYTE * line.len() + READ_SPARE;
    assert!(
        read <= bound,
        "{read} bytes handed over {matched} matches, bound {bound}"
    );
    assert_eq!(
        by_code(parser, line.as_bytes()),
        by_regex(PATTERN, line.as_bytes())
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// Long runs of near-match bytes for each field, up to 64 KB, with a
    /// mutation or two inside.
    #[test]
    fn fields_that_miss_after_long_reads_stay_linear_and_agree(
        which in 0..SCAN_PATTERNS.len(),
        unit in prop::sample::select(vec!["a", "1", ".", "a.", "a-", "a:", "f0", "a/", "a@", "1.1"]),
        repeat in 1usize..65_536,
        tail in prop::sample::select(vec!["", "!", "@", "@x", "x!", ".!", " "]),
    ) {
        let line = format!("{}{tail}", unit.repeat(repeat.min(65_536 / unit.len())));
        scan_row(which, &line).map_err(TestCaseError::fail)?;
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn adversarial_patterns_on_long_lines_stay_in_budget_and_agree(
        which in 0..3usize,
        line in "[a-z ,!]{0,4096}",
    ) {
        adversarial(which, &line).map_err(TestCaseError::fail)?;
    }
}
