// Project:   grippo
// File:      crates/grippo-testkit/src/fp.rs
// Purpose:   What the false-positive counts read and the arithmetic they share
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The parts every false-positive count shares.
//!
//! The format each line file was written in, the label a labelled file gives
//! each value, the reviewer's verdicts on sampled finds, the arithmetic of
//! `docs/false-positives.md`, the corpus id and the table writer.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::ops::Range;
use std::sync::LazyLock;

use sha2::{Digest, Sha256};

use crate::corpus::{self, MANIFEST, Mode, Record, Unit};

/// A label needs this many values before its share counts.
pub const MIN_LABEL: u32 = 30;

/// The most finds of one rule a reviewer reads.
pub const SAMPLE: usize = 50;

/// True instances the scrub mix assumes per record.
pub const TRUE_PER_RECORD: f64 = 1.0 / 1000.0;

/// The value labels the labelled files give, each with what it holds.
pub const LABELS: &[(&str, &str)] = &[
    ("addr4", "an IPv4 address, as std reads one"),
    ("addr6", "an IPv6 address, as std reads one"),
    ("hostname", "a host name in a column that holds one"),
    ("port", "a port number"),
    ("count", "a count or size"),
    ("int", "a signed integer"),
    ("double", "a decimal number"),
    ("epoch", "seconds since 1970"),
    ("interval", "a duration in seconds"),
    ("status", "an HTTP status code"),
    ("method", "an HTTP method"),
    ("uripath", "a URI path"),
    ("url", "a whole URL"),
    ("useragent", "a user agent"),
    ("username", "a user name"),
    ("httpdate", "an access-log time"),
    ("iso8601", "an ISO 8601 time"),
    ("date", "a calendar date"),
    ("clock", "a time of day"),
    ("uid", "a log's own record id"),
    ("mac", "a MAC address"),
    ("email", "an email address"),
    ("enum", "a word from a fixed set"),
    ("bool", "T or F"),
    ("string", "free text"),
];

/// `bytes` as lower-case hex.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The tiers of the corpus a count reads. One value picks both the files a
/// count walks and the id it publishes, so the two can't disagree. Published
/// estimates read [`CorpusSet::Committed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorpusSet {
    /// The committed tier alone, `t1`.
    Committed,
    /// The committed and the local tier, `t1+t2`.
    WithLocal,
}

impl CorpusSet {
    /// Whether the set reads `source`.
    fn reads(self, source: &corpus::Source) -> bool {
        self == Self::WithLocal || source.mode == Mode::Committed
    }
}

/// The id of the corpus a count ran on: the tiers, an `@`, and the full
/// sha256 of a canonical encoding of every file of those tiers.
///
/// A file is encoded as what a count reads of it: its source, path, mode,
/// unit, format, tags and header lines, and the sha256 of its bytes. So a
/// changed file, a relabelled one, or a cache holding other files gives
/// another id. The docs tables show the first 8 hex digits.
///
/// # Panics
///
/// When a file of the tiers named isn't here, since a count on part of a tier
/// would name data it never read.
pub fn corpus_id(set: CorpusSet) -> String {
    let local = set == CorpusSet::WithLocal;
    let mut files = Vec::new();
    let mut named = 0;
    for s in MANIFEST.iter().filter(|s| set.reads(s)) {
        for f in &s.files {
            named += 1;
            if let Some(bytes) = corpus::load(s, f) {
                files.push((encoded(s, f), bytes));
            }
        }
    }
    assert_eq!(
        files.len(),
        named,
        "only part of the corpus is here: fetch the local tier whole, or count without it"
    );
    id_of(if local { "t1+t2" } else { "t1" }, &files)
}

/// The fields of a file a count reads, one canonical line.
fn encoded(s: &corpus::Source, f: &corpus::File) -> String {
    let mode = match s.mode {
        Mode::Committed => "committed",
        Mode::Local => "local",
    };
    let unit = match f.unit {
        Unit::Line => "line",
        Unit::File => "file",
    };
    format!(
        "{}\t{}\t{mode}\t{unit}\t{}\t{}\t{}",
        s.id,
        f.path,
        f.format.as_deref().unwrap_or("-"),
        f.tags.join(","),
        f.headers
    )
}

/// The id of `files`, each its encoded fields and its bytes, under the tier
/// label `tiers`.
fn id_of(tiers: &str, files: &[(String, Vec<u8>)]) -> String {
    let mut sorted: Vec<&(String, Vec<u8>)> = files.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut all = Sha256::new();
    all.update(tiers.as_bytes());
    all.update(b"\n");
    for (fields, bytes) in sorted {
        all.update(fields.as_bytes());
        all.update(b"\t");
        all.update(hex(&Sha256::digest(bytes)).as_bytes());
        all.update(b"\n");
    }
    format!("{tiers}@{}", hex(&all.finalize()))
}

/// Whether the cache holds the local tier.
///
/// # Panics
///
/// When it holds only part of it, as [`corpus_id`] does.
pub fn local_tier_present() -> bool {
    let local: Vec<bool> = MANIFEST
        .iter()
        .filter(|s| s.mode == Mode::Local)
        .flat_map(|s| s.files.iter().map(move |f| corpus::load(s, f).is_some()))
        .collect();
    let held = local.iter().filter(|&&h| h).count();
    assert!(
        held == 0 || held == local.len(),
        "{held} of {} local corpus files are here: fetch the local tier whole",
        local.len()
    );
    held > 0
}

/// Today's UTC date as the table writes it, or `GRIPPO_FP_DATE` when set.
pub fn today() -> String {
    std::env::var("GRIPPO_FP_DATE").unwrap_or_else(|_| {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let (y, m, d) = civil(i64::try_from(secs / 86_400).unwrap_or(0));
        format!("{y:04}-{m:02}-{d:02}")
    })
}

/// The proleptic Gregorian date `days` after 1970-01-01, by Howard Hinnant's
/// `civil_from_days` (<https://howardhinnant.github.io/date_algorithms.html>).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Labelled files whose columns give no label, each with the reason.
pub const UNLABELLED: &[(&str, &str)] = &[(
    "zeek-baselines/testing/btest/Baseline/scripts.base.protocols.dhcpv6.freebsd-ntpservers/dhcpv6.log",
    "a plain header of column names with no #types row, so no column has a declared type",
)];

/// Whether line `at` of `file` is a header or metadata line, not a record.
///
/// That is one of the leading lines its manifest entry names with `headers`, a Zeek or
/// W3C `#` line, a VPC flow log's column list, or the first line of a CSV
/// file.
pub fn is_header(file: &corpus::File, at: usize, line: &[u8]) -> bool {
    at <= file.headers
        || match file.format.as_deref().unwrap_or("") {
            "zeek" | "w3c" => line.starts_with(b"#"),
            "vpc-flow" => line.starts_with(b"version "),
            "csv" => at == 1,
            _ => false,
        }
}

/// Every line of every line file of `set` whose manifest entry names its outer
/// format, with that format and whether it is a header. A line file tagged
/// `mixed` names none, so it is left out.
fn for_each_formatted(set: CorpusSet, mut f: impl FnMut(&str, &Record<'_>, bool)) {
    for source in MANIFEST.iter().filter(|s| set.reads(s)) {
        for file in source.files.iter().filter(|f| f.unit == Unit::Line) {
            let Some(format) = file.format.as_deref() else {
                continue;
            };
            let Some(bytes) = corpus::load(source, file) else {
                continue;
            };
            for (line, text) in corpus::lines(&bytes) {
                let record = Record {
                    source: &source.id,
                    file: &file.path,
                    line,
                    bytes: text,
                    unit: Unit::Line,
                };
                f(format, &record, is_header(file, line, text));
            }
        }
    }
}

/// Every record of every line file of `set` whose manifest entry names its
/// outer format, with that format. Header and metadata lines are left out.
/// Returns how many records ran.
pub fn for_each_formatted_line(set: CorpusSet, mut f: impl FnMut(&str, &Record<'_>)) -> usize {
    let mut n = 0;
    for_each_formatted(set, |format, record, header| {
        if !header {
            f(format, record);
            n += 1;
        }
    });
    n
}

/// The label of an address column's value: `addr4` or `addr6` where std reads
/// it as one, `hostname` otherwise.
fn address(value: &[u8]) -> &'static str {
    match std::str::from_utf8(value)
        .ok()
        .and_then(|v| v.parse::<IpAddr>().ok())
    {
        Some(IpAddr::V4(_)) => "addr4",
        Some(IpAddr::V6(_)) => "addr6",
        None => "hostname",
    }
}

/// A Zeek column's label: its name where the name says more than its type,
/// else its `#types` entry. `None` for a set or vector, which joins several.
fn zeek_label(name: &str, kind: &str) -> Option<&'static str> {
    let by_name = match name.rsplit('.').next().unwrap_or(name) {
        "uid" | "fuid" | "id" => Some("uid"),
        "host" | "query" | "server_name" | "host_name" => Some("hostname"),
        "method" => Some("method"),
        "uri" => Some("uripath"),
        "user_agent" => Some("useragent"),
        "mac" | "client_mac" => Some("mac"),
        "user" | "username" => Some("username"),
        "status_code" => Some("status"),
        "mailfrom" => Some("email"),
        _ => None,
    };
    if kind == "string"
        && let Some(label) = by_name
    {
        return Some(label);
    }
    Some(match kind {
        "addr" => "addr4",
        "port" => "port",
        "count" => {
            if by_name == Some("status") {
                "status"
            } else {
                "count"
            }
        }
        "int" => "int",
        "double" => "double",
        "time" => "epoch",
        "interval" => "interval",
        "string" => "string",
        "bool" => "bool",
        "enum" => "enum",
        _ => return None,
    })
}

/// A W3C column's label from its `#Fields` name.
fn w3c_label(name: &str) -> Option<&'static str> {
    Some(match name {
        "date" => "date",
        "time" => "clock",
        "s-ip" | "c-ip" => "addr4",
        "cs-method" => "method",
        "cs-uri-stem" => "uripath",
        "s-port" => "port",
        "cs-username" => "username",
        "cs(User-Agent)" => "useragent",
        "cs(Referer)" => "url",
        "sc-status" => "status",
        "sc-substatus" | "sc-win32-status" | "time-taken" | "sc-bytes" | "cs-bytes" => "count",
        _ => return None,
    })
}

/// A line split as access, ALB and S3 logs write one: on spaces, a `"..."`
/// or `[...]` run kept as one token without its quotes or brackets.
pub fn tokens(line: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < line.len() {
        match line[i] {
            b' ' => i += 1,
            open @ (b'"' | b'[') => {
                let close = if open == b'"' { b'"' } else { b']' };
                let start = i + 1;
                let mut j = start;
                while j < line.len() && line[j] != close {
                    j += if line[j] == b'\\' { 2 } else { 1 };
                }
                out.push(&line[start..j.min(line.len())]);
                i = j + 1;
            }
            _ => {
                let start = i;
                while i < line.len() && line[i] != b' ' {
                    i += 1;
                }
                out.push(&line[start..i]);
            }
        }
    }
    out
}

/// Split a request line into its method, path and protocol labels.
fn request<'a>(text: &'a [u8], push: &mut impl FnMut(&'static str, &'a [u8])) {
    let parts: Vec<&[u8]> = text.split(|&b| b == b' ').collect();
    if let [method, target, _proto] = parts[..] {
        push("method", method);
        if target.starts_with(b"/") {
            push(
                "uripath",
                target.split(|&b| b == b'?').next().unwrap_or(target),
            );
        } else {
            push("url", target);
        }
    }
}

/// `host:port` as an address label and a port.
fn host_port<'a>(text: &'a [u8], push: &mut impl FnMut(&'static str, &'a [u8])) {
    if let Some(at) = text.iter().rposition(|&b| b == b':') {
        let host = &text[..at];
        push(address(host), host);
        push("port", &text[at + 1..]);
    }
}

/// The labelled values of one access, ALB, S3 or VPC flow line.
fn column_values<'a>(format: &str, line: &'a [u8], push: &mut impl FnMut(&'static str, &'a [u8])) {
    let t = tokens(line);
    match format {
        "access" if t.len() >= 7 => {
            push(address(t[0]), t[0]);
            push("httpdate", t[3]);
            request(t[4], push);
            push("status", t[5]);
            push("count", t[6]);
            if t.len() >= 9 {
                push("url", t[7]);
                push("useragent", t[8]);
            }
        }
        "alb" if t.len() >= 14 => {
            push("iso8601", t[1]);
            host_port(t[3], push);
            for d in &t[5..8] {
                push("double", d);
            }
            push("status", t[8]);
            push("count", t[10]);
            push("count", t[11]);
            request(t[12], push);
            push("useragent", t[13]);
        }
        "s3" if t.len() >= 17 => {
            push("httpdate", t[2]);
            push(address(t[3]), t[3]);
            request(t[8], push);
            push("status", t[9]);
            push("count", t[11]);
            push("count", t[12]);
            push("count", t[13]);
            push("useragent", t[16]);
        }
        "vpc-flow" if t.len() == 14 && t[0] != b"version" => {
            push(address(t[3]), t[3]);
            push(address(t[4]), t[4]);
            push("port", t[5]);
            push("port", t[6]);
            push("count", t[8]);
            push("count", t[9]);
            push("epoch", t[10]);
            push("epoch", t[11]);
            push("enum", t[12]);
        }
        _ => {}
    }
}

/// Every labelled value of `set`, with its label.
///
/// Each Zeek and W3C column is labelled by its header, and each access, ALB,
/// S3 and VPC flow column by the format's published list. An unset value (`-`, `(empty)`) and a Zeek value the baseline masked
/// are left out. Returns how many values it gave.
pub fn for_each_value(
    set: CorpusSet,
    mut f: impl FnMut(&'static str, &[u8], &Record<'_>),
) -> usize {
    let mut n = 0;
    let mut columns: Vec<Option<&'static str>> = Vec::new();
    let mut file_at = String::new();
    for_each_formatted(set, |format, record, _| {
        let at = format!("{}/{}", record.source, record.file);
        if at != file_at {
            file_at = at;
            columns.clear();
        }
        if UNLABELLED.iter().any(|(file, _)| *file == file_at) {
            return;
        }
        let line = record.bytes;
        let mut push = |label: &'static str, value: &[u8]| {
            if value.is_empty() || value == b"-" || value == b"(empty)" {
                return;
            }
            f(label, value, record);
            n += 1;
        };
        match format {
            "zeek" => {
                if let Some(rest) = line.strip_prefix(b"#fields\t") {
                    columns = rest.split(|&b| b == b'\t').map(|c| Some(leak(c))).collect();
                } else if let Some(rest) = line.strip_prefix(b"#types\t") {
                    columns = columns
                        .iter()
                        .zip(rest.split(|&b| b == b'\t'))
                        .map(|(name, kind)| {
                            zeek_label(name.unwrap_or(""), std::str::from_utf8(kind).unwrap_or(""))
                        })
                        .collect();
                } else if !line.starts_with(b"#") {
                    for (label, value) in columns.iter().zip(line.split(|&b| b == b'\t')) {
                        let Some(label) = *label else { continue };
                        if value.contains(&b'X') && matches!(label, "epoch" | "interval") {
                            continue;
                        }
                        let label = if label == "addr4" {
                            address(value)
                        } else {
                            label
                        };
                        push(label, value);
                    }
                }
            }
            "w3c" => {
                if let Some(rest) = line.strip_prefix(b"#Fields: ") {
                    columns = rest
                        .split(|&b| b == b' ')
                        .map(|c| w3c_label(std::str::from_utf8(c).unwrap_or("")))
                        .collect();
                } else if !line.starts_with(b"#") {
                    for (label, value) in columns.iter().zip(line.split(|&b| b == b' ')) {
                        let Some(label) = *label else { continue };
                        let label = if label == "addr4" {
                            address(value)
                        } else {
                            label
                        };
                        push(label, value);
                    }
                }
            }
            other => column_values(other, line, &mut push),
        }
    });
    n
}

/// A Zeek column name, kept for the file's lines. Names repeat across files,
/// so each distinct name is leaked once.
fn leak(name: &[u8]) -> &'static str {
    static NAMES: LazyLock<std::sync::Mutex<BTreeMap<Vec<u8>, &'static str>>> =
        LazyLock::new(Default::default);
    let mut names = NAMES.lock().expect("names");
    names
        .entry(name.to_vec())
        .or_insert_with(|| Box::leak(String::from_utf8_lossy(name).into_owned().into_boxed_str()))
}

/// What a check accepted of each label: accepted and total values.
#[derive(Debug, Default, Clone)]
pub struct Shares(pub BTreeMap<&'static str, (u32, u32)>);

impl Shares {
    /// Count one value of `label`, accepted when `accepted`.
    pub fn count(&mut self, label: &'static str, accepted: bool) {
        let e = self.0.entry(label).or_default();
        e.0 += u32::from(accepted);
        e.1 += 1;
    }
}

/// A figure on the even mix of labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mix {
    /// The figure the table prints: the bound.
    pub value: u8,
    /// From each label's share as it stands, rounded to nearest.
    pub point: u8,
    /// Accepts under labels the check doesn't name.
    pub wrong: u32,
    /// Accepts under every label counted.
    pub counted: u32,
    /// The label whose share adds most to the wrong side.
    pub worst: Option<&'static str>,
}

/// `100 x part / whole`, rounded to nearest, for a point estimate.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a share of 0 to 1 times 100"
)]
pub fn percent(part: f64, whole: f64) -> u8 {
    if whole <= 0.0 {
        return 0;
    }
    (100.0 * part / whole).round().clamp(0.0, 100.0) as u8
}

/// `100 x part / whole`, rounded up, for a bound: a bound never understates,
/// so any positive part prints at least 1.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a share of 0 to 1 times 100"
)]
pub fn percent_up(part: f64, whole: f64) -> u8 {
    if whole <= 0.0 || part <= 0.0 {
        return 0;
    }
    (100.0 * part / whole).ceil().clamp(1.0, 100.0) as u8
}

/// The one-sided risk of every bound: each is a 95% bound.
pub const ALPHA: f64 = 0.05;

/// `ln(2 pi)`.
const LN_2PI: f64 = 1.837_877_066_409_345_6;

/// Stirling's error `ln n! - ln(sqrt(2 pi n) (n / e)^n)` at whole `n` from 1:
/// exact to 15, as `scripts/fp_bounds.py` prints it, then the series of Loader,
/// "Fast and Accurate Computation of Binomial Probabilities" (2000).
fn stirlerr(n: u32) -> f64 {
    const EXACT: [f64; 15] = [
        8.106_146_679_532_726e-2,
        4.134_069_595_540_929e-2,
        2.767_792_568_499_834e-2,
        2.079_067_210_376_509_3e-2,
        1.664_469_118_982_119_2e-2,
        1.387_612_882_307_074_8e-2,
        1.189_670_994_589_177e-2,
        1.041_126_526_197_209_6e-2,
        9.255_462_182_712_733e-3,
        8.330_563_433_362_87e-3,
        7.573_675_487_951_841e-3,
        6.942_840_107_209_53e-3,
        6.408_994_188_004_207e-3,
        5.951_370_112_758_848e-3,
        5.554_733_551_962_801e-3,
    ];
    const S: [f64; 5] = [
        1.0 / 12.0,
        1.0 / 360.0,
        1.0 / 1260.0,
        1.0 / 1680.0,
        1.0 / 1188.0,
    ];
    if let Some(&e) = usize::try_from(n)
        .ok()
        .and_then(|i| i.checked_sub(1))
        .and_then(|i| EXACT.get(i))
    {
        return e;
    }
    let x = f64::from(n);
    let inv2 = 1.0 / (x * x);
    let terms = match n {
        501.. => 2,
        81.. => 3,
        36.. => 4,
        _ => 5,
    };
    S[..terms].iter().rev().fold(0.0, |acc, s| s - acc * inv2) / x
}

/// The deviance `x ln(x / m) + m - x`, as the series of Loader (2000) where
/// `x` is near `m`, so its cancellation costs nothing.
fn bd0(x: f64, m: f64) -> f64 {
    if (x - m).abs() >= 0.1 * (x + m) {
        return x.mul_add((x / m).ln(), m - x);
    }
    let v = (x - m) / (x + m);
    let (mut sum, mut odd) = ((x - m) * v, 2.0 * x * v);
    for j in 1..2000_u32 {
        odd *= v * v;
        let add = odd / f64::from(2 * j + 1);
        sum += add;
        if add.abs() <= sum.abs() * f64::EPSILON * 0.5 {
            break;
        }
    }
    sum
}

/// `ln P(X = x)` for `X ~ Binomial(n, p)` by the saddle point of Loader (2000):
/// Stirling's errors and two deviances, with no difference of large logs.
fn ln_dbinom(x: u32, n: u32, p: f64) -> f64 {
    let q = 1.0 - p;
    if x == 0 {
        return f64::from(n) * (-p).ln_1p();
    }
    if x == n {
        return f64::from(n) * p.ln();
    }
    let (xf, nf) = (f64::from(x), f64::from(n));
    let lc = stirlerr(n) - stirlerr(x) - stirlerr(n - x) - bd0(xf, nf * p) - bd0(nf - xf, nf * q);
    let lf = LN_2PI + xf.ln() + (-xf / nf).ln_1p();
    0.5f64.mul_add(-lf, lc)
}

/// The binomial terms `P(X = i)`, `X ~ Binomial(n, p)`, summed from `i = k`
/// one step at a time down to 0, or up to `n`, `p` strictly between 0 and 1.
///
/// The first term comes from [`ln_dbinom`], each next one from the last by
/// the ratio of neighbours. The sum stops once a term no longer moves it, so
/// it runs in constant memory and in steps of the spread, not of `k`.
fn binom_sum(k: u32, n: u32, p: f64, down: bool) -> f64 {
    let ln_term = ln_dbinom(k, n, p);
    let odds = p / (1.0 - p);
    let (mut term, mut sum, mut at) = (ln_term.exp(), 0.0_f64, k);
    loop {
        sum += term;
        let next = if down {
            at.checked_sub(1)
        } else {
            (at < n).then(|| at + 1)
        };
        let Some(to) = next else { break };
        term *= if down {
            f64::from(at) / (f64::from(n - to) * odds)
        } else {
            f64::from(n - at) * odds / f64::from(to)
        };
        if term <= sum * f64::EPSILON * 1e-2 {
            break;
        }
        at = to;
    }
    sum
}

/// `P(X <= k)` for `X ~ Binomial(n, p)` in constant memory: the lower tail
/// summed from `k` down when `k` is at or below the mean, else one less the
/// upper tail from `k + 1`. `(1 - p)^n` in closed form for `k = 0`.
pub fn binom_cdf(k: u32, n: u32, p: f64) -> f64 {
    if p <= 0.0 || k >= n {
        return 1.0;
    }
    if p >= 1.0 {
        return 0.0;
    }
    if k == 0 {
        return (f64::from(n) * (-p).ln_1p()).exp();
    }
    if f64::from(k) <= f64::from(n) * p {
        binom_sum(k, n, p, true).min(1.0)
    } else {
        (1.0 - binom_sum(k + 1, n, p, false)).max(0.0)
    }
}

/// `P(X >= k)` for `X ~ Binomial(n, p)`, `k` from 1: the upper tail summed
/// from `k` up when `k` is at or above the mean, else one less the CDF at
/// `k - 1`.
fn binom_tail(k: u32, n: u32, p: f64) -> f64 {
    if p <= 0.0 {
        return 0.0;
    }
    if p >= 1.0 {
        return 1.0;
    }
    if f64::from(k) >= f64::from(n) * p {
        binom_sum(k, n, p, false).min(1.0)
    } else {
        (1.0 - binom_cdf(k - 1, n, p)).max(0.0)
    }
}

/// The margin every bound is moved out by, past the float error in the CDF
/// it is searched on: this share of the nearer of `p` and `1 - p`, and one
/// float more.
pub const MARGIN: f64 = 1e-9;

/// `p` moved out by [`MARGIN`]: up when `up`, else down.
fn widened(p: f64, up: bool) -> f64 {
    let by = MARGIN * p.min(1.0 - p);
    if up {
        (p + by).next_up().min(1.0)
    } else {
        (p - by).next_down().max(0.0)
    }
}

/// The exact one-sided Clopper-Pearson upper bound on a share of `k` in `n`.
///
/// It is the least `p` the search reaches with `P(X <= k) <= alpha`, raised
/// by [`MARGIN`], so float error in the CDF can't put it on the low side. The
/// search stops when its ends are adjacent floats. 1 with nothing seen or all
/// of it taken.
///
/// # Panics
///
/// When `alpha` isn't inside (0, 1), where the search never ends.
pub fn upper(k: u32, n: u32, alpha: f64) -> f64 {
    assert!(
        alpha > 0.0 && alpha < 1.0,
        "alpha {alpha} is outside (0, 1)"
    );
    if n == 0 || k >= n {
        return 1.0;
    }
    widened(upper_searched(k, n, alpha), true)
}

/// The exact one-sided Clopper-Pearson lower bound on a share of `k` in `n`.
///
/// It is the greatest `p` the search reaches with `P(X >= k) < alpha`,
/// lowered by [`MARGIN`], so it never sits on the high side. 0 for none taken.
///
/// # Panics
///
/// When `alpha` isn't inside (0, 1), where the search never ends.
pub fn lower(k: u32, n: u32, alpha: f64) -> f64 {
    assert!(
        alpha > 0.0 && alpha < 1.0,
        "alpha {alpha} is outside (0, 1)"
    );
    if n == 0 || k == 0 {
        return 0.0;
    }
    widened(lower_searched(k, n, alpha), false)
}

/// [`upper`] before the margin, `k` below `n`.
#[expect(
    clippy::while_float,
    reason = "it steps float by float to the CDF's side"
)]
fn upper_searched(k: u32, n: u32, alpha: f64) -> f64 {
    if k == 0 {
        let mut p = -(alpha.ln() / f64::from(n)).exp_m1();
        while binom_cdf(0, n, p) > alpha {
            p = p.next_up();
        }
        while binom_cdf(0, n, p.next_down()) <= alpha {
            p = p.next_down();
        }
        return p;
    }
    let (mut lo, mut hi) = (f64::from(k) / f64::from(n), 1.0_f64);
    while lo.next_up() < hi {
        let mid = f64::midpoint(lo, hi);
        if binom_cdf(k, n, mid) > alpha {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    hi
}

/// [`lower`] before the margin, `k` from 1.
#[expect(
    clippy::while_float,
    reason = "it steps float by float to the CDF's side"
)]
fn lower_searched(k: u32, n: u32, alpha: f64) -> f64 {
    if k >= n {
        let mut p = (alpha.ln() / f64::from(n)).exp();
        while p.powf(f64::from(n)) >= alpha {
            p = p.next_down();
        }
        while p.next_up().powf(f64::from(n)) < alpha {
            p = p.next_up();
        }
        return p;
    }
    let (mut lo, mut hi) = (0.0_f64, f64::from(k) / f64::from(n));
    while lo.next_up() < hi {
        let mid = f64::midpoint(lo, hi);
        if binom_tail(k, n, mid) < alpha {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

/// The even-mix figure of a check naming `names`.
///
/// Each label of at least [`MIN_LABEL`] values weighs the same. The point is
/// the share of takes under labels it doesn't name. The bound the table
/// prints bounds each of the `m` labels at one-sided risk `ALPHA / m`
/// (Bonferroni, [`ALPHA`]), the upper bound of each wrong label's share against the
/// lower bound of each named one's, so all hold together at 95%. It then
/// combines them by the same mix and rounds up. `None` when no label it names
/// has [`MIN_LABEL`] values, or when it takes no value of any counted label.
pub fn even_mix(shares: &Shares, names: &[&str]) -> Option<Mix> {
    let kept: Vec<(&&'static str, &(u32, u32))> = shares
        .0
        .iter()
        .filter(|(_, (_, n))| *n >= MIN_LABEL)
        .collect();
    if !kept.iter().any(|(l, _)| names.contains(l)) {
        return None;
    }
    #[allow(clippy::cast_precision_loss, reason = "a handful of labels")]
    let alpha = ALPHA / kept.len() as f64;
    let (mut right, mut wrong_share, mut right_low, mut wrong_up) = (0.0, 0.0, 0.0, 0.0);
    let (mut wrong, mut counted) = (0, 0);
    let mut worst: Option<(&'static str, f64)> = None;
    for (label, &(accepted, total)) in kept {
        let share = f64::from(accepted) / f64::from(total);
        counted += accepted;
        if names.contains(label) {
            right += share;
            right_low += lower(accepted, total, alpha);
        } else {
            wrong_share += share;
            wrong_up += upper(accepted, total, alpha);
            wrong += accepted;
            if accepted > 0 && worst.is_none_or(|(_, w)| share > w) {
                worst = Some((label, share));
            }
        }
    }
    if counted == 0 {
        return None;
    }
    Some(Mix {
        value: percent_up(wrong_up, right_low + wrong_up),
        point: percent(wrong_share, right + wrong_share),
        wrong,
        counted,
        worst: worst.map(|(l, _)| l),
    })
}

/// Reviewed true finds a rule needs before its own true count replaces the
/// reference mix of one in 1,000 records.
pub const MIN_TRUE: u32 = 30;

/// A reviewed figure: the point estimate from the sample, and the one from the
/// upper bound the sample supports. The table prints the bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reviewed {
    /// From the sample's wrong share as it stands, rounded to nearest.
    pub point: u8,
    /// From the exact 95% upper bound on the sample's wrong share, rounded up.
    pub bound: u8,
}

/// The reviewed figure of a rule that matched in `finds` of `records`
/// records, whose sample of `sampled` of those records held `wrong` with at
/// least one false match.
///
/// Every count is of records, so a record with several matches counts once.
/// The true side is the rule's own true count where the sample holds
/// [`MIN_TRUE`] or more true records, else the reference of one in 1,000
/// records. A rule with no find has a point of 0, and a bound of the exact
/// upper bound on 0 of `records`, scaled to the records, against the
/// reference.
pub fn reviewed(finds: u32, sampled: u32, wrong: u32, records: usize) -> Reviewed {
    #[allow(clippy::cast_precision_loss, reason = "record counts far below 2^52")]
    let reference = records as f64 * TRUE_PER_RECORD;
    if finds == 0 {
        let n = u32::try_from(records).unwrap_or(u32::MAX);
        let w = upper(0, n, ALPHA) * f64::from(n);
        return Reviewed {
            point: 0,
            bound: percent_up(w, w + reference),
        };
    }
    let found = f64::from(finds);
    let own_true = sampled.saturating_sub(wrong) >= MIN_TRUE;
    let parts = |wrong_share: f64| {
        let w = wrong_share * found;
        let t = if own_true {
            (1.0 - wrong_share) * found
        } else {
            reference
        };
        (w, w + t)
    };
    let point = if sampled == 0 {
        1.0
    } else {
        f64::from(wrong) / f64::from(sampled)
    };
    let (w, whole) = parts(point);
    let (w_up, whole_up) = parts(upper(wrong, sampled, ALPHA));
    Reviewed {
        point: percent(w, whole),
        bound: percent_up(w_up, whole_up),
    }
}

/// The worked figure of a check gated by a keyword whose checksum or range
/// passes a share `p` of wrong candidates: one wrong candidate behind the
/// keyword for each true one.
pub fn gated(p: f64) -> u8 {
    percent(p, 1.0 + p)
}

/// A reviewer's call on one sampled find.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judgement {
    /// The find is the thing the rule names.
    True,
    /// It isn't.
    False,
    /// The text can't settle it. Counted as wrong.
    Unsure,
}

impl Judgement {
    /// The judgement a verdict cell holds: `true`, `false` or `"unsure"`.
    pub fn of(value: &toml::Value) -> Option<Self> {
        match value {
            toml::Value::Boolean(true) => Some(Self::True),
            toml::Value::Boolean(false) => Some(Self::False),
            toml::Value::String(s) if s == "unsure" => Some(Self::Unsure),
            _ => None,
        }
    }
}

/// The reviewer's verdicts, `fp_review.toml` in the corpus root.
///
/// Each sampled match is keyed as [`Review::key`] writes it, `= true` when it is the thing the rule
/// names, `false` when it isn't, `"unsure"` when the record can't settle it.
pub static VERDICTS: LazyLock<BTreeMap<String, Judgement>> = LazyLock::new(|| {
    let path = corpus::root().join("fp_review.toml");
    let body = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let table: toml::Table = body.parse().unwrap_or_else(|e| panic!("{path:?}: {e}"));
    table
        .iter()
        .map(|(k, v)| {
            let verdict = Judgement::of(v)
                .unwrap_or_else(|| panic!("fp_review.toml: {k} is not true, false or \"unsure\""));
            (k.clone(), verdict)
        })
        .collect()
});

/// One match a rule made: its key, the id of the record it sits in, and the
/// whole record.
#[derive(Debug, Clone)]
struct Match {
    key: String,
    held: String,
    record: String,
}

/// Every match of each rule, checked against the verdicts. The unit both
/// sampled and counted is the record: a record is a find when the rule
/// matches in it, and wrong when any of its matches is.
#[derive(Debug, Default)]
pub struct Review {
    matches: BTreeMap<String, Vec<Match>>,
    decided: BTreeMap<String, Decisions>,
}

/// What review made of one rule's records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    /// Records the rule matched in.
    pub finds: u32,
    /// Of those, records with every match reviewed.
    pub sampled: u32,
    /// Of those, records with a false or unsure match.
    pub wrong: u32,
    /// Of the wrong ones, those with no false match, only an unsure one.
    pub unsure: u32,
}

/// The sample order of a record: the first 8 bytes of the sha256 of its id.
fn rank(key: &str) -> u64 {
    let hash = Sha256::digest(key.as_bytes());
    u64::from_be_bytes(hash[..8].try_into().expect("8 bytes"))
}

impl Review {
    /// The key of the match at `span` of `record` by `rule`, whose definition
    /// hashes to `definition`.
    ///
    /// It holds where the match sits, the first 16 hex digits of the sha256 of
    /// the matched bytes and of the whole record the reviewer read, and the
    /// definition hash. A change anywhere in the record, or to the rule, makes
    /// another key, so the match is reviewed again, never inherited.
    pub fn key(rule: &str, definition: u64, record: &Record<'_>, span: Range<usize>) -> String {
        let bytes = record.bytes.get(span.clone()).unwrap_or_default();
        let matched = hex(&Sha256::digest(bytes)[..8]);
        let whole = hex(&Sha256::digest(record.bytes)[..8]);
        format!(
            "{}@{}-{} {rule} {matched} {whole} {definition:016x}",
            record.at(),
            span.start,
            span.end
        )
    }

    /// Note the match at `span` of `record` by `rule`, keeping the whole
    /// record so a reviewer sees all of it.
    pub fn find(&mut self, rule: &str, definition: u64, record: &Record<'_>, span: Range<usize>) {
        let bytes = record.bytes.get(span.clone()).unwrap_or_default();
        let at = format!("{}-{}", span.start, span.end);
        self.decided
            .entry(rule.to_owned())
            .or_default()
            .note(&Item::new(record, bytes, &at), true);
        self.matches
            .entry(rule.to_owned())
            .or_default()
            .push(Match {
                key: Self::key(rule, definition, record, span),
                held: format!(
                    "{} {}",
                    record.at(),
                    hex(&Sha256::digest(record.bytes)[..8])
                ),
                record: String::from_utf8_lossy(record.bytes).into_owned(),
            });
    }

    /// The digest of the matches `rule` made. On a fixed corpus the matches
    /// made settle the records left alone too.
    pub fn decisions(&self, rule: &str) -> Decisions {
        self.decided.get(rule).copied().unwrap_or_default()
    }

    /// The sample of each rule's records, up to [`SAMPLE`] picked by the hash
    /// of their id, with the verdicts on every match in them.
    ///
    /// # Errors
    ///
    /// When any match in a sampled record has no verdict, since a figure from
    /// part of a sample isn't one. Each such match comes back as its whole
    /// record, a `# | ` comment line to each record line, then the line to
    /// add, marked unsure until a reviewer decides.
    pub fn verdicts(&self) -> Result<BTreeMap<String, Verdict>, Vec<String>> {
        self.verdicts_from(&VERDICTS)
    }

    /// [`Review::verdicts`] against the verdicts `held`.
    fn verdicts_from(
        &self,
        held: &BTreeMap<String, Judgement>,
    ) -> Result<BTreeMap<String, Verdict>, Vec<String>> {
        let mut out = BTreeMap::new();
        let mut missing = Vec::new();
        for (rule, matches) in &self.matches {
            let mut records: BTreeMap<&str, Vec<&Match>> = BTreeMap::new();
            for m in matches {
                let keys = records.entry(&m.held).or_default();
                if !keys.iter().any(|k| k.key == m.key) {
                    keys.push(m);
                }
            }
            let mut sample: Vec<(&str, Vec<&Match>)> = records.into_iter().collect();
            sample.sort_by_key(|(id, _)| rank(id));
            let mut v = Verdict {
                finds: u32::try_from(sample.len()).unwrap_or(u32::MAX),
                sampled: 0,
                wrong: 0,
                unsure: 0,
            };
            for (_, in_record) in sample.iter().take(SAMPLE) {
                let judged: Vec<Option<Judgement>> = in_record
                    .iter()
                    .map(|m| held.get(&m.key).copied())
                    .collect();
                for (m, _) in in_record.iter().zip(&judged).filter(|(_, j)| j.is_none()) {
                    let mut shown = String::new();
                    for line in m.record.lines() {
                        let _ = writeln!(shown, "# | {line}");
                    }
                    let _ = write!(shown, "{:?} = \"unsure\"", m.key);
                    missing.push(shown);
                }
                let false_match = judged.contains(&Some(Judgement::False));
                let unsure = judged.contains(&Some(Judgement::Unsure));
                v.sampled += 1;
                v.wrong += u32::from(false_match || unsure);
                v.unsure += u32::from(unsure && !false_match);
            }
            out.insert(rule.clone(), v);
        }
        if missing.is_empty() {
            Ok(out)
        } else {
            Err(missing)
        }
    }
}

/// One row of a lane's table, as `crates/grippo/src/sub/core/fp/<kind>.tsv` holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub name: String,
    pub value: u8,
    pub method: &'static str,
    pub basis: &'static str,
    pub wrong: u32,
    pub counted: u32,
    pub corpus: String,
    pub date: String,
    pub definition: Option<u64>,
    pub note: String,
}

impl Row {
    /// The row as one tab-separated line, an empty cell written `-`.
    pub fn line(&self) -> String {
        let dash = |s: &str| {
            if s.is_empty() {
                "-".to_owned()
            } else {
                s.replace(['\t', '\n'], " ")
            }
        };
        let definition = self
            .definition
            .map_or_else(|| "-".to_owned(), |h| format!("{h:016x}"));
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{definition}\t{}",
            self.name,
            self.value,
            self.method,
            dash(self.basis),
            self.wrong,
            self.counted,
            dash(&self.corpus),
            dash(&self.date),
            dash(&self.note)
        )
    }
}

/// The header every lane's table starts with.
pub const HEADER: &str =
    "check\tvalue\tmethod\tbasis\twrong\tcounted\tcorpus\tdate\tdefinition\tnote";

/// Where the table `file` (`field.tsv`) sits.
pub fn table_path(file: &str) -> std::path::PathBuf {
    crate::repo()
        .join("crates/grippo/src/sub/core/fp")
        .join(file)
}

/// `rows` as the table file holds them.
fn table_text(rows: &[Row]) -> String {
    let mut text = String::from(HEADER);
    text.push('\n');
    for r in rows {
        text.push_str(&r.line());
        text.push('\n');
    }
    text
}

/// Whether the `GRIPPO_FP_OUT` value `out` asks for the lane of `table`: it
/// names `all`, the table, or its counts file. One answer writes every file of
/// the lane, or none.
fn lane_named(out: Option<&str>, table: &str) -> bool {
    let counts = sidecar(table);
    out.is_some_and(|v| {
        v.split(',')
            .any(|f| f == "all" || f == table || f == counts)
    })
}

/// Whether this count run writes the lane of `table`.
pub fn lane_writes(table: &str) -> bool {
    lane_named(std::env::var("GRIPPO_FP_OUT").ok().as_deref(), table)
}

/// One item a check decides on, hashed once however many checks read it:
/// the sha256 of where it sits, its bytes and its label.
pub struct Item([u8; 32]);

impl Item {
    /// The item `value`, labelled `label`, read from `record`.
    pub fn new(record: &Record<'_>, value: &[u8], label: &str) -> Self {
        let mut h = Sha256::new();
        h.update(record.at().as_bytes());
        h.update([0]);
        h.update(value);
        h.update([0]);
        h.update(label.as_bytes());
        let mut out = [0; 32];
        out.copy_from_slice(&h.finalize());
        Self(out)
    }

    /// An item made up for a check rather than read from the corpus, as a
    /// random candidate.
    pub fn made(value: &[u8], label: &str) -> Self {
        Self::new(
            &Record {
                source: "",
                file: "",
                line: 0,
                bytes: b"",
                unit: Unit::Line,
            },
            value,
            label,
        )
    }
}

/// A fixed probe set a check's results are digested on, so a change in what
/// it matches shows even where the corpus has no value it now treats apart.
///
/// It holds `random` strings of 1 to 24 bytes drawn from `alphabet` by a
/// fixed seed, and each of `seen` cut at its middle, cut before its last
/// byte, missing its first byte, set between spaces, and set before a comma.
pub fn probes(seen: &[&[u8]], alphabet: &[u8], random: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(random + 5 * seen.len());
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % 1_000_003).unwrap_or(0)
    };
    for _ in 0..random {
        let len = 1 + next() % 24;
        out.push(
            (0..len)
                .map(|_| alphabet[next() % alphabet.len()])
                .collect(),
        );
    }
    for v in seen {
        out.push(v[..v.len() / 2].to_vec());
        out.push(v[..v.len().saturating_sub(1)].to_vec());
        out.push(v.get(1..).unwrap_or_default().to_vec());
        out.push([b" ", *v, b" "].concat());
        out.push([*v, b","].concat());
    }
    out
}

/// A check's decisions over the corpus, as a digest of the set of (where,
/// value, label, taken) that no order of reading changes.
///
/// Each decision adds one half of its item's hash, the first when the check
/// took it and the second when it didn't, wrapping at 2^128. So the digest
/// moves when the check takes one value and drops another under the same
/// label, which per-label counts can't see.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Decisions(u128);

impl Decisions {
    /// Add the check's call on `item`: `taken` or not.
    pub fn note(&mut self, item: &Item, taken: bool) {
        let half = if taken { &item.0[..16] } else { &item.0[16..] };
        self.0 = self
            .0
            .wrapping_add(u128::from_be_bytes(half.try_into().expect("16 bytes")));
    }

    /// Add the check's result on a probe `item` as `code`: 0 for no match, or
    /// a match length plus 1. A result moves the digest by the item's hash
    /// times an odd number of its own, so any changed result on a fixed probe
    /// set moves it.
    pub fn note_result(&mut self, item: &Item, code: u64) {
        let h = u128::from_be_bytes(item.0[..16].try_into().expect("16 bytes"));
        self.0 = self
            .0
            .wrapping_add(h.wrapping_mul(u128::from(code).wrapping_mul(2).wrapping_add(1)));
    }

    /// Add `other`'s decisions, as for a figure over several checks.
    pub const fn merge(&mut self, other: Self) {
        self.0 = self.0.wrapping_add(other.0);
    }

    /// The digest as 32 hex digits.
    pub fn hex(self) -> String {
        format!("{:032x}", self.0)
    }
}

/// What a lane's estimates were computed from: the corpus id, per check and
/// label the values taken and the values seen, and per check the digest of
/// its decisions.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Counts {
    pub corpus: String,
    pub checks: BTreeMap<String, BTreeMap<String, (u32, u32)>>,
    pub decisions: BTreeMap<String, String>,
}

/// The line that starts the decision digests in a `.counts.tsv` file.
const DECISIONS: &str = "check\tdecisions";

/// The line that starts the per-label counts in a `.counts.tsv` file.
const COUNTS_HEADER: &str = "check\tlabel\ttaken\ttotal";

/// The start of the line in a `.counts.tsv` file that names the generation of
/// the table written with it.
const GENERATION: &str = "table\t";

impl Counts {
    /// Note `taken` of `total` under `label` for `check`.
    pub fn set(&mut self, check: &str, label: &str, taken: u32, total: u32) {
        self.checks
            .entry(check.to_owned())
            .or_default()
            .insert(label.to_owned(), (taken, total));
    }

    /// Note the digest of `check`'s decisions.
    pub fn decided(&mut self, check: &str, decisions: Decisions) {
        self.decisions.insert(check.to_owned(), decisions.hex());
    }

    /// The counts as the `.counts.tsv` file holds them.
    fn text(&self) -> String {
        let mut text = format!("corpus\t{}\n{COUNTS_HEADER}\n", self.corpus);
        for (check, labels) in &self.checks {
            for (label, (taken, total)) in labels {
                let _ = writeln!(text, "{check}\t{label}\t{taken}\t{total}");
            }
        }
        let _ = writeln!(text, "{DECISIONS}");
        for (check, digest) in &self.decisions {
            let _ = writeln!(text, "{check}\t{digest}");
        }
        text
    }

    /// The counts `body`, a `.counts.tsv` file's text, holds.
    fn parse(body: &str) -> Self {
        let mut lines = body.lines();
        let mut out = Self {
            corpus: lines
                .next()
                .and_then(|l| l.strip_prefix("corpus\t"))
                .unwrap_or("")
                .to_owned(),
            ..Self::default()
        };
        let mut digests = false;
        for line in lines {
            if line == DECISIONS {
                digests = true;
                continue;
            }
            if line.starts_with(GENERATION) || line == COUNTS_HEADER {
                continue;
            }
            match line.split('\t').collect::<Vec<_>>()[..] {
                [check, digest] if digests => {
                    out.decisions.insert(check.to_owned(), digest.to_owned());
                }
                [check, label, taken, total] if !digests => out.set(
                    check,
                    label,
                    taken.parse().unwrap_or(u32::MAX),
                    total.parse().unwrap_or(u32::MAX),
                ),
                _ => {}
            }
        }
        out
    }

    /// Each way this recount differs from the counts `held`: a check that now
    /// takes other values than its estimate was computed from, so the estimate
    /// is stale until the lane counts again.
    fn differences(&self, held: &Self) -> Vec<String> {
        let mut diffs = Vec::new();
        if held.corpus != self.corpus {
            diffs.push(format!("corpus {} is now {}", held.corpus, self.corpus));
        }
        let checks: std::collections::BTreeSet<&String> =
            held.checks.keys().chain(self.checks.keys()).collect();
        for check in checks {
            let (old, new) = (held.checks.get(check), self.checks.get(check));
            if old != new {
                diffs.push(format!("{check}: {old:?} is now {new:?}"));
            }
        }
        let decided: std::collections::BTreeSet<&String> =
            held.decisions.keys().chain(self.decisions.keys()).collect();
        for check in decided {
            let (old, new) = (held.decisions.get(check), self.decisions.get(check));
            if old != new {
                diffs.push(format!(
                    "{check} decides other values: {old:?} is now {new:?}"
                ));
            }
        }
        diffs
    }
}

/// The counts file beside the table `table`: `field.counts.tsv` for
/// `field.tsv`.
fn sidecar(table: &str) -> String {
    format!("{}.counts.tsv", table.trim_end_matches(".tsv"))
}

/// Every lane's normal test calls this: the recount `counts` must match the
/// committed counts beside `table`, and `rows`, the table the recount gives,
/// must match the committed table cell for cell.
///
/// A row keeps its committed date, the one cell a recount can't give. So a
/// stale value, method, count, corpus id, definition or note fails here, and
/// so does a row added or dropped.
pub fn assert_published(table: &str, rows: &[Row], counts: &Counts) {
    if let Err(e) = published_in(&table_dir(), table, rows, counts) {
        panic!("{e}\ncount the lane again with GRIPPO_FP_OUT");
    }
}

/// [`assert_published`] on the files in `dir`, as a result. The generation
/// check and both compares read the same bytes, so a write landing between
/// them can't pass.
fn published_in(
    dir: &std::path::Path,
    table: &str,
    rows: &[Row],
    counts: &Counts,
) -> Result<(), String> {
    let (held, counts_text) = pair_holds(dir, table)?;
    let stale = counts.differences(&Counts::parse(&counts_text));
    if !stale.is_empty() {
        return Err(format!(
            "{} is stale, so its estimates are:\n{}",
            sidecar(table),
            stale.join("\n")
        ));
    }
    let held: BTreeMap<&str, &str> = held
        .lines()
        .skip(1)
        .filter_map(|l| Some((l.split('\t').next()?, l)))
        .collect();
    let mut diffs = Vec::new();
    for r in rows {
        let date = held
            .get(r.name.as_str())
            .and_then(|l| l.split('\t').nth(7))
            .unwrap_or("-");
        let row = Row {
            date: date.to_owned(),
            ..r.clone()
        }
        .line();
        match held.get(r.name.as_str()) {
            Some(l) if *l == row => {}
            Some(l) => diffs.push(format!("{l}\n  is now\n{row}")),
            None => diffs.push(format!("{} has no row", r.name)),
        }
    }
    for name in held.keys() {
        if !rows.iter().any(|r| r.name == *name) {
            diffs.push(format!("{name} is no longer counted"));
        }
    }
    if diffs.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{table} isn't what its recount gives:\n{}",
            diffs.join("\n")
        ))
    }
}

/// The generation of a pair: the first 16 hex digits of the sha256 of the
/// table's text, a zero byte, and the counts file's text without its
/// generation line. The counts file names it, so a table and counts from two
/// writes, or a counts file edited after its write, don't pass as a pair.
/// The core module's table test computes it the same way.
fn generation(table_text: &str, counts_payload: &str) -> String {
    let mut h = Sha256::new();
    h.update(table_text.as_bytes());
    h.update([0]);
    h.update(counts_payload.as_bytes());
    hex(&h.finalize()[..8])
}

/// A counts file's text with its generation line taken out, and the
/// generation it names.
fn split_generation(counts_text: &str) -> (String, Option<&str>) {
    let mut named = None;
    let mut payload = String::new();
    for line in counts_text.split_inclusive('\n') {
        match line.strip_prefix(GENERATION) {
            Some(g) => named = Some(g.trim_end_matches('\n')),
            None => payload.push_str(line),
        }
    }
    (payload, named)
}

/// Where the tables sit.
fn table_dir() -> std::path::PathBuf {
    table_path("")
}

/// Write `table_text` as `table` in `dir` and `counts` beside it, naming the
/// pair's generation: each to a temporary file in `dir` first, then each
/// renamed into place. `stop_between` stops after the first rename, as a
/// crash would.
fn publish_in(
    dir: &std::path::Path,
    table: &str,
    table_text: &str,
    counts: &Counts,
    stop_between: bool,
) -> std::io::Result<()> {
    let payload = counts.text();
    let generation = generation(table_text, &payload);
    let counts_file = sidecar(table);
    let mut counts_text = payload;
    let corpus_end = counts_text.find('\n').map_or(0, |i| i + 1);
    counts_text.insert_str(corpus_end, &format!("{GENERATION}{generation}\n"));
    let staged = |file: &str| dir.join(format!(".{file}.{generation}.tmp"));
    std::fs::write(staged(table), table_text)?;
    std::fs::write(staged(&counts_file), counts_text)?;
    std::fs::rename(staged(table), dir.join(table))?;
    if stop_between {
        return Ok(());
    }
    std::fs::rename(staged(&counts_file), dir.join(&counts_file))
}

/// The text of `table` in `dir` and of the counts beside it, each read once,
/// when they come from one write: the counts file names the generation of the
/// table and of its own payload as they stand.
fn pair_holds(dir: &std::path::Path, table: &str) -> Result<(String, String), String> {
    let text = std::fs::read_to_string(dir.join(table)).map_err(|e| format!("{table}: {e}"))?;
    let counts_file = sidecar(table);
    let counts = std::fs::read_to_string(dir.join(&counts_file))
        .map_err(|e| format!("{counts_file}: {e}"))?;
    let (payload, named) = split_generation(&counts);
    let want = generation(&text, &payload);
    if named == Some(want.as_str()) {
        Ok((text, counts))
    } else {
        Err(format!(
            "{counts_file} names generation {named:?}, but the pair as it stands is {want}: they come from two writes"
        ))
    }
}

/// Every lane's count run calls this: write `rows` as `table` and `counts`
/// beside it, the same values [`assert_published`] checks.
///
/// It prints the table either way, and writes the table and its counts
/// together when [`lane_writes`] says so, never one without the other.
pub fn write_published(table: &str, rows: &[Row], counts: &Counts) {
    let text = table_text(rows);
    println!("{table}:\n{text}");
    if lane_writes(table) {
        publish_in(&table_dir(), table, &text, counts, false)
            .unwrap_or_else(|e| panic!("{table}: {e}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_arithmetic_matches_the_docs() {
        assert_eq!(gated(1.0 / 11.0), 8);
        assert_eq!(gated(0.126), 11);
        assert_eq!(gated(0.889), 47);
        assert_eq!(reviewed(0, 0, 0, 85_900), Reviewed { point: 0, bound: 4 });
        assert_eq!(reviewed(42, 18, 18, 85_900).point, 33);
        assert_eq!(reviewed(1566, 50, 50, 85_900).point, 95);
        let mut s = Shares::default();
        for (label, accepted, total) in [("port", 30, 30), ("status", 30, 30), ("count", 0, 30)] {
            for i in 0..total {
                s.count(label, i < accepted);
            }
        }
        let mix = even_mix(&s, &["port"]).expect("port has 30");
        assert_eq!(
            (mix.point, mix.value, mix.wrong, mix.counted, mix.worst),
            (50, 57, 30, 60, Some("status")),
            "3 labels at risk 0.05/3: status 1 and count 0.128 up, port 0.872 down"
        );
        let alone = even_mix(&s, &["port", "status"]).expect("named");
        assert_eq!(
            (alone.point, alone.value, alone.wrong),
            (0, 7, 0),
            "count 0 of 30 up to 0.128, against two labels at 0.872"
        );
        assert_eq!(even_mix(&s, &["uid"]), None);
    }

    /// The zero-error floor is each wrong label's own: 0 takes of 30 values of
    /// a wrong label, bounded at risk 0.025 for two labels, rule out no more
    /// than 11.6% of it, however many true takes the named label has.
    #[test]
    fn a_bound_comes_from_each_label() {
        let mut s = Shares::default();
        for _ in 0..10_000 {
            s.count("addr4", true);
        }
        for _ in 0..30 {
            s.count("string", false);
        }
        let mix = even_mix(&s, &["addr4"]).expect("named");
        assert_eq!((mix.point, mix.value), (0, 11), "{mix:?}");
    }

    /// Every bound sits past the exact one, the root of the binomial CDF that
    /// `scripts/fp_bounds.py` finds in 80-digit decimals, rounded here to the
    /// nearest float: past it, and by no more than twice the margin and a few
    /// floats. The cases run from 1 to `u32::MAX` values, with small, central
    /// and near-`n` takes, at 0.05 and at a Bonferroni share of it.
    #[test]
    fn the_bound_is_past_the_exact_one() {
        const BIG: u32 = u32::MAX;
        let past = |got: f64, want: f64, side: f64| {
            let gap = side * (got - want);
            let room = (8.0 * f64::EPSILON).mul_add(want, 2.0 * MARGIN * want.min(1.0 - want));
            gap > 0.0 && gap <= room
        };
        for (k, n, alpha, want) in [
            (0, 1, 0.05, 0.95),
            (0, 2, 0.05, 7.763_932_022_500_21e-1),
            (0, 6, 0.05, 3.930_377_689_970_827_7e-1),
            (0, 50, 0.05, 5.815_507_911_697_227e-2),
            (0, 1000, 0.05, 2.991_249_545_095_296e-3),
            (1, 10, 0.05, 3.941_633_024_365_048e-1),
            (5, 10, 0.05, 7.775_588_989_918_709e-1),
            (32, 50, 0.05, 7.527_941_063_828_627e-1),
            (48, 50, 0.05, 9.928_462_804_687_062e-1),
            (3, 200, 0.05, 3.830_970_849_856_935e-2),
            (1, 50, 0.05, 9.139_813_071_969_739e-2),
            (500, 1000, 0.05, 5.264_822_687_643_088e-1),
            (30, 59_068, 0.05, 6.888_133_196_128_585e-4),
            (3, BIG, 0.05, 1.805_288_839_490_887_3e-9),
            (30, BIG, 0.05, 9.473_997_064_233_439e-9),
            (500_000, 1_000_000, 0.05, 5.008_229_260_505_229e-1),
            (BIG - 3, BIG, 0.05, 9.999_999_998_096_164e-1),
            (5, 10, 0.002, 8.954_605_371_004_948e-1),
            (500_000, 1_000_000, 0.002, 5.014_395_775_265_861e-1),
        ] {
            let got = upper(k, n, alpha);
            assert!(past(got, want, 1.0), "upper {k} of {n} at {alpha}: {got}");
            assert!(
                binom_cdf(k, n, got) <= alpha,
                "upper {k} of {n} at {alpha} is low"
            );
        }
        for (k, n, alpha, want) in [
            (48, 50, 0.05, 8.793_858_445_779_559e-1),
            (5, 5, 0.05, 5.492_802_716_530_589e-1),
            (1, 10, 0.05, 5.116_196_891_823_701e-3),
            (500, 1000, 0.05, 4.735_177_312_356_912e-1),
            (3, BIG, 0.05, 1.903_836_260_239_787e-10),
            (500_000, 1_000_000, 0.05, 4.991_770_739_494_771e-1),
            (BIG - 3, BIG, 0.05, 9.999_999_981_947_112e-1),
            (48, 50, 0.002, 8.087_537_282_036_092e-1),
        ] {
            let got = lower(k, n, alpha);
            assert!(past(got, want, -1.0), "lower {k} of {n} at {alpha}: {got}");
        }
        assert_eq!((upper(5, 5, ALPHA), lower(0, 5, ALPHA)), (1.0, 0.0));
        let huge = upper(0, BIG, ALPHA);
        assert!(past(huge, 6.974_982_733_853_93e-10, 1.0), "{huge}");
        assert!(binom_cdf(0, BIG, huge) <= ALPHA);
    }

    /// The margin moves no printed figure: each reference bound, as a percent,
    /// rounds up to the same whole number with and without it.
    #[test]
    fn the_margin_moves_no_printed_figure() {
        for (k, n) in [(0, 30), (0, 1000), (3, 200), (32, 50), (1, 59_068)] {
            let with = upper(k, n, ALPHA);
            let without = upper_searched(k, n, ALPHA);
            assert_eq!(
                percent_up(with, 1.0),
                percent_up(without, 1.0),
                "{k} of {n}"
            );
        }
    }

    /// A count of 10^8 bounds in constant memory and well under a second.
    #[test]
    fn a_large_count_bounds_quickly() {
        let started = std::time::Instant::now();
        let (k, n) = (100_000_000, 200_000_000);
        let up = upper(k, n, ALPHA);
        let low = lower(k, n, ALPHA);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert!(up > 0.5 && up < 0.5001, "{up}");
        assert!(low < 0.5 && low > 0.4999, "{low}");
        assert!(binom_cdf(k, n, up) <= ALPHA);
    }

    /// `ln` of each `P(X = i)`, `i` from 0 to `n`, for `X ~ Binomial(n, p)`,
    /// summed term by term apart from the incomplete beta.
    fn ln_pmfs(n: u32, p: f64) -> Vec<f64> {
        let (lp, lq) = (p.ln(), (-p).ln_1p());
        let mut ln_choose = 0.0;
        (0..=n)
            .map(|i| {
                if i > 0 {
                    ln_choose += f64::from(n - i + 1).ln() - f64::from(i).ln();
                }
                f64::from(n - i).mul_add(lq, f64::from(i).mul_add(lp, ln_choose))
            })
            .collect()
    }

    /// For every n in a grid up to 200 and every share p, the bound covers p
    /// with probability at least 95%, summed exactly from the binomial.
    #[test]
    fn the_exact_bound_covers_95_percent() {
        for n in [1, 2, 3, 5, 8, 13, 21, 34, 50, 89, 144, 200] {
            let bounds: Vec<f64> = (0..=n).map(|k| upper(k, n, ALPHA)).collect();
            for step in 1..100 {
                let p = f64::from(step) / 100.0;
                let pmfs = ln_pmfs(n, p);
                let covered: f64 = bounds
                    .iter()
                    .zip(&pmfs)
                    .filter(|(bound, _)| **bound >= p)
                    .map(|(_, ln_pmf)| ln_pmf.exp())
                    .sum();
                assert!(covered >= 0.95 - 1e-12, "n {n} p {p}: {covered}");
            }
        }
    }

    /// The tail sums agree with every term summed apart, on both sides of the
    /// mean, to 1e-12 of the larger.
    #[test]
    fn the_cdf_matches_every_term_summed() {
        for n in [1, 2, 5, 13, 50, 144, 200] {
            for step in [1, 7, 30, 50, 70, 93, 99] {
                let p = f64::from(step) / 100.0;
                let pmfs: Vec<f64> = ln_pmfs(n, p).iter().map(|t| t.exp()).collect();
                for k in 0..n {
                    let want: f64 = pmfs[..=k as usize].iter().sum();
                    let got = binom_cdf(k, n, p);
                    assert!(
                        (got - want).abs() <= 1e-12_f64.mul_add(want, 1e-15),
                        "{k} of {n} at {p}: {got} {want}"
                    );
                    if k > 0 {
                        let tail: f64 = pmfs[k as usize..].iter().sum();
                        let got = binom_tail(k, n, p);
                        assert!(
                            (got - tail).abs() <= 1e-12_f64.mul_add(tail, 1e-15),
                            "tail {k} of {n} at {p}: {got} {tail}"
                        );
                    }
                }
            }
        }
    }

    /// A bound rounds up, so a positive bound never prints 0, and a point
    /// rounds to nearest.
    #[test]
    fn a_bound_never_prints_0() {
        assert_eq!(reviewed(1, 1, 0, 1_000_000).bound, 1);
        assert_eq!(percent_up(1.0, 1000.0), 1);
        assert_eq!(percent_up(0.0, 1000.0), 0);
        assert_eq!(percent_up(6.0, 100.0), 6, "a whole number stays");
        assert_eq!(percent(1.0, 1000.0), 0);
    }

    /// A check seen taking no value at all has no figure, not 0.
    #[test]
    fn a_check_that_takes_nothing_has_no_figure() {
        let mut s = Shares::default();
        for label in ["port", "status"] {
            for _ in 0..40 {
                s.count(label, false);
            }
        }
        assert_eq!(even_mix(&s, &["port"]), None);
    }

    /// 50 reviewed finds, all true, rule out a wrong share over 5.8%, so
    /// 10,000 finds read 0 at the point and 6 at the bound.
    #[test]
    fn a_reviewed_bound_comes_from_the_sample() {
        let r = reviewed(10_000, 50, 0, 85_900);
        assert_eq!((r.point, r.bound), (0, 6));
        let one = reviewed(10_000, 50, 1, 85_900);
        assert!(one.bound > one.point && one.bound >= 10, "{one:?}");
        assert_eq!(
            reviewed(10, 0, 0, 85_900).bound,
            percent_up(10.0, 10.0 + 85.9)
        );
    }

    /// The rule's own true count replaces the reference only from 30 reviewed
    /// true finds.
    #[test]
    fn thirty_true_finds_replace_the_reference_mix() {
        let below = reviewed(1000, 29, 0, 1_000_000);
        assert_eq!(below.point, 0);
        assert_eq!(
            below.bound, 9,
            "29 true: 0 of 29 bounds at 9.8%, so 98 against the reference 1000"
        );
        assert_eq!(
            reviewed(1000, 30, 0, 1_000_000).bound,
            10,
            "30 true: its own"
        );
        let few_true = reviewed(100, 40, 20, 1_000_000);
        assert_eq!(
            few_true.point,
            percent(50.0, 1050.0),
            "20 true: the reference"
        );
    }

    /// A changed file, a relabelled one or another file set gives another id,
    /// and the id keeps the whole hash.
    #[test]
    fn a_corpus_id_follows_the_bytes_and_the_labels() {
        let a = vec![
            (
                "s\ta\tcommitted\tline\tsyslog\tsyslog\t0".to_owned(),
                b"one".to_vec(),
            ),
            (
                "s\tb\tcommitted\tline\t-\tmixed\t0".to_owned(),
                b"two".to_vec(),
            ),
        ];
        let mut bytes = a.clone();
        bytes[1].1 = b"Two".to_vec();
        let mut labels = a.clone();
        labels[0].0 = "s\ta\tcommitted\tline\tkv\tsyslog\t0".to_owned();
        let mut unit = a.clone();
        unit[0].0 = "s\ta\tcommitted\tfile\tsyslog\tsyslog\t0".to_owned();
        let reversed: Vec<(String, Vec<u8>)> = a.iter().rev().cloned().collect();
        let id = id_of("t1", &a);
        assert_eq!(id, id_of("t1", &reversed));
        for other in [&bytes, &labels, &unit] {
            assert_ne!(id, id_of("t1", other));
        }
        assert_ne!(id, id_of("t1", &a[..1]));
        assert_ne!(id[3..], id_of("t1+t2", &a)[6..], "the tiers are hashed too");
        assert_eq!(id.len(), "t1@".len() + 64, "{id}");
    }

    /// Counts read back as written, and a recount that differs names each
    /// change.
    #[test]
    fn counts_read_back_and_name_a_change() {
        let mut c = Counts {
            corpus: "t1@00".into(),
            ..Counts::default()
        };
        c.set("field.IPV4", "addr4", 10, 12);
        c.set("field.IPV4", "string", 0, 40);
        c.decided("field.IPV4", Decisions(7));
        assert_eq!(Counts::parse(&c.text()), c);
        let mut moved = c.clone();
        moved.set("field.IPV4", "string", 1, 40);
        assert_ne!(Counts::parse(&moved.text()), c);
        let mut swapped = c.clone();
        swapped.decided("field.IPV4", Decisions(8));
        assert_ne!(Counts::parse(&swapped.text()), c);
    }

    /// The digest of a check's decisions holds whatever order it reads in,
    /// and moves when it takes one value and drops another of the same label.
    #[test]
    fn decisions_follow_the_values_not_the_order() {
        let record = Record {
            source: "s",
            file: "f",
            line: 1,
            bytes: b"x",
            unit: Unit::Line,
        };
        let (a, b) = (
            Item::new(&record, b"1", "port"),
            Item::new(&record, b"2", "port"),
        );
        let digest = |calls: &[(&Item, bool)]| {
            let mut d = Decisions::default();
            for (item, taken) in calls {
                d.note(item, *taken);
            }
            d
        };
        let one = digest(&[(&a, true), (&b, false)]);
        assert_eq!(one, digest(&[(&b, false), (&a, true)]));
        assert_ne!(
            one,
            digest(&[(&a, false), (&b, true)]),
            "same counts, other values"
        );
        assert_ne!(
            Item::new(&record, b"1", "port").0,
            Item::new(&record, b"1", "count").0
        );
        let result = |code: u64| {
            let mut d = Decisions::default();
            d.note_result(&a, code);
            d.note_result(&b, 0);
            d
        };
        assert_ne!(result(3), result(4), "a match one byte longer");
        assert_ne!(result(0), result(1), "no match against an empty one");
    }

    /// A match's key names its span, its bytes, its whole record and its
    /// rule's definition, so a changed record or rule is reviewed again.
    #[test]
    fn a_verdict_key_follows_the_match() {
        let record = |bytes: &'static [u8]| Record {
            source: "s",
            file: "f",
            line: 3,
            bytes,
            unit: Unit::Line,
        };
        let one = Review::key("r", 7, &record(b"key=abcd1234"), 4..12);
        assert!(one.starts_with("s/f:3@4-12 r "), "{one}");
        assert_ne!(one, Review::key("r", 7, &record(b"key=abcd1235"), 4..12));
        assert_ne!(
            one,
            Review::key("r", 7, &record(b"pin=abcd1234"), 4..12),
            "the same matched bytes in a changed record are reviewed again"
        );
        assert_ne!(one, Review::key("r", 8, &record(b"key=abcd1234"), 4..12));
        assert_ne!(one, Review::key("r", 7, &record(b"key=abcd1234"), 0..3));
        let mut review = Review::default();
        review.find("r", 7, &record(b"a=x1 b=x1"), 2..4);
        review.find("r", 7, &record(b"a=x1 b=x1"), 7..9);
        review.find("r", 7, &record(b"a=y1"), 2..4);
        let missing = review
            .verdicts_from(&BTreeMap::new())
            .expect_err("none judged");
        assert_eq!(missing.len(), 3, "each match is a line to review");
        let all_true: BTreeMap<String, Judgement> = review.matches["r"]
            .iter()
            .map(|m| (m.key.clone(), Judgement::True))
            .collect();
        assert_eq!(
            review.verdicts_from(&all_true).expect("all judged")["r"],
            Verdict {
                finds: 2,
                sampled: 2,
                wrong: 0,
                unsure: 0
            },
            "two matches in one record are one find"
        );
    }

    /// No figure comes from a sample with a match unjudged: 30 true records
    /// and 20 that each hold a false match and an unjudged one give no
    /// verdict, and once judged, 20 wrong of 50.
    #[test]
    fn a_sample_with_a_match_unjudged_gives_no_figure() {
        let lines: Vec<String> = (0..50).map(|i| format!("k=v{i} k=w{i}")).collect();
        let mut review = Review::default();
        let mut held = BTreeMap::new();
        for (i, line) in lines.iter().enumerate() {
            let record = Record {
                source: "s",
                file: "f",
                line: i + 1,
                bytes: line.as_bytes(),
                unit: Unit::Line,
            };
            let first = 2..2 + line[2..].find(' ').unwrap_or(0);
            review.find("r", 7, &record, first.clone());
            let first_key = Review::key("r", 7, &record, first);
            if i < 30 {
                held.insert(first_key, Judgement::True);
            } else {
                let second = line.rfind('=').unwrap_or(0) + 1..line.len();
                review.find("r", 7, &record, second.clone());
                held.insert(first_key, Judgement::False);
                held.insert(Review::key("r", 7, &record, second), Judgement::True);
            }
        }
        assert_eq!(
            review.verdicts_from(&held).expect("all judged")["r"].wrong,
            20
        );
        let unjudged: Vec<String> = held.keys().filter(|k| k.contains("@8-")).cloned().collect();
        for k in &unjudged {
            held.remove(k);
        }
        assert_eq!(unjudged.len(), 20);
        let missing = review.verdicts_from(&held).expect_err("partly judged");
        assert_eq!(missing.len(), 20);
    }

    /// A write stopped between its two renames fails the published check
    /// either way. With a changed table, the old counts name another
    /// generation. With the same table bytes and changed decisions, the old
    /// counts still name this table's generation, so the pair holds, and the
    /// live recount against those counts is what fails.
    #[test]
    fn a_write_stopped_halfway_shows() {
        let dir = std::env::temp_dir().join(format!("grippo-fp-pair-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a scratch dir");
        let row = |note: &str| Row {
            name: "field.X".into(),
            value: 4,
            method: "probed",
            basis: "",
            wrong: 0,
            counted: 80,
            corpus: "t1@00".into(),
            date: "-".into(),
            definition: None,
            note: note.into(),
        };
        let mut old = Counts {
            corpus: "t1@00".into(),
            ..Counts::default()
        };
        old.decided("field.X", Decisions(7));
        let mut new = old.clone();
        new.decided("field.X", Decisions(9));
        let (one, two) = ([row("one")], [row("two")]);
        let publish = |rows: &[Row], counts: &Counts, stop| {
            publish_in(&dir, "x.tsv", &table_text(rows), counts, stop).expect("writes");
        };
        publish(&one, &old, false);
        assert_eq!(published_in(&dir, "x.tsv", &one, &old), Ok(()));
        publish(&two, &new, true);
        for (rows, counts) in [(&one, &old), (&two, &new)] {
            let torn = published_in(&dir, "x.tsv", rows, counts).expect_err("a torn pair passed");
            assert!(torn.contains("two writes"), "{torn}");
        }
        publish(&one, &old, false);
        publish(&one, &new, true);
        assert!(
            pair_holds(&dir, "x.tsv").is_ok(),
            "the same bytes keep the old pair"
        );
        let stale = published_in(&dir, "x.tsv", &one, &new).expect_err("old digests passed");
        assert!(stale.contains("decides other values"), "{stale}");
        publish(&one, &new, false);
        assert_eq!(published_in(&dir, "x.tsv", &one, &new), Ok(()));
        std::fs::remove_dir_all(&dir).expect("cleans up");
    }

    /// One answer writes a lane's table and its counts: naming either file,
    /// or `all`, writes both, and another lane's name writes neither.
    #[test]
    fn a_lane_writes_its_table_and_counts_together() {
        for out in [
            "field.tsv",
            "field.counts.tsv",
            "all",
            "parser.tsv,field.tsv",
        ] {
            assert!(lane_named(Some(out), "field.tsv"), "{out}");
        }
        for out in ["parser.tsv", "parser.counts.tsv", "", "field"] {
            assert!(!lane_named(Some(out), "field.tsv"), "{out}");
        }
        assert!(!lane_named(None, "field.tsv"));
    }

    /// Records only: a Zeek file's banner, `#fields` and `#types` lines, a W3C
    /// `#Fields` line and a VPC flow column list are not records.
    #[test]
    fn header_lines_are_not_records() {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for_each_formatted_line(CorpusSet::Committed, |_, r| {
            *counts
                .entry(format!("{}/{}", r.source, r.file))
                .or_default() += 1;
        });
        for (file, want) in [
            (
                "zeek-baselines/testing/btest/Baseline/scripts.base.protocols.http.100-continue/http.log",
                1,
            ),
            ("logtriage/samples/zeek/benign/zeek_normal_http.log", 5),
            ("logtriage/samples/iis/benign/iis_normal.log", 3),
            ("logtriage/samples/vpc-flow/benign/vpc_flow_benign.log", 12),
            (
                "zeek-baselines/testing/btest/Baseline/scripts.base.protocols.dhcpv6.freebsd-ntpservers/dhcpv6.log",
                3,
            ),
        ] {
            assert_eq!(counts.get(file).copied(), Some(want), "{file}");
        }
    }

    /// Every record of every labelled file gives a value, but in the files
    /// [`UNLABELLED`] names with a reason.
    #[test]
    fn every_labelled_file_gives_values() {
        let mut records: BTreeMap<String, usize> = BTreeMap::new();
        for_each_formatted_line(CorpusSet::WithLocal, |format, r| {
            if ["zeek", "w3c", "access", "alb", "s3", "vpc-flow"].contains(&format) {
                *records
                    .entry(format!("{}/{}", r.source, r.file))
                    .or_default() += 1;
            }
        });
        let mut valued: BTreeMap<String, std::collections::BTreeSet<usize>> = BTreeMap::new();
        for_each_value(CorpusSet::WithLocal, |_, _, r| {
            valued
                .entry(format!("{}/{}", r.source, r.file))
                .or_default()
                .insert(r.line);
        });
        for (file, n) in &records {
            let got = valued.get(file).map_or(0, std::collections::BTreeSet::len);
            if UNLABELLED.iter().any(|(f, _)| f == file) {
                assert_eq!(got, 0, "{file} is listed as unlabelled");
            } else {
                assert_eq!(got, *n, "{file}: {got} of {n} records gave a value");
            }
        }
    }

    #[test]
    fn a_quoted_column_is_one_token() {
        let line = br#"1.2.3.4 - - [10/Oct/2000:13:55:36 -0700] "GET /a?b HTTP/1.0" 200 2326 "-" "x \"y\" z""#;
        let t = tokens(line);
        assert_eq!(t.len(), 9);
        assert_eq!(t[3], b"10/Oct/2000:13:55:36 -0700");
        assert_eq!(t[4], b"GET /a?b HTTP/1.0");
        assert_eq!(t[8], br#"x \"y\" z"#);
        let mut seen = Vec::new();
        column_values("access", line, &mut |l, v| seen.push((l, v.to_vec())));
        assert!(seen.contains(&("addr4", b"1.2.3.4".to_vec())));
        assert!(seen.contains(&("uripath", b"/a".to_vec())));
        assert!(seen.contains(&("status", b"200".to_vec())));
    }

    /// Every labelled format gives values, and every label it gives is listed.
    #[test]
    fn the_labelled_files_give_values() {
        let mut by_format: BTreeMap<String, usize> = BTreeMap::new();
        let mut labels: BTreeMap<&'static str, usize> = BTreeMap::new();
        for_each_value(CorpusSet::Committed, |label, _, r| {
            *labels.entry(label).or_default() += 1;
            let file = MANIFEST
                .iter()
                .find(|s| s.id == r.source)
                .and_then(|s| s.files.iter().find(|f| f.path == r.file))
                .and_then(|f| f.format.clone())
                .unwrap_or_default();
            *by_format.entry(file).or_default() += 1;
        });
        for format in ["zeek", "w3c", "access", "alb", "s3", "vpc-flow"] {
            assert!(
                by_format.get(format).copied().unwrap_or(0) > 0,
                "{format}: {by_format:?}"
            );
        }
        for label in labels.keys() {
            assert!(
                LABELS.iter().any(|(l, _)| l == label),
                "{label} isn't in LABELS"
            );
        }
    }

    /// A verdict is true, false or unsure, and anything else doesn't read.
    #[test]
    fn a_verdict_reads_three_ways() {
        assert_eq!(
            Judgement::of(&toml::Value::Boolean(true)),
            Some(Judgement::True)
        );
        assert_eq!(
            Judgement::of(&toml::Value::Boolean(false)),
            Some(Judgement::False)
        );
        assert_eq!(
            Judgement::of(&toml::Value::String("unsure".into())),
            Some(Judgement::Unsure)
        );
        for bad in [
            toml::Value::String("maybe".into()),
            toml::Value::String("true".into()),
            toml::Value::Integer(1),
        ] {
            assert_eq!(Judgement::of(&bad), None, "{bad:?}");
        }
    }

    /// Every verdict names a file the manifest has.
    #[test]
    fn every_verdict_names_a_corpus_file() {
        for key in VERDICTS.keys() {
            // A path can hold spaces, so the key is read from its right.
            let at = key.rsplitn(5, ' ').last().unwrap_or("");
            let file = at.rsplit_once(':').map_or(at, |(f, _)| f);
            assert!(
                MANIFEST.iter().any(|s| s
                    .files
                    .iter()
                    .any(|f| format!("{}/{}", s.id, f.path) == file)),
                "fp_review.toml: {key} names no corpus file"
            );
        }
    }

    /// A format is named on a line file of one format only.
    #[test]
    fn a_format_names_a_line_file_of_one_format() {
        for s in MANIFEST.iter() {
            for f in s.files.iter().filter(|f| f.format.is_some()) {
                assert_eq!(f.unit, Unit::Line, "{}/{}", s.id, f.path);
                assert!(!f.tags.iter().any(|t| t == "mixed"), "{}/{}", s.id, f.path);
            }
        }
    }

    /// Each tier here, recounted: its id, its records and its note. The local
    /// tier shows only where the cache holds it.
    fn corpus_rows() -> Vec<(String, usize, &'static str)> {
        let (mut committed, mut local) = (0usize, 0usize);
        for s in MANIFEST.iter() {
            for f in &s.files {
                if let Some(bytes) = corpus::load(s, f) {
                    let n = match f.unit {
                        Unit::Line => corpus::lines(&bytes)
                            .filter(|(at, line)| !is_header(f, *at, line))
                            .count(),
                        Unit::File => 1,
                    };
                    match s.mode {
                        Mode::Committed => committed += n,
                        Mode::Local => local += n,
                    }
                }
            }
        }
        let mut rows = vec![(
            corpus_id(CorpusSet::Committed),
            committed,
            "the committed tier",
        )];
        if local > 0 {
            rows.push((
                corpus_id(CorpusSet::WithLocal),
                committed + local,
                "the committed and local tiers",
            ));
        }
        rows
    }

    /// The corpus list a recount gives, against the one `held`: the committed
    /// tier recounted, and the local tier only while a table names its id,
    /// recounted where the cache holds it and kept as held where it doesn't.
    /// Rows sort by id.
    fn corpus_list(held: &str) -> String {
        let named: Vec<String> = ["field.tsv", "parser.tsv", "scrub.tsv"]
            .iter()
            .filter_map(|t| std::fs::read_to_string(table_path(t)).ok())
            .flat_map(|t| {
                t.lines()
                    .skip(1)
                    .filter_map(|l| l.split('\t').nth(6).map(str::to_owned))
                    .collect::<Vec<_>>()
            })
            .collect();
        let mut rows: BTreeMap<String, String> = corpus_rows()
            .into_iter()
            .filter(|(id, ..)| id.starts_with("t1@") || named.contains(id))
            .map(|(id, records, note)| (id.clone(), format!("{id}\t{records}\t{note}")))
            .collect();
        for line in held.lines().skip(1) {
            let id = line.split('\t').next().unwrap_or("");
            if !rows.contains_key(id) && named.iter().any(|n| n == id) {
                rows.insert(id.to_owned(), line.to_owned());
            }
        }
        let mut text = String::from("corpus\trecords\tnote\n");
        for line in rows.values() {
            text.push_str(line);
            text.push('\n');
        }
        text
    }

    /// The corpus list the docs print is what a recount of the corpus gives.
    #[test]
    fn the_corpus_list_is_the_recount() {
        let held = std::fs::read_to_string(table_path("corpora.tsv")).expect("corpora.tsv");
        assert_eq!(
            held,
            corpus_list(&held),
            "corpora.tsv isn't what its recount gives: count it again with GRIPPO_FP_OUT"
        );
    }

    /// Writes the corpus list the recount gives.
    #[test]
    #[ignore = "a count run: GRIPPO_FP_OUT=corpora.tsv writes crates/grippo/src/sub/core/fp/corpora.tsv"]
    fn by_hand_count_the_corpus() {
        let path = table_path("corpora.tsv");
        let text = corpus_list(&std::fs::read_to_string(&path).unwrap_or_default());
        println!("corpora.tsv:\n{text}");
        if std::env::var("GRIPPO_FP_OUT")
            .is_ok_and(|v| v.split(',').any(|f| f == "corpora.tsv" || f == "all"))
        {
            std::fs::write(&path, text).expect("write corpora.tsv");
        }
    }

    #[test]
    fn a_day_reads_as_its_date() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20_428), (2025, 12, 6));
        assert_eq!(civil(19_782), (2024, 2, 29));
    }

    #[test]
    fn a_corpus_id_names_its_tiers() {
        let id = corpus_id(CorpusSet::Committed);
        assert!(id.starts_with("t1@") && id.len() == 3 + 64, "{id}");
        if local_tier_present() {
            assert!(corpus_id(CorpusSet::WithLocal).starts_with("t1+t2@"));
        }
    }

    /// A committed count walks no file of the local tier, whether the cache
    /// holds it or not.
    #[test]
    fn a_committed_count_reads_no_local_file() {
        let local = |source: &str| {
            MANIFEST
                .iter()
                .any(|s| s.id == source && s.mode == Mode::Local)
        };
        let mut read = 0;
        for_each_formatted_line(CorpusSet::Committed, |_, r| {
            assert!(!local(r.source), "{} is local", r.at());
            read += 1;
        });
        for_each_value(CorpusSet::Committed, |_, _, r| {
            assert!(!local(r.source), "{} is local", r.at());
        });
        assert!(read > 0);
    }

    #[test]
    fn a_row_writes_ten_cells() {
        let r = Row {
            name: "field.X".into(),
            value: 7,
            method: "labelled",
            basis: "",
            wrong: 1,
            counted: 10,
            corpus: "t1@00000000".into(),
            date: "2026-12-06".into(),
            definition: Some(0x2d06_8005_38d3_94c2),
            note: "a\tb".into(),
        };
        assert_eq!(
            r.line(),
            "field.X\t7\tlabelled\t-\t1\t10\tt1@00000000\t2026-12-06\t2d06800538d394c2\ta b"
        );
    }
}
