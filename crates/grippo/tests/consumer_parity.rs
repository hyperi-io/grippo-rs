// Project:   grippo
// File:      crates/grippo/tests/consumer_parity.rs
// Purpose:   grippo over each consumer's parity table, every row same or a known gap
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each table under `tests/fixtures/parity/<transform>/<consumer>.tsv` holds
//! real inputs with the answer one consumer's own code gives. The grippo call
//! that would replace that code runs over every row, and so does the opt-in
//! call where a table has an `opt` column. A `same` row matches the consumer
//! on both, an `opt` row through the opt-in call only, a `default` row through
//! the default call only, and a `gap` row through neither. The `grippo` and `opt` columns pin each call's answer where it
//! differs from the consumer's.
//!
//! `GRIPPO_PARITY_BLESS=1` rewrites each table's `status` and `grippo` columns
//! from the run, so closing a gap is one run and a reviewed fixture diff.

#![cfg(any(
    feature = "uri",
    feature = "domain",
    feature = "ua",
    feature = "convert",
    feature = "html"
))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test: a panic is the failing check"
)]

use std::fmt::Write as _;
use std::path::PathBuf;

#[cfg(any(
    feature = "uri",
    feature = "domain",
    feature = "ua",
    feature = "convert"
))]
use serde_json::Value;

/// The answer a row gets where grippo has no function for the transform.
#[cfg(feature = "ua")]
const UNSUPPORTED: &str = "!unsupported";
/// The answer a row gets where the call fails or writes nothing.
#[cfg(any(feature = "uri", feature = "domain", feature = "convert"))]
const ERROR: &str = "!error";
/// The header line that follows a table's `#` notes.
const HEADER: &str = "input\toutput\tsource\tstatus\tgrippo";
/// The header of a table with an opt-in call.
const HEADER_OPT: &str = "input\toutput\tsource\tstatus\tgrippo\topt";

/// Which of a row's calls match the consumer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Status {
    /// The default call, and the opt-in call where there is one.
    Same,
    /// The opt-in call only.
    Opt,
    /// The default call only.
    Default,
    /// Neither.
    Gap,
}

impl Status {
    /// `opt` is `None` for a table with no opt-in call.
    const fn from(default: bool, opt: Option<bool>) -> Self {
        match (default, opt) {
            (true, None | Some(true)) => Self::Same,
            (false, Some(true)) => Self::Opt,
            (true, Some(false)) => Self::Default,
            (false, _) => Self::Gap,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Same => "same",
            Self::Opt => "opt",
            Self::Default => "default",
            Self::Gap => "gap",
        }
    }
}

#[test]
fn each_pair_of_calls_has_its_own_status() {
    let rows = [
        ((true, None), Status::Same),
        ((false, None), Status::Gap),
        ((true, Some(true)), Status::Same),
        ((false, Some(true)), Status::Opt),
        ((true, Some(false)), Status::Default),
        ((false, Some(false)), Status::Gap),
    ];
    for ((default, opt), want) in rows {
        assert_eq!(Status::from(default, opt), want, "{default} {opt:?}");
    }
}

struct Row {
    line: usize,
    /// The `input`, `output` and `source` cells as written.
    cells: String,
    input: String,
    output: String,
    status: Status,
    grippo: String,
    opt: String,
}

/// A cell with `\t`, `\n`, `\r` and `\\` read back from their escapes.
fn unescape(cell: &str) -> String {
    let mut out = String::with_capacity(cell.len());
    let mut chars = cell.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            other => panic!("bad escape \\{other:?} in {cell:?}"),
        }
    }
    out
}

/// `text` with `\\`, tab, newline and carriage return escaped for a cell.
fn escape(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn path(name: &str) -> PathBuf {
    grippo_testkit::repo().join(format!("tests/fixtures/parity/{name}.tsv"))
}

/// The `#` notes that open `name`, and its rows.
fn table(name: &str) -> (String, Vec<Row>) {
    let path = path(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let lines: Vec<&str> = text.lines().collect();
    let notes = lines
        .iter()
        .take_while(|line| line.starts_with('#'))
        .count();
    let width = match lines.get(notes).copied() {
        Some(HEADER) => 5,
        Some(HEADER_OPT) => 6,
        other => panic!("{name}.tsv: header {other:?}"),
    };
    let mut notes_text = lines[..notes].join("\n");
    notes_text.push('\n');
    let rows: Vec<Row> = lines
        .iter()
        .enumerate()
        .skip(notes + 1)
        .filter(|(_, line)| !line.is_empty())
        .map(|(at, line)| {
            let cells: Vec<&str> = line.split('\t').collect();
            assert_eq!(cells.len(), width, "{name}.tsv:{}: {line:?}", at + 1);
            let status = match cells[3] {
                "same" => Status::Same,
                "opt" if width == 6 => Status::Opt,
                "default" if width == 6 => Status::Default,
                "gap" => Status::Gap,
                other => panic!("{name}.tsv:{}: status {other:?}", at + 1),
            };
            Row {
                line: at + 1,
                cells: cells[..3].join("\t"),
                input: unescape(cells[0]),
                output: unescape(cells[1]),
                status,
                grippo: unescape(cells[4]),
                opt: cells.get(5).map(|cell| unescape(cell)).unwrap_or_default(),
            }
        })
        .collect();
    assert!(!rows.is_empty(), "{name}.tsv: no rows");
    (notes_text, rows)
}

/// How a table's answers compare.
#[derive(Clone, Copy)]
enum Cells {
    /// JSON values compare as values, anything else as written.
    #[cfg(any(
        feature = "uri",
        feature = "domain",
        feature = "ua",
        feature = "convert"
    ))]
    Json,
    /// Text compares as written.
    #[cfg(any(feature = "uri", feature = "html"))]
    Text,
}

/// Whether two answers agree under `cells`.
fn agrees(cells: Cells, a: &str, b: &str) -> bool {
    match cells {
        #[cfg(any(feature = "uri", feature = "html"))]
        Cells::Text => a == b,
        #[cfg(any(
            feature = "uri",
            feature = "domain",
            feature = "ua",
            feature = "convert"
        ))]
        Cells::Json => {
            a == b
                || matches!(
                    (serde_json::from_str::<Value>(a), serde_json::from_str::<Value>(b)),
                    (Ok(a), Ok(b)) if same_value(&a, &b)
                )
        }
    }
}

/// JSON equality with floats compared by their bits, so `-0.0` and `0.0`
/// differ.
#[cfg(any(
    feature = "uri",
    feature = "domain",
    feature = "ua",
    feature = "convert"
))]
fn same_value(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) if x.is_f64() && y.is_f64() => {
            x.as_f64().map(f64::to_bits) == y.as_f64().map(f64::to_bits)
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| same_value(x, y))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, x)| y.get(k).is_some_and(|y| same_value(x, y)))
        }
        _ => a == b,
    }
}

#[cfg(feature = "convert")]
#[test]
fn a_float_keeps_its_sign_at_zero() {
    assert!(!agrees(Cells::Json, "-0.0", "0.0"));
    assert!(agrees(Cells::Json, "-0.0", "-0.0e0"));
    assert!(!agrees(Cells::Json, "[-0.0]", "[0.0]"));
}

/// The answer a call gave, checked against the consumer's and the pinned one.
struct Answer {
    text: String,
    /// It matches the consumer's.
    agreed: bool,
    /// It doesn't match the consumer's or the answer pinned for it.
    moved: bool,
}

impl Answer {
    fn new(cells: Cells, text: String, consumer: &str, pinned: &str) -> Self {
        let agreed = agrees(cells, consumer, &text);
        let moved = !agreed && !agrees(cells, pinned, &text);
        Self {
            text,
            agreed,
            moved,
        }
    }

    /// The cell to pin: blank where the call matches the consumer.
    fn cell(&self) -> String {
        if self.agreed {
            String::new()
        } else {
            escape(&self.text)
        }
    }
}

/// [`check_opt`] with no opt-in call.
fn check(name: &str, cells: Cells, grippo: impl Fn(&str) -> String) {
    check_opt(name, cells, grippo, None);
}

/// Runs `grippo`, and `opt` where given, over every row of `name` and fails on
/// each row whose answers don't match its status and pinned answers, or under
/// `GRIPPO_PARITY_BLESS=1` rewrites those columns from the run.
fn check_opt(
    name: &str,
    cells: Cells,
    grippo: impl Fn(&str) -> String,
    opt: Option<&dyn Fn(&str) -> String>,
) {
    let (notes, rows) = table(name);
    let mut counts = [0_usize; 4];
    let mut wrong = String::new();
    let mut blessed = notes;
    blessed.push_str(if opt.is_some() { HEADER_OPT } else { HEADER });
    blessed.push('\n');
    for row in &rows {
        let default = Answer::new(cells, grippo(&row.input), &row.output, &row.grippo);
        let chosen = opt.map(|call| Answer::new(cells, call(&row.input), &row.output, &row.opt));
        let status = Status::from(default.agreed, chosen.as_ref().map(|a| a.agreed));
        counts[status as usize] += 1;
        let moved = default.moved || chosen.as_ref().is_some_and(|a| a.moved);
        if status != row.status || moved {
            let _ = writeln!(
                wrong,
                "{name}.tsv:{} {} now {}: input {:?} consumer {:?} pinned {:?}/{:?} grippo {:?} opt {:?}",
                row.line,
                row.status.name(),
                status.name(),
                row.input,
                row.output,
                row.grippo,
                row.opt,
                default.text,
                chosen.as_ref().map(|a| &a.text)
            );
        }
        let _ = write!(
            blessed,
            "{}\t{}\t{}",
            row.cells,
            status.name(),
            default.cell()
        );
        if let Some(chosen) = &chosen {
            let _ = write!(blessed, "\t{}", chosen.cell());
        }
        blessed.push('\n');
    }
    let [same, opted, default_only, gap] = counts;
    println!(
        "parity {name}: rows {} same {same} opt {opted} default {default_only} gap {gap}",
        rows.len()
    );
    if std::env::var_os("GRIPPO_PARITY_BLESS").is_some_and(|v| v == "1") {
        std::fs::write(path(name), blessed).unwrap();
        return;
    }
    assert!(
        wrong.is_empty(),
        "rows whose status no longer holds:\n{wrong}"
    );
}

/// The default call alone over a table that pins an opt-in call too: a `same`
/// or `default` row still agrees with the consumer and every other row keeps
/// its pinned default answer. It never blesses.
#[cfg(all(feature = "uri", not(feature = "uri-whatwg")))]
fn check_default(name: &str, cells: Cells, grippo: impl Fn(&str) -> String) {
    let (_, rows) = table(name);
    let mut wrong = String::new();
    for row in &rows {
        let default = Answer::new(cells, grippo(&row.input), &row.output, &row.grippo);
        let agrees = matches!(row.status, Status::Same | Status::Default);
        if default.agreed != agrees || default.moved {
            let _ = writeln!(
                wrong,
                "{name}.tsv:{} {}: input {:?} pinned {:?} grippo {:?}",
                row.line,
                row.status.name(),
                row.input,
                row.grippo,
                default.text
            );
        }
    }
    assert!(
        wrong.is_empty(),
        "rows whose default answer no longer holds:\n{wrong}"
    );
}

#[cfg(any(feature = "uri", feature = "domain", feature = "convert"))]
fn json_or_error(value: Option<Value>) -> String {
    value.map_or_else(|| ERROR.to_owned(), |v| v.to_string())
}

#[cfg(feature = "uri")]
mod uri {
    use std::borrow::Cow;

    use grippo::uri::extension;
    use grippo::uri::java::{self, Reading};
    use grippo::uri::percent::{self, Mode};
    use serde_json::{Map, Value};

    use super::{Cells, ERROR, check, json_or_error};

    /// `java::parts` written as the Java reading's `url.*` fields.
    fn uri_java(text: &str) -> String {
        json_or_error(java::parts(text).map(|parts| {
            let mut out = Map::new();
            if let Some(scheme) = parts.scheme {
                out.insert("scheme".into(), scheme.into());
            }
            if parts.reading != Reading::Opaque {
                if let Some(info) = parts.user_info {
                    out.insert("user_info".into(), info.into());
                    out.insert("username".into(), parts.username().into());
                    if let Some(password) = parts.password() {
                        out.insert("password".into(), password.into());
                    }
                }
                if let Some(host) = parts.host {
                    out.insert("domain".into(), host.into());
                }
                if let Some(port) = parts.port {
                    out.insert("port".into(), port.into());
                }
                if let Some(path) = parts.decoded_path() {
                    if let Some(ext) = extension(&path) {
                        out.insert("extension".into(), ext.into());
                    }
                    out.insert("path".into(), path.into_owned().into());
                }
                if let Some(query) = parts.decoded_query() {
                    out.insert("query".into(), query.into_owned().into());
                }
            }
            if let Some(fragment) = parts.fragment {
                out.insert("fragment".into(), fragment.into());
            }
            Value::Object(out)
        }))
    }

    /// VRL's `parse_url`, the WHATWG reading.
    mod vrl {
        use std::collections::BTreeMap;

        use grippo::uri;
        use grippo::uri::percent::{self, BadEscape, Mode, Plus, Utf8};
        #[cfg(feature = "uri-whatwg")]
        use grippo::uri::whatwg::WhatwgUri;
        use serde_json::json;

        use crate::{Cells, ERROR};

        /// The port the VRL `default_known_ports` option fills in for `scheme`.
        fn known_port(scheme: &str) -> Option<u16> {
            [
                ("http", 80),
                ("https", 443),
                ("ws", 80),
                ("wss", 443),
                ("ftp", 21),
            ]
            .into_iter()
            .find(|(name, _)| scheme.eq_ignore_ascii_case(name))
            .map(|(_, port)| port)
        }

        /// `uri::split` written as the VRL URL object, the query read as form pairs.
        fn uri_split(text: &str) -> String {
            let parts = uri::split(text);
            let Some(scheme) = parts.scheme else {
                return ERROR.to_owned();
            };
            let info = parts.user_info.unwrap_or("");
            let (username, password) = info.split_once(':').unwrap_or((info, ""));
            let form = Mode::new(Plus::Space, BadEscape::Keep, Utf8::Replace);
            let decode = |part: &str| percent::decode(part, form).unwrap().into_owned();
            let query: BTreeMap<String, String> = parts
                .query
                .unwrap_or("")
                .split('&')
                .filter(|pair| !pair.is_empty())
                .map(|pair| {
                    let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                    (decode(name), decode(value))
                })
                .collect();
            let port: Option<u16> = parts
                .port
                .and_then(|port| port.parse().ok())
                .or_else(|| known_port(scheme));
            json!({
                "scheme": scheme,
                "username": username,
                "password": password,
                "host": parts.host,
                "port": port,
                "path": parts.path,
                "query": query,
                "fragment": parts.fragment,
            })
            .to_string()
        }

        /// `WhatwgUri` written as the VRL URL object, a repeated query name's last value kept.
        #[cfg(feature = "uri-whatwg")]
        fn uri_whatwg(text: &str) -> String {
            let Some(url) = WhatwgUri::parse(text) else {
                return ERROR.to_owned();
            };
            let query: BTreeMap<String, String> = url
                .query_pairs()
                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                .collect();
            json!({
                "scheme": url.scheme(),
                "username": url.username(),
                "password": url.password(),
                "host": url.host(),
                "port": url.port_or_known(),
                "path": url.path(),
                "query": query,
                "fragment": url.fragment(),
            })
            .to_string()
        }

        #[test]
        fn parity_uri_vrl() {
            #[cfg(feature = "uri-whatwg")]
            crate::check_opt("uri/vrl", Cells::Json, uri_split, Some(&uri_whatwg));
            #[cfg(not(feature = "uri-whatwg"))]
            crate::check_default("uri/vrl", Cells::Json, uri_split);
        }
    }

    #[test]
    fn parity_uri_elastic() {
        check("uri/elastic", Cells::Json, uri_java);
    }

    #[test]
    fn parity_percent_elastic_form() {
        check("percent/elastic-form", Cells::Text, |text| {
            percent::decode(text, Mode::FORM).map_or_else(|_| ERROR.to_owned(), Cow::into_owned)
        });
    }

    #[test]
    fn parity_percent_elastic_uri() {
        // The URI getters keep the text as written where the decode fails.
        check("percent/elastic-uri", Cells::Text, |text| {
            percent::decode(text, Mode::URI).map_or_else(|_| text.to_owned(), Cow::into_owned)
        });
    }

    #[test]
    fn parity_percent_vrl() {
        check("percent/vrl", Cells::Text, |text| {
            percent::decode(text, Mode::LENIENT).map_or_else(|_| ERROR.to_owned(), Cow::into_owned)
        });
    }
}

#[cfg(feature = "domain")]
mod psl {
    use grippo::domain::{self, Case, DomainRules, DomainSplit, NameIsSuffix, TrailingDot};
    use serde_json::{Map, Value};

    use super::{Cells, check, check_opt, json_or_error};

    fn psl_fields(split: &DomainSplit<'_>) -> Value {
        let mut out = Map::new();
        if let Some(registrable) = split.registrable {
            out.insert("registered_domain".into(), registrable.into());
        }
        out.insert("top_level_domain".into(), split.suffix.into());
        if let Some(subdomain) = split.subdomain {
            out.insert("subdomain".into(), subdomain.into());
        }
        Value::Object(out)
    }

    #[test]
    fn parity_psl_elastic() {
        check("psl/elastic", Cells::Json, |name| {
            json_or_error(
                domain::split(name, Case::Fold)
                    .filter(DomainSplit::known)
                    .map(|split| psl_fields(&split)),
            )
        });
    }

    #[test]
    fn parity_psl_vrl() {
        // The VRL program lowercases the name before it calls parse_etld.
        let rules = DomainRules::DEFAULT
            .with_name_is_suffix(NameIsSuffix::Whole)
            .with_trailing_dot(TrailingDot::Keep);
        check_opt(
            "psl/vrl",
            Cells::Json,
            |name| {
                let lower = name.to_lowercase();
                json_or_error(domain::split(&lower, Case::Fold).map(|split| psl_fields(&split)))
            },
            Some(&|name| {
                let lower = name.to_lowercase();
                json_or_error(domain::split_with(&lower, rules).map(|split| psl_fields(&split)))
            }),
        );
    }
}

#[cfg(feature = "ua")]
mod ua {
    use std::sync::LazyLock;

    use grippo::ua::{Rules, UaParser};
    use serde_json::{Map, Value, json};

    use super::{Cells, UNSUPPORTED, check};

    static UAP: LazyLock<UaParser> = LazyLock::new(|| {
        let path = grippo_testkit::corpus::root().join("uap-core/regexes.yaml");
        let rules: Rules = serde_saphyr::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        UaParser::new(&rules).unwrap()
    });

    /// The leading version parts that are present, joined with dots.
    fn dotted<'a>(parts: impl IntoIterator<Item = Option<&'a str>>) -> Option<String> {
        let joined: Vec<&str> = parts.into_iter().map_while(|part| part).collect();
        (!joined.is_empty()).then(|| joined.join("."))
    }

    fn browser(ua: &str) -> (Option<String>, Option<String>) {
        UAP.user_agent(ua).map_or((None, None), |found| {
            let version = dotted([found.major, found.minor, found.patch, found.patch_minor]);
            (Some(found.family.into_owned()), version)
        })
    }

    fn os(ua: &str) -> (Option<String>, Option<String>) {
        UAP.os(ua).map_or((None, None), |found| {
            let version = dotted([
                found.major.as_deref(),
                found.minor.as_deref(),
                found.patch.as_deref(),
                found.patch_minor.as_deref(),
            ]);
            (Some(found.family.into_owned()), version)
        })
    }

    /// An object of the fields that have a value.
    fn present(fields: [(&str, Option<String>); 2]) -> String {
        let out: Map<String, Value> = fields
            .into_iter()
            .filter_map(|(key, value)| value.map(|v| (key.to_owned(), v.into())))
            .collect();
        Value::Object(out).to_string()
    }

    #[test]
    fn parity_ua_elastic_browser() {
        // uap-core names a string no rule matches `Other`.
        check("ua/elastic-browser", Cells::Json, |ua| {
            let (name, version) = browser(ua);
            present([
                ("name", name.or_else(|| Some("Other".into()))),
                ("version", version),
            ])
        });
    }

    #[test]
    fn parity_ua_elastic_os() {
        check("ua/elastic-os", Cells::Json, |ua| {
            let (name, version) = os(ua);
            present([("os_name", name), ("os_version", version)])
        });
    }

    #[test]
    fn parity_ua_elastic_device() {
        check("ua/elastic-device", Cells::Json, |_| UNSUPPORTED.to_owned());
    }

    #[test]
    fn parity_ua_vrl_browser() {
        check("ua/vrl-browser", Cells::Json, |ua| {
            let (family, version) = browser(ua);
            json!({ "family": family, "version": version }).to_string()
        });
    }

    #[test]
    fn parity_ua_vrl_os() {
        check("ua/vrl-os", Cells::Json, |ua| {
            let (family, version) = os(ua);
            json!({ "family": family, "version": version }).to_string()
        });
    }

    #[test]
    fn parity_ua_vrl_device() {
        check("ua/vrl-device", Cells::Json, |_| UNSUPPORTED.to_owned());
    }
}

#[cfg(feature = "convert")]
mod convert {
    use grippo::convert::{self, IntSyntax, Width, java};
    use serde_json::Value;

    use super::{Cells, check, check_opt, json_or_error};

    #[test]
    fn parity_convert_elastic() {
        // An input is `<convert type>:<field text>`.
        check("convert/elastic", Cells::Json, |input| {
            let (kind, text) = input.split_once(':').unwrap();
            let value: Option<Value> = match kind {
                "long" => java::parse_int(text).ok().map(Value::from),
                // Java's `Integer.decode`: a long outside 32 bits fails.
                "integer" => java::parse_int(text)
                    .ok()
                    .and_then(|n| i32::try_from(n).ok())
                    .map(Value::from),
                "double" | "float" => {
                    let width = if kind == "double" {
                        Width::Double
                    } else {
                        Width::Single
                    };
                    match java::parse_float(text, width) {
                        // JSON writes each of these as null.
                        Ok(f) if f.is_nan() => return "!nan".to_owned(),
                        Ok(f) if f.is_infinite() => {
                            return if f > 0.0 { "!inf" } else { "!-inf" }.to_owned();
                        }
                        read => read.ok().map(Value::from),
                    }
                }
                "boolean" => java::parse_bool(text).ok().map(Value::from),
                "ip" => java::parse_ip(text).ok().map(|ip| Value::from(ip.text)),
                other => panic!("convert type {other:?}"),
            };
            json_or_error(value)
        });
    }

    /// `convert::parse_int`, then `parse_int_as` in `syntax`, over `name`.
    fn int_table(name: &str, syntax: IntSyntax) {
        let int = |read: Result<i64, _>| json_or_error(read.ok().map(Value::from));
        check_opt(
            name,
            Cells::Json,
            |text| int(convert::parse_int(text)),
            Some(&|text| int(convert::parse_int_as(text, syntax))),
        );
    }

    #[test]
    fn parity_convert_vrl_default() {
        int_table("convert/vrl-default", IntSyntax::AutoRadix);
    }

    #[test]
    fn parity_convert_vrl_base10() {
        int_table("convert/vrl-base10", IntSyntax::DecimalOnly);
    }
}

#[cfg(feature = "html")]
#[test]
fn parity_html_strip_elastic() {
    check("html_strip/elastic", Cells::Text, |text| {
        grippo::html::strip_html(text).into_owned()
    });
}
