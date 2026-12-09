// Project:   grippo
// File:      crates/grippo/tests/consumer_parity.rs
// Purpose:   grippo over each consumer's parity table, every row same or a known gap
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each table under `tests/fixtures/parity/<transform>/<consumer>.tsv` holds
//! real inputs with the answer one consumer's own code gives. The grippo call
//! that would replace that code runs over every row. A `same` row must match
//! the consumer, and a `gap` row must give the answer in its `grippo` column.
//!
//! `GRIPPO_PARITY_BLESS=1` rewrites each table's `status` and `grippo` columns
//! from the run, so closing a gap is one run and a reviewed fixture diff.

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
const UNSUPPORTED: &str = "!unsupported";
/// The answer a row gets where the call fails or writes nothing.
#[cfg(any(feature = "uri", feature = "domain", feature = "convert"))]
const ERROR: &str = "!error";
/// The header line that follows a table's `#` notes.
const HEADER: &str = "input\toutput\tsource\tstatus\tgrippo";

struct Row {
    line: usize,
    /// The `input`, `output` and `source` cells as written.
    cells: String,
    input: String,
    output: String,
    gap: bool,
    grippo: String,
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

/// The `#` notes and header that open `name`, and its rows.
fn table(name: &str) -> (String, Vec<Row>) {
    let path = path(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let lines: Vec<&str> = text.lines().collect();
    let notes = lines
        .iter()
        .take_while(|line| line.starts_with('#'))
        .count();
    assert_eq!(
        lines.get(notes).copied(),
        Some(HEADER),
        "{name}.tsv: header"
    );
    let mut head = lines[..=notes].join("\n");
    head.push('\n');
    let rows: Vec<Row> = lines
        .iter()
        .enumerate()
        .skip(notes + 1)
        .filter(|(_, line)| !line.is_empty())
        .map(|(at, line)| {
            let cells: Vec<&str> = line.split('\t').collect();
            assert_eq!(cells.len(), 5, "{name}.tsv:{}: {line:?}", at + 1);
            let gap = match cells[3] {
                "same" => false,
                "gap" => true,
                other => panic!("{name}.tsv:{}: status {other:?}", at + 1),
            };
            Row {
                line: at + 1,
                cells: cells[..3].join("\t"),
                input: unescape(cells[0]),
                output: unescape(cells[1]),
                gap,
                grippo: unescape(cells[4]),
            }
        })
        .collect();
    assert!(!rows.is_empty(), "{name}.tsv: no rows");
    (head, rows)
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
    Text,
}

/// Whether two answers agree under `cells`.
fn agrees(cells: Cells, a: &str, b: &str) -> bool {
    match cells {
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
                    (Ok(a), Ok(b)) if a == b
                )
        }
    }
}

/// Runs `grippo` over every row of `name` and fails on each row whose answer
/// doesn't match its status and recorded answer, or under
/// `GRIPPO_PARITY_BLESS=1` rewrites both columns from the run.
fn check(name: &str, cells: Cells, grippo: impl Fn(&str) -> String) {
    let (head, rows) = table(name);
    let (mut same, mut gap) = (0_usize, 0_usize);
    let mut wrong = String::new();
    let mut blessed = head;
    for row in &rows {
        let answer = grippo(&row.input);
        let agreed = agrees(cells, &row.output, &answer);
        let problem = match (row.gap, agreed) {
            (false, false) => Some("same now gap"),
            (true, true) => Some("gap now same"),
            (true, false) if !agrees(cells, &row.grippo, &answer) => Some("gap answer changed"),
            _ => None,
        };
        if let Some(problem) = problem {
            let _ = writeln!(
                wrong,
                "{name}.tsv:{} {problem}: input {:?} consumer {:?} recorded {:?} grippo {:?}",
                row.line, row.input, row.output, row.grippo, answer
            );
        }
        if agreed {
            same += 1;
            let _ = writeln!(blessed, "{}\tsame\t", row.cells);
        } else {
            gap += 1;
            let _ = writeln!(blessed, "{}\tgap\t{}", row.cells, escape(&answer));
        }
    }
    println!("parity {name}: rows {} same {same} gap {gap}", rows.len());
    if std::env::var_os("GRIPPO_PARITY_BLESS").is_some_and(|v| v == "1") {
        std::fs::write(path(name), blessed).unwrap();
        return;
    }
    assert!(
        wrong.is_empty(),
        "rows whose status no longer holds:\n{wrong}"
    );
}

#[cfg(any(feature = "uri", feature = "domain", feature = "convert"))]
fn json_or_error(value: Option<Value>) -> String {
    value.map_or_else(|| ERROR.to_owned(), |v| v.to_string())
}

#[cfg(feature = "uri")]
mod uri {
    use std::borrow::Cow;
    use std::collections::BTreeMap;

    use grippo::uri::java::{self, Reading};
    use grippo::uri::percent::{self, BadEscape, Mode, Plus, Utf8};
    use grippo::uri::{self, extension};
    use serde_json::{Map, Value, json};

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

    #[test]
    fn parity_uri_elastic() {
        check("uri/elastic", Cells::Json, uri_java);
    }

    #[test]
    fn parity_uri_vrl() {
        check("uri/vrl", Cells::Json, uri_split);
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
    use grippo::domain::{self, Case, DomainSplit};
    use serde_json::{Map, Value};

    use super::{Cells, check, json_or_error};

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
        check("psl/vrl", Cells::Json, |name| {
            let lower = name.to_lowercase();
            json_or_error(domain::split(&lower, Case::Fold).map(|split| psl_fields(&split)))
        });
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
    use grippo::convert::{self, Width};
    use serde_json::Value;

    use super::{Cells, check, json_or_error};

    #[test]
    fn parity_convert_elastic() {
        // An input is `<convert type>:<field text>`.
        check("convert/elastic", Cells::Json, |input| {
            let (kind, text) = input.split_once(':').unwrap();
            let value = match kind {
                "long" | "integer" => convert::parse_int(text).map(Value::from),
                "double" => convert::parse_float(text, Width::Double).map(Value::from),
                "float" => convert::parse_float(text, Width::Single).map(Value::from),
                "boolean" => convert::parse_bool(text).map(Value::from),
                "ip" => convert::parse_ip(text).map(|ip| Value::from(ip.text)),
                other => panic!("convert type {other:?}"),
            };
            json_or_error(value.ok())
        });
    }

    #[test]
    fn parity_convert_vrl_default() {
        check("convert/vrl-default", Cells::Json, |text| {
            json_or_error(convert::parse_int(text).ok().map(Value::from))
        });
    }

    #[test]
    fn parity_convert_vrl_base10() {
        check("convert/vrl-base10", Cells::Json, |text| {
            json_or_error(convert::parse_int(text).ok().map(Value::from))
        });
    }
}

#[test]
fn parity_html_strip_elastic() {
    check("html_strip/elastic", Cells::Text, |_| {
        UNSUPPORTED.to_owned()
    });
}
