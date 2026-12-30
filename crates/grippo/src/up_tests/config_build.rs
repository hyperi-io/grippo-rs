// Project:   grippo
// File:      crates/grippo/src/up_tests/config_build.rs
// Purpose:   A parse chain built from config alone, over the corpus
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use grippo_testkit::corpus;
use serde_json::json;

use crate::format::{Factory, Formats};
use crate::parse::{
    FieldSink, Fields, ParseConfig, ParseError, ParsePlan, ParseStatus, Parsed, Parser, PlanError,
    Resolve, ResolveError, Tier,
};
use crate::strmatch::Signature;

type Readout = (ParseStatus, usize, Vec<(String, Vec<u8>)>);

/// A record's status, layers and fields, each name's first `from` read as `to`.
fn readout(plan: &ParsePlan, line: &[u8], rename: Option<(&str, &str)>) -> Readout {
    let mut out = Fields::new();
    let outcome = plan.parse(line, &mut out);
    let fields = out
        .iter()
        .map(|(name, value)| {
            let name =
                rename.map_or_else(|| name.to_owned(), |(from, to)| name.replacen(from, to, 1));
            (name, value.bytes.to_vec())
        })
        .collect();
    (outcome.status(), outcome.layers(), fields)
}

/// Every record of the corpus files tagged both syslog and kv.
fn syslog_kv() -> Vec<Vec<u8>> {
    corpus::files("kv")
        .filter(|(_, file, _)| file.tags.iter().any(|t| t == "syslog"))
        .flat_map(|(_, file, bytes)| match file.unit {
            corpus::Unit::Line => corpus::lines(&bytes).map(|(_, l)| l.to_vec()).collect(),
            corpus::Unit::File => vec![bytes],
        })
        .collect()
}

fn yaml(text: &str) -> ParseConfig {
    serde_saphyr::from_str(text).unwrap_or_else(|e| panic!("{text}: {e}"))
}

#[test]
fn a_kv_instance_from_yaml_reads_as_stock_kv_under_its_own_name() {
    let config = yaml("chain: 'syslog > kv:fw'\nsettings:\n  'kv:fw': {}\n");
    let configured = ParsePlan::compile(&config, &Formats::stock()).unwrap();
    let stock = ParsePlan::from_chain("syslog > kv", &Formats::stock()).unwrap();
    let lines = syslog_kv();
    let mut parsed = 0;
    for line in &lines {
        let want = readout(&stock, line, Some(("kv.", "kv:fw.")));
        parsed += usize::from(want.1 == 2);
        assert_eq!(
            readout(&configured, line, None),
            want,
            "{}",
            String::from_utf8_lossy(line)
        );
    }
    assert!(parsed > 0, "{} records, none parsed as kv", lines.len());
}

/// One instance built from YAML settings, and the same parser built in code.
struct Built {
    /// The instance the settings are for.
    name: &'static str,
    /// Its settings, as YAML.
    settings: String,
    /// The parser in code. A decoder is named `name`, a format keeps its own.
    coded: Arc<dyn Parser>,
    /// The corpus records read.
    tags: &'static [&'static str],
    /// What a record becomes before it is read, such as its gzip.
    encode: fn(&[u8]) -> Vec<u8>,
    /// The hop after it, for a decoder.
    then: &'static str,
    /// Settings some record reads differently under, which shows `settings`
    /// took. `{}` unless `settings` is, and none where `{}` can't build.
    plain: Option<String>,
    /// Some record parses. Off where the corpus has no file of the format.
    parses: bool,
}

impl Built {
    fn new(
        name: &'static str,
        settings: &str,
        coded: impl Parser + 'static,
        tags: &'static [&'static str],
    ) -> Self {
        Self {
            name,
            settings: settings.to_owned(),
            coded: Arc::new(coded),
            tags,
            encode: <[u8]>::to_vec,
            then: "",
            plain: (settings != "{}").then(|| "{}".to_owned()),
            parses: true,
        }
    }

    fn plan(&self, settings: &str) -> Result<ParsePlan, PlanError> {
        let name = self.name;
        let chain = format!("{name}{}", self.then);
        ParsePlan::compile(
            &yaml(&format!(
                "chain: '{chain}'\nsettings:\n  '{name}': {settings}\n"
            )),
            &Formats::stock(),
        )
    }
}

/// Every instance in `built` built from its YAML settings reads each
/// record as the parser built in code does.
fn check_built(rows: Vec<Built>) {
    for row in rows {
        let name = row.name;
        let configured = row
            .plan(&row.settings)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let plain = row.plain.as_deref().map(|plain| {
            row.plan(plain)
                .unwrap_or_else(|e| panic!("{name} with {plain}: {e}"))
        });
        let mut formats = Formats::stock();
        formats.register(Arc::clone(&row.coded)).unwrap();
        let chain = format!("{}{}", row.coded.name(), row.then);
        let coded = ParsePlan::from_chain(&chain, &formats).unwrap();
        let (mut parsed, mut differs) = (0, 0);
        let n = corpus::for_each_record_of(row.tags, |r| {
            let input = (row.encode)(r.bytes);
            let want = readout(&coded, &input, None);
            parsed += usize::from(want.0 == ParseStatus::Parsed);
            if let Some(plain) = &plain {
                differs += usize::from(readout(plain, &input, None) != want);
            }
            assert_eq!(
                readout(&configured, &input, None),
                want,
                "{name}: {}",
                r.at()
            );
        });
        assert!(
            parsed > 0 || !row.parses,
            "{name}: {n} records, none parsed"
        );
        assert!(
            plain.is_none() || differs > 0,
            "{name}: {n} records, the settings changed none"
        );
    }
}

#[test]
fn each_format_from_yaml_reads_as_the_one_built_in_code() {
    use crate::format::syslog::{Levels, Syslog};

    let names = Syslog::new().levels(Levels::Names);
    let nopri = Syslog::pri_optional().levels(Levels::Names);
    #[allow(unused_mut, reason = "each push sits behind its own feature")]
    let mut rows = vec![
        Built::new("syslog:x", "{ levels: names }", names, &["syslog"]),
        Built::new("syslog_nopri:x", "{ levels: names }", nopri, &["syslog"]),
    ];
    #[cfg(feature = "format-ndjson")]
    {
        use crate::format::ndjson::{Arrays, Ndjson, Nulls, Objects};
        let coded = Ndjson::new()
            .arrays(Arrays::Json)
            .objects(Objects::Json)
            .nulls(Nulls::Keep);
        let settings = "{ arrays: json, objects: json, nulls: keep }";
        rows.push(Built::new("ndjson:x", settings, coded, &["json", "ndjson"]));
    }
    #[cfg(feature = "format-ini")]
    {
        use crate::format::ini::{Ini, IniSyntax};
        // The corpus has no .env file. Its INI files fail as dotenv, as the
        // ini syntax would not.
        for (name, syntax, parses) in [
            ("ini:x", IniSyntax::Ini, true),
            ("properties:x", IniSyntax::Properties, true),
            ("dotenv:x", IniSyntax::Dotenv, false),
        ] {
            let row = Built::new(name, "{}", Ini::new(syntax), &["ini"]);
            rows.push(Built { parses, ..row });
        }
    }
    #[cfg(feature = "format-http")]
    {
        use crate::format::http::{Http, HttpKind};
        rows.push(Built::new(
            "http:x",
            "{}",
            Http::new(HttpKind::Message),
            &["http"],
        ));
        // The corpus holds whole responses: their headers are what follows
        // the status line.
        let after_status: fn(&[u8]) -> Vec<u8> = |r| {
            let at = r
                .iter()
                .position(|&b| b == b'\n')
                .map_or(r.len(), |i| i + 1);
            r[at..].to_vec()
        };
        let headers = Built::new("headers:x", "{}", Http::new(HttpKind::Headers), &["http"]);
        rows.push(Built {
            encode: after_status,
            ..headers
        });
    }
    #[cfg(feature = "format-cloud")]
    {
        use crate::format::cloud::CloudLog;
        let vpc: &[&str] = &["cloud-vpc"];
        rows.push(Built::new(
            "aws_alb:x",
            "{}",
            CloudLog::aws_alb(),
            &["cloud-alb"],
        ));
        rows.push(Built::new(
            "aws_s3:x",
            "{}",
            CloudLog::aws_s3(),
            &["cloud-s3"],
        ));
        rows.push(Built::new(
            "aws_vpc_flow:x",
            "{}",
            CloudLog::aws_vpc_flow(),
            vpc,
        ));
        let format = "${version} ${account-id} ${interface-id} ${srcaddr} ${dstaddr}";
        let custom = CloudLog::aws_vpc_flow_format(format).unwrap();
        let settings = format!("{{ format: '{format}' }}");
        rows.push(Built::new("aws_vpc_flow:x", &settings, custom, vpc));
    }
    #[cfg(feature = "format-otlp")]
    {
        use crate::format::protobuf::Protobuf;
        use base64::Engine;
        let message = "opentelemetry.proto.logs.v1.LogsData";
        let set = crate::sub::framing::frame::OTLP_LOGS;
        let descriptors = base64::engine::general_purpose::STANDARD.encode(set);
        let wire: fn(&[u8]) -> Vec<u8> =
            |json| super::otlp::logs_wire(&String::from_utf8_lossy(json));
        let settings = format!("{{ descriptors: '{descriptors}', message: {message} }}");
        let coded = Protobuf::new(set, message).unwrap();
        let protobuf = Built::new("protobuf:x", &settings, coded, &["otlp-logs"]);
        let settings = format!("{{ message: {message} }}");
        let coded = Protobuf::otlp(message).unwrap();
        let otlp = Built::new("otlp:x", &settings, coded, &["otlp-logs"]);
        for row in [protobuf, otlp] {
            rows.push(Built {
                encode: wire,
                plain: None,
                ..row
            });
        }
    }
    #[cfg(feature = "grok")]
    {
        let grok = crate::grok::Grok::builder("grok:x")
            .pattern("%{COMMONAPACHELOG}")
            .build()
            .unwrap();
        let patterns = "{ patterns: ['%{COMMONAPACHELOG}'] }";
        let row = Built::new("grok:x", patterns, grok, &["access"]);
        rows.push(Built { plain: None, ..row });
    }
    check_built(rows);
}

/// A `syslog_nopri` from settings, as `auto`'s fallback, leaves `auto`
/// detecting syslog: each record reads as with the parser built in code, and
/// one `auto` alone parses reads as `auto` alone reads it. `syslog` refuses
/// `pri_optional`, with its stock `syslog_nopri` or a parser in its place.
#[test]
fn a_syslog_nopri_from_settings_leaves_auto_its_syslog() {
    use crate::format::syslog::{Levels, Syslog};

    let fallback = |name: &str, settings: serde_json::Value| -> Result<ParsePlan, PlanError> {
        let config = json!({
            "chain": [{ "format": "auto", "fallback": name }],
            "settings": { name: settings },
        });
        ParsePlan::compile(&serde_json::from_value(config).unwrap(), &Formats::stock())
    };
    let mut formats = Formats::stock();
    let nopri = Syslog::pri_optional().levels(Levels::Names);
    formats.register(Arc::new(nopri)).unwrap();
    let chain = json!({ "chain": [{ "format": "auto", "fallback": "syslog_nopri" }] });
    let coded = ParsePlan::compile(&serde_json::from_value(chain).unwrap(), &formats).unwrap();
    let auto = ParsePlan::from_chain("auto", &Formats::stock()).unwrap();
    for name in ["syslog_nopri", "syslog_nopri:x"] {
        let settings = json!({ "levels": "names" });
        let configured = fallback(name, settings).unwrap_or_else(|e| panic!("{name}: {e}"));
        let (mut detected, mut fell_back) = (0, 0);
        let n = corpus::for_each_record("syslog", |r| {
            let want = readout(&coded, r.bytes, None);
            let alone = readout(&auto, r.bytes, None);
            if alone.0 == ParseStatus::Parsed {
                detected += 1;
                assert_eq!(want, alone, "{name}: {}", r.at());
            } else {
                fell_back += usize::from(want.0 == ParseStatus::Fallback && want.1 > 0);
            }
            assert_eq!(
                readout(&configured, r.bytes, None),
                want,
                "{name}: {}",
                r.at()
            );
        });
        assert!(
            detected > 0 && fell_back > 0,
            "{name}: {n} records, {detected} detected, {fell_back} fell back"
        );
    }
    let optional = json!({ "pri_optional": true });
    for name in ["syslog", "syslog:x"] {
        let refused = fallback(name, optional.clone()).err();
        assert!(
            matches!(
                refused,
                Some(PlanError::Resolve(ResolveError::Settings { .. }))
            ),
            "{name}: {refused:?}"
        );
    }
    // A parser in `syslog_nopri`'s place changes neither answer.
    let plain = json!({ "levels": "names" });
    for (settings, builds) in [(&plain, true), (&optional, false)] {
        let got = formats.resolve("syslog:fw", Some(settings));
        assert_eq!(
            got.as_ref().map(|p| p.name()).ok(),
            builds.then_some("syslog"),
            "{settings}: {:?}",
            got.as_ref().err()
        );
    }
}

/// Each decoder, built from YAML with a cap that some records pass, decodes
/// real records as the decoder built in code does.
#[cfg(all(
    feature = "format-ndjson",
    any(
        feature = "decode-base64",
        feature = "decode-hex",
        feature = "decode-gzip",
        feature = "decode-zlib",
        feature = "decode-zstd",
        feature = "decode-snappy",
        feature = "decode-text",
        feature = "decode-rsyslog"
    )
))]
#[test]
fn each_decoder_from_yaml_reads_as_the_one_built_in_code() {
    use crate::decode::{Codec, Decoder};

    /// The cap each row sets, under the size of the larger records.
    const CAP: usize = 4096;
    /// `name > ndjson` over JSON records encoded by `encode`, against the
    /// decoder of `codec` named `name` with the cap.
    fn row(
        name: &'static str,
        settings: &str,
        codec: Codec,
        encode: fn(&[u8]) -> Vec<u8>,
    ) -> Built {
        let decoder = Decoder::new(codec).named(name).with_max_bytes(CAP);
        Built {
            encode,
            then: " > ndjson",
            ..Built::new(name, settings, decoder, &["json", "ndjson"])
        }
    }
    let mut rows: Vec<Built> = Vec::new();
    let cap = format!("max_bytes: {CAP}");
    #[cfg(feature = "decode-base64")]
    {
        use base64::Engine;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        let codec = Codec::Base64 {
            url_safe: false,
            skip_whitespace: true,
        };
        let settings = format!("{{ {cap}, skip_whitespace: true }}");
        let wrapped: fn(&[u8]) -> Vec<u8> = |r| {
            let text = STANDARD.encode(r).into_bytes();
            text.chunks(76)
                .flat_map(|line| [line, &b"\n"[..]].concat())
                .collect()
        };
        rows.push(row("base64:x", &settings, codec, wrapped));
        let codec = Codec::Base64 {
            url_safe: true,
            skip_whitespace: false,
        };
        let url: fn(&[u8]) -> Vec<u8> = |r| URL_SAFE_NO_PAD.encode(r).into_bytes();
        let settings = format!("{{ {cap} }}");
        rows.push(row("base64url:x", &settings, codec, url));
    }
    #[cfg(feature = "decode-hex")]
    {
        let hex: fn(&[u8]) -> Vec<u8> = |r| {
            r.iter()
                .flat_map(|b| format!("{b:02x}").into_bytes())
                .collect()
        };
        let settings = format!("{{ {cap} }}");
        rows.push(row("hex:x", &settings, Codec::Hex, hex));
    }
    #[cfg(feature = "decode-gzip")]
    {
        let gzip: fn(&[u8]) -> Vec<u8> = |r| {
            use std::io::Write;
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(r).unwrap();
            e.finish().unwrap()
        };
        let settings = format!("{{ {cap} }}");
        rows.push(row("gzip:x", &settings, Codec::Gzip, gzip));
    }
    #[cfg(feature = "decode-zlib")]
    {
        let zlib: fn(&[u8]) -> Vec<u8> = |r| {
            use std::io::Write;
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(r).unwrap();
            e.finish().unwrap()
        };
        let settings = format!("{{ {cap} }}");
        rows.push(row("zlib:x", &settings, Codec::Zlib, zlib));
    }
    #[cfg(feature = "decode-zstd")]
    {
        let zstd: fn(&[u8]) -> Vec<u8> = |r| zstd::encode_all(r, 1).unwrap();
        let settings = format!("{{ {cap} }}");
        rows.push(row("zstd:x", &settings, Codec::Zstd, zstd));
    }
    #[cfg(feature = "decode-snappy")]
    {
        let framed: fn(&[u8]) -> Vec<u8> = |r| {
            use std::io::Write;
            let mut e = snap::write::FrameEncoder::new(Vec::new());
            e.write_all(r).unwrap();
            e.into_inner().unwrap()
        };
        let raw: fn(&[u8]) -> Vec<u8> = |r| snap::raw::Encoder::new().compress_vec(r).unwrap();
        let settings = format!("{{ {cap} }}");
        rows.push(row("snappy:x", &settings, Codec::Snappy, framed));
        rows.push(row("snappy_raw:x", &settings, Codec::SnappyRaw, raw));
    }
    #[cfg(feature = "decode-text")]
    {
        use crate::charset::Charset;
        let utf16le: fn(&[u8]) -> Vec<u8> = |r| {
            let text = String::from_utf8_lossy(r);
            text.encode_utf16().flat_map(u16::to_le_bytes).collect()
        };
        let settings = format!("{{ {cap} }}");
        let codec = Codec::Text(Charset::UTF_16LE);
        rows.push(row("utf16le:x", &settings, codec, utf16le));
        // The stock code page's name gives its label, and `{}` builds it.
        let settings = format!("{{ {cap} }}");
        let page = Codec::Text(Charset::for_label("windows-1252").unwrap());
        rows.push(row("charset:windows-1252", &settings, page, <[u8]>::to_vec));
        let settings = format!("{{ {cap}, charset: windows-1252 }}");
        let charset = row("charset:x", &settings, page, <[u8]>::to_vec);
        rows.push(Built {
            plain: Some("{ charset: windows-1252 }".to_owned()),
            ..charset
        });
    }
    #[cfg(feature = "decode-rsyslog")]
    {
        use crate::decode::Escaped;
        let escaped: fn(&[u8]) -> Vec<u8> = |r| {
            r.iter()
                .flat_map(|&b| match b {
                    ..0x20 | 0x80.. => format!("#{b:03o}").into_bytes(),
                    _ => vec![b],
                })
                .collect()
        };
        let codec = Codec::Rsyslog {
            prefix: b'#',
            escaped: Escaped::ControlsAndHigh,
        };
        let settings = format!("{{ {cap}, escaped: controls_and_high }}");
        rows.push(row("rsyslog:x", &settings, codec, escaped));
    }
    check_built(rows);
}

/// A code page decoder takes its label from its instance: the stock
/// `charset:windows-1252` builds with no settings and with a cap alone, as
/// does another page, and a bare `charset` with no label is refused. With
/// settings the stock instance is built by the factory `charset` holds, a
/// replacement included.
#[cfg(feature = "decode-text")]
#[test]
fn a_code_page_reads_its_label_from_its_instance() {
    let stock = Formats::stock();
    let cap = json!({ "max_bytes": 10 });
    let stock_page = stock.resolve("charset:windows-1252", None).unwrap();
    assert_eq!(stock_page.name(), "charset:windows-1252");
    for name in [
        "charset:windows-1252",
        "charset:shift_jis",
        "charset:utf-16le",
    ] {
        let built = stock
            .resolve(name, Some(&cap))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(built.name(), name);
    }
    for settings in [json!({}), cap.clone()] {
        let err = stock.resolve("charset", Some(&settings)).err();
        assert!(
            matches!(err, Some(ResolveError::Settings { .. })),
            "charset {settings}: {err:?}"
        );
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let factory: Factory = Arc::new(move |name, settings| {
        seen.fetch_add(1, Ordering::Relaxed);
        Formats::stock().resolve(name, settings)
    });
    let mut formats = Formats::stock();
    formats.register_factory("charset", factory).unwrap();
    let page = formats.resolve("charset:windows-1252", None).unwrap();
    assert_eq!(page.name(), "charset:windows-1252");
    assert_eq!(
        calls.load(Ordering::Relaxed),
        0,
        "no settings: the ready parser"
    );
    formats.resolve("charset:windows-1252", Some(&cap)).unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn a_format_that_needs_settings_says_so_without_them() {
    let names = [
        ("grok:x", cfg!(feature = "grok")),
        ("dissect:x", cfg!(feature = "format-dissect")),
        ("protobuf:x", cfg!(feature = "format-protobuf")),
        ("otlp:x", cfg!(feature = "format-otlp")),
        ("charset:x", cfg!(feature = "decode-text")),
    ];
    for (name, built) in names.into_iter().filter(|&(_, b)| b) {
        let err = ParsePlan::from_chain(name, &Formats::stock()).unwrap_err();
        assert!(
            matches!(err, PlanError::Resolve(ResolveError::Settings { .. })),
            "{name} ({built}): {err:?}"
        );
    }
}

/// A parser that never matches, under any name.
struct Idle(&'static str, Signature);

impl Parser for Idle {
    fn name(&self) -> &str {
        self.0
    }
    fn tier(&self) -> Tier {
        Tier::Byte
    }
    fn signature(&self) -> &Signature {
        &self.1
    }
    fn parse<'a>(&self, _: &'a [u8], _: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
        Ok(Parsed::NoMatch)
    }
}

/// An instance name has no dot: it prefixes field paths.
#[test]
fn a_dot_in_an_instance_name_is_refused_everywhere_a_name_enters() {
    let dotted =
        |e: &ResolveError| matches!(e, ResolveError::DottedInstance(n) if n == "grok:fw.prod");
    let idle = Idle("grok:fw.prod", Signature::builder().build().unwrap());
    let err = Formats::empty().register(Arc::new(idle)).unwrap_err();
    assert!(dotted(&err), "register: {err:?}");
    assert!(err.to_string().contains("grok:fw.prod"), "{err}");

    let factory: Factory = Arc::new(|name, settings| Formats::stock().resolve(name, settings));
    let err = Formats::empty()
        .register_factory("grok:fw.prod", factory)
        .unwrap_err();
    assert!(dotted(&err), "register_factory: {err:?}");

    let err = Formats::stock()
        .resolve("grok:fw.prod", None)
        .err()
        .unwrap();
    assert!(dotted(&err), "resolve: {err:?}");

    let config = yaml("chain: 'syslog > grok:fw.prod'\nsettings:\n  'grok:fw.prod': {}\n");
    let err = ParsePlan::compile(&config, &Formats::stock()).unwrap_err();
    assert!(
        matches!(&err, PlanError::Resolve(e) if dotted(e)),
        "config: {err:?}"
    );
}

#[test]
fn a_registered_factory_replaces_the_stock_one() {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let factory: Factory = Arc::new(move |name, settings| {
        seen.fetch_add(1, Ordering::Relaxed);
        Formats::stock().resolve(name, settings)
    });
    let mut formats = Formats::stock();
    assert!(matches!(
        formats.register_factory("kv:fw", Arc::clone(&factory)),
        Err(ResolveError::BadName(_))
    ));
    // kv is a candidate: registering builds it once with no settings, and a
    // bare `kv` is that parser after.
    formats.register_factory("kv", factory).unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let plan = ParsePlan::from_chain("syslog > kv", &formats).unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    formats.resolve("kv:fw", Some(&json!({}))).unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    let stock = ParsePlan::from_chain("syslog > kv", &Formats::stock()).unwrap();
    for line in &syslog_kv() {
        assert_eq!(readout(&plan, line, None), readout(&stock, line, None));
    }
}

#[test]
fn a_factory_over_a_candidate_must_build_it_under_its_name() {
    let refuses: Factory = Arc::new(|name, _| {
        Err(ResolveError::Settings {
            name: name.to_owned(),
            reason: "needs settings".to_owned(),
        })
    });
    let renames: Factory = Arc::new(|_, settings| Formats::stock().resolve("leef", settings));
    let hidden: Factory = Arc::new(|_, _| Ok(Arc::new(idle("cef")) as Arc<dyn Parser>));
    for (why, factory) in [
        ("needs settings", refuses),
        ("builds leef", renames),
        ("auto can't detect it", hidden),
    ] {
        let mut formats = Formats::stock();
        let err = formats.register_factory("cef", factory).unwrap_err();
        let hides = why.starts_with("auto");
        assert!(
            match &err {
                ResolveError::Undetectable(name) => hides && name == "cef",
                ResolveError::Settings { .. } => !hides,
                _ => false,
            },
            "{why}: {err:?}"
        );
        assert!(
            formats
                .candidates()
                .iter()
                .any(|p| p.name() == "cef" && p.detectable()),
            "{why}: stock cef stays a candidate"
        );
    }
}

/// `auto` never loses a format it detects to one it can't, from either
/// registry, and a name it never detected takes any parser.
#[test]
fn a_parser_auto_cant_detect_never_replaces_one_it_does() {
    let mut parsers = crate::parse::Parsers::new();
    crate::sub::formats::format::register_stock(&mut parsers).unwrap();
    let mut formats = Formats::stock();
    let replace = [
        parsers.register(Arc::new(idle("cef"))),
        formats.register(Arc::new(idle("cef"))),
    ];
    for err in replace {
        assert!(
            matches!(&err, Err(ResolveError::Undetectable(n)) if n == "cef"),
            "{err:?}"
        );
    }
    for _ in 0..2 {
        parsers.register(Arc::new(idle("idle"))).unwrap();
        formats.register(Arc::new(idle("idle"))).unwrap();
    }
}

/// A parser named `one` the first time it is asked and `two` after.
struct Renamed(AtomicUsize, Idle);

impl Parser for Renamed {
    fn name(&self) -> &str {
        let asked = self.0.fetch_add(1, Ordering::Relaxed);
        if asked == 0 { "one" } else { "two" }
    }
    fn tier(&self) -> Tier {
        self.1.tier()
    }
    fn signature(&self) -> &Signature {
        self.1.signature()
    }
    fn parse<'a>(&self, h: &'a [u8], out: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
        self.1.parse(h, out)
    }
}

#[test]
fn a_parser_is_held_under_the_one_name_that_was_checked() {
    let mut parsers = crate::parse::Parsers::new();
    let mut formats = Formats::empty();
    let renamed = || Arc::new(Renamed(AtomicUsize::new(0), idle("one")));
    parsers.register(renamed()).unwrap();
    formats.register(renamed()).unwrap();
    assert_eq!(formats.formats(), ["one"]);
    for held in [&parsers as &dyn Resolve, &formats] {
        assert!(held.resolve("one", None).is_ok());
        assert_eq!(held.candidates().len(), 1);
    }
}

/// Settings that build a candidate `auto` detects into one it can't fail the
/// compile, as registering that parser would.
#[test]
fn settings_that_hide_a_candidate_fail_the_compile() {
    let factory: Factory = Arc::new(|name, settings| match settings {
        None => Formats::stock().resolve(name, None),
        Some(_) => Ok(Arc::new(idle("cef")) as Arc<dyn Parser>),
    });
    let mut formats = Formats::stock();
    formats.register_factory("cef", factory).unwrap();
    for chain in ["cef > auto", "auto"] {
        let mut config = ParseConfig::from_chain(chain).unwrap();
        config.settings.insert("cef".into(), json!({}));
        let err = ParsePlan::compile(&config, &formats).unwrap_err();
        assert!(
            matches!(&err, PlanError::Undetectable { name } if name == "cef"),
            "{chain}: {err:?}"
        );
    }
}

/// A candidate a hop builds hidden from `auto` is detected as the variant the
/// plan's settings or a later hop build, though the hidden one is first, with
/// or without an explicit candidate list.
#[test]
fn a_detectable_variant_of_a_candidate_keeps_the_compile() {
    let factory: Factory = Arc::new(|name, settings| match settings {
        Some(s) if s["hidden"] == true => Ok(Arc::new(idle("cef")) as Arc<dyn Parser>),
        _ => Formats::stock().resolve(name, None),
    });
    let mut formats = Formats::stock();
    formats.register_factory("cef", factory).unwrap();
    for (what, chain, hop) in [
        ("plan", "cef > auto", None),
        ("later hop", "cef > cef > auto", Some(1)),
    ] {
        let mut config = ParseConfig::from_chain(chain).unwrap();
        config.chain[0]
            .settings
            .insert("cef".into(), json!({ "hidden": true }));
        match hop {
            Some(i) => {
                config.chain[i].settings.insert("cef".into(), json!({}));
                // Stock cef hands no body on, so `auto` reads a field.
                config.chain[i + 1].field = Some("msg".into());
            }
            None => {
                config.settings.insert("cef".into(), json!({}));
            }
        }
        for list in [None, Some(vec!["cef".to_owned()])] {
            config.candidates = list;
            let compiled = ParsePlan::compile(&config, &formats);
            assert!(
                compiled.is_ok(),
                "{what} {:?}: {:?}",
                config.candidates,
                compiled.err()
            );
        }
    }
}

/// A parser named `name` whose signature has no literal, so `auto` can't
/// detect it.
fn idle(name: &'static str) -> Idle {
    Idle(name, Signature::builder().build().unwrap())
}

#[cfg(feature = "format-xml")]
#[test]
fn under_auto_a_configured_instance_wins_over_the_stock_parser() {
    let keyed = json!({ "keyed": [{ "path": "Event.EventData.Data", "attribute": "Name" }] });
    let mut config = ParseConfig::from_chain("auto").unwrap();
    config.settings.insert("xml:ev".into(), keyed.clone());
    let auto = ParsePlan::compile(&config, &Formats::stock()).unwrap();
    let mut named = ParseConfig::from_chain("xml:ev").unwrap();
    named.settings.insert("xml:ev".into(), keyed);
    let configured = ParsePlan::compile(&named, &Formats::stock()).unwrap();
    let stock = ParsePlan::from_chain("xml", &Formats::stock()).unwrap();
    let mut differs = 0;
    let n = corpus::for_each_record_of(&["xml", "xml-lines"], |r| {
        let want = readout(&configured, r.bytes, None);
        differs += usize::from(want != readout(&stock, r.bytes, None));
        assert_eq!(readout(&auto, r.bytes, None), want, "{}", r.at());
    });
    assert!(differs > 0, "{n} records, the keyed rule changed none");
}

/// `auto` uses the parser a hop configured, unless the plan's own settings
/// name it. A hop's settings replace the plan's for that hop alone.
#[cfg(feature = "format-xml")]
#[test]
fn a_name_configured_on_a_hop_is_the_parser_auto_uses() {
    let keyed = json!({ "keyed": [{ "path": "Event.EventData.Data", "attribute": "Name" }] });
    let hop = json!({ "format": "auto", "fallback": "xml", "settings": { "xml": keyed } });
    // A bare name, the same with a candidates list, and an instance name.
    for (name, candidates) in [
        ("xml", None),
        ("xml", Some(json!(["xml"]))),
        ("xml:ev", None),
    ] {
        let hop = json!({ "format": "auto", "fallback": name, "settings": { name: keyed } });
        let mut config = json!({ "chain": [hop] });
        if let Some(list) = candidates {
            config["candidates"] = list;
        }
        let config: ParseConfig = serde_json::from_value(config).unwrap();
        let auto = ParsePlan::compile(&config, &Formats::stock())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut named = ParseConfig::from_chain(name).unwrap();
        named.settings.insert(name.into(), keyed.clone());
        let configured = ParsePlan::compile(&named, &Formats::stock()).unwrap();
        let mut seen = 0;
        let n = corpus::for_each_record_of(&["xml", "xml-lines"], |r| {
            let want = readout(&configured, r.bytes, None);
            seen += usize::from(want.1 == 1);
            assert_eq!(readout(&auto, r.bytes, None), want, "{name}: {}", r.at());
        });
        assert!(seen > 0, "{name}: {n} records, none parsed as xml");
    }

    // With plan settings for xml, auto uses those and the hop keeps its own.
    let both: ParseConfig =
        serde_json::from_value(json!({ "chain": [hop], "settings": { "xml": {} } })).unwrap();
    let auto = ParsePlan::compile(&both, &Formats::stock()).unwrap();
    let stock = ParsePlan::from_chain("xml", &Formats::stock()).unwrap();
    corpus::for_each_record_of(&["xml", "xml-lines"], |r| {
        let want = readout(&stock, r.bytes, None);
        assert_eq!(
            readout(&auto, r.bytes, None),
            want,
            "plan settings: {}",
            r.at()
        );
    });

    // One hop configures xml and another names it bare, in either order. The
    // second hop reads a field, as only the first reads the record.
    let first = |s: bool| json!({ "format": "xml", "settings": if s { json!({ "xml": keyed }) } else { json!({}) } });
    let second = |s: bool| json!({ "field": "Event", "format": "xml", "settings": if s { json!({ "xml": keyed }) } else { json!({}) } });
    for chain in [
        json!([first(true), second(false)]),
        json!([first(false), second(true)]),
    ] {
        let config: ParseConfig = serde_json::from_value(json!({ "chain": chain })).unwrap();
        ParsePlan::compile(&config, &Formats::stock()).unwrap_or_else(|e| panic!("{chain}: {e}"));
    }
}

#[test]
fn candidates_with_no_auto_hop_fail_the_compile() {
    let mut config = ParseConfig::from_chain("syslog").unwrap();
    config.detect_bodies = false;
    config.candidates = Some(vec!["cef".into()]);
    let err = ParsePlan::compile(&config, &Formats::stock()).unwrap_err();
    assert!(matches!(err, PlanError::StrayCandidates), "{err:?}");
}

#[test]
fn an_instance_name_prefixes_its_fields_as_written() {
    let named = ParsePlan::from_chain("syslog > cef:x-y", &Formats::stock()).unwrap();
    let stock = ParsePlan::from_chain("syslog > cef", &Formats::stock()).unwrap();
    let mut parsed = 0;
    let n = corpus::for_each_record("cef", |r| {
        let want = readout(&stock, r.bytes, Some(("cef.", "cef:x-y.")));
        parsed += usize::from(want.1 == 2);
        assert_eq!(readout(&named, r.bytes, None), want, "{}", r.at());
    });
    assert!(parsed > 0, "{n} records, none parsed as syslog > cef");
}

#[cfg(feature = "grok")]
#[test]
fn a_registered_parser_replaces_the_stock_one() {
    let mine: Arc<dyn Parser> = Arc::new(
        crate::grok::Grok::builder("cef")
            .pattern("CEF:%{GREEDYDATA:rest}")
            .build()
            .unwrap(),
    );
    let mut formats = Formats::stock();
    formats.register(Arc::clone(&mine)).unwrap();
    assert!(Arc::ptr_eq(&formats.resolve("cef", None).unwrap(), &mine));
    let order: Vec<String> = formats
        .candidates()
        .iter()
        .map(|p| p.name().to_owned())
        .collect();
    let stock: Vec<String> = Formats::stock()
        .candidates()
        .iter()
        .map(|p| p.name().to_owned())
        .collect();
    assert_eq!(order, stock, "a replaced parser keeps its place");
}

#[test]
fn candidates_pin_what_auto_detects() {
    let stock = Formats::stock();
    let named = ParsePlan::from_chain("cef", &stock).unwrap();
    let mut config = ParseConfig::from_chain("auto").unwrap();
    config.candidates = Some(vec!["cef".into()]);
    let only_cef = ParsePlan::compile(&config, &stock).unwrap();
    config.candidates = Some(vec!["leef".into()]);
    let only_leef = ParsePlan::compile(&config, &stock).unwrap();
    let mut parsed = 0;
    let n = corpus::for_each_record("cef", |r| {
        let want = readout(&named, r.bytes, None);
        if want.1 == 1 {
            parsed += 1;
            assert_eq!(readout(&only_cef, r.bytes, None), want, "{}", r.at());
        }
        assert_eq!(readout(&only_leef, r.bytes, None).1, 0, "{}", r.at());
    });
    assert!(parsed > 0, "{n} records, none parsed as cef");

    config.candidates = Some(vec!["nosuch".into()]);
    assert!(matches!(
        ParsePlan::compile(&config, &stock),
        Err(PlanError::Resolve(_))
    ));
}

#[cfg(feature = "format-xml")]
#[test]
fn an_instance_named_as_a_candidate_is_detected_under_its_name() {
    let mut config = ParseConfig::from_chain("auto").unwrap();
    config.settings.insert("xml:ev".into(), json!({}));
    config.candidates = Some(vec!["xml:ev".into()]);
    let configured = ParsePlan::compile(&config, &Formats::stock()).unwrap();
    let stock = ParsePlan::from_chain("xml", &Formats::stock()).unwrap();
    let mut detected = 0;
    let n = corpus::for_each_record("xml", |r| {
        let got = readout(&configured, r.bytes, None);
        detected += usize::from(got.1 == 1);
        assert_eq!(got, readout(&stock, r.bytes, None), "{}", r.at());
    });
    assert!(detected > 0, "{n} records, xml:ev never detected");
}

#[test]
fn a_settings_key_no_hop_names_is_a_candidate_only_under_auto() {
    let stray = |chain: &str, key: &str| {
        let mut config = ParseConfig::from_chain(chain).unwrap();
        config.settings.insert(key.into(), json!({}));
        ParsePlan::compile(&config, &Formats::stock()).err()
    };
    if cfg!(feature = "format-xml") {
        assert!(stray("syslog > auto", "xml:ev").is_none());
        let err = stray("syslog > kv", "xml:ev");
        assert!(
            matches!(&err, Some(PlanError::StraySettings { key }) if key == "xml:ev"),
            "{err:?}"
        );
    }
    // kv has no signature, so auto can't detect it and its settings stay unused.
    let err = stray("syslog > auto", "kv:fw");
    assert!(
        matches!(&err, Some(PlanError::StraySettings { key }) if key == "kv:fw"),
        "{err:?}"
    );
}

#[cfg(feature = "grok")]
#[test]
fn a_parser_auto_cant_detect_is_neither_a_candidate_nor_left_unused() {
    let greedy = json!({ "patterns": ["%{GREEDYDATA:msg}"] });
    let mut config = ParseConfig::from_chain("auto").unwrap();
    config.settings.insert("grok:any".into(), greedy);
    let err = ParsePlan::compile(&config, &Formats::stock()).unwrap_err();
    assert!(
        matches!(&err, PlanError::StraySettings { key } if key == "grok:any"),
        "{err:?}"
    );

    config.candidates = Some(vec!["grok:any".into()]);
    let err = ParsePlan::compile(&config, &Formats::stock()).unwrap_err();
    assert!(
        matches!(&err, PlanError::Undetectable { name } if name == "grok:any"),
        "{err:?}"
    );
}

#[test]
fn formats_lists_every_stock_name_and_each_resolves() {
    let stock = Formats::stock();
    let names = stock.formats();
    assert!(names.is_sorted_by(|a, b| a < b), "{names:?}");
    for parser in stock.candidates() {
        assert!(names.contains(&parser.name()), "{}", parser.name());
    }
    for (name, on) in [
        ("csv", cfg!(feature = "format-csv")),
        ("dissect", cfg!(feature = "format-dissect")),
        ("grok", cfg!(feature = "grok")),
        ("ini", cfg!(feature = "format-ini")),
        ("properties", cfg!(feature = "format-ini")),
        ("dotenv", cfg!(feature = "format-ini")),
        ("http", cfg!(feature = "format-http")),
        ("headers", cfg!(feature = "format-http")),
        ("aws_alb", cfg!(feature = "format-cloud")),
        ("aws_nlb", cfg!(feature = "format-cloud")),
        ("aws_elb", cfg!(feature = "format-cloud")),
        ("aws_s3", cfg!(feature = "format-cloud")),
        ("aws_vpc_flow", cfg!(feature = "format-cloud")),
        ("protobuf", cfg!(feature = "format-protobuf")),
        ("otlp", cfg!(feature = "format-otlp")),
        ("charset", cfg!(feature = "decode-text")),
    ] {
        assert_eq!(names.contains(&name), on, "{name}");
    }
    // A name needing settings gives `Settings`, any other resolves. Each
    // refuses a key it doesn't know: a factory names it, a parser with no
    // factory takes no settings at all.
    let unknown = json!({ "no_such_key": 1 });
    let mut factories = 0;
    for name in &names {
        match stock.resolve(name, None) {
            Ok(_) | Err(ResolveError::Settings { .. }) => {}
            Err(e) => panic!("{name}: {e}"),
        }
        let instance = if name.contains(':') {
            (*name).to_owned()
        } else {
            format!("{name}:x")
        };
        match stock.resolve(&instance, Some(&unknown)) {
            Err(ResolveError::Settings { reason, .. }) if reason.contains("no_such_key") => {
                factories += 1;
            }
            Err(ResolveError::Settings { reason, .. })
                if reason == "this parser takes no settings" => {}
            other => panic!("{instance}: {:?}", other.map(|p| p.name().to_owned())),
        }
    }
    // syslog and kv always, and every factory this build has.
    assert!(factories >= 2, "{factories} of {}", names.len());
}

#[cfg(feature = "grok")]
#[test]
fn formats_lists_a_registered_parser_and_factory() {
    fn mine(name: &str) -> crate::grok::Grok {
        crate::grok::Grok::builder(name)
            .pattern("%{GREEDYDATA:rest}")
            .build()
            .unwrap()
    }

    let before = Formats::stock().formats().len();
    let mut formats = Formats::stock();
    formats.register(Arc::new(mine("registered"))).unwrap();
    let factory: Factory = Arc::new(|name, _| Ok(Arc::new(mine(name)) as Arc<dyn Parser>));
    formats.register_factory("built", factory).unwrap();
    let after = formats.formats();
    assert!(
        after.contains(&"registered") && after.contains(&"built"),
        "{after:?}"
    );
    assert_eq!(after.len(), before + 2);
    assert!(formats.resolve("built", None).is_ok());
}

/// A parser registered under a name already held keeps that name's place in
/// `auto`'s order, in both registries.
#[test]
fn a_replaced_parser_keeps_its_place_among_the_candidates() {
    let (first, again) = (Formats::stock().candidates(), Formats::stock().candidates());
    assert!(first.len() >= 2, "{} stock candidates", first.len());
    let names = |held: &dyn Resolve| -> Vec<String> {
        held.candidates()
            .iter()
            .map(|p| p.name().to_owned())
            .collect()
    };
    let want = [first[0].name().to_owned(), first[1].name().to_owned()];

    let mut parsers = crate::parse::Parsers::new();
    let mut formats = Formats::empty();
    for parser in [&first[0], &first[1], &again[0]] {
        parsers.register(Arc::clone(parser)).unwrap();
        formats.register(Arc::clone(parser)).unwrap();
    }
    for (registry, held) in [("Parsers", &parsers as &dyn Resolve), ("Formats", &formats)] {
        assert_eq!(names(held), want, "{registry}");
        assert!(Arc::ptr_eq(&held.candidates()[0], &again[0]), "{registry}");
    }
}

/// `hec` and `beats` join `auto` where a plan's `candidates` lists them, and
/// neither registering one, a caller's own included, nor giving it settings
/// does that.
#[cfg(all(
    feature = "format-hec",
    feature = "format-beats",
    feature = "format-ndjson"
))]
#[test]
fn an_opt_in_format_stays_out_of_auto_until_it_is_listed() {
    let mut formats = Formats::stock();
    let auto = formats.candidates().len();
    for name in ["hec", "beats"] {
        let held = formats.resolve(name, None).unwrap();
        formats.register(held).unwrap();
        let sign = Signature::builder().any_of(["own"]).build().unwrap();
        formats.register(Arc::new(Idle(name, sign))).unwrap();
    }
    assert_eq!(formats.candidates().len(), auto);

    let formats = Formats::stock();
    let lenient = json!({ "lenient": true });
    let mut config = ParseConfig::from_chain("auto").unwrap();
    config.settings.insert("hec".into(), lenient.clone());
    let err = ParsePlan::compile(&config, &formats).unwrap_err();
    assert!(
        matches!(&err, PlanError::StraySettings { key } if key == "hec"),
        "{err:?}"
    );
    // A lenient parser takes any object with an `event`, so `auto` can't pick it.
    config.candidates = Some(vec!["hec".into(), "ndjson".into()]);
    let err = ParsePlan::compile(&config, &formats).unwrap_err();
    assert!(
        matches!(&err, PlanError::Undetectable { name } if name == "hec"),
        "{err:?}"
    );
    config.settings.clear();
    let listed = ParsePlan::compile(&config, &formats).unwrap();
    let record = br#"{"event":"x","host":"h"}"#;
    assert_eq!(
        listed.parse(record, &mut Fields::new()).format(),
        Some("hec")
    );

    // A hop that names it with settings leaves the values below to the rest.
    let mut config = ParseConfig::from_chain(r#"hec > field("inner"):auto"#).unwrap();
    config.chain[0].settings.insert("hec".into(), lenient);
    let plan = ParsePlan::compile(&config, &formats).unwrap();
    let nested = br#"{"event":{"inner":"{\"event\":\"x\",\"channel\":\"c\"}"}}"#;
    let mut out = Fields::new();
    plan.parse(nested, &mut out);
    assert!(out.get("ndjson.channel").is_some(), "{out:?}");
}

/// One parser object a registry gives under two names is one candidate, under
/// the name the config built it with.
#[cfg(feature = "format-cef")]
#[test]
fn an_aliased_candidate_takes_the_name_the_config_gave_it() {
    struct Aliased(Arc<dyn Parser>);

    impl Resolve for Aliased {
        fn resolve(
            &self,
            name: &str,
            _: Option<&serde_json::Value>,
        ) -> Result<Arc<dyn Parser>, ResolveError> {
            match name {
                "cef" | "arcsight" => Ok(Arc::clone(&self.0)),
                _ => Err(ResolveError::Unknown(name.to_owned())),
            }
        }

        fn candidates(&self) -> Vec<Arc<dyn Parser>> {
            vec![Arc::clone(&self.0)]
        }
    }

    /// Counts its calls and matches nothing, so `auto` tries every candidate.
    struct Tally(Arc<dyn Parser>, AtomicUsize);

    impl Parser for Tally {
        fn name(&self) -> &str {
            self.0.name()
        }
        fn tier(&self) -> Tier {
            self.0.tier()
        }
        fn signature(&self) -> &Signature {
            self.0.signature()
        }
        fn parse<'a>(&self, _: &'a [u8], _: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
            self.1.fetch_add(1, Ordering::Relaxed);
            Ok(Parsed::NoMatch)
        }
    }

    let cef = Formats::stock().resolve("cef", None).unwrap();
    let registry = Aliased(cef);
    let line = b"CEF:0|Acme|Wall|1|100|blocked|7|act=deny";
    for (config, want) in [
        ("chain: auto\n", "cef"),
        ("chain: auto\nsettings:\n  arcsight: {}\n", "arcsight"),
    ] {
        let plan = ParsePlan::compile(&yaml(config), &registry).unwrap();
        let mut trace = crate::parse::Trace::new();
        let outcome = plan.parse_traced(line, &mut Fields::new(), &mut trace);
        assert_eq!(outcome.status(), ParseStatus::Parsed, "{config}");
        let named = (outcome.format(), outcome.instance(&plan));
        assert_eq!(named, (Some("cef"), Some(want)), "{config}");
        let ran: Vec<_> = trace
            .steps()
            .iter()
            .filter_map(|s| s.parser.as_deref())
            .collect();
        assert_eq!(ran, [want], "{config}");
    }
    let tally = Arc::new(Tally(Arc::clone(&registry.0), AtomicUsize::new(0)));
    let counted = Aliased(Arc::clone(&tally) as Arc<dyn Parser>);
    let both = "chain: auto\nsettings:\n  cef: {}\n  arcsight: {}\n";
    let plan = ParsePlan::compile(&yaml(both), &counted).unwrap();
    // Settings for both names still try the object once a record.
    let outcome = plan.parse(line, &mut Fields::new());
    assert_ne!(outcome.status(), ParseStatus::Parsed);
    assert_eq!(tally.1.load(Ordering::Relaxed), 1);
}
