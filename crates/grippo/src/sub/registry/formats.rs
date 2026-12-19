// Project:   grippo
// File:      crates/grippo/src/sub/registry/formats.rs
// Purpose:   The registry that builds each format from its name and settings
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::collections::HashMap;
use std::sync::Arc;

use crate::sub::parser::parse::{
    Parser, Resolve, ResolveError, detects, format_of, valid_parser_name,
};

/// Builds a format's parser from its name and settings.
///
/// The name is the one asked for, such as `kv:fw`, and the settings are
/// `None` when the config gives none. It returns [`ResolveError::Settings`]
/// when the settings don't fit, or when the format can't build without them.
pub type Factory = Arc<
    dyn Fn(&str, Option<&serde_json::Value>) -> Result<Arc<dyn Parser>, ResolveError> + Send + Sync,
>;

/// What one name resolves to: a ready parser for no settings, a factory for
/// settings, or both.
#[derive(Clone)]
struct Entry {
    parser: Option<Arc<dyn Parser>>,
    factory: Option<Factory>,
}

/// The formats a chain names, each built from its settings, so an
/// application writes no constructor.
///
/// - A name is `format` or `format:instance`. The format picks the parser or
///   factory. The plan keeps the whole name for the fields' prefix and the
///   counters' label.
/// - With no settings a name resolves to its own ready parser, else its
///   format's. With settings the factory its format holds builds one, so a
///   stock instance such as `charset:windows-1252` builds from `charset`'s.
/// - A format that can't build without settings, such as `grok`, `dissect`
///   or `protobuf`, gives [`ResolveError::Settings`] when it has none.
/// - A parser or factory registered under a name replaces what the name
///   held, a stock one included, as long as `auto` can still detect a
///   candidate it detected.
#[derive(Clone, Default)]
pub struct Formats {
    entries: HashMap<String, Entry>,
    /// The names `auto` chooses from, in order.
    order: Vec<String>,
}

impl std::fmt::Debug for Formats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut names: Vec<&str> = self.entries.keys().map(String::as_str).collect();
        names.sort_unstable();
        f.debug_struct("Formats")
            .field("names", &names)
            .field("candidates", &self.order)
            .finish()
    }
}

impl Formats {
    /// No formats.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Every stock parser this build has, `auto` choosing from them in the
    /// order cef, cri, gelf, kv, leef, ndjson, syslog, syslog with optional
    /// PRI, xml, then the decoders. `hec` and `beats` are held too, and `auto`
    /// takes them where a plan's `candidates` lists them. `uri` and `query`
    /// are held for a chain that names them, and `auto` never detects them.
    /// A caller registers more.
    ///
    /// These build from settings where the build has them: `syslog`,
    /// `syslog_nopri`, `ndjson`, `gelf`, `hec`, `kv`, `xml`, `csv`, `dissect`, `grok`,
    /// `ini`, `properties`, `dotenv`, `http`, `headers`, the cloud logs
    /// (`aws_alb`, `aws_nlb`, `aws_elb`, `aws_s3`, `aws_vpc_flow`),
    /// `protobuf`, `otlp` and every decoder, a code page's under `charset`.
    #[must_use]
    pub fn stock() -> Self {
        let mut formats = Self::empty();
        for parser in crate::sub::formats::format::stock() {
            let name = parser.name().to_owned();
            if !crate::sub::formats::format::OPT_IN.contains(&name.as_str()) {
                formats.order.push(name.clone());
            }
            formats.entries.insert(
                name,
                Entry {
                    parser: Some(parser),
                    factory: None,
                },
            );
        }
        for (format, factory) in stock_factories() {
            formats
                .entries
                .entry(format.to_owned())
                .or_insert(Entry {
                    parser: None,
                    factory: None,
                })
                .factory = Some(factory);
        }
        formats
    }

    /// Every format name held, ready parsers and factory-only formats alike,
    /// in sorted order.
    #[must_use]
    pub fn formats(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.entries.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }

    /// Add `parser` under its own name, replacing whatever the name held. A
    /// new name joins the end of the candidates `auto` chooses from, and a
    /// replaced one keeps its place.
    ///
    /// # Errors
    ///
    /// [`ResolveError::BadName`] when the name isn't `format` or
    /// `format:instance`, and [`ResolveError::DottedInstance`] when only the
    /// instance's dot breaks it. [`ResolveError::Undetectable`] when `auto`
    /// detects the candidate it replaces and can't detect `parser`.
    pub fn register(&mut self, parser: Arc<dyn Parser>) -> Result<(), ResolveError> {
        let name = parser.name().to_owned();
        if !valid_parser_name(&name) {
            return Err(ResolveError::bad_name(&name));
        }
        if self.order.contains(&name) {
            self.keeps_detection(&name, parser.as_ref())?;
        } else {
            self.order.push(name.clone());
        }
        self.entries.insert(
            name,
            Entry {
                parser: Some(parser),
                factory: None,
            },
        );
        Ok(())
    }

    /// Build every parser of `format` with `factory`, replacing whatever the
    /// format held. A format among the candidates is built once here with no
    /// settings, and that parser is what `auto` and a bare name get.
    ///
    /// # Errors
    ///
    /// [`ResolveError::BadName`] when `format` isn't a format name, such as
    /// one with an instance, and [`ResolveError::DottedInstance`] when it is
    /// one with a dotted instance. For a format among the candidates, the error the
    /// factory gives with no settings, and [`ResolveError::Undetectable`] when
    /// `auto` detects the format and can't detect what the factory builds, so
    /// `auto` never loses it unseen.
    pub fn register_factory(&mut self, format: &str, factory: Factory) -> Result<(), ResolveError> {
        if format.contains(':') || !valid_parser_name(format) {
            return Err(ResolveError::bad_name(format));
        }
        let parser = if self.order.iter().any(|name| name == format) {
            let parser = built(format, format, &factory, None)?;
            self.keeps_detection(format, parser.as_ref())?;
            Some(parser)
        } else {
            None
        };
        self.entries.insert(
            format.to_owned(),
            Entry {
                parser,
                factory: Some(factory),
            },
        );
        Ok(())
    }

    /// [`ResolveError::Undetectable`] when `auto` detects the candidate
    /// `name` and can't detect `parser`.
    fn keeps_detection(&self, name: &str, parser: &dyn Parser) -> Result<(), ResolveError> {
        let held = self.resolve(name, None).is_ok_and(|p| detects(p.as_ref()));
        if held && !detects(parser) {
            return Err(ResolveError::Undetectable(name.to_owned()));
        }
        Ok(())
    }
}

impl Resolve for Formats {
    fn resolve(
        &self,
        name: &str,
        settings: Option<&serde_json::Value>,
    ) -> Result<Arc<dyn Parser>, ResolveError> {
        if !valid_parser_name(name) {
            return Err(ResolveError::bad_name(name));
        }
        let format = format_of(name);
        let (exact, held) = (self.entries.get(name), self.entries.get(format));
        if exact.is_none() && held.is_none() {
            return Err(crate::sub::registry::resolve_error(name));
        }
        // A ready parser serves the name with no settings. Settings go to
        // the factory the format holds when the name resolves.
        let parser = exact.or(held).and_then(|e| e.parser.as_ref());
        let factory = held.and_then(|e| e.factory.as_ref());
        match (settings, parser, factory) {
            (None, Some(parser), _) => Ok(Arc::clone(parser)),
            (_, _, Some(factory)) => built(name, format, factory, settings),
            _ => Err(ResolveError::Settings {
                name: name.to_owned(),
                reason: "this parser takes no settings".to_owned(),
            }),
        }
    }

    fn candidates(&self) -> Vec<Arc<dyn Parser>> {
        self.order
            .iter()
            .filter_map(|name| self.resolve(name, None).ok())
            .collect()
    }
}

/// `factory`'s parser for `name`, which must be of `format`: named `name`
/// for a bare format, so a candidate keeps the name it was registered under.
fn built(
    name: &str,
    format: &str,
    factory: &Factory,
    settings: Option<&serde_json::Value>,
) -> Result<Arc<dyn Parser>, ResolveError> {
    let parser = factory(name, settings)?;
    let got = parser.name();
    let fits = if name == format {
        got == name
    } else {
        format_of(got) == format
    };
    if fits {
        Ok(parser)
    } else {
        Err(ResolveError::Settings {
            name: name.to_owned(),
            reason: format!("its factory built a parser named {got:?}"),
        })
    }
}

/// The settings of a format that takes none: an object with no key.
#[cfg(any(feature = "format-uri", feature = "format-query"))]
type Empty = serde_json::Map<String, serde_json::Value>;

#[cfg(any(feature = "format-uri", feature = "format-query"))]
fn no_settings(settings: &Empty) -> Result<(), &'static str> {
    if settings.is_empty() {
        Ok(())
    } else {
        Err("this parser takes no settings")
    }
}

/// The stock factories this build has, by format.
#[allow(
    unused_mut,
    clippy::vec_init_then_push,
    reason = "each push sits behind its own feature"
)]
fn stock_factories() -> Vec<(&'static str, Factory)> {
    let mut all: Vec<(&'static str, Factory)> = Vec::new();
    #[cfg(feature = "format-syslog")]
    {
        use crate::sub::formats::format::syslog::{Syslog, SyslogConfig};
        // The name `syslog_nopri` sets `pri_optional`, and `syslog` refuses it,
        // so each name builds its own format.
        let syslog = configured(Some(Default::default), |name: &str, c: &SyslogConfig| {
            let nopri = name.split(':').next() == Some("syslog_nopri");
            if !nopri && c.pri_optional {
                return Err("pri_optional builds syslog_nopri: name that format instead");
            }
            let mut config = c.clone();
            config.pri_optional = nopri;
            Ok(Syslog::from_config(&config))
        });
        all.push(("syslog", Arc::clone(&syslog)));
        all.push(("syslog_nopri", syslog));
    }
    #[cfg(feature = "format-ndjson")]
    {
        use crate::sub::formats::format::ndjson::Ndjson;
        let ndjson = |_: &str, c: &_| Ok::<_, std::convert::Infallible>(Ndjson::from_config(c));
        all.push(("ndjson", configured(Some(Default::default), ndjson)));
    }
    #[cfg(feature = "format-gelf")]
    {
        use crate::sub::formats::format::gelf::{Gelf, GelfConfig};
        let gelf =
            |_: &str, c: &GelfConfig| Ok::<_, std::convert::Infallible>(Gelf::from_config(c));
        all.push(("gelf", configured(Some(Default::default), gelf)));
    }
    #[cfg(feature = "format-hec")]
    {
        use crate::sub::formats::format::hec::{Hec, HecConfig};
        let hec = |_: &str, c: &HecConfig| Ok::<_, std::convert::Infallible>(Hec::from_config(c));
        all.push(("hec", configured(Some(Default::default), hec)));
    }
    #[cfg(feature = "format-ini")]
    {
        let ini = configured(
            Some(Default::default),
            crate::sub::formats::format::ini::Ini::from_config,
        );
        for format in ["ini", "properties", "dotenv"] {
            all.push((format, Arc::clone(&ini)));
        }
    }
    #[cfg(feature = "format-http")]
    {
        let http = configured(
            Some(Default::default),
            crate::sub::formats::format::http::Http::from_config,
        );
        for format in ["http", "headers"] {
            all.push((format, Arc::clone(&http)));
        }
    }
    #[cfg(feature = "format-cloud")]
    {
        let cloud = configured(
            Some(Default::default),
            crate::sub::formats::format::cloud::CloudLog::from_config,
        );
        for format in ["aws_alb", "aws_nlb", "aws_elb", "aws_s3", "aws_vpc_flow"] {
            all.push((format, Arc::clone(&cloud)));
        }
    }
    #[cfg(feature = "format-uri")]
    {
        use crate::sub::formats::format::uri::Uri;
        let uri = |_: &str, c: &Empty| no_settings(c).map(|()| Uri::new());
        all.push(("uri", configured(Some(Default::default), uri)));
    }
    #[cfg(feature = "format-query")]
    {
        use crate::sub::formats::format::query::Query;
        let query = |_: &str, c: &Empty| no_settings(c).map(|()| Query::new());
        all.push(("query", configured(Some(Default::default), query)));
    }
    #[cfg(feature = "format-protobuf")]
    {
        let protobuf = configured(
            None,
            crate::sub::formats::format::protobuf::Protobuf::from_config,
        );
        #[cfg(feature = "format-otlp")]
        all.push(("otlp", Arc::clone(&protobuf)));
        all.push(("protobuf", protobuf));
    }
    #[cfg(any(
        feature = "decode-base64",
        feature = "decode-hex",
        feature = "decode-gzip",
        feature = "decode-zlib",
        feature = "decode-zstd",
        feature = "decode-snappy",
        feature = "decode-text",
        feature = "decode-rsyslog"
    ))]
    {
        let decoder = configured(
            Some(Default::default),
            crate::sub::formats::decode::Decoder::from_config,
        );
        for stock in crate::sub::formats::decode::stock() {
            all.push((stock.codec().name(), Arc::clone(&decoder)));
        }
    }
    #[cfg(feature = "format-kv")]
    all.push((
        "kv",
        configured(None, |_, c| {
            crate::sub::formats::format::kv::Kv::from_config(c)
        }),
    ));
    #[cfg(feature = "format-xml")]
    all.push((
        "xml",
        configured(
            Some(Default::default),
            crate::sub::formats::format::xml::Xml::from_config,
        ),
    ));
    #[cfg(feature = "format-csv")]
    all.push((
        "csv",
        configured(Some(Default::default), |_, c| {
            crate::sub::formats::format::csv::Csv::from_config(c)
        }),
    ));
    #[cfg(feature = "format-dissect")]
    all.push((
        "dissect",
        configured(None, |_, c| {
            crate::sub::formats::format::dissect::Dissect::from_config(c)
        }),
    ));
    #[cfg(feature = "grok")]
    all.push((
        "grok",
        configured(None, |name, c| {
            crate::sub::grok::grok::Grok::from_config(name, c)
        }),
    ));
    all
}

/// A factory that reads settings into `C` and builds with `build`. With no
/// settings it builds from `default`, and with no default it says the format
/// needs settings.
#[cfg(any(
    feature = "format-syslog",
    feature = "format-ndjson",
    feature = "format-gelf",
    feature = "format-ini",
    feature = "format-http",
    feature = "format-cloud",
    feature = "format-protobuf",
    feature = "format-kv",
    feature = "format-xml",
    feature = "format-csv",
    feature = "format-dissect",
    feature = "format-uri",
    feature = "format-query",
    feature = "grok",
    feature = "decode-base64",
    feature = "decode-hex",
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy",
    feature = "decode-text",
    feature = "decode-rsyslog"
))]
fn configured<C, P, E>(
    default: Option<fn() -> C>,
    build: impl Fn(&str, &C) -> Result<P, E> + Send + Sync + 'static,
) -> Factory
where
    C: serde::de::DeserializeOwned + 'static,
    P: Parser + 'static,
    E: std::fmt::Display,
{
    Arc::new(move |name, settings| {
        let bad = |reason: String| ResolveError::Settings {
            name: name.to_owned(),
            reason,
        };
        let config = match (settings, default) {
            (Some(value), _) => C::deserialize(value).map_err(|e| bad(e.to_string()))?,
            (None, Some(default)) => default(),
            (None, None) => return Err(bad("this format needs settings".to_owned())),
        };
        let parser = build(name, &config).map_err(|e| bad(e.to_string()))?;
        Ok(Arc::new(parser) as Arc<dyn Parser>)
    })
}
