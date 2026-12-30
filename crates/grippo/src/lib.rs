// Project:   grippo
// File:      crates/grippo/src/lib.rs
// Purpose:   Crate root
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Drop-in grok and regex, plus CEL and scrubbing, on optimised tuned typed primitives.
//! Up to 5x faster on 8x less CPU than the stock Rust regex.
//!
//! Grok and regex are how a pattern is written, not how it runs. Every
//! matcher and parser reports the [`Tier`] it runs on, and the regex
//! engine runs only when no native route covers the pattern.
//!
//! # Quick start
//!
//! Build a parser once per source, then run it on each line. Grok needs the
//! `grok` feature, and [docs/feature-flags.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/feature-flags.md)
//! lists the rest.
//!
//! ```
//! # #[cfg(feature = "grok")] {
//! use grippo::Tier;
//! use grippo::grok::Grok;
//! use grippo::parse::{Fields, Parsed, Parser};
//!
//! let grok = Grok::builder("grok:app")
//!     .pattern("^%{TIMESTAMP_ISO8601:ts} %{WORD:level} %{GREEDYDATA:msg}$")
//!     .build()?;
//! assert_eq!(grok.tier(), Tier::Field);
//!
//! let mut out = Fields::new();
//! let parsed = grok.parse(b"2026-12-16T01:02:03Z WARN disk full", &mut out)?;
//! assert_eq!(parsed, Parsed::Done);
//! assert_eq!(out.len(), 3);
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Sync by default, tokio when you ask
//!
//! grippo is sync. It takes `&[u8]` and `&str`, loads no files and opens no
//! sockets, so parsing, matching and scrubbing have no async form: call them
//! on each record wherever it is. Bytes meet I/O only in `grippo::framing`
//! (the `framing` feature), where a stream is framed into records and records
//! into a stream. `framing::Scanner` and `framing::Writer` do that with no I/O
//! at all, and `framing::frames` and `framing::write_frames` run them over
//! `BufRead` and `Write`. The `tokio` feature adds `framing::tokio`, with the
//! same two helpers over `AsyncRead` and `AsyncWrite` and the tokio-util codec
//! under them. It never changes a sync item, and nothing else in grippo needs
//! it.
//!
//! On a tokio runtime, parse or scrub a record inline in the task that read
//! it. The `tokio` feature's `tokio` module covers the rest:
//! `tokio::sized` runs a big record through `tokio::off_worker`, which on a
//! multi-thread runtime's worker hands its other tasks to another thread
//! where tokio allows it (its docs give the limits and a panic), and
//! `tokio::build` builds an
//! engine on the blocking pool. A batch goes to your pool, such as rayon. A
//! `frames()` loop calls `consume_budget().await` a record. docs/async.md has
//! the costs and the sizes.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(unsafe_code)]

// Generated code names this crate `::grippo`, as it would from outside.
extern crate self as grippo;

// A build with either feature and no engine that logs or counts leaves its crate unused.
#[cfg(feature = "metrics")]
use metrics as _;
#[cfg(feature = "tracing")]
use tracing as _;

// These features turn every other one on, so a build with all of them reports dead code.
#[cfg_attr(
    not(all(
        feature = "check",
        feature = "compose",
        feature = "convert",
        feature = "domain",
        feature = "expr-cel-pratt",
        feature = "full",
        feature = "glob",
        feature = "grok-meter",
        feature = "html",
        feature = "json-compare-number",
        feature = "macros",
        feature = "metrics",
        feature = "parse-both-paths",
        feature = "regex",
        feature = "schemars",
        feature = "scrub-json",
        feature = "scrub-phone",
        feature = "time-tz",
        feature = "tokio",
        feature = "tracing",
        feature = "ua",
        feature = "uri-whatwg"
    )),
    allow(
        dead_code,
        unused_imports,
        reason = "a build without every feature leaves code that only the others call"
    )
)]
#[allow(
    clippy::redundant_pub_crate,
    clippy::module_inception,
    reason = "each module keeps its crate's layout"
)]
mod sub;

/// What a primitive costs, beside the [`Tier`] it runs on.
pub mod cost {
    pub use crate::sub::core::cost::{Cost, Linear, REFERENCE_BYTES, of, primitives};
}
/// How often a check is wrong when it accepts, beside what it costs.
pub mod fp {
    pub use crate::sub::core::fp::{
        Basis, FpEstimate, Method, NO_THRESHOLD, all, definition_hash, of, of_in,
    };
}
/// Whether a primitive earns its place, as a score out of 10.
pub mod score {
    pub use crate::sub::core::score::{FLOOR, Job, PASS, Score, all, of};
}
pub use crate::sub::core::{
    Classify, CustomPart, Dialect, ErrorClass, Hint, Kind, Tier, TierCounts, Value,
};

/// Regex patterns, run on the cheapest engine that gives the same answer.
#[cfg(feature = "strmatch")]
pub mod strmatch {
    pub use crate::sub::strmatch::strmatch::{
        BacktrackLimitError, BuildError, Captures, Dialect, FindIter, Hold, LiteralSet,
        LiteralSetBuilder, MAX_ALL_OF, MAX_VERIFY, Match, OnBelowMin, ReplaceError, ReplaceSyntax,
        Replacement, SetMatch, Signature, SignatureBuilder, SignatureError, SignatureMatch,
        SignatureScratch, SignatureSet, Specificity, StrMatcher, StrMatcherBuilder, StrMatcherSet,
        Tier, Verify,
    };
    #[cfg(feature = "glob")]
    pub use crate::sub::strmatch::strmatch::{GlobBuilder, GlobMatcher};
}

#[cfg(feature = "strmatch")]
pub use crate::strmatch::LiteralSet;

#[cfg(feature = "regex")]
#[doc(inline)]
pub use crate::sub::strmatch::strmatch::drop_in as regex;

#[cfg(feature = "parse")]
pub mod parse;

/// Field parsers for the common grok patterns.
#[cfg(feature = "field")]
pub mod field {
    #[cfg(feature = "semver")]
    pub use crate::sub::field::field::SEMVER;
    pub use crate::sub::field::field::{Edge, FIELDS, Field, Scan, checked, field, validator};
}

/// IP networks in CIDR notation, sets of networks and named ranges, and
/// whether one holds an address.
#[cfg(feature = "field")]
pub mod ip {
    pub use crate::sub::field::ip::{Families, IpNetwork, IpNetworkError, IpSet, IpSetError};
}

/// Turn a matched timestamp into an instant, and write an instant out.
#[cfg(feature = "time")]
pub mod time {
    pub use crate::sub::field::time::{
        BatchContext, BatchReader, ChronoFormat, DstRule, EpochUnit, FormatCache, FormatError,
        Fraction, IsoProfile, JavaPattern, RangeError, ReadOptions, RecordContext, RenderFormat,
        Resolution, Stamp, StrftimeFormat, StrptimeDialect, StrptimeFormat, TimeDefaults,
        TimeError, TimeFormat, TimeReader, YearRule, ZoneError, ZoneFallback, ZoneFrom, ZoneNames,
        parse, parse_any, parse_value, render, render_into, render_parts, render_parts_into,
    };
    pub use jiff::Timestamp;
    pub use jiff::tz::TimeZone;
}

/// Grok: a regex written with named sub-patterns.
#[cfg(feature = "grok")]
pub mod grok {
    #[cfg(feature = "time")]
    pub use crate::sub::grok::grok::chrono_date_pattern;
    pub use crate::sub::grok::grok::{
        Capture, Compiled, Dialect, Expanded, Filter, Grok, GrokBuildError, GrokBuilder,
        GrokConfig, GrokError, Library, MAX_CAPTURES, Span, date_pattern, expand,
    };
}

#[cfg(feature = "grok")]
#[doc(inline)]
pub use crate::sub::grok::grok_crate;

/// The checks grippo's own fields pass, for a field or a CEL function of your
/// own, called from your own tests.
///
/// [`check::field`] holds a field to its regex. With `expr-cel` on as well,
/// `check::function` holds a CEL function to its examples.
#[cfg(feature = "check")]
pub mod check {
    #[cfg(feature = "expr-cel")]
    pub use crate::sub::check::function;
    pub use crate::sub::check::{Report, field};
}

/// Typed primitives composed into a parser, with no pattern text.
#[cfg(feature = "compose")]
pub mod compose {
    pub use crate::sub::grok::compose::{
        Chars, ComposeError, Part, end, field, literal, one_of, run, start, until, until_next,
    };
}

/// The formats grippo reads, each a [`parse::Parser`], and the lookup that
/// names the feature a format needs.
#[cfg(feature = "parse")]
pub mod format {
    #[cfg(feature = "format-access")]
    pub use crate::sub::formats::format::access;
    #[cfg(feature = "format-beats")]
    pub use crate::sub::formats::format::beats;
    #[cfg(feature = "format-cef")]
    pub use crate::sub::formats::format::cef;
    #[cfg(feature = "format-cloud")]
    pub use crate::sub::formats::format::cloud;
    #[cfg(feature = "format-cri")]
    pub use crate::sub::formats::format::cri;
    #[cfg(feature = "format-csv")]
    pub use crate::sub::formats::format::csv;
    #[cfg(feature = "format-dissect")]
    pub use crate::sub::formats::format::dissect;
    #[cfg(feature = "format-gelf")]
    pub use crate::sub::formats::format::gelf;
    #[cfg(feature = "format-hec")]
    pub use crate::sub::formats::format::hec;
    #[cfg(feature = "format-http")]
    pub use crate::sub::formats::format::http;
    #[cfg(feature = "format-ini")]
    pub use crate::sub::formats::format::ini;
    #[cfg(feature = "format-kv")]
    pub use crate::sub::formats::format::kv;
    #[cfg(feature = "format-leef")]
    pub use crate::sub::formats::format::leef;
    #[cfg(feature = "format-msgpack")]
    pub use crate::sub::formats::format::msgpack;
    pub use crate::sub::formats::format::msgpack_looks_like;
    #[cfg(feature = "format-ndjson")]
    pub use crate::sub::formats::format::ndjson;
    #[cfg(feature = "format-prometheus")]
    pub use crate::sub::formats::format::prometheus;
    #[cfg(feature = "format-protobuf")]
    pub use crate::sub::formats::format::protobuf;
    #[cfg(feature = "format-query")]
    pub use crate::sub::formats::format::query;
    #[cfg(feature = "format-syslog")]
    pub use crate::sub::formats::format::syslog;
    #[cfg(feature = "format-toml")]
    pub use crate::sub::formats::format::toml;
    #[cfg(feature = "format-uri")]
    pub use crate::sub::formats::format::uri;
    #[cfg(feature = "format-w3c")]
    pub use crate::sub::formats::format::w3c;
    #[cfg(feature = "format-xml")]
    pub use crate::sub::formats::format::xml;
    #[cfg(feature = "format-yaml")]
    pub use crate::sub::formats::format::yaml;
    pub use crate::sub::registry::{Factory, Formats, missing_feature, resolve_error};
}

/// What the code `pattern!`, `glob!` and `grok!` write names, and what grippo-py cuts a
/// message with. Not the contract.
#[doc(hidden)]
pub mod __private {
    pub use crate::sub::core::{Brief, brief_message, whole_names};
    #[cfg(feature = "field")]
    pub use crate::sub::field::field::ByteClass;
    #[cfg(feature = "grok")]
    pub use crate::sub::grok::__private::{
        Class, Compiled, FIELDS, Op, Scan, Steps, UNSET, Walk, find, memchr, memmem, ops, pair,
        pay_read, scan, settle,
    };
    #[cfg(feature = "grok-meter")]
    pub use crate::sub::grok::__private::{meter_matched, meter_read, meter_reset};
    #[cfg(feature = "grok")]
    pub use crate::sub::grok::grok::spec::{Gate, MAX_PASSES, STEP};
    #[cfg(feature = "glob")]
    pub use crate::sub::strmatch::strmatch::GlobMatcher;
    #[cfg(feature = "strmatch")]
    pub use crate::sub::strmatch::strmatch::StrMatcher;
}

/// A regex checked while your crate compiles, as `&'static strmatch::StrMatcher`.
/// It expands through `grippo-macros`, which your crate depends on beside `grippo`.
#[cfg(all(feature = "macros", feature = "strmatch"))]
#[macro_export]
macro_rules! pattern {
    ($($input:tt)*) => {
        ::grippo_macros::pattern!($($input)*)
    };
}

/// A glob checked while your crate compiles, as `&'static strmatch::GlobMatcher`.
/// It expands through `grippo-macros`, which your crate depends on beside `grippo`.
#[cfg(all(feature = "macros", feature = "glob"))]
#[macro_export]
macro_rules! glob {
    ($($input:tt)*) => {
        ::grippo_macros::glob!($($input)*)
    };
}

/// A grok pattern compiled to Rust while your crate compiles, as
/// `&'static grok::Compiled`. It expands through `grippo-macros`, which your
/// crate depends on beside `grippo`.
#[cfg(all(feature = "macros", feature = "grok"))]
#[macro_export]
macro_rules! grok {
    ($($input:tt)*) => {
        ::grippo_macros::grok!($($input)*)
    };
}

/// UTF-16 and legacy code pages read as UTF-8.
#[cfg(feature = "charset")]
pub mod charset {
    pub use crate::sub::text::charset::{Charset, OnMalformed, TranscodeError, Transcoder};
}

/// Records cut from a byte stream, and records written back as one.
#[cfg(feature = "parse")]
pub mod framing {
    #[cfg(feature = "framing")]
    pub use crate::sub::framing::frame::{
        CarriageReturns, ContainerConfig, ContainerFormat, JsonPointer, JsonPointerConfig,
        PointerError, StreamConfig, StreamEncoding, StreamSplit,
    };
    pub use crate::sub::framing::frame::{
        Frame, FrameContext, FrameError, FrameState, FramingConfig, FramingConfigError,
        FramingPlan, MultiLineConfig, Shared,
    };
    #[cfg(feature = "format-otlp")]
    #[doc(hidden)]
    pub use crate::sub::framing::frame::{OTLP_LOGS, otlp_pool};
    #[cfg(feature = "tokio")]
    pub use crate::sub::framing::io::tokio;
    #[cfg(feature = "framing")]
    pub use crate::sub::framing::io::{
        Frames, ScanStep, Scanner, StreamFrame, WriteError, Writer, frames, write_error_class,
        write_frames,
    };
}

/// Parsers that decode their input and hand on the bytes, so a chain reads
/// `field("payload"):base64 > gzip > ndjson`.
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
pub mod decode {
    #[cfg(feature = "decode-rsyslog")]
    pub use crate::sub::formats::decode::Escaped;
    pub use crate::sub::formats::decode::{
        Codec, Decoder, DecoderConfig, DecoderConfigError, stock,
    };
}

/// Secret, credential and PII redaction with gitleaks' rules and grippo's own.
#[cfg(feature = "scrub")]
pub mod scrub {
    #[cfg(feature = "record")]
    pub use crate::sub::scrub::scrub::JsonBytes;
    #[cfg(all(feature = "record", feature = "parse"))]
    pub use crate::sub::scrub::scrub::LayeredBytes;
    #[cfg(all(feature = "record", feature = "xml"))]
    pub use crate::sub::scrub::scrub::XmlBytes;
    pub use crate::sub::scrub::scrub::{
        AllowMarker, AllowlistConfig, BUNDLED, CheckDigit, CommandSpec, Entry, FIELD_RULE,
        FindKind, Finding, GITLEAKS, HASH_ALGORITHM, HashKey, Layer, Layers, LogFp, MIN_HASH_KEY,
        NumberCheck, PII_REGIONS, PII_RULES, PiiConfig, PolicyBuilder, Redaction, Report,
        RuleConfig, RuleId, RuleList, RuleSpec, Scrub, ScrubError, ScrubRules, ScrubRulesBuilder,
        ScrubScratch, Scrubber, SkipReason, SkipTarget, Skipped, Strictness, TextBytes,
        UnknownLogFp, UnknownRule, field, known_rules, rule_token,
    };
}

/// A number's text read as a value, by one of two stated readings.
#[cfg(any(feature = "parse", feature = "record", feature = "time"))]
pub mod number {
    pub use crate::sub::core::number::{Number, NumberReading, NumberText, number_from_hint};
}
/// Field paths, and the field names grippo's parsers write in the same
/// grammar.
#[cfg(any(
    feature = "parse",
    feature = "record",
    feature = "scrub",
    feature = "xml",
    feature = "json"
))]
pub mod path {
    pub use crate::sub::core::path::{
        MAX_DOTTED_PARTS, Path, PathError, PathStep, after_key, below, canonical, first_key,
        key_part, keys, needs_quotes, push_key, same_bytes,
    };
}
/// CEL filter expressions lowered to prefix, suffix, substring, exact and
/// number checks over a [`crate::record::Record`], with no interpreter.
///
/// With `expr-cel`, [`parse`](expr::parse) reads a text's syntax tree as
/// read-only [`Node`](expr::Node)s that hold no cel type.
#[cfg(feature = "expr")]
pub mod expr {
    pub use crate::sub::expr::expr::{
        Call, Engine, EvalError, Fallback, MAX_FIELDS, MAX_SET_FIELDS, Names, Options, Outcome,
        Program, ProgramSet, RefusalError, SetError, Value, ValueProgram, names,
    };
    #[cfg(feature = "expr-cel")]
    pub use crate::sub::expr::expr::{
        CallError, Diag, FunctionError, Literal, Node, NodeKind, Operator, Stats, check, parse,
    };
}
/// Raw JSON bytes read with no value tree: many field paths in one pass,
/// top-level key edits, a literal index and a depth guard for untrusted JSON.
#[cfg(feature = "json")]
pub mod json {
    #[cfg(feature = "json-compare-number")]
    pub use crate::sub::json::json::number_form;
    pub use crate::sub::json::json::{
        Compare, Edit, KeyError, KeyIndex, Kind, LiteralRowSet, MAX_DEPTH, MAX_DOTTED_PARTS,
        Member, Members, Park, Path, PathError, Paths, Raw, RepeatedKey, Scalar, Slot, Slots,
        Spliced, Text, Values, Wanted, depth_within, read_keys, repeated_key, unwrap_strings,
    };
}
/// A record read by field path, whatever holds it: raw JSON bytes, a raw text
/// line, the fields a parser chain wrote, or raw XML bytes with `xml`.
#[cfg(feature = "record")]
pub mod record {
    #[doc(hidden)]
    pub use crate::sub::record::record::ReadPlan;
    #[cfg(feature = "parse")]
    pub use crate::sub::record::record::{
        FieldsAt, FieldsJsonError, LayerCache, LayerError, LayerPlan, Layered, LayeredAt,
        MAX_LAYERS, Source, SourceAt,
    };
    pub use crate::sub::record::record::{
        Found, Json, Kind, Line, LiteralRowSet, Miss, Node, PlainLiteral, Reads, ReadsBuilder,
        Record, Slot, Stage, Walk,
    };
    #[cfg(feature = "xml")]
    pub use crate::sub::record::record::{Xml, XmlAt};
}
/// Field text converted to a typed value: an integer, a float at single or
/// double precision, a boolean or an IP address.
#[cfg(feature = "convert")]
pub mod convert {
    pub use crate::sub::text::convert::{
        ConvertError, IntSyntax, IpText, Width, bool, float, int, ip, java, narrow, parse_bool,
        parse_bool_words, parse_float, parse_int, parse_int_as, parse_ip, truncate,
    };
}
/// A host name split at its public suffix from the list psl compiles in:
/// the suffix, the registrable domain one label above it, and the
/// subdomain below that, each a span of the name as written.
#[cfg(feature = "domain")]
pub mod domain {
    pub use crate::sub::text::domain::{
        Case, DomainRules, DomainSplit, NameIsSuffix, SuffixKind, TrailingDot, split, split_with,
    };
}
/// Text cleaned and filled in: white space, line breaks, code names and `${NAME}`.
pub mod text {
    pub use crate::sub::text::line::escape_line_breaks;
    pub use crate::sub::text::names::{
        name_words, to_camel_case, to_kebab_case, to_pascal_case, to_snake_case,
    };
    pub use crate::sub::text::space::collapse_whitespace;
    pub use crate::sub::text::vars::expand_vars;
}
/// The text of an HTML fragment with its markup removed.
#[cfg(feature = "html")]
pub mod html {
    pub use crate::sub::text::html::strip_html;
}
/// URI references split into borrowed parts.
#[cfg(feature = "uri")]
pub mod uri {
    #[cfg(feature = "uri-whatwg")]
    pub use crate::sub::text::uri::whatwg;
    pub use crate::sub::text::uri::{UriRef, extension, java, percent, split};
}
/// A Windows command line split into arguments as the Microsoft C runtime
/// reads it, each argument a span of the line.
#[cfg(feature = "windows")]
pub mod windows {
    pub use crate::sub::text::windows::{
        Arg, Argv, ArgvRule, Crt, Normalized, PairCloses, argv, argv_as, normalized, normalized_as,
        powershell,
    };
}
/// User agent strings read with a uap-core style rule table: the first rule
/// whose regex matches names the browser, the operating system or the
/// device, and its replacement fields fill in the answer.
#[cfg(feature = "ua")]
pub mod ua {
    pub use crate::sub::ua::ua::{
        Client, Device, DeviceRule, Domain, Os, OsRule, RegexFlag, Rules, UaError, UaParser,
        UaScratch, UserAgent, UserAgentRule,
    };
}
/// XML to JSON records, mechanically: one input always gives the same output,
/// with no per-source branches.
#[cfg(feature = "xml")]
pub mod xml {
    pub use crate::sub::xml::xml::{
        Arrays, EnvelopeError, EnvelopeSpec, Envelopes, FaultPaths, Keyed, Namespaces, Paths, Raw,
        RecordSpec, Slot, Slots, SoapFault, Values, XmlConfig, XmlError, XmlKind, XmlLimits,
        XmlPath, XmlPathError, XmlRecords, is_xml_media_type, to_json, to_records,
    };
}

#[cfg(feature = "tokio")]
pub mod tokio;

// The README's code blocks run as doctests, so an example that drifts from the API fails.
#[cfg(all(
    doctest,
    feature = "expr",
    feature = "format-cef",
    feature = "format-syslog",
    feature = "grok",
    feature = "regex"
))]
#[doc = include_str!("../../../README.md")]
mod readme_examples {}

#[cfg(doctest)]
mod doc_pages;

/// The unit tests count each thread's allocations, as the allocation tests do.
#[cfg(test)]
#[global_allocator]
static COUNTING: grippo_testkit::alloc::Counting = grippo_testkit::alloc::Counting;

#[cfg(test)]
mod corpus_tests;
#[cfg(test)]
mod shared_tests;
#[cfg(test)]
#[cfg(feature = "tokio")]
mod tokio_tests;
#[cfg(test)]
mod up_tests;
