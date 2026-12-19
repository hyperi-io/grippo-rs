// Project:   grippo
// File:      crates/grippo/src/shared_tests.rs
// Purpose:   Every public type is Send and Sync, and the real-world corpus tests read
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A type that stops being `Send` or `Sync` stops this file compiling, so an
//! async caller never finds out from a future that won't spawn.

#[allow(unused_imports, reason = "a feature set whose tests read none of it")]
pub use grippo_testkit::{corpus, windows_text};

const fn shared<T: Send + Sync>() {}

#[test]
fn the_core_types_are_shared() {
    shared::<crate::Tier>();
    shared::<crate::cost::Cost>();
    shared::<crate::cost::Linear>();
}

#[cfg(any(feature = "parse", feature = "record"))]
#[test]
fn the_number_types_are_shared() {
    shared::<crate::number::Number>();
    shared::<crate::number::NumberReading>();
    shared::<crate::number::NumberText>();
}

#[cfg(feature = "strmatch")]
#[test]
fn the_matchers_are_shared() {
    use crate::strmatch::{
        BuildError, Captures, Match, OnBelowMin, ReplaceSyntax, Replacement, SetMatch, Signature,
        SignatureBuilder, SignatureError, SignatureMatch, SignatureScratch, SignatureSet,
        Specificity, StrMatcher, StrMatcherBuilder, StrMatcherSet, Verify,
    };
    #[cfg(feature = "glob")]
    {
        shared::<crate::strmatch::GlobBuilder>();
        shared::<crate::strmatch::GlobMatcher>();
    }
    shared::<BuildError>();
    shared::<Captures>();
    shared::<Match>();
    shared::<ReplaceSyntax>();
    shared::<Replacement>();
    shared::<OnBelowMin>();
    shared::<SetMatch>();
    shared::<Signature>();
    shared::<SignatureBuilder>();
    shared::<SignatureError>();
    shared::<SignatureMatch>();
    shared::<SignatureScratch>();
    shared::<SignatureSet>();
    shared::<Specificity>();
    shared::<StrMatcher>();
    shared::<StrMatcherBuilder>();
    shared::<StrMatcherSet>();
    shared::<Verify>();
}

#[cfg(feature = "field")]
#[test]
fn the_field_types_are_shared() {
    use crate::field::{Edge, Field, Scan};
    use crate::ip::{Families, IpNetwork, IpNetworkError, IpSet, IpSetError};
    shared::<Edge>();
    shared::<Families>();
    shared::<Field>();
    shared::<IpNetwork>();
    shared::<IpNetworkError>();
    shared::<IpSet>();
    shared::<IpSetError>();
    shared::<Scan>();
}

#[cfg(feature = "parse")]
#[test]
fn the_parse_types_are_shared() {
    use crate::framing::{
        Frame, FrameError, FrameState, FramingConfig, FramingConfigError, FramingPlan,
        MultiLineConfig,
    };
    use crate::parse::{
        Batch, Chain, ChainError, FallbackConfig, FieldBuffers, FieldValue, Fields, FormatChoice,
        Hint, HopConfig, ParseConfig, ParseError, ParseOutcome, ParsePlan, ParseStatus, Parsed,
        Parsers, PlanError, PrefixStack, ResolveError, ScanScratch, Settings, SinkMark, Trace,
        TraceEvent, TraceFailure, TraceInput, TraceStep,
    };
    shared::<Batch<'static>>();
    shared::<Chain>();
    shared::<ChainError>();
    shared::<PlanError>();
    shared::<TraceEvent>();
    shared::<TraceFailure>();
    shared::<FallbackConfig>();
    shared::<FieldBuffers>();
    shared::<FieldValue<'static>>();
    shared::<Fields<'static>>();
    shared::<FormatChoice>();
    shared::<Frame<'static>>();
    shared::<FrameError>();
    shared::<FrameState>();
    shared::<FramingConfig>();
    shared::<FramingConfigError>();
    shared::<FramingPlan>();
    shared::<Hint>();
    shared::<HopConfig>();
    shared::<TraceInput>();
    shared::<MultiLineConfig>();
    shared::<ParseOutcome>();
    shared::<ParseConfig>();
    shared::<ParseError>();
    shared::<ParsePlan>();
    shared::<Parsed>();
    shared::<Parsers>();
    shared::<PrefixStack>();
    shared::<ResolveError>();
    shared::<Settings>();
    shared::<SinkMark>();
    shared::<ScanScratch>();
    shared::<ParseStatus>();
    shared::<TraceStep>();
    shared::<Trace>();
    #[cfg(feature = "parse-both-paths")]
    {
        use crate::parse::both_paths::{CheckError, DisagreementError, Written};
        shared::<CheckError>();
        shared::<DisagreementError>();
        shared::<Written>();
    }
}

#[test]
fn the_engines_built_once_are_shared() {
    #[cfg(feature = "parse")]
    shared::<crate::format::Formats>();
    #[cfg(feature = "expr")]
    {
        shared::<crate::expr::Program>();
        shared::<crate::expr::ProgramSet>();
    }
    #[cfg(feature = "json")]
    {
        shared::<crate::json::KeyIndex>();
        shared::<crate::json::LiteralRowSet>();
        shared::<crate::json::Paths>();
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
    shared::<crate::decode::Decoder>();
    #[cfg(feature = "tokio")]
    shared::<crate::framing::tokio::StreamCodec>();
}

#[cfg(feature = "time")]
#[test]
fn the_time_types_are_shared() {
    use crate::time::{
        ChronoFormat, EpochUnit, FormatCache, FormatError, Fraction, IsoProfile, JavaPattern,
        RangeError, RenderFormat, Stamp, StrftimeFormat, StrptimeDialect, StrptimeFormat,
        TimeDefaults, TimeError, TimeFormat, YearRule,
    };
    shared::<ChronoFormat>();
    shared::<EpochUnit>();
    shared::<IsoProfile>();
    shared::<StrftimeFormat>();
    shared::<StrptimeFormat>();
    shared::<JavaPattern>();
    shared::<FormatCache>();
    shared::<Fraction>();
    shared::<RenderFormat>();
    shared::<Stamp>();
    shared::<YearRule>();
    shared::<StrptimeDialect>();
    shared::<TimeDefaults>();
    shared::<TimeError>();
    shared::<RangeError>();
    shared::<FormatError>();
    shared::<TimeFormat>();
}

#[cfg(feature = "grok")]
#[test]
fn the_grok_types_are_shared() {
    use crate::__private::{Class, Compiled, Op, Steps};
    use crate::grok::{
        Capture, Dialect, Expanded, Filter, Grok, GrokBuildError, GrokBuilder, GrokError, Library,
    };
    shared::<Capture>();
    shared::<Class>();
    shared::<Compiled>();
    shared::<Dialect>();
    shared::<Expanded>();
    shared::<Filter>();
    shared::<Grok>();
    shared::<GrokBuildError>();
    shared::<GrokBuilder>();
    shared::<GrokError>();
    shared::<Library>();
    shared::<Op>();
    shared::<Steps>();
}

#[test]
fn the_stock_parsers_are_shared() {
    #[cfg(feature = "format-cef")]
    shared::<crate::format::cef::Cef>();
    #[cfg(feature = "format-cri")]
    shared::<crate::format::cri::Cri>();
    #[cfg(feature = "format-csv")]
    {
        shared::<crate::format::csv::Csv>();
        shared::<crate::format::csv::CsvConfig>();
        shared::<crate::format::csv::CsvConfigError>();
        shared::<crate::format::csv::CsvReader>();
        shared::<crate::format::csv::ColumnNames>();
        shared::<crate::format::csv::CsvError>();
        shared::<crate::format::csv::Dialect>();
        shared::<crate::format::csv::Quoting>();
        shared::<crate::format::csv::Ragged>();
    }
    #[cfg(feature = "format-dissect")]
    {
        shared::<crate::format::dissect::Dissect>();
        shared::<crate::format::dissect::DissectConfig>();
        shared::<crate::format::dissect::DissectError>();
    }
    #[cfg(feature = "format-gelf")]
    {
        shared::<crate::format::gelf::Gelf>();
        shared::<crate::format::gelf::GelfConfig>();
    }
    #[cfg(feature = "format-hec")]
    {
        shared::<crate::format::hec::Hec>();
        shared::<crate::format::hec::HecConfig>();
    }
    #[cfg(feature = "format-beats")]
    shared::<crate::format::beats::Beats>();
    #[cfg(feature = "format-kv")]
    {
        shared::<crate::format::kv::Kv>();
        shared::<crate::format::kv::KvConfig>();
        shared::<crate::format::kv::KvConfigError>();
    }
    #[cfg(feature = "format-leef")]
    shared::<crate::format::leef::Leef>();
    #[cfg(feature = "format-ndjson")]
    shared::<crate::format::ndjson::Ndjson>();
    #[cfg(feature = "format-syslog")]
    shared::<crate::format::syslog::Syslog>();
    #[cfg(feature = "format-xml")]
    {
        shared::<crate::format::xml::Keyed>();
        shared::<crate::format::xml::Xml>();
        shared::<crate::format::xml::XmlConfigError>();
        shared::<crate::format::xml::XmlParserConfig>();
    }
}

#[cfg(feature = "scrub")]
#[test]
fn the_scrub_types_are_shared() {
    use crate::scrub::field::{CredentialMatcher, Spellings};
    use crate::scrub::{
        AllowMarker, AllowlistConfig, Entry, FindKind, Finding, HashKey, Layer, Layers,
        PolicyBuilder, Redaction, Report, RuleConfig, RuleId, RuleList, RuleSpec, ScrubError,
        ScrubRules, ScrubRulesBuilder, ScrubScratch, Scrubber, SkipReason, SkipTarget, Skipped,
        Strictness, UnknownRule,
    };
    shared::<AllowMarker>();
    shared::<AllowlistConfig>();
    shared::<CredentialMatcher>();
    shared::<Entry<'static>>();
    shared::<Finding<'static>>();
    shared::<HashKey>();
    shared::<FindKind>();
    shared::<Layer>();
    shared::<Layers>();
    shared::<PolicyBuilder>();
    shared::<Redaction>();
    shared::<Report>();
    shared::<RuleConfig>();
    shared::<RuleId<'static>>();
    shared::<RuleList>();
    shared::<RuleSpec>();
    shared::<ScrubError>();
    shared::<ScrubRules>();
    shared::<ScrubRulesBuilder>();
    shared::<ScrubScratch>();
    shared::<Scrubber>();
    shared::<SkipReason>();
    shared::<SkipTarget>();
    shared::<Skipped>();
    shared::<Spellings>();
    shared::<Strictness>();
    shared::<UnknownRule>();
}

#[cfg(feature = "xml")]
#[test]
fn the_xml_types_are_shared() {
    use crate::xml::{
        Arrays, EnvelopeError, EnvelopeSpec, Envelopes, FaultPaths, Namespaces, RecordSpec,
        SoapFault, XmlConfig, XmlError, XmlLimits, XmlRecords,
    };
    shared::<Arrays>();
    shared::<Envelopes>();
    shared::<EnvelopeSpec>();
    shared::<FaultPaths>();
    shared::<Namespaces>();
    shared::<RecordSpec>();
    shared::<EnvelopeError>();
    shared::<SoapFault>();
    shared::<XmlConfig>();
    shared::<XmlError>();
    shared::<XmlLimits>();
    shared::<XmlRecords>();
}

#[cfg(feature = "convert")]
#[test]
fn the_convert_types_are_shared() {
    use crate::convert::{ConvertError, IpText, Width};
    shared::<ConvertError>();
    shared::<IpText<'static>>();
    shared::<Width>();
}

#[cfg(feature = "domain")]
#[test]
fn the_domain_types_are_shared() {
    use crate::domain::{Case, DomainSplit, SuffixKind};
    shared::<Case>();
    shared::<DomainSplit<'static>>();
    shared::<SuffixKind>();
}

#[cfg(feature = "ua")]
#[test]
fn the_ua_types_are_shared() {
    use crate::ua::{
        Client, Device, DeviceRule, Domain, Os, OsRule, RegexFlag, Rules, UaError, UaParser,
        UaScratch, UserAgent, UserAgentRule,
    };
    shared::<Client<'static>>();
    shared::<Device<'static>>();
    shared::<DeviceRule>();
    shared::<Domain>();
    shared::<Os<'static>>();
    shared::<OsRule>();
    shared::<RegexFlag>();
    shared::<Rules>();
    shared::<UaError>();
    shared::<UaParser>();
    shared::<UaScratch>();
    shared::<UserAgent<'static>>();
    shared::<UserAgentRule>();
}

#[cfg(feature = "uri")]
#[test]
fn the_uri_types_are_shared() {
    use crate::uri::UriRef;
    use crate::uri::java::{JavaParts, Reading};
    use crate::uri::percent::{BadEscape, Mode, PercentError, Plus, Utf8};
    shared::<BadEscape>();
    shared::<JavaParts<'static>>();
    shared::<Mode>();
    shared::<PercentError>();
    shared::<Plus>();
    shared::<Reading>();
    shared::<UriRef<'static>>();
    shared::<Utf8>();
}

#[cfg(feature = "record")]
#[test]
fn the_record_types_are_shared() {
    use crate::record::{Json, Kind, Line, Miss};
    shared::<Json<'static>>();
    shared::<Line<'static>>();
    shared::<Miss>();
    shared::<Kind>();
    shared::<crate::Value<'static>>();
    #[cfg(feature = "parse")]
    {
        use crate::record::{FieldsAt, LayerCache, LayerError, LayerPlan, Layered, LayeredAt};
        use crate::record::{Source, SourceAt};
        shared::<FieldsAt<'static>>();
        shared::<LayerCache<'static>>();
        shared::<LayerError>();
        shared::<LayerPlan>();
        shared::<Layered<'static, Json<'static>>>();
        shared::<LayeredAt<'static, &'static str>>();
        shared::<Source<'static>>();
        shared::<SourceAt<'static>>();
    }
}
