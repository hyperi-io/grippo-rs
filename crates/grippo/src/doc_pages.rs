// Project:   grippo
// File:      crates/grippo/src/doc_pages.rs
// Purpose:   Compiles the Rust code blocks of docs/*.md as doctests
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

// Each page's Rust blocks run as doctests behind the features its examples use, so a block that
// drifts from the API fails. A block that is a fragment is marked `ignore` where it sits.

#[cfg(doctest)]
#[doc = include_str!("../../../docs/adding-a-primitive.md")]
mod adding_a_primitive_page {}

#[cfg(all(doctest, feature = "tokio"))]
#[doc = include_str!("../../../docs/async.md")]
mod async_page {}

#[cfg(all(doctest, feature = "expr-cel", feature = "semver"))]
#[doc = include_str!("../../../docs/cel-fallback.md")]
mod cel_fallback_page {}

#[cfg(all(doctest, feature = "compose"))]
#[doc = include_str!("../../../docs/compose.md")]
mod compose_page {}

#[cfg(all(doctest, feature = "convert", feature = "parse"))]
#[doc = include_str!("../../../docs/convert.md")]
mod convert_page {}

#[cfg(all(doctest, feature = "strmatch"))]
#[doc = include_str!("../../../docs/dialects.md")]
mod dialects_page {}

#[cfg(all(doctest, feature = "domain", feature = "uri"))]
#[doc = include_str!("../../../docs/domain.md")]
mod domain_page {}

#[cfg(all(doctest, feature = "expr"))]
#[doc = include_str!("../../../docs/expr.md")]
mod expr_page {}

#[cfg(all(doctest, feature = "field"))]
#[doc = include_str!("../../../docs/field.md")]
mod field_page {}

#[cfg(all(doctest, feature = "format-csv"))]
#[doc = include_str!("../../../docs/formats-text-reference.md")]
mod formats_text_reference_page {}

#[cfg(all(doctest, feature = "framing"))]
#[doc = include_str!("../../../docs/framing.md")]
mod framing_page {}

#[cfg(all(doctest, feature = "framing"))]
#[doc = include_str!("../../../docs/framing-streams.md")]
mod framing_streams_page {}

#[cfg(all(doctest, feature = "grok", feature = "macros"))]
#[doc = include_str!("../../../docs/grok.md")]
mod grok_page {}

#[cfg(all(doctest, feature = "check", feature = "macros"))]
#[doc = include_str!("../../../docs/grok-reference.md")]
mod grok_reference_page {}

#[cfg(all(doctest, feature = "json"))]
#[doc = include_str!("../../../docs/json.md")]
mod json_page {}

#[cfg(all(doctest, feature = "json"))]
#[doc = include_str!("../../../docs/json-keys.md")]
mod json_keys_page {}

#[cfg(all(doctest, feature = "parse"))]
#[doc = include_str!("../../../docs/parse.md")]
mod parse_page {}

#[cfg(all(doctest, feature = "record"))]
#[doc = include_str!("../../../docs/reads.md")]
mod reads_page {}

#[cfg(all(
    doctest,
    feature = "format-ndjson",
    feature = "format-xml",
    feature = "record"
))]
#[doc = include_str!("../../../docs/record.md")]
mod record_page {}

#[cfg(all(
    doctest,
    feature = "format-ndjson",
    feature = "format-xml",
    feature = "record"
))]
#[doc = include_str!("../../../docs/record-layers.md")]
mod record_layers_page {}

#[cfg(all(doctest, feature = "grok"))]
#[doc = include_str!("../../../docs/grok-crate.md")]
mod grok_crate_page {}

#[cfg(all(doctest, feature = "regex"))]
#[doc = include_str!("../../../docs/regex.md")]
mod regex_page {}

#[cfg(all(doctest, feature = "scrub"))]
#[doc = include_str!("../../../docs/scrub.md")]
mod scrub_page {}

#[cfg(all(doctest, feature = "glob", feature = "macros", feature = "strmatch"))]
#[doc = include_str!("../../../docs/strmatch.md")]
mod strmatch_page {}

#[cfg(all(doctest, feature = "parse"))]
#[doc = include_str!("../../../docs/testing.md")]
mod testing_page {}

#[cfg(all(doctest, feature = "ua"))]
#[doc = include_str!("../../../docs/ua.md")]
mod ua_page {}

#[cfg(all(doctest, feature = "uri"))]
#[doc = include_str!("../../../docs/uri.md")]
mod uri_page {}

#[cfg(all(doctest, feature = "scrub", feature = "windows"))]
#[doc = include_str!("../../../docs/windows.md")]
mod windows_page {}

#[cfg(all(doctest, feature = "expr", feature = "scrub", feature = "xml"))]
#[doc = include_str!("../../../docs/xml.md")]
mod xml_page {}
