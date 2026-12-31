// Project:   grippo
// File:      grippo-py/src/lib.rs
// Purpose:   The grippo Python package: scrub, field scanners, literal sets, patterns and CEL filters
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo._grippo`, re-exported by the `grippo` Python package.

mod arguments;
mod buffers;
mod charset;
mod compose;
mod decode;
mod errors;
mod expr;
mod fields;
mod formats;
mod framing;
mod gil;
mod grok;
mod indices;
mod layout;
mod mapping;
mod matcherset;
mod paths;
mod pathset;
mod pygrok;
mod re;
mod re_gate;
mod records;
mod scrub_more;
mod signature;
mod strmatch;
mod tables;
mod text;
mod time;
mod timeerrors;
mod tree;
mod walk;
mod xml;
mod zones;

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use grippo::__private::{Brief, whole_names};
use grippo::scrub::field::{self, CredentialMatcher};
use grippo::scrub::{
    AllowMarker, AllowlistConfig, BUNDLED, FIELD_RULE, HASH_ALGORITHM, HashKey, Layer, Layers,
    LogFp, MIN_HASH_KEY, PII_REGIONS, PII_RULES, Redaction, Report as RustReport, RuleConfig,
    ScrubRules as RustRules, Scrubber as RustScrubber, Skipped, Strictness,
};
use pyo3::exceptions::PyValueError;
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyFrozenSet, PyMapping, PyString, PyTuple};

use crate::arguments::{Row, named, strings};
use crate::errors::guarded;
use crate::fields::{Handover, hand_over};
use crate::records::LayerPlan;

/// What the masking functions write when the caller names no mask.
const MASK_VALUE: &str = "***REDACTED***";

/// The deepest `max_depth` a walk takes.
const MAX_DEPTH_CEILING: usize = 1_000;

/// Past this `max_depth` a scrub runs with `DEEP_STACK` bytes of stack, on a
/// new one when the thread has less: each level costs several frames, and a
/// Windows thread has 1 MB.
const SHALLOW_DEPTH: usize = 64;
const DEEP_STACK: usize = 32 << 20;

/// What one scrub found: rows of `(rule, layer, kind, count)`, and the
/// placeholders `scrub_value` wrote.
#[pyclass(frozen, module = "grippo")]
struct Report {
    #[pyo3(get)]
    changed: bool,
    rows: Vec<(String, &'static str, &'static str, u32)>,
    stand_ins: Vec<(&'static str, u32)>,
}

static COUNT: Row = Row::new("grippo._rows", "Count");
static STAND_IN: Row = Row::new("grippo._rows", "StandIn");
static SKIPPED: Row = Row::new("grippo._rows", "Skipped");
static RULE_ID: Row = Row::new("grippo._rows", "RuleId");

#[pymethods]
impl Report {
    /// A `Count(rule, layer, kind, count)` for every rule that fired.
    fn counts<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyAny>>> {
        guarded(|| {
            self.rows
                .iter()
                .map(|(rule, layer, kind, n)| COUNT.of(py, (rule.as_str(), *layer, *kind, *n)))
                .collect()
        })
    }

    /// A `StandIn(kind, count)` for each placeholder `scrub_value` wrote in a
    /// value's place and left in its output, by kind: `max_strings` or `max_nodes` for a container
    /// a budget elided, `max_depth`, `cycle`, `unprintable` and
    /// `duplicate_keys`. A kind it never wrote is left out.
    fn stand_ins<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyAny>>> {
        guarded(|| {
            self.stand_ins
                .iter()
                .map(|&(kind, n)| STAND_IN.of(py, (kind, n)))
                .collect()
        })
    }

    fn __repr__(&self) -> String {
        format!("Report(changed={}, rows={})", self.changed, self.rows.len())
    }
}

impl Report {
    fn from(r: &RustReport) -> Self {
        Self {
            changed: r.changed(),
            rows: r
                .entries()
                .map(|e| {
                    (
                        e.rule.to_owned(),
                        e.layer.as_str(),
                        e.kind.as_str(),
                        e.count,
                    )
                })
                .collect(),
            stand_ins: Vec::new(),
        }
    }
}

/// A scrubber built once and shared across threads.
#[pyclass(frozen, module = "grippo")]
struct Scrubber {
    inner: RustScrubber,
    /// The terms `inner` reads field names with, or `None` when it runs no
    /// field layer.
    credentials: Option<CredentialMatcher>,
}

impl Scrubber {
    /// The scrubbed copy of `text`, `None` when the scrub changes nothing,
    /// and what `finish` reads from the report.
    fn scrub_str<'py, R: Send>(
        &self,
        text: &Bound<'py, PyString>,
        finish: impl FnOnce(&RustReport) -> R + Send,
    ) -> PyResult<(Option<Bound<'py, PyString>>, R)> {
        let py = text.py();
        let bytes = text_bytes(text)?;
        let (out, read) = gil::detached(py, || {
            self.inner.with_buffers(|scratch, report| {
                let out = self.inner.scrub_text_with(&bytes, scratch, report);
                (out, finish(report))
            })
        });
        let out = out.map(|b| text_from_bytes(py, &b)).transpose()?;
        Ok((out, read))
    }
}

/// `text` as UTF-8, with a lone surrogate in it written as `surrogatepass`
/// writes it, so the scrub reads every value around it.
fn text_bytes<'a>(text: &'a Bound<'_, PyString>) -> PyResult<Cow<'a, [u8]>> {
    Ok(match hand_over(text)? {
        Handover::Utf8(s) => Cow::Borrowed(s.as_bytes()),
        Handover::Encoded(bytes) => Cow::Owned(bytes.as_bytes().to_vec()),
    })
}

/// The `str` that `bytes` from [`text_bytes`] spell, a surrogate included.
fn text_from_bytes<'py>(py: Python<'py>, bytes: &[u8]) -> PyResult<Bound<'py, PyString>> {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return Ok(PyString::new(py, s));
    }
    let decoded =
        PyBytes::new(py, bytes).call_method1(intern!(py, "decode"), ("utf-8", "surrogatepass"))?;
    Ok(decoded.cast_into::<PyString>()?)
}

/// A policy's settings as grippo-py takes them.
struct PolicyArgs<'py> {
    redaction: Redaction,
    layers: Option<Layers>,
    except_fields: Vec<String>,
    only_fields: Vec<String>,
    matcher: CredentialMatcher,
    observe_rules: Vec<String>,
    allow: Vec<Bound<'py, PyMapping>>,
    allow_rules: Vec<(Vec<String>, Bound<'py, PyMapping>)>,
    allow_marker: AllowMarker,
    strict: Option<bool>,
    log_fp: Vec<LogFp>,
    skip_log_fp: Vec<LogFp>,
}

impl PolicyArgs<'_> {
    /// The policy over `rules`, and its credential terms when it runs the
    /// field layer.
    fn build(
        self,
        py: Python<'_>,
        rules: &RustRules,
    ) -> PyResult<(RustScrubber, Option<CredentialMatcher>)> {
        let mut builder = rules
            .policy()
            .redaction(self.redaction)
            .except_fields(self.except_fields)
            .only_fields(self.only_fields)
            .credential_terms(self.matcher.clone())
            .observe_rules(self.observe_rules)
            .allow_marker(self.allow_marker)
            .log_fp(self.log_fp)
            .skip_log_fp(self.skip_log_fp);
        if let Some(layers) = self.layers {
            builder = builder.layers(layers);
        }
        if let Some(strict) = self.strict {
            builder = builder.strictness(strictness(strict));
        }
        for list in &self.allow {
            builder = builder.allow(allowlist(list)?);
        }
        for (ids, list) in &self.allow_rules {
            builder = builder.allow_rules(ids.clone(), allowlist(list)?);
        }
        let inner = gil::detached(py, || builder.build())
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let credentials = inner.layers().runs(Layer::Field).then_some(self.matcher);
        Ok((inner, credentials))
    }
}

/// The strictness `strict` asks for.
const fn strictness(strict: bool) -> Strictness {
    if strict {
        Strictness::Strict
    } else {
        Strictness::Lenient
    }
}

/// What `allow_marker` names: `"ignore"` or `"honour"`.
fn marker(name: &str) -> PyResult<AllowMarker> {
    named(
        &[
            ("ignore", AllowMarker::Ignore),
            ("honour", AllowMarker::Honour),
        ],
        "allow_marker",
        name,
    )
}

/// An allowlist from a `Mapping` with gitleaks' keys: `regexes`, `stopwords`,
/// `regexTarget` and `condition`.
fn allowlist(list: &Bound<'_, PyMapping>) -> PyResult<AllowlistConfig> {
    let mut out = AllowlistConfig::default();
    for item in list.items()? {
        let (key, value): (String, Bound<'_, PyAny>) = item.extract()?;
        match key.as_str() {
            "regexes" => out.regexes = value.extract()?,
            "stopwords" => out.stopwords = value.extract()?,
            "regexTarget" => out.regex_target = Some(value.extract()?),
            "condition" => out.condition = Some(value.extract()?),
            other => {
                return Err(PyValueError::new_err(format!(
                    "an allowlist has no key {:?}",
                    Brief(other)
                )));
            }
        }
    }
    Ok(out)
}

/// The LogFP members `arg` names: `"all"`, or a list of names. None when
/// `arg` is `None`. A name no member has is a `ValueError`.
fn log_fp_members(arg: Option<&Bound<'_, PyAny>>) -> PyResult<Vec<LogFp>> {
    let Some(arg) = arg else {
        return Ok(Vec::new());
    };
    if let Ok(name) = arg.extract::<String>() {
        if name == "all" {
            return Ok(LogFp::ALL.to_vec());
        }
        return Err(PyValueError::new_err(format!(
            "log_fp is \"all\" or a list of names, not {:?}",
            Brief(name)
        )));
    }
    arg.extract::<Vec<String>>()?
        .iter()
        .map(|name| {
            name.parse::<LogFp>()
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
        .collect()
}

/// The layers `names` give, or `None` when no names are given.
fn layer_names(names: Option<Vec<String>>) -> PyResult<Option<Layers>> {
    let Some(names) = names else {
        return Ok(None);
    };
    let mut all: Option<Layers> = None;
    for name in &names {
        let layer = match name.as_str() {
            "secret" => Layers::SECRET,
            "field" => Layers::FIELD,
            "pii" => Layers::PII,
            "text" => Layers::TEXT,
            other => {
                return Err(PyValueError::new_err(format!(
                    "no layer named {:?}",
                    Brief(other)
                )));
            }
        };
        all = Some(all.map_or(layer, |a| a.with(layer)));
    }
    all.map(Some)
        .ok_or_else(|| PyValueError::new_err("layers is empty"))
}

/// The redaction `redaction` and `hash_key` name. A key under
/// [`MIN_HASH_KEY`] bytes needs `short_hash_key`, and an empty one is refused.
fn redaction(
    redaction: &str,
    hash_key: Option<Vec<u8>>,
    short_hash_key: bool,
) -> PyResult<Redaction> {
    match (redaction, hash_key) {
        ("mask", None) => Ok(Redaction::Mask),
        ("observe", None) => Ok(Redaction::Observe),
        ("hash", Some(key)) => {
            let len = key.len();
            let built = if short_hash_key {
                HashKey::new_short(key)
            } else {
                HashKey::new(key)
            };
            built.map(Redaction::Hash).ok_or_else(|| {
                let fix = if len == 0 {
                    "an empty one hashes nothing secret"
                } else {
                    "pass short_hash_key=True to take a shorter one"
                };
                PyValueError::new_err(format!(
                    "hash_key is {len} bytes, under the {MIN_HASH_KEY} a key needs: {fix}"
                ))
            })
        }
        ("hash", None) => Err(PyValueError::new_err("redaction=\"hash\" needs hash_key")),
        ("mask" | "observe", Some(_)) => Err(PyValueError::new_err(
            "hash_key is for redaction=\"hash\" only",
        )),
        (other, _) => Err(PyValueError::new_err(format!(
            "redaction is \"mask\", \"observe\" or \"hash\", not {:?}",
            Brief(other)
        ))),
    }
}

/// The rule config `config` gives, grippo's bundled rules by default.
fn rule_config(config: Option<&str>) -> PyResult<RuleConfig> {
    RuleConfig::from_toml(config.unwrap_or(BUNDLED))
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pymethods]
impl Scrubber {
    /// `config` is a gitleaks TOML config, grippo's bundled rules by default.
    /// `redaction` is `"mask"`, `"observe"` or `"hash"` with `hash_key`, at
    /// least 16 bytes unless `short_hash_key` and never empty.
    /// `only_rules` builds just those config rules, and `without_rules`
    /// leaves rules out by id, a PII check or the credential-field rule too.
    /// An id no rule has is a `ValueError`. `regions` adds a region's PII
    /// checks, as `["au"]` does the ABN, ACN, Medicare and TFN ones, beside
    /// a config's `[pii] regions`. `PII_REGIONS` lists them, and an unknown
    /// one is a `ValueError`. `log_fp` checks LogFP members,
    /// log values a check would wrongly take for PII, as any other value:
    /// names such as `["ssh_algo"]`, or `"all"`. Every member but
    /// `digit_columns` is left alone by default, unless a key or word that
    /// anchors the check sits before it. `skip_log_fp` leaves the members it
    /// names alone, after `log_fp`, `digit_columns` the one it changes by
    /// default.
    #[new]
    #[pyo3(signature = (config=None, *, redaction="mask", hash_key=None, layers=None, except_fields=None, only_fields=None, credential_terms=None, observe_rules=None, allow=None, allow_rules=None, allow_marker="ignore", strict=true, only_rules=None, without_rules=None, regions=None, short_hash_key=false, log_fp=None, skip_log_fp=None))]
    #[allow(
        clippy::too_many_arguments,
        reason = "one keyword argument a setting, as Python callers write them"
    )]
    fn new(
        py: Python<'_>,
        config: Option<&str>,
        redaction: &str,
        hash_key: Option<Vec<u8>>,
        layers: Option<Vec<String>>,
        except_fields: Option<Vec<String>>,
        only_fields: Option<Vec<String>>,
        credential_terms: Option<Vec<String>>,
        observe_rules: Option<Vec<String>>,
        allow: Option<Vec<Bound<'_, PyMapping>>>,
        allow_rules: Option<Vec<(Vec<String>, Bound<'_, PyMapping>)>>,
        allow_marker: &str,
        strict: bool,
        only_rules: Option<Vec<String>>,
        without_rules: Option<Vec<String>>,
        regions: Option<Vec<String>>,
        short_hash_key: bool,
        log_fp: Option<&Bound<'_, PyAny>>,
        skip_log_fp: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        guarded(|| {
            let rules = rule_config(config)?;
            let args = PolicyArgs {
                redaction: self::redaction(redaction, hash_key, short_hash_key)?,
                layers: None,
                except_fields: except_fields.unwrap_or_default(),
                only_fields: only_fields.unwrap_or_default(),
                matcher: terms_matcher(credential_terms)?,
                observe_rules: observe_rules.unwrap_or_default(),
                allow: allow.unwrap_or_default(),
                allow_rules: allow_rules.unwrap_or_default(),
                allow_marker: marker(allow_marker)?,
                strict: None,
                log_fp: log_fp_members(log_fp)?,
                skip_log_fp: log_fp_members(skip_log_fp)?,
            };
            let mut compile = RustRules::builder()
                .layers(layer_names(layers)?.unwrap_or(Layers::ALL))
                .strictness(strictness(strict));
            if let Some(ids) = only_rules {
                compile = compile.only_rules(ids);
            }
            if let Some(ids) = without_rules {
                compile = compile.without_rules(ids);
            }
            if let Some(regions) = regions {
                compile = compile.regions(regions);
            }
            let compiled = gil::detached(py, || compile.build(&rules))
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            let (inner, credentials) = args.build(py, &compiled)?;
            Ok(Self { inner, credentials })
        })
    }

    /// `text`, a `str` or `bytes`, with every finding replaced, and what was
    /// found. The result is the same type as `text`.
    fn scrub_text<'py>(&self, text: &Bound<'py, PyAny>) -> PyResult<(Bound<'py, PyAny>, Report)> {
        guarded(|| {
            if let Ok(text) = text.cast::<PyString>() {
                let (out, report) = self.scrub_str(text, Report::from)?;
                return Ok((out.unwrap_or_else(|| text.clone()).into_any(), report));
            }
            let text = scrub_more::Text::of(text)?;
            scrub_more::scrub_with(&self.inner, &text, |bytes, scratch, report| {
                self.inner.scrub_text_with(bytes, scratch, report)
            })
        })
    }

    /// `text`, a `str` or `bytes`, with every finding replaced, or `None`
    /// when the scrub changes nothing.
    fn scrub_text_or_none<'py>(
        &self,
        text: &Bound<'py, PyAny>,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        guarded(|| {
            if let Ok(text) = text.cast::<PyString>() {
                return Ok(self.scrub_str(text, |_| ())?.0.map(Bound::into_any));
            }
            let text = scrub_more::Text::of(text)?;
            let (out, report) =
                scrub_more::scrub_with(&self.inner, &text, |bytes, scratch, report| {
                    self.inner.scrub_text_with(bytes, scratch, report)
                })?;
            Ok(report.changed.then_some(out))
        })
    }

    /// A raw JSON record, a `str` or `bytes`, with each replaced value
    /// written as a JSON string at its place and every other byte as it was,
    /// and what was found. A record that doesn't parse fails closed: every
    /// key and value becomes the mask, as JSON of the same kind.
    fn scrub_json<'py>(&self, json: &Bound<'py, PyAny>) -> PyResult<(Bound<'py, PyAny>, Report)> {
        guarded(|| {
            let json = scrub_more::Text::of(json)?;
            scrub_more::scrub_with(&self.inner, &json, |bytes, scratch, report| {
                self.inner.scrub_json_with(bytes, scratch, report)
            })
        })
    }

    /// A raw XML document, a `str` or `bytes`, with each replaced value
    /// written as escaped text at its place and every other byte as it was,
    /// and what was found. A document that isn't UTF-8 well-formed XML fails
    /// closed as `scrub_json` does.
    fn scrub_xml<'py>(&self, xml: &Bound<'py, PyAny>) -> PyResult<(Bound<'py, PyAny>, Report)> {
        guarded(|| {
            let xml = scrub_more::Text::of(xml)?;
            scrub_more::scrub_with(&self.inner, &xml, |bytes, scratch, report| {
                self.inner.scrub_xml_with(bytes, scratch, report)
            })
        })
    }

    /// A record, a `str` or `bytes`, read through the layers of `plan`, with every finding
    /// replaced in the layer that holds it, and what was found. A record that doesn't read
    /// fails closed as `scrub_json` does.
    fn scrub_layered<'py>(
        &self,
        plan: &Bound<'py, LayerPlan>,
        record: &Bound<'py, PyAny>,
    ) -> PyResult<(Bound<'py, PyAny>, Report)> {
        guarded(|| scrub_more::scrub_layered(&self.inner, plan.get(), record))
    }

    /// The fields a parser chain wrote, a `Mapping` or an iterable of `(name, value)` pairs,
    /// with every finding replaced, as the same kind, and what was found. A repeated name needs
    /// the pairs, as `ParseResult.items()` gives them.
    fn scrub_fields<'py>(
        &self,
        py: Python<'py>,
        fields: &Bound<'py, PyAny>,
    ) -> PyResult<(Bound<'py, PyAny>, Report)> {
        guarded(|| scrub_more::scrub_fields(py, &self.inner, fields))
    }

    /// One field's value, a `str` or `bytes`, scrubbed as the field `path`
    /// names, its keys from the record's root, and what was found.
    fn scrub_field<'py>(
        &self,
        path: Vec<String>,
        value: &Bound<'py, PyAny>,
    ) -> PyResult<(Bound<'py, PyAny>, Report)> {
        guarded(|| {
            let value = scrub_more::Text::of(value)?;
            let keys: Vec<&str> = path.iter().map(String::as_str).collect();
            scrub_more::scrub_with(&self.inner, &value, |bytes, scratch, report| {
                self.inner.scrub_field_with(&keys, bytes, scratch, report)
            })
        })
    }

    /// One command-line argument, a `str` or `bytes`, scrubbed as the value
    /// of `flag`, the argument before it or `None`, and what was found.
    #[pyo3(signature = (flag, value))]
    fn scrub_argument<'py>(
        &self,
        flag: Option<&str>,
        value: &Bound<'py, PyAny>,
    ) -> PyResult<(Bound<'py, PyAny>, Report)> {
        guarded(|| {
            let value = scrub_more::Text::of(value)?;
            scrub_more::scrub_with(&self.inner, &value, |bytes, scratch, report| {
                self.inner.scrub_argument_with(flag, bytes, scratch, report)
            })
        })
    }

    /// A `Finding(rule, matched, secret)` for every secret the rules find in
    /// `text`, a `str` or `bytes`, rule by rule, spans in `str` indices or
    /// byte offsets as `text` is. Counts nothing and changes nothing.
    fn find<'py>(
        &self,
        py: Python<'py>,
        text: &Bound<'py, PyAny>,
    ) -> PyResult<Vec<Bound<'py, PyAny>>> {
        guarded(|| scrub_more::find(py, &self.inner, &scrub_more::Text::of(text)?))
    }

    /// The layers the scrubber runs, as `secret`, `field`, `pii` and `text`.
    fn layers(&self) -> Vec<&'static str> {
        scrub_more::layers(&self.inner)
    }

    /// The number of checks the scrubber runs, a row each in `rules()`.
    fn __len__(&self) -> usize {
        self.inner.len()
    }

    /// Heap bytes held by the compiled regexes and this policy's allowlists.
    fn memory_usage(&self) -> usize {
        self.inner.memory_usage()
    }

    /// A Python value with every finding replaced, walked as a log record's
    /// fields are, and what was found.
    #[pyo3(signature = (value, *, default=None, max_depth=32, max_strings=Some(64), max_nodes=Some(100_000)))]
    fn scrub_value<'py>(
        &self,
        py: Python<'py>,
        value: &Bound<'py, PyAny>,
        default: Option<Bound<'py, PyAny>>,
        max_depth: usize,
        max_strings: Option<usize>,
        max_nodes: Option<usize>,
    ) -> PyResult<(Bound<'py, PyAny>, Report)> {
        if max_depth > MAX_DEPTH_CEILING {
            return Err(PyValueError::new_err(format!(
                "max_depth is at most {MAX_DEPTH_CEILING}, not {max_depth}"
            )));
        }
        let default = default.unwrap_or_else(|| py.get_type::<PyString>().into_any());
        let run = || {
            self.inner.with_buffers(|scratch, report| {
                let limits = walk::Limits {
                    default,
                    max_depth,
                    max_strings,
                    max_nodes,
                };
                let (mut record, mut stand_ins, settled, numbered) = walk::to_json(
                    value,
                    limits,
                    self.credentials.as_ref(),
                    &self.inner,
                    scratch,
                    report,
                )?;
                stand_ins.locate(&record, &settled);
                gil::detached(py, || {
                    self.inner.scrub_value_held_with(
                        &mut record,
                        &|slot| settled.raw_of(slot),
                        scratch,
                        report,
                    );
                    settled.restore(&mut record);
                });
                let stand_ins = stand_ins.rows(&record);
                let out = walk::to_python(py, record, &numbered)?;
                Ok((
                    out,
                    Report {
                        stand_ins,
                        ..Report::from(report)
                    },
                ))
            })
        };
        guarded(|| {
            if max_depth > SHALLOW_DEPTH {
                // A new stack only when the thread has less than one left.
                stacker::maybe_grow(DEEP_STACK, DEEP_STACK, run)
            } else {
                run()
            }
        })
    }

    /// A `Skipped(name, kind, reason)` for each config rule the build left
    /// out, then each field path it couldn't read. `kind` is `rule` or
    /// `field_path`.
    fn skipped<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyAny>>> {
        guarded(|| skipped_rows(py, self.inner.skipped()))
    }

    /// A `RuleId(rule, layer)` for each rule the scrubber runs.
    fn rules<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyAny>>> {
        guarded(|| rule_rows(py, self.inner.rules()))
    }
}

/// A `Skipped(name, kind, reason)` for each of `skipped`.
fn skipped_rows<'py>(py: Python<'py>, skipped: &[Skipped]) -> PyResult<Vec<Bound<'py, PyAny>>> {
    skipped
        .iter()
        .map(|s| {
            let reason = whole_names(|| s.reason.to_string());
            SKIPPED.of(py, (s.target.name(), s.target.as_str(), reason))
        })
        .collect()
}

/// A `RuleId(rule, layer)` for each of `rules`.
fn rule_rows<'py, 'r>(
    py: Python<'py>,
    rules: impl Iterator<Item = grippo::scrub::RuleId<'r>>,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    rules
        .map(|r| RULE_ID.of(py, (r.id, r.layer.as_str())))
        .collect()
}

/// A compiled rule set that policies share. Building one compiles every
/// regex, and `policy` then builds a `Scrubber` over it without compiling
/// another.
#[pyclass(frozen, module = "grippo")]
struct ScrubRules {
    inner: RustRules,
}

#[pymethods]
impl ScrubRules {
    /// `config` is a gitleaks TOML config, grippo's bundled rules by default.
    /// `layers` are the layers to compile, all by default, and a policy runs
    /// these or fewer. `only_rules` builds just those config rules, and
    /// `without_rules` leaves rules out by id, a PII check or the
    /// credential-field rule too. An id no rule has is a `ValueError`.
    /// `regions` adds a region's PII checks, as `["au"]` does, and an
    /// unknown region is a `ValueError`.
    #[new]
    #[pyo3(signature = (config=None, *, layers=None, strict=true, only_rules=None, without_rules=None, regions=None))]
    fn new(
        py: Python<'_>,
        config: Option<&str>,
        layers: Option<Vec<String>>,
        strict: bool,
        only_rules: Option<Vec<String>>,
        without_rules: Option<Vec<String>>,
        regions: Option<Vec<String>>,
    ) -> PyResult<Self> {
        guarded(|| {
            let rules = rule_config(config)?;
            let mut builder = RustRules::builder().strictness(strictness(strict));
            if let Some(layers) = layer_names(layers)? {
                builder = builder.layers(layers);
            }
            if let Some(ids) = only_rules {
                builder = builder.only_rules(ids);
            }
            if let Some(ids) = without_rules {
                builder = builder.without_rules(ids);
            }
            if let Some(regions) = regions {
                builder = builder.regions(regions);
            }
            let inner = gil::detached(py, || builder.build(&rules))
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            Ok(Self { inner })
        })
    }

    /// A `Scrubber` over these rules. `layers` is a subset of those compiled,
    /// all of them by default. `strict` is the rules' strictness when `None`.
    /// The rest are as `Scrubber` takes them. Nothing is compiled here.
    #[pyo3(signature = (*, redaction="mask", hash_key=None, layers=None, except_fields=None, only_fields=None, credential_terms=None, observe_rules=None, allow=None, allow_rules=None, allow_marker="ignore", strict=None, short_hash_key=false, log_fp=None, skip_log_fp=None))]
    #[allow(
        clippy::too_many_arguments,
        reason = "one keyword argument a setting, as Python callers write them"
    )]
    fn policy(
        &self,
        py: Python<'_>,
        redaction: &str,
        hash_key: Option<Vec<u8>>,
        layers: Option<Vec<String>>,
        except_fields: Option<Vec<String>>,
        only_fields: Option<Vec<String>>,
        credential_terms: Option<Vec<String>>,
        observe_rules: Option<Vec<String>>,
        allow: Option<Vec<Bound<'_, PyMapping>>>,
        allow_rules: Option<Vec<(Vec<String>, Bound<'_, PyMapping>)>>,
        allow_marker: &str,
        strict: Option<bool>,
        short_hash_key: bool,
        log_fp: Option<&Bound<'_, PyAny>>,
        skip_log_fp: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Scrubber> {
        guarded(|| {
            let args = PolicyArgs {
                redaction: self::redaction(redaction, hash_key, short_hash_key)?,
                layers: layer_names(layers)?,
                except_fields: except_fields.unwrap_or_default(),
                only_fields: only_fields.unwrap_or_default(),
                matcher: terms_matcher(credential_terms)?,
                observe_rules: observe_rules.unwrap_or_default(),
                allow: allow.unwrap_or_default(),
                allow_rules: allow_rules.unwrap_or_default(),
                allow_marker: marker(allow_marker)?,
                strict,
                log_fp: log_fp_members(log_fp)?,
                skip_log_fp: log_fp_members(skip_log_fp)?,
            };
            let (inner, credentials) = args.build(py, &self.inner)?;
            Ok(Scrubber { inner, credentials })
        })
    }

    /// A `Skipped(name, kind, reason)` for each config rule the build left
    /// out. `kind` is `rule`.
    fn skipped<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyAny>>> {
        guarded(|| skipped_rows(py, self.inner.skipped()))
    }

    /// A `RuleId(rule, layer)` for each rule compiled.
    fn rules<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyAny>>> {
        guarded(|| rule_rows(py, self.inner.rules()))
    }

    /// The number of checks compiled, a row each in `rules()`.
    fn __len__(&self) -> PyResult<usize> {
        guarded(|| Ok(self.inner.len()))
    }
}

/// A `RuleId(rule, layer)` for every rule id a `Scrubber` built from `config`
/// accepts, grippo's bundled rules by default.
#[pyfunction]
#[pyo3(signature = (config=None))]
fn known_rules<'py>(py: Python<'py>, config: Option<&str>) -> PyResult<Vec<Bound<'py, PyAny>>> {
    guarded(|| {
        let rules = rule_config(config)?;
        rule_rows(py, grippo::scrub::known_rules(&rules))
    })
}

/// The matchers [`with_extra`] built most recently, by the terms each adds.
static EXTRA_MATCHERS: Mutex<Vec<(Vec<String>, Arc<CredentialMatcher>)>> = Mutex::new(Vec::new());

/// The most `extra` term lists [`EXTRA_MATCHERS`] holds a matcher for.
const EXTRA_MATCHERS_KEPT: usize = 8;

/// The default terms and `extra`, or `None` when `extra` adds nothing. A matcher is built
/// once for each of the last [`EXTRA_MATCHERS_KEPT`] term lists, so a caller passing the
/// same `extra` on every call pays for the build once.
fn with_extra(extra: Option<&Bound<'_, PyAny>>) -> PyResult<Option<Arc<CredentialMatcher>>> {
    let Some(extra) = extra else {
        return Ok(None);
    };
    let added = strings(extra, "extra is an iterable of str, not one str")?;
    if added.is_empty() {
        return Ok(None);
    }
    // A poisoned lock is passed over: the matcher is built again and not kept.
    if let Ok(kept) = EXTRA_MATCHERS.lock()
        && let Some((_, matcher)) = kept.iter().find(|(terms, _)| *terms == added)
    {
        return Ok(Some(Arc::clone(matcher)));
    }
    let terms = field::SENSITIVE_FIELDS
        .iter()
        .map(|&term| term.to_owned())
        .chain(added.iter().cloned());
    let matcher = Arc::new(matcher_over(terms)?);
    if let Ok(mut kept) = EXTRA_MATCHERS.lock() {
        if kept.len() == EXTRA_MATCHERS_KEPT {
            kept.remove(0);
        }
        kept.push((added, Arc::clone(&matcher)));
    }
    Ok(Some(matcher))
}

/// The matcher over `terms` alone, or the default terms when none are given.
fn terms_matcher(terms: Option<Vec<String>>) -> PyResult<CredentialMatcher> {
    terms.map_or_else(
        || Ok(CredentialMatcher::default_terms().clone()),
        matcher_over,
    )
}

/// The matcher over `terms`, a `ValueError` for one with no letter or digit in it.
fn matcher_over(terms: impl IntoIterator<Item = String>) -> PyResult<CredentialMatcher> {
    CredentialMatcher::new(terms).map_err(|e| PyValueError::new_err(e.to_string()))
}

/// Whether a field called `name`, under `parent`, holds a credential: a
/// default term, or one of `extra` for this call.
#[pyfunction]
#[pyo3(signature = (name, parent=None, *, extra=None))]
fn is_credential_name(
    name: &Bound<'_, PyString>,
    parent: Option<&Bound<'_, PyString>>,
    extra: Option<&Bound<'_, PyAny>>,
) -> PyResult<bool> {
    guarded(|| {
        let name = fields::readable(name)?;
        let parent = parent
            .map(fields::readable)
            .transpose()?
            .unwrap_or_default();
        Ok(with_extra(extra)?.map_or_else(
            || field::is_credential_name(&name, &parent),
            |matcher| matcher.matches(&name, &parent),
        ))
    })
}

/// `text` with every credential value masked as `mask`, `extra` naming
/// credentials for this call beside the default terms. A lone surrogate
/// reads as U+FFFD.
#[pyfunction]
#[pyo3(signature = (text, mask=MASK_VALUE, *, extra=None))]
fn mask_text(
    text: &Bound<'_, PyString>,
    mask: &str,
    extra: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    guarded(|| {
        let added = with_extra(extra)?;
        let matcher = added
            .as_deref()
            .unwrap_or_else(|| CredentialMatcher::default_terms());
        released_text(text, |hay| {
            field::mask_text(hay, matcher, mask).into_owned()
        })
    })
}

/// `f` over `text` as `str`, a lone surrogate as U+FFFD, with the GIL released once the
/// text is [`gil::DETACH_MIN`] bytes or more.
fn released_text<T: Send>(
    text: &Bound<'_, PyString>,
    f: impl FnOnce(&str) -> T + Send,
) -> PyResult<T> {
    let raw = hand_over(text)?;
    let (valid, bytes) = (raw.valid(), raw.bytes());
    gil::detached_over(text.py(), bytes.len(), || {
        Ok(f(&fields::resolve(valid, bytes)?))
    })
}

/// `text` with every URL password masked as `mask`, and the user too unless
/// `keep_user`. A lone surrogate reads as U+FFFD.
#[pyfunction]
#[pyo3(signature = (text, mask=MASK_VALUE, *, keep_user=true))]
fn mask_url_userinfo(text: &Bound<'_, PyString>, mask: &str, keep_user: bool) -> PyResult<String> {
    guarded(|| {
        released_text(text, |hay| {
            field::mask_url_userinfo(hay, mask, keep_user).into_owned()
        })
    })
}

/// Every URL password in `text`, as written, a lone surrogate as U+FFFD.
#[pyfunction]
fn url_passwords(text: &Bound<'_, PyString>) -> PyResult<Vec<String>> {
    guarded(|| {
        released_text(text, |hay| {
            field::url_passwords(hay)
                .into_iter()
                .map(str::to_owned)
                .collect()
        })
    })
}

/// Every URL userinfo in `text`, as written: `user:password`, or `user` alone.
/// A lone surrogate reads as U+FFFD.
#[pyfunction]
fn url_userinfos(text: &Bound<'_, PyString>) -> PyResult<Vec<String>> {
    guarded(|| {
        released_text(text, |hay| {
            field::url_userinfos(hay)
                .into_iter()
                .map(str::to_owned)
                .collect()
        })
    })
}

/// The stem of the token rule `rule` writes: `[<stem>_REDACTED]`.
#[pyfunction]
fn rule_token(rule: &str) -> PyResult<String> {
    guarded(|| Ok(grippo::scrub::rule_token(rule)))
}

/// `gil_used = false`: every class is `frozen` and each module global is set once or sits
/// behind a lock or an atomic, so a free-threaded interpreter keeps the GIL off.
#[pymodule(gil_used = false)]
#[pyo3(name = "_grippo")]
fn grippo_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Scrubber>()?;
    m.add_class::<ScrubRules>()?;
    m.add_class::<Report>()?;
    fields::register(m)?;
    scrub_more::register(m)?;
    xml::register(m)?;
    paths::register(m)?;
    pathset::register(m)?;
    records::register(m)?;
    strmatch::register(m)?;
    re::register(m)?;

    framing::register(m)?;
    charset::register(m)?;
    decode::register(m)?;

    formats::register(m)?;
    matcherset::register(m)?;
    signature::register(m)?;
    expr::register(m)?;
    tree::register(m)?;
    text::register(m)?;
    time::register(m)?;
    zones::register(m)?;
    tables::register(m)?;
    grok::register(m)?;
    pygrok::register(m)?;
    compose::register(m)?;
    #[cfg(debug_assertions)]
    errors::register(m)?;
    m.add_function(wrap_pyfunction!(gil::detached_calls, m)?)?;
    m.add_function(wrap_pyfunction!(indices::counted_characters, m)?)?;
    m.add_function(wrap_pyfunction!(is_credential_name, m)?)?;
    m.add_function(wrap_pyfunction!(mask_text, m)?)?;
    m.add_function(wrap_pyfunction!(mask_url_userinfo, m)?)?;
    m.add_function(wrap_pyfunction!(url_passwords, m)?)?;
    m.add_function(wrap_pyfunction!(url_userinfos, m)?)?;
    m.add_function(wrap_pyfunction!(rule_token, m)?)?;
    m.add_function(wrap_pyfunction!(known_rules, m)?)?;
    m.add(
        "SENSITIVE_FIELDS",
        PyFrozenSet::new(m.py(), field::SENSITIVE_FIELDS)?,
    )?;
    m.add("MASK_VALUE", MASK_VALUE)?;
    m.add("HASH_ALGORITHM", HASH_ALGORITHM)?;
    m.add("FIELD_RULE", FIELD_RULE)?;
    m.add("PII_RULES", PyTuple::new(m.py(), PII_RULES)?)?;
    m.add("PII_REGIONS", PyTuple::new(m.py(), PII_REGIONS)?)?;
    Ok(())
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<Report>() <= 16);
const _: () = assert!(std::mem::align_of::<Scrubber>() <= 16);
const _: () = assert!(std::mem::align_of::<ScrubRules>() <= 16);
