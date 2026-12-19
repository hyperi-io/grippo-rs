// Project:   grippo
// File:      grippo-py/src/strmatch.rs
// Purpose:   strmatch's matcher for regex patterns, which runs a regex only where no faster check fits
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `StrMatcher`: a regex read in a chosen dialect, run on the cheapest check
//! that gives the same answer, with `re`'s names for what it finds.

use std::borrow::Cow;
use std::sync::{Arc, OnceLock};

use grippo::strmatch::{
    BacktrackLimitError as RustLimit, BuildError, Captures, Dialect, OnBelowMin, ReplaceSyntax,
    StrMatcher as RustMatcher, StrMatcherBuilder, Tier,
};
use pyo3::exceptions::{PyIndexError, PyTypeError, PyValueError};
use pyo3::types::{
    PyAnyMethods, PyBytes, PyBytesMethods, PyDict, PyDictMethods, PyList, PyModule,
    PyModuleMethods, PySlice, PyString, PyStringMethods, PyTuple, PyTupleMethods,
};
use pyo3::{Bound, Py, PyAny, PyErr, PyResult, Python, pyclass, pymethods};
use smallvec::{SmallVec, smallvec};

use crate::errors::{BacktrackLimitError, classed, guarded};
use crate::fields::{hand_over, resolve};
use crate::gil::detached_over;
use crate::indices::Indices;

/// Add `StrMatcher` and `Match` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<StrMatcher>()?;
    m.add_class::<Match>()
}

/// What a search reads: `str` as UTF-8 with each lone surrogate as U+FFFD, or `bytes`.
pub enum Hay<'a> {
    Str(Cow<'a, str>),
    Bytes(&'a [u8]),
}

impl Hay<'_> {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Hay::Str(s) => s.as_bytes(),
            Hay::Bytes(b) => b,
        }
    }
}

/// Runs `f` on `text`, a `str` or `bytes`, with the GIL released when the text is long.
pub fn with_hay<T: Send>(
    text: &Bound<'_, PyAny>,
    f: impl FnOnce(Hay<'_>) -> T + Send,
) -> PyResult<T> {
    let py = text.py();
    if let Ok(s) = text.cast::<PyString>() {
        let raw = hand_over(s)?;
        let (valid, bytes) = (raw.valid(), raw.bytes());
        return detached_over(py, bytes.len(), move || {
            resolve(valid, bytes).map(|hay| f(Hay::Str(hay)))
        });
    }
    if let Ok(b) = text.cast::<PyBytes>() {
        let bytes = b.as_bytes();
        return Ok(detached_over(py, bytes.len(), move || f(Hay::Bytes(bytes))));
    }
    Err(PyTypeError::new_err("text is str or bytes"))
}

/// Each group's `(start, end)`, group 0 first, `None` for a group that took no part.
type Spans = SmallVec<[Option<(usize, usize)>; 2]>;

fn spans_of(caps: &Captures) -> Spans {
    (0..caps.group_len())
        .map(|i| caps.get(i).map(|m| (m.start, m.end)))
        .collect()
}

fn whole(m: grippo::strmatch::Match) -> Spans {
    smallvec![Some((m.start, m.end))]
}

/// The first match's spans in byte offsets.
fn first(m: &RustMatcher, hay: &Hay<'_>) -> Result<Option<Spans>, RustLimit> {
    let groups = m.group_len();
    let backtracks = m.tier() == Tier::Backtracking;
    match hay {
        Hay::Str(s) => {
            if groups == 1 || backtracks {
                let Some(found) = m.try_find_str(s)? else {
                    return Ok(None);
                };
                if groups == 1 {
                    return Ok(Some(whole(found)));
                }
            }
            Ok(m.captures_str(s).map(|c| spans_of(&c)))
        }
        Hay::Bytes(b) if groups == 1 => Ok(m.try_find(b)?.map(whole)),
        Hay::Bytes(b) => Ok(m.try_captures(b)?.map(|c| spans_of(&c))),
    }
}

/// The spans of the first `limit` matches in byte offsets, all of them for 0.
fn each(m: &RustMatcher, hay: &Hay<'_>, limit: usize) -> Result<Vec<Spans>, RustLimit> {
    let cap = if limit == 0 { usize::MAX } else { limit };
    let groups = m.group_len();
    // The backtracking tier reads the limit as no match, so it is asked first.
    let backtracks = m.tier() == Tier::Backtracking && groups > 1;
    Ok(match hay {
        Hay::Str(s) if groups == 1 => m.try_find_iter_str(s)?.take(cap).map(whole).collect(),
        Hay::Str(s) => {
            if backtracks {
                drop(m.try_find_iter_str(s)?);
            }
            m.captures_iter_str(s)
                .take(cap)
                .map(|c| spans_of(&c))
                .collect()
        }
        Hay::Bytes(b) if groups == 1 => m.try_find_iter(b)?.take(cap).map(whole).collect(),
        Hay::Bytes(b) => {
            if backtracks {
                drop(m.try_find_iter(b)?);
            }
            m.captures_iter(b).take(cap).map(|c| spans_of(&c)).collect()
        }
    })
}

/// `all` in the haystack's own indices: characters for a `str`, bytes for `bytes`.
fn in_text_indices(hay: &Hay<'_>, all: &mut [Spans]) {
    if let Hay::Str(s) = hay {
        let furthest = all
            .iter()
            .flatten()
            .flatten()
            .map(|&(_, end)| end)
            .max()
            .unwrap_or(0);
        let mut index = Indices::upto(s, furthest);
        for (start, end) in all.iter_mut().flatten().flatten() {
            *start = index.of(*start);
            *end = index.of(*end);
        }
    }
}

/// `pos` and `endpos` as `re` reads them: the search starts at `pos` and sees the text as `endpos` long.
#[derive(Clone, Copy)]
struct Window {
    pos: isize,
    endpos: Option<isize>,
}

impl Window {
    const WHOLE: Self = Self {
        pos: 0,
        endpos: None,
    };

    const fn is_whole(self) -> bool {
        self.pos <= 0 && self.endpos.is_none()
    }

    /// The text as far as `endpos`, and the byte offset `pos` names in it. `None` when `pos`
    /// is past `endpos`, as `re` clamps both to the text and then finds nothing.
    fn apply<'a>(self, hay: &'a Hay<'_>) -> Option<(Hay<'a>, usize)> {
        if self.is_whole() {
            return Some(match hay {
                Hay::Str(s) => (Hay::Str(Cow::Borrowed(&**s)), 0),
                Hay::Bytes(b) => (Hay::Bytes(b), 0),
            });
        }
        let clamp = |at: isize| usize::try_from(at).unwrap_or(0);
        let place = |text: &str, at: usize| {
            if text.is_ascii() {
                at.min(text.len())
            } else {
                text.char_indices().nth(at).map_or(text.len(), |(b, _)| b)
            }
        };
        match hay {
            Hay::Str(s) => {
                let start = place(s, clamp(self.pos));
                let end = self.endpos.map_or(s.len(), |e| place(s, clamp(e)));
                (start <= end).then(|| (Hay::Str(Cow::Borrowed(&s[..end])), start))
            }
            Hay::Bytes(b) => {
                let start = clamp(self.pos).min(b.len());
                let end = self.endpos.map_or(b.len(), |e| clamp(e).min(b.len()));
                (start <= end).then(|| (Hay::Bytes(&b[..end]), start))
            }
        }
    }
}

/// The first match from byte `start`, as [`first`] reads the whole text.
fn first_at(m: &RustMatcher, hay: &Hay<'_>, start: usize) -> Result<Option<Spans>, RustLimit> {
    Ok(match hay {
        Hay::Str(s) => m.try_captures_at_str(s, start)?,
        Hay::Bytes(b) => m.try_captures_at(b, start)?,
    }
    .map(|c| spans_of(&c)))
}

/// Every match from byte `start`, as [`each`] reads the whole text.
fn each_at(
    m: &RustMatcher,
    hay: &Hay<'_>,
    start: usize,
    limit: usize,
) -> Result<Vec<Spans>, RustLimit> {
    let all = match hay {
        Hay::Str(s) => m.try_captures_iter_at_str(s, start)?,
        Hay::Bytes(b) => m.try_captures_iter_at(b, start)?,
    };
    let cap = if limit == 0 { usize::MAX } else { limit };
    Ok(all.iter().take(cap).map(spans_of).collect())
}

fn limit_error(limit: RustLimit) -> PyErr {
    classed(
        BacktrackLimitError::new_err("the backtracking search passed its step limit"),
        &limit,
    )
}

/// `text[start:end]`.
fn slice<'py>(text: &Bound<'py, PyAny>, start: usize, end: usize) -> PyResult<Bound<'py, PyAny>> {
    text.get_item(PySlice::new(text.py(), to_isize(start), to_isize(end), 1))
}

/// The `[start:end]` of `text`, or `None` for a group that took no part.
fn cut<'py>(
    text: &Bound<'py, PyAny>,
    span: Option<(usize, usize)>,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    span.map(|(start, end)| slice(text, start, end)).transpose()
}

#[allow(
    clippy::cast_possible_wrap,
    reason = "a Python index is below isize::MAX"
)]
const fn to_isize(n: usize) -> isize {
    n as isize
}

/// The names of a pattern's groups, group 0 first.
type Names = Arc<[Option<String>]>;

/// What a pattern is built from, kept to build the same pattern again.
#[derive(Clone)]
pub struct Options {
    builder: StrMatcherBuilder,
    dialect: Dialect,
}

impl Options {
    /// The options as Python names them.
    #[allow(
        clippy::too_many_arguments,
        clippy::fn_params_excessive_bools,
        reason = "Python's keyword arguments, one for one"
    )]
    pub fn new(
        dialect: &str,
        ignore_case: bool,
        ascii_classes: Option<bool>,
        java_line_end: Option<bool>,
        java_dot: Option<bool>,
        java_empty_matches: Option<bool>,
        crlf: bool,
        backtracking: bool,
        min_tier: Option<&str>,
        on_below_min: &str,
    ) -> PyResult<Self> {
        let dialect = match dialect {
            "rust" => Dialect::Rust,
            "java" => Dialect::Java,
            "oniguruma" => Dialect::Oniguruma,
            "javascript" => Dialect::JavaScript,
            "python" => Dialect::Python,
            "pcre" => Dialect::Pcre,
            other => {
                return Err(PyValueError::new_err(format!(
                    "dialect is rust, java, oniguruma, javascript, python or pcre, not {other:?}"
                )));
            }
        };
        let policy = match on_below_min {
            "allow" => OnBelowMin::Allow,
            "warn" => OnBelowMin::Warn,
            "reject" => OnBelowMin::Reject,
            other => {
                return Err(PyValueError::new_err(format!(
                    "on_below_min is allow, warn or reject, not {other:?}"
                )));
            }
        };
        let mut builder = StrMatcherBuilder::new()
            .dialect(dialect)
            .ascii_case_insensitive(ignore_case)
            .crlf(crlf)
            .backtracking(backtracking)
            .on_below_min(policy);
        // A setting left as None is the dialect's own.
        if let Some(on) = ascii_classes {
            builder = builder.ascii_classes(on);
        }
        if let Some(on) = java_line_end {
            builder = builder.java_line_end(on);
        }
        if let Some(on) = java_dot {
            builder = builder.java_dot(on);
        }
        if let Some(on) = java_empty_matches {
            builder = builder.java_empty_matches(on);
        }
        if let Some(name) = min_tier {
            let tier = Tier::ALL
                .iter()
                .find(|t| t.to_string().eq_ignore_ascii_case(name))
                .ok_or_else(|| PyValueError::new_err(format!("no tier named {name:?}")))?;
            builder = builder.min_tier(*tier);
        }
        Ok(Self { builder, dialect })
    }

    pub const fn builder(&self) -> &StrMatcherBuilder {
        &self.builder
    }

    /// `pattern` held to the whole text (`tail`) or to its start alone.
    fn anchored(&self, pattern: &str, tail: bool) -> Result<RustMatcher, String> {
        if self.dialect == Dialect::JavaScript {
            return self.anchored_js(pattern, tail);
        }
        let (open, close_start, close_end) = match self.dialect {
            Dialect::Python => (r"\A(?:", ")", r"\Z"),
            _ => (r"\A(?:", ")", r"\z"),
        };
        // A newline ends a `#` comment a verbose pattern ends on, and a verbose
        // pattern ignores it, so the group closes on its own line there.
        let eol = if has_verbose(pattern) { "\n" } else { "" };
        let end = if tail { close_end } else { "" };
        // Python reads a flag group only at the start of a pattern, so those stay in front.
        let (flags, body) = split_flags(pattern);
        let text = format!("{flags}{open}{body}{eol}{close_start}{end}");
        self.builder.build(&text).map_err(|e| e.to_string())
    }

    /// A JavaScript `pattern`, a `/source/flags` literal or a bare source, held to the start of
    /// the text (`tail` false) or to all of it. The wrapper goes round the source, inside the
    /// slashes. Under `m`, `^` and `$` match at every line, so the text's own ends are named
    /// with lookaround, which the backtracking tier reads.
    fn anchored_js(&self, pattern: &str, tail: bool) -> Result<RustMatcher, String> {
        let literal = pattern
            .strip_prefix('/')
            .and_then(|rest| rest.rfind('/').map(|close| rest.split_at(close)));
        let (slashes, source, flags) = match literal {
            Some((source, closing)) => ("/", source, &closing[1..]),
            None if pattern.starts_with('/') => {
                return self.builder.build(pattern).map_err(|e| e.to_string());
            }
            None => ("", pattern, ""),
        };
        let (head, foot) = if flags.contains('m') {
            (r"(?<![\s\S])", r"(?![\s\S])")
        } else {
            ("^", "$")
        };
        let foot = if tail { foot } else { "" };
        let text = format!("{slashes}{head}(?:{source}){foot}{slashes}{flags}");
        self.builder.build(&text).map_err(|e| e.to_string())
    }
}

/// `pattern` split into its leading flag groups, such as `(?ix)`, and comments among them, and the rest.
fn split_flags(pattern: &str) -> (&str, &str) {
    let mut at = 0;
    loop {
        // A comment may come ahead of the flags: `(?#note)(?i)`.
        if let Some(comment) = pattern[at..].strip_prefix("(?#") {
            let Some(close) = comment.find(')') else {
                break;
            };
            at += 3 + close + 1;
            continue;
        }
        let Some(group) = pattern[at..].strip_prefix("(?") else {
            break;
        };
        let flags = group
            .chars()
            .take_while(|c| c.is_ascii_alphabetic() || *c == '-');
        let len = flags.map(char::len_utf8).sum::<usize>();
        if len == 0 || !group[len..].starts_with(')') {
            break;
        }
        at += 2 + len + 1;
    }
    pattern.split_at(at)
}

/// Whether `pattern` turns the verbose flag on with an inline group like `(?x)`.
fn has_verbose(pattern: &str) -> bool {
    pattern.match_indices("(?").any(|(at, _)| {
        pattern[at + 2..]
            .chars()
            .take_while(|c| c.is_ascii_alphabetic() || *c == '-')
            .take_while(|c| *c != '-')
            .any(|c| c == 'x')
    })
}

fn build_error(e: &BuildError) -> PyErr {
    PyValueError::new_err(e.to_string())
}

/// A regex pattern, built once.
#[pyclass(frozen, module = "grippo")]
pub struct StrMatcher {
    inner: RustMatcher,
    options: Options,
    names: Names,
    start: OnceLock<Result<RustMatcher, String>>,
    full: OnceLock<Result<RustMatcher, String>>,
}

#[pymethods]
impl StrMatcher {
    /// `dialect` reads the pattern as that engine does. `ignore_case` folds
    /// `A-Z` and `a-z` and nothing else.
    #[new]
    #[pyo3(signature = (
        pattern, *, dialect="rust", ignore_case=false, ascii_classes=None,
        java_line_end=None, java_dot=None, java_empty_matches=None, crlf=false,
        backtracking=false, min_tier=None, on_below_min="allow"
    ))]
    #[allow(
        clippy::too_many_arguments,
        clippy::fn_params_excessive_bools,
        reason = "Python's keyword arguments, one for one"
    )]
    fn new(
        py: Python<'_>,
        pattern: &str,
        dialect: &str,
        ignore_case: bool,
        ascii_classes: Option<bool>,
        java_line_end: Option<bool>,
        java_dot: Option<bool>,
        java_empty_matches: Option<bool>,
        crlf: bool,
        backtracking: bool,
        min_tier: Option<&str>,
        on_below_min: &str,
    ) -> PyResult<Self> {
        guarded(|| {
            let options = Options::new(
                dialect,
                ignore_case,
                ascii_classes,
                java_line_end,
                java_dot,
                java_empty_matches,
                crlf,
                backtracking,
                min_tier,
                on_below_min,
            )?;
            let inner = crate::gil::detached(py, || options.builder().build(pattern))
                .map_err(|e| build_error(&e))?;
            let names = inner
                .group_names()
                .map(|n| n.map(str::to_owned))
                .collect::<Vec<_>>()
                .into();
            Ok(Self {
                inner,
                options,
                names,
                start: OnceLock::new(),
                full: OnceLock::new(),
            })
        })
    }

    /// `True` when the pattern matches anywhere in `text`.
    fn is_match(&self, text: &Bound<'_, PyAny>) -> PyResult<bool> {
        guarded(|| with_hay(text, |hay| self.inner.is_match(hay.bytes())))
    }

    /// The first match in `text` from index `pos`, as if the text ended at `endpos`, or `None`.
    #[pyo3(signature = (text, pos=0, endpos=None))]
    fn search(
        &self,
        text: &Bound<'_, PyAny>,
        pos: isize,
        endpos: Option<isize>,
    ) -> PyResult<Option<Match>> {
        guarded(|| self.one(text, &self.inner, Window { pos, endpos }))
    }

    /// The match that starts at the start of `text`, or `None`.
    #[pyo3(name = "match")]
    fn match_start(&self, text: &Bound<'_, PyAny>) -> PyResult<Option<Match>> {
        guarded(|| {
            let held = self.anchored(&self.start, false)?;
            self.one(text, held, Window::WHOLE)
        })
    }

    /// The match that spans all of `text`, or `None`.
    fn fullmatch(&self, text: &Bound<'_, PyAny>) -> PyResult<Option<Match>> {
        guarded(|| {
            let held = self.anchored(&self.full, true)?;
            self.one(text, held, Window::WHOLE)
        })
    }

    /// Each match in `text` from index `pos`, as if the text ended at `endpos`, leftmost first, none overlapping.
    #[pyo3(signature = (text, pos=0, endpos=None))]
    fn finditer<'py>(
        &self,
        text: &Bound<'py, PyAny>,
        pos: isize,
        endpos: Option<isize>,
    ) -> PyResult<Bound<'py, pyo3::types::PyIterator>> {
        guarded(|| {
            let py = text.py();
            let all = self.all(text, 0, Window { pos, endpos })?;
            let found = all
                .into_iter()
                .map(|spans| self.made(text, spans))
                .collect::<PyResult<Vec<_>>>()?;
            PyList::new(py, found)?.try_iter()
        })
    }

    /// The text of each match, or of its group where the pattern has one, as `re.findall`.
    fn findall<'py>(&self, text: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyList>> {
        guarded(|| {
            let py = text.py();
            let empty = slice(text, 0, 0)?;
            let mut out = Vec::new();
            for spans in self.all(text, 0, Window::WHOLE)? {
                let groups = if spans.len() == 1 {
                    &spans[..]
                } else {
                    &spans[1..]
                };
                let mut pieces = groups
                    .iter()
                    .map(|span| Ok(cut(text, *span)?.unwrap_or_else(|| empty.clone())))
                    .collect::<PyResult<Vec<_>>>()?;
                out.push(if pieces.len() == 1 {
                    pieces.swap_remove(0)
                } else {
                    PyTuple::new(py, pieces)?.into_any()
                });
            }
            PyList::new(py, out)
        })
    }

    /// `text` with each match, the first `count` of them where `count` is not 0, replaced.
    /// A negative `count` replaces none, as in `re`.
    ///
    /// `repl` is a template read in `syntax`, or a callable that takes a `Match`.
    #[pyo3(signature = (repl, text, count=0, *, syntax="python"))]
    fn sub(
        &self,
        repl: &Bound<'_, PyAny>,
        text: &Bound<'_, PyAny>,
        count: isize,
        syntax: &str,
    ) -> PyResult<Py<PyAny>> {
        guarded(|| Ok(self.replaced(repl, text, count, syntax)?.0))
    }

    /// `sub`, and how many matches it replaced.
    #[pyo3(signature = (repl, text, count=0, *, syntax="python"))]
    fn subn(
        &self,
        repl: &Bound<'_, PyAny>,
        text: &Bound<'_, PyAny>,
        count: isize,
        syntax: &str,
    ) -> PyResult<(Py<PyAny>, usize)> {
        guarded(|| self.replaced(repl, text, count, syntax))
    }

    /// The pieces of `text` between matches, and each group's text after a match.
    #[pyo3(signature = (text, maxsplit=0))]
    fn split<'py>(
        &self,
        text: &Bound<'py, PyAny>,
        maxsplit: isize,
    ) -> PyResult<Bound<'py, PyList>> {
        guarded(|| {
            let py = text.py();
            // `re` splits nowhere for a negative `maxsplit`.
            let Ok(maxsplit) = usize::try_from(maxsplit) else {
                return PyList::new(py, [text.clone()]);
            };
            let mut out: Vec<Option<Bound<'py, PyAny>>> = Vec::new();
            let mut from = 0;
            for spans in self.all(text, maxsplit, Window::WHOLE)? {
                let Some(Some((start, end))) = spans.first().copied() else {
                    continue;
                };
                out.push(cut(text, Some((from, start)))?);
                for group in spans.iter().skip(1) {
                    out.push(cut(text, *group)?);
                }
                from = end;
            }
            out.push(cut(text, Some((from, text.len()?)))?);
            PyList::new(py, out.into_iter().map(|p| or_none(py, p)))
        })
    }

    /// The pattern as given.
    #[getter]
    fn pattern(&self) -> &str {
        self.inner.pattern()
    }

    /// The check a match runs: `Byte`, `Literal`, `LiteralSet`, `Regex` or `Backtracking`.
    #[getter]
    fn tier(&self) -> PyResult<String> {
        guarded(|| Ok(self.inner.tier().to_string()))
    }

    /// What to change to reach a faster tier, empty when there's nothing to change.
    #[getter]
    const fn hint(&self) -> &'static str {
        self.inner.hint()
    }

    /// Why the pattern landed on its tier.
    #[getter]
    const fn reason(&self) -> &'static str {
        self.inner.reason()
    }

    /// The dialect the pattern was read in.
    #[getter]
    fn dialect(&self) -> &'static str {
        match self.options.dialect {
            Dialect::Java => "java",
            Dialect::Oniguruma => "oniguruma",
            Dialect::JavaScript => "javascript",
            Dialect::Python => "python",
            Dialect::Pcre => "pcre",
            _ => "rust",
        }
    }

    /// The groups the pattern has, as `re.Pattern.groups`: not counting group 0.
    #[getter]
    const fn groups(&self) -> usize {
        self.inner.group_len() - 1
    }

    /// Each named group's number.
    #[getter]
    fn groupindex<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let index = PyDict::new(py);
        for (number, name) in self.names.iter().enumerate() {
            if let Some(name) = name {
                index.set_item(name, number)?;
            }
        }
        Ok(index)
    }

    /// `True` when every match is at least one byte long.
    #[getter]
    const fn never_empty(&self) -> bool {
        self.inner.never_empty()
    }

    /// The most bytes past a match's end a literal search may read, `None` for a regex engine.
    #[getter]
    fn match_overhead(&self) -> Option<usize> {
        self.inner.match_overhead()
    }

    /// What a match costs, as `{"hit": (fixed_ns, ns_per_byte), "miss": ...}`, or `None`.
    #[getter]
    fn cost(&self) -> Option<std::collections::HashMap<&'static str, (f32, f32)>> {
        self.inner.cost().map(|c| {
            [("hit", c.hit), ("miss", c.miss)]
                .into_iter()
                .map(|(name, l)| (name, (l.fixed_ns, l.ns_per_byte)))
                .collect()
        })
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let pattern = PyString::new(py, self.inner.pattern()).repr()?;
        Ok(format!("StrMatcher({pattern})"))
    }
}

impl StrMatcher {
    /// The pattern held to the start of the text or to all of it, built the first time.
    fn anchored<'a>(
        &'a self,
        slot: &'a OnceLock<Result<RustMatcher, String>>,
        tail: bool,
    ) -> PyResult<&'a RustMatcher> {
        slot.get_or_init(|| self.options.anchored(self.inner.pattern(), tail))
            .as_ref()
            .map_err(|e| PyValueError::new_err(e.clone()))
    }

    /// The first match of `matcher` in `text` within `window`.
    fn one(
        &self,
        text: &Bound<'_, PyAny>,
        matcher: &RustMatcher,
        window: Window,
    ) -> PyResult<Option<Match>> {
        let found = with_hay(text, |hay| {
            let Some((view, start)) = window.apply(&hay) else {
                return Ok(None);
            };
            let spans = if window.is_whole() {
                first(matcher, &view)
            } else {
                first_at(matcher, &view, start)
            };
            spans.map(|spans| {
                spans.map(|mut s| {
                    in_text_indices(&view, std::slice::from_mut(&mut s));
                    s
                })
            })
        })?
        .map_err(limit_error)?;
        found.map(|spans| self.made(text, spans)).transpose()
    }

    /// The spans of the first `limit` matches within `window`, in `text`'s indices.
    fn all(&self, text: &Bound<'_, PyAny>, limit: usize, window: Window) -> PyResult<Vec<Spans>> {
        with_hay(text, |hay| {
            let Some((view, start)) = window.apply(&hay) else {
                return Ok(Vec::new());
            };
            let spans = if window.is_whole() {
                each(&self.inner, &view, limit)
            } else {
                each_at(&self.inner, &view, start, limit)
            };
            spans.map(|mut all| {
                in_text_indices(&view, &mut all);
                all
            })
        })?
        .map_err(limit_error)
    }

    fn made(&self, text: &Bound<'_, PyAny>, spans: Spans) -> PyResult<Match> {
        Ok(Match {
            text: text.clone().unbind(),
            spans,
            names: Arc::clone(&self.names),
        })
    }

    /// The `sub` of `text` and how many matches it replaced.
    fn replaced(
        &self,
        repl: &Bound<'_, PyAny>,
        text: &Bound<'_, PyAny>,
        count: isize,
        syntax: &str,
    ) -> PyResult<(Py<PyAny>, usize)> {
        let py = text.py();
        if repl.is_callable() {
            return self.replaced_by_call(repl, text, count);
        }
        let is_str = text.is_instance_of::<PyString>();
        let template: Cow<'_, [u8]> = if let Ok(s) = repl.cast::<PyString>() {
            if !is_str {
                return Err(PyTypeError::new_err("a bytes text takes a bytes template"));
            }
            Cow::Borrowed(s.to_str()?.as_bytes())
        } else if let Ok(b) = repl.cast::<PyBytes>() {
            if is_str {
                return Err(PyTypeError::new_err("a str text takes a str template"));
            }
            Cow::Borrowed(b.as_bytes())
        } else {
            return Err(PyTypeError::new_err("repl is a str, bytes or a callable"));
        };
        let syntax = match syntax {
            "literal" => ReplaceSyntax::Literal,
            "rust" => ReplaceSyntax::Rust,
            "java" => ReplaceSyntax::Java,
            "javascript" => ReplaceSyntax::JavaScript,
            "python" => ReplaceSyntax::Python,
            "sed" => ReplaceSyntax::Sed,
            other => {
                return Err(PyValueError::new_err(format!(
                    "syntax is literal, rust, java, javascript, python or sed, not {other:?}"
                )));
            }
        };
        let rep = self
            .inner
            .try_replacement(template.as_ref(), syntax)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let Ok(count) = usize::try_from(count) else {
            return Ok((text.clone().unbind(), 0));
        };
        let done = with_hay(text, |hay| -> Result<(Out, usize), RustLimit> {
            match hay {
                Hay::Str(s) => {
                    let (out, replaced) = self.inner.try_replacen_str_counted(&s, count, &rep)?;
                    Ok(match out {
                        Cow::Borrowed(_) => (Out::Same, 0),
                        Cow::Owned(o) => (Out::Str(o), replaced),
                    })
                }
                Hay::Bytes(b) => {
                    let (out, replaced) = self.inner.try_replacen_counted(b, count, &rep)?;
                    Ok(match out {
                        Cow::Borrowed(_) => (Out::Same, 0),
                        Cow::Owned(o) => (Out::Bytes(o), replaced),
                    })
                }
            }
        })?
        .map_err(limit_error)?;
        let (out, replaced) = done;
        let value = match out {
            Out::Same => text.clone().unbind(),
            Out::Str(s) => PyString::new(py, &s).into_any().unbind(),
            Out::Bytes(b) => PyBytes::new(py, &b).into_any().unbind(),
        };
        Ok((value, replaced))
    }

    /// `sub` with a callable, which takes a `Match` for each match found.
    fn replaced_by_call(
        &self,
        repl: &Bound<'_, PyAny>,
        text: &Bound<'_, PyAny>,
        count: isize,
    ) -> PyResult<(Py<PyAny>, usize)> {
        let py = text.py();
        let Ok(count) = usize::try_from(count) else {
            return Ok((text.clone().unbind(), 0));
        };
        let all = self.all(text, count, Window::WHOLE)?;
        let replaced = all.len();
        let mut pieces: Vec<Bound<'_, PyAny>> = Vec::with_capacity(replaced * 2 + 1);
        let mut from = 0;
        for spans in all {
            let Some(Some((start, end))) = spans.first().copied() else {
                continue;
            };
            pieces.extend(cut(text, Some((from, start)))?);
            let found = Py::new(py, self.made(text, spans)?)?;
            pieces.push(repl.call1((found,))?);
            from = end;
        }
        pieces.extend(cut(text, Some((from, text.len()?)))?);
        let empty = slice(text, 0, 0)?;
        let joined = empty.call_method1("join", (PyList::new(py, pieces)?,))?;
        Ok((joined.unbind(), replaced))
    }
}

/// What a replacement wrote.
enum Out {
    Same,
    Str(String),
    Bytes(Vec<u8>),
}

/// The piece, or `None` for a group that took no part.
fn or_none<'py>(py: Python<'py>, piece: Option<Bound<'py, PyAny>>) -> Bound<'py, PyAny> {
    piece.unwrap_or_else(|| py.None().into_bound(py))
}

/// One match: where it and its groups sit, and the text they sit in.
#[pyclass(frozen, module = "grippo")]
pub struct Match {
    text: Py<PyAny>,
    spans: Spans,
    names: Names,
}

#[pymethods]
impl Match {
    /// The text searched.
    #[getter]
    fn string(&self, py: Python<'_>) -> Py<PyAny> {
        self.text.clone_ref(py)
    }

    /// The text of each group named, group 0 where none is. One group gives its text, several a tuple.
    #[pyo3(signature = (*groups))]
    fn group<'py>(
        &self,
        py: Python<'py>,
        groups: &Bound<'py, PyTuple>,
    ) -> PyResult<Bound<'py, PyAny>> {
        match groups.len() {
            0 => self.piece(py, 0, None),
            1 => self.piece(py, self.index_of(&groups.get_item(0)?)?, None),
            _ => {
                let mut out = Vec::with_capacity(groups.len());
                for key in groups.iter() {
                    out.push(self.piece(py, self.index_of(&key)?, None)?);
                }
                Ok(PyTuple::new(py, out)?.into_any())
            }
        }
    }

    fn __getitem__<'py>(
        &self,
        py: Python<'py>,
        key: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.piece(py, self.index_of(key)?, None)
    }

    /// The text of each group after group 0, `default` for one that took no part.
    #[pyo3(signature = (default=None))]
    fn groups<'py>(
        &self,
        py: Python<'py>,
        default: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyTuple>> {
        let mut out = Vec::with_capacity(self.spans.len());
        for number in 1..self.spans.len() {
            out.push(self.piece(py, number, default)?);
        }
        PyTuple::new(py, out)
    }

    /// Each named group's text by its name.
    #[pyo3(signature = (default=None))]
    fn groupdict<'py>(
        &self,
        py: Python<'py>,
        default: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let out = PyDict::new(py);
        for (number, name) in self.names.iter().enumerate() {
            if let Some(name) = name {
                out.set_item(name, self.piece(py, number, default)?)?;
            }
        }
        Ok(out)
    }

    /// Where group `group` starts, -1 where it took no part.
    #[pyo3(signature = (group=None))]
    fn start(&self, group: Option<&Bound<'_, PyAny>>) -> PyResult<isize> {
        Ok(self
            .span_of(group)?
            .map_or(-1, |(start, _)| to_isize(start)))
    }

    /// Where group `group` ends, -1 where it took no part.
    #[pyo3(signature = (group=None))]
    fn end(&self, group: Option<&Bound<'_, PyAny>>) -> PyResult<isize> {
        Ok(self.span_of(group)?.map_or(-1, |(_, end)| to_isize(end)))
    }

    /// `(start, end)` of group `group`, `(-1, -1)` where it took no part.
    #[pyo3(signature = (group=None))]
    fn span(&self, group: Option<&Bound<'_, PyAny>>) -> PyResult<(isize, isize)> {
        Ok(self
            .span_of(group)?
            .map_or((-1, -1), |(start, end)| (to_isize(start), to_isize(end))))
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let (start, end) = self.spans[0].unwrap_or((0, 0));
        let matched = self.piece(py, 0, None)?.repr()?;
        Ok(format!(
            "<grippo.Match span=({start}, {end}), match={matched}>"
        ))
    }
}

impl Match {
    /// Group `number`'s number, from a number or a name.
    fn index_of(&self, key: &Bound<'_, PyAny>) -> PyResult<usize> {
        let missing = || PyIndexError::new_err("no such group");
        if let Ok(name) = key.cast::<PyString>() {
            let name = name.to_str()?;
            return self
                .names
                .iter()
                .position(|n| n.as_deref() == Some(name))
                .ok_or_else(missing);
        }
        let number: isize = key.extract()?;
        usize::try_from(number)
            .ok()
            .filter(|&n| n < self.spans.len())
            .ok_or_else(missing)
    }

    fn span_of(&self, group: Option<&Bound<'_, PyAny>>) -> PyResult<Option<(usize, usize)>> {
        let number = group.map_or(Ok(0), |key| self.index_of(key))?;
        Ok(self.spans[number])
    }

    /// Group `number`'s text, `default` or `None` where it took no part.
    fn piece<'py>(
        &self,
        py: Python<'py>,
        number: usize,
        default: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let text = self.text.bind(py);
        Ok(match cut(text, self.spans[number])? {
            Some(found) => found,
            None => default.map_or_else(|| py.None().into_bound(py), Clone::clone),
        })
    }
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<StrMatcher>() <= 16);
const _: () = assert!(std::mem::align_of::<Match>() <= 16);
