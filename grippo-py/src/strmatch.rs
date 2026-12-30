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
use std::sync::Arc;

use grippo::__private::Brief;
use grippo::strmatch::{
    BacktrackLimitError as RustLimit, BuildError, Captures, Dialect, Hold, Match as Span,
    OnBelowMin, ReplaceSyntax, StrMatcher as RustMatcher, StrMatcherBuilder, Tier,
};
use pyo3::exceptions::{PyIndexError, PyTypeError, PyValueError};
use pyo3::pyclass::{PyTraverseError, PyVisit};
use pyo3::types::{
    PyAnyMethods, PyBytes, PyBytesMethods, PyDict, PyDictMethods, PyList, PyModule,
    PyModuleMethods, PySlice, PyString, PyStringMethods, PyTuple, PyTupleMethods,
};
use pyo3::{Bound, Py, PyAny, PyErr, PyResult, Python, intern, pyclass, pymethods};
use smallvec::{SmallVec, smallvec};

use crate::arguments::{DIALECTS, as_kind, named, word_for};
use crate::errors::{BacktrackLimitError, classed, guarded, value_error};
use crate::fields::{hand_over, resolve};
use crate::gil::detached_over;
use crate::indices::{Indices, byte_of, chars, len_of};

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

    /// Whether `start` and `end` cut the text into whole characters.
    pub fn whole_chars(&self, start: usize, end: usize) -> bool {
        match self {
            Hay::Str(s) => s.is_char_boundary(start) && s.is_char_boundary(end),
            Hay::Bytes(_) => true,
        }
    }
}

/// Runs `f` on `text`, a `str` or `bytes`, with the GIL released when the text is long.
pub fn with_hay<T: Send>(
    text: &Bound<'_, PyAny>,
    f: impl FnOnce(Hay<'_>) -> T + Send,
) -> PyResult<T> {
    with_place(text, |_, _| Ok(()), |hay, ()| f(hay))
}

/// [`with_hay`], where `f` also takes what `place` makes of the text and its bytes, the text
/// `None` for `bytes`, while the GIL is held.
pub fn with_place<P: Send, T: Send>(
    text: &Bound<'_, PyAny>,
    place: impl FnOnce(Option<&Bound<'_, PyString>>, &[u8]) -> PyResult<P>,
    f: impl FnOnce(Hay<'_>, P) -> T + Send,
) -> PyResult<T> {
    let py = text.py();
    if let Ok(s) = text.cast::<PyString>() {
        let raw = hand_over(s)?;
        let (valid, bytes) = (raw.valid(), raw.bytes());
        let place = place(Some(s), bytes)?;
        return detached_over(py, bytes.len(), move || {
            resolve(valid, bytes).map(|hay| f(Hay::Str(hay), place))
        });
    }
    if let Ok(b) = text.cast::<PyBytes>() {
        let bytes = b.as_bytes();
        let place = place(None, bytes)?;
        return Ok(detached_over(py, bytes.len(), move || {
            f(Hay::Bytes(bytes), place)
        }));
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

fn whole(m: Span) -> Spans {
    smallvec![Some((m.start, m.end))]
}

/// The first match's spans in byte offsets.
fn first(m: &RustMatcher, hay: &Hay<'_>) -> Result<Option<Spans>, RustLimit> {
    let groups = m.group_len();
    match hay {
        Hay::Str(s) if groups == 1 => Ok(m.try_find_str(s)?.map(whole)),
        // `captures_str` reads the limit as no match.
        Hay::Str(_) if m.tier() == Tier::Backtracking => first_at(m, hay, 0),
        Hay::Str(s) => Ok(m.captures_str(s).map(|c| spans_of(&c))),
        Hay::Bytes(b) if groups == 1 => Ok(m.try_find(b)?.map(whole)),
        Hay::Bytes(b) => Ok(m.try_captures(b)?.map(|c| spans_of(&c))),
    }
}

/// The spans of the first `limit` matches in byte offsets, all of them for 0.
fn each(m: &RustMatcher, hay: &Hay<'_>, limit: usize) -> Result<Vec<Spans>, RustLimit> {
    let cap = if limit == 0 { usize::MAX } else { limit };
    if m.group_len() > 1 {
        return match hay {
            // `captures_iter` searches as it's read, and gives no limit error.
            Hay::Bytes(b) if m.tier() != Tier::Backtracking => {
                Ok(m.captures_iter(b).take(cap).map(|c| spans_of(&c)).collect())
            }
            _ => each_at(m, hay, 0, limit),
        };
    }
    Ok(match hay {
        Hay::Str(s) => m.try_find_iter_str(s)?.take(cap).map(whole).collect(),
        Hay::Bytes(b) => m.try_find_iter(b)?.take(cap).map(whole).collect(),
    })
}

/// `all` in the haystack's own indices, characters for a `str` and bytes for `bytes`, counted
/// from `known`, the byte and the index of a character no match starts before.
fn in_text_indices(hay: &Hay<'_>, known: (usize, usize), all: &mut [Spans]) {
    let (Hay::Str(s), false) = (hay, all.is_empty()) else {
        return;
    };
    let mut last = known.0;
    for spans in &*all {
        for (_, end) in spans.iter().flatten() {
            last = last.max(*end);
        }
    }
    let mut index = Indices::between(s.as_bytes(), known, last);
    for spans in all {
        for (start, end) in spans.iter_mut().flatten() {
            *start = index.of(*start);
            *end = index.of(*end);
        }
    }
}

/// `pos` and `endpos` as `re` reads them: the search starts at `pos` and sees the text as
/// `endpos` long.
struct Window {
    /// The byte `pos` names, and its index.
    start: (usize, usize),
    end: usize,
    /// Whether an index into the text is a byte offset.
    bytes: bool,
}

impl Window {
    /// The window over `bytes`, the UTF-8 of `text` where it is a `str`. `None` when `pos` is
    /// past `endpos`, as `re` clamps both to the text and then finds nothing.
    fn new(
        text: Option<&Bound<'_, PyString>>,
        bytes: &[u8],
        pos: isize,
        endpos: Option<isize>,
    ) -> PyResult<Option<Self>> {
        let len = text.map_or(Ok(bytes.len()), |s| len_of(s, bytes))?;
        let clamp = |at: isize| usize::try_from(at).unwrap_or(0).min(len);
        let (pos, endpos) = (clamp(pos), endpos.map_or(len, clamp));
        if pos > endpos {
            return Ok(None);
        }
        let byte = |at| text.map_or(at, |s| byte_of(s, bytes, len, at));
        Ok(Some(Self {
            start: (byte(pos), pos),
            end: byte(endpos),
            bytes: len == bytes.len(),
        }))
    }
}

/// What `search` finds in `text` from `pos`, as if it ended at `endpos`, with `spans` of it in
/// the text's own indices. `search` takes the byte to start at, `None` for a read of it all.
fn within<T: Default + Send>(
    text: &Bound<'_, PyAny>,
    pos: isize,
    endpos: Option<isize>,
    search: impl FnOnce(&Hay<'_>, Option<usize>) -> Result<T, RustLimit> + Send,
    spans: impl FnOnce(&mut T) -> &mut [Spans] + Send,
) -> PyResult<T> {
    let found = if pos <= 0 && endpos.is_none() {
        with_hay(text, |hay| {
            let mut found = search(&hay, None)?;
            in_text_indices(&hay, (0, 0), spans(&mut found));
            Ok(found)
        })?
    } else {
        let window = |text: Option<&Bound<'_, PyString>>, bytes: &[u8]| {
            Window::new(text, bytes, pos, endpos)
        };
        with_place(text, window, |hay, window| {
            let Some(Window { start, end, bytes }) = window else {
                return Ok(T::default());
            };
            let hay = match &hay {
                Hay::Str(s) => Hay::Str(Cow::Borrowed(&s[..end])),
                Hay::Bytes(b) => Hay::Bytes(&b[..end]),
            };
            let mut found = search(&hay, Some(start.0))?;
            if !bytes {
                in_text_indices(&hay, start, spans(&mut found));
            }
            Ok(found)
        })?
    };
    found.map_err(limit_error)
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

pub fn limit_error(limit: RustLimit) -> PyErr {
    classed(
        BacktrackLimitError::new_err("the backtracking search passed its step limit"),
        &limit,
    )
}

/// `text[start:end]`.
fn slice<'py>(text: &Bound<'py, PyAny>, start: usize, end: usize) -> PyResult<Bound<'py, PyAny>> {
    let py = text.py();
    let part = |len: usize| start > 0 || end < len;
    // An ASCII text's index is a byte offset, so its bytes are cut with no `slice` built.
    if let Ok(s) = text.cast_exact::<PyString>()
        && let Ok(utf8) = s.to_str()
        && utf8.len() == s.len()?
        && part(utf8.len())
        && let Some(piece) = utf8.get(start..end)
    {
        return Ok(PyString::new(py, piece).into_any());
    }
    if let Ok(b) = text.cast_exact::<PyBytes>()
        && part(b.as_bytes().len())
        && let Some(piece) = b.as_bytes().get(start..end)
    {
        return Ok(PyBytes::new(py, piece).into_any());
    }
    text.get_item(PySlice::new(py, to_isize(start), to_isize(end), 1))
}

/// The length of `text` in its own indices, where a subclass may give another.
fn end_of(text: &Bound<'_, PyAny>) -> PyResult<usize> {
    if let Some(bytes) = as_kind::<PyBytes>(text) {
        return Ok(bytes.as_bytes().len());
    }
    chars(text.cast()?)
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
pub const fn to_isize(n: usize) -> isize {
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
        let dialect = named(&DIALECTS, "dialect", dialect)?;
        let policy = named(
            &[
                ("allow", OnBelowMin::Allow),
                ("warn", OnBelowMin::Warn),
                ("reject", OnBelowMin::Reject),
            ],
            "on_below_min",
            on_below_min,
        )?;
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
                .ok_or_else(|| PyValueError::new_err(format!("no tier named {:?}", Brief(name))))?;
            builder = builder.min_tier(*tier);
        }
        Ok(Self { builder, dialect })
    }

    pub const fn builder(&self) -> &StrMatcherBuilder {
        &self.builder
    }
}

pub fn build_error(e: &BuildError) -> PyErr {
    value_error(e)
}

/// A regex pattern, built once.
#[pyclass(frozen, module = "grippo")]
pub struct StrMatcher {
    inner: RustMatcher,
    options: Options,
    names: Names,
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
            })
        })
    }

    /// `True` when the pattern matches anywhere in `text`.
    fn is_match(&self, text: &Bound<'_, PyAny>) -> PyResult<bool> {
        guarded(|| {
            with_hay(text, |hay| match hay {
                Hay::Str(s) => self.inner.try_is_match_str(&s),
                Hay::Bytes(b) => self.inner.try_is_match(b),
            })?
            .map_err(limit_error)
        })
    }

    /// The first match in `text` from index `pos`, as if the text ended at `endpos`, or `None`.
    #[pyo3(signature = (text, pos=0, endpos=None))]
    fn search(
        &self,
        text: &Bound<'_, PyAny>,
        pos: isize,
        endpos: Option<isize>,
    ) -> PyResult<Option<Match>> {
        guarded(|| self.one(text, pos, endpos))
    }

    /// The match that starts at the start of `text`, or `None`.
    #[pyo3(name = "match")]
    fn match_start(&self, text: &Bound<'_, PyAny>) -> PyResult<Option<Match>> {
        guarded(|| self.held(text, Hold::Start))
    }

    /// The match that spans all of `text`, or `None`.
    fn fullmatch(&self, text: &Bound<'_, PyAny>) -> PyResult<Option<Match>> {
        guarded(|| self.held(text, Hold::Whole))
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
            let all = self.all(text, 0, pos, endpos)?;
            let found = all.into_iter().map(|spans| self.made(text, spans));
            PyList::new(py, found)?.try_iter()
        })
    }

    /// The text of each match, or of its group where the pattern has one, as `re.findall`.
    fn findall<'py>(&self, text: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyList>> {
        guarded(|| {
            let py = text.py();
            let mut out = Vec::new();
            for spans in self.all(text, 0, 0, None)? {
                let groups = if spans.len() == 1 {
                    &spans[..]
                } else {
                    &spans[1..]
                };
                let mut pieces = groups
                    .iter()
                    .map(|span| {
                        let (start, end) = span.unwrap_or((0, 0));
                        slice(text, start, end)
                    })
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
            for spans in self.all(text, maxsplit, 0, None)? {
                let Some(Some((start, end))) = spans.first().copied() else {
                    continue;
                };
                out.push(cut(text, Some((from, start)))?);
                for group in spans.iter().skip(1) {
                    out.push(cut(text, *group)?);
                }
                from = end;
            }
            out.push(cut(text, Some((from, end_of(text)?)))?);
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
        word_for(&DIALECTS, &self.options.dialect)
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
    /// The match of `text` that `hold` allows from its start.
    fn held(&self, text: &Bound<'_, PyAny>, hold: Hold) -> PyResult<Option<Match>> {
        let search = |hay: &Hay<'_>, _: Option<usize>| {
            let mut groups: SmallVec<[Option<Span>; 4]> = smallvec![None; self.inner.group_len()];
            let mut found = self.inner.try_spans_at(hay.bytes(), 0, hold, &mut groups)?;
            // A pattern read as bytes can end inside a character, which no `str` index names.
            if let (Hay::Str(s), Some(Some(m))) = (hay, groups.first()) {
                found &= s.is_char_boundary(m.end);
            }
            Ok(found.then(|| groups.iter().map(|g| g.map(|g| (g.start, g.end))).collect()))
        };
        let found = within(text, 0, None, search, Option::as_mut_slice)?;
        Ok(found.map(|spans| self.made(text, spans)))
    }

    /// The first match in `text` from `pos`, as if it ended at `endpos`.
    fn one(
        &self,
        text: &Bound<'_, PyAny>,
        pos: isize,
        endpos: Option<isize>,
    ) -> PyResult<Option<Match>> {
        let search = |hay: &Hay<'_>, start: Option<usize>| match start {
            Some(start) => first_at(&self.inner, hay, start),
            None => first(&self.inner, hay),
        };
        let found = within(text, pos, endpos, search, Option::as_mut_slice)?;
        Ok(found.map(|spans| self.made(text, spans)))
    }

    /// The spans of the first `limit` matches in `text` from `pos`, as if it ended at
    /// `endpos`, in its own indices.
    fn all(
        &self,
        text: &Bound<'_, PyAny>,
        limit: usize,
        pos: isize,
        endpos: Option<isize>,
    ) -> PyResult<Vec<Spans>> {
        let search = |hay: &Hay<'_>, start: Option<usize>| match start {
            Some(start) => each_at(&self.inner, hay, start, limit),
            None => each(&self.inner, hay, limit),
        };
        within(text, pos, endpos, search, Vec::as_mut_slice)
    }

    fn made(&self, text: &Bound<'_, PyAny>, spans: Spans) -> Match {
        Match {
            text: text.clone().unbind(),
            spans,
            names: Arc::clone(&self.names),
        }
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
        if !is_str && !text.is_instance_of::<PyBytes>() {
            return Err(PyTypeError::new_err("text is str or bytes"));
        }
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
        let python = if is_str {
            ReplaceSyntax::Python
        } else {
            ReplaceSyntax::PythonBytes
        };
        let syntax = named(
            &[
                ("literal", ReplaceSyntax::Literal),
                ("rust", ReplaceSyntax::Rust),
                ("java", ReplaceSyntax::Java),
                ("javascript", ReplaceSyntax::JavaScript),
                ("python", python),
                ("sed", ReplaceSyntax::Sed),
            ],
            "syntax",
            syntax,
        )?;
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
        let all = self.all(text, count, 0, None)?;
        let replaced = all.len();
        let mut pieces: Vec<Bound<'_, PyAny>> = Vec::with_capacity(replaced * 2 + 1);
        let mut from = 0;
        for spans in all {
            let Some(Some((start, end))) = spans.first().copied() else {
                continue;
            };
            pieces.extend(cut(text, Some((from, start)))?);
            let found = Py::new(py, self.made(text, spans))?;
            pieces.push(repl.call1((found,))?);
            from = end;
        }
        pieces.extend(cut(text, Some((from, end_of(text)?)))?);
        let empty = slice(text, 0, 0)?;
        let joined = empty.call_method1(intern!(py, "join"), (PyList::new(py, pieces)?,))?;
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
    /// Shows the garbage collector a `str` subclass that keeps a match of itself.
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        visit.call(&self.text)
    }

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
        if let Some(name) = as_kind::<PyString>(key) {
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
