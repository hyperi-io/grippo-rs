// Project:   grippo
// File:      grippo-py/src/re.rs
// Purpose:   The `Pattern` and `Match` of `grippo.re`, with the answers of Python's `re`
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `Pattern`, `Match` and the scanner `grippo.re` gives for a pattern
//! [`re_gate`](crate::re_gate) takes. Each names itself as `re`'s does, so a
//! `repr` or an error reads the same.
//!
//! No match of such a pattern is empty, and every group takes part in each.
//!
//! `re` reads any text that isn't a `str` or a `bytes` itself, a `str` with a lone
//! surrogate, and one of up to [`WIDE_CAP`] bytes with a character past U+07FF, such as a Chinese
//! one, where the pattern has a long count of `\w`, such as `\w{1,20}`. A match of one is `re`'s
//! own.

use std::borrow::Cow;
use std::convert::Infallible;
use std::sync::Mutex;

use grippo::strmatch::{Dialect, Hold, Match as Span, StrMatcher as RustMatcher};
use pyo3::call::PyCallArgs;
use pyo3::exceptions::{PyIndexError, PyOverflowError, PyValueError};
use pyo3::sync::PyOnceLock;
use pyo3::types::{
    PyAnyMethods, PyBool, PyBytes, PyBytesMethods, PyDict, PyDictMethods, PyInt, PyList,
    PyListMethods, PyMappingProxy, PyModule, PyModuleMethods, PySlice, PyString, PyStringMethods,
    PyTuple, PyTupleMethods,
};
use pyo3::{Borrowed, Bound, FromPyObject, Py, PyAny, PyResult, Python};
use pyo3::{intern, pyclass, pyfunction, pymethods};
use smallvec::{SmallVec, smallvec};

use crate::arguments::once;
use crate::errors::guarded;
use crate::gil::{DETACH_MIN, detached_over};
use crate::indices::{Indices, byte_of, chars_of, len_of};
use crate::re_gate;
use crate::strmatch::{limit_error, to_isize};
use crate::text_from_bytes;

mod package;

/// `re.UNICODE` and `re.ASCII`.
const UNICODE: u32 = 32;
const ASCII: u32 = 256;

/// The library whose answers a pattern gives, which reads what grippo leaves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Library {
    /// Python's `re`.
    Re,
    /// The `regex` package.
    Regex,
}

/// The texts a pattern leaves to its library.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Left {
    None,
    /// A short one with a character past U+07FF. The first would build an engine, which costs more
    /// than thousands of searches on it save.
    Wide,
    /// A `str` past ASCII with a character from U+0540 on, where [`package::spelled`] stops, or
    /// too long to look for one.
    PastShared,
}

/// Add the types and `_re_compile` to the module, which names a `Match` already.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let (pattern, scanner) = (py.get_type::<Pattern>(), py.get_type::<Scanner>());
    if py.version_info() >= (3, 15) {
        for kind in [&pattern, &scanner] {
            kind.setattr("prefixmatch", kind.getattr("match")?)?;
        }
    }
    m.add("_RePattern", pattern)?;
    m.add("_ReMatch", py.get_type::<Match>())?;
    m.add_function(pyo3::wrap_pyfunction!(re_compile, m)?)?;
    package::register(m)
}

/// `pattern` compiled: grippo's `Pattern` where it takes the pattern, else `re`'s.
/// `re` is called from here, so its warnings count the frames they expect.
#[pyfunction]
#[pyo3(name = "_re_compile", signature = (pattern, flags))]
fn re_compile<'py>(
    pattern: &Bound<'py, PyAny>,
    flags: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    if let Some(taken) = guarded(|| Ok(Pattern::take(pattern, flags, Library::Re)))? {
        return Ok(Bound::new(pattern.py(), taken)?.into_any());
    }
    compile_on_re(pattern, flags)
}

fn compile_on_re<'py>(
    pattern: &Bound<'py, PyAny>,
    flags: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    static COMPILE: PyOnceLock<Py<PyAny>> = PyOnceLock::new();
    let compile = COMPILE.import(pattern.py(), "re._compiler", "compile")?;
    compile.call1((pattern, flags))
}

fn compile_on_regex<'py>(
    pattern: &Bound<'py, PyAny>,
    flags: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    static COMPILE: PyOnceLock<Py<PyAny>> = PyOnceLock::new();
    let compile = COMPILE.import(pattern.py(), "regex", "compile")?;
    compile.call1((pattern, flags))
}

/// Room for a match's spans, group 0 first.
type Spans = SmallVec<[Option<Span>; 4]>;

/// The start and end of a match and of each group, in as few bytes as a `Match` copies.
type Places = SmallVec<[(usize, usize); 3]>;

/// `spans` as they are kept.
#[inline]
fn kept(spans: &[Option<Span>]) -> Places {
    let ends = |span: &Option<Span>| span.map_or((0, 0), |m| (m.start, m.end));
    if let [whole] = spans {
        return Places::from_buf_and_len([ends(whole), (0, 0), (0, 0)], 1);
    }
    if spans.len() > 3 {
        return spans.iter().map(ends).collect();
    }
    let mut few = [(0, 0); 3];
    for (place, span) in few.iter_mut().zip(spans) {
        *place = ends(span);
    }
    Places::from_buf_and_len(few, spans.len())
}

/// `text[start:end]` from offsets into its bytes, the text itself where that is all of it.
#[inline]
fn piece<'py>(
    string: &Bound<'py, PyAny>,
    text: &[u8],
    span: (usize, usize),
    bytes: bool,
) -> PyResult<Bound<'py, PyAny>> {
    if span.1 - span.0 == text.len() {
        return Ok(string.clone());
    }
    made(string.py(), &text[span.0..span.1], bytes)
}

/// `text` as a `bytes`, or as the `str` it is the UTF-8 of.
fn made<'py>(py: Python<'py>, text: &[u8], bytes: bool) -> PyResult<Bound<'py, PyAny>> {
    if bytes {
        return Ok(PyBytes::new(py, text).into_any());
    }
    Ok(text_from_bytes(py, text)?.into_any())
}

/// `pos` and `endpos` held to a text, and the bytes they name.
#[derive(Clone, Copy)]
struct Window {
    pos: usize,
    endpos: usize,
    from: usize,
    end: usize,
    /// The index of the character at `from`, `None` where an index is a byte offset.
    index: Option<usize>,
}

impl Window {
    /// The window of `string`, whose bytes are `text`.
    fn new(string: &Bound<'_, PyAny>, text: &[u8], pos: isize, endpos: isize) -> PyResult<Self> {
        let str = string.cast::<PyString>().ok();
        let len = str.map_or(Ok(text.len()), |str| len_of(str, text))?;
        let byte = |at| str.map_or(at, |str| byte_of(str, text, len, at));
        let (pos, endpos) = (within(pos, len), within(endpos, len));
        Ok(Self {
            pos,
            endpos,
            from: byte(pos),
            end: byte(endpos),
            index: (len != text.len()).then_some(pos),
        })
    }
}

/// `index` held to a text of `len`, as `re` reads a `pos`.
fn within(index: isize, len: usize) -> usize {
    usize::try_from(index).unwrap_or(0).min(len)
}

/// Turn `spans` of `bytes` into the text's own indices, `index` being that of the byte `from`, or
/// `None` where an index is a byte offset.
#[inline]
fn place(bytes: &[u8], from: usize, index: Option<usize>, spans: &mut [Option<Span>]) {
    let Some(index) = index else { return };
    let limit = spans[0].map_or(from, |m| m.end);
    let mut cursor = Indices::between(bytes, (from, index), limit);
    for m in spans.iter_mut().flatten() {
        (m.start, m.end) = (cursor.of(m.start), cursor.of(m.end));
    }
}

/// A part of the text `sub` writes for a match.
enum Part<'a> {
    Text(Cow<'a, [u8]>),
    Group(usize),
}

/// What `sub` writes for a match.
enum Filter<'a, 'py> {
    Parts(SmallVec<[Part<'a>; 1]>),
    Call(&'a Bound<'py, PyAny>),
}

impl<'a, 'py> Filter<'a, 'py> {
    /// `repl` read for `pattern`, `None` for one that is left to `re`.
    #[inline]
    fn new(pattern: &Bound<'py, Pattern>, repl: &'a Bound<'py, PyAny>) -> Option<Self> {
        let bytes = pattern.get().bytes;
        let Some(text) = plain(repl, bytes) else {
            return repl.is_callable().then_some(Self::Call(repl));
        };
        if !text.contains(&b'\\') {
            return Some(Self::Parts(smallvec![Part::Text(text.into())]));
        }
        let groups = pattern.get().groups;
        let own = |part: Bound<'_, PyAny>| match part.cast_exact::<PyInt>() {
            Ok(group) => {
                let group = group.extract().ok().filter(|&group| group <= groups);
                group.map(Part::Group)
            }
            Err(_) => plain(&part, bytes).map(|text| Part::Text(text.to_vec().into())),
        };
        let parts = read_template(pattern, repl).ok()?;
        Some(Self::Parts(parts.iter().map(own).collect::<Option<_>>()?))
    }
}

/// Add `parts` to `out` with the groups of `text` that `place` finds.
#[inline]
fn fill(
    parts: &[Part<'_>],
    text: &[u8],
    place: impl Fn(usize) -> Option<(usize, usize)>,
    out: &mut Vec<u8>,
) {
    for part in parts {
        match part {
            Part::Text(part) => out.extend_from_slice(part),
            Part::Group(group) => {
                if let Some((start, end)) = place(*group) {
                    out.extend_from_slice(&text[start..end]);
                }
            }
        }
    }
}

/// The bytes of a `str`, or of a `bytes`, itself. `None` for a lone surrogate or any other text.
#[inline]
fn plain<'a>(text: &'a Bound<'_, PyAny>, bytes: bool) -> Option<&'a [u8]> {
    if bytes {
        return Some(text.cast_exact::<PyBytes>().ok()?.as_bytes());
    }
    let text = text.cast_exact::<PyString>().ok()?.to_str().ok()?;
    Some(text.as_bytes())
}

/// The most bytes [`is_wide`] looks at, so a caller that steps through one long text a match at a
/// time doesn't read all of it at each step.
const WIDE_CAP: usize = 1024;

/// Whether `left` holds `text`, the UTF-8 of `string`. U+07FF is the last character of two bytes,
/// and U+053F the last whose first byte is 0xD4.
///
/// A `str` that is all ASCII keeps its text inside the object, after 40 bytes or 48, so where
/// `text` starts is enough for one. Any other's UTF-8 is a copy, and its object is longer than 56.
#[inline]
fn is_wide(string: &Bound<'_, PyAny>, text: &[u8], left: Left) -> bool {
    #[inline(never)]
    fn highest(text: &[u8]) -> u8 {
        text.iter().fold(0, |most, &byte| byte.max(most))
    }
    let inside = text.as_ptr().addr().wrapping_sub(string.as_ptr().addr()) < 56;
    !inside
        && match left {
            Left::None => false,
            Left::Wide => text.len() <= WIDE_CAP && highest(text) > 0xDF,
            Left::PastShared => text.len() > DETACH_MIN || highest(text) > 0xD4,
        }
}

/// Whether `text` is a `str` with no character past ASCII, which it knows without a look.
fn is_ascii(text: &Bound<'_, PyAny>) -> bool {
    let ascii = text.call_method0(intern!(text.py(), "isascii"));
    ascii.is_ok_and(|ascii| ascii.is_truthy().unwrap_or(false))
}

/// The fewest bytes past ASCII that cost less to copy from the `str` they are in than to read again.
const FAR: usize = 128;

/// The indices of `string` for the bytes of `text`, its UTF-8. `None` where they are the same, and
/// for `re`, as a copy by index takes more instructions.
#[inline]
fn indices<'t>(
    library: Library,
    string: &Bound<'_, PyAny>,
    text: &'t [u8],
) -> PyResult<Option<Indices<'t>>> {
    let same = library == Library::Re || text.len() < FAR || string.len()? == text.len();
    Ok((!same).then(|| Indices::between(text, (0, 0), text.len())))
}

/// `text[start:end]` from its own indices, which reads no more of it.
fn slice<'py>(text: &Bound<'py, PyAny>, start: usize, end: usize) -> PyResult<Bound<'py, PyAny>> {
    text.get_item(PySlice::new(text.py(), to_isize(start), to_isize(end), 1))
}

/// Whether the running Python reads `\w` and `\d` by the Unicode version of grippo's tables, 16.
/// `\s` has been the same since Unicode 6.3.
fn unicode_is_ours(py: Python<'_>) -> bool {
    let version = py.version_info();
    (version.major, version.minor) == (3, 14)
}

/// The pieces of the template `repl` as `re` reads it, texts and group numbers, once for each.
fn read_template<'py>(
    pattern: &Bound<'py, Pattern>,
    repl: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyList>> {
    static READ: PyOnceLock<Py<PyAny>> = PyOnceLock::new();
    if pattern.get().library == Library::Regex {
        return package::read_template(pattern, repl);
    }
    let py = pattern.py();
    let templates = pattern.get().templates.bind(py);
    if let Some(parts) = templates.get_item(repl)? {
        return Ok(parts.cast_into()?);
    }
    let read = READ.import(py, "grippo.re", "_read_template")?;
    Ok(read.call1((pattern, repl, templates))?.cast_into()?)
}

/// Compiled regular expression object.
#[pyclass(frozen, subclass, weakref, generic, module = "re")]
pub struct Pattern {
    matcher: RustMatcher,
    library: Library,
    /// The pattern string from which the RE object was compiled.
    #[pyo3(get)]
    pattern: Py<PyAny>,
    /// The pattern is a `bytes`, and so is what it searches.
    bytes: bool,
    /// The regex matching flags.
    #[pyo3(get)]
    flags: u32,
    /// The number of capturing groups in the pattern.
    #[pyo3(get)]
    groups: usize,
    /// The group that closes last, 0 for none.
    last: usize,
    left: Left,
    /// Each named group's number.
    names: Py<PyDict>,
    /// The fewest bytes a match has, and the most, `usize::MAX` where it isn't a list of texts.
    shortest: usize,
    longest: usize,
    /// The pieces of each template read for it, which `purge` in `re.py` clears.
    templates: Py<PyDict>,
    /// What [`Self::on_re`] gives.
    on_re: PyOnceLock<Py<PyAny>>,
}

impl Pattern {
    /// `pattern` on grippo, or `None` for one that `library` compiles.
    fn take(
        pattern: &Bound<'_, PyAny>,
        flags: &Bound<'_, PyAny>,
        library: Library,
    ) -> Option<Self> {
        let (py, bytes) = (pattern.py(), pattern.is_exact_instance_of::<PyBytes>());
        let flags: u32 = flags.extract().ok()?;
        let text = std::str::from_utf8(plain(pattern, bytes)?).ok()?;
        if !text.is_ascii() {
            return None;
        }
        let (ascii, flags) = match (library, flags) {
            (Library::Regex, _) => package::flags(flags, bytes)?,
            (Library::Re, ASCII) => (true, ASCII),
            (Library::Re, 0) if bytes => (true, 0),
            (Library::Re, 0 | UNICODE) if !bytes => (false, UNICODE),
            (Library::Re, _) => return None,
        };
        let (matcher, shortest, longest, last, left) = if let Some(texts) = re_gate::texts(text) {
            let ends = texts.iter().map(String::len);
            let spelled = |text: &String| {
                let bytes = text.bytes();
                bytes.fold(String::new(), |all, byte| all + &format!(r"\x{byte:02X}"))
            };
            let any = texts.iter().map(spelled).collect::<Vec<_>>();
            let matcher = RustMatcher::new(&any.join("|")).ok()?;
            (matcher, ends.clone().min()?, ends.max()?, 0, Left::None)
        } else {
            let spelled = match library {
                Library::Regex if !ascii => package::spelled(text),
                _ => None,
            };
            // `$` and the ASCII classes are the same in both libraries.
            let held = ascii || library == Library::Regex && spelled.is_none();
            let known = ascii || library == Library::Regex || unicode_is_ours(py);
            let (shortest, last, dear) = re_gate::row(text, known, held, !bytes)?;
            let (text, left) = match &spelled {
                Some((text, true)) => (text.as_str(), Left::PastShared),
                Some((text, false)) => (text.as_str(), Left::None),
                None if dear => (text, Left::Wide),
                None => (text, Left::None),
            };
            let matcher = Self::chained(text, bytes, held)?;
            (matcher, shortest, usize::MAX, last, left)
        };
        let names = PyDict::new(py);
        for (at, name) in matcher.group_names().enumerate() {
            if let Some(name) = name {
                names.set_item(name, at).ok()?;
            }
        }
        Some(Self {
            groups: matcher.group_len() - 1,
            last,
            left,
            matcher,
            library,
            pattern: pattern.clone().unbind(),
            bytes,
            flags,
            names: names.unbind(),
            shortest,
            longest,
            templates: PyDict::new(py).unbind(),
            on_re: PyOnceLock::new(),
        })
    }

    /// A matcher of `text`, a [row](re_gate::row), where one walk along it finds a match.
    fn chained(text: &str, bytes: bool, ascii: bool) -> Option<RustMatcher> {
        let builder = RustMatcher::builder();
        let matcher = if bytes {
            builder.build(&format!("(?-u){text}"))
        } else {
            let flag = if ascii { "(?a)" } else { "" };
            let python = builder.dialect(Dialect::Python);
            python.build(&format!("{flag}{text}"))
        };
        // The tier of a chain is that of the engine it may fall back to.
        matcher.ok().filter(|m| m.reason().starts_with("byte:"))
    }

    /// The pattern on its library, compiled by the first call that needs it.
    fn on_re<'py>(&self, py: Python<'py>) -> PyResult<&Bound<'py, PyAny>> {
        let compile = || {
            let flags = PyInt::new(py, self.flags);
            let pattern = self.pattern.bind(py);
            let made = match self.library {
                Library::Re => compile_on_re(pattern, &flags),
                Library::Regex => compile_on_regex(pattern, &flags),
            };
            made.map(Bound::unbind)
        };
        // With no lock held, as a signal handler may use the pattern while `re` compiles.
        Ok(once(&self.on_re, py, compile)?.bind(py))
    }

    /// The bytes of `string` to search, or `None` for one that is left to `re`.
    #[allow(
        clippy::inline_always,
        reason = "a call took `findall` 24 instructions more"
    )]
    #[inline(always)]
    fn text_of<'a>(&self, string: &'a Bound<'_, PyAny>) -> Option<&'a [u8]> {
        let text = plain(string, self.bytes)?;
        (self.left == Left::None || !is_wide(string, text, self.left)).then_some(text)
    }

    /// What `re`'s `method` gives, for what [`Self::text_of`] has no bytes of.
    #[cold]
    #[inline(never)]
    fn by_re<'py>(
        &self,
        py: Python<'py>,
        method: &Bound<'py, PyString>,
        args: impl PyCallArgs<'py>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.on_re(py)?.call_method1(method, args)
    }

    /// [`Self::by_re`] on `string` from `pos` to `endpos`.
    #[cold]
    #[inline(never)]
    fn by_re_within<'py>(
        &self,
        method: &Bound<'py, PyString>,
        string: &Bound<'py, PyAny>,
        pos: isize,
        endpos: isize,
    ) -> PyResult<Bound<'py, PyAny>> {
        let py = method.py();
        match endpos {
            // `regex` reads an index into a C `long`, which is 32 bits on Windows.
            isize::MAX => self.by_re(py, method, (string, pos)),
            _ => self.by_re(py, method, (string, pos, endpos)),
        }
    }

    /// Room for the spans of a match.
    #[inline]
    fn room(&self) -> Spans {
        match self.groups + 1 {
            few @ ..=4 => Spans::from_buf_and_len([None; 4], few),
            many => smallvec![None; many],
        }
    }

    /// Write the first match of `bytes` that `hold` allows from `from` to `spans`, and say
    /// whether there is one.
    #[allow(clippy::inline_always, reason = "as for `one`")]
    #[inline(always)]
    fn find(
        &self,
        bytes: &[u8],
        from: usize,
        hold: Hold,
        spans: &mut [Option<Span>],
    ) -> PyResult<bool> {
        if from + self.shortest > bytes.len() {
            return Ok(false);
        }
        // One text of a list at most matches at a place, so only its end is left to check.
        let start = match hold {
            Hold::Whole if self.longest < usize::MAX => Hold::Start,
            _ => hold,
        };
        let found = guarded(|| {
            let found = self.matcher.try_spans_at(bytes, from, start, spans);
            found.map_err(limit_error)
        })?;
        let ends = |m: Span| hold != Hold::Whole || m.end == bytes.len();
        Ok(found && spans[0].is_some_and(ends))
    }

    /// Call `f` on each match of `bytes` from `from`, `limit` of them at most where it isn't 0.
    fn each(
        &self,
        bytes: &[u8],
        mut from: usize,
        limit: isize,
        mut f: impl FnMut(Span, &Spans),
    ) -> PyResult<()> {
        // A limit below 0 stops `re` before the first.
        let mut left = match limit {
            0 => usize::MAX,
            _ => usize::try_from(limit).unwrap_or(0),
        };
        let mut spans = self.room();
        while left > 0
            && self.find(bytes, from, Hold::Anywhere, &mut spans)?
            && let Some(m) = spans[0]
        {
            from = m.end;
            left -= 1;
            f(m, &spans);
        }
        Ok(())
    }

    /// What `findall` gives for a match: its text, its one group or a tuple of them.
    #[allow(clippy::inline_always, reason = "as for `text_of`")]
    #[inline(always)]
    fn found<'py>(
        &self,
        py: Python<'py>,
        spans: &Spans,
        piece: impl Fn(&Span) -> PyResult<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let mut pieces = spans
            .iter()
            .flatten()
            .skip(usize::from(self.groups > 0))
            .map(piece);
        if self.groups < 2
            && let Some(piece) = pieces.next()
        {
            return piece;
        }
        let pieces = pieces.collect::<PyResult<SmallVec<[_; 4]>>>()?;
        Ok(PyTuple::new(py, pieces)?.into_any())
    }

    /// The match of `string` that `hold` allows within `pos` and `endpos`.
    #[allow(
        clippy::inline_always,
        reason = "each caller has one `hold`, and the choices left out show on a short text"
    )]
    #[inline(always)]
    fn one<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        pos: isize,
        endpos: isize,
        hold: Hold,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        let this = slf.get();
        let (all, held) = ((pos, endpos) == (0, isize::MAX), hold != Hold::Anywhere);
        let short = |len| len < DETACH_MIN;
        // A search reads the length on a match alone, as the read shows on a short text.
        let known = held || !all;
        let len = known.then(|| string.len().unwrap_or(usize::MAX));
        let len = len.unwrap_or(0);
        // The common call, kept apart as each layer it goes through shows on a short text. For
        // that it doesn't go by `text_of` either.
        if (short(len) || this.bytes || is_ascii(string))
            && let Some(bytes) = plain(string, this.bytes)
            && !(this.left != Left::None && is_wide(string, bytes, this.left))
            && (held || short(bytes.len()))
            && (all || len == bytes.len())
        {
            let (from, end) = if all {
                (0, bytes.len())
            } else {
                (within(pos, bytes.len()), within(endpos, bytes.len()))
            };
            let (mut whole, mut groups);
            // Most patterns have no groups, and making room for them shows here.
            let at: &mut [_] = if this.groups == 0 {
                whole = [None];
                &mut whole
            } else {
                groups = this.room();
                &mut groups
            };
            if !this.find(&bytes[..end], from, hold, at)? {
                return Ok(None);
            }
            let len = if known { len } else { string.len()? };
            let end = if all { len } else { end };
            let unit = match len == bytes.len() {
                true => Unit::Index,
                false => Unit::Byte,
            };
            let found = Match::new(slf, string, at, unit, from, end)?;
            return Ok(Some(found.into_any()));
        }
        Self::any_text(slf, string, pos, endpos, hold)
    }

    /// [`Self::one`] on any text, out of line as it costs the common call 9 instructions.
    #[inline(never)]
    fn any_text<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        pos: isize,
        endpos: isize,
        hold: Hold,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        let this = slf.get();
        if hold != Hold::Anywhere
            && !this.bytes
            && this.longest < DETACH_MIN
            && string.is_exact_instance_of::<PyString>()
        {
            let len = string.len()?;
            let (from, end) = (within(pos, len), within(endpos, len));
            // The one place a match can be, as reading all of a long text for it shows.
            let near = slice(string, from, end.min(from + this.longest + 1))?;
            if let Some(near) = plain(&near, false) {
                let mut at = this.room();
                if !this.find(near, 0, hold, &mut at)? {
                    return Ok(None);
                }
                // Each text is ASCII, so a byte is an index.
                for m in at.iter_mut().flatten() {
                    (m.start, m.end) = (m.start + from, m.end + from);
                }
                let found = Match::new(slf, string, &at, Unit::Char, from, end)?;
                return Ok(Some(found.into_any()));
            }
        }
        let Some(text) = this.text_of(string) else {
            let py = slf.py();
            let method = match hold {
                Hold::Anywhere => intern!(py, "search"),
                Hold::Start => intern!(py, "match"),
                Hold::Whole => intern!(py, "fullmatch"),
            };
            return this.by_re_within(method, string, pos, endpos).map(Some);
        };
        let mut window = Window::new(string, text, pos, endpos)?;
        // A held search ends with its match, so it never repays the release.
        let long = match hold {
            Hold::Anywhere => window.end.saturating_sub(window.from),
            _ => 0,
        };
        let found = Self::step(slf, string, text, &mut window, hold, long)?;
        Ok(found.map(|(_, found)| found.into_any()))
    }

    /// The match `hold` allows from `window.from` and the byte it starts at, with
    /// `window` moved to its end. `text` is the bytes of `string`. The GIL is let
    /// go of for `long` bytes, which a caller reading a match a step passes as 0:
    /// taking it back for each match crawls beside a busy thread.
    fn step<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        text: &[u8],
        window: &mut Window,
        hold: Hold,
        long: usize,
    ) -> PyResult<Option<(usize, Bound<'py, Match>)>> {
        let (this, from) = (slf.get(), window.from);
        let bytes = &text[..window.end];
        let mut at = this.room();
        if !detached_over(slf.py(), long, || this.find(bytes, from, hold, &mut at))? {
            return Ok(None);
        }
        let start = at[0].map_or(from, |m| m.start);
        window.from = at[0].map_or(from, |m| m.end);
        place(bytes, from, window.index, &mut at);
        let unit = window.index.map_or(Unit::Index, |_| Unit::Char);
        window.index = window.index.and(at[0]).map(|m| m.end);
        let found = Match::new(slf, string, &at, unit, window.pos, window.endpos)?;
        Ok(Some((start, found)))
    }

    /// `sub`'s text, and how many matches it replaced.
    fn replace<'py>(
        slf: &Bound<'py, Self>,
        repl: &Bound<'py, PyAny>,
        string: &Bound<'py, PyAny>,
        count: isize,
    ) -> PyResult<(Bound<'py, PyAny>, usize)> {
        let (py, this) = (slf.py(), slf.get());
        let (Some(text), Some(filter)) = (this.text_of(string), Filter::new(slf, repl)) else {
            let theirs = this.by_re(py, intern!(py, "subn"), (repl, string, count))?;
            return theirs.extract();
        };
        let parts = match filter {
            Filter::Call(call) => return Self::replace_each(slf, call, string, text, count),
            Filter::Parts(parts) => parts,
        };
        let written = || this.written(text, &parts, count);
        let Some((out, done, first)) = detached_over(py, text.len(), written)? else {
            return Ok((string.clone(), 0));
        };
        if done == 1
            && let Some(mut index) = indices(this.library, string, text)?
        {
            let (start, end) = (index.of(first.start), index.of(first.end));
            let filled = &out[first.start..out.len() - (text.len() - first.end)];
            let head = slice(string, 0, start)?.add(made(py, filled, false)?)?;
            return Ok((head.add(slice(string, end, string.len()?)?)?, 1));
        }
        Ok((made(py, &out, this.bytes)?, done))
    }

    /// `text` with `parts` for each match, how many there were and the first. `None` for none.
    fn written(
        &self,
        text: &[u8],
        parts: &[Part<'_>],
        count: isize,
    ) -> PyResult<Option<(Vec<u8>, usize, Span)>> {
        let (mut out, mut from, mut done, mut first) = (Vec::new(), 0, 0, None);
        self.each(text, 0, count, |m, spans| {
            if done == 0 {
                out.reserve(text.len());
                first = Some(m);
            }
            out.extend_from_slice(&text[from..m.start]);
            let place = |group: usize| spans.get(group)?.map(|m| (m.start, m.end));
            fill(parts, text, place, &mut out);
            from = m.end;
            done += 1;
        })?;
        let Some(first) = first else {
            return Ok(None);
        };
        out.extend_from_slice(&text[from..]);
        Ok(Some((out, done, first)))
    }

    /// [`Self::replace`] with what `call` gives for each match.
    fn replace_each<'py>(
        slf: &Bound<'py, Self>,
        call: &Bound<'py, PyAny>,
        string: &Bound<'py, PyAny>,
        text: &[u8],
        count: isize,
    ) -> PyResult<(Bound<'py, PyAny>, usize)> {
        let (py, bytes) = (slf.py(), slf.get().bytes);
        let mut window = Window::new(string, text, 0, isize::MAX)?;
        let (pieces, mut done) = (PyList::empty(py), 0);
        while count == 0 || done < count {
            let from = window.from;
            let next = Self::step(slf, string, text, &mut window, Hold::Anywhere, 0)?;
            let Some((start, found)) = next else { break };
            if start > from {
                pieces.append(piece(string, text, (from, start), bytes)?)?;
            }
            let item = call.call1((found,))?;
            if !item.is_none() {
                pieces.append(item)?;
            }
            done += 1;
        }
        if window.from < text.len() {
            pieces.append(piece(string, text, (window.from, text.len()), bytes)?)?;
        }
        let empty = made(py, b"", bytes)?;
        let joined = empty.call_method1("join", (pieces,))?;
        Ok((joined, usize::try_from(done).unwrap_or(0)))
    }
}

#[pymethods]
impl Pattern {
    /// Scan through string looking for a match, and return a corresponding match object instance.
    ///
    /// Return None if no position in the string matches.
    #[pyo3(signature = (string, pos=0, endpos=isize::MAX))]
    fn search<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        pos: isize,
        endpos: isize,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        Self::one(slf, string, pos, endpos, Hold::Anywhere)
    }

    /// Matches zero or more characters at the beginning of the string.
    #[pyo3(name = "match", signature = (string, pos=0, endpos=isize::MAX))]
    fn match_start<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        pos: isize,
        endpos: isize,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        Self::one(slf, string, pos, endpos, Hold::Start)
    }

    /// Matches against all of the string.
    #[pyo3(signature = (string, pos=0, endpos=isize::MAX))]
    fn fullmatch<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        pos: isize,
        endpos: isize,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        Self::one(slf, string, pos, endpos, Hold::Whole)
    }

    /// Return a list of all non-overlapping matches of pattern in string.
    #[pyo3(signature = (string, pos=0, endpos=isize::MAX))]
    #[allow(clippy::inline_always, reason = "as for `text_of`")]
    #[inline(always)]
    fn findall<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        pos: isize,
        endpos: isize,
    ) -> PyResult<Bound<'py, PyList>> {
        let (py, this) = (slf.py(), slf.get());
        let Some(text) = this.text_of(string) else {
            let all = this.by_re_within(intern!(py, "findall"), string, pos, endpos)?;
            return Ok(all.cast_into()?);
        };
        if (pos, endpos) == (0, isize::MAX) && text.len() < DETACH_MIN {
            let all = PyList::empty(py);
            if text.len() < this.shortest {
                return Ok(all);
            }
            let part = |m: &Span| piece(string, text, (m.start, m.end), this.bytes);
            let (mut from, mut spans) = (0, this.room());
            while this.find(text, from, Hold::Anywhere, &mut spans)? {
                all.append(this.found(py, &spans, part)?)?;
                from = spans[0].map_or(text.len(), |m| m.end);
            }
            return Ok(all);
        }
        guarded(|| {
            let window = Window::new(string, text, pos, endpos)?;
            let bytes = &text[..window.end];
            let long = bytes.len().saturating_sub(window.from);
            let mut all = Vec::new();
            detached_over(py, long, || {
                this.each(bytes, window.from, 0, |_, spans| all.push(spans.clone()))
            })?;
            let part = |m: &Span| piece(string, text, (m.start, m.end), this.bytes);
            let pieces = PyList::empty(py);
            for spans in &all {
                pieces.append(this.found(py, spans, part)?)?;
            }
            Ok(pieces)
        })
    }

    /// Return an iterator over all non-overlapping matches for the RE pattern in string.
    ///
    /// For each match, the iterator returns a match object.
    #[pyo3(signature = (string, pos=0, endpos=isize::MAX))]
    fn finditer<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        pos: isize,
        endpos: isize,
    ) -> PyResult<Bound<'py, PyAny>> {
        let py = slf.py();
        match Scanner::new(slf, string, pos, endpos, intern!(py, "finditer"))? {
            Ok(scanner) => Ok(Bound::new(py, Matches { scanner })?.into_any()),
            Err(theirs) => Ok(theirs),
        }
    }

    #[pyo3(signature = (string, pos=0, endpos=isize::MAX))]
    fn scanner<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        pos: isize,
        endpos: isize,
    ) -> PyResult<Bound<'py, PyAny>> {
        let py = slf.py();
        match Scanner::new(slf, string, pos, endpos, intern!(py, "scanner"))? {
            Ok(scanner) => Ok(Bound::new(py, scanner)?.into_any()),
            Err(theirs) => Ok(theirs),
        }
    }

    /// Split string by the occurrences of pattern.
    #[pyo3(signature = (string, maxsplit=0))]
    fn split<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        maxsplit: isize,
    ) -> PyResult<Bound<'py, PyList>> {
        let (py, this) = (slf.py(), slf.get());
        let Some(text) = this.text_of(string) else {
            let all = this.by_re(py, intern!(py, "split"), (string, maxsplit))?;
            return Ok(all.cast_into()?);
        };
        guarded(|| {
            let mut all = Vec::new();
            detached_over(py, text.len(), || {
                this.each(text, 0, maxsplit, |m, spans| all.push((m, spans.clone())))
            })?;
            let mut index = indices(this.library, string, text)?;
            let mut part = |start, end| match &mut index {
                Some(index) if end - start >= FAR => slice(string, index.of(start), index.of(end)),
                _ => piece(string, text, (start, end), this.bytes),
            };
            let out = PyList::empty(py);
            let mut from = 0;
            for (m, spans) in all {
                out.append(part(from, m.start)?)?;
                for m in spans[1..].iter().flatten() {
                    out.append(part(m.start, m.end)?)?;
                }
                from = m.end;
            }
            out.append(part(from, text.len())?)?;
            Ok(out)
        })
    }

    /// Return the string obtained by replacing the leftmost non-overlapping occurrences of pattern in string by the replacement repl.
    #[pyo3(signature = (repl, string, count=0))]
    fn sub<'py>(
        slf: &Bound<'py, Self>,
        repl: &Bound<'py, PyAny>,
        string: &Bound<'py, PyAny>,
        count: isize,
    ) -> PyResult<Bound<'py, PyAny>> {
        guarded(|| Ok(Self::replace(slf, repl, string, count)?.0))
    }

    /// Return the tuple (new_string, number_of_subs_made) found by replacing the leftmost non-overlapping occurrences of pattern with the replacement repl.
    #[pyo3(signature = (repl, string, count=0))]
    fn subn<'py>(
        slf: &Bound<'py, Self>,
        repl: &Bound<'py, PyAny>,
        string: &Bound<'py, PyAny>,
        count: isize,
    ) -> PyResult<(Bound<'py, PyAny>, usize)> {
        guarded(|| Self::replace(slf, repl, string, count))
    }

    /// A dictionary mapping group names to group numbers.
    #[getter]
    fn groupindex<'py>(&self, py: Python<'py>) -> Bound<'py, PyAny> {
        let names = self.names.bind(py);
        // With no names `re` gives a plain `dict`.
        if names.is_empty() {
            return PyDict::new(py).into_any();
        }
        PyMappingProxy::new(py, names.as_mapping()).into_any()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let ascii = self.flags == ASCII;
        let (pattern, flags) = (
            self.pattern.bind(py).repr()?,
            if ascii { ", re.ASCII" } else { "" },
        );
        Ok(format!("re.compile({:.200}{flags})", pattern.to_cow()?))
    }

    /// `re`'s own, as a pattern here equals the one `re` compiles.
    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        self.on_re(py)?.hash()
    }

    fn __eq__<'py>(&self, other: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        let py = other.py();
        let Ok(same) = other.cast::<Self>().map(Bound::get) else {
            return self.on_re(py)?.call_method1("__eq__", (other,));
        };
        let same = (self.bytes, self.flags) == (same.bytes, same.flags)
            && self.pattern.bind(py).eq(&same.pattern)?;
        Ok(PyBool::new(py, same).to_owned().into_any())
    }

    const fn __copy__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __deepcopy__(slf: Py<Self>, _memo: &Bound<'_, PyAny>) -> Py<Self> {
        slf
    }
}

/// What the places in a [`Match`] count.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unit {
    /// Bytes, each an index of the text as well.
    Index,
    /// The bytes of a short `str` with others, as few callers ask for an index.
    Byte,
    /// The characters of a `str` that isn't all ASCII.
    Char,
}

/// The group a call names, by default the whole match.
enum Key<'py> {
    Whole,
    Named(Bound<'py, PyAny>),
}

impl<'py> FromPyObject<'_, 'py> for Key<'py> {
    type Error = Infallible;

    fn extract(key: Borrowed<'_, 'py, PyAny>) -> Result<Self, Infallible> {
        Ok(Self::Named(key.to_owned()))
    }
}

/// The result of re.match() and re.search().
///
/// Match objects always have a boolean value of True.
#[pyclass(frozen, subclass, mapping, generic, module = "re")]
pub struct Match {
    /// The string passed to match() or search().
    #[pyo3(get)]
    string: Py<PyAny>,
    /// The regular expression object.
    #[pyo3(get)]
    re: Py<Pattern>,
    /// Where the match and each group is.
    at: Places,
    unit: Unit,
    /// The index into the string at which the RE engine started looking for a match.
    #[pyo3(get)]
    pos: usize,
    /// The index into the string beyond which the RE engine will not go.
    #[pyo3(get)]
    endpos: usize,
}

impl Match {
    /// The match of `string` whose groups are at `at`.
    #[inline]
    fn new<'py>(
        re: &Bound<'py, Pattern>,
        string: &Bound<'py, PyAny>,
        at: &[Option<Span>],
        unit: Unit,
        pos: usize,
        endpos: usize,
    ) -> PyResult<Bound<'py, Self>> {
        let found = Self {
            string: string.clone().unbind(),
            re: re.clone().unbind(),
            at: kept(at),
            unit,
            pos,
            endpos,
        };
        if re.get().library == Library::Regex {
            return package::matched(re.py(), found);
        }
        Bound::new(re.py(), found)
    }

    /// The number of the group `key` names.
    fn number(&self, key: &Bound<'_, PyAny>) -> PyResult<usize> {
        let py = key.py();
        let named = || {
            let number = self.re.get().names.bind(py).get_item(key)?;
            number.map(|n| n.extract()).transpose()
        };
        let number = match key.cast_exact::<PyString>() {
            Ok(_) => named()?,
            Err(_) => match key.extract::<isize>() {
                Ok(n) => usize::try_from(n).ok(),
                Err(_) if !key.get_type().hasattr(intern!(py, "__index__"))? => named()?,
                Err(e) if !e.is_instance_of::<PyOverflowError>(py) => return Err(e),
                // Too large, or the key's own error, which `re` raises again below.
                Err(_) => None,
            },
        };
        if let Some(number) = number.filter(|&n| n < self.at.len()) {
            return Ok(number);
        }
        // `re` raises its own error for any other key.
        self.on_re(py)?.call_method1("start", (key,))?;
        Err(PyIndexError::new_err("no such group"))
    }

    /// Where a group is.
    fn place(&self, py: Python<'_>, group: usize) -> (usize, usize) {
        let (start, end) = self.at[group];
        if self.unit == Unit::Byte
            && let Some(text) = plain(self.string.bind(py), false)
        {
            let first = chars_of(&text[..start]);
            return (first, first + chars_of(&text[start..end]));
        }
        (start, end)
    }

    /// The text of a group.
    fn text<'py>(&self, py: Python<'py>, group: usize) -> PyResult<Bound<'py, PyAny>> {
        let ((start, end), string) = (self.at[group], self.string.bind(py));
        if self.unit == Unit::Char {
            return slice(string, start, end);
        }
        let bytes = self.re.get().bytes;
        let text = plain(string, bytes).unwrap_or_default();
        piece(string, text, (start, end), bytes)
    }

    /// The same match as `re` makes it, for what few callers ask of one.
    fn on_re<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let (start, end) = self.place(py, 0);
        // `match` may stop before the end that `fullmatch` found.
        let method = if end == self.endpos {
            intern!(py, "fullmatch")
        } else {
            intern!(py, "match")
        };
        let re = self.re.get();
        re.by_re(py, method, (&self.string, start, self.endpos))
    }
}

#[pymethods]
#[allow(
    unused_variables,
    reason = "every group takes part, so a default is never given"
)]
impl Match {
    /// Return subgroup(s) of the match by indices or names.
    ///
    /// For 0 returns the entire match.
    #[pyo3(signature = (*groups))]
    fn group<'py>(
        &self,
        py: Python<'py>,
        groups: &Bound<'py, PyTuple>,
    ) -> PyResult<Bound<'py, PyAny>> {
        match groups.len() {
            0 => self.text(py, 0),
            1 => self.__getitem__(py, &groups.get_item(0)?),
            _ => {
                let pieces = groups.iter().map(|key| self.__getitem__(py, &key));
                let pieces = pieces.collect::<PyResult<Vec<_>>>()?;
                Ok(PyTuple::new(py, pieces)?.into_any())
            }
        }
    }

    fn __getitem__<'py>(
        &self,
        py: Python<'py>,
        key: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.text(py, self.number(key)?)
    }

    /// Return a tuple containing all the subgroups of the match, from 1.
    #[pyo3(signature = (default=None))]
    fn groups<'py>(
        &self,
        py: Python<'py>,
        default: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyTuple>> {
        let groups = (1..self.at.len()).map(|group| self.text(py, group));
        PyTuple::new(py, groups.collect::<PyResult<SmallVec<[_; 4]>>>()?)
    }

    /// Return a dictionary containing all the named subgroups of the match, keyed by the subgroup name.
    #[pyo3(signature = (default=None))]
    fn groupdict<'py>(
        &self,
        py: Python<'py>,
        default: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let named = PyDict::new(py);
        for (name, group) in self.re.get().names.bind(py) {
            named.set_item(name, self.text(py, group.extract()?)?)?;
        }
        Ok(named)
    }

    /// Return index of the start of the substring matched by group.
    #[pyo3(signature = (group=Key::Whole, /), text_signature = "($self, group=0, /)")]
    fn start(&self, py: Python<'_>, group: Key<'_>) -> PyResult<usize> {
        Ok(self.span(py, group)?.0)
    }

    /// Return index of the end of the substring matched by group.
    #[pyo3(signature = (group=Key::Whole, /), text_signature = "($self, group=0, /)")]
    fn end(&self, py: Python<'_>, group: Key<'_>) -> PyResult<usize> {
        Ok(self.span(py, group)?.1)
    }

    /// For match object m, return the 2-tuple (m.start(group), m.end(group)).
    #[pyo3(signature = (group=Key::Whole, /), text_signature = "($self, group=0, /)")]
    fn span(&self, py: Python<'_>, group: Key<'_>) -> PyResult<(usize, usize)> {
        let group = match group {
            Key::Whole => 0,
            Key::Named(key) => self.number(&key)?,
        };
        Ok(self.place(py, group))
    }

    /// Return the string obtained by doing backslash substitution on the string template, as done by the sub() method.
    fn expand<'py>(
        &self,
        py: Python<'py>,
        template: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let re = self.re.bind(py);
        if self.unit != Unit::Char
            && let Some(Filter::Parts(parts)) = Filter::new(re, template)
        {
            let bytes = re.get().bytes;
            let text = plain(self.string.bind(py), bytes).unwrap_or_default();
            let mut out = Vec::new();
            fill(&parts, text, |group| self.at.get(group).copied(), &mut out);
            return made(py, &out, bytes);
        }
        self.on_re(py)?.call_method1("expand", (template,))
    }

    #[getter]
    fn regs<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        PyTuple::new(py, (0..self.at.len()).map(|group| self.place(py, group)))
    }

    /// The integer index of the last matched capturing group.
    #[getter]
    fn lastindex(&self) -> Option<usize> {
        Some(self.re.get().last).filter(|&last| last > 0)
    }

    /// The name of the last matched capturing group.
    #[getter]
    fn lastgroup(&self) -> Option<String> {
        let re = self.re.get();
        let name = re.matcher.group_names().nth(re.last).flatten();
        name.map(str::to_owned)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let ((start, end), matched) = (self.place(py, 0), self.text(py, 0)?.repr()?);
        let matched = matched.to_cow()?;
        Ok(format!(
            "<re.Match object; span=({start}, {end}), match={matched:.50}>"
        ))
    }

    const fn __copy__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __deepcopy__(slf: Py<Self>, _memo: &Bound<'_, PyAny>) -> Py<Self> {
        slf
    }
}

/// What `Pattern.scanner` gives, which `finditer` steps.
#[pyclass(frozen, name = "SRE_Scanner", module = "_sre")]
struct Scanner {
    #[pyo3(get)]
    pattern: Py<Pattern>,
    string: Py<PyAny>,
    /// Where the next search starts, `None` once one found nothing.
    next: Mutex<Option<Window>>,
}

impl Scanner {
    /// A scanner of `string`, or what `re`'s `method` gives for one that
    /// [`Pattern::text_of`] has no bytes of.
    fn new<'py>(
        pattern: &Bound<'py, Pattern>,
        string: &Bound<'py, PyAny>,
        pos: isize,
        endpos: isize,
        method: &Bound<'py, PyString>,
    ) -> PyResult<Result<Self, Bound<'py, PyAny>>> {
        let re = pattern.get();
        let Some(text) = re.text_of(string) else {
            return re.by_re_within(method, string, pos, endpos).map(Err);
        };
        Ok(Ok(Self {
            pattern: pattern.clone().unbind(),
            string: string.clone().unbind(),
            next: Mutex::new(Some(Window::new(string, text, pos, endpos)?)),
        }))
    }

    fn step<'py>(&self, py: Python<'py>, hold: Hold) -> PyResult<Option<Bound<'py, Match>>> {
        guarded(|| {
            let Ok(mut next) = self.next.try_lock() else {
                return Err(PyValueError::new_err(
                    "regular expression scanner already executing",
                ));
            };
            let Some(window) = next.as_mut() else {
                return Ok(None);
            };
            let (pattern, string) = (self.pattern.bind(py), self.string.bind(py));
            let text = plain(string, pattern.get().bytes).unwrap_or_default();
            let found = Pattern::step(pattern, string, text, window, hold, 0)?;
            if found.is_none() {
                *next = None;
            }
            Ok(found.map(|(_, found)| found))
        })
    }
}

#[pymethods]
impl Scanner {
    #[pyo3(name = "match")]
    fn match_start<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, Match>>> {
        self.step(py, Hold::Start)
    }

    fn search<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, Match>>> {
        self.step(py, Hold::Anywhere)
    }
}

/// What `finditer` gives, under the name of the iterator `re` makes of a scanner's `search`.
#[pyclass(frozen, name = "callable_iterator", module = "builtins")]
struct Matches {
    scanner: Scanner,
}

#[pymethods]
impl Matches {
    const fn __iter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __next__<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, Match>>> {
        self.scanner.step(py, Hold::Anywhere)
    }
}
