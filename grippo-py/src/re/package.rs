// Project:   grippo
// File:      grippo-py/src/re/package.rs
// Purpose:   The `Pattern` and `Match` of `grippo.regex`, with the answers of the `regex` package
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.regex`'s types, on the matcher and the reading of `grippo.re`'s.
//!
//! A call with an argument only `regex` has goes to its own pattern, compiled once, and
//! `grippo/regex.py` adds the names these types lack.

use grippo::strmatch::Hold;
use pyo3::sync::PyOnceLock;
use pyo3::types::{
    PyAnyMethods, PyBool, PyBytes, PyDict, PyDictMethods, PyInt, PyList, PyModule, PyModuleMethods,
    PyString, PyTuple, PyTupleMethods,
};
use pyo3::{Bound, IntoPyObject, Py, PyAny, PyClassInitializer, PyResult, Python};
use pyo3::{intern, pyclass, pyfunction, pymethods};
use smallvec::SmallVec;

use super::{Key, Library, Match, Pattern, Scanner, UNICODE, plain};
use crate::arguments::once;
use crate::errors::guarded;

/// `regex.ASCII` and `regex.VERSION0`.
const ASCII: u32 = 0x80;
const VERSION0: u32 = 0x2000;

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let pattern = m.py().get_type::<RegexPattern>();
    pattern.setattr("prefixmatch", pattern.getattr("match")?)?;
    m.add("_RegexPattern", pattern)?;
    m.add("_RegexMatch", m.py().get_type::<RegexMatch>())?;
    m.add_function(pyo3::wrap_pyfunction!(regex_own, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(regex_compile, m)?)
}

/// `regex`'s own pattern or match for one of these.
#[pyfunction]
#[pyo3(name = "_regex_own")]
fn regex_own<'py>(ours: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    if let Ok(pattern) = ours.cast::<RegexPattern>() {
        return Ok(pattern.as_super().get().on_re(ours.py())?.clone());
    }
    Ok(RegexMatch::theirs(ours.cast()?)?.clone())
}

#[pyfunction]
#[pyo3(name = "_regex_compile", signature = (pattern, flags))]
fn regex_compile<'py>(
    pattern: &Bound<'py, PyAny>,
    flags: &Bound<'py, PyAny>,
) -> PyResult<Option<Bound<'py, RegexPattern>>> {
    let taken = guarded(|| Ok(Pattern::take(pattern, flags, Library::Regex)))?;
    let made = |base| PyClassInitializer::from(base).add_subclass(RegexPattern);
    taken
        .map(|base| Bound::new(pattern.py(), made(base)))
        .transpose()
}

/// Whether `flags` hold the pattern to ASCII, and the flags `regex` gives it. `None` for any others.
pub(super) fn flags(flags: u32, bytes: bool) -> Option<(bool, u32)> {
    match flags & !VERSION0 {
        0 if bytes => Some((true, ASCII | VERSION0)),
        ASCII => Some((true, ASCII | VERSION0)),
        0 | UNICODE if !bytes => Some((false, UNICODE | VERSION0)),
        _ => None,
    }
}

/// `regex`'s `\w` up to U+053F, and every character from there on.
const WORD: &str = concat!(
    r"0-9A-Z_a-z\xAA\xB5\xBA\xC0-\xD6\xD8-\xF6\xF8-\u02C1\u02C6-\u02D1\u02E0-\u02E4\u02EC\u02EE",
    r"\u0300-\u0374\u0376\u0377\u037A-\u037D\u037F\u0386\u0388-\u038A\u038C\u038E-\u03A1",
    r"\u03A3-\u03F5\u03F7-\u0481\u0483-\u052F\u0531-\U0010FFFF",
);

/// Its `\s`, all of it.
const SPACE: &str = r"\t-\r \x85\xA0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000";

/// `pattern`, a [row](crate::re_gate::row) for a `str` with no `ASCII`, with the members of each
/// `\w`, `\d`, `\s` and `\S` written out, as Python's own tables have others. The boolean says
/// whether they are `regex`'s up to U+053F alone. `None` for a pattern with none of the four.
pub(super) fn spelled(pattern: &str) -> Option<(String, bool)> {
    let (mut out, mut found, mut partly, mut inside) = (String::new(), false, false, false);
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        inside = c == '[' || inside && c != ']';
        if c != '\\' {
            out.push(c);
            continue;
        }
        let name = chars.next()?;
        let members = match name {
            'w' => WORD,
            'd' => "0-9",
            's' | 'S' => SPACE,
            _ => {
                out.extend([c, name]);
                continue;
            }
        };
        found = true;
        partly |= matches!(name, 'w' | 'd');
        let open = match name {
            _ if inside => "",
            'S' => "[^",
            _ => "[",
        };
        out.extend([open, members, if inside { "" } else { "]" }]);
    }
    found.then_some((out, partly))
}

/// The pieces of the template `repl` as `regex` reads it.
pub(super) fn read_template<'py>(
    pattern: &Bound<'py, Pattern>,
    repl: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyList>> {
    static READ: PyOnceLock<Py<PyAny>> = PyOnceLock::new();
    let read = READ.import(pattern.py(), "grippo.regex", "_compile_replacement_helper")?;
    Ok(read.call1((pattern, repl))?.cast_into()?)
}

/// `found` as a match of `grippo.regex`.
pub(super) fn matched(py: Python<'_>, found: Match) -> PyResult<Bound<'_, Match>> {
    let theirs = PyOnceLock::new();
    let made = PyClassInitializer::from(found).add_subclass(RegexMatch { theirs });
    Ok(Bound::new(py, made)?.into_super())
}

type Arg<'a, 'py> = Option<&'a Bound<'py, PyAny>>;

/// The arguments only `regex` has, as a call gives them.
struct Rest<'a, 'py>(&'a Bound<'py, PyTuple>, Option<&'a Bound<'py, PyDict>>);

impl<'py> Rest<'_, 'py> {
    /// Whether each says what leaving it out does. The method takes `most`, a timeout last, and
    /// those from `switches` up to it are off at `False`.
    #[inline]
    fn unset(&self, switches: usize, most: usize) -> bool {
        let off = |(at, value): (usize, Bound<'_, PyAny>)| {
            let switch = at >= switches && at + 1 < most;
            value.is_none() || switch && value.is(&*PyBool::new(value.py(), false))
        };
        self.1.is_none() && self.0.len() <= most && self.0.iter().enumerate().all(off)
    }

    /// What `regex`'s own `method` gives for the call.
    #[cold]
    #[inline(never)]
    fn ask(
        &self,
        re: &Pattern,
        method: &Bound<'py, PyString>,
        first: &[Arg<'_, 'py>],
    ) -> PyResult<Bound<'py, PyAny>> {
        let py = method.py();
        let given = |arg: &Arg<'_, 'py>| arg.cloned().unwrap_or_else(|| py.None().into_bound(py));
        let args: Vec<_> = first.iter().map(given).chain(self.0.iter()).collect();
        let theirs = re.on_re(py)?.getattr(method)?;
        theirs.call(PyTuple::new(py, args)?, self.1)
    }
}

/// `pos` and `endpos`, `None` unless each is left out or an `int` that isn't below 0, which
/// `regex` counts from the end.
#[inline]
fn window(pos: Arg<'_, '_>, endpos: Arg<'_, '_>) -> Option<(isize, isize)> {
    let index = |at: Arg<'_, '_>, out| match at {
        None => Some(out),
        Some(at) => {
            let at = at.cast_exact::<PyInt>().ok()?.extract::<isize>().ok()?;
            (at >= 0).then_some(at)
        }
    };
    Some((index(pos, 0)?, index(endpos, isize::MAX)?))
}

/// A `count` or a `maxsplit`, `None` for one `regex` may reject.
fn count_of(count: &Key<'_>) -> Option<isize> {
    match count {
        Key::Whole => Some(0),
        Key::Named(count) => count.cast_exact::<PyInt>().ok()?.extract().ok(),
    }
}

/// `count` as an argument.
fn count_arg<'py>(py: Python<'py>, count: Key<'py>) -> Bound<'py, PyAny> {
    match count {
        Key::Whole => PyInt::new(py, 0).into_any(),
        Key::Named(count) => count,
    }
}

/// Compiled regex object
#[pyclass(extends = Pattern, frozen, name = "Pattern", module = "_regex")]
pub struct RegexPattern;

impl RegexPattern {
    #[allow(clippy::inline_always, reason = "as for `Pattern::one`")]
    #[inline(always)]
    fn held<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        (pos, endpos): (Arg<'_, 'py>, Arg<'_, 'py>),
        rest: &Rest<'_, 'py>,
        hold: Hold,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        if rest.unset(0, 3)
            && let Some((pos, endpos)) = window(pos, endpos)
        {
            return Pattern::one(slf.as_super(), string, pos, endpos, hold);
        }
        let method = match hold {
            Hold::Anywhere => intern!(slf.py(), "search"),
            Hold::Start => intern!(slf.py(), "match"),
            Hold::Whole => intern!(slf.py(), "fullmatch"),
        };
        let first = [Some(string), pos, endpos];
        rest.ask(slf.as_super().get(), method, &first).map(Some)
    }

    fn scan<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        (pos, endpos): (Arg<'_, 'py>, Arg<'_, 'py>),
        rest: &Rest<'_, 'py>,
        method: &Bound<'py, PyString>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (py, base) = (slf.py(), slf.as_super());
        let Some((from, end)) = window(pos, endpos).filter(|_| rest.unset(0, 4)) else {
            return rest.ask(base.get(), method, &[Some(string), pos, endpos]);
        };
        match Scanner::new(base, string, from, end, method)? {
            Ok(scanner) => Ok(Bound::new(py, RegexScanner { scanner })?.into_any()),
            Err(theirs) => Ok(theirs),
        }
    }

    fn replace<'py>(
        slf: &Bound<'py, Self>,
        repl: &Bound<'py, PyAny>,
        string: &Bound<'py, PyAny>,
        count: &Key<'py>,
        rest: &Rest<'_, 'py>,
    ) -> PyResult<Option<(Bound<'py, PyAny>, usize)>> {
        let base = slf.as_super();
        match count_of(count).filter(|_| rest.unset(2, 4)) {
            // `regex` is as quick to see that a text is too short for a match.
            Some(_) if Self::is_short(base.get(), repl, string) => Ok(Some((string.clone(), 0))),
            Some(count) => guarded(|| Pattern::replace(base, repl, string, count)).map(Some),
            None => Ok(None),
        }
    }

    /// Whether `string` is too short for a match, and `repl` a text with no escape to read.
    fn is_short(re: &Pattern, repl: &Bound<'_, PyAny>, string: &Bound<'_, PyAny>) -> bool {
        let exact = match re.bytes {
            true => string.is_exact_instance_of::<PyBytes>(),
            false => string.is_exact_instance_of::<PyString>(),
        };
        exact
            && string.len().is_ok_and(|len| len < re.shortest)
            && plain(repl, re.bytes).is_some_and(|repl| !repl.contains(&b'\\'))
    }
}

#[pymethods]
impl RegexPattern {
    #[pyo3(signature = (string, pos=None, endpos=None, *rest, **more))]
    fn search<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        pos: Arg<'_, 'py>,
        endpos: Arg<'_, 'py>,
        rest: &Bound<'py, PyTuple>,
        more: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        Self::held(
            slf,
            string,
            (pos, endpos),
            &Rest(rest, more),
            Hold::Anywhere,
        )
    }

    #[pyo3(name = "match", signature = (string, pos=None, endpos=None, *rest, **more))]
    fn match_start<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        pos: Arg<'_, 'py>,
        endpos: Arg<'_, 'py>,
        rest: &Bound<'py, PyTuple>,
        more: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        Self::held(slf, string, (pos, endpos), &Rest(rest, more), Hold::Start)
    }

    #[pyo3(signature = (string, pos=None, endpos=None, *rest, **more))]
    fn fullmatch<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        pos: Arg<'_, 'py>,
        endpos: Arg<'_, 'py>,
        rest: &Bound<'py, PyTuple>,
        more: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        Self::held(slf, string, (pos, endpos), &Rest(rest, more), Hold::Whole)
    }

    #[pyo3(signature = (string, pos=None, endpos=None, *rest, **more))]
    fn findall<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        pos: Arg<'_, 'py>,
        endpos: Arg<'_, 'py>,
        rest: &Bound<'py, PyTuple>,
        more: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (base, rest) = (slf.as_super(), Rest(rest, more));
        match window(pos, endpos).filter(|_| rest.unset(0, 3)) {
            Some((pos, endpos)) => Ok(Pattern::findall(base, string, pos, endpos)?.into_any()),
            None => {
                let first = [Some(string), pos, endpos];
                rest.ask(base.get(), intern!(slf.py(), "findall"), &first)
            }
        }
    }

    #[pyo3(signature = (string, pos=None, endpos=None, *rest, **more))]
    fn finditer<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        pos: Arg<'_, 'py>,
        endpos: Arg<'_, 'py>,
        rest: &Bound<'py, PyTuple>,
        more: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let method = intern!(slf.py(), "finditer");
        Self::scan(slf, string, (pos, endpos), &Rest(rest, more), method)
    }

    #[pyo3(signature = (string, pos=None, endpos=None, *rest, **more))]
    fn scanner<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        pos: Arg<'_, 'py>,
        endpos: Arg<'_, 'py>,
        rest: &Bound<'py, PyTuple>,
        more: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let method = intern!(slf.py(), "scanner");
        Self::scan(slf, string, (pos, endpos), &Rest(rest, more), method)
    }

    #[pyo3(signature = (string, maxsplit=Key::Whole, *rest, **more))]
    fn split<'py>(
        slf: &Bound<'py, Self>,
        string: &Bound<'py, PyAny>,
        maxsplit: Key<'py>,
        rest: &Bound<'py, PyTuple>,
        more: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (py, base, rest) = (slf.py(), slf.as_super(), Rest(rest, more));
        if let Some(most) = count_of(&maxsplit).filter(|_| rest.unset(0, 2)) {
            return Ok(Pattern::split(base, string, most)?.into_any());
        }
        let first = [Some(string), Some(&count_arg(py, maxsplit))];
        rest.ask(base.get(), intern!(py, "split"), &first)
    }

    #[pyo3(signature = (repl, string, count=Key::Whole, *rest, **more))]
    fn sub<'py>(
        slf: &Bound<'py, Self>,
        repl: &Bound<'py, PyAny>,
        string: &Bound<'py, PyAny>,
        count: Key<'py>,
        rest: &Bound<'py, PyTuple>,
        more: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (py, rest) = (slf.py(), Rest(rest, more));
        if let Some((text, _)) = Self::replace(slf, repl, string, &count, &rest)? {
            return Ok(text);
        }
        let first = [Some(repl), Some(string), Some(&count_arg(py, count))];
        rest.ask(slf.as_super().get(), intern!(py, "sub"), &first)
    }

    #[pyo3(signature = (repl, string, count=Key::Whole, *rest, **more))]
    fn subn<'py>(
        slf: &Bound<'py, Self>,
        repl: &Bound<'py, PyAny>,
        string: &Bound<'py, PyAny>,
        count: Key<'py>,
        rest: &Bound<'py, PyTuple>,
        more: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (py, rest) = (slf.py(), Rest(rest, more));
        if let Some((text, done)) = Self::replace(slf, repl, string, &count, &rest)? {
            let done = PyInt::new(py, done).into_any();
            return Ok(PyTuple::new(py, [text, done])?.into_any());
        }
        let first = [Some(repl), Some(string), Some(&count_arg(py, count))];
        rest.ask(slf.as_super().get(), intern!(py, "subn"), &first)
    }

    /// A dictionary mapping group names to group numbers.
    #[getter]
    fn groupindex<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyDict>> {
        slf.as_super().get().names.bind(slf.py()).copy()
    }

    fn __repr__<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyString>> {
        slf.as_super().get().on_re(slf.py())?.repr()
    }

    /// `regex`'s own, as the pattern of a match it made equals this one.
    fn __hash__(slf: &Bound<'_, Self>) -> PyResult<isize> {
        slf.as_super().get().on_re(slf.py())?.hash()
    }

    fn __eq__(slf: &Bound<'_, Self>, other: &Bound<'_, PyAny>) -> Py<PyAny> {
        let py = slf.py();
        let theirs = slf.as_super().get().on_re.get(py);
        if slf.is(other) || theirs.is_some_and(|theirs| theirs.is(other)) {
            return PyBool::new(py, true).to_owned().into_any().unbind();
        }
        py.NotImplemented()
    }
}

/// Match object
#[pyclass(extends = Match, frozen, mapping, name = "Match", module = "_regex")]
pub struct RegexMatch {
    /// The same match as `regex` makes it, kept as `detach_string` changes it.
    theirs: PyOnceLock<Py<PyAny>>,
}

impl RegexMatch {
    fn theirs<'a, 'py>(slf: &'a Bound<'py, Self>) -> PyResult<&'a Bound<'py, PyAny>> {
        let (py, base) = (slf.py(), slf.as_super().get());
        let find = || base.on_re(py).map(Bound::unbind);
        Ok(once(&slf.get().theirs, py, find)?.bind(py))
    }

    /// The number of the group `key` names, `None` for one that is left to `regex`.
    fn known(slf: &Bound<'_, Self>, key: &Bound<'_, PyAny>) -> Option<usize> {
        let base = slf.as_super().get();
        let group: usize = if key.is_exact_instance_of::<PyString>() {
            let names = base.re.get().names.bind(slf.py());
            names.get_item(key).ok()??.extract().ok()?
        } else {
            key.cast_exact::<PyInt>().ok()?.extract().ok()?
        };
        (group < base.at.len()).then_some(group)
    }

    /// The one group `keys` name, by default the whole match.
    fn one(slf: &Bound<'_, Self>, keys: &Bound<'_, PyTuple>) -> Option<usize> {
        match keys.len() {
            0 => Some(0),
            1 => Self::known(slf, &keys.get_item(0).ok()?),
            _ => None,
        }
    }

    /// What `of` gives for the place of the group in `keys`, or what `regex`'s `method` does.
    fn place<'py>(
        slf: &Bound<'py, Self>,
        keys: &Bound<'py, PyTuple>,
        method: &Bound<'py, PyString>,
        of: impl Fn((usize, usize)) -> PyResult<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        match Self::one(slf, keys) {
            Some(group) => of(slf.as_super().get().place(slf.py(), group)),
            None => Self::theirs(slf)?.call_method1(method, keys.clone()),
        }
    }
}

#[pymethods]
impl RegexMatch {
    #[pyo3(signature = (*groups))]
    fn group<'py>(
        slf: &Bound<'py, Self>,
        groups: &Bound<'py, PyTuple>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (py, base) = (slf.py(), slf.as_super().get());
        if let Some(group) = Self::one(slf, groups) {
            return base.text(py, group);
        }
        let known = groups.iter().map(|key| Self::known(slf, &key));
        match known.collect::<Option<SmallVec<[usize; 4]>>>() {
            Some(known) => {
                let texts = known.into_iter().map(|group| base.text(py, group));
                let texts = texts.collect::<PyResult<Vec<_>>>()?;
                Ok(PyTuple::new(py, texts)?.into_any())
            }
            None => Self::theirs(slf)?.call_method1(intern!(py, "group"), groups.clone()),
        }
    }

    #[pyo3(signature = (*groups))]
    fn start<'py>(
        slf: &Bound<'py, Self>,
        groups: &Bound<'py, PyTuple>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let py = slf.py();
        let of = |place: (usize, usize)| Ok(PyInt::new(py, place.0).into_any());
        Self::place(slf, groups, intern!(py, "start"), of)
    }

    #[pyo3(signature = (*groups))]
    fn end<'py>(
        slf: &Bound<'py, Self>,
        groups: &Bound<'py, PyTuple>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let py = slf.py();
        let of = |place: (usize, usize)| Ok(PyInt::new(py, place.1).into_any());
        Self::place(slf, groups, intern!(py, "end"), of)
    }

    #[pyo3(signature = (*groups))]
    fn span<'py>(
        slf: &Bound<'py, Self>,
        groups: &Bound<'py, PyTuple>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let py = slf.py();
        let of = |place: (usize, usize)| Ok(PyTuple::new(py, [place.0, place.1])?.into_any());
        Self::place(slf, groups, intern!(py, "span"), of)
    }

    fn __getitem__<'py>(
        slf: &Bound<'py, Self>,
        key: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        match Self::known(slf, key) {
            Some(group) => slf.as_super().get().text(slf.py(), group),
            None => Self::theirs(slf)?.get_item(key),
        }
    }

    fn __len__(slf: &Bound<'_, Self>) -> usize {
        slf.as_super().get().at.len()
    }

    /// The string that was searched, or None if it has been detached.
    #[getter]
    fn string<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
        let py = slf.py();
        match slf.get().theirs.get(py) {
            Some(theirs) => theirs.bind(py).getattr(intern!(py, "string")),
            None => Ok(slf.as_super().get().string.bind(py).clone()),
        }
    }

    /// The name of the last matched capturing group that has one.
    #[getter]
    fn lastgroup<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
        let (py, base) = (slf.py(), slf.as_super().get());
        match base.lastgroup() {
            None if !base.re.get().names.bind(py).is_empty() => {
                Self::theirs(slf)?.getattr(intern!(py, "lastgroup"))
            }
            name => Ok(name.into_pyobject(py)?.into_any()),
        }
    }

    fn __repr__<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyString>> {
        Self::theirs(slf)?.repr()
    }

    fn __copy__<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, Self>> {
        let (py, base, theirs) = (slf.py(), slf.as_super().get(), PyOnceLock::new());
        if let Some(kept) = slf.get().theirs.get(py) {
            let copied = kept.bind(py).call_method0(intern!(py, "__copy__"))?;
            theirs.get_or_init(py, || copied.unbind());
        }
        let found = Match {
            string: base.string.clone_ref(py),
            re: base.re.clone_ref(py),
            at: base.at.clone(),
            unit: base.unit,
            pos: base.pos,
            endpos: base.endpos,
        };
        Bound::new(
            py,
            PyClassInitializer::from(found).add_subclass(Self { theirs }),
        )
    }

    fn __deepcopy__<'py>(
        slf: &Bound<'py, Self>,
        _memo: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, Self>> {
        Self::__copy__(slf)
    }
}

/// What `finditer` and `scanner` give.
#[pyclass(frozen, name = "Scanner", module = "_regex")]
struct RegexScanner {
    scanner: Scanner,
}

#[pymethods]
impl RegexScanner {
    #[getter]
    fn pattern(&self, py: Python<'_>) -> Py<Pattern> {
        self.scanner.pattern.clone_ref(py)
    }

    #[pyo3(name = "match")]
    fn match_start<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, Match>>> {
        self.scanner.step(py, Hold::Start)
    }

    fn search<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, Match>>> {
        self.scanner.step(py, Hold::Anywhere)
    }

    const fn __iter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __next__<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, Match>>> {
        self.scanner.step(py, Hold::Anywhere)
    }
}
