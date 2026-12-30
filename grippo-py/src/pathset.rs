// Project:   grippo
// File:      grippo-py/src/pathset.rs
// Purpose:   Many field paths parsed once and read from a JSON record in one pass, or from a Mapping
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `PathSet`: the paths of a record parsed once, each read as `read_path`
//! reads one, from raw JSON in one pass or from a parsed `Mapping`.

use std::collections::{BTreeSet, HashMap};

use grippo::__private::Brief;
use grippo::json::{MAX_DEPTH, Paths, Slot, Wanted, depth_within, read_keys};
use grippo::path::{Path, PathStep, push_key};
use memchr::{memchr, memmem};
use pyo3::exceptions::{PyIndexError, PyValueError};
use pyo3::types::{PyAnyMethods, PyModule, PyModuleMethods, PyString, PyTuple};
use pyo3::{Bound, IntoPyObject, PyAny, PyResult, Python, pyclass, pymethods};

use crate::arguments::{as_kind, each};
use crate::errors::guarded;
use crate::expr::json_bytes;
use crate::fields::readable;
use crate::gil::detached_over;
use crate::mapping::{Step as Look, found_leaf, mapping_root, walk};
use crate::paths::{Fault, Read, into_found, quoted, read_raw};
use crate::records::{Path as PyPath, path_of};

/// Add `PathSet` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PathSet>()
}

/// A set of field paths, parsed once.
#[pyclass(frozen, module = "grippo")]
struct PathSet {
    paths: Paths,
    steps: Vec<Vec<Step>>,
    /// `steps` as a `Mapping` is looked up by them.
    looks: Vec<Vec<Look>>,
    guard: Guard,
}

/// One step of a path.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Step {
    Key(String),
    Index(usize),
}

impl Step {
    fn look(&self, py: Python<'_>) -> Look {
        match self {
            Self::Key(key) => Look::Key(PyString::new(py, key).unbind()),
            Self::Index(at) => Look::Index(*at),
        }
    }
}

/// A key as a record spells it, built once so a read doesn't build it again.
#[derive(Clone)]
struct Spelling {
    name: String,
    /// The key in quotes, `None` when it needs an escape to spell.
    quoted: Option<memmem::Finder<'static>>,
}

impl Spelling {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            quoted: quoted(name).map(|key| memmem::Finder::new(&key).into_owned()),
        }
    }

    /// Whether the key is spelled twice in `text`, or needs an escape to spell.
    fn twice(&self, text: &[u8]) -> bool {
        self.quoted
            .as_ref()
            .is_none_or(|quoted| quoted.find_iter(text).nth(1).is_some())
    }
}

/// An object some path steps into, and the keys it looks up there.
struct Level {
    /// The slot of `Guard::prefixes` that holds the object's text, `None` for the record.
    slot: Option<usize>,
    keys: Vec<Spelling>,
}

/// Finds a key an object holds more than once on a path, since grippo takes the first of a
/// repeated key and `json.loads` the last, so neither is read.
struct Guard {
    /// Each distinct key of the paths.
    keys: Vec<Spelling>,
    /// The proper prefixes of the paths, each once, read together: level `n` is slot `n - 1`.
    prefixes: Paths,
    levels: Vec<Level>,
    /// For each step of each path, the level it looks in and its key's place there, `None` for
    /// a position in an array.
    places: Vec<Vec<Option<(usize, usize)>>>,
}

impl Guard {
    fn new(steps: &[Vec<Step>]) -> PyResult<Self> {
        let mut ids: HashMap<Vec<Step>, usize> = HashMap::new();
        let mut levels = vec![Level {
            slot: None,
            keys: Vec::new(),
        }];
        let mut prefixes: Vec<Path> = Vec::new();
        let mut places = Vec::with_capacity(steps.len());
        let mut known: HashMap<(usize, &str), usize> = HashMap::new();
        for path in steps {
            // A record nests no deeper, so it holds none of the keys past here.
            let path = &path[..path.len().min(MAX_DEPTH)];
            let mut at = Vec::with_capacity(path.len());
            for (n, step) in path.iter().enumerate() {
                let id = if n == 0 {
                    0
                } else if let Some(&id) = ids.get(&path[..n]) {
                    id
                } else {
                    let prefix = Path::parse(&spelled(&path[..n]))
                        .map_err(|e| PyValueError::new_err(e.to_string()))?;
                    levels.push(Level {
                        slot: Some(prefixes.len()),
                        keys: Vec::new(),
                    });
                    prefixes.push(prefix);
                    ids.insert(path[..n].to_vec(), levels.len() - 1);
                    levels.len() - 1
                };
                at.push(match step {
                    Step::Key(key) => {
                        let keys = &mut levels[id].keys;
                        let place = *known.entry((id, key)).or_insert_with(|| {
                            keys.push(Spelling::new(key));
                            keys.len() - 1
                        });
                        Some((id, place))
                    }
                    Step::Index(_) => None,
                });
            }
            places.push(at);
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let keys = levels
            .iter()
            .flat_map(|level| &level.keys)
            .filter(|spelling| seen.insert(&spelling.name))
            .cloned()
            .collect();
        Ok(Self {
            keys,
            prefixes: Paths::new(prefixes),
            levels,
            places,
        })
    }

    /// The path and step of the first key on a path that its object holds twice in `bytes`.
    ///
    /// A record with no backslash and none of the keys spelled twice repeats none, and so does
    /// an object that way. An object that doesn't read is left to the read of the paths.
    fn repeated(&self, bytes: &[u8], wanted: Option<&[bool]>) -> Option<(usize, usize)> {
        if memchr(b'\\', bytes).is_none() && !self.keys.iter().any(|key| key.twice(bytes)) {
            return None;
        }
        let none = |level: &Level| vec![false; level.keys.len()];
        let found: Vec<Vec<bool>> = self.prefixes.read(bytes, |values| {
            self.levels
                .iter()
                .map(|level| {
                    let text = match level.slot {
                        None => bytes,
                        Some(slot) => match values.get(slot) {
                            Some(Slot::Found(raw)) => raw.text().as_bytes(),
                            _ => return none(level),
                        },
                    };
                    if memchr(b'\\', text).is_none() && !level.keys.iter().any(|k| k.twice(text)) {
                        return none(level);
                    }
                    read_keys(text, |members| {
                        level
                            .keys
                            .iter()
                            .map(|key| members.count(&key.name) > 1)
                            .collect()
                    })
                    .unwrap_or_else(|_| none(level))
                })
                .collect()
        });
        self.places.iter().enumerate().find_map(|(i, at)| {
            if wanted.is_some_and(|keep| !keep[i]) {
                return None;
            }
            at.iter()
                .position(|place| place.is_some_and(|(level, key)| found[level][key]))
                .map(|step| (i, step))
        })
    }
}

/// The path text a step list spells, as `Path::parse` reads it back.
fn spelled(steps: &[Step]) -> String {
    let mut out = String::new();
    for step in steps {
        match step {
            Step::Key(key) => push_key(&mut out, key),
            Step::Index(at) => {
                out.push('[');
                out.push_str(&at.to_string());
                out.push(']');
            }
        }
    }
    out
}

/// The steps of `path`, a `ValueError` that calls it `name` where it has no one list of them.
fn steps_of(path: &Path, name: impl Fn() -> String) -> PyResult<Vec<Step>> {
    let bad = |why: &str| PyValueError::new_err(format!("path {}: {why}", name()));
    path.to_steps()
        .ok_or_else(|| bad("no one list of steps"))?
        .into_iter()
        .map(|step| match step {
            PathStep::Key(key) => Ok(Step::Key(key.to_owned())),
            PathStep::Index(at) => Ok(Step::Index(at)),
            _ => Err(bad("a step this binding can't read")),
        })
        .collect()
}

/// What one slot of a read holds, as `read_path` reads it.
fn read_slot(slot: Slot<'_>) -> Result<Read, Fault> {
    match slot {
        Slot::Found(raw) => read_raw(raw),
        Slot::MissingRoot | Slot::MissingField(_) | Slot::WrongParentType(_) => Ok(Read::Missing),
        Slot::Malformed => Err(Fault::Malformed),
        _ => Err(Fault::Kind),
    }
}

impl PathSet {
    /// The fault for a repeat of the key at step `at` of path `i`.
    fn repeats(&self, i: usize, at: usize) -> Fault {
        let steps = &self.steps[i];
        Fault::Repeated(spelled(&steps[..=at]), spelled(&steps[at..=at]))
    }

    /// Every path read from the JSON record `bytes`.
    fn read_bytes(&self, bytes: &[u8]) -> Result<Vec<Read>, Fault> {
        if !depth_within(bytes, MAX_DEPTH) {
            return Err(Fault::TooDeep);
        }
        if let Some((i, at)) = self.guard.repeated(bytes, None) {
            return Err(self.repeats(i, at));
        }
        self.paths
            .read(bytes, |values| values.iter().map(read_slot).collect())
    }

    /// The paths flagged in `keep` read from the JSON record `bytes`, the rest `None`.
    fn read_some_bytes(&self, bytes: &[u8], keep: &[bool]) -> Result<Vec<Option<Read>>, Fault> {
        if !depth_within(bytes, MAX_DEPTH) {
            return Err(Fault::TooDeep);
        }
        if let Some((i, at)) = self.guard.repeated(bytes, Some(keep)) {
            return Err(self.repeats(i, at));
        }
        let mut wanted = Wanted::default();
        for (i, _) in keep.iter().enumerate().filter(|&(_, &kept)| kept) {
            wanted.insert(i);
        }
        self.paths.read_some(bytes, &wanted, |values| {
            keep.iter()
                .enumerate()
                .map(|(i, &kept)| match values.get(i) {
                    Some(slot) if kept => read_slot(slot).map(Some),
                    _ => Ok(None),
                })
                .collect()
        })
    }
}

#[pymethods]
impl PathSet {
    /// The paths, parsed once. With `dots_only` a path is split at each `.`
    /// and an empty segment is refused, as `parse_path` does, so `c[0]` is one
    /// key. Otherwise a path is grippo's grammar: `a.b`, `a["b.c"]` for a key
    /// with a dot, and `a[0]` for a position in an array.
    ///
    /// A `grippo.path.Path` is taken as it is, when it has one list of steps.
    ///
    /// Raises `ValueError` for a path that doesn't parse and `TypeError` for
    /// one `str` in place of a sequence, or a path that is neither a `str` nor
    /// a `Path`.
    #[new]
    #[pyo3(signature = (paths, *, dots_only=false))]
    fn new(py: Python<'_>, paths: &Bound<'_, PyAny>, dots_only: bool) -> PyResult<Self> {
        guarded(|| {
            let (mut parsed, mut steps) = (Vec::new(), Vec::new());
            for item in each(paths, "paths is a sequence of str, not one str")? {
                let item = item?;
                if let Some(path) = as_kind::<PyPath>(&item) {
                    let path = path.get().inner();
                    steps.push(steps_of(path, || Brief(path.to_string()).to_string())?);
                    parsed.push(path.clone());
                } else {
                    let text = readable(item.cast::<PyString>()?)?;
                    let path = path_of(&text, dots_only)?;
                    steps.push(steps_of(&path, || format!("{:?}", Brief(&text)))?);
                    parsed.push(path);
                }
            }
            let looks = steps
                .iter()
                .map(|steps| steps.iter().map(|step| step.look(py)).collect())
                .collect();
            Ok(Self {
                guard: Guard::new(&steps)?,
                paths: Paths::new(parsed),
                steps,
                looks,
            })
        })
    }

    /// The number of paths.
    fn __len__(&self) -> usize {
        self.steps.len()
    }

    /// What the JSON `record` holds at each path, in the order given and with
    /// repeats kept: what `read_path` returns for each, from one parse.
    ///
    /// Raises `TypeError` for a record that is neither `bytes` nor `str`, and
    /// `ValueError` as `read_path` does for a record nested past 64 levels,
    /// malformed where a path was read, or holding a key on a path twice in
    /// its object.
    fn read<'py>(&self, record: &Bound<'py, PyAny>) -> PyResult<Vec<Bound<'py, PyAny>>> {
        guarded(|| {
            let py = record.py();
            let bytes = json_bytes(record)?;
            let reads = detached_over(py, bytes.len(), || self.read_bytes(&bytes))
                .map_err(|fault| PyValueError::new_err(fault.message().into_owned()))?;
            reads.into_iter().map(|read| into_found(py, read)).collect()
        })
    }

    /// What the JSON `record` holds at the paths `wanted` names, as `read`
    /// returns them, and `None` at each other position. The read enters no key
    /// that leads to no wanted path, and a repeated key is looked for on the
    /// wanted paths alone.
    ///
    /// Raises `IndexError` for a position outside the paths, and what `read`
    /// raises.
    fn read_some<'py>(
        &self,
        record: &Bound<'py, PyAny>,
        wanted: &Bound<'py, PyAny>,
    ) -> PyResult<Vec<Option<Bound<'py, PyAny>>>> {
        guarded(|| {
            let py = record.py();
            let mut keep = vec![false; self.steps.len()];
            for at in each(wanted, "wanted is a sequence of int, not a str")? {
                let at: isize = at?.extract()?;
                let slot = usize::try_from(at)
                    .ok()
                    .and_then(|i| keep.get_mut(i))
                    .ok_or_else(|| PyIndexError::new_err("path index out of range"))?;
                *slot = true;
            }
            let bytes = json_bytes(record)?;
            let reads = detached_over(py, bytes.len(), || self.read_some_bytes(&bytes, &keep))
                .map_err(|fault| PyValueError::new_err(fault.message().into_owned()))?;
            reads
                .into_iter()
                .map(|read| read.map(|read| into_found(py, read)).transpose())
                .collect()
        })
    }

    /// What the parsed `record` holds at each path, as `read` returns it, from
    /// objects Python already holds, with no `json.dumps`.
    ///
    /// Each level is looked up with the `get` of its `Mapping`, a `dict`,
    /// `MappingProxyType` or `ChainMap` alike, so a `defaultdict` gains no key
    /// and no `__missing__` runs, and a `ChainMap` is read layer by layer. What
    /// another `Mapping`'s own `get` does for an absent key is its own. A key
    /// absent, a parent that isn't a `Mapping` or list, and an index past the
    /// end of a list read as `MISSING`. A `str` is its text and a `bool` `true`
    /// or `false`. An `int` or `float` is the `NumberText` that `read` gives
    /// for its JSON number: an `int` its decimal digits to 64 bits and
    /// `normalised_number`'s text past that, so `2**70` is
    /// `1.1805916207174113e+21`. A `float` that isn't finite is `inf`, `-inf`
    /// or `nan`. `None` is `NULL`, and a list, tuple, `Mapping` or value of any
    /// other type is `COMPOSITE`.
    ///
    /// Raises `TypeError` for a record that isn't a `Mapping`, `ValueError` for
    /// an `int` of more digits than Python converts, and whatever a lookup
    /// itself raises. Decoding JSON text first reads `-0` as `0` and `1e400` as
    /// `inf`, which `read` keeps.
    fn read_mapping<'py>(&self, record: &Bound<'py, PyAny>) -> PyResult<Vec<Bound<'py, PyAny>>> {
        guarded(|| {
            let root = mapping_root(record)?;
            self.looks
                .iter()
                .map(|steps| {
                    let found = walk(root, steps)?;
                    found_leaf(record.py(), found.as_ref())
                })
                .collect()
        })
    }

    /// The steps of path `i`, each a key as a `str` or a position as an `int`.
    ///
    /// Raises `IndexError` for an `i` outside the paths.
    fn steps<'py>(&self, py: Python<'py>, i: isize) -> PyResult<Bound<'py, PyTuple>> {
        guarded(|| {
            let steps = usize::try_from(i)
                .ok()
                .and_then(|at| self.looks.get(at))
                .ok_or_else(|| PyIndexError::new_err("path index out of range"))?;
            let items = steps
                .iter()
                .map(|step| -> PyResult<Bound<'py, PyAny>> {
                    Ok(match step {
                        Look::Key(key) => key.bind(py).clone().into_any(),
                        Look::Index(at) => at.into_pyobject(py)?.into_any(),
                    })
                })
                .collect::<PyResult<Vec<_>>>()?;
            PyTuple::new(py, items)
        })
    }

    fn __repr__(&self) -> String {
        format!("PathSet({} paths)", self.steps.len())
    }
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<PathSet>() <= 16);
