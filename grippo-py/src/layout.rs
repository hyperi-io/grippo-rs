// Project:   grippo
// File:      grippo-py/src/layout.rs
// Purpose:   Ready-made dicts for the field lists a parser keeps writing
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A parser writes the same field names in the same order on almost every record. [`Layouts`]
//! keeps a few such lists with their key objects and a dict sized for them, so a record's dict is
//! a copy with each value set in place: no key is built or hashed again and the dict never grows.

use std::sync::{Mutex, TryLockError};

use grippo::parse::Fields;
use pyo3::types::{PyDict, PyDictMethods, PyString};
use pyo3::{Bound, Py, PyAny, PyResult, Python};

/// The names of one field list, kept with their key objects and a dict sized for them.
struct Layout {
    names: Vec<Box<str>>,
    keys: Vec<Py<PyString>>,
    /// Each key mapped to `None`.
    template: Py<PyDict>,
}

impl Layout {
    /// The layout of `fields`, or `None` when a name repeats, which the plain build handles.
    fn of(py: Python<'_>, fields: &Fields<'_>) -> PyResult<Option<Self>> {
        let template = PyDict::new(py);
        let mut names = Vec::with_capacity(fields.len());
        let mut keys = Vec::with_capacity(fields.len());
        for i in 0..fields.len() {
            let Some(name) = fields.name_at(i) else {
                return Ok(None);
            };
            let key = PyString::new(py, name);
            template.set_item(&key, py.None())?;
            names.push(Box::from(name));
            keys.push(key.unbind());
        }
        Ok((template.len() == names.len()).then(|| Self {
            names,
            keys,
            template: template.unbind(),
        }))
    }

    /// Whether `fields` has these names, in this order.
    fn fits(&self, fields: &Fields<'_>) -> bool {
        fields.len() == self.names.len()
            && self
                .names
                .iter()
                .enumerate()
                .all(|(i, name)| fields.name_at(i) == Some(&**name))
    }

    /// The dict of a record that `fits`, each value from `value`. `None` when `value` has none
    /// for a field, which the plain build then reads.
    fn fill<'py>(
        &self,
        py: Python<'py>,
        value: &mut impl FnMut(usize) -> PyResult<Option<Bound<'py, PyAny>>>,
    ) -> PyResult<Option<Bound<'py, PyDict>>> {
        let dict = self.template.bind(py).copy()?;
        for (i, key) in self.keys.iter().enumerate() {
            let Some(item) = value(i)? else {
                return Ok(None);
            };
            dict.set_item(key, item)?;
        }
        Ok(Some(dict))
    }
}

/// The field lists one parser keeps, and how many it turned down.
struct Kept {
    lists: Vec<Layout>,
    /// Lists with a repeated name, which a [`Layout`] can't hold. Past `Layouts::limit` of them
    /// the parser stops asking, so a pattern that repeats a name pays nothing per record.
    declined: usize,
}

/// The first field lists a parser wrote, up to a limit.
pub struct Layouts {
    kept: Mutex<Kept>,
    /// The most field lists kept. Each record looks through them, so a parser takes only as
    /// many as its records vary by.
    limit: usize,
}

impl Layouts {
    /// A parser that has written no record yet, keeping up to `limit` field lists.
    pub const fn new(limit: usize) -> Self {
        Self {
            kept: Mutex::new(Kept {
                lists: Vec::new(),
                declined: 0,
            }),
            limit,
        }
    }

    /// The dict of `fields`, built from a kept layout where one fits and kept when it is among the
    /// first. `value(i)` is field `i` as a Python object. `None` means the caller builds the dict
    /// itself: the lock was busy, a name repeats, the lists are used up or `value` had none.
    pub fn dict_of<'py>(
        &self,
        py: Python<'py>,
        fields: &Fields<'_>,
        mut value: impl FnMut(usize) -> PyResult<Option<Bound<'py, PyAny>>>,
    ) -> PyResult<Option<Bound<'py, PyDict>>> {
        // A busy lock means another thread is filling a dict, so this record takes the plain path.
        // A poisoned one still holds whole layouts, since a layout is pushed only once it is built.
        let mut kept = match self.kept.try_lock() {
            Ok(kept) => kept,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return Ok(None),
        };
        if let Some(layout) = kept.lists.iter().find(|layout| layout.fits(fields)) {
            return layout.fill(py, &mut value);
        }
        if kept.lists.len() >= self.limit || kept.declined >= self.limit {
            return Ok(None);
        }
        let Some(layout) = Layout::of(py, fields)? else {
            kept.declined += 1;
            return Ok(None);
        };
        let dict = layout.fill(py, &mut value)?;
        kept.lists.push(layout);
        Ok(dict)
    }
}
