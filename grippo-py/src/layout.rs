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
//!
//! The lists sit in set-once slots, so a record finds its list with no lock. A free-threaded build
//! makes threads that copy one dict wait on its lock and on its keys' reference counts, so each
//! thread takes the key objects and dict of one stripe.

use std::cell::Cell;
use std::collections::HashSet;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use grippo::parse::Fields;
use pyo3::types::{PyDict, PyDictMethods, PyString};
use pyo3::{Bound, Py, PyAny, PyResult, Python};

/// How many threads keep key objects and a dict of their own for a layout. A thread past this
/// shares a stripe with an earlier one.
const STRIPES: usize = 16;

/// The stripe of the next thread to take one.
static NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static STRIPE: Cell<usize> = const { Cell::new(usize::MAX) };
}

/// This thread's stripe, taken on its first call.
fn stripe() -> usize {
    STRIPE.with(|taken| {
        if taken.get() == usize::MAX {
            taken.set(NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) % STRIPES);
        }
        taken.get()
    })
}

/// The key objects of a list, and a dict sized for them.
struct Ready {
    keys: Box<[Py<PyString>]>,
    /// Each key mapped to `None`.
    template: Py<PyDict>,
}

impl Ready {
    fn of(py: Python<'_>, names: &[Box<str>]) -> PyResult<Self> {
        let template = PyDict::new(py);
        let mut keys = Vec::with_capacity(names.len());
        for name in names {
            let key = PyString::new(py, name);
            template.set_item(&key, py.None())?;
            keys.push(key.unbind());
        }
        Ok(Self {
            keys: keys.into_boxed_slice(),
            template: template.unbind(),
        })
    }
}

/// One [`Ready`] for each stripe, built by the first record a thread of that stripe fills.
type Stripes = [OnceLock<Ready>; STRIPES];

/// The names of one field list, in order.
struct Layout {
    names: Box<[Box<str>]>,
    /// `None` when a name repeats, which the plain build handles, so that list holds no stripes.
    ready: Option<Box<Stripes>>,
}

impl Layout {
    /// The layout of `fields`, or `None` when a field has no name.
    fn of(fields: &Fields<'_>) -> Option<Self> {
        let mut names: Vec<Box<str>> = Vec::with_capacity(fields.len());
        for i in 0..fields.len() {
            names.push(Box::from(fields.name_at(i)?));
        }
        let mut seen: HashSet<&str> = HashSet::with_capacity(names.len());
        let repeats = !names.iter().all(|name| seen.insert(name));
        let ready = (!repeats).then(|| Box::new([const { OnceLock::new() }; STRIPES]));
        Some(Self {
            names: names.into_boxed_slice(),
            ready,
        })
    }

    /// Whether `fields` has these names, in this order.
    fn fits(&self, fields: &Fields<'_>) -> bool {
        fields.len() == self.names.len()
            && fields
                .names()
                .zip(&self.names)
                .all(|(field, name)| field == &**name)
    }

    /// The dict of a record that `fits`, each value from `value`. `None` when the list repeats
    /// a name, or `value` has none for a field, which the plain build then reads.
    fn fill<'py>(
        &self,
        py: Python<'py>,
        value: &mut impl FnMut(usize) -> PyResult<Option<Bound<'py, PyAny>>>,
    ) -> PyResult<Option<Bound<'py, PyDict>>> {
        let Some(stripes) = &self.ready else {
            return Ok(None);
        };
        let slot = &stripes[stripe()];
        if slot.get().is_none() {
            // A thread of the stripe may set it first, and that one is read like any other.
            // `set` runs no Python, so it never waits on a thread that holds the interpreter.
            let _ = slot.set(Ready::of(py, &self.names)?);
        }
        let Some(ready) = slot.get() else {
            return Ok(None);
        };
        let dict = ready.template.bind(py).copy()?;
        for (i, key) in ready.keys.iter().enumerate() {
            let Some(item) = value(i)? else {
                return Ok(None);
            };
            dict.set_item(key, item)?;
        }
        Ok(Some(dict))
    }
}

/// The first `N` field lists a parser wrote, one to a slot in the order they came.
pub struct Layouts<const N: usize> {
    /// Each record looks through the filled slots, so a parser takes only as many lists as its
    /// records vary by. A list that repeats a name takes a slot too, so it is read once.
    slots: [OnceLock<Layout>; N],
}

impl<const N: usize> Layouts<N> {
    /// A parser that has written no record yet.
    pub const fn new() -> Self {
        Self {
            slots: [const { OnceLock::new() }; N],
        }
    }

    /// The dict of `fields`, built from a kept layout where one fits and kept when it is among the
    /// first. `value(i)` is field `i` as a Python object. `None` means the caller builds the dict
    /// itself: a name repeats, the slots are used up or `value` had none.
    pub fn dict_of<'py>(
        &self,
        py: Python<'py>,
        fields: &Fields<'_>,
        mut value: impl FnMut(usize) -> PyResult<Option<Bound<'py, PyAny>>>,
    ) -> PyResult<Option<Bound<'py, PyDict>>> {
        let mut found = None;
        for slot in &self.slots {
            match slot.get() {
                Some(layout) if layout.fits(fields) => {
                    found = Some(layout);
                    break;
                }
                Some(_) => {}
                None => return self.keep(slot, py, fields, value),
            }
        }
        match found {
            Some(layout) => layout.fill(py, &mut value),
            None => Ok(None),
        }
    }

    /// The first record of a list takes the empty `slot`, and then reads like any other. Another
    /// thread may take the slot first, and the layout it set is read like any other.
    #[cold]
    #[inline(never)]
    fn keep<'py>(
        &self,
        slot: &OnceLock<Layout>,
        py: Python<'py>,
        fields: &Fields<'_>,
        value: impl FnMut(usize) -> PyResult<Option<Bound<'py, PyAny>>>,
    ) -> PyResult<Option<Bound<'py, PyDict>>> {
        let Some(layout) = Layout::of(fields) else {
            return Ok(None);
        };
        let _ = slot.set(layout);
        self.dict_of(py, fields, value)
    }
}
