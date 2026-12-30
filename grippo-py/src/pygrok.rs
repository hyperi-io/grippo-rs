// Project:   grippo
// File:      grippo-py/src/pygrok.rs
// Purpose:   The matcher and the default patterns under `grippo.pygrok`
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What `grippo.pygrok` runs a pattern on, once it has written it as Oniguruma reads it.

use grippo::Tier;
use grippo::grok_crate::{Grok, Pattern, patterns};
use pyo3::exceptions::PyValueError;
use pyo3::types::{
    PyDict, PyDictMethods, PyModule, PyModuleMethods, PyString, PyStringMethods, PyType,
};
use pyo3::{Bound, Py, PyAny, PyResult, Python, pyclass, pyfunction, pymethods, wrap_pyfunction};

use crate::errors::guarded;
use crate::gil::{detached, detached_over};

/// Add `_PygrokMatcher` and `_pygrok_patterns` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PygrokMatcher>()?;
    m.add_function(wrap_pyfunction!(pygrok_patterns, m)?)
}

/// The grok crate's default patterns, by name.
#[pyfunction]
#[pyo3(name = "_pygrok_patterns")]
fn pygrok_patterns() -> Vec<(&'static str, &'static str)> {
    patterns().to_vec()
}

#[pyclass(frozen, module = "grippo._grippo", name = "_PygrokMatcher")]
struct PygrokMatcher {
    pattern: Pattern,
    text: String,
    /// Each group's name in the caller's pattern, with the group's own name, in order.
    names: Vec<(String, Py<PyString>)>,
}

#[pymethods]
impl PygrokMatcher {
    /// `text` names its groups `g0000`, `g0001` and on, for each of `names` in order.
    #[new]
    fn new(py: Python<'_>, text: String, names: Vec<String>) -> PyResult<Self> {
        guarded(|| {
            let pattern = detached(py, || Grok::with_default_patterns().compile(&text, true))
                .map_err(|why| PyValueError::new_err(why.to_string()))?;
            if pattern.tier() == Tier::Backtracking {
                return Err(PyValueError::new_err(
                    "the pattern needs a backtracking engine",
                ));
            }
            let names = names.iter().enumerate();
            Ok(Self {
                pattern,
                text,
                names: names
                    .map(|(n, name)| (format!("g{n:04}"), PyString::intern(py, name).unbind()))
                    .collect(),
            })
        })
    }

    /// The groups of the first match as a `dict`, `None` for no match, or `NotImplemented` for a
    /// text this can't answer: one with a lone surrogate, or one that takes too long.
    fn groupdict<'py>(
        &self,
        py: Python<'py>,
        text: &Bound<'py, PyString>,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        let Ok(text) = text.to_str() else {
            return Ok(Some(py.NotImplemented().into_bound(py)));
        };
        guarded(|| {
            let found = detached_over(py, text.len(), || self.pattern.try_match_against(text));
            let found = match found {
                Ok(Some(found)) => found,
                Ok(None) => return Ok(None),
                Err(_) => return Ok(Some(py.NotImplemented().into_bound(py))),
            };
            let groups = PyDict::new(py);
            let mut values = found.iter().peekable();
            for (group, name) in &self.names {
                let value = values.next_if(|(held, _)| held == group);
                groups.set_item(name, value.map(|(_, value)| value))?;
            }
            Ok(Some(groups.into_any()))
        })
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> (Bound<'py, PyType>, (&str, Vec<Py<PyString>>)) {
        let names = self.names.iter().map(|(_, name)| name.clone_ref(py));
        (py.get_type::<Self>(), (&self.text, names.collect()))
    }
}
