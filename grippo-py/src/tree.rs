// Project:   grippo
// File:      grippo-py/src/tree.rs
// Purpose:   The syntax tree of a CEL text as frozen Nodes, and check's Stats or diagnostics
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.expr.parse` and `grippo.expr.check`: grippo's read-only view of
//! cel's tree, with spans in `str` indices.

use grippo::expr::{
    Diag as RustDiag, Literal, Node as RustNode, NodeKind, Operator, Program as RustProgram,
    RefusalError as RustRefusal, check as check_text, parse as parse_text,
};
use pyo3::types::{
    PyAnyMethods, PyBool, PyBytes, PyFloat, PyList, PyModule, PyModuleMethods, PyString, PyTuple,
    PyTupleMethods,
};
use pyo3::{
    Bound, IntoPyObject, Py, PyAny, PyErr, PyResult, Python, pyclass, pyfunction, pymethods,
    wrap_pyfunction,
};

use crate::arguments::Row;
use crate::errors::{Refusal, guarded};
use crate::expr::{options, refusal_error, refusal_parts};
use crate::gil::detached;
use crate::indices::Marks;

/// The stack each level of a tree's build keeps clear, and the size of one it grows by when
/// less is left.
const RED_ZONE: usize = 128 << 10;
const SEGMENT: usize = 1 << 20;

/// Add `Node`, `parse` and `check` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Node>()?;
    m.add_function(wrap_pyfunction!(parse, m)?)?;
    m.add_function(wrap_pyfunction!(check, m)?)
}

/// One node of the syntax tree of a CEL text.
#[pyclass(frozen, module = "grippo.expr")]
struct Node {
    kind: &'static str,
    op: Option<&'static str>,
    name: Option<String>,
    #[pyo3(get)]
    method: bool,
    literal: Option<Literal>,
    path_segments: Option<Vec<String>>,
    #[pyo3(get)]
    path: Option<String>,
    children: Py<PyTuple>,
    /// `str` indices into the text, end exclusive.
    #[pyo3(get)]
    span: (usize, usize),
}

#[pymethods]
impl Node {
    /// `ident`, `select`, `index`, `call`, `literal`, `list`, `map`, `struct`,
    /// `unary`, `binary`, `ternary`, `comprehension` or `has`.
    #[getter]
    const fn kind(&self) -> &'static str {
        self.kind
    }

    /// The operator of a `unary`, `binary` or `ternary` node, written as CEL
    /// writes it: `!`, `-`, `==`, `&&`, `in`, `?:`.
    #[getter]
    const fn op(&self) -> Option<&'static str> {
        self.op
    }

    /// The name an `ident`, `select`, `call`, `struct` or `comprehension`
    /// holds: the ident, the selected field, the function, the type, or the
    /// loop variable. A backtick-quoted name is its text, as written.
    #[getter]
    fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The `literal`'s value: `None`, `bool`, `int`, `float`, `str` or `bytes`.
    /// `None` for any other kind and for `null`, which `literal_type` tells
    /// apart.
    #[getter]
    fn value<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        Ok(match &self.literal {
            Some(Literal::Bool(b)) => PyBool::new(py, *b).to_owned().into_any(),
            Some(Literal::Int(n)) => n.into_pyobject(py)?.into_any(),
            Some(Literal::Uint(n)) => n.into_pyobject(py)?.into_any(),
            Some(Literal::Double(n)) => PyFloat::new(py, *n).into_any(),
            Some(Literal::String(s)) => PyString::new(py, s).into_any(),
            Some(Literal::Bytes(b)) => PyBytes::new(py, b).into_any(),
            _ => py.None().into_bound(py),
        })
    }

    /// `null`, `bool`, `int`, `uint`, `double`, `string` or `bytes` for a
    /// `literal`, `None` for any other kind.
    #[getter]
    fn literal_type(&self) -> Option<&'static str> {
        self.literal.as_ref().map(Literal::type_name)
    }

    /// The keys of the name an `ident`, or a chain of `select`s on one, spells.
    #[getter]
    fn path_segments<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyTuple>>> {
        self.path_segments
            .as_ref()
            .map(|keys| PyTuple::new(py, keys))
            .transpose()
    }

    /// The operands: the target first for a `select`, `index` and method
    /// `call`.
    #[getter]
    fn children<'py>(&self, py: Python<'py>) -> Bound<'py, PyTuple> {
        self.children.bind(py).clone()
    }

    /// This node and every node below it, each before its children.
    fn walk<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
        let py = slf.py();
        let mut out: Vec<Bound<'py, PyAny>> = Vec::new();
        let mut todo = vec![slf.clone()];
        while let Some(node) = todo.pop() {
            let children = node.get().children.bind(py);
            for child in children.iter().rev() {
                todo.push(child.cast_into::<Self>()?);
            }
            out.push(node.into_any());
        }
        PyList::new(py, out)?.try_iter().map(Bound::into_any)
    }

    fn __repr__(&self) -> String {
        let (start, end) = self.span;
        let mut out = format!("Node(kind='{}'", self.kind);
        if let Some(op) = self.op {
            out.push_str(&format!(", op='{op}'"));
        }
        if let Some(name) = &self.name {
            out.push_str(&format!(", name={name:?}"));
        }
        out.push_str(&format!(", span=({start}, {end}))"));
        out
    }
}

/// The start and end of `node` and of everything below it.
fn node_offsets(node: &RustNode, out: &mut Vec<usize>) {
    out.extend([node.span.start, node.span.end]);
    for child in &node.children {
        node_offsets(child, out);
    }
}

/// `node` and everything below it as `Node`s.
fn build<'py>(py: Python<'py>, node: &RustNode, index: &Marks) -> PyResult<Bound<'py, Node>> {
    stacker::maybe_grow(RED_ZONE, SEGMENT, || build_level(py, node, index))
}

fn build_level<'py>(py: Python<'py>, node: &RustNode, index: &Marks) -> PyResult<Bound<'py, Node>> {
    let children = node
        .children
        .iter()
        .map(|child| build(py, child, index))
        .collect::<PyResult<Vec<_>>>()?;
    let literal = match &node.kind {
        NodeKind::Literal(literal) => Some(literal.clone()),
        _ => None,
    };
    let method = matches!(&node.kind, NodeKind::Call { method: true, .. });
    Bound::new(
        py,
        Node {
            kind: node.kind.as_str(),
            op: node.kind.operator().map(Operator::as_str),
            name: node.kind.name().map(str::to_owned),
            method,
            literal,
            path_segments: node
                .path_segments()
                .map(|keys| keys.into_iter().map(str::to_owned).collect()),
            path: node.path(),
            children: PyTuple::new(py, children)?.unbind(),
            span: index.span(&node.span),
        },
    )
}

/// The syntax tree of the CEL `text`, read as the fallback reads it, after cel
/// expands its macros. `allow_regex` and `dotted_root_keys` are as
/// `Program.compile` takes them. Text that compile refuses as malformed or
/// past a limit raises `Refusal`, and so does `matches()` without
/// `allow_regex`. A form outside the lowered subset has a tree all the same.
#[pyfunction]
#[pyo3(signature = (text, *, allow_regex=false, dotted_root_keys=false))]
fn parse<'py>(
    py: Python<'py>,
    text: &str,
    allow_regex: bool,
    dotted_root_keys: bool,
) -> PyResult<Bound<'py, Node>> {
    guarded(|| {
        let options = options(allow_regex, false, false, dotted_root_keys, true);
        let tree = detached(py, || parse_text(text, &options))
            .map_err(|refusal| refusal_error(text, &refusal, None))?;
        let mut offsets = Vec::new();
        node_offsets(&tree, &mut offsets);
        let index = Marks::new(text.as_bytes(), offsets);
        build(py, &tree, &index)
    })
}

/// A `Diag(span, line, col, msg)` for each of `diags`, spans in `str` indices.
fn diag_rows<'py>(
    py: Python<'py>,
    diags: &[RustDiag],
    index: &Marks,
) -> PyResult<Bound<'py, PyList>> {
    static DIAG: Row = Row::new("grippo._rows", "Diag");
    let rows = diags
        .iter()
        .map(|diag| {
            let span = diag.span.as_ref().map(|bytes| index.span(bytes));
            DIAG.of(py, (span, diag.line, diag.col, diag.msg.as_str()))
        })
        .collect::<PyResult<Vec<_>>>()?;
    PyList::new(py, rows)
}

/// The `Refusal` for a `check` that found `diags`: `refusal`, which `Program.compile` makes
/// of the text, or the first diagnostic where it makes none, and every diagnostic on `diags`.
fn check_refusal(
    py: Python<'_>,
    text: &str,
    refusal: Option<&RustRefusal>,
    diags: &[RustDiag],
) -> PyResult<PyErr> {
    let spans = diags.iter().filter_map(|d| d.span.as_ref());
    let index = Marks::new(
        text.as_bytes(),
        spans.flat_map(|span| [span.start, span.end]),
    );
    let (why, span, class, at) = match refusal {
        Some(refusal) => refusal_parts(text, refusal, None),
        None => {
            let first = diags.first();
            (
                first
                    .map_or("text cel doesn't compile", |d| d.msg.as_str())
                    .to_owned(),
                first
                    .and_then(|d| d.span.as_ref())
                    .map_or((0, 0), |bytes| index.span(bytes)),
                "malformed",
                None,
            )
        }
    };
    let rows = diag_rows(py, diags, &index)?;
    let refusal = py
        .get_type::<Refusal>()
        .call1((why, span, class, at, rows))?;
    Ok(PyErr::from_value(refusal))
}

/// What cel's tree of `text` weighs, as `Stats(nodes, max_comprehension_depth)`,
/// when `Program.compile` takes the text with the same keywords. Otherwise
/// raises `Refusal`, with a `Diag(span, line, col, msg)` for each error cel
/// made of the text on `Refusal.diags`, spans in `str` indices and `line` and
/// `col` from 1.
#[pyfunction]
#[pyo3(signature = (text, *, allow_regex=false, root_presence=false, missing_parent_false=false, dotted_root_keys=false, fallback=false, whole_record=false))]
#[allow(
    clippy::too_many_arguments,
    reason = "one keyword argument a setting, as Python callers write them"
)]
fn check<'py>(
    py: Python<'py>,
    text: &str,
    allow_regex: bool,
    root_presence: bool,
    missing_parent_false: bool,
    dotted_root_keys: bool,
    fallback: bool,
    whole_record: bool,
) -> PyResult<Bound<'py, PyAny>> {
    guarded(|| {
        let options = options(
            allow_regex,
            root_presence,
            missing_parent_false,
            dotted_root_keys,
            fallback,
        )
        .with_whole_record(whole_record);
        // The refusal `Program.compile` makes is read with the GIL released too.
        let checked = detached(py, || {
            check_text(text, &options).map_err(|diags| {
                let refusal = RustProgram::compile_with(text, &options).err();
                (diags, refusal)
            })
        });
        match checked {
            Ok(stats) => {
                static STATS: Row = Row::new("grippo._rows", "Stats");
                STATS.of(py, (stats.nodes, stats.max_comprehension_depth))
            }
            Err((diags, refusal)) => Err(check_refusal(py, text, refusal.as_ref(), &diags)?),
        }
    })
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<Node>() <= 16);
