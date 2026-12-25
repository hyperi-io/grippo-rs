// Project:   grippo
// File:      grippo-py/src/framing.rs
// Purpose:   Stream framing: the scanner, the writer, frames over a file object and the framing plan
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.framing`: records cut from a byte stream and written back as one.
//!
//! A frame that is over `max_bytes`, bytes that don't frame and the end of
//! input inside a frame are items of the stream, never exceptions, so one bad
//! frame never ends a long-running reader.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::io::{self, BufRead, Read, Write};
use std::num::NonZeroUsize;
use std::ops::Range;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError};
use std::time::{Duration, Instant};

use grippo::framing::{
    Frame as RustFrame, FrameError as RustFrameError, FrameState as RustFrameState,
    Frames as RustFrames, FramingConfig, FramingPlan as RustPlan, Scanner as RustScanner,
    StreamConfig, StreamEncoding, StreamFrame, WriteError as RustWriteError, Writer as RustWriter,
};
use pyo3::exceptions::{PyBlockingIOError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::pyclass::{PyTraverseError, PyVisit};
use pyo3::types::{
    PyAnyMethods, PyByteArray, PyByteArrayMethods, PyBytes, PyBytesMethods, PyDict, PyDictMethods,
    PyList, PyModule, PyModuleMethods, PyString,
};
use pyo3::{
    Bound, Py, PyAny, PyErr, PyRef, PyResult, Python, intern, pyclass, pyfunction, pymethods,
    wrap_pyfunction,
};
use pyo3_file::PyFileLikeObject;
use serde_json::{Map, Value};

use crate::arguments::{as_kind, each, entries, wrong_type};
use crate::errors::{classed, guarded};
use crate::gil::{Serial, detached_over};
use crate::text_bytes;

pyo3::import_exception!(grippo._framing_types, FrameError);
pyo3::import_exception!(grippo._framing_types, WriteError);

/// What a `frames` source is asked for on each read.
const READ_SIZE: usize = 1 << 16;

/// Bytes `write_frames` gathers before it writes.
const BATCH: usize = 64 * 1024;

/// Add the framing classes and functions to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Scanner>()?;
    m.add_class::<Writer>()?;
    m.add_class::<Frames>()?;
    m.add_class::<FramingPlan>()?;
    m.add_class::<FrameState>()?;
    m.add_class::<Frame>()?;
    m.add_class::<OversizeFrame>()?;
    m.add_class::<MalformedFrame>()?;
    m.add_class::<CutFrame>()?;
    m.add_function(wrap_pyfunction!(frames, m)?)?;
    m.add_function(wrap_pyfunction!(write_frames, m)?)
}

/// A bytes-like argument's bytes: borrowed from `bytes` and from a `str` that
/// is valid UTF-8, copied from a `bytearray`.
pub fn bytes_of<'a>(obj: &'a Bound<'_, PyAny>) -> PyResult<Cow<'a, [u8]>> {
    if let Some(b) = as_kind::<PyBytes>(obj) {
        return Ok(Cow::Borrowed(b.as_bytes()));
    }
    if let Some(b) = as_kind::<PyByteArray>(obj) {
        return Ok(Cow::Owned(b.to_vec()));
    }
    if let Ok(s) = obj.cast::<PyString>() {
        return text_bytes(s);
    }
    Err(wrong_type(obj, "expected bytes, bytearray or str"))
}

/// The lock of a stream, or `RuntimeError` while another call has it. The source's `read()` runs
/// under it, so one that iterates its own stream would wait for itself.
fn reader_locked<T>(mutex: &Mutex<T>) -> PyResult<MutexGuard<'_, T>> {
    match mutex.try_lock() {
        Ok(guard) => Ok(guard),
        Err(TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => Err(PyRuntimeError::new_err(
            "the frames are being read, by another thread or by the call this read() is in",
        )),
    }
}

/// The stream settings a caller gave, each `None` for grippo's own default.
#[derive(Default)]
struct StreamKw<'a> {
    split: Option<&'a str>,
    max_bytes: Option<usize>,
    carriage_returns: Option<&'a str>,
    max_frame_bytes: Option<usize>,
    strip_bom: Option<bool>,
    encoding: Option<&'a str>,
    keep_head: Option<usize>,
    max_depth: Option<usize>,
    max_values: Option<usize>,
}

impl StreamKw<'_> {
    fn config(&self) -> PyResult<StreamConfig> {
        let mut map = Map::new();
        let mut put = |key: &str, value: Value| {
            map.insert(key.to_owned(), value);
        };
        if let Some(v) = self.split {
            put("split", v.into());
        }
        if let Some(v) = self.max_bytes {
            put("max_bytes", v.into());
        }
        if let Some(v) = self.carriage_returns {
            put("carriage_returns", v.into());
        }
        if let Some(v) = self.max_frame_bytes {
            put("max_frame_bytes", v.into());
        }
        if let Some(v) = self.strip_bom {
            put("strip_bom", v.into());
        }
        if let Some(v) = self.encoding {
            put("encoding", v.into());
        }
        if let Some(v) = self.keep_head {
            put("keep_head", v.into());
        }
        if let Some(v) = self.max_depth {
            put("max_depth", v.into());
        }
        if let Some(v) = self.max_values {
            put("max_values", v.into());
        }
        serde_json::from_value(Value::Object(map)).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// The config, for a scanner or writer, which read and write UTF-8 only.
    fn utf8_config(&self) -> PyResult<StreamConfig> {
        if self.encoding.is_some_and(|e| e != "utf8") {
            return Err(PyValueError::new_err(
                "encoding must be utf8 here: FramingPlan and frames decode other encodings",
            ));
        }
        self.config()
    }
}

/// An oversize frame: over `max_bytes`, left out and reported where it ends.
#[pyclass(frozen, eq, hash, module = "grippo.framing")]
#[derive(PartialEq, Eq, Hash)]
struct OversizeFrame {
    #[pyo3(get)]
    len: u64,
    #[pyo3(get)]
    cut: bool,
    head: Option<Box<[u8]>>,
}

#[pymethods]
impl OversizeFrame {
    #[new]
    #[pyo3(signature = (len, cut, head=None))]
    fn new(len: u64, cut: bool, head: Option<Vec<u8>>) -> Self {
        Self {
            len,
            cut,
            head: head.map(Vec::into_boxed_slice),
        }
    }

    /// The frame's first `keep_head` bytes, `None` with `keep_head` at 0.
    #[getter]
    fn head<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        self.head.as_deref().map(|h| PyBytes::new(py, h))
    }

    fn __getnewargs__<'py>(&self, py: Python<'py>) -> (u64, bool, Option<Bound<'py, PyBytes>>) {
        (self.len, self.cut, self.head(py))
    }

    fn __repr__(&self) -> String {
        format!(
            "OversizeFrame(len={}, cut={}, head={})",
            self.len,
            if self.cut { "True" } else { "False" },
            self.head
                .as_deref()
                .map_or_else(|| "None".to_owned(), |h| format!("<{} bytes>", h.len())),
        )
    }
}

/// Bytes a JSON or `MessagePack` split couldn't read.
#[pyclass(frozen, eq, hash, module = "grippo.framing")]
#[derive(PartialEq, Eq, Hash)]
struct MalformedFrame {
    #[pyo3(get)]
    offset: u64,
    #[pyo3(get)]
    reason: String,
}

#[pymethods]
impl MalformedFrame {
    #[new]
    const fn new(offset: u64, reason: String) -> Self {
        Self { offset, reason }
    }

    fn __getnewargs__(&self) -> (u64, String) {
        (self.offset, self.reason.clone())
    }

    fn __repr__(&self) -> String {
        format!(
            "MalformedFrame(offset={}, reason={:?})",
            self.offset, self.reason
        )
    }
}

/// The end of input inside a frame or an open JSON array.
#[pyclass(frozen, eq, hash, module = "grippo.framing")]
#[derive(PartialEq, Eq, Hash)]
struct CutFrame {
    #[pyo3(get)]
    len: u64,
}

#[pymethods]
impl CutFrame {
    #[new]
    const fn new(len: u64) -> Self {
        Self { len }
    }

    fn __getnewargs__(&self) -> (u64,) {
        (self.len,)
    }

    fn __repr__(&self) -> String {
        format!("CutFrame(len={})", self.len)
    }
}

/// One item of a framed stream, held while the GIL is released.
enum Item {
    /// Where a record sits in the buffer that was scanned.
    Record(Range<usize>),
    Oversize {
        len: u64,
        cut: bool,
        head: Option<Box<[u8]>>,
    },
    Malformed {
        offset: u64,
        reason: &'static str,
    },
    Cut {
        len: u64,
    },
}

impl Item {
    /// The Python object for the item, a record's bytes read from `buf`.
    fn object<'py>(self, py: Python<'py>, buf: &[u8]) -> PyResult<Bound<'py, PyAny>> {
        Ok(match self {
            Self::Record(at) => PyBytes::new(py, &buf[at]).into_any(),
            Self::Oversize { len, cut, head } => {
                Bound::new(py, OversizeFrame { len, cut, head })?.into_any()
            }
            Self::Malformed { offset, reason } => marker(py, offset, reason)?,
            Self::Cut { len } => Bound::new(py, CutFrame { len })?.into_any(),
        })
    }
}

fn marker<'py>(py: Python<'py>, offset: u64, reason: &str) -> PyResult<Bound<'py, PyAny>> {
    let reason = reason.to_owned();
    Ok(Bound::new(py, MalformedFrame { offset, reason })?.into_any())
}

/// The items `scanner` finds in `buf`, and how many bytes of `buf` they used.
fn scan(scanner: &mut RustScanner, buf: &[u8], eof: bool) -> (usize, Vec<Item>) {
    let base = buf.as_ptr().addr();
    let mut items = Vec::new();
    let used = scanner.each(buf, eof, |frame| match frame {
        StreamFrame::Record(record) => {
            let at = record.as_ptr().addr() - base;
            items.push(Item::Record(at..at + record.len()));
        }
        StreamFrame::Oversize { len, cut, head } => items.push(Item::Oversize { len, cut, head }),
        StreamFrame::Malformed { offset, reason } => items.push(Item::Malformed { offset, reason }),
        StreamFrame::Cut { len } => items.push(Item::Cut { len }),
        // A frame kind a later grippo adds reaches the binding with its own item.
        _ => {}
    });
    (used, items)
}

struct ScanState {
    scanner: RustScanner,
    /// The front of a frame whose end hasn't arrived.
    carry: Vec<u8>,
}

impl ScanState {
    fn new(config: &StreamConfig) -> Self {
        Self {
            scanner: RustScanner::new(config),
            carry: Vec::new(),
        }
    }

    /// What `data`, the next bytes of the stream, finishes.
    fn feed(&mut self, data: &[u8], eof: bool) -> Fed {
        if self.carry.is_empty() {
            let (used, items) = scan(&mut self.scanner, data, eof);
            self.carry.extend_from_slice(&data[used..]);
            let joined = None;
            return Fed { items, joined };
        }
        self.carry.extend_from_slice(data);
        let (used, items) = scan(&mut self.scanner, &self.carry, eof);
        // A frame many chunks long is carried on as it is, not copied for each of them.
        if items.is_empty() {
            self.carry.drain(..used);
            let joined = None;
            return Fed { items, joined };
        }
        let rest = self.carry[used..].to_vec();
        let joined = Some(std::mem::replace(&mut self.carry, rest));
        Fed { items, joined }
    }
}

/// The items a chunk finished, whose objects are made with no lock held.
struct Fed {
    items: Vec<Item>,
    /// The bytes the records sit in, `None` where that is the chunk.
    joined: Option<Vec<u8>>,
}

impl Fed {
    fn objects<'py>(self, py: Python<'py>, chunk: &[u8]) -> PyResult<Vec<Bound<'py, PyAny>>> {
        let buf = self.joined.as_deref().unwrap_or(chunk);
        self.items
            .into_iter()
            .map(|item| item.object(py, buf))
            .collect()
    }
}

/// Finds the frames of one stream in the chunks it is fed.
#[pyclass(frozen, module = "grippo.framing")]
struct Scanner {
    state: Serial<ScanState>,
}

#[pymethods]
impl Scanner {
    #[new]
    #[pyo3(signature = (
        split=None, *, max_bytes=None, carriage_returns=None, max_frame_bytes=None,
        strip_bom=None, encoding=None, keep_head=None, max_depth=None, max_values=None,
    ))]
    #[allow(
        clippy::too_many_arguments,
        reason = "one keyword argument a setting, as Python callers write them"
    )]
    fn new(
        split: Option<&str>,
        max_bytes: Option<usize>,
        carriage_returns: Option<&str>,
        max_frame_bytes: Option<usize>,
        strip_bom: Option<bool>,
        encoding: Option<&str>,
        keep_head: Option<usize>,
        max_depth: Option<usize>,
        max_values: Option<usize>,
    ) -> PyResult<Self> {
        guarded(|| {
            let config = StreamKw {
                split,
                max_bytes,
                carriage_returns,
                max_frame_bytes,
                strip_bom,
                encoding,
                keep_head,
                max_depth,
                max_values,
            }
            .utf8_config()?;
            Ok(Self {
                state: Serial::new(ScanState::new(&config)),
            })
        })
    }

    /// The items `chunk`, the next bytes of the stream, finishes.
    #[pyo3(signature = (chunk, eof=false))]
    fn feed<'py>(&self, chunk: &Bound<'py, PyAny>, eof: bool) -> PyResult<Bound<'py, PyList>> {
        guarded(|| {
            let py = chunk.py();
            let data = bytes_of(chunk)?;
            let feed = |state: &mut ScanState| state.feed(&data, eof);
            let fed = self.state.with(py, data.len(), feed);
            PyList::new(py, fed.objects(py, &data)?)
        })
    }

    /// Stream bytes dropped so far: the stream offset of the front of the held bytes.
    #[getter]
    fn consumed(&self, py: Python<'_>) -> u64 {
        self.state.with(py, 0, |state| state.scanner.consumed())
    }

    /// Bytes held of a frame whose end hasn't arrived.
    #[getter]
    fn held(&self, py: Python<'_>) -> usize {
        self.state.with(py, 0, |state| state.carry.len())
    }

    /// Whether the scanner is dropping an oversize frame, which it reports where it ends.
    #[getter]
    fn discarding(&self, py: Python<'_>) -> bool {
        self.state.with(py, 0, |state| state.scanner.discarding())
    }
}

/// The error for a record a writer refused.
fn write_error(e: &RustWriteError) -> PyErr {
    let kind = match e {
        RustWriteError::Empty => "empty",
        RustWriteError::Delimiter => "delimiter",
        RustWriteError::CarriageReturn => "carriage_return",
        RustWriteError::NotCounted => "not_counted",
        RustWriteError::NotOneValue => "not_one_value",
        RustWriteError::ByteOrderMark => "byte_order_mark",
        RustWriteError::TooLong { .. } => "too_long",
        _ => "other",
    };
    classed(WriteError::new_err((e.to_string(), kind)), e)
}

/// Frames records for one stream's split.
#[pyclass(frozen, module = "grippo.framing")]
struct Writer {
    inner: Serial<RustWriter>,
}

#[pymethods]
impl Writer {
    #[new]
    #[pyo3(signature = (
        split=None, *, max_bytes=None, carriage_returns=None, max_frame_bytes=None,
        strip_bom=None, encoding=None, keep_head=None, max_depth=None, max_values=None,
    ))]
    #[allow(
        clippy::too_many_arguments,
        reason = "one keyword argument a setting, as Python callers write them"
    )]
    fn new(
        split: Option<&str>,
        max_bytes: Option<usize>,
        carriage_returns: Option<&str>,
        max_frame_bytes: Option<usize>,
        strip_bom: Option<bool>,
        encoding: Option<&str>,
        keep_head: Option<usize>,
        max_depth: Option<usize>,
        max_values: Option<usize>,
    ) -> PyResult<Self> {
        guarded(|| {
            let config = StreamKw {
                split,
                max_bytes,
                carriage_returns,
                max_frame_bytes,
                strip_bom,
                encoding,
                keep_head,
                max_depth,
                max_values,
            }
            .utf8_config()?;
            Ok(Self {
                inner: Serial::new(RustWriter::new(&config)),
            })
        })
    }

    /// `record` framed, as bytes to write.
    fn frame<'py>(&self, record: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyBytes>> {
        guarded(|| {
            let py = record.py();
            let data = bytes_of(record)?;
            let mut out = Vec::new();
            let frame = |writer: &mut RustWriter| writer.frame(&data, &mut out);
            let framed = self.inner.with(py, data.len(), frame);
            framed.map_err(|e| write_error(&e))?;
            Ok(PyBytes::new(py, &out))
        })
    }

    /// The bytes that end the stream, and ready the writer for a new one.
    fn finish<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        guarded(|| {
            let mut out = Vec::new();
            self.inner.with(py, 0, |writer| writer.finish(&mut out));
            Ok(PyBytes::new(py, &out))
        })
    }
}

/// Write `records` to the file object `file`, each framed for the split, then end the stream and flush.
///
/// A record the split can't hold raises `WriteError`, with the records before it written.
#[pyfunction]
#[pyo3(signature = (
    records, file, split=None, *, max_bytes=None, carriage_returns=None, max_frame_bytes=None,
    strip_bom=None, encoding=None, keep_head=None, max_depth=None, max_values=None,
))]
#[allow(
    clippy::too_many_arguments,
    reason = "one keyword argument a setting, as Python callers write them"
)]
fn write_frames(
    records: &Bound<'_, PyAny>,
    file: &Bound<'_, PyAny>,
    split: Option<&str>,
    max_bytes: Option<usize>,
    carriage_returns: Option<&str>,
    max_frame_bytes: Option<usize>,
    strip_bom: Option<bool>,
    encoding: Option<&str>,
    keep_head: Option<usize>,
    max_depth: Option<usize>,
    max_values: Option<usize>,
) -> PyResult<()> {
    guarded(|| {
        let config = StreamKw {
            split,
            max_bytes,
            carriage_returns,
            max_frame_bytes,
            strip_bom,
            encoding,
            keep_head,
            max_depth,
            max_values,
        }
        .utf8_config()?;
        let mut sink =
            PyFileLikeObject::with_requirements(file.clone().unbind(), false, true, false, false)?;
        let mut writer = RustWriter::new(&config);
        let mut out = Vec::with_capacity(BATCH);
        for record in each(records, "records is an iterable of records, not one str")? {
            let record = record?;
            let data = bytes_of(&record)?;
            if let Err(e) = writer.frame(&data, &mut out) {
                sink.write_all(&out).map_err(PyErr::from)?;
                return Err(write_error(&e));
            }
            if out.len() >= BATCH {
                sink.write_all(&out).map_err(PyErr::from)?;
                out.clear();
            }
        }
        writer.finish(&mut out);
        sink.write_all(&out).map_err(PyErr::from)?;
        sink.flush().map_err(PyErr::from)
    })
}

/// A UTF-8 source read here: its chunks scanned, the objects made ahead of the `next` that asks.
struct Pull {
    state: ScanState,
    ready: VecDeque<Py<PyAny>>,
    done: bool,
}

/// How a source is read: here when it is UTF-8, by grippo's own reader when it needs decoding.
enum Reading {
    Here {
        source: Py<PyAny>,
        pull: Mutex<Pull>,
    },
    Decoded {
        source: Arc<Py<PyAny>>,
        inner: Mutex<Decoded>,
    },
}

/// The frames of a decoded source, the objects a failed `rest` had made ahead of them.
struct Decoded {
    ready: VecDeque<Py<PyAny>>,
    frames: RustFrames<Source>,
}

/// What `source.read()` gives, `BlockingIOError` for the `None` of a source with nothing yet.
fn read_from<'py>(source: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    let got = source.call_method1(intern!(source.py(), "read"), (READ_SIZE,))?;
    if got.is_none() {
        return Err(PyBlockingIOError::new_err(
            "the source has nothing to read yet",
        ));
    }
    Ok(got)
}

/// A source that needs decoding, read a chunk at a time. It shares its owner's reference, which
/// the garbage collector is shown.
struct Source {
    file: Arc<Py<PyAny>>,
    chunk: Vec<u8>,
    at: usize,
}

impl BufRead for Source {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.at == self.chunk.len() {
            self.chunk = Python::attach(|py| {
                let got = read_from(self.file.bind(py))?;
                if got.is_instance_of::<PyString>() {
                    return Err(wrong_type(&got, "a source with an encoding gives bytes"));
                }
                bytes_of(&got).map(Cow::into_owned)
            })
            // The core ends a stream at a second error of one kind, but never at this one, and
            // PyO3 hands the exception back out of it.
            .map_err(|e| io::Error::new(io::ErrorKind::WouldBlock, e))?;
            self.at = 0;
        }
        Ok(&self.chunk[self.at..])
    }

    fn consume(&mut self, n: usize) {
        self.at += n;
    }
}

impl Read for Source {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.fill_buf()?.read(buf)?;
        self.consume(n);
        Ok(n)
    }
}

/// The frames of a file object, one at a time.
#[pyclass(frozen, module = "grippo.framing")]
struct Frames {
    reading: Reading,
}

impl Frames {
    fn next_here<'py>(
        py: Python<'py>,
        source: &Py<PyAny>,
        pull: &Mutex<Pull>,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        let mut guard = reader_locked(pull)?;
        let pull = &mut *guard;
        loop {
            if let Some(item) = pull.ready.pop_front() {
                return Ok(Some(item.into_bound(py)));
            }
            if pull.done {
                return Ok(None);
            }
            let got = read_from(source.bind(py))?;
            let data = bytes_of(&got)?;
            let eof = data.is_empty();
            let fed = detached_over(py, data.len(), || pull.state.feed(&data, eof));
            let made = fed.objects(py, &data)?;
            pull.ready.extend(made.into_iter().map(Bound::unbind));
            pull.done = eof;
        }
    }

    /// Every frame still to come, made without an `__next__` call for each.
    fn rest_here<'py>(
        py: Python<'py>,
        source: &Py<PyAny>,
        pull: &Mutex<Pull>,
    ) -> PyResult<Bound<'py, PyList>> {
        let mut guard = reader_locked(pull)?;
        let pull = &mut *guard;
        let mut items: Vec<Bound<'py, PyAny>> = pull
            .ready
            .drain(..)
            .map(|item| item.into_bound(py))
            .collect();
        let read = (|| -> PyResult<()> {
            while !pull.done {
                let got = read_from(source.bind(py))?;
                let data = bytes_of(&got)?;
                let eof = data.is_empty();
                let fed = detached_over(py, data.len(), || pull.state.feed(&data, eof));
                items.extend(fed.objects(py, &data)?);
                pull.done = eof;
            }
            Ok(())
        })();
        match read {
            Ok(()) => PyList::new(py, items),
            Err(error) => {
                // The frames made so far wait for the next call, as `__next__` leaves them.
                pull.ready.extend(items.into_iter().map(Bound::unbind));
                Err(error)
            }
        }
    }

    fn rest_decoded<'py>(py: Python<'py>, inner: &Mutex<Decoded>) -> PyResult<Bound<'py, PyList>> {
        let mut inner = reader_locked(inner)?;
        let mut items = VecDeque::new();
        loop {
            match Self::next_decoded(py, &mut inner) {
                Ok(Some(item)) => items.push_back(item.unbind()),
                Ok(None) => return PyList::new(py, items),
                Err(error) => {
                    // The frames made so far wait for the next call.
                    inner.ready = items;
                    return Err(error);
                }
            }
        }
    }

    fn next_decoded<'py>(
        py: Python<'py>,
        inner: &mut Decoded,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        if let Some(item) = inner.ready.pop_front() {
            return Ok(Some(item.into_bound(py)));
        }
        let Some(frame) = inner.frames.next().transpose().map_err(PyErr::from)? else {
            return Ok(None);
        };
        let item = match frame {
            StreamFrame::Record(bytes) => PyBytes::new(py, &bytes).into_any(),
            StreamFrame::Oversize { len, cut, head } => {
                Bound::new(py, OversizeFrame { len, cut, head })?.into_any()
            }
            StreamFrame::Malformed { offset, reason } => marker(py, offset, reason)?,
            StreamFrame::Cut { len } => Bound::new(py, CutFrame { len })?.into_any(),
            _ => return Err(PyValueError::new_err("a frame kind this binding lacks")),
        };
        Ok(Some(item))
    }
}

#[pymethods]
impl Frames {
    const fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    /// Every frame still to come, as a list: what `list(frames)` gives, in one call.
    ///
    /// A source that raises from `read()` raises here and the frames made before it stay for
    /// the next call.
    fn rest<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        guarded(|| match &self.reading {
            Reading::Here { source, pull } => Self::rest_here(py, source, pull),
            Reading::Decoded { inner, .. } => Self::rest_decoded(py, inner),
        })
    }

    /// Shows the garbage collector a source that keeps its own frames.
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        match &self.reading {
            Reading::Here { source, .. } => visit.call(source),
            Reading::Decoded { source, .. } => visit.call(&**source),
        }
    }

    /// The next record's bytes, or the oversize, malformed or cut frame that stands in for one.
    fn __next__<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        if let Reading::Here { pull, .. } = &self.reading
            && let Ok(mut held) = reader_locked(pull)
            && let Some(item) = held.ready.pop_front()
        {
            return Ok(Some(item.into_bound(py)));
        }
        guarded(|| match &self.reading {
            Reading::Here { source, pull } => Self::next_here(py, source, pull),
            Reading::Decoded { inner, .. } => Self::next_decoded(py, &mut *reader_locked(inner)?),
        })
    }
}

/// The frames of `source`, a file object read in chunks, with `split`'s settings.
///
/// A source that raises from `read()` raises from the next item, and the next item reads again.
/// So does one whose `read()` gives `None`, as `BlockingIOError`.
#[pyfunction]
#[pyo3(signature = (
    source, split=None, *, max_bytes=None, carriage_returns=None, max_frame_bytes=None,
    strip_bom=None, encoding=None, keep_head=None, max_depth=None, max_values=None,
))]
#[allow(
    clippy::too_many_arguments,
    reason = "one keyword argument a setting, as Python callers write them"
)]
fn frames(
    source: &Bound<'_, PyAny>,
    split: Option<&str>,
    max_bytes: Option<usize>,
    carriage_returns: Option<&str>,
    max_frame_bytes: Option<usize>,
    strip_bom: Option<bool>,
    encoding: Option<&str>,
    keep_head: Option<usize>,
    max_depth: Option<usize>,
    max_values: Option<usize>,
) -> PyResult<Frames> {
    guarded(|| {
        let config = StreamKw {
            split,
            max_bytes,
            carriage_returns,
            max_frame_bytes,
            strip_bom,
            encoding,
            keep_head,
            max_depth,
            max_values,
        }
        .config()?;
        if !source.hasattr("read")? {
            return Err(PyTypeError::new_err("source needs a read() method"));
        }
        if config.encoding == StreamEncoding::Utf8 {
            return Ok(Frames {
                reading: Reading::Here {
                    source: source.clone().unbind(),
                    pull: Mutex::new(Pull {
                        state: ScanState::new(&config),
                        ready: VecDeque::new(),
                        done: false,
                    }),
                },
            });
        }
        // The core gives a split it refuses as the stream's first item.
        if let Some(Err(why)) = grippo::framing::frames(&b""[..], &config).next() {
            return Err(PyValueError::new_err(why.to_string()));
        }
        let source = Arc::new(source.clone().unbind());
        let reader = Source {
            file: Arc::clone(&source),
            chunk: Vec::new(),
            at: 0,
        };
        Ok(Frames {
            reading: Reading::Decoded {
                source,
                inner: Mutex::new(Decoded {
                    ready: VecDeque::new(),
                    frames: grippo::framing::frames(reader, &config),
                }),
            },
        })
    })
}

/// One record a framer made, with what it sits inside.
#[pyclass(frozen, module = "grippo.framing")]
struct Frame {
    #[pyo3(get)]
    bytes: Py<PyBytes>,
    context: Vec<(String, Py<PyBytes>)>,
}

#[pymethods]
impl Frame {
    #[new]
    #[pyo3(signature = (bytes, context=None))]
    fn new(bytes: Bound<'_, PyBytes>, context: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let context = context
            .map(|d| {
                let entries = entries(d, usize::MAX).0.into_iter();
                entries
                    .map(|(k, v)| Ok((k.extract::<String>()?, v.cast_into::<PyBytes>()?.unbind())))
                    .collect::<PyResult<Vec<_>>>()
            })
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            bytes: bytes.unbind(),
            context,
        })
    }

    /// Shows the garbage collector a `bytes` subclass that keeps its own frame.
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        visit.call(&self.bytes)?;
        self.context
            .iter()
            .try_for_each(|(_, value)| visit.call(value))
    }

    /// What the record sits inside, by name: an OTLP record's `resource` and `scope`, each as
    /// the bytes the framing read them as. Empty for every other framing.
    #[getter]
    fn context<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        for (name, value) in &self.context {
            dict.set_item(name, value.bind(py))?;
        }
        Ok(dict)
    }

    fn __getnewargs__<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyDict>)> {
        Ok((self.bytes.bind(py).clone(), self.context(py)?))
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let bytes = self.bytes.bind(py).repr()?;
        Ok(format!(
            "Frame({bytes}, context={})",
            self.context(py)?.repr()?
        ))
    }
}

impl Frame {
    fn of(py: Python<'_>, frame: &RustFrame<'_>) -> Self {
        Self {
            bytes: PyBytes::new(py, &frame.bytes).unbind(),
            context: frame
                .context
                .iter()
                .map(|(name, bytes)| ((*name).to_owned(), PyBytes::new(py, bytes).unbind()))
                .collect(),
        }
    }
}

/// What a framing plan keeps between one source's inputs.
#[pyclass(frozen, module = "grippo.framing")]
pub struct FrameState {
    inner: Serial<RustFrameState>,
}

#[pymethods]
impl FrameState {
    #[new]
    fn new() -> Self {
        Self {
            inner: Serial::new(RustFrameState::default()),
        }
    }

    const fn __repr__(&self) -> &'static str {
        "FrameState()"
    }
}

/// When an input arrived: now, or `seconds` on a clock the caller reads, which never goes back.
pub fn instant(seconds: Option<f64>) -> PyResult<Instant> {
    static ANCHOR: OnceLock<Instant> = OnceLock::new();
    let Some(seconds) = seconds else {
        return Ok(Instant::now());
    };
    let since = Duration::try_from_secs_f64(seconds)
        .map_err(|e| PyValueError::new_err(format!("now: {e}")))?;
    ANCHOR
        .get_or_init(Instant::now)
        .checked_add(since)
        .ok_or_else(|| PyValueError::new_err("now: out of range"))
}

/// The error for a framer's failure, holding the frames made before it.
fn frame_error(e: &RustFrameError, frames: Py<PyList>) -> PyErr {
    let (kind, offset, length, limit) = match *e {
        RustFrameError::Malformed { offset, .. } => ("malformed", Some(offset), None, None),
        RustFrameError::Truncated { len } => ("truncated", None, Some(len), None),
        RustFrameError::TooLong { len, max } => ("too_long", None, Some(len), Some(max)),
        RustFrameError::TooMany { max } => ("too_many", None, None, Some(max)),
        RustFrameError::TooManyGroups { max } => ("too_many_groups", None, None, Some(max)),
        _ => ("other", None, None, None),
    };
    classed(
        FrameError::new_err((e.to_string(), kind, offset, length, limit, frames)),
        e,
    )
}

/// The frames as a list, or the error that came with them.
pub fn frames_or_error<'py>(
    py: Python<'py>,
    frames: &[RustFrame<'_>],
    result: Result<(), RustFrameError>,
) -> PyResult<Bound<'py, PyList>> {
    let objects = frames
        .iter()
        .map(|f| Ok(Bound::new(py, Frame::of(py, f))?.into_any()))
        .collect::<PyResult<Vec<_>>>()?;
    let list = PyList::new(py, objects)?;
    match result {
        Ok(()) => Ok(list),
        Err(e) => Err(frame_error(&e, list.unbind())),
    }
}

/// The records as a list of `bytes`, or the error that came with them.
fn bytes_or_error<'py>(
    py: Python<'py>,
    frames: &[RustFrame<'_>],
    result: Result<(), RustFrameError>,
) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::new(py, frames.iter().map(|f| PyBytes::new(py, &f.bytes)))?;
    match result {
        Ok(()) => Ok(list),
        Err(e) => Err(frame_error(&e, list.unbind())),
    }
}

/// The records `run` frames `input` into, over `state` or one used once, as the list `list` makes.
pub fn framed<'py>(
    input: &Bound<'py, PyAny>,
    state: Option<&Bound<'py, FrameState>>,
    now: Option<f64>,
    run: impl for<'a> FnOnce(
        &'a [u8],
        &mut RustFrameState,
        Instant,
        &mut Vec<RustFrame<'a>>,
    ) -> Result<(), RustFrameError>
    + Send,
    list: fn(
        Python<'py>,
        &[RustFrame<'_>],
        Result<(), RustFrameError>,
    ) -> PyResult<Bound<'py, PyList>>,
) -> PyResult<Bound<'py, PyList>> {
    let py = input.py();
    let data = bytes_of(input)?;
    let at = instant(now)?;
    let work = |state: &mut RustFrameState| {
        let mut out = Vec::new();
        let result = run(&data, state, at, &mut out);
        (out, result)
    };
    let (out, result) = match state {
        Some(shared) => shared.get().inner.with(py, data.len(), work),
        None => detached_over(py, data.len(), || work(&mut RustFrameState::default())),
    };
    list(py, &out, result)
}

/// The records `run` releases from `state`, as `Frame`s.
pub fn released<'py>(
    py: Python<'py>,
    state: &Bound<'py, FrameState>,
    run: impl FnOnce(&mut RustFrameState, &mut Vec<RustFrame<'static>>) -> Result<(), RustFrameError>
    + Send,
) -> PyResult<Bound<'py, PyList>> {
    let mut out = Vec::new();
    let held = &state.get().inner;
    let result = held.with(py, 0, |state| run(state, &mut out));
    frames_or_error(py, &out, result)
}

/// A framing config built once and shared, with a `FrameState` for each source it frames.
#[pyclass(frozen, module = "grippo.framing")]
struct FramingPlan {
    plan: RustPlan,
}

#[pymethods]
impl FramingPlan {
    #[new]
    #[pyo3(signature = (config, *, max_records=None, max_groups=None))]
    fn new(
        config: &Bound<'_, PyAny>,
        max_records: Option<usize>,
        max_groups: Option<usize>,
    ) -> PyResult<Self> {
        guarded(|| {
            let config: FramingConfig =
                pythonize::depythonize(config).map_err(|e| PyValueError::new_err(e.to_string()))?;
            let mut plan =
                RustPlan::new(config).map_err(|e| PyValueError::new_err(e.to_string()))?;
            let nonzero = |name: &str, n: usize| {
                NonZeroUsize::new(n)
                    .ok_or_else(|| PyValueError::new_err(format!("{name} must be at least 1")))
            };
            if let Some(n) = max_records {
                plan = plan.with_max_records(nonzero("max_records", n)?);
            }
            if let Some(n) = max_groups {
                plan = plan.with_max_groups(nonzero("max_groups", n)?);
            }
            Ok(Self { plan })
        })
    }

    /// The config the plan was built from, as a dict.
    #[getter]
    fn config<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        pythonize::pythonize(py, self.plan.config())
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// The most records one input of a whole-document framing makes.
    #[getter]
    fn max_records(&self) -> usize {
        self.plan.max_records().get()
    }

    /// The most OTLP resources and scopes, together, one export holds.
    #[getter]
    fn max_groups(&self) -> usize {
        self.plan.max_groups().get()
    }

    /// The records `input` finishes, as `Frame`s.
    ///
    /// `state` is what the framing keeps between one source's inputs, and `None` frames the
    /// input alone. `now` is when the input arrived, in seconds on a clock that never goes back.
    #[pyo3(signature = (input, state=None, *, now=None))]
    fn frame<'py>(
        &self,
        input: &Bound<'py, PyAny>,
        state: Option<&Bound<'py, FrameState>>,
        now: Option<f64>,
    ) -> PyResult<Bound<'py, PyList>> {
        guarded(|| {
            let plan = &self.plan;
            framed(
                input,
                state,
                now,
                |data, state, at, out| plan.frame(data, state, at, out),
                frames_or_error,
            )
        })
    }

    /// [`Self::frame`] with each record as its `bytes` and no context, which costs no `Frame` a record.
    #[pyo3(signature = (input, state=None, *, now=None))]
    fn frame_bytes<'py>(
        &self,
        input: &Bound<'py, PyAny>,
        state: Option<&Bound<'py, FrameState>>,
        now: Option<f64>,
    ) -> PyResult<Bound<'py, PyList>> {
        guarded(|| {
            let plan = &self.plan;
            framed(
                input,
                state,
                now,
                |data, state, at, out| plan.frame(data, state, at, out),
                bytes_or_error,
            )
        })
    }

    /// The records held past their wait, when `now` is `timeout_ms` after their last line.
    #[pyo3(signature = (state, *, now=None))]
    fn flush<'py>(
        &self,
        py: Python<'py>,
        state: &Bound<'py, FrameState>,
        now: Option<f64>,
    ) -> PyResult<Bound<'py, PyList>> {
        guarded(|| {
            let at = instant(now)?;
            released(py, state, |held, out| {
                self.plan.flush(held, at, out);
                Ok(())
            })
        })
    }

    /// Every record the framing holds, at the end of a stream, and `state` ready for a new one.
    ///
    /// Raises `FrameError` for a stream that ended inside a frame, with the records released.
    fn finish<'py>(
        &self,
        py: Python<'py>,
        state: &Bound<'py, FrameState>,
    ) -> PyResult<Bound<'py, PyList>> {
        guarded(|| released(py, state, |held, out| self.plan.finish(held, out)))
    }
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<OversizeFrame>() <= 16);
const _: () = assert!(std::mem::align_of::<MalformedFrame>() <= 16);
const _: () = assert!(std::mem::align_of::<CutFrame>() <= 16);
const _: () = assert!(std::mem::align_of::<Scanner>() <= 16);
const _: () = assert!(std::mem::align_of::<Writer>() <= 16);
const _: () = assert!(std::mem::align_of::<Frames>() <= 16);
const _: () = assert!(std::mem::align_of::<Frame>() <= 16);
const _: () = assert!(std::mem::align_of::<FrameState>() <= 16);
const _: () = assert!(std::mem::align_of::<FramingPlan>() <= 16);
