// Project:   grippo
// File:      crates/grippo/tests/hostile_input.rs
// Purpose:   Hostile input through each entry point, on a worker's stack, with its bytes counted
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each row runs on a thread with the 2 MiB stack a tokio worker gets, so a
//! recursion with no bound aborts the test process instead of passing. A row
//! passes when its call returns, `Ok` or a typed `Err`, and the bytes it
//! allocated stay under the bound the row states.

#![allow(unsafe_code, reason = "a counting global allocator over System")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test setup"
)]
#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok patterns are `%{NAME:field}`"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fmt::Debug;
use std::sync::Arc;

thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

/// [`System`], counting the bytes each thread asks it for.
struct Counting;

fn count(bytes: usize) {
    let _ = ALLOCATED.try_with(|n| n.set(n.get().saturating_add(bytes)));
}

// SAFETY: every call goes to `System` unchanged, and counting allocates nothing.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: the caller's contract for `alloc` is passed on as it came.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: the caller's contract for `alloc_zeroed` is passed on as it came.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `System`, as every allocation here does.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size);
        // SAFETY: the caller's contract for `realloc` is passed on as it came.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// The stack a tokio worker and `std::thread::spawn` get.
const WORKER_STACK: usize = 2 << 20;

/// `call` run on a thread with [`WORKER_STACK`], and the bytes it allocated
/// there, or the row's name if it panicked. A stack overflow aborts the
/// process.
fn try_on_worker<T: Send + 'static>(
    row: &str,
    call: impl FnOnce() -> T + Send + 'static,
) -> Result<(T, usize), String> {
    std::thread::Builder::new()
        .name(row.to_owned())
        .stack_size(WORKER_STACK)
        .spawn(move || {
            let before = ALLOCATED.with(Cell::get);
            let out = call();
            (out, ALLOCATED.with(Cell::get) - before)
        })
        .unwrap()
        .join()
        .map_err(|_| format!("{row}: panicked"))
}

fn on_worker<T: Send + 'static>(
    row: &str,
    call: impl FnOnce() -> T + Send + 'static,
) -> (T, usize) {
    try_on_worker(row, call).unwrap_or_else(|broke| panic!("{broke}"))
}

/// What a parser may allocate on any input, however short: its setup.
const SETUP: usize = 64 << 10;

/// One hostile row: its name, its input, the allocation bound as a multiple
/// of the input's length, and a floor, [`SETUP`] or a fixed cap.
#[derive(Clone)]
struct Row {
    name: &'static str,
    input: Arc<[u8]>,
    per_byte: usize,
    floor: usize,
}

impl Row {
    fn new(name: &'static str, input: impl Into<Vec<u8>>, per_byte: usize) -> Self {
        let input: Vec<u8> = input.into();
        Self {
            name,
            input: input.into(),
            per_byte,
            floor: SETUP,
        }
    }

    const fn floor(mut self, floor: usize) -> Self {
        self.floor = floor;
        self
    }

    fn bound(&self) -> usize {
        (self.per_byte * self.input.len()).max(self.floor)
    }

    /// `call` over the row's input on a worker, named `label` and the row's
    /// name: what it returned, or how it panicked or broke its bound.
    fn try_run<T: Send + Debug + 'static>(
        &self,
        label: &str,
        call: impl FnOnce(&[u8]) -> T + Send + 'static,
    ) -> Result<T, String> {
        let (bound, input) = (self.bound(), Arc::clone(&self.input));
        let (name, len) = (format!("{label}{}", self.name), input.len());
        let (out, used) = try_on_worker(&name, move || call(&input))?;
        eprintln!("hostile {name}: {len} bytes in, {used} allocated, bound {bound}, {out:?}");
        if used > bound {
            return Err(format!("{name}: {used} bytes allocated, bound {bound}"));
        }
        Ok(out)
    }

    fn run<T: Send + Debug + 'static>(&self, call: impl FnOnce(&[u8]) -> T + Send + 'static) -> T {
        self.try_run("", call)
            .unwrap_or_else(|broke| panic!("{broke}"))
    }
}

/// An error when `work` at 8 times the size costs more than 12 times the
/// instructions it costs at the size, net of the empty input: linear work
/// costs 8 times, work that rereads its input from each position 64. Prints
/// and passes where the kernel gives no full count.
fn linear(name: &str, work: impl Fn(usize), size: usize) -> Result<(), String> {
    let count = |n: usize| grippo_testkit::instructions::user_instructions(|| work(n));
    work(0);
    let counted = (|| Ok::<_, String>((count(0)?, count(size)?, count(8 * size)?)))();
    let (base, once, eight) = match counted {
        Ok(counts) => counts,
        Err(why) => {
            eprintln!("hostile {name}: no instruction count, {why}");
            return Ok(());
        }
    };
    let (once, eight) = (once.saturating_sub(base), eight.saturating_sub(base));
    eprintln!(
        "hostile {name}: {once} instructions at {size}, {eight} at {}",
        8 * size
    );
    if eight > 12 * once + 10_000 {
        return Err(format!(
            "{name}: {once} instructions at {size}, {eight} at 8x"
        ));
    }
    Ok(())
}

fn grows_linearly(name: &str, work: impl Fn(usize), size: usize) {
    linear(name, work, size).unwrap_or_else(|broke| panic!("{broke}"));
}

/// `open` nested `n` times around `inner`, closed by `close`.
fn nested(open: &str, n: usize, inner: &str, close: &str) -> Vec<u8> {
    let mut out = String::with_capacity((open.len() + close.len()) * n + inner.len());
    for _ in 0..n {
        out.push_str(open);
    }
    out.push_str(inner);
    for _ in 0..n {
        out.push_str(close);
    }
    out.into_bytes()
}

/// A GELF record whose additional field `_a` nests `n` objects deep.
#[cfg(feature = "format-gelf")]
fn deep_gelf(n: usize) -> Vec<u8> {
    let mut out = br#"{"version":"1.1","host":"h","short_message":"x","_a":"#.to_vec();
    out.extend(nested(r#"{"a":"#, n, "1", "}"));
    out.push(b'}');
    out
}

/// Deep JSON through GELF and through `auto` over the stock formats: a typed
/// answer on a worker's stack, never an overflow.
#[cfg(all(feature = "format-gelf", feature = "format-ndjson"))]
#[test]
fn deep_json_returns_on_a_worker_stack() {
    use grippo::format::Formats;
    use grippo::format::gelf::Gelf;
    use grippo::parse::{Fields, ParseConfig, ParsePlan, Parsed, Parser};

    let rows = || {
        [
            Row::new("gelf 65 levels", deep_gelf(65), 16),
            Row::new("gelf 200,000 levels", deep_gelf(200_000), 16),
            Row::new("ndjson 200,000 arrays", nested("[", 200_000, "1", "]"), 16),
            Row::new(
                "gelf 200,000 levels, never closed",
                deep_gelf(200_000)[..1_000_000].to_vec(),
                16,
            ),
        ]
    };
    for row in rows() {
        let got = row.run(|input| {
            let mut out = Fields::new();
            Gelf::new().parse(input, &mut out).map(|p| (p, out.len()))
        });
        // Past 64 levels is a limit error, and an array isn't GELF at all.
        assert!(!matches!(got, Ok((Parsed::Done, _))), "{got:?}");
    }
    // The floor is the stock plan's compile, which the row counts too.
    for row in rows() {
        row.floor(1 << 20).run(|input| {
            let config = ParseConfig::from_chain("auto").unwrap();
            let plan = ParsePlan::compile(&config, &Formats::stock()).unwrap();
            let mut out = Fields::new();
            plan.parse(input, &mut out).status
        });
    }
}

/// Definitions that double at every level, or nest past the depth limit, are
/// refused at build with a typed error, and the build allocates a bounded
/// multiple of the 1 MiB expansion cap.
#[cfg(feature = "grok")]
#[test]
fn grok_expansion_is_bounded() {
    use grippo::grok::{Dialect, Grok, Library, expand};

    fn doubling(leaf: &str) -> Library {
        let mut lib = Library::empty();
        for k in 0..40 {
            lib.add(format!("A{k}"), format!("%{{A{}}}%{{A{}}}", k + 1, k + 1));
        }
        lib.add("A40", leaf.to_owned());
        lib
    }
    let chain = || {
        let mut lib = Library::empty();
        lib.add("D0", "a");
        for k in 1..=10_000 {
            lib.add(format!("D{k}"), format!("%{{D{}}}", k - 1));
        }
        lib
    };
    let cycle = || {
        let mut lib = Library::empty();
        lib.add("C0", "%{C1}");
        lib.add("C1", "%{C0}");
        lib
    };
    let cases: [(&'static str, &'static str, fn() -> Library); 5] = [
        ("doubling to 2^40 bytes", "%{A0}", || doubling("x")),
        ("doubling to an empty leaf", "%{A0}", || doubling("")),
        ("doubling with captures", "%{A0:f}", || doubling("x")),
        ("a chain 10,000 deep", "%{D10000}", chain),
        ("a cycle", "%{C0}", cycle),
    ];
    // The pattern lowers through `expand` and through the builder: 64 MiB is
    // the 1 MiB cap with room for the doubling growth of every buffer.
    for (name, pattern, lib) in cases {
        let built = Row::new(name, pattern, 0).floor(64 << 20).run(move |p| {
            let p = std::str::from_utf8(p).unwrap();
            Grok::builder("grok:hostile")
                .pattern(p)
                .library(lib())
                .build()
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
        assert!(built.is_err(), "{name}");
        let expanded = Row::new(name, pattern, 0).floor(64 << 20).run(move |p| {
            let p = std::str::from_utf8(p).unwrap();
            expand(p, &lib(), Dialect::Rust).map(|e| e.regex.len())
        });
        assert!(expanded.is_err(), "{name}");
    }
}

/// A plan's limits: a `max_depth` past 64 is refused before anything is
/// sized from it, and `max_invocations` at its largest still stops a nested
/// `auto*` at `max_depth`.
#[cfg(all(feature = "format-ndjson", feature = "decode-base64"))]
#[test]
fn plan_limits_are_bounded() {
    use grippo::format::Formats;
    use grippo::parse::{Fields, ParseConfig, ParsePlan, PlanError};

    for depth in [65, 1_000_000_000_000, usize::MAX] {
        let (got, used) = on_worker("max_depth", move || {
            let mut config = ParseConfig::from_chain("auto").unwrap();
            config.max_depth = depth;
            ParsePlan::compile(&config, &Formats::stock()).map(|_| ())
        });
        assert!(
            matches!(
                got,
                Err(PlanError::OverLimit {
                    key: "max_depth",
                    ..
                })
            ),
            "{depth}: {got:?}"
        );
        assert!(used < 1 << 20, "{depth}: {used} bytes");
    }
    // base64 of base64 ... of a JSON record, 40 deep.
    let mut record = br#"{"a":1}"#.to_vec();
    for _ in 0..40 {
        record = base64_encode(&record);
    }
    let row = Row::new("auto* over 40 layers of base64", record, 64).floor(1 << 20);
    row.run(|input| {
        let mut config = ParseConfig::from_chain("auto*").unwrap();
        config.max_depth = 64;
        config.max_invocations = usize::MAX;
        let plan = ParsePlan::compile(&config, &Formats::stock()).unwrap();
        let mut out = Fields::new();
        plan.parse(input, &mut out).status
    });
}

#[cfg(all(feature = "format-ndjson", feature = "decode-base64"))]
fn base64_encode(bytes: &[u8]) -> Vec<u8> {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ABC[(n >> (18 - 6 * i)) as usize & 63]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

/// A `kv` line of `n` distinct keys.
#[cfg(feature = "format-kv")]
fn many_keys(n: usize) -> Vec<u8> {
    let keys: Vec<String> = (0..n).map(|k| format!("k{k}=1")).collect();
    keys.join(" ").into_bytes()
}

/// A record of 50,000 distinct names walked through a layered record: every
/// field is visited once, and the walk allocates in proportion to the line.
/// Its instructions at 50,000 and 400,000 keys are the `fields-walk` arms of
/// the `instr_hostile` example.
#[cfg(all(feature = "format-kv", feature = "record"))]
#[test]
fn a_walk_over_many_fields_is_linear() {
    use grippo::format::Formats;
    use grippo::record::{LayerCache, LayerPlan, Walk};

    for (name, keys) in [("kv 50,000 keys", 50_000), ("kv 5,000 keys", 5_000)] {
        let visited = Row::new(name, many_keys(keys), 64).run(|line| {
            let layers = LayerPlan::from_chain("kv", &Formats::stock()).unwrap();
            let cache = LayerCache::new();
            let layered = layers.open(line, &cache).unwrap();
            let mut visited = 0_usize;
            layered.walk(|_| visited += 1).map(|()| visited)
        });
        assert_eq!(visited, Ok(keys), "{name}");
    }
    let layers = LayerPlan::from_chain("kv", &Formats::stock()).unwrap();
    let lines: Vec<Vec<u8>> = [0, 5_000, 40_000].map(many_keys).into();
    grows_linearly(
        "kv walk",
        |n| {
            let line = &lines[[0, 5_000, 40_000].iter().position(|&k| k == n).unwrap()];
            let cache = LayerCache::new();
            if let Ok(layered) = layers.open(line, &cache) {
                let _ = layered.walk(|_| {});
            }
        },
        5_000,
    );
}

/// The records a push scanner reads from `stream`, handed it one more byte
/// at a time, then told the input has ended.
#[cfg(feature = "framing")]
fn pushed(config: &grippo::framing::StreamConfig, stream: &[u8]) -> Vec<usize> {
    use grippo::framing::{ScanStep, Scanner};

    let mut scanner = Scanner::new(config);
    let (mut start, mut records) = (0, Vec::new());
    let mut step = |buf: &[u8], eof: bool| {
        let step = scanner.next(buf, eof);
        if let ScanStep::Record { record, .. } = &step {
            records.push(record.len());
        }
        (step == ScanStep::Need, step.consume(buf))
    };
    for end in 1..=stream.len() {
        start += step(&stream[start..end], false).1;
    }
    while start < stream.len() {
        let (need, took) = step(&stream[start..], true);
        if need || took == 0 {
            break;
        }
        start += took;
    }
    records
}

/// The frames the pull reader reads from `stream`, its buffer filled one
/// byte at a time.
#[cfg(feature = "framing")]
fn pulled(config: &grippo::framing::StreamConfig, stream: &[u8]) -> std::io::Result<usize> {
    use grippo::framing::{StreamFrame, frames};

    let reader = std::io::BufReader::with_capacity(1, stream);
    let read: Vec<StreamFrame<Vec<u8>>> = frames(reader, config).collect::<Result<_, _>>()?;
    Ok(read.len())
}

/// A run of ASCII digits that never ends, arriving one byte at a time, read
/// as an octet count by the push scanner and the pull reader. Past the 20
/// digits a `u64` count holds it is a line, and each byte costs the same
/// however long the run, as the `octet-digits` arms of `instr_hostile` show.
#[cfg(feature = "framing")]
#[test]
fn an_endless_octet_count_is_a_line() {
    use grippo::framing::{StreamConfig, StreamSplit};

    fn config() -> StreamConfig {
        let mut config = StreamConfig::default();
        config.split = StreamSplit::OctetCounted;
        config
    }
    let then_a_frame = |n: usize| {
        let mut stream = vec![b'7'; n];
        stream.extend_from_slice(b"\n5 <1>ab");
        stream
    };
    // The pull reader holds a frame up to the 1 MiB cap, so 8 bytes a byte.
    let rows = || {
        [
            Row::new("20 digits", vec![b'9'; 20], 8),
            Row::new("21 digits", vec![b'9'; 21], 8),
            Row::new("64 KiB of digits", vec![b'7'; 64 << 10], 8),
            Row::new("64 KiB of digits then a frame", then_a_frame(64 << 10), 8),
        ]
    };
    for row in rows() {
        let records = row.run(|stream| pushed(&config(), stream));
        assert!(!records.is_empty(), "the digits read as a line");
    }
    for row in rows() {
        let got = row.run(|stream| pulled(&config(), stream));
        assert!(matches!(got, Ok(n) if n >= 1), "{got:?}");
    }
    let digits = vec![b'7'; 32 << 10];
    grows_linearly(
        "octet digits pushed",
        |n| drop(pushed(&config(), &digits[..n])),
        4 << 10,
    );
    grows_linearly(
        "octet digits pulled",
        |n| drop(pulled(&config(), &digits[..n])),
        4 << 10,
    );
}

/// `bytes` gzipped.
#[cfg(feature = "decode-gzip")]
fn gzipped(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;

    let mut out = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    out.write_all(bytes).unwrap();
    out.finish().unwrap()
}

/// A protobuf message holding field 1 as a message, `n` deep.
#[cfg(feature = "parse")]
fn nested_protobuf(n: usize) -> Vec<u8> {
    let mut out = vec![0x08, 0x01];
    for _ in 0..n {
        let mut head = vec![0x0a];
        let mut len = out.len();
        while len >= 0x80 {
            head.push(u8::try_from(len & 0x7f).unwrap() | 0x80);
            len >>= 7;
        }
        head.push(u8::try_from(len).unwrap());
        head.extend_from_slice(&out);
        out = head;
    }
    out
}

/// A YAML document whose aliases expand to 9 to the power 10 strings.
#[cfg(feature = "parse")]
fn yaml_alias_bomb() -> Vec<u8> {
    let mut lines = vec![format!("a0: &a0 [{}]", ["lol"; 9].join(","))];
    for k in 1..10 {
        let refs = vec![format!("*a{}", k - 1); 9].join(",");
        lines.push(format!("a{k}: &a{k} [{refs}]"));
    }
    lines.join("\n").into_bytes()
}

/// An XML document whose entities expand to 10 to the power 9 strings.
#[cfg(feature = "parse")]
fn xml_entity_bomb() -> Vec<u8> {
    let mut lines = vec![
        r#"<?xml version="1.0"?>"#.to_owned(),
        "<!DOCTYPE lolz [".to_owned(),
        r#"<!ENTITY lol0 "lol">"#.to_owned(),
    ];
    for k in 1..10 {
        let refs = format!("&lol{};", k - 1).repeat(10);
        lines.push(format!(r#"<!ENTITY lol{k} "{refs}">"#));
    }
    lines.push("]>".to_owned());
    lines.push("<lolz>&lol9;</lolz>".to_owned());
    lines.join("\n").into_bytes()
}

/// Every hostile row a reader gets, built from its size.
#[cfg(feature = "parse")]
fn hostile_data() -> Vec<Row> {
    let deep = |prefix: &str, n| [prefix.as_bytes(), &nested("[", n, "1", "]")[..]].concat();
    let then = |head: &[u8], byte, n| [head, &vec![byte; n][..]].concat();
    let mut rows = vec![
        Row::new("1 MiB of [", vec![b'['; 1 << 20], 64),
        Row::new(
            "200,000 nested objects",
            nested(r#"{"a":"#, 200_000, "1", "}"),
            64,
        ),
        Row::new(
            "100,000 nested elements",
            nested("<a>", 100_000, "x", "</a>"),
            64,
        ),
        Row::new("an XML entity bomb", xml_entity_bomb(), 64),
        Row::new("a YAML alias bomb", yaml_alias_bomb(), 64),
        Row::new("YAML flows 100,000 deep", deep("a: ", 100_000), 64),
        Row::new("TOML arrays 100,000 deep", deep("a = ", 100_000), 64),
        Row::new(
            "a TOML key of 100,000 parts",
            format!("{}b = 1", "a.".repeat(100_000)),
            64,
        ),
        Row::new("1 MiB of msgpack fixarrays", then(&[], 0x91, 1 << 20), 64),
        Row::new(
            "a msgpack array32 claiming 4G",
            [0xdd, 0xff, 0xff, 0xff, 0xff, 0xc0],
            64,
        ),
        Row::new(
            "1M msgpack nils",
            then(&[0xdd, 0x00, 0x10, 0x00, 0x00], 0xc0, 1 << 20),
            64,
        ),
        Row::new("protobuf 200 messages deep", nested_protobuf(200), 64),
        Row::new(
            "a raw snappy block claiming 16 MiB",
            [0x80, 0x80, 0x80, 0x08, 0x00],
            64,
        ),
        Row::new("a 1 MiB line", vec![b'a'; 1 << 20], 64),
        Row::new("kv quotes that never close", "k=\"v ".repeat(50_000), 64),
        Row::new("csv quotes that never close", "\"a,".repeat(100_000), 64),
        Row::new(
            "syslog SD that never closes",
            format!("<1>1 - - - - - {}", "[a b=\"".repeat(50_000)),
            64,
        ),
        Row::new("1 MiB of backslashes", then(b"CEF:0|", b'\\', 1 << 20), 64),
        Row::new("64 KiB of 0xff", vec![0xff; 64 << 10], 64),
        Row::new("64 KiB of NUL", vec![0; 64 << 10], 64),
    ];
    #[cfg(feature = "format-kv")]
    rows.push(Row::new("50,000 kv keys", many_keys(50_000), 64));
    #[cfg(feature = "decode-gzip")]
    rows.push(
        Row::new("a gzip of 64 MiB of zeros", gzipped(&vec![0; 64 << 20]), 0).floor(64 << 20),
    );
    rows
}

/// The committed suites (`JSONTestSuite`, yaml-test-suite, toml-test,
/// msgpack-test-suite, the Big List of Naughty Strings, the XML documents),
/// each record also with a 0xff in the middle and cut in half. The W3C XML
/// conformance suite (<https://www.w3.org/XML/Test/>) can't be committed under
/// its licence, so `GRIPPO_XMLCONF` names an unpacked copy to add its files.
#[cfg(feature = "parse")]
fn corpus_records() -> Vec<Vec<u8>> {
    let tags = [
        "json-suite",
        "yaml",
        "toml-invalid",
        "toml-valid",
        "msgpack",
        "naughty",
        "xml",
        "mixed",
    ];
    let mut whole = Vec::new();
    grippo_testkit::corpus::for_each_record_of(&tags, |r| whole.push(r.bytes.to_vec()));
    if let Some(dir) = std::env::var_os("GRIPPO_XMLCONF") {
        let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir)];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "xml") {
                    whole.push(std::fs::read(path).unwrap());
                }
            }
        }
    }
    eprintln!("hostile corpus: {} records", whole.len());
    let mut out = Vec::with_capacity(3 * whole.len());
    for bytes in whole {
        let half = bytes.len() / 2;
        out.push([&bytes[..half], b"\xff", &bytes[half..]].concat());
        out.push(bytes[..half].to_vec());
        out.push(bytes);
    }
    assert!(out.len() > 3_000, "{} corpus records", out.len());
    out
}

/// The hostile rows that grow with a length `n`, for the step bound.
#[cfg(feature = "parse")]
fn sized_data() -> [(&'static str, fn(usize) -> Vec<u8>); 10] {
    [
        ("[", |n| vec![b'['; n]),
        ("nested objects", |n| nested(r#"{"a":"#, n / 6, "1", "}")),
        ("nested elements", |n| nested("<a>", n / 7, "x", "</a>")),
        ("unclosed kv quotes", |n| {
            "k=\"v ".repeat(n / 5).into_bytes()
        }),
        ("unclosed csv quotes", |n| "\"a,".repeat(n / 3).into_bytes()),
        ("unclosed syslog SD", |n| {
            format!("<1>1 - - - - - {}", "[a b=\"".repeat(n / 6)).into_bytes()
        }),
        ("CEF backslashes", |n| {
            [&b"CEF:0|"[..], &vec![b'\\'; n]].concat()
        }),
        ("0xff", |n| vec![0xff; n]),
        ("msgpack fixarrays", |n| vec![0x91; n]),
        ("a dotted TOML key", |n| {
            format!("{}b = 1", "a.".repeat(n / 2)).into_bytes()
        }),
    ]
}

/// `row` as `chain` is allowed it, where the format's own crate needs more:
/// the `toml` crate allocates about 73 bytes a byte before it refuses a deep
/// or long document, and noyalib sets up about 340 KiB for a deep one.
#[cfg(feature = "parse")]
fn allowance(chain: &str, row: &Row) -> Row {
    match (chain, row.name) {
        ("toml", _) => Row {
            per_byte: 80,
            ..row.clone()
        },
        ("yaml", _) => row.clone().floor(512 << 10),
        _ => row.clone(),
    }
}

/// The stock formats and the parsers a caller registers by hand.
#[cfg(feature = "parse")]
#[allow(
    clippy::vec_init_then_push,
    reason = "each push sits behind its own feature"
)]
fn all_formats() -> grippo::format::Formats {
    use grippo::parse::Parser;

    let mut extra: Vec<Arc<dyn Parser>> = Vec::new();
    #[cfg(feature = "format-yaml")]
    extra.push(Arc::new(grippo::format::yaml::Yaml::new()));
    #[cfg(feature = "format-toml")]
    extra.push(Arc::new(grippo::format::toml::Toml::new()));
    #[cfg(feature = "format-msgpack")]
    extra.push(Arc::new(grippo::format::msgpack::Msgpack::new()));
    #[cfg(feature = "format-uri")]
    extra.push(Arc::new(grippo::format::uri::Uri::new()));
    #[cfg(feature = "format-query")]
    extra.push(Arc::new(grippo::format::query::Query::new()));
    #[cfg(feature = "format-prometheus")]
    extra.push(Arc::new(grippo::format::prometheus::Prometheus::new()));
    #[cfg(feature = "format-access")]
    extra.push(Arc::new(
        grippo::format::access::nginx(
            r#"$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent""#,
        )
        .unwrap(),
    ));
    let mut formats = grippo::format::Formats::stock();
    for parser in extra {
        formats.register(parser).unwrap();
    }
    formats
}

/// Each format, as a plan of that one format, and `auto*` given the hostile
/// rows and the corpus: a typed answer on a worker's stack, and allocation a
/// bounded multiple of the input, the corpus record by record.
#[cfg(feature = "parse")]
#[test]
fn every_format_returns_on_hostile_data() {
    use grippo::parse::{Fields, ParsePlan};

    let formats = all_formats();
    let mut chains: Vec<String> = formats.formats().into_iter().map(str::to_owned).collect();
    chains.extend(["auto*".to_owned(), "syslog > auto*".to_owned()]);
    let (rows, records) = (hostile_data(), Arc::new(corpus_records()));
    let total: usize = records.iter().map(Vec::len).sum();
    let (mut skipped, mut broke) = (Vec::new(), Vec::new());
    for chain in &chains {
        let plan = match ParsePlan::from_chain(chain, &formats) {
            Ok(plan) => Arc::new(plan),
            Err(e) => {
                skipped.push(format!("{chain}: {e}"));
                continue;
            }
        };
        for row in &rows {
            let plan = Arc::clone(&plan);
            let ran = allowance(chain, row).try_run(&format!("{chain} "), move |input| {
                let mut out = Fields::new();
                plan.parse(input, &mut out).status
            });
            broke.extend(ran.err());
        }
        for (shape, make) in sized_data() {
            let inputs = [0, 16 << 10, 128 << 10].map(make);
            let work = |n: usize| {
                let input = &inputs[[0, 16 << 10, 128 << 10]
                    .iter()
                    .position(|&k| k == n)
                    .unwrap()];
                let _ = plan.parse(input, &mut Fields::new());
            };
            broke.extend(linear(&format!("{chain} {shape}"), work, 16 << 10).err());
        }
        let (plan, records) = (Arc::clone(&plan), Arc::clone(&records));
        let name = format!("{chain} corpus");
        let each = allowance(chain, &Row::new("a corpus record", Vec::new(), 64));
        let ran = try_on_worker(&name, move || {
            let mut over = Vec::new();
            for (k, record) in records.iter().enumerate() {
                let before = ALLOCATED.with(Cell::get);
                let mut out = Fields::new();
                let _ = plan.parse(record, &mut out);
                drop(out);
                let used = ALLOCATED.with(Cell::get) - before;
                if used > (each.per_byte * record.len()).max(each.floor) {
                    over.push(format!("record {k}: {used} bytes for {}", record.len()));
                }
            }
            over
        });
        match ran {
            Ok((over, used)) => {
                eprintln!("hostile {name}: {total} bytes in, {used} allocated");
                broke.extend(over.into_iter().map(|o| format!("{name} {o}")));
            }
            Err(panicked) => broke.push(panicked),
        }
    }
    eprintln!("hostile formats needing settings: {skipped:?}");
    assert!(broke.is_empty(), "{broke:#?}");
}

/// An alias bomb is refused with a typed error inside the yaml allowance.
#[cfg(feature = "format-yaml")]
#[test]
fn a_yaml_alias_bomb_is_refused() {
    use grippo::format::yaml::Yaml;
    use grippo::parse::{Fields, Parser};

    let row = allowance(
        "yaml",
        &Row::new("a YAML alias bomb", yaml_alias_bomb(), 64),
    );
    let got = row.run(|input| {
        Yaml::new()
            .parse(input, &mut Fields::new())
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    assert!(got.is_err(), "{got:?}");
}
