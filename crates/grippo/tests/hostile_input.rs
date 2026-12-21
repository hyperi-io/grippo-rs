// Project:   grippo
// File:      crates/grippo/tests/hostile_input.rs
// Purpose:   Hostile input through each entry point, on a worker's stack, with its bytes counted
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each row runs on a thread with the 2 MiB stack a tokio worker gets, so a
//! recursion with no bound aborts the test process instead of passing. A row
//! passes when its call returns, `Ok` or a typed `Err`, and the most bytes it
//! held live at once stay under the bound the row states.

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
#![cfg_attr(
    not(all(
        feature = "backtracking",
        feature = "decode-base64",
        feature = "decode-gzip",
        feature = "expr",
        feature = "format-access",
        feature = "format-csv",
        feature = "format-dissect",
        feature = "format-gelf",
        feature = "format-kv",
        feature = "format-kv-patterns",
        feature = "format-msgpack",
        feature = "format-ndjson",
        feature = "format-prometheus",
        feature = "format-query",
        feature = "format-toml",
        feature = "format-uri",
        feature = "format-w3c",
        feature = "format-yaml",
        feature = "framing",
        feature = "glob",
        feature = "grok",
        feature = "parse",
        feature = "record",
        feature = "scrub-json"
    )),
    allow(
        dead_code,
        reason = "a helper's rows are gated on features this build leaves out"
    )
)]

use std::fmt::Debug;
use std::sync::Arc;

use grippo_testkit::alloc::{self, Counting};

#[global_allocator]
static COUNTING: Counting = Counting;

/// The stack a tokio worker and `std::thread::spawn` get.
const WORKER_STACK: usize = 2 << 20;

/// `call` run on a thread with [`WORKER_STACK`], and the most bytes it held
/// live there, or the row's name if it panicked. A stack overflow aborts the
/// process.
fn try_on_worker<T: Send + 'static>(
    row: &str,
    call: impl FnOnce() -> T + Send + 'static,
) -> Result<(T, usize), String> {
    std::thread::Builder::new()
        .name(row.to_owned())
        .stack_size(WORKER_STACK)
        .spawn(move || {
            let ((out, peak), requested) = alloc::requested_by(|| alloc::peak_of(call));
            (out, peak, requested)
        })
        .unwrap()
        .join()
        .map(|(out, peak, requested)| {
            eprintln!("hostile {row}: {requested} bytes requested in all");
            (out, peak)
        })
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

/// The most a grok pattern's lazy DFA cache holds, as `grok::parser` sizes it.
const GROK_CACHE: usize = 2 << 20;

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
        eprintln!("hostile {name}: {len} bytes in, peak {used}, bound {bound}, {out:?}");
        if used > bound {
            return Err(format!("{name}: peak {used} bytes, bound {bound}"));
        }
        Ok(out)
    }

    fn run<T: Send + Debug + 'static>(&self, call: impl FnOnce(&[u8]) -> T + Send + 'static) -> T {
        self.try_run("", call)
            .unwrap_or_else(|broke| panic!("{broke}"))
    }
}

/// Growth checks this process skipped for want of an instruction count.
static NO_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// An error when `work` at 8 times the size costs more than `factor` times the
/// instructions it costs at the size, net of the empty input: linear work
/// costs 8 times, work that rereads its input from each position 64, and work
/// that stops after a fixed stretch 1. Where the kernel gives no full count it
/// is skipped and counted, and with `GRIPPO_REQUIRE_PMU` set it is an error.
fn growth(name: &str, work: impl Fn(usize), size: usize, factor: u64) -> Result<(), String> {
    let count = |n: usize| grippo_testkit::instructions::user_instructions(|| work(n));
    work(0);
    let counted = (|| Ok::<_, String>((count(0)?, count(size)?, count(8 * size)?)))();
    let (base, once, eight) = match counted {
        Ok(counts) => counts,
        Err(why) if std::env::var_os("GRIPPO_REQUIRE_PMU").is_some() => {
            return Err(format!(
                "{name}: no instruction count under GRIPPO_REQUIRE_PMU, {why}"
            ));
        }
        Err(why) => {
            let skipped = NO_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            eprintln!(
                "hostile {name}: SKIPPED, no instruction count, {why}. {skipped} growth checks skipped so far"
            );
            return Ok(());
        }
    };
    let (once, eight) = (once.saturating_sub(base), eight.saturating_sub(base));
    eprintln!(
        "hostile {name}: {once} instructions at {size}, {eight} at {}",
        8 * size
    );
    if eight > factor * once + 10_000 {
        return Err(format!(
            "{name}: {once} instructions at {size}, {eight} at 8x"
        ));
    }
    Ok(())
}

/// [`growth`] with the 12 times that tells work in step with the input from
/// work that rereads it.
fn linear(name: &str, work: impl Fn(usize), size: usize) -> Result<(), String> {
    growth(name, work, size, 12)
}

/// [`growth`] with the 2 times that tells work that stops after a fixed
/// stretch of the input from work that reads on through it.
fn constant(name: &str, work: impl Fn(usize), size: usize) -> Result<(), String> {
    growth(name, work, size, 2)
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

/// Deep JSON read by path through `record::Json`, one path at a time and as a
/// plan: a typed answer on a worker's stack, never an overflow.
#[cfg(all(feature = "record", feature = "json"))]
#[test]
fn deep_json_reads_by_path_on_a_worker_stack() {
    use grippo::json::Slots;
    use grippo::record::{Json, ReadPlan, Record};

    let deep = nested(r#"{"a":"#, 100_000, "1", "}");
    let rows = [
        Row::new("object 100,000 deep", deep.clone(), 16),
        Row::new(
            "array 100,000 deep",
            [&br#"{"a":"#[..], &nested("[", 100_000, "1", "]"), b"}"].concat(),
            16,
        ),
        Row::new(
            "object 100,000 deep, never closed",
            deep[..deep.len() - 50_000].to_vec(),
            16,
        ),
    ];
    let paths: Vec<Vec<String>> = [1, 2, 1_000, 100_001]
        .map(|depth| vec!["a".to_owned(); depth])
        .into_iter()
        .chain([vec!["b".to_owned()]])
        .collect();
    for row in rows {
        let paths = paths.clone();
        row.run(move |input| {
            let record = Json::new(input);
            let alone: Vec<String> = paths
                .iter()
                .map(|path| format!("{:?}", record.find(path).map(|at| record.kind(at))))
                .collect();
            let keys: Vec<&[String]> = paths.iter().map(Vec::as_slice).collect();
            let mut planned = vec![String::new(); paths.len()];
            record.find_all_with(&ReadPlan::new(&keys), &mut Slots::new(), |i, read| {
                planned[i] = format!("{:?}", read.map(str::len));
            });
            (alone, planned)
        });
    }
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
            plan.parse(input, &mut out).status()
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
        config.max_invocations = 65_536;
        let plan = ParsePlan::compile(&config, &Formats::stock()).unwrap();
        let mut out = Fields::new();
        plan.parse(input, &mut out).status()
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

/// A raw control byte in a JSON string, in a key or a value and with or
/// without an escape beside it, is `Malformed` to the whole-record check, to
/// the walk and to the reads of the string, `plain_str` and `text`. No row
/// panics or holds more than its bound.
#[cfg(feature = "record")]
#[test]
fn a_raw_control_byte_in_a_json_string_is_an_error() {
    use std::borrow::Cow;

    use grippo::record::{Json, Miss, Record, Walk};

    let long = format!(
        "{{\"a\":\"{}\\u00e9\x1f{}\"}}",
        "w".repeat(40),
        "z".repeat(40)
    );
    // Each row: its name, its record, and whether `{"a":` and `}` wrap one string.
    let rows: Vec<(&str, Vec<u8>, bool)> = vec![
        ("a value with 0x01", b"{\"a\":\"x\x01y\"}".to_vec(), true),
        ("a value with a tab", b"{\"a\":\"x\ty\"}".to_vec(), true),
        ("a value with a NUL", b"{\"a\":\"x\0y\"}".to_vec(), true),
        (
            "a value with a control byte after an escape",
            b"{\"a\":\"\\nx\x1fy\"}".to_vec(),
            true,
        ),
        (
            "a value with a control byte before an escape",
            b"{\"a\":\"\x01\\n\"}".to_vec(),
            true,
        ),
        ("a value of 80 bytes", long.into_bytes(), true),
        ("a key with 0x01", b"{\"x\x01\":1,\"a\":2}".to_vec(), false),
        (
            "a key with a control byte after an escape",
            b"{\"\\u0078\x1f\":1,\"a\":2}".to_vec(),
            false,
        ),
    ];
    for (name, bytes, is_value) in rows {
        let got = Row::new(name, bytes, 64).run(|input| {
            let json = Json::new(input);
            let found = json.find(&["a"]).and_then(|at| json.text(at));
            let string = input
                .strip_prefix(b"{\"a\":")
                .and_then(|rest| rest.strip_suffix(b"}"))
                .and_then(|raw| std::str::from_utf8(raw).ok());
            let direct = string.map(|at| {
                let plain = json.plain_str(at).map(str::to_owned);
                (plain, json.text(at).map(Cow::into_owned))
            });
            (
                Json::is_valid(input),
                json.walk(|_| {}),
                found.map(Cow::into_owned),
                direct,
            )
        });
        let direct = is_value.then_some((None, Err(Miss::Malformed)));
        let want = (false, Err(Miss::Malformed), Err(Miss::Malformed), direct);
        assert_eq!(got, want, "{name}");
    }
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
    vec![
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
        #[cfg(feature = "format-kv")]
        Row::new("50,000 kv keys", many_keys(50_000), 64),
        #[cfg(feature = "decode-gzip")]
        Row::new("a gzip of 64 MiB of zeros", gzipped(&vec![0; 64 << 20]), 0).floor(64 << 20),
    ]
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

/// `name` as the stock factories build it from `settings`.
#[cfg(feature = "parse")]
fn configured(
    stock: &grippo::format::Formats,
    name: &str,
    settings: Option<&serde_json::Value>,
) -> Arc<dyn grippo::parse::Parser> {
    use grippo::parse::Resolve;

    stock
        .resolve(name, settings)
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The stock formats, the parsers a caller registers by hand, and an instance
/// of each format that builds only from settings.
#[cfg(feature = "parse")]
fn all_formats() -> grippo::format::Formats {
    use grippo::parse::Parser;

    let stock = grippo::format::Formats::stock();
    let extra: Vec<Arc<dyn Parser>> = vec![
        #[cfg(feature = "format-kv")]
        Arc::new(grippo::format::kv::Kv::logfmt()),
        #[cfg(feature = "grok")]
        configured(
            &stock,
            "grok:syslog",
            Some(&serde_json::json!({"patterns": [
                r"%{SYSLOGTIMESTAMP:ts} %{SYSLOGHOST:host} %{DATA:program}(?:\[%{POSINT:pid}\])?: %{GREEDYDATA:message}"
            ]})),
        ),
        #[cfg(feature = "format-otlp")]
        configured(
            &stock,
            "otlp:record",
            Some(&serde_json::json!({"message": "opentelemetry.proto.logs.v1.LogRecord"})),
        ),
        #[cfg(feature = "format-protobuf")]
        configured(
            &stock,
            "protobuf:logs",
            Some(&serde_json::json!({
                "descriptors": base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    include_bytes!("../src/sub/framing/frame/otlp_logs.binpb"),
                ),
                "message": "opentelemetry.proto.logs.v1.LogsData",
            })),
        ),
        #[cfg(feature = "decode-text")]
        configured(&stock, "charset:windows-1252", None),
        #[cfg(feature = "format-yaml")]
        Arc::new(grippo::format::yaml::Yaml::new()),
        #[cfg(feature = "format-toml")]
        Arc::new(grippo::format::toml::Toml::new()),
        #[cfg(feature = "format-msgpack")]
        Arc::new(grippo::format::msgpack::Msgpack::new()),
        #[cfg(feature = "format-uri")]
        Arc::new(grippo::format::uri::Uri::new()),
        #[cfg(feature = "format-query")]
        Arc::new(grippo::format::query::Query::new()),
        #[cfg(feature = "format-prometheus")]
        Arc::new(grippo::format::prometheus::Prometheus::new()),
        #[cfg(feature = "format-access")]
        Arc::new(
            grippo::format::access::nginx(
                r#"$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent""#,
            )
            .unwrap(),
        ),
    ];
    let mut formats = stock;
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
    use grippo::parse::{Fields, ParsePlan, PlanError, ResolveError};

    let formats = all_formats();
    let mut chains: Vec<String> = formats.formats().into_iter().map(str::to_owned).collect();
    chains.extend(["auto*".to_owned(), "syslog > auto*".to_owned()]);
    let (rows, records) = (hostile_data(), Arc::new(corpus_records()));
    let total: usize = records.iter().map(Vec::len).sum();
    let (mut skipped, mut left_out, mut broke) = (Vec::new(), Vec::new(), Vec::new());
    for chain in &chains {
        let plan = match ParsePlan::from_chain(chain, &formats) {
            Ok(plan) => Arc::new(plan),
            Err(e @ PlanError::Resolve(ResolveError::FeatureOff { .. })) => {
                left_out.push(format!("{chain}: {e}"));
                continue;
            }
            Err(e) => {
                skipped.push(format!("{chain}: {e}"));
                continue;
            }
        };
        for row in &rows {
            let plan = Arc::clone(&plan);
            let ran = allowance(chain, row).try_run(&format!("{chain} "), move |input| {
                let mut out = Fields::new();
                plan.parse(input, &mut out).status()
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
        let lazy_dfa = chain.starts_with("grok:") || chain.contains("auto");
        let ran = try_on_worker(&name, move || {
            let mut over = Vec::new();
            for (k, record) in records.iter().enumerate() {
                let peak = || {
                    alloc::peak_of(|| {
                        let _ = plan.parse(record, &mut Fields::new());
                    })
                    .1
                };
                let bound = (each.per_byte * record.len()).max(each.floor);
                let used = peak();
                if used <= bound {
                    continue;
                }
                // A grok lazy DFA's cache grows as a thread meets new states, to GROK_CACHE.
                let warm = (lazy_dfa && used <= GROK_CACHE).then(peak);
                if warm.is_none_or(|warm| warm > bound) {
                    over.push(format!(
                        "record {k}: {used} bytes for {}, {warm:?} warm",
                        record.len()
                    ));
                }
            }
            over
        });
        match ran {
            Ok((over, used)) => {
                eprintln!("hostile {name}: {total} bytes in, peak {used}");
                broke.extend(over.into_iter().map(|o| format!("{name} {o}")));
            }
            Err(panicked) => broke.push(panicked),
        }
    }
    eprintln!("hostile formats needing settings: {skipped:?}");
    eprintln!("hostile chains SKIPPED, a feature left out: {left_out:?}");
    // A format that builds only from settings runs as an instance instead.
    let unbuilt: Vec<&String> = skipped
        .iter()
        .filter(|why| {
            let format = why.split(':').next().unwrap_or_default();
            !chains.iter().any(|c| c.starts_with(&format!("{format}:")))
        })
        .collect();
    assert!(unbuilt.is_empty(), "no instance runs {unbuilt:#?}");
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

/// A coloured record with no header, as the line reads once its codes are out,
/// is refused before it is copied, whether it is read or located for a
/// write-back: the 1 MiB line is never held a second time, so the peak stays
/// at the setup the row allows. A header whose pipes a code hides or escapes
/// counts too, so each row has the pipes of a header in the line as written.
#[cfg(all(feature = "format-cef", feature = "format-leef"))]
#[test]
fn a_coloured_record_with_no_header_is_refused_before_it_is_copied() {
    use grippo::format::{cef::Cef, leef::Leef};
    use grippo::parse::{Fields, Parsed, Parser};

    let line = vec![b'a'; 1 << 20];
    let (open, close) = (&b"\x1b[32m"[..], &b"\x1b[0m"[..]);
    let cef_pipes: Vec<u8> = b"\x1b[1|".repeat(7);
    let leef_pipes: Vec<u8> = b"\x1b[1|".repeat(5);
    let rows: [(&str, &'static str, Vec<u8>); 8] = [
        (
            "cef",
            "CEF after a code, no pipes",
            [open, b"CEF:", &line].concat(),
        ),
        (
            "cef",
            "CEF with a code at the end, no pipes",
            [b"CEF:", &line[..], close].concat(),
        ),
        (
            "cef",
            "CEF with a code between a backslash and the seventh pipe",
            [&b"CEF:0|1|2|3|4|5|6\\\x1b[1m|"[..], &line].concat(),
        ),
        (
            "cef",
            "CEF with its pipes inside codes",
            [&b"CEF:0|"[..], &cef_pipes, &line].concat(),
        ),
        (
            "leef",
            "LEEF after a code, no pipes",
            [open, b"LEEF:", &line].concat(),
        ),
        (
            "leef",
            "LEEF with a code at the end, no pipes",
            [b"LEEF:", &line[..], close].concat(),
        ),
        (
            "leef",
            "LEEF with a code between a backslash and the second pipe",
            [&b"LEEF:1.0|V\\\x1b[31m|P|1|E|"[..], &line].concat(),
        ),
        (
            "leef",
            "LEEF with its pipes inside codes",
            [&b"LEEF:1.0|"[..], &leef_pipes, &line].concat(),
        ),
    ];
    let mut broke = Vec::new();
    for (format, name, input) in rows {
        let parser: Arc<dyn Parser> = if format == "cef" {
            Arc::new(Cef::new())
        } else {
            Arc::new(Leef::new())
        };
        let read = Arc::clone(&parser);
        let ended = Row::new(name, input.clone(), 0).try_run("read ", move |input| {
            let mut out = Fields::new();
            (read.parse(input, &mut out).ok(), out.len())
        });
        if ended != Ok((Some(Parsed::NoMatch), 0)) {
            broke.push(format!("{ended:?}"));
        }
        let located =
            Row::new(name, input, 0).try_run("locate ", move |input| parser.locate_all(input));
        if located != Ok(None) {
            broke.push(format!("{located:?}"));
        }
    }
    assert!(broke.is_empty(), "{broke:#?}");
}

/// `K` edits of a coloured LEEF record, one to each of its attributes, cost
/// the record's length once and a little for each edit: the bytes a scrub
/// asks the allocator for grow by about 8 when the record does.
#[cfg(all(feature = "scrub", feature = "record", feature = "format-leef"))]
#[test]
fn edits_to_a_coloured_leef_record_allocate_in_step_with_its_length() {
    use grippo::format::Formats;
    use grippo::record::LayerPlan;
    use grippo::scrub::{RuleConfig, Scrubber};

    let scrubber = Scrubber::new(&RuleConfig::default()).unwrap();
    let layers = LayerPlan::from_chain("leef", &Formats::stock()).unwrap();
    let mut record = b"\x1b[32mLEEF:1.0|V|P|1|E|".to_vec();
    for i in 0..4096 {
        record.extend_from_slice(format!("k{i}=alice@example.com\t").as_bytes());
    }
    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    let mut scrub = |n: usize| {
        let (done, asked) = grippo_testkit::alloc::requested_by(|| {
            scrubber.scrub_layered_with(&layers, &record[..n], &mut scratch, &mut report)
        });
        assert!(done.is_some(), "{n}: nothing changed");
        asked
    };
    scrub(1 << 12);
    let (once, eight) = (scrub(1 << 13), scrub(1 << 16));
    eprintln!("hostile coloured leef edits: {once} bytes asked at 8 KiB, {eight} at 64 KiB");
    assert!(
        eight <= 12 * once,
        "{once} bytes asked at 8 KiB, {eight} at 64 KiB"
    );
}

/// One edit to each attribute of a LEEF record costs what a header's first
/// 4 KiB costs, whatever the record's length and wherever its header ends: the
/// instructions of the edits grow by about 8 when the record does. A header
/// that doesn't close inside the cap isn't LEEF, so those edits are refused.
#[cfg(feature = "format-leef")]
#[test]
fn edits_to_a_leef_record_cost_a_constant_each() {
    use grippo::format::leef::Leef;
    use grippo::parse::Parser;

    const SIZE: usize = 16 << 10;
    fn attrs(bytes: usize) -> String {
        use std::fmt::Write;

        let mut out = String::new();
        for i in 0..bytes / 32 {
            write!(out, "k{i}=alice@example.com\x1b[0m\t").unwrap();
        }
        out
    }
    type Build = Box<dyn Fn(usize) -> String>;
    let rows: Vec<(&str, Build, bool)> = vec![
        (
            "plain",
            Box::new(|n| format!("LEEF:1.0|V|P|1|E|{}", attrs(n))),
            true,
        ),
        (
            "coloured",
            Box::new(|n| format!("\x1b[32mLEEF:1.0|V|P|1|E|{}", attrs(n))),
            true,
        ),
        (
            "coloured 2.0",
            Box::new(|n| format!("\x1b[32mLEEF:2.0|V|P|1|E|\x1b[1m^|{}", attrs(n))),
            true,
        ),
        (
            "2.0 with no separator",
            Box::new(|n| format!("LEEF:2.0|V|P|1|E|{}", attrs(n))),
            true,
        ),
        (
            "a huge vendor",
            Box::new(|n| format!("LEEF:1.0|{}|P|1|E|{}", "v".repeat(n / 2), attrs(n / 2))),
            false,
        ),
        (
            "a huge vendor after a code",
            Box::new(|n| {
                format!(
                    "\x1b[32mLEEF:1.0|{}|P|1|E|{}",
                    "v".repeat(n / 2),
                    attrs(n / 2)
                )
            }),
            false,
        ),
        (
            "a huge separator field",
            Box::new(|n| format!("LEEF:2.0|V|P|1|E|{}|{}", "x".repeat(n / 2), attrs(n / 2))),
            false,
        ),
        (
            "a huge first key",
            Box::new(|n| format!("LEEF:2.0|V|P|1|E|{}=1\t{}", "k".repeat(n / 2), attrs(n / 2))),
            false,
        ),
    ];
    let leef = Leef::new();
    let mut broke = Vec::new();
    for (name, build, edited) in &rows {
        let records: Vec<(usize, String)> = [0, SIZE, 8 * SIZE].map(|n| (n, build(n))).into();
        let wrong = std::cell::Cell::new(0_usize);
        let edits = |n: usize| {
            let record = records
                .iter()
                .find(|(size, _)| *size == n)
                .unwrap()
                .1
                .as_bytes();
            let mut out = Vec::new();
            for i in 0..n / 64 {
                out.clear();
                let got = leef.escape_value(record, 5 + i, 0..0, b"x", &mut out);
                wrong.set(wrong.get() + usize::from(got.is_some() != *edited));
            }
        };
        if let Err(why) = linear(name, edits, SIZE) {
            broke.push(why);
        }
        if wrong.get() > 0 {
            broke.push(format!("{name}: {} edits not as expected", wrong.get()));
        }
    }
    assert!(broke.is_empty(), "{broke:#?}");
}

/// A header with its pipes past the first 4 KiB, or the 2.0 field that holds
/// its separator or first attribute, isn't CEF or LEEF: it is refused whole,
/// read or located, plain or coloured, without holding the 1 MiB line a second
/// time, and the signature rules it out.
#[cfg(all(feature = "format-cef", feature = "format-leef"))]
#[test]
fn a_header_longer_than_the_cap_is_refused_whole() {
    use grippo::format::{cef::Cef, leef::Leef};
    use grippo::parse::{Fields, Parsed, Parser};

    let big = "v".repeat(1 << 20);
    let (open, close) = ("\x1b[32m", "\x1b[0m");
    // (name, CEF, the record)
    let rows: Vec<(&str, bool, String)> = vec![
        ("CEF vendor", true, format!("CEF:0|{big}|p|1|e|n|5|a=1")),
        (
            "CEF vendor, coloured",
            true,
            format!("{open}CEF:0|{big}|p|1|e|n|5|a=1{close}"),
        ),
        ("LEEF vendor", false, format!("LEEF:1.0|{big}|P|1|E|a=1")),
        (
            "LEEF vendor, coloured",
            false,
            format!("{open}LEEF:1.0|{big}|P|1|E|a=1{close}"),
        ),
        (
            "LEEF 2.0 separator field",
            false,
            format!("LEEF:2.0|V|P|1|E|{big}|a=1"),
        ),
        (
            "LEEF 2.0 separator field, coloured",
            false,
            format!("{open}LEEF:2.0|V|P|1|E|{big}|a=1{close}"),
        ),
        (
            "LEEF 2.0 first key",
            false,
            format!("LEEF:2.0|V|P|1|E|{big}=1\ta=1"),
        ),
        (
            "LEEF 2.0 first key, coloured",
            false,
            format!("{open}LEEF:2.0|V|P|1|E|{big}=1\ta=1{close}"),
        ),
        (
            "LEEF 2.0 with no sixth field",
            false,
            format!("{open}LEEF:2.0|V|P|1|E|{big}{close}"),
        ),
    ];
    let mut broke = Vec::new();
    for (name, cef, input) in rows {
        let parser: Arc<dyn Parser> = if cef {
            Arc::new(Cef::new())
        } else {
            Arc::new(Leef::new())
        };
        let read = Arc::clone(&parser);
        let ended = Row::new(name, input.clone(), 0).try_run("read ", move |input| {
            let mut out = Fields::new();
            (read.parse(input, &mut out).ok(), out.len())
        });
        if ended != Ok((Some(Parsed::NoMatch), 0)) {
            broke.push(format!("{ended:?}"));
        }
        let (locate, sign) = (Arc::clone(&parser), Arc::clone(&parser));
        let located = Row::new(name, input.clone(), 0)
            .try_run("locate ", move |input| locate.locate_all(input));
        if located != Ok(None) {
            broke.push(format!("{located:?}"));
        }
        let matched = Row::new(name, input, 0)
            .try_run("signature ", move |input| sign.signature().may_match(input));
        if matched != Ok(false) {
            broke.push(format!("signature {name}: {matched:?}"));
        }
    }
    assert!(broke.is_empty(), "{broke:#?}");
}

/// A flood of codes, one huge code, or either behind a backslash or in front
/// of the marker is read as far as the cap and no further: read, located or
/// checked by the signature, it costs the same at 128 KiB as at 16 KiB.
#[cfg(all(feature = "format-cef", feature = "format-leef"))]
#[test]
fn a_flood_of_codes_in_a_header_costs_the_cap_and_no_more() {
    use grippo::format::{cef::Cef, leef::Leef};
    use grippo::parse::{Fields, Parser};

    const SIZE: usize = 16 << 10;
    type Build = Box<dyn Fn(usize) -> String>;
    let codes = |n: usize| "\x1b[1m".repeat(n / 4);
    let huge = |n: usize| format!("\x1b[{}", "0".repeat(n));
    let mut broke = Vec::new();
    for (format, marker, rest) in [
        ("CEF", "CEF:0|", "v|p|1|e|n|5|a=1"),
        ("LEEF", "LEEF:1.0|", "V|P|1|E|a=1"),
    ] {
        let parser: Arc<dyn Parser> = if format == "CEF" {
            Arc::new(Cef::new())
        } else {
            Arc::new(Leef::new())
        };
        let bare = &marker[..marker.find(':').map_or(0, |at| at + 1)];
        let builds: Vec<(&str, Build)> = vec![
            (
                "codes before the marker",
                Box::new(move |n| format!("{}{marker}{rest}", codes(n))),
            ),
            (
                "codes after a backslash",
                Box::new(move |n| format!("{marker}\\{}{rest}", codes(n))),
            ),
            (
                "one huge code",
                Box::new(move |n| format!("{marker}{}m{rest}", huge(n))),
            ),
            (
                "codes in the first field",
                Box::new(move |n| format!("{marker}{}{rest}", codes(n))),
            ),
            (
                "no pipes and no codes",
                Box::new(move |n| format!("{bare}{}", "a".repeat(n))),
            ),
            (
                "no pipes and a code at the end",
                Box::new(move |n| format!("{bare}{}\x1b[0m", "a".repeat(n))),
            ),
        ];
        for (flood, build) in builds {
            let name = format!("{format}, {flood}");
            let inputs: Vec<(usize, String)> = [SIZE, 8 * SIZE].map(|n| (n, build(n))).into();
            let work = |n: usize| {
                let Some((_, input)) = inputs.iter().find(|(size, _)| *size == n) else {
                    return;
                };
                let mut out = Fields::new();
                drop(parser.parse(input.as_bytes(), &mut out));
                drop(parser.locate_all(input.as_bytes()));
                std::hint::black_box(parser.signature().may_match(input.as_bytes()));
            };
            if let Err(why) = constant(&name, work, SIZE) {
                broke.push(why);
            }
        }
    }
    assert!(broke.is_empty(), "{broke:#?}");
}

/// A LEEF 2.0 separator field that isn't one character or a code point makes
/// the record malformed, and the read says where, in the line as written, from
/// the header alone: the 1 MiB line is never copied with its codes out, so the
/// peak stays at the setup the row allows. The write-back leaves the record,
/// and the signature takes it so a chain routes it to the read that reports it.
#[cfg(feature = "format-leef")]
#[test]
fn a_leef_with_a_bad_separator_is_refused_before_it_is_copied() {
    use grippo::format::leef::Leef;
    use grippo::parse::{Fields, ParseError, Parser};

    let line = vec![b'a'; 1 << 20];
    let rows: [(&str, Vec<u8>); 5] = [
        (
            "LEEF after a code",
            [&b"\x1b[32mLEEF:2.0|V|P|1|E|ab|"[..], &line].concat(),
        ),
        (
            "LEEF with a code at the end",
            [&b"LEEF:2.0|V|P|1|E|ab|"[..], &line, b"\x1b[0m"].concat(),
        ),
        (
            "LEEF with a code in the field",
            [&b"LEEF:2.0|V|P|1|E|a\x1b[1mb|"[..], &line].concat(),
        ),
        (
            "LEEF with a code in each part",
            [
                &b"\x1b[32mLEEF:\x1b[1m2.0|V|P|1|E|\x1b[0mab|"[..],
                &line,
                b"\x1b[0m",
            ]
            .concat(),
        ),
        (
            "LEEF with a code that the field's first byte follows",
            [&b"\x1b[32mLEEF:2.0|V|P|1|E|\x1b[1m\x1b[0mab|"[..], &line].concat(),
        ),
    ];
    let parser = Arc::new(Leef::new());
    let mut broke = Vec::new();
    for (name, input) in rows {
        // Where the field starts in the line as written.
        let at = input.iter().position(|&b| b == b'a');
        let read = Arc::clone(&parser);
        let ended = Row::new(name, input.clone(), 0).try_run("read ", move |input| {
            match read.parse(input, &mut Fields::new()) {
                Err(ParseError::Malformed { offset, .. }) => Some(offset),
                _ => None,
            }
        });
        if ended != Ok(at) {
            broke.push(format!("{name}: {ended:?}, want {at:?}"));
        }
        let locate = Arc::clone(&parser);
        let located = Row::new(name, input.clone(), 0)
            .try_run("locate ", move |input| locate.locate_all(input));
        if located != Ok(None) {
            broke.push(format!("{name}: {located:?}"));
        }
        let sign = Arc::clone(&parser);
        let matched = Row::new(name, input, 0)
            .try_run("signature ", move |input| sign.signature().may_match(input));
        if matched != Ok(true) {
            broke.push(format!("signature {name}: {matched:?}"));
        }
    }
    assert!(broke.is_empty(), "{broke:#?}");
}

/// The instructions `f` runs, or `None` where this process has no count:
/// tallied as [`growth`] does, and an error with `GRIPPO_REQUIRE_PMU` set.
fn counted(name: &str, f: impl FnOnce()) -> Result<Option<u64>, String> {
    match grippo_testkit::instructions::user_instructions(f) {
        Ok(n) => Ok(Some(n)),
        Err(why) if std::env::var_os("GRIPPO_REQUIRE_PMU").is_some() => Err(format!(
            "{name}: no instruction count under GRIPPO_REQUIRE_PMU, {why}"
        )),
        Err(why) => {
            let skipped = NO_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            eprintln!(
                "hostile {name}: SKIPPED, no instruction count, {why}. {skipped} growth checks skipped so far"
            );
            Ok(None)
        }
    }
}

/// A record that isn't a header, or whose header is short, is ruled out by a
/// search of the first 4 KiB for the bytes a header walk stops at, read,
/// located or checked by the signature. A 2.0 header whose sixth field ends at
/// a pipe, or holds an `=` first, is complete where that byte is, and costs
/// less than a search whatever follows it. A 1 MiB line costs what its first
/// 4 KiB does, and none costs more than two and a half searches of them.
#[cfg(all(feature = "format-cef", feature = "format-leef"))]
#[test]
fn a_record_with_no_header_costs_a_search_or_two_of_the_cap() {
    use grippo::format::{cef::Cef, leef::Leef};
    use grippo::parse::{Fields, Parser};

    const CAP: usize = 4096;
    const TIMES: usize = 64;
    let big = |head: &str, tail: &str| {
        let mut line = head.as_bytes().to_vec();
        line.extend(std::iter::repeat_n(b'a', 1 << 20));
        line.extend_from_slice(tail.as_bytes());
        line
    };
    // (name, CEF, the record, whether to read and locate it too, whether its
    // header is complete at a byte near its start, so that it costs what the
    // first such row does, and less than a search of the cap)
    let rows: Vec<(&str, bool, Vec<u8>, bool, bool)> = vec![
        ("CEF, no pipes", true, big("CEF:", ""), true, false),
        (
            "CEF, six pipes",
            true,
            big("CEF:0|a|b|1|2|n", ""),
            true,
            false,
        ),
        (
            "CEF, no pipes, a code at the end",
            true,
            big("CEF:", "\x1b[0m"),
            true,
            false,
        ),
        ("LEEF, no pipes", false, big("LEEF:", ""), true, false),
        (
            "LEEF 1.0, four pipes",
            false,
            big("LEEF:1.0|V|P|1", ""),
            true,
            false,
        ),
        (
            "LEEF 2.0, no separator field",
            false,
            big("LEEF:2.0|V|P|1|E|", ""),
            true,
            false,
        ),
        (
            "LEEF, no pipes, a code at the end",
            false,
            big("LEEF:", "\x1b[0m"),
            true,
            false,
        ),
        (
            "LEEF 2.0, a separator named",
            false,
            big("LEEF:2.0|V|P|1|E|^|a=1^", ""),
            false,
            true,
        ),
        (
            "LEEF 2.0, the separator left out",
            false,
            big("LEEF:2.0|V|P|1|E|a=1\t", ""),
            false,
            true,
        ),
        (
            "LEEF 2.0, a separator named, no = in the cap",
            false,
            big("LEEF:2.0|V|P|1|E|^|", ""),
            false,
            true,
        ),
        (
            "LEEF 2.0, a separator named, the first = 4,000 bytes on",
            false,
            big(&format!("LEEF:2.0|V|P|1|E|^|{}=1^", "a".repeat(4000)), ""),
            false,
            true,
        ),
    ];
    let mut broke = Vec::new();
    let mut complete_cost = None;
    // One search for `|`, `\` or `ESC` over the cap: the cost to beat.
    let walk = rows[0].2[..CAP].to_vec();
    let search = || {
        for _ in 0..TIMES {
            std::hint::black_box(memchr::memchr3(
                b'|',
                b'\\',
                0x1b,
                std::hint::black_box(&walk[..]),
            ));
        }
    };
    search();
    let pass = match counted("a search over the cap", search) {
        Ok(Some(pass)) => pass,
        Ok(None) => return,
        Err(why) => panic!("{why}"),
    };
    eprintln!("hostile a search over the cap: {pass} instructions in {TIMES} searches");
    for (name, cef, input, whole, complete) in rows {
        let parser: Arc<dyn Parser> = if cef {
            Arc::new(Cef::new())
        } else {
            Arc::new(Leef::new())
        };
        let calls: [(&str, Box<dyn Fn() + '_>); 3] = [
            (
                "signature",
                Box::new(|| {
                    std::hint::black_box(parser.signature().may_match(&input));
                }),
            ),
            (
                "read",
                Box::new(|| {
                    drop(std::hint::black_box(
                        parser.parse(&input, &mut Fields::new()),
                    ));
                }),
            ),
            (
                "locate",
                Box::new(|| {
                    std::hint::black_box(parser.locate_all(&input));
                }),
            ),
        ];
        for (call, work) in calls.iter().take(if whole { 3 } else { 1 }) {
            work();
            let label = format!("{name}, {call}");
            match counted(&label, || (0..TIMES).for_each(|_| work())) {
                Ok(Some(cost)) => {
                    eprintln!(
                        "hostile {label}: {cost} instructions in {TIMES} calls, a search is {pass}"
                    );
                    let most = if complete {
                        (*complete_cost.get_or_insert(cost) + pass / 4).min(pass)
                    } else {
                        2 * pass + pass / 2 + TIMES as u64 * 200
                    };
                    if cost > most {
                        broke.push(format!("{label}: {cost} instructions, a search is {pass}"));
                    }
                }
                Ok(None) => {}
                Err(why) => broke.push(why),
            }
        }
    }
    assert!(broke.is_empty(), "{broke:#?}");
}

/// The write-back takes a LEEF record exactly when the read does: a code
/// before the sixth field changes neither, up to the 4 KiB of codes a header
/// may hold, and past that both refuse.
#[cfg(feature = "format-leef")]
#[test]
fn a_leef_edit_is_taken_exactly_when_the_record_is_read() {
    use grippo::format::leef::Leef;
    use grippo::parse::{Fields, Parsed, Parser};

    let codes = |n: usize| "\x1b[1m".repeat(n);
    // (record, read, separator the edit must keep out of a value)
    let rows: Vec<(String, bool, Option<char>)> = vec![
        (
            format!("LEEF:2.0|V|P|1|E|{}^|a=1^b=2", codes(1000)),
            true,
            Some('^'),
        ),
        (
            format!("LEEF:2.0|V|P|1|E|{}^|a=1^b=2", codes(1024)),
            true,
            Some('^'),
        ),
        (
            format!("LEEF:2.0|V|P|1|E|{}^|a=1^b=2", codes(1025)),
            false,
            None,
        ),
        (
            format!("LEEF:2.0|V|P|1|E|{}^|a=1^b=2", codes(2044)),
            false,
            None,
        ),
        (
            format!("LEEF:1.0|{}V|P|1|E|a=1\tb=2", codes(1024)),
            true,
            Some('\t'),
        ),
        (
            format!("LEEF:1.0|{}V|P|1|E|a=1\tb=2", codes(1025)),
            false,
            None,
        ),
        (
            "\x1b[32mLEEF:2.0|V|P|1|E|^|a=1^b=2".to_string(),
            true,
            Some('^'),
        ),
        (
            format!("LEEF:2.0|V|P|1|E|{}a=1\tb=2", codes(1000)),
            true,
            Some('\t'),
        ),
        ("LEEF:1.0|V|P|1|E|a=1\tb=2".to_string(), true, Some('\t')),
        // A marker that a code splits, or that something comes before, or the
        // other format's, isn't LEEF however the rest reads.
        ("LE\x1b[0mEF:2.0|V|P|1|E|^|a=1^b=2".to_string(), false, None),
        ("LEEF\x1b[0m:2.0|V|P|1|E|^|a=1^b=2".to_string(), false, None),
        ("xLEEF:2.0|V|P|1|E|^|a=1^b=2".to_string(), false, None),
        (
            "\x1b[32mxLEEF:2.0|V|P|1|E|^|a=1^b=2".to_string(),
            false,
            None,
        ),
        ("CEF:0|V|P|1|E|n|5|a=1 b=2".to_string(), false, None),
        ("\x1b[32mCEF:0|V|P|1|E|n|5|a=1 b=2".to_string(), false, None),
    ];
    let leef = Leef::new();
    let mut broke = Vec::new();
    for (record, read, sep) in rows {
        let name = format!(
            "{} bytes, {} codes",
            record.len(),
            record.matches('\x1b').count()
        );
        let mut fields = Fields::new();
        let ended = leef.parse(record.as_bytes(), &mut fields);
        let done = matches!(ended, Ok(Parsed::Done));
        let located = leef.locate_all(record.as_bytes()).is_some();
        let signed = leef.signature().may_match(record.as_bytes());
        let edit = |value: &str| {
            let mut out = Vec::new();
            leef.escape_value(record.as_bytes(), 5, 0..0, value.as_bytes(), &mut out)
                .is_some()
        };
        if done != read || located != read || signed != read || edit("x") != read {
            broke.push(format!(
                "{record:?}: read {done}, located {located}, signature {signed}, edit {}, want {read}",
                edit("x")
            ));
        }
        if let Some(sep) = sep
            && edit(&format!("x{sep}y"))
        {
            broke.push(format!("{name}: an edit holding the separator was taken"));
        }
    }
    assert!(broke.is_empty(), "{broke:#?}");
}

/// `part` written `n` times, then `tail`.
#[cfg(any(
    feature = "expr",
    all(feature = "backtracking", feature = "glob", feature = "grok")
))]
fn repeated(part: &str, n: usize, tail: &str) -> Vec<u8> {
    [part.repeat(n).as_bytes(), tail.as_bytes()].concat()
}

/// `n` terms of `term`, each with its own number, joined by `join`.
#[cfg(any(
    feature = "expr",
    all(feature = "backtracking", feature = "glob", feature = "grok"),
    all(
        feature = "format-dissect",
        feature = "format-csv",
        feature = "format-kv-patterns",
        feature = "format-w3c",
        feature = "grok"
    )
))]
fn terms(term: &str, n: usize, join: &str) -> String {
    let all: Vec<String> = (0..n).map(|k| term.replace('#', &k.to_string())).collect();
    all.join(join)
}

/// Fails with every broken row listed.
#[cfg(any(
    feature = "expr",
    feature = "scrub-json",
    all(feature = "backtracking", feature = "glob", feature = "grok"),
    all(
        feature = "format-dissect",
        feature = "format-csv",
        feature = "format-kv-patterns",
        feature = "format-w3c",
        feature = "grok"
    )
))]
fn none_broke(broke: &[String]) {
    assert!(broke.is_empty(), "{broke:#?}");
}

/// `names()` reads text neither engine compiles, from its tokens, so its
/// instructions stay linear in malformed text too. The rows broken.
#[cfg(feature = "expr")]
fn names_grow_linearly() -> Vec<String> {
    let named: [(&str, fn(usize) -> String); 11] = [
        ("a path through in", |n| format!("a{}", ".in.a".repeat(n))),
        ("a path through true", |n| {
            format!("a{}", ".true.a".repeat(n))
        }),
        ("a message type that never opens", |n| {
            format!("a{}", ".b".repeat(n))
        }),
        ("messages that never close", |n| "pkg.Msg{a: ".repeat(n)),
        ("paths with gaps", |n| "a.b ".repeat(n)),
        ("distinct names", |n| terms("x#", n, " ")),
        ("a call a term", |n| terms("f(a)", n, " && ")),
        ("distinct fields tested", |n| terms("x# == 1", n, " && ")),
        ("macros that nest", |n| {
            format!("x{}a{}", ".all(v,x".repeat(n), ")".repeat(n))
        }),
        ("a type list", |n| {
            format!("type(a) in [{}int]", "int, ".repeat(n))
        }),
        ("a message type through as", |n| {
            format!("a{}{{b: x}} +", ".as.c".repeat(n))
        }),
    ];
    let mut broke = Vec::new();
    for (name, make) in named {
        let texts = [0, 512, 4096].map(make);
        let work = |n: usize| {
            let text = &texts[[0, 512, 4096].iter().position(|&k| k == n).unwrap()];
            let _ = grippo::expr::names(text);
        };
        broke.extend(linear(&format!("names {name}"), work, 512).err());
    }
    broke
}

/// CEL text as an operator writes it, compiled with and without the cel
/// fallback: a typed answer on a worker's stack and allocation a bounded
/// multiple of the text, and compile instructions linear in the text.
#[cfg(feature = "expr")]
#[test]
fn cel_text_is_bounded() {
    use grippo::expr::{Fallback, Options, Program, ProgramSet};

    // Text nested or chained past what cel takes is refused before cel's
    // parser reads it. What reaches the parser costs about 400 bytes a token of
    // text it refuses (36 MB for 90,000 one-byte tokens), about 380 bytes a
    // byte of a message's type name (38 MB for 99,999 bytes, which neither
    // cel-go nor cel-cpp limits) and about 800 bytes a byte of shallow text it
    // takes (75 MB for 95,000 bytes).
    const CEL_PARSER: usize = 96 << 20;

    // Every row but the last is under cel's 100,000 code points, so it gets as
    // far as grippo's nesting checks or cel's parser. grippo's lexer holds
    // about 66 bytes a byte.
    let rows = [
        Row::new("parens 40,000 deep", nested("(", 40_000, "a == 1", ")"), 96),
        Row::new("parens that never close", repeated("(", 90_000, "a"), 96),
        Row::new(
            "a list 40,000 deep",
            [&b"a in "[..], &nested("[", 40_000, "1", "]")].concat(),
            96,
        ),
        Row::new(
            "a map 20,000 deep",
            [&b"a == "[..], &nested("{1:", 20_000, "1", "}")].concat(),
            96,
        ),
        Row::new(
            "calls 15,000 deep",
            [&nested("size(", 15_000, "a", ")")[..], b" == 1"].concat(),
            96,
        ),
        Row::new("90,000 nots", repeated("!", 90_000, "true"), 96),
        Row::new("90,000 minuses", repeated("-", 90_000, "1 == a"), 96).floor(CEL_PARSER),
        Row::new(
            "a path of 45,000 parts",
            [&b"a"[..], &repeated(".b", 45_000, " == 1")].concat(),
            96,
        ),
        Row::new(
            "30,000 indexes",
            [&b"a"[..], &repeated("[0]", 30_000, " == 1")].concat(),
            96,
        ),
        Row::new(
            "30,000 optional selects",
            [&b"a"[..], &repeated(".?b", 30_000, " == 1")].concat(),
            96,
        ),
        Row::new(
            "a message type of 49,998 parts",
            [&b"a"[..], &repeated(".b", 49_998, "{}")].concat(),
            96,
        )
        .floor(CEL_PARSER),
        Row::new(
            "a sum of 11,000 terms",
            [&b"a == "[..], terms("#", 11_000, " + ").as_bytes()].concat(),
            96,
        ),
        Row::new(
            "an or of 4,800 shallow sums",
            terms("a[0] + 1 == #", 4_800, " || "),
            96,
        )
        .floor(CEL_PARSER),
        Row::new("an or of 6,000 tests", terms("a == '#'", 6_000, " || "), 96),
        Row::new(
            "an and of 6,000 tests",
            terms("a != '#'", 6_000, " && "),
            96,
        ),
        Row::new(
            "11,000 ternaries",
            [
                &repeated("a ? ", 11_000, "1")[..],
                &repeated(" : 2", 11_000, " == 1"),
            ]
            .concat(),
            96,
        )
        .floor(CEL_PARSER),
        Row::new(
            "a 90,000 byte string",
            [&b"a == '"[..], &vec![b'x'; 90_000], b"'"].concat(),
            96,
        ),
        Row::new(
            "a string that never closes",
            [&b"a == '"[..], &vec![b'x'; 90_000]].concat(),
            96,
        ),
        Row::new(
            "90,000 backslashes",
            [&b"a == '"[..], &vec![b'\\'; 90_000]].concat(),
            96,
        ),
        Row::new("90,000 bytes of 0xff", vec![0xff; 90_000], 96).floor(CEL_PARSER),
        Row::new(
            "a 1 MiB string",
            [&b"a == '"[..], &vec![b'x'; 1 << 20], b"'"].concat(),
            96,
        ),
    ];
    let mut broke = Vec::new();
    for fallback in [Fallback::Refuse, Fallback::Cel] {
        let label = format!("{fallback:?} ");
        for row in &rows {
            // The fallback's first compile builds cel's tables, about 1 MiB.
            let row = row.clone().floor(row.floor.max(4 << 20));
            let ran = row.try_run(&label, move |text| {
                let mut options = Options::default();
                options.fallback = fallback;
                let text = String::from_utf8_lossy(text);
                Program::compile_with(&text, &options)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            });
            broke.extend(ran.err());
        }
        let sized: [(&str, fn(usize) -> String); 6] = [
            ("or", |n| terms("a == '#'", n, " || ")),
            ("sum", |n| format!("a == {}", terms("#", n, " + "))),
            ("path", |n| format!("a{} == 1", ".b".repeat(n))),
            ("message", |n| format!("a{}{{}}", ".b".repeat(n))),
            ("nots", |n| format!("{}true", "!".repeat(n))),
            ("type list", |n| {
                format!("type(a) in [{}int]", "int, ".repeat(n))
            }),
        ];
        for (name, make) in sized {
            let texts = [0, 512, 4096].map(make);
            let mut options = Options::default();
            options.fallback = fallback;
            let work = |n: usize| {
                let text = &texts[[0, 512, 4096].iter().position(|&k| k == n).unwrap()];
                let _ = Program::compile_with(text, &options);
            };
            broke.extend(linear(&format!("{label}cel {name}"), work, 512).err());
        }
    }
    broke.extend(names_grow_linearly());
    let texts: Vec<String> = (0..20_000).map(|k| format!("a == '{k}'")).collect();
    let set = Row::new("a set of 20,000 programs", Vec::new(), 0).floor(64 << 20);
    broke.extend(
        set.try_run("", move |_| {
            ProgramSet::compile(&texts, &Options::default())
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
        .err(),
    );
    none_broke(&broke);
}

/// Patterns as an operator writes them, in each dialect, through strmatch,
/// globs, literal sets and grok: a typed answer on a worker's stack and
/// allocation under a stated cap. A backreference search's cost is printed,
/// not bounded: fancy-regex counts backtracks, and each one compares the
/// backreference again.
#[cfg(all(feature = "backtracking", feature = "glob", feature = "grok"))]
#[test]
fn patterns_are_bounded() {
    use grippo::Dialect;
    use grippo::grok::Grok;
    use grippo::strmatch::{GlobMatcher, StrMatcher, StrMatcherSet};

    // A regex the engines size past their own limits fails, so 64 MiB is the
    // NFA and DFA limits with room for the builders' growth.
    let cap = 64 << 20;
    // The regex crate's parser peaks near 150 bytes a byte of a long
    // alternation, before its 10 MiB NFA limit is checked.
    let parser = 128 << 20;
    let rows = [
        Row::new("parens 100,000 deep", nested("(", 100_000, "a", ")"), 64),
        Row::new("parens that never close", repeated("(", 100_000, "a"), 64),
        Row::new("classes that never close", repeated("[", 100_000, "a"), 64),
        Row::new("a repeat of a repeat", "((a{100}){100}){100}", 64),
        Row::new("a counted repeat past the limit", "a{100000}{100000}", 64),
        Row::new(
            "an alternation of 100,000 words",
            terms("w#", 100_000, "|"),
            64,
        )
        .floor(parser),
        Row::new("1 MiB of backslashes", vec![b'\\'; 1 << 20], 64).floor(parser),
        Row::new("nested lookaheads", nested("(?=", 10_000, "a", ")"), 64),
        Row::new("a backreference to a repeat", r"^(a+)+\1$", 64),
        Row::new("1 MiB of 0xff", vec![0xff; 1 << 20], 64).floor(parser),
    ];
    let dialects = [
        Dialect::Rust,
        Dialect::Java,
        Dialect::Pcre,
        Dialect::JavaScript,
        Dialect::Python,
    ];
    let mut broke = Vec::new();
    for dialect in dialects {
        for row in &rows {
            let ran =
                row.clone()
                    .floor(row.floor.max(cap))
                    .try_run(&format!("{dialect:?} "), move |p| {
                        let p = String::from_utf8_lossy(p);
                        StrMatcher::builder()
                            .dialect(dialect)
                            .backtracking(true)
                            .build(&p)
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    });
            broke.extend(ran.err());
        }
    }
    let globs = [
        Row::new("100,000 stars", repeated("*", 100_000, "a"), 64),
        Row::new("braces 10,000 deep", nested("{a,", 10_000, "b", "}"), 64),
        Row::new("braces that never close", repeated("{a,", 100_000, "b"), 64),
        Row::new("classes that never close", repeated("[", 100_000, "a"), 64),
        Row::new("50,000 globstars", repeated("**/", 50_000, "a"), 64),
        Row::new("1 MiB of 0xff", vec![0xff; 1 << 20], 64),
    ];
    for row in &globs {
        let ran = row.clone().floor(cap).try_run("glob ", |g| {
            GlobMatcher::new(&String::from_utf8_lossy(g))
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
        broke.extend(ran.err());
    }
    let words: Vec<String> = (0..100_000).map(|k| format!("word{k}")).collect();
    let set = Row::new("a set of 100,000 literals", Vec::new(), 0).floor(cap);
    broke.extend(
        set.try_run("", move |_| {
            StrMatcherSet::new(&words)
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
        .err(),
    );
    let groks = [
        Row::new("100,000 references", repeated("%{WORD}", 100_000, ""), 64),
        Row::new(
            "references that never close",
            repeated("%{", 100_000, "WORD"),
            64,
        ),
        Row::new(
            "a field name of 1 MiB",
            [&b"%{WORD:"[..], &vec![b'a'; 1 << 20], b"}"].concat(),
            64,
        ),
        Row::new(
            "parens 100,000 deep",
            nested("(", 100_000, "%{WORD}", ")"),
            64,
        ),
        Row::new("a backreference to a repeat", r"^(a+)+\1$", 64),
    ];
    for row in &groks {
        let ran = row.clone().floor(cap).try_run("grok ", |p| {
            Grok::builder("grok:hostile")
                .pattern(String::from_utf8_lossy(p))
                .build()
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
        broke.extend(ran.err());
    }
    // The search cost at the budget, and linear past it.
    let backref = StrMatcher::builder()
        .backtracking(true)
        .build(r"^(a+)+\1$")
        .unwrap();
    let hays = [0, 4096, 32_768].map(|n| [vec![b'a'; n], b"b".to_vec()].concat());
    for (n, hay) in [0, 4096, 32_768].iter().zip(&hays) {
        let found = backref.try_is_match(hay);
        let cost = grippo_testkit::instructions::user_instructions(|| {
            std::hint::black_box(backref.try_is_match(hay).is_ok());
        });
        eprintln!("hostile backtracking on {n} a's: {found:?}, {cost:?} instructions");
    }
    let work = |n: usize| {
        std::hint::black_box(
            backref
                .try_is_match(&hays[[0, 4096, 32_768].iter().position(|&k| k == n).unwrap()])
                .is_ok(),
        );
    };
    // About n squared below fancy-regex's 1,000,000-backtrack budget.
    if let Err(cost) = linear("backtracking search", work, 4096) {
        eprintln!("hostile {cost}");
    }
    let glob = GlobMatcher::new(&format!("{}b", "*a".repeat(1000))).unwrap();
    let work = |n: usize| {
        std::hint::black_box(
            glob.is_match(&hays[[0, 4096, 32_768].iter().position(|&k| k == n).unwrap()]),
        );
    };
    broke.extend(linear("glob of 1,000 stars", work, 4096).err());
    none_broke(&broke);
}

/// Format settings as an operator writes them, as the JSON a config loader
/// hands over: the plan compiles or fails typed, and compiling and parsing a
/// line allocates a bounded multiple of the settings.
#[cfg(all(
    feature = "format-dissect",
    feature = "format-csv",
    feature = "format-kv-patterns",
    feature = "format-w3c",
    feature = "grok"
))]
#[test]
fn format_settings_are_bounded() {
    use grippo::format::Formats;
    use grippo::format::w3c::{W3c, W3cConfig};
    use grippo::parse::{Fields, ParseConfig, ParsePlan};

    let json = |hop: &str, settings: serde_json::Value| {
        serde_json::to_vec(&serde_json::json!({ hop: settings })).unwrap()
    };
    let names: Vec<String> = (0..100_000).map(|k| format!("c{k}")).collect();
    let rows = [
        Row::new(
            "dissect of 100,000 keys",
            json(
                "dissect:h",
                serde_json::json!({ "pattern": terms("%{k#}", 100_000, " ") }),
            ),
            64,
        ),
        Row::new(
            "dissect of 1 MiB of text",
            json(
                "dissect:h",
                serde_json::json!({ "pattern": format!("{}%{{a}}", "x".repeat(1 << 20)) }),
            ),
            64,
        ),
        Row::new(
            "dissect keys that never close",
            json(
                "dissect:h",
                serde_json::json!({ "pattern": "%{".repeat(100_000) }),
            ),
            64,
        ),
        Row::new(
            "csv of 100,000 columns",
            json("csv:h", serde_json::json!({ "header": names })),
            64,
        ),
        Row::new(
            "csv of the largest record",
            json("csv:h", serde_json::json!({ "max_bytes": u64::MAX })),
            64,
        ),
        Row::new(
            "kv of a 1 MiB separator",
            json(
                "kv:h",
                serde_json::json!({ "separator": "=".repeat(1 << 20) }),
            ),
            64,
        ),
        Row::new(
            "kv of a backtracking pair",
            json(
                "kv:h",
                serde_json::json!({ "pair_pattern": r"(?<key>(a+)+)=(?<value>\1)" }),
            ),
            64,
        ),
        Row::new(
            "kv of parens 100,000 deep",
            json(
                "kv:h",
                serde_json::json!({ "pair_pattern": String::from_utf8(nested("(", 100_000, "a", ")")).unwrap() }),
            ),
            64,
        ),
        Row::new(
            "grok of a backtracking pattern",
            json(
                "grok:h",
                serde_json::json!({ "patterns": [r"^(?<a>(a+)+)\1$"] }),
            ),
            64,
        ),
    ];
    let line: Arc<[u8]> = [vec![b'a'; 64 << 10], b"b".to_vec()].concat().into();
    // The plan the settings JSON compiles to, run over `line`.
    let compile = |text: &[u8], line: &[u8]| {
        let settings: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(text).unwrap();
        let hop = settings.keys().next().unwrap().clone();
        let mut config = ParseConfig::from_chain(&hop).unwrap();
        config.settings = settings.into_iter().collect();
        let plan = ParsePlan::compile(&config, &Formats::stock()).map_err(|e| e.to_string())?;
        let mut out = Fields::new();
        Ok::<_, String>(plan.parse(line, &mut out).status())
    };
    let mut broke = Vec::new();
    for row in &rows {
        let line = Arc::clone(&line);
        // Each compile builds the stock formats `Formats::stock()` holds.
        let ran = row
            .clone()
            .floor(64 << 20)
            .try_run("settings ", move |text| compile(text, &line));
        broke.extend(ran.err());
    }
    // Each grok pattern builds its own regex, so the peak grows with the
    // count, and 10,000 patterns pass the regex crate's NFA limit.
    let mut peaks = Vec::new();
    for count in [100, 1_000, 10_000] {
        let text = json(
            "grok:h",
            serde_json::json!({ "patterns": vec!["%{WORD:a} %{INT:b}"; count] }),
        );
        let line = Arc::clone(&line);
        let name = format!("settings grok of {count} patterns");
        match try_on_worker(&name, move || compile(&text, &line)) {
            Ok((ran, peak)) => {
                eprintln!("hostile {name}: peak {peak}, {ran:?}");
                if count == 10_000 && ran.is_ok() {
                    broke.push(format!("{name}: built"));
                }
                peaks.push(peak);
            }
            Err(panicked) => broke.push(panicked),
        }
    }
    for pair in peaks.windows(2) {
        if pair[1] > 12 * pair[0] {
            broke.push(format!("grok peaks {pair:?} grow faster than the count"));
        }
    }
    // A W3C reader takes its names from its own config, not a plan's settings.
    let w3c = Row::new("w3c of 100,000 names", terms("c#", 100_000, " "), 64);
    let ran = w3c.try_run("settings ", move |text| {
        let names = String::from_utf8_lossy(text)
            .split(' ')
            .map(str::to_owned)
            .collect();
        let mut config = W3cConfig::default();
        config.names = Some(names);
        let line = vec![b'a'; 64 << 10];
        let mut out = Fields::new();
        W3c::from_config(&config)
            .line(&line, &mut out)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    broke.extend(ran.err());
    none_broke(&broke);
}

/// A JSON value with `leaf` under `n` objects keyed `a`, built with no
/// recursion.
#[cfg(feature = "scrub-json")]
fn deep_value(n: usize, leaf: serde_json::Value) -> serde_json::Value {
    (0..n).fold(leaf, |inner, _| under("a", inner))
}

/// `value` as the one entry of an object, under `key`. `json!` would clone
/// it, recursively.
#[cfg(feature = "scrub-json")]
fn under(key: &str, value: serde_json::Value) -> serde_json::Value {
    serde_json::Value::Object(std::iter::once((key.to_owned(), value)).collect())
}

/// `value` dropped one level at a time, as `serde_json` drops recursively.
#[cfg(feature = "scrub-json")]
fn drop_flat(value: serde_json::Value) {
    let mut todo = vec![value];
    while let Some(mut v) = todo.pop() {
        match &mut v {
            serde_json::Value::Object(map) => {
                todo.extend(std::mem::take(map).into_iter().map(|(_, c)| c));
            }
            serde_json::Value::Array(items) => todo.append(items),
            _ => {}
        }
    }
}

/// `Scrubber::scrub_value` walks with its own stack, so a value deeper than
/// any parser builds returns on a worker's stack. A value it replaces whole
/// is dropped by `serde_json`, which recurses, so that depth is the caller's
/// to bound: `serde_json`'s parser refuses 128 levels, and grippo-py's walk at its
/// `max_depth`, 1,000 at most.
#[cfg(feature = "scrub-json")]
#[test]
fn scrub_value_depth_is_bounded() {
    use grippo::scrub::{RuleConfig, Scrubber};

    let parsed = |n| format!("{}1{}", "[".repeat(n), "]".repeat(n));
    assert!(serde_json::from_str::<serde_json::Value>(&parsed(127)).is_ok());
    assert!(serde_json::from_str::<serde_json::Value>(&parsed(128)).is_err());
    let cases: [(&str, usize, &str, usize); 4] = [
        ("100,000 deep, nothing found", 100_000, "x", 0),
        (
            "100,000 deep, a secret at the bottom",
            100_000,
            "password=hunter2hunter2",
            0,
        ),
        ("1,000 deep under a credential name", 1_000, "x", 1),
        ("128 deep under a credential name", 128, "x", 1),
    ];
    // The rules compile once, outside the bound.
    let scrubber = Arc::new(Scrubber::new(&RuleConfig::default()).unwrap());
    let mut broke = Vec::new();
    for (name, depth, leaf, credential) in cases {
        let scrubber = Arc::clone(&scrubber);
        // A level is a map of one entry and its walk event, under 1 KiB.
        let bound = (depth << 10).max(SETUP);
        let ran = try_on_worker(name, move || {
            let mut value = deep_value(depth, serde_json::Value::from(leaf));
            if credential == 1 {
                value = under("password", value);
            }
            let changed = scrubber.scrub_value(&mut value);
            drop_flat(value);
            changed
        });
        match ran {
            Ok((changed, used)) => {
                eprintln!("hostile scrub {name}: peak {used}, bound {bound}, changed {changed}");
                if used > bound {
                    broke.push(format!("scrub {name}: peak {used} bytes, bound {bound}"));
                }
            }
            Err(panicked) => broke.push(panicked),
        }
    }
    none_broke(&broke);
}

/// 64 literals of 4 KiB searched dense past the walk's fill count stay on
/// Teddy, whose replans copy the 256 KiB of literals, where a DFA over them
/// would take over 100 MiB.
#[cfg(feature = "strmatch")]
#[test]
fn a_long_literal_set_stays_on_teddy() {
    use grippo::strmatch::{StrMatcher, Tier};

    const SYMBOLS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut state = 0x9e37_79b9_u32;
    let literals: Vec<String> = (0..64)
        .map(|i| {
            let mut l = format!("{i:02}");
            while l.len() < 4096 {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                let at = usize::try_from(state).unwrap() % SYMBOLS.len();
                l.push(char::from(SYMBOLS[at]));
            }
            l
        })
        .collect();
    let m = Arc::new(StrMatcher::new(&literals.join("|")).unwrap());
    assert_eq!(m.tier(), Tier::LiteralSet);
    let hay: Arc<[u8]> = literals.concat().into_bytes().into();
    let (found, used) = on_worker("strmatch 64 literals of 4 KiB", move || {
        // 128 passes of dense text owe more than the walker's priced build.
        (0..128).map(|_| m.find_iter(&hay).count()).sum::<usize>()
    });
    eprintln!("hostile strmatch 64 literals of 4 KiB: peak {used}, {found} matches");
    assert_eq!(found, 128 * 64);
    assert!(used <= 4 << 20, "peak {used} bytes, bound 4 MiB");
}

/// A rule matching inside one long run of backslashes reads the run once, not
/// once a find.
#[cfg(feature = "scrub")]
#[test]
fn finds_in_a_long_backslash_run_are_linear() {
    use grippo::scrub::{RuleConfig, Scrubber};

    let toml = "[[rules]]\nid = \"s\"\ndescription = \"s\"\nregex = '''(\\\\)'''\n";
    let scrubber = Scrubber::new(&RuleConfig::from_toml(toml).unwrap()).unwrap();
    let run = vec![b'\\'; 16 << 10];
    assert!(scrubber.scrub_text(&run[..64]).is_some());
    grows_linearly(
        "finds in a backslash run",
        |n| drop(scrubber.scrub_text(&run[..n])),
        2 << 10,
    );
}

/// Many `net use` secrets on one long line read the line once, not once a
/// secret, with or without a `{` before them.
#[cfg(all(feature = "scrub", feature = "windows"))]
#[test]
fn commands_on_one_long_line_are_linear() {
    use grippo::scrub::{RuleConfig, RuleSpec, Scrubber};

    let mut config = RuleConfig::default();
    config
        .rules
        .extend(RuleSpec::opt_in("windows-net-use-password"));
    let scrubber = Scrubber::new(&config).unwrap();
    for (name, head) in [
        ("commands on one line", "host: "),
        ("commands after a brace", "{ "),
    ] {
        let line = format!("{head}{}", r"net use \\s\s p4ss;".repeat(2048));
        assert!(scrubber.scrub_text(line.as_bytes()).is_some());
        grows_linearly(
            name,
            |n| drop(scrubber.scrub_text(&line.as_bytes()[..n])),
            4 << 10,
        );
    }
}

/// A line that misses after a run that gives characters back costs `grok!`'s
/// code work in step with its length, whatever follows the run.
#[cfg(feature = "grok")]
#[test]
fn grok_macro_misses_after_a_give_back_are_linear() {
    use grippo::__private::Steps;
    use grippo::grok::Compiled;

    const SIZE: usize = 16 << 10;
    let rows: [(&str, &Compiled, u8); 6] = [
        (
            "a held loop",
            grippo_macros::grok!("^.*(?:[a-z]+X)*Y$"),
            b'a',
        ),
        (
            "a loop",
            grippo_macros::grok!("^.*(?:[a-z]+X)*[a-z]$"),
            b'a',
        ),
        (
            "a switch",
            grippo_macros::grok!("^.*(?:[a-z]+X|[0-9]+Z)*Y$"),
            b'a',
        ),
        (
            "a run, then a loop",
            grippo_macros::grok!("^.*[0-9]*(?:[a-z]+X)*[a-z]$"),
            b'1',
        ),
        ("a choice", grippo_macros::grok!("^.*(?:[0-9]+|Z)Y$"), b'1'),
        (
            "a loop round a lazy run",
            grippo_macros::grok!("^.*(?:a.*?X)*Y$"),
            b'a',
        ),
    ];
    let mut broke = Vec::new();
    for (name, parser, fill) in rows {
        let mut line = vec![fill; 8 * SIZE];
        line.push(b'#');
        let last = |n: usize| &line[8 * SIZE - n..];
        let got = parser.steps(last(SIZE));
        assert!(
            matches!(got, Steps::NoMatch | Steps::Spent),
            "{name}: {got:?}"
        );
        let grew = linear(
            &format!("grok! miss after a give-back, {name}"),
            |n| {
                std::hint::black_box(parser.steps(last(n)));
            },
            SIZE,
        );
        broke.extend(grew.err());
    }
    assert!(broke.is_empty(), "{broke:#?}");
}
