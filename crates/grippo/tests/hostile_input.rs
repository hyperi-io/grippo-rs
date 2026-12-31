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

/// A list whose patterns start all along a line and never match looks for what
/// each needs once, and takes one buffer of group starts for every place it tries.
#[cfg(feature = "grok")]
#[test]
fn a_list_that_starts_all_along_a_line_reads_it_once() {
    use grippo::grok::Grok;
    use grippo::parse::Fields;

    let list = |[a, b]: [&str; 2]| {
        let all = Grok::builder("grok:list").pattern(a).pattern(b);
        all.build().unwrap()
    };
    let groups = format!(r"START\w+{}", "(?<f>z)".repeat(9_000));
    let g = list([&groups, &groups]);
    let asked = |n: usize| {
        let line = ["START!".repeat(n), "z".repeat(9_000)].concat();
        let parse = || g.parse_indexed(line.as_bytes(), &mut Fields::new());
        assert_eq!(parse().unwrap(), None);
        alloc::requested_by(parse).1
    };
    let (few, many) = (asked(4), asked(32));

    let g = list([r"START\w+MISSING", r"START\w+ABSENT"]);
    let missed = |n: usize| {
        let line = "START!".repeat(n);
        let won = g.parse_indexed(line.as_bytes(), &mut Fields::new());
        assert_eq!(won.unwrap(), None);
    };
    let read = linear("a list that starts all along a line", missed, 2_000);
    assert_eq!(
        (few, read),
        (many, Ok(())),
        "bytes requested at 4 starts and 32"
    );
}

/// A field that can end in two places, tried from every place of a long line, costs a first line work
/// in step with its length. Each count has a parser of its own, because one remembers its misses.
#[cfg(feature = "grok")]
#[test]
fn a_field_tried_all_along_a_line_is_linear() {
    use grippo::grok::Grok;
    use grippo::parse::Fields;

    let build = |_| {
        Grok::builder("grok:field")
            .pattern("^.*?%{YEAR:y}9$")
            .build()
    };
    let fresh: Vec<Grok> = (0..4).map(build).collect::<Result<_, _>>().unwrap();
    let fresh = std::cell::RefCell::new(fresh);
    let line = |n: usize| format!("{}{}9", "x".repeat(n / 2), "1".repeat(n));
    let work = |n: usize| {
        let (line, mut fields) = (line(n), Fields::new());
        let parser = fresh.borrow_mut().pop().unwrap();
        let won = parser.parse_indexed(line.as_bytes(), &mut fields).unwrap();
        let year = fields.get("y").map(|v| v.bytes.to_vec());
        let want = (n > 0).then(|| b"1111".to_vec());
        assert_eq!((won, year), (want.as_ref().map(|_| 0), want));
    };
    // Below this the regex runs a cheaper engine, which would read as growth.
    linear("a field tried all along a line", work, 1 << 16).unwrap();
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

/// A name read through many namespace declarations or a long URI, and a
/// DOCTYPE that goes on over many chunks, cost no more than their length.
#[cfg(feature = "xml")]
#[test]
fn xml_names_and_doctypes_are_linear() {
    use grippo::xml::{Paths, Slot, Slots, XmlConfig, XmlPath, XmlRecords};

    let rows: [(&str, fn(usize) -> String); 4] = [
        ("many prefixes", |n| {
            let declared = terms(r#"xmlns:p#="urn:e""#, n, " ");
            format!("<r {declared}>{}</r>", terms("<p#:x/>", n, ""))
        }),
        ("a prefix in each child", |n| {
            let declared = terms(r#"xmlns:p#="urn:e""#, n, " ");
            let children = terms(r#"<p#:x xmlns:q="urn:e"/>"#, n, "");
            format!("<r {declared}>{children}</r>")
        }),
        ("a long URI", |n| {
            let uri = "u".repeat(10 * n);
            format!(r#"<r xmlns:p="{uri}">{}</r>"#, "<p:x/>".repeat(n))
        }),
        ("a long URI with a reference", |n| {
            let uri = "u".repeat(10 * n);
            format!(r#"<r xmlns:p="&amp;{uri}">{}</r>"#, "<p:x/>".repeat(n))
        }),
    ];
    let path = XmlPath::parse_prefixed("r.e:y", &[("e", "urn:e")]).unwrap();
    let last = XmlPath::parse_prefixed("r.e:x[4095]", &[("e", "urn:e")]).unwrap();
    let paths = Paths::new([path, last]);
    let sizes = [0, 512, 4096];
    let at = |n: usize| sizes.iter().position(|&k| k == n).unwrap();
    let mut broke = Vec::new();
    for (i, (name, make)) in rows.into_iter().enumerate() {
        let docs = sizes.map(make);
        let values = |n: usize, slots: &mut Slots| {
            let values = paths.read_with(docs[at(n)].as_bytes(), slots);
            matches!(values.get(1), Some(Slot::Found(_)))
        };
        assert_eq!(values(4096, &mut Slots::new()), i < 2, "{name}");
        let work = |n: usize| {
            values(n, &mut Slots::new());
        };
        broke.extend(linear(&format!("xml {name}"), work, 512).err());
    }
    let docs = sizes.map(|n| format!("<!DOCTYPE r [{}]><r/>", "<!ENTITY a \"b\">".repeat(n)));
    let work = |n: usize| {
        let mut reader = XmlRecords::new(Arc::new(XmlConfig::default()));
        let mut out = Vec::new();
        let mut chunks = docs[at(n)].as_bytes().chunks(16);
        assert!(chunks.any(|c| reader.feed(c, &mut out).is_err()));
    };
    broke.extend(linear("xml a DOCTYPE in chunks", work, 512).err());
    none_broke(&broke);
}

/// A keyed walk, the JSON of each element it gives and many paths read at once
/// cost no more than the document and the paths.
#[cfg(all(feature = "record", feature = "xml"))]
#[test]
fn xml_records_are_linear() {
    use grippo::record::{Reads, Record, Walk, Xml};
    use grippo::xml::Keyed;

    let rules = [Keyed::new("r.i.x", "n")];
    let walk = |doc: &str| {
        let xml = Xml::new(doc.as_bytes()).with_keyed(&rules);
        let mut read = 0;
        xml.walk(|n| read += xml.text(n.at).unwrap().len()).unwrap();
        assert!(read > 0);
    };
    let long_name = |n: usize| {
        let root = "a".repeat(16 * n + 1);
        walk(&format!("<{root}>{}</{root}>", "<x>1</x>".repeat(n + 1)));
    };
    let objects = |n: usize| walk(&format!("<r>{}</r>", "<i><x n='k'>v</x></i>".repeat(n + 1)));
    let paths = |n: usize| {
        let mut builder = Reads::builder();
        for i in 0..n {
            builder.path(&["r", &format!("e{i}")]);
        }
        let mut found = 0;
        let doc = format!("<r>{}</r>", terms("<e#/>", n, ""));
        Xml::new(doc.as_bytes())
            .find_all(&builder.build(), |_, at| found += usize::from(at.is_ok()));
        assert_eq!(found, n);
    };
    let broke = [
        linear("a keyed walk under a long name", long_name, 512),
        linear("the JSON of many objects", objects, 512),
        linear("many paths to many children", paths, 512),
    ];
    none_broke(
        &broke
            .into_iter()
            .filter_map(Result::err)
            .collect::<Vec<_>>(),
    );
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

/// The reads a record's walk and lookups in steps make grow with the record: a
/// key missing below a deep value, and two places compared in a list a field
/// holds.
#[cfg(all(feature = "record", feature = "parse"))]
#[test]
fn a_records_reads_grow_linearly() {
    use grippo::parse::{FieldSink, FieldValue, Fields, Hint};
    use grippo::record::{Json, Reads, Record, Walk};
    #[cfg(feature = "format-kv")]
    use grippo::record::{LayerCache, LayerPlan};

    grows_linearly(
        "a key missing below a deep value",
        |n| {
            let depth = n / 8;
            let deep = format!("{}{{}}{}", r#"{"a":"#.repeat(depth), "}".repeat(depth));
            let mut path = vec!["a"; depth];
            path.push("missing");
            let json = Json::new(deep.as_bytes());
            assert!(json.find_below(deep.as_str(), &path).is_err());
        },
        8_192,
    );
    grows_linearly(
        "places compared in a field's list",
        |n| {
            let list = format!("[{}0]", "0,".repeat(n));
            let mut fields = Fields::new();
            fields.field("j", FieldValue::borrowed(list.as_bytes(), Hint::Json));
            let record = &fields;
            record
                .walk(|node| assert!(record.same_place(node.at, node.at)))
                .unwrap();
        },
        1_024,
    );
    grows_linearly(
        "paths into fields that hold JSON",
        |n| {
            let (mut fields, mut reads) = (Fields::new(), Reads::builder());
            for i in 0..n {
                let name = format!("k{i}");
                fields.field(&name, FieldValue::borrowed(br#"{"v":1}"#, Hint::Json));
                reads.path(&[name.as_str(), "v"]);
            }
            let mut found = 0;
            (&fields).find_all(&reads.build(), |_, at| found += usize::from(at.is_ok()));
            assert_eq!(found, n);
        },
        512,
    );
    #[cfg(feature = "format-kv")]
    for (name, pair) in [
        ("lists replaced in one layer", "k{}=a k{}=b "),
        ("escaped values replaced in one layer", r#"k{}="a\"b" "#),
    ] {
        grows_linearly(
            name,
            |n| {
                let record: String = (0..=n)
                    .map(|i| pair.replace("{}", &i.to_string()))
                    .collect();
                let plan = LayerPlan::from_chain("kv", &grippo::format::Formats::stock()).unwrap();
                let cache = LayerCache::new();
                let layered = plan.open(record.as_bytes(), &cache).unwrap();
                let mut edits = Vec::new();
                layered
                    .walk(|node| {
                        if node.depth == 0 {
                            edits.push((node.at, "M"));
                        }
                    })
                    .unwrap();
                assert_eq!(edits.len(), n + 1);
                layered.splice(&edits, &mut Vec::new()).unwrap();
            },
            512,
        );
    }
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

/// A log record that repeats an escaped `traceId` is written once, front to
/// back, however many ids it holds.
#[cfg(all(feature = "framing", feature = "format-ndjson"))]
#[test]
fn escaped_otlp_ids_in_one_record_are_linear() {
    use grippo::framing::{FrameState, FramingConfig, FramingPlan};

    let plan = FramingPlan::new(FramingConfig::OtlpJson).unwrap();
    let frame = |n: usize| {
        let ids = vec![r#""traceId":"\u0041B""#; n + 1].join(",");
        let export =
            format!(r#"{{"resourceLogs":[{{"scopeLogs":[{{"logRecords":[{{{ids}}}]}}]}}]}}"#);
        let mut out = Vec::new();
        let (state, now) = (&mut FrameState::default(), std::time::Instant::now());
        plan.frame(export.as_bytes(), state, now, &mut out).unwrap();
        let want = vec![r#""traceId":"ab""#; n + 1].join(",");
        assert_eq!(*out[0].bytes, *format!("{{{want}}}").as_bytes());
    };
    grows_linearly("escaped OTLP ids", frame, 4096);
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
        // Even at every size, because hex refuses an odd length unread.
        ("unclosed csv quotes", |n| {
            "\"a,\"a,".repeat(n / 6).into_bytes()
        }),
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

/// One edit to each attribute of a LEEF record costs what its header costs, at
/// most the first 16 KiB, whatever the record's length: the instructions of the
/// edits grow by about 8 when the record does. A header that doesn't close
/// inside the cap isn't LEEF, so those edits are refused.
#[cfg(feature = "format-leef")]
#[test]
fn edits_to_a_leef_record_cost_a_constant_each() {
    use grippo::format::leef::Leef;
    use grippo::parse::Parser;

    const SIZE: usize = 64 << 10;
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

/// A header with its pipes past the first 16 KiB, or the 2.0 field that holds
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
/// checked by the signature, it costs the same at 512 KiB as at 64 KiB.
#[cfg(all(feature = "format-cef", feature = "format-leef"))]
#[test]
fn a_flood_of_codes_in_a_header_costs_the_cap_and_no_more() {
    use grippo::format::{cef::Cef, leef::Leef};
    use grippo::parse::{Fields, Parser};

    const SIZE: usize = 64 << 10;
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
/// search of the first 16 KiB for the bytes a header walk stops at, read,
/// located or checked by the signature. A 2.0 header whose sixth field ends at
/// a pipe, or holds an `=` first, is complete where that byte is, and costs
/// less than a search whatever follows it. A 1 MiB line costs what its first
/// 16 KiB does, and none costs more than two and a half searches of them.
#[cfg(all(feature = "format-cef", feature = "format-leef"))]
#[test]
fn a_record_with_no_header_costs_a_search_or_two_of_the_cap() {
    use grippo::format::{cef::Cef, leef::Leef};
    use grippo::parse::{Fields, Parser};

    const CAP: usize = 16 << 10;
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
            "LEEF 2.0, a separator named, the first = 16,000 bytes on",
            false,
            big(&format!("LEEF:2.0|V|P|1|E|^|{}=1^", "a".repeat(16_000)), ""),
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
                        (*complete_cost.get_or_insert(cost) + pass / 16).min(pass)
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
/// before the sixth field changes neither, up to the 16 KiB of codes a header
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
            format!("LEEF:2.0|V|P|1|E|{}^|a=1^b=2", codes(4000)),
            true,
            Some('^'),
        ),
        (
            format!("LEEF:2.0|V|P|1|E|{}^|a=1^b=2", codes(4096)),
            true,
            Some('^'),
        ),
        (
            format!("LEEF:2.0|V|P|1|E|{}^|a=1^b=2", codes(4097)),
            false,
            None,
        ),
        (
            format!("LEEF:2.0|V|P|1|E|{}^|a=1^b=2", codes(8188)),
            false,
            None,
        ),
        (
            format!("LEEF:1.0|{}V|P|1|E|a=1\tb=2", codes(4096)),
            true,
            Some('\t'),
        ),
        (
            format!("LEEF:1.0|{}V|P|1|E|a=1\tb=2", codes(4097)),
            false,
            None,
        ),
        (
            "\x1b[32mLEEF:2.0|V|P|1|E|^|a=1^b=2".to_string(),
            true,
            Some('^'),
        ),
        (
            format!("LEEF:2.0|V|P|1|E|{}a=1\tb=2", codes(4000)),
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
    ),
    feature = "xml"
))]
fn terms(term: &str, n: usize, join: &str) -> String {
    let all: Vec<String> = (0..n).map(|k| term.replace('#', &k.to_string())).collect();
    all.join(join)
}

/// Fails with every broken row listed.
#[cfg(any(
    feature = "expr",
    feature = "scrub-json",
    all(feature = "backtracking", feature = "grok"),
    all(
        feature = "format-dissect",
        feature = "format-csv",
        feature = "format-kv-patterns",
        feature = "format-w3c",
        feature = "grok"
    ),
    feature = "strmatch",
    feature = "xml"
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

/// A set of filters that lower over 32 fields, a stage that looks a root up for
/// each `has()`, and a set of filters on one field over a longer broken record,
/// take instructions in step with their count.
#[cfg(feature = "expr")]
fn sets_and_stages_grow_linearly(label: &str, fallback: grippo::expr::Fallback) -> Vec<String> {
    use grippo::expr::{Options, Program, ProgramSet};
    use grippo::record::{Json, Reads};

    let filters: Vec<String> = (0..4096)
        .map(|k| format!("f{} == 'x{k}'", k % 32))
        .collect();
    let options = Options::default().with_fallback(fallback);
    let compile = |n: usize| {
        let set = ProgramSet::compile(&filters[..n], &options).unwrap();
        assert_eq!(set.refused().len(), 0);
    };
    let presence = options.clone().with_root_presence(true);
    let staged = [512, 4096].map(|n| {
        let mut builder = Reads::builder();
        let text = terms("has(f#)", n, " || ");
        let program = Program::compile_in(&text, &presence, &mut builder).unwrap();
        (n, program, builder.build())
    });
    let eval = |n: usize| {
        if let Some((_, program, reads)) = staged.iter().find(|row| row.0 == n) {
            let mut frame = vec![None; reads.len()];
            let _ = program.eval_in(&mut reads.stage(Json::new(b"{}"), &mut frame));
        }
    };
    let broken = [512, 4096].map(|n| {
        let filters: Vec<String> = (0..n).map(|k| format!("a == 'x{k}'")).collect();
        let set = ProgramSet::compile(&filters, &options).unwrap();
        (
            n,
            set,
            format!("{{\"pad\":\"{}\u{1}\",\"a\":\"x7\"}}", "y".repeat(8 * n)),
        )
    });
    let matching = |n: usize| {
        if let Some((_, set, record)) = broken.iter().find(|row| row.0 == n) {
            set.matching(record.as_bytes(), &mut Vec::new());
        }
    };
    [
        linear(&format!("{label}set on a broken record"), matching, 512),
        linear(&format!("{label}set of many filters"), compile, 512),
        linear(&format!("{label}staged has() of a root"), eval, 512),
    ]
    .into_iter()
    .filter_map(Result::err)
    .collect()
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

    // Every row but two is under cel's 100,000 code points, so it gets as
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
        Row::new(
            "1,000,000 nots, past the length limit",
            vec![b'!'; 1_000_000],
            1,
        ),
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
        let sized: [(&str, fn(usize) -> String); 7] = [
            ("or", |n| terms("a == '#'", n, " || ")),
            ("distinct fields", |n| terms("f# == g#", n, " || ")),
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
        broke.extend(sets_and_stages_grow_linearly(&label, fallback));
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

/// A caller's own loop of searches on the backtracking tier costs instructions in step with the
/// text, UTF-8 or not. The rows broken.
#[cfg(all(feature = "backtracking", feature = "glob", feature = "grok"))]
fn searches_from_each_match_grow_linearly() -> Vec<String> {
    let mut broke = Vec::new();
    for (name, line) in [
        ("ASCII", &b"ab,"[..]),
        ("UTF-8", "\u{e9}b,".as_bytes()),
        ("bytes that aren't UTF-8", b"\xe9b,"),
    ] {
        let m = grippo::strmatch::StrMatcher::builder();
        let m = m.backtracking(true).build("b(?=,)").unwrap();
        let texts = [0, 4096, 8 * 4096].map(|n| (n, line.repeat(n)));
        let work = |n: usize| {
            let (_, text) = texts.iter().find(|(k, _)| *k == n).unwrap();
            let (mut at, mut found) = (0, 0);
            while let Ok(Some(m)) = m.try_find_from(text, at) {
                (at, found) = (m.end, found + 1);
            }
            assert_eq!(found, n);
        };
        broke.extend(linear(&format!("searches from each match, {name}"), work, 4096).err());
    }
    broke
}

/// `n` groups that `open` opens, round `32 * n` characters.
#[cfg(all(feature = "backtracking", feature = "glob", feature = "grok"))]
fn deep(open: &str, n: usize) -> String {
    format!("{}{}{}", open.repeat(n), "a".repeat(32 * n), ")".repeat(n))
}

/// Reading a pattern costs instructions in step with its length, whatever the
/// construct it repeats. The rows broken.
#[cfg(all(feature = "backtracking", feature = "glob", feature = "grok"))]
fn patterns_grow_linearly() -> Vec<String> {
    use grippo::Dialect::{Java, JavaScript, Pcre, Python, Rust};
    use grippo::strmatch::StrMatcher;

    /// `n` characters with no two side by side, so a set of them holds `n` ranges.
    fn spread(n: usize) -> String {
        (0x4E00..)
            .step_by(2)
            .take(n)
            .filter_map(char::from_u32)
            .collect()
    }
    /// The first `n` characters past ASCII that `RegExp`'s i flag folds.
    fn cased(n: usize) -> String {
        ('\u{100}'..='\u{FFFF}')
            .filter(|c| c.is_lowercase() && c.to_uppercase().ne([*c]))
            .take(n)
            .collect()
    }

    // A group that never closes, or an empty branch ahead of another, stops the build after
    // the reader, ahead of the engines.
    let read: [(&str, _, fn(usize) -> String, usize); 16] = [
        (
            "nested repeats before a line end",
            Java,
            |n| format!("{}a{}$", "(".repeat(n), ")+".repeat(n)),
            2,
        ),
        (
            "a quoted run in a class",
            Pcre,
            |n| format!(r"[\Q{}\E]", spread(n)),
            512,
        ),
        (
            "named groups",
            Pcre,
            |n| terms("(?<g#>a)", n, "") + "(",
            512,
        ),
        (
            "named groups",
            Java,
            |n| terms("(?<g#>a)", n, "") + "(?<g0>",
            512,
        ),
        (
            "named groups",
            Python,
            |n| terms("(?P<g#>a)", n, "") + "(",
            512,
        ),
        (
            "POSIX names that never close",
            Pcre,
            |n| format!("[{}]", "[:".repeat(n)),
            2048,
        ),
        (
            "multi-line carets",
            Pcre,
            |n| format!("(?m)|{}b", "^".repeat(n)),
            1024,
        ),
        (
            "named captures",
            JavaScript,
            |n| format!("/{}(?=b)/", terms("(?<g#>a)", n, "")),
            512,
        ),
        (
            "a class of cased characters",
            JavaScript,
            |n| format!("/[{}]/i", cased(n)),
            160,
        ),
        (
            "nested lookaheads round a long text",
            JavaScript,
            |n| format!("/{}/", deep("(?=", n)),
            15,
        ),
        (
            "nested lookbehinds round a long text",
            Python,
            |n| deep("(?<=", n),
            15,
        ),
        (
            "a class of characters apart",
            Python,
            |n| format!("[{}](", spread(n)),
            512,
        ),
        (
            "flag groups at the start",
            Python,
            |n| format!("{}(", "(?s)".repeat(n)),
            512,
        ),
        (
            "a class of cased characters",
            Python,
            |n| format!("(?i)[{}](", cased(n)),
            160,
        ),
        (
            "empty branches",
            Pcre,
            |n| format!("a??{}", "|()".repeat(n)),
            1024,
        ),
        (
            "parts with no literal in them",
            Rust,
            |n| "[a-z]+[A-Z]+".repeat(n),
            256,
        ),
    ];
    let mut broke = Vec::new();
    for (name, dialect, make, size) in read {
        let texts = [0, size, 8 * size].map(|n| (n, make(n)));
        let work = |n: usize| {
            let (_, text) = texts.iter().find(|(k, _)| *k == n).unwrap();
            let _ = StrMatcher::builder()
                .dialect(dialect)
                .backtracking(dialect == JavaScript)
                .build(text);
        };
        broke.extend(linear(&format!("{dialect:?} {name}"), work, size).err());
    }
    // Names that never close, a lookahead ahead of them to send the text to the backtracking tier.
    let work = |n: usize| {
        let _ = StrMatcher::builder()
            .backtracking(true)
            .build(&format!("(?=a){}", "(?<(?'".repeat(n)));
    };
    broke.extend(linear("Rust group names that never close", work, 2048).err());
    broke.extend(searches_from_each_match_grow_linearly());
    broke.extend(grok_patterns_grow_linearly());
    let long = "a".repeat(1 << 16) + "[ab]+$";
    let (_, used) = on_worker("a long text before a run", move || {
        StrMatcher::new(&long).is_ok()
    });
    eprintln!("hostile a long text before a run: peak {used}");
    if used > 160 << 16 {
        broke.push(format!("a long text before a run: peak {used} bytes"));
    }
    for (dialect, open, close) in [(Pcre, "[", "]"), (JavaScript, "/[", "]/u")] {
        let texts = [0, 1, 8].map(|n| (n, format!("{open}{}{close}", r"\p{L}".repeat(n))));
        let work = |n: usize| {
            let (_, text) = texts.iter().find(|(k, _)| *k == n).unwrap();
            let _ = StrMatcher::builder().dialect(dialect).build(text);
        };
        broke.extend(constant(&format!("{dialect:?} a repeated property"), work, 1).err());
    }
    broke
}

/// Optional parts beside a word build in step with their number, and 20,000 of them would overflow
/// a worker's stack at a call each.
#[cfg(feature = "strmatch")]
#[test]
fn optional_parts_build_in_linear_time() {
    use grippo::strmatch::StrMatcher;

    let before = |n| "a?".repeat(n) + "GET";
    let after = |n| "GET".to_owned() + &"a?".repeat(n);
    on_worker("20,000 optional parts", move || {
        for pattern in [before(20_000), after(20_000)] {
            StrMatcher::new(&pattern).unwrap();
        }
    });
    let work = |make: fn(usize) -> String| move |n| drop(StrMatcher::new(&make(n)).unwrap());
    grows_linearly("optional parts before a word", work(before), 512);
    grows_linearly("optional parts after a word", work(after), 512);
}

/// [`patterns_grow_linearly`] for the names a grok pattern holds.
#[cfg(all(feature = "backtracking", feature = "glob", feature = "grok"))]
fn grok_patterns_grow_linearly() -> Vec<String> {
    use grippo::Dialect::{Oniguruma, Pcre, Rust};
    use grippo::grok::Grok;

    // The last row stops at its first reference, where the empty pattern `linear` takes off
    // builds a matcher, so its text is long enough to dwarf that.
    let grok: [(&str, _, fn(usize) -> String, usize); 6] = [
        (
            "POSIX names that never close",
            Oniguruma,
            |n| format!("[{}a]", "[:".repeat(n)),
            1024,
        ),
        (
            "POSIX names that never close",
            Pcre,
            |n| format!("[{}a]", "[:".repeat(n)),
            1024,
        ),
        (
            "backreferences that never close",
            Oniguruma,
            |n| r"\k<\k'".repeat(n),
            1024,
        ),
        (
            "group names that never close",
            Oniguruma,
            |n| "(?<(?'".repeat(n),
            1024,
        ),
        (
            "named groups read back",
            Rust,
            |n| terms("(?<g#>a)", n, "") + &r"\k<g0>".repeat(n),
            1024,
        ),
        (
            "references that never close",
            Rust,
            |n| "%{".repeat(n),
            8192,
        ),
    ];
    let mut broke = Vec::new();
    for (name, dialect, make, size) in grok {
        let work = |n: usize| {
            let _ = Grok::builder("grok:hostile")
                .dialect(dialect)
                .pattern(make(n))
                .build();
        };
        broke.extend(linear(&format!("grok {dialect:?} {name}"), work, size).err());
    }
    broke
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
    broke.extend(patterns_grow_linearly());
    none_broke(&broke);
}

/// Lines cut inside a character, or holding a byte that starts none, near
/// their end, and lines of whole characters: a pattern on fancy-regex reads
/// each without a panic, in grok and in every strmatch call.
#[cfg(all(feature = "backtracking", feature = "grok"))]
#[test]
fn a_line_cut_inside_a_character_never_panics() {
    use grippo::grok::Grok;
    use grippo::parse::{Fields, Parser};
    use grippo::strmatch::{ReplaceSyntax, StrMatcher};

    type Read = Box<dyn Fn(&[u8]) + Send>;

    let heads = [
        "",
        "7",
        "10.0.0.1 10.0.0.2",
        "a=1 b=10.0.0.256 3.14 host.example.com",
        "caf\u{e9} 10.0.0.1 \u{65e5}\u{672c} aa bb aa",
    ];
    let tails: [&[u8]; 14] = [
        b"",
        b"\xff",
        b"\xff ",
        b"\xffab",
        b"\xffabc",
        b"\x80",
        b"\xc3",
        b"\xe2\x82",
        b"\xf0\x9f\x98",
        b"\xf0\x9f\x98\n",
        b"\xe9 p",
        "\u{e9}".as_bytes(),
        "\u{20ac}\n".as_bytes(),
        "x\u{1f600}".as_bytes(),
    ];
    let lines: Vec<Vec<u8>> = heads
        .iter()
        .flat_map(|head| tails.map(|tail| [head.as_bytes(), tail].concat()))
        .collect();

    let mut readers: Vec<(String, Read)> = Vec::new();
    let names = ["IP", "IPV4", "NUMBER", "HOSTNAME", "INT", "MAC", "WORD"];
    let ends = ["IP", "NUMBER", "HOSTNAME", "GREEDYDATA", "DATA"];
    for (name, end) in names.iter().flat_map(|n| ends.map(|e| (n, e))) {
        for between in [".*", " .* ", ".", " "] {
            let pattern = format!("%{{{name}:a}}{between}%{{{end}:b}}");
            let grok = Grok::builder("grok:cut").pattern(&pattern).build().unwrap();
            let read = move |line: &[u8]| {
                let _ = grok.parse(line, &mut Fields::new());
            };
            readers.push((pattern, Box::new(read)));
        }
    }
    for pattern in [
        r"(?<!\d).*(?<!\d)\d+(?!\d)",
        r"(\w+).*\1",
        r"(?i)(\w+).*\1",
        r".(?<=.)",
        r"(?s).(?<=.)",
        r"(?s)(?<=.).",
        r"(?=.)",
        r"(?!a).",
        r"[^a](?!b)",
        r"\S+(?<!x)",
        r"\b.(?=.|$)",
        r"(?>.*).?",
        r".*(?<!\n)$",
    ] {
        let m = StrMatcher::builder()
            .backtracking(true)
            .build(pattern)
            .unwrap_or_else(|e| panic!("{pattern}: {e}"));
        let to = m.replacement(b"<$0>", ReplaceSyntax::Literal);
        let read = move |line: &[u8]| {
            let _ = m.try_find(line);
            assert!(m.find_iter(line).all(|f| f.end <= line.len()));
            let _ = (m.captures(line), m.captures_iter(line).count());
            let _ = (m.replace_all(line, &to), m.split(line).count());
            for from in 0..=line.len() {
                let _ = m.captures_at(line, from);
            }
        };
        readers.push((format!("strmatch {pattern}"), Box::new(read)));
    }
    let mut broke = Vec::new();
    for (name, read) in readers {
        for line in &lines {
            let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(line)));
            if ran.is_err() {
                let whole = std::str::from_utf8(line).is_ok();
                broke.push(format!(
                    "{name}: {:?}, UTF-8 {whole}",
                    line.escape_ascii().to_string()
                ));
            }
        }
    }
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

/// A set whose regexes can each start all along a haystack and match nowhere
/// in it reads it a fixed number of times.
#[cfg(feature = "strmatch")]
#[test]
fn a_set_whose_regexes_start_all_along_a_haystack_is_linear() {
    use grippo::strmatch::StrMatcherSet;

    let set = StrMatcherSet::new(["ab[^z]*z", r"abab\w+!", r"\d+baba", "abz"]).unwrap();
    let hay = b"ab".repeat(8 * 2_000);
    let asked = |ask: fn(&StrMatcherSet, &[u8]) -> bool| {
        let (set, hay) = (&set, &hay);
        move |n: usize| assert!(!ask(set, &hay[..2 * n]))
    };
    grows_linearly("a set is_match", asked(StrMatcherSet::is_match), 2_000);
    grows_linearly("a set find", asked(|s, h| s.find(h).is_some()), 2_000);
    grows_linearly(
        "a set find_iter",
        asked(|s, h| s.find_iter(h).next().is_some()),
        2_000,
    );
}

/// A long text whose matches keep starting and failing goes to a lazy DFA. The first
/// search costs up to 4 times as much on 8 times the text, and 8 times without.
#[cfg(feature = "strmatch")]
#[test]
fn a_long_failing_text_is_read_by_a_lazy_dfa() {
    use grippo::strmatch::StrMatcher;

    let mut broke = Vec::new();
    for (pattern, unit, size) in [
        // The walk reads a shorter text of these two for less than the DFA's build.
        (r"(\w+)=(\d+)!", "a=1", 16_000),
        (r"\d+baba", "ab", 4_000),
        (r"ab[^z]*z\d", "ab", 2_000),
        (r"abab\w+!", "ab", 2_000),
    ] {
        let first = |n: usize| {
            let m = StrMatcher::new(pattern).unwrap();
            // A chain stops at once where its last text is nowhere.
            let hay = unit.repeat(n) + " !z";
            assert_eq!(m.find(hay.as_bytes()), None);
        };
        broke.extend(growth(pattern, first, size, 6).err());
    }
    none_broke(&broke);
}

/// A run read back from each place its next literal stands costs at most the
/// run's own length each time, and nothing in a text shorter than that.
#[cfg(feature = "strmatch")]
#[test]
fn a_run_read_back_from_each_literal_is_linear() {
    use grippo::strmatch::StrMatcher;

    for (pattern, unit, size) in [
        ("[a-z]{500}a[0-9]", "bbbbbbbbbbbbbbbba", 500),
        ("([ab]{32768})bZ?", "aaaaaaaaaaaaaaab", 256),
    ] {
        let m = StrMatcher::new(pattern).unwrap();
        let hay = unit.repeat(8 * size);
        let find = |n: usize| assert_eq!(m.find(&hay.as_bytes()[..unit.len() * n]), None);
        grows_linearly(pattern, find, size);
    }
    // A count as long as the text, which each run is a character short of.
    for (count, unit) in [("[a\u{e9}]{#}a", "\u{e9}a"), ("[ab\u{e9}]{#}-", "\u{e9}b")] {
        let rows = [0, 512, 8 * 512].map(|n: usize| {
            let m = StrMatcher::new(&count.replace('#', &(n + 1).to_string())).unwrap();
            (n, m, " ".repeat(16 * n) + &unit.repeat(n / 2) + " -")
        });
        let find = |n: usize| {
            let (_, m, hay) = rows.iter().find(|(k, ..)| *k == n).unwrap();
            assert_eq!(m.find(hay.as_bytes()), None);
        };
        grows_linearly(count, find, 512);
    }
}

/// A template of names that never close is read once.
#[cfg(feature = "strmatch")]
#[test]
fn a_replacement_of_open_names_is_linear() {
    use grippo::strmatch::{ReplaceSyntax, StrMatcher};

    let m = StrMatcher::new("(?P<x>a)").unwrap();
    let text = "$<".repeat(8 * 1_000);
    let read = |n: usize| {
        let _ = m.replacement(&text[..2 * n], ReplaceSyntax::JavaScript);
    };
    grows_linearly("a replacement of open names", read, 1_000);
}

/// A set of literals each the start of the next holds a candidate a start until no longer literal
/// can beat it, however long the haystack.
#[cfg(feature = "strmatch")]
#[test]
fn a_boundary_set_of_nested_literals_searches_in_bounded_memory() {
    use grippo::LiteralSet;

    let words = (1..=256).map(|n| "-".repeat(n));
    let set = LiteralSet::builder().boundary(true).build(words).unwrap();
    let hay = vec![b'-'; 65_536];
    let (found, used) = on_worker("a boundary set of 256 nested literals", move || {
        set.find_iter(&hay)
            .filter(|m| m.end - m.start == 256)
            .count()
    });
    assert_eq!(found, 256);
    assert!(used <= SETUP, "peak {used} bytes, bound {SETUP}");
}

/// Matches that wait on a longer literal, which never comes, cost a set with a boundary the same
/// each however many wait.
#[cfg(feature = "strmatch")]
#[test]
fn a_boundary_set_with_many_matches_waiting_is_linear() {
    use grippo::LiteralSet;

    let sizes = [0, 2_048, 16_384];
    let sets = sizes.map(|n| {
        let words = ["-".to_owned(), "x".repeat(n + 1)];
        LiteralSet::builder().boundary(true).build(words).unwrap()
    });
    let hay = [b'-'; 16_384];
    let find = |n: usize| {
        let at = sizes.iter().position(|&size| size == n).unwrap();
        assert_eq!(sets[at].find_iter(&hay[..n]).count(), n);
    };
    grows_linearly("matches that wait on a longer literal", find, sizes[1]);
}

/// A set of 1,000 words and 12 regexes searches in memory that grows with its
/// patterns, not with their square.
#[cfg(feature = "strmatch")]
#[test]
fn a_large_set_with_regexes_searches_in_bounded_memory() {
    use grippo::strmatch::StrMatcherSet;

    let words = (0..1000).map(|i| format!("tool{i}-scan"));
    let regexes = (0..12).map(|i| format!(r"agent{i}/\d+\.\w+"));
    let set = StrMatcherSet::new(words.chain(regexes)).unwrap();
    let hay = b"GET /tool7-scan HTTP/1.1 agent3/1.x tool999-scan agent11/22.beta ".repeat(64);
    let (found, used) = on_worker("a set of 1,012 patterns", move || {
        assert!(set.is_match(&hay) && set.find(&hay).is_some());
        set.find_iter(&hay).count()
    });
    eprintln!("hostile a set of 1,012 patterns: peak {used}, {found} matches");
    assert_eq!(found, 64 * 4);
    assert!(used <= 16 << 20, "peak {used} bytes, bound 16 MiB");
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

/// Crafted and everyday rows the bundled scrubber reads once: digits set
/// apart, where every group could start a card or an IBAN, quotes and keys
/// whose values never close, and schemes run together. 4 KB of each takes
/// under 20 million instructions, about 2 ms. A check of the caller's that
/// takes every length and gap there is keeps them in step.
#[cfg(feature = "scrub")]
#[test]
fn rows_of_one_text_scrub_in_linear_work() {
    use grippo::scrub::{RuleConfig, Scrubber};

    let scrubber = Scrubber::bundled().unwrap();
    let (digits, gaps): (Vec<usize>, Vec<usize>) = ((1..=19).collect(), (1..19).collect());
    let own = format!(
        "[[pii.add]]\nid = \"own\"\ndigits = {digits:?}\ngaps = {gaps:?}\nwords = [\"own\"]"
    );
    let own = Scrubber::new(&RuleConfig::from_toml(&own).unwrap()).unwrap();
    let rows = [
        ("", "1 "),
        ("", "0 "),
        ("", "1\t"),
        ("", "0-"),
        ("", "1-"),
        ("", "1\u{301}"),
        ("", "1 1\u{200b}"),
        ("", "4111 "),
        ("", "DE89 "),
        ("", "a@b.co "),
        ("", "\u{201c}value=/user:name="),
        ("", "name=value="),
        ("", "&Authorization: "),
        ("", "'password=password="),
        ("", "AKIApassword=\""),
        ("msg=\"", "a password:\" b=\""),
        ("msg=\"", "password:"),
        ("\\\\\\\"", "\"password=\u{201d}"),
        ("\\\\\\\"", "{{\":password="),
        ("", "\\\\\\\"password=name=\\"),
        ("\\\\\\\"$", "--password \u{201c}{\""),
        ("mysql -p\"", "|"),
        ("mysql \\\"", "\\n"),
        ("", "mysql 'a "),
        ("", "ConvertTo-SecureString ${"),
        ("", "ConvertTo-SecureString ,"),
        ("ConvertTo-SecureString ", "\\\"["),
        ("ConvertTo-SecureString ", "\\\"\n"),
        ("ConvertTo-SecureString ", "\\n\\\""),
        ("ConvertTo-SecureString \\u0022", "password=\\\"&"),
        ("", "\\u0022password\\u0022:\\u0022"),
        ("password=\\u0022", "a`\\u0022"),
        ("password=\"", "a`\""),
        ("\"password: ", "a\\n"),
        ("", "token%253D"),
    ];
    // Each `Name(` left open is read for 4 KB, so its growth shows only past that.
    let windowed = ("\u{201c}${", "$\tAuthorization: Some(");
    let mut broke = Vec::new();
    for ((head, unit), size) in rows
        .iter()
        .map(|row| (row, 4 << 10))
        .chain([(&windowed, 32 << 10)])
    {
        let scrub_by = |s: &Scrubber, n: usize| {
            let text = format!("{head}{}", unit.repeat(n / unit.len()));
            drop(s.scrub_text(text.as_bytes()));
        };
        let scrub = |n: usize| scrub_by(&scrubber, n);
        let name = format!("{:?}", [head, unit]);
        broke.extend(linear(&name, scrub, size).err());
        broke.extend(linear(&format!("own {name}"), |n| scrub_by(&own, n), size).err());
        match grippo_testkit::instructions::user_instructions(|| scrub(4 << 10)) {
            Ok(n) if n > 20_000_000 => broke.push(format!("{name}: {n} instructions at 4 KB")),
            counted => eprintln!("hostile {name}: {counted:?} at 4 KB"),
        }
    }
    assert!(broke.is_empty(), "{}", broke.join("\n"));
}

/// Many commands on one long line read the line once, not once a command, after
/// a `{` or not, and where each opens a quote with no clear close.
#[cfg(all(feature = "scrub", feature = "windows"))]
#[test]
fn commands_on_one_long_line_are_linear() {
    use grippo::scrub::{RuleConfig, RuleSpec, Scrubber};

    let mut config = RuleConfig::default();
    config
        .rules
        .extend(RuleSpec::opt_in("windows-net-use-password"));
    let scrubber = Scrubber::new(&config).unwrap();
    let net = r"net use \\s\s p4ss;";
    for (name, head, command) in [
        ("commands on one line", "host: ", net),
        ("commands after a brace", "{ ", net),
        ("commands in unclear quotes", "", r"net use \\s\s 'a p4ss;"),
    ] {
        let line = format!("{head}{}", command.repeat(2048));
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

/// Errors that quote a long name.
#[cfg(all(
    feature = "full",
    feature = "scrub",
    feature = "expr-cel",
    feature = "framing",
    feature = "time"
))]
mod long_names {
    use std::error::Error;

    use grippo::format::Formats;
    use grippo::parse::{Fields, Resolve, ResolveError};
    use grippo::xml::{XmlConfig, XmlPath, to_records};
    use grippo_testkit::alloc;

    use super::{all_formats, none_broke};

    /// What an error still says once the name is cut, and a call that quotes the name it's given.
    type Refusal = (&'static str, fn(&str) -> Option<Box<dyn Error>>);

    fn refused<T, E: Error + 'static>(result: Result<T, E>) -> Option<Box<dyn Error>> {
        result.err().map(|e| Box::new(e) as Box<dyn Error>)
    }

    fn xml(doc: &str) -> Option<Box<dyn Error>> {
        refused(to_records(doc.as_bytes(), &XmlConfig::default()))
    }

    fn resolve(name: &str) -> Option<Box<dyn Error>> {
        refused(Formats::stock().resolve(name, None))
    }

    fn expand(pattern: &str) -> Option<Box<dyn Error>> {
        let dialect = grippo::grok::Dialect::default();
        refused(grippo::grok::expand(
            pattern,
            &grippo::grok::Library::default(),
            dialect,
        ))
    }

    const REFUSALS: &[Refusal] = &[
        ("ends inside", |n| xml(&format!("<r><{n}>"))),
        ("closes <m>", |n| xml(&format!("<r><m></{n}></r>"))),
        ("an unknown entity", |n| xml(&format!("<r>&{n};</r>"))),
        ("entity", |n| xml(&format!("<r a=\"&{n};\"/>"))),
        ("isn't UTF-8", |n| {
            xml(&format!("<?xml version=\"1.0\" encoding=\"{n}\"?><r/>"))
        }),
        ("has no namespace bound", |n| {
            refused(XmlPath::parse(&format!("{n}:a")))
        }),
        ("no parser named", resolve),
        ("in lower case", |n| resolve(&n.to_uppercase())),
        ("an instance name has no `.`", |n| {
            resolve(&format!("json:{n}.{n}"))
        }),
        ("needs settings", |n| resolve(&format!("grok:{n}"))),
        ("can't detect this one", |n| {
            Some(Box::new(ResolveError::Undetectable(n.to_owned())))
        }),
        ("no grok definition", |n| {
            expand(&format!("%{{{}}}", n.to_uppercase()))
        }),
        ("a JSON pointer is empty", |n| {
            refused(n.parse::<grippo::framing::JsonPointer>())
        }),
        ("has letter Q", |n| {
            let java = grippo::time::StrptimeDialect::Java;
            refused(grippo::time::TimeFormat::strptime(java, &format!("Q{n}")))
        }),
        ("names no group", |n| {
            let matcher = grippo::strmatch::StrMatcher::new("a").unwrap();
            let syntax = grippo::strmatch::ReplaceSyntax::Java;
            refused(matcher.try_replacement(format!("${{{n}}}"), syntax))
        }),
        ("names no code page", |n| {
            let settings = serde_json::json!({ "charset": n });
            let formats = grippo::format::Formats::stock();
            refused(formats.resolve("charset:x", Some(&settings)))
        }),
        ("unknown field", |n| {
            let settings = serde_json::json!({ n: 1 });
            let formats = grippo::format::Formats::stock();
            refused(formats.resolve("aws_vpc_flow", Some(&settings)))
        }),
        ("a path is empty", |n| {
            let mut config = grippo::xml::XmlConfig::default();
            n.clone_into(&mut config.envelopes[0].element);
            config.envelopes[0].content = String::new();
            refused(config.check())
        }),
        ("not a path of local names", |n| {
            let mut config = grippo::xml::XmlConfig::default();
            config.carry = vec![(n.to_owned(), "/a//b".to_owned())];
            refused(config.check())
        }),
        ("fault:", |n| {
            let ns = "http://schemas.xmlsoap.org/soap/envelope/";
            let fault = format!("<faultcode>s:Server</faultcode><faultstring>{n}</faultstring>");
            xml(&format!(
                "<s:Envelope xmlns:s=\"{ns}\"><s:Body><s:Fault>{fault}</s:Fault></s:Body></s:Envelope>"
            ))
        }),
        ("no LogFP member", |n| {
            refused(n.parse::<grippo::scrub::LogFp>())
        }),
        ("unknown PII region", |n| {
            let config = grippo::scrub::RuleConfig::default();
            let rules = grippo::scrub::ScrubRules::builder().regions([n]);
            refused(rules.build(&config))
        }),
        ("at bytes 2..", |n| {
            refused(grippo::expr::Program::compile(&format!("1 {n}")))
        }),
    ];

    /// An error shows 64 bytes of a name and what was wrong with it, asks for no more than it
    /// shows, and holds the whole name.
    #[test]
    fn a_long_name_is_cut_where_an_error_is_shown() {
        // Past what a CEL text may hold, no name in it is read.
        let names = ["a", "b"].map(|end| "n".repeat(90_000) + end);
        let mut broke = Vec::new();
        for (why, call) in REFUSALS {
            let Some(errors) = call(&names[0]).zip(call(&names[1])) else {
                broke.push(format!("{why}: not refused"));
                continue;
            };
            let held = [&errors.0, &errors.1].map(|e| format!("{e:?}"));
            if held[0] == held[1] || held[0].len() < names[0].len() {
                broke.push(format!("{why}: a field holds a cut name"));
            }
            // The first showing of a CEL refusal runs cel's parser.
            let _ = errors.0.to_string();
            let (shown, asked) = alloc::requested_by(|| errors.0.to_string());
            let run = shown.to_lowercase();
            if !shown.contains(why)
                || !run.contains(&"n".repeat(50))
                || run.contains(&names[0][..65])
            {
                broke.push(format!("{why}: {shown:.300}"));
            }
            if asked > 8 << 10 {
                broke.push(format!("{why}: {asked} bytes asked to show it"));
            }
        }
        // These put more than the name in what they quote.
        let longer = ["an instance name has", "needs settings", "has letter Q"];
        let name = "n".repeat(64);
        for (why, call) in REFUSALS
            .iter()
            .filter(|(why, _)| !longer.iter().any(|l| why.starts_with(l)))
        {
            let shown = call(&name).map_or_else(String::new, |e| e.to_string());
            if !shown.to_lowercase().contains(&name) || shown.contains("...") {
                broke.push(format!("{why}: 64 bytes shown as {shown}"));
            }
        }
        none_broke(&broke);
    }

    /// cel reports each bad character of a text, a line each.
    #[test]
    fn a_long_list_of_cel_errors_says_how_many_it_left_out() {
        let error = grippo::expr::Program::compile(&"# ".repeat(1_000)).unwrap_err();
        let shown = error.to_string();
        assert!(
            shown.len() < 1_100 && shown.contains(" more lines "),
            "{shown}"
        );
        assert!(error.why().lines().count() >= 1_000);
    }

    /// Each format reads a record that opens with a long name and breaks after it.
    #[test]
    fn a_long_name_is_cut_in_every_format_error() {
        let n = "n".repeat(1 << 20);
        let formats = all_formats();
        let records = [
            format!("{{\"{n}\":"),
            format!("{{\"{n}\":1,\"{n}\":tru}}"),
            format!("{n}=\"a"),
            format!("{n}: [a\n{n}: }}"),
            format!("[{n}]\n{n}\n[{n}"),
            format!("{n} = {n}\n{n} = 1"),
            format!("\"{n}\",\"a"),
            format!("<14>1 - - - - - [{n} a=\"b"),
            format!("CEF:0|{n}|a"),
            format!("LEEF:2.0|{n}|a"),
            format!("<r><{n}></r>"),
            format!("{n}{{a=\"b}} 1"),
            format!("{n}%zz={n}"),
        ];
        let (mut broke, mut refusing) = (Vec::new(), 0);
        for chain in formats.formats() {
            let Ok(parser) = formats.resolve(chain, None) else {
                continue;
            };
            let parse = |record: &String| parser.parse(record.as_bytes(), &mut Fields::new()).err();
            let errors = records.iter().filter_map(parse);
            let shown: Vec<usize> = errors.map(|e| e.to_string().len()).collect();
            refusing += usize::from(!shown.is_empty());
            if shown.iter().any(|&len| len > 1024) {
                broke.push(format!("{chain}: {shown:?} bytes shown"));
            }
        }
        none_broke(&broke);
        assert!(refusing >= 20, "{refusing} formats refused a record");
    }
}
