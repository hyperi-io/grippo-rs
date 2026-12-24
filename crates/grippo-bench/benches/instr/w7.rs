// Project:   grippo
// File:      crates/grippo-bench/benches/instr/w7.rs
// Purpose:   W7, the arms the foundation bench matrix adds: first-match, numeric filters, consumers, size
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Arms the other workloads lack, on corpus records.
//!
//! The filter arms run a record's reads alone, with the record held parsed or raw
//! outside the loop. Each runs on raw JSON, on `xml` and on `Fields`:
//!
//! - `firstset-X`: a twelve-filter set whose first filter is true, run as one `ProgramSet`.
//! - `firstcall-X`: the same set's `first`, which stops at the first filter true.
//! - `firstloop-X`: the same twelve as separate programs, run in order until one takes the record.
//! - `numeric12-X`: twelve `int(column) >` filters on one integer column, as one set. On raw JSON
//!   and `Fields` the records are the flat ones that open with [`FIRST`], at `timestamp`. On `xml`
//!   they are every Sysmon event, at `EventID`. Each filter takes some of the records and not all.
//! - `sepN-X`: N of those filters, 1, 2, 4 and 8, each its own program, so each
//!   reads the column for itself.
//! - `rowsfirst-X`: eight `==` rows on the first field, then two filters on the
//!   column, on one stage. `rowslast-X` puts the rows on the last field. Raw JSON
//!   and `Fields` only.
//!
//! The size arms:
//!
//! - `big-syslog`: a syslog line whose message runs to 64 KB, parsed into `Fields`.
//! - `gzip-ndjson30`: a gzipped JSON record of 30 fields, through `gzip > ndjson`.
//! - `short-count` and `short-fields`: the flat JSON lines of 3 to 8 fields, which stand in for a
//!   64 B line because none runs that short.
//!
//! `compile-routing` compiles a routing set of `==` rules on the field paths and
//! values of the corpus's JSON records.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use grippo::expr::{Options, Outcome, Program, ProgramSet};
use grippo::format::{self, ndjson::Ndjson};
use grippo::json::Compare;
use grippo::parse::{Fields, ParsePlan, ParseStatus, Parser};
use grippo::path::Path;
use grippo::record::{Found, Json, LiteralRowSet, Reads, Record, Xml};
use grippo_testkit::corpus;
use grippo_testkit::json_fields::{self, Kind as JsonKind};

use crate::{sizes, w1, w3, w4};
use bench_harness::{Arm, Iteration, select_all};

/// The first field of the JSON records the filter arms read.
pub const FIRST: &str = "event_simpleName";

/// The integer column the rows arms read, and a value just under the one every record holds in it.
pub const ROWS: (&str, i64) = ("ConfigStateHash", 1_172_426_366);

/// The column the numeric filters read, and their thresholds, spread over its values.
#[must_use]
pub const fn numeric(xml: bool) -> (&'static str, [i64; 12]) {
    if xml {
        let ids = [1, 3, 3, 4, 6, 6, 10, 10, 11, 13, 13, 16];
        return ("Event.System.EventID", ids);
    }
    let times = [
        1_658_918_317_701,
        1_658_918_531_880,
        1_658_918_533_170,
        1_658_918_534_222,
        1_658_918_534_373,
        1_658_918_540_804,
        1_658_918_540_804,
        1_658_918_540_955,
        1_658_918_551_999,
        1_658_918_558_601,
        1_658_918_559_467,
        1_658_918_560_382,
    ];
    ("timestamp", times)
}

/// The corpus's flat JSON records that open with [`FIRST`]: all of them, or the ones of 12 to 20
/// fields.
pub fn flat(all: bool) -> &'static [Vec<u8>] {
    let pin = if all { [15, 1_881] } else { [4, 1_892] };
    sizes::pick(&sizes::JSON, pin, |record| {
        let fields = json_fields::fields(record)?;
        let taken = fields.first()?.path() == FIRST
            && json_fields::is_flat(&fields)
            && (all || (12..=20).contains(&fields.len()));
        taken.then(|| record.to_vec())
    })
}

/// Whether `name` reads as a CEL identifier.
fn is_ident(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// An event's `Event.System.EventID`, read with `roxmltree`, which the crate under test doesn't
/// use to read a record.
pub fn event_id(event: &[u8]) -> Option<i64> {
    let doc = roxmltree::Document::parse(std::str::from_utf8(event).ok()?).ok()?;
    let system = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name("System"))?;
    let id = system.children().find(|n| n.has_tag_name("EventID"))?;
    id.text()?.trim().parse().ok()
}

/// Which record a filter arm reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kindof {
    Json,
    Xml,
    Fields,
}

impl Kindof {
    const ALL: [Self; 3] = [Self::Json, Self::Xml, Self::Fields];

    const fn name(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Xml => "xml",
            Self::Fields => "fields",
        }
    }
}

/// The filter texts of one arm family on one record kind.
fn texts(family: &str, kind: Kindof) -> Vec<String> {
    if family.starts_with("first") {
        return if kind == Kindof::Xml {
            w4::FILTERS.map(str::to_owned).to_vec()
        } else {
            let absent = (1..12).map(|i| format!("has(zz_absent_{i})"));
            std::iter::once(format!("has({FIRST})"))
                .chain(absent)
                .collect()
        };
    }
    let count = family
        .trim_start_matches(char::is_alphabetic)
        .parse()
        .unwrap();
    let (column, thresholds) = numeric(kind == Kindof::Xml);
    let text = |over: &i64| format!("int({column}) > {over}");
    thresholds[..count].iter().map(text).collect()
}

/// The records one filter arm reads, held outside the loop.
struct Source {
    kind: Kindof,
    raw: Vec<&'static [u8]>,
    parsed: Vec<Fields<'static>>,
}

impl Source {
    /// On XML the Sysmon events, `all` of them or the ones of `EventID` 1, and otherwise the
    /// records of [`flat`].
    fn new(kind: Kindof, all: bool) -> Self {
        let records = if kind == Kindof::Xml {
            w4::events()
        } else {
            flat(all)
        };
        let raw: Vec<&'static [u8]> = records
            .iter()
            .map(Vec::as_slice)
            .filter(|r| all || kind != Kindof::Xml || event_id(r) == Some(1))
            .collect();
        let parse = |record: &&'static [u8]| {
            let mut fields = Fields::new();
            Ndjson::new().parse(record, &mut fields).unwrap();
            fields
        };
        let parsed = if kind == Kindof::Fields {
            raw.iter().map(parse).collect()
        } else {
            Vec::new()
        };
        Self { kind, raw, parsed }
    }

    /// Whether `program` takes record `i`.
    fn program(&self, program: &Program, i: usize) -> bool {
        match self.kind {
            Kindof::Json => program.matches(self.raw[i]),
            Kindof::Xml => program.matches_record(Xml::new(self.raw[i])),
            Kindof::Fields => program.matches_record(&self.parsed[i]),
        }
    }

    /// The first filter of `set` that takes record `i`.
    fn first(&self, set: &ProgramSet, i: usize) -> Option<usize> {
        match self.kind {
            Kindof::Json => set.first(self.raw[i]),
            Kindof::Xml => set.first_record(Xml::new(self.raw[i])),
            Kindof::Fields => set.first_record(&self.parsed[i]),
        }
    }

    /// The filters of `set` that take record `i`, into `out`.
    fn set(&self, set: &ProgramSet, i: usize, out: &mut Vec<usize>) {
        match self.kind {
            Kindof::Json => set.matching(self.raw[i], out),
            Kindof::Xml => set.matching_record(Xml::new(self.raw[i]), out),
            Kindof::Fields => set.matching_record(&self.parsed[i], out),
        }
    }
}

/// One filter arm: its records, and its filters as one set or as separate programs.
struct Filters {
    source: Source,
    set: Option<ProgramSet>,
    programs: Vec<Program>,
    /// Whether the arm stops at the first filter that takes the record.
    stops: bool,
    matched: Vec<usize>,
}

impl Filters {
    fn new(family: &str, kind: Kindof) -> Self {
        let first = family.starts_with("first");
        let texts = texts(family, kind);
        // A bare `has(name)` is refused without it.
        let options = Options::default().with_root_presence(kind == Kindof::Fields || first);
        let separate = family.starts_with("sep") || family == "firstloop";
        let set = (!separate).then(|| {
            let set = ProgramSet::compile(&texts, &options).unwrap();
            assert!(set.refused().is_empty(), "{family}: {:?}", set.refused());
            set
        });
        let program = |text: &String| Program::compile_with(text, &options).unwrap();
        Self {
            source: Source::new(kind, !first),
            set,
            programs: if separate {
                texts.iter().map(program).collect()
            } else {
                Vec::new()
            },
            stops: matches!(family, "firstcall" | "firstloop"),
            matched: Vec::new(),
        }
    }

    /// Record `i`: one more than the filter it stopped at, or how many filters took it.
    fn run(&mut self, i: usize) -> u64 {
        let Self {
            source,
            set,
            programs,
            stops,
            matched,
        } = self;
        match set {
            Some(set) if *stops => source.first(set, i).map_or(0, |at| at as u64 + 1),
            Some(set) => {
                source.set(set, i, matched);
                matched.len() as u64
            }
            None if *stops => programs
                .iter()
                .position(|p| source.program(p, i))
                .map_or(0, |at| at as u64 + 1),
            None => programs
                .iter()
                .map(|p| u64::from(source.program(p, i)))
                .sum(),
        }
    }

    /// The filters that took record `i`, the last one run.
    fn taken(&self, i: usize) -> Vec<usize> {
        if self.set.is_some() {
            return self.matched.clone();
        }
        let took = |at: &usize| self.source.program(&self.programs[*at], i);
        (0..self.programs.len()).filter(took).collect()
    }
}

/// `firstset`: the twelve filters as one `ProgramSet`, which runs every filter.
/// `firstcall`: the same set's `first`, which stops at the first that takes the
/// record. `firstloop`: the same twelve as separate programs run in order,
/// stopping at the first that takes the record.
fn filter_arm(family: &'static str, kind: Kindof) -> Arm {
    let name = format!("{family}-{}", kind.name());
    // The first filter takes every record, and on raw JSON and `Fields` the other eleven name
    // fields no record holds, so each of these returns 1 every iteration, and cycles through the
    // records, not a pass of them.
    let one_each = matches!(family, "firstcall" | "firstloop")
        || (family == "firstset" && kind != Kindof::Xml);
    if one_each {
        sizes::arm("W7", name, move || {
            let mut filters = Filters::new(family, kind);
            let len = filters.source.raw.len();
            Box::new(move |i: usize| filters.run(i % len)) as Iteration
        })
        .expect(1)
        .interference_sensitive(false)
    } else {
        sizes::batch("W7", name, move || {
            let filters = Filters::new(family, kind);
            let run = |filters: &mut Filters, i: usize| filters.run(i);
            sizes::pass(
                filters.source.raw.len(),
                filters,
                run,
                |filters, i, shown| {
                    shown.text(format!("{:?}", filters.taken(i)));
                },
            )
        })
    }
}

/// The rows that take `record`, then how many of `programs` take it, all read
/// through one stage of `reads` with the rows read first.
fn rows_then_programs<'a, R: Record<'a>>(
    rows: &LiteralRowSet,
    programs: &[Program],
    reads: &Reads,
    record: R,
    out: &mut Vec<usize>,
) -> u64 {
    let mut frame: [Found<R::At>; 4] = std::array::from_fn(|_| None);
    let mut stage = reads.stage(record, &mut frame);
    rows.matching_in(&mut stage, out);
    let held = programs
        .iter()
        .filter(|p| p.eval_in(&mut stage) == Outcome::True)
        .count();
    (out.len() + held) as u64
}

/// The two filters of the rows arms, each of which takes every record.
fn rows_programs() -> [String; 2] {
    let (column, under) = ROWS;
    [
        format!("has({FIRST}) && int({column}) > {under}"),
        format!("int({column}) > {under}"),
    ]
}

/// `rowsfirst`: eight `==` rows on the first field and two filters on the
/// integer column, on one stage, with the rows read first. `rowslast`: the
/// rows on the first record's last field.
fn rows_first_arm(family: &'static str, kind: Kindof) -> Arm {
    sizes::batch("W7", format!("{family}-{}", kind.name()), move || {
        let source = Source::new(kind, false);
        let head = json_fields::fields(source.raw[0]).unwrap();
        let at = if family == "rowslast" {
            head.len() - 1
        } else {
            0
        };
        let path = Path::from_keys([head[at].path()]).expect("a path");
        let literals =
            std::iter::once(head[at].text.clone()).chain((1..8).map(|i| format!("zz_{i}")));
        let mut builder = Reads::builder();
        let rows = LiteralRowSet::new_in(
            literals.map(|l| (path.clone(), l, Compare::Str)),
            &mut builder,
        );
        let options = Options::default().with_root_presence(true);
        let programs =
            rows_programs().map(|text| Program::compile_in(&text, &options, &mut builder).unwrap());
        let reads = builder.build();
        let run = move |out: &mut Vec<usize>, i: usize| {
            if kind == Kindof::Json {
                rows_then_programs(&rows, &programs, &reads, Json::new(source.raw[i]), out)
            } else {
                rows_then_programs(&rows, &programs, &reads, &source.parsed[i], out)
            }
        };
        sizes::pass(flat(false).len(), Vec::new(), run, |out, _, shown| {
            shown.text(format!("{out:?}"));
        })
    })
}

/// Bytes gzipped.
fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// The corpus's first syslog line, repeated until its message runs to 64 KB.
fn big_syslog() -> Vec<u8> {
    let mut out = w3::lines(false)[0].trim_ascii_end().to_vec();
    let chunk = out.clone();
    while out.len() < 64 * 1024 {
        out.push(b' ');
        out.extend_from_slice(&chunk);
    }
    out
}

/// The flat JSON records of 3 to 8 fields. None runs to 64 bytes: they are the closest the corpus
/// has.
pub const SHORT: w1::Shape = ("short", 3..=8, false, [61, 1_835]);

/// The `short` records, shortest first.
pub fn shortest_flat() -> &'static [Vec<u8>] {
    let mut all = w1::records(&SHORT).to_vec();
    all.sort_by_key(Vec::len);
    Vec::leak(all)
}

/// The 64 KB syslog line, one record every iteration, parsed into five fields.
fn big_syslog_arm() -> Arm {
    sizes::arm("W7", "big-syslog", || {
        let plan = ParsePlan::from_chain("syslog", &format::Formats::stock()).unwrap();
        let line = big_syslog();
        let mut fields = Fields::new();
        let status = plan.parse(&line, &mut fields).status();
        assert_eq!(status, ParseStatus::Parsed, "the 64 KB syslog line");
        let message = &fields.get("message").unwrap().bytes;
        assert!(
            message.len() > 65_000 && line.ends_with(message),
            "the message"
        );
        drop(fields);
        let mut scratch = plan.scratch();
        Box::new(move |_| {
            let mut fields = Fields::new();
            plan.parse_with(&line, &mut scratch, &mut fields);
            fields.len() as u64
        }) as Iteration
    })
    .expect(5)
    .interference_sensitive(false)
}

/// `gzip-ndjson30`: W1's `flat30` records, each gzipped, through `gzip > ndjson`.
fn gzip_arm() -> Arm {
    sizes::batch("W7", "gzip-ndjson30", || {
        let plan = ParsePlan::from_chain("gzip > ndjson", &format::Formats::stock()).unwrap();
        let records = w1::records(&w1::SHAPES[1]);
        let zipped: &'static [Vec<u8>] = Vec::leak(records.iter().map(|r| gzip(r)).collect());
        let made = (plan.scratch(), Fields::new());
        let run = move |(scratch, fields): &mut (_, Fields<'static>), i: usize| {
            *fields = Fields::new();
            plan.parse_with(&zipped[i], scratch, fields);
            fields.len() as u64
        };
        sizes::pass(zipped.len(), made, run, |(_, fields), _, shown| {
            shown.fields(fields);
        })
    })
}

/// Every `path == "value"` rule of the corpus's JSON records whose value is
/// printable ASCII that needs no escape. Like a routing set, the paths with the
/// most distinct values come first, taken while the paths read, prefixes
/// included, stay at 60 or fewer, under `MAX_SET_FIELDS`.
fn corpus_rules() -> Vec<String> {
    let plain = |v: &str| {
        (1..=64).contains(&v.len())
            && v.bytes()
                .all(|b| (b' '..=b'~').contains(&b) && b != b'"' && b != b'\\')
    };
    let mut values: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    corpus::for_each_record_of(&["json", "ndjson"], |r| {
        for field in json_fields::fields(r.bytes).unwrap_or_default() {
            let scalar = !matches!(field.kind, JsonKind::Array | JsonKind::Object);
            if scalar && field.keys.iter().all(|k| is_ident(k)) && plain(&field.text) {
                values.entry(field.path()).or_default().insert(field.text);
            }
        }
    });
    let mut by_count: Vec<(String, BTreeSet<String>)> = values.into_iter().collect();
    by_count.sort_by_key(|(_, values)| std::cmp::Reverse(values.len()));
    let mut fields_read: BTreeSet<&str> = BTreeSet::new();
    let mut rules: Vec<String> = Vec::new();
    for (name, values) in &by_count {
        let prefixes: Vec<&str> = name
            .match_indices('.')
            .map(|(at, _)| &name[..at])
            .chain([name.as_str()])
            .collect();
        let new = prefixes
            .iter()
            .filter(|p| !fields_read.contains(**p))
            .count();
        if fields_read.len() + new > 60 {
            continue;
        }
        fields_read.extend(prefixes);
        rules.extend(values.iter().map(|value| format!(r#"{name} == "{value}""#)));
    }
    assert_eq!(rules.len(), 1_803, "the corpus's rules");
    select_all(&rules);
    rules
}

/// `compile-routing`: the rules of [`corpus_rules`] compiled as one set.
fn compile_arm() -> Arm {
    sizes::arm("W7", "compile-routing", || {
        let texts = corpus_rules();
        let set = ProgramSet::compile(&texts, &Options::default()).unwrap();
        assert!(set.refused().is_empty(), "{:?}", set.refused());
        Box::new(move |_| u64::from(ProgramSet::compile(&texts, &Options::default()).is_ok()))
    })
    .expect(1)
    .prepare()
    .interference_sensitive(false)
}

/// The filter families on each record kind, then the size arms.
#[must_use]
pub fn filters() -> Vec<Arm> {
    let mut arms: Vec<Arm> = Vec::new();
    for family in [
        "firstset",
        "firstcall",
        "firstloop",
        "numeric12",
        "sep1",
        "sep2",
        "sep4",
        "sep8",
    ] {
        arms.extend(Kindof::ALL.map(|kind| filter_arm(family, kind)));
    }
    for family in ["rowsfirst", "rowslast"] {
        arms.extend([Kindof::Json, Kindof::Fields].map(|kind| rows_first_arm(family, kind)));
    }
    arms.push(big_syslog_arm());
    arms.push(gzip_arm());
    arms.extend(["count", "fields"].map(|sink| {
        sizes::batch("W7", format!("short-{sink}"), || {
            w1::json(sink, shortest_flat())
        })
    }));
    arms
}

/// The routing set's compile.
#[must_use]
pub fn compile() -> Vec<Arm> {
    vec![compile_arm()]
}
