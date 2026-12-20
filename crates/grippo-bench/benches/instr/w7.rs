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
//!   and `Fields` the records are every flat record of the first field's group, at the column of
//!   most distinct values. On `xml` they are every Sysmon event, at `EventID`. Each filter takes
//!   some of the records and not all.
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
//! - `short-count` and `short-fields`: the 64 shortest flat JSON lines of the
//!   corpus, which stand in for a 64 B line because none runs that short.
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
use grippo_testkit::cel_int::int_text;
use grippo_testkit::corpus;
use grippo_testkit::json_fields::{self, Field, Kind as JsonKind};

use crate::sinks::Count;
use crate::sizes;
use bench_harness::{Arm, Iteration, select, select_all};

/// The flat JSON records of the corpus that share the most common first field, and
/// the integer column they all hold.
pub struct Flat {
    pub raw: Vec<&'static [u8]>,
    pub parsed: Vec<Fields<'static>>,
    /// The first record's fields, read from its JSON.
    pub head: Vec<Field>,
    pub first: String,
    pub column: String,
    pub thresholds: Vec<i64>,
}

/// Twelve thresholds spread over the sorted distinct `values`, so a filter `column > threshold`
/// takes some records and not all.
fn spread_thresholds(values: &[i64]) -> Vec<i64> {
    (1..=12)
        .map(|i| values[(values.len() - 1) * i / 13])
        .collect()
}

/// Whether `name` reads as a CEL identifier.
fn is_ident(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The flat records of the corpus with an identifier for a first field, grouped by that field, that
/// `keep` takes. Picked and read from their JSON so every build picks the same ones.
fn flat_by_first(
    keep: impl Fn(&[Field]) -> bool,
) -> BTreeMap<String, Vec<(&'static [u8], Vec<Field>)>> {
    let mut by_first: BTreeMap<String, Vec<(&'static [u8], Vec<Field>)>> = BTreeMap::new();
    corpus::for_each_record_of(&["json", "ndjson"], |r| {
        let Some(fields) = json_fields::fields(r.bytes) else {
            return;
        };
        if !json_fields::is_flat(&fields) || !keep(&fields) {
            return;
        }
        let first = fields[0].path();
        if is_ident(&first) {
            let bytes: &'static [u8] = Vec::leak(r.bytes.to_vec());
            by_first.entry(first).or_default().push((bytes, fields));
        }
    });
    by_first
}

/// The flat records sharing the most common first field of 12 to 20 fields.
///
/// With `spread`, the records are every flat record that holds that first field, of any length, and
/// the column is the integer one they share with the most distinct values, so a numeric filter
/// takes some of the records and not the rest. Without it the column is the first integer one
/// they share, which the records of 12 to 20 fields all hold at one value.
pub fn flat(spread: bool) -> Flat {
    let (first, mut records) = flat_by_first(|fields| (12..=20).contains(&fields.len()))
        .into_iter()
        .max_by_key(|(_, records)| records.len())
        .expect("the corpus has flat JSON records");
    if spread {
        records = flat_by_first(|fields| fields[0].path() == first)
            .remove(&first)
            .expect("the first field's records");
    }
    let int_of = |fields: &[Field], name: &str| {
        let field = fields.iter().find(|f| f.path() == name)?;
        matches!(field.kind, JsonKind::Number | JsonKind::String).then(|| int_text(&field.text))?
    };
    let head = records[0].1.clone();
    let shared = |name: &String| records.iter().all(|(_, f)| int_of(f, name).is_some());
    let distinct = |name: &String| -> BTreeSet<i64> {
        records
            .iter()
            .filter_map(|(_, f)| int_of(f, name))
            .collect()
    };
    let mut columns = head
        .iter()
        .map(Field::path)
        .filter(|name| is_ident(name) && shared(name));
    let column = if spread {
        // The first of those with the most values, so a tie keeps the record's own order.
        columns
            .fold(None::<(usize, String)>, |best, name| {
                let count = distinct(&name).len();
                best.filter(|(most, _)| *most >= count)
                    .or(Some((count, name)))
            })
            .map(|(_, name)| name)
    } else {
        columns.next()
    }
    .expect("the records share an integer column");
    let values: Vec<i64> = distinct(&column).into_iter().collect();
    assert!(
        !spread || values.len() > 1,
        "the records hold one value of {column}"
    );
    let thresholds = spread_thresholds(&values);
    let raw: Vec<&'static [u8]> = records.into_iter().map(|(bytes, _)| bytes).collect();
    select_all(&raw);
    let ndjson = Ndjson::new();
    let parsed: Vec<Fields<'static>> = raw
        .iter()
        .map(|bytes| {
            let mut f = Fields::new();
            ndjson.parse(bytes, &mut f).unwrap();
            f
        })
        .collect();
    Flat {
        raw,
        parsed,
        head,
        first,
        column,
        thresholds,
    }
}

/// Each Sysmon event of the corpus whose `EventID` is 1.
pub fn xml_events() -> Vec<&'static [u8]> {
    let is_one = Program::compile(r#"Event.System.EventID == "1""#).unwrap();
    let mut out = Vec::new();
    corpus::for_each_record("xml-lines", |r| {
        if r.bytes.starts_with(b"<Event") && is_one.matches_record(Xml::new(r.bytes)) {
            select(r.bytes);
            out.push(Vec::leak(r.bytes.to_vec()) as &'static [u8]);
        }
    });
    assert!(!out.is_empty(), "the corpus has no Sysmon event 1");
    out
}

/// Every Sysmon event of the corpus, whose `EventID`s run across a dozen values.
pub fn xml_all() -> Vec<&'static [u8]> {
    let mut out = Vec::new();
    corpus::for_each_record("xml-lines", |r| {
        if r.bytes.starts_with(b"<Event") {
            select(r.bytes);
            out.push(Vec::leak(r.bytes.to_vec()) as &'static [u8]);
        }
    });
    assert!(!out.is_empty(), "the corpus has no Sysmon event");
    out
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

/// The eleven filters of W4's twelve that follow its first.
const XML_REST: [&str; 11] = [
    r#"Event.System.EventID == "10""#,
    r#"Event.System.EventID == "3""#,
    r#"Event.System.EventID in ["11", "13", "22"]"#,
    r#"Event.EventData['Data[@Name="Image"]'].endsWith("powershell.exe")"#,
    r#"Event.EventData['Data[@Name="CommandLine"]'].contains("-enc")"#,
    r#"Event.EventData['Data[@Name="ParentImage"]'].endsWith("cmd.exe")"#,
    r#"Event.EventData['Data[@Name="TargetImage"]'].endsWith("lsass.exe")"#,
    r#"Event.EventData['Data[@Name="GrantedAccess"]'] == "0x1fffff""#,
    r#"Event.EventData['Data[@Name="User"]'].startsWith("NT AUTHORITY")"#,
    r#"Event.System.Computer.startsWith("win-dc")"#,
    r#"has(Event.EventData) && Event.System.Channel.contains("Sysmon")"#,
];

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
fn texts(family: &str, kind: Kindof, source: &Source) -> Vec<String> {
    let flat = &source.flat;
    let numeric = |n: usize| -> Vec<String> {
        (0..n)
            .map(|i| format!("int({}) > {}", source.column, source.thresholds[i]))
            .collect()
    };
    match family {
        "firstset" | "firstcall" | "firstloop" if kind == Kindof::Xml => {
            std::iter::once(r#"Event.System.EventID == "1""#)
                .chain(XML_REST)
                .map(str::to_owned)
                .collect()
        }
        "firstset" | "firstcall" | "firstloop" => std::iter::once(format!("has({})", flat.first))
            .chain((1..12).map(|i| format!("has(zz_absent_{i})")))
            .collect(),
        "numeric12" => numeric(12),
        _ => numeric(family.strip_prefix("sep").unwrap().parse().unwrap()),
    }
}

/// The records one filter arm reads, held outside the loop.
struct Source {
    kind: Kindof,
    flat: Flat,
    xml: Option<Vec<&'static [u8]>>,
    /// The column a numeric filter reads, and its thresholds.
    column: String,
    thresholds: Vec<i64>,
}

impl Source {
    /// With `spread`, a numeric filter takes some of the records and not the rest: on XML the
    /// records are every Sysmon event, read at `EventID`, and otherwise the flat records of
    /// [`flat`].
    fn new(kind: Kindof, spread: bool) -> Self {
        let flat = flat(spread);
        let xml = (kind == Kindof::Xml).then(|| if spread { xml_all() } else { xml_events() });
        let (column, thresholds) = match &xml {
            Some(events) if spread => {
                let ids: BTreeSet<i64> = events.iter().filter_map(|e| event_id(e)).collect();
                let ids: Vec<i64> = ids.into_iter().collect();
                assert!(ids.len() > 1, "the events hold one EventID");
                ("Event.System.EventID".to_owned(), spread_thresholds(&ids))
            }
            _ => (flat.column.clone(), flat.thresholds.clone()),
        };
        Self {
            kind,
            flat,
            xml,
            column,
            thresholds,
        }
    }

    const fn len(&self) -> usize {
        match self.kind {
            Kindof::Json => self.flat.raw.len(),
            Kindof::Xml => self.xml.as_ref().unwrap().len(),
            Kindof::Fields => self.flat.parsed.len(),
        }
    }

    /// Whether `program` takes record `i`.
    fn program(&self, program: &Program, i: usize) -> bool {
        match self.kind {
            Kindof::Json => program.matches(self.flat.raw[i]),
            Kindof::Xml => program.matches_record(Xml::new(self.xml.as_ref().unwrap()[i])),
            Kindof::Fields => program.matches_record(&self.flat.parsed[i]),
        }
    }

    /// The first filter of `set` that takes record `i`.
    fn first(&self, set: &ProgramSet, i: usize) -> Option<usize> {
        match self.kind {
            Kindof::Json => set.first(self.flat.raw[i]),
            Kindof::Xml => set.first_record(Xml::new(self.xml.as_ref().unwrap()[i])),
            Kindof::Fields => set.first_record(&self.flat.parsed[i]),
        }
    }

    /// The filters of `set` that take record `i`, into `out`.
    fn set(&self, set: &ProgramSet, i: usize, out: &mut Vec<usize>) {
        match self.kind {
            Kindof::Json => set.matching(self.flat.raw[i], out),
            Kindof::Xml => set.matching_record(Xml::new(self.xml.as_ref().unwrap()[i]), out),
            Kindof::Fields => set.matching_record(&self.flat.parsed[i], out),
        }
    }
}

/// The records a filter arm reads, and the work it does on record `i`.
fn filter_work(family: &'static str, kind: Kindof) -> (usize, impl FnMut(usize) -> u64 + 'static) {
    let numeric = family == "numeric12" || family.starts_with("sep");
    let source = Source::new(kind, numeric);
    let texts = texts(family, kind, &source);
    let first = family.starts_with("first");
    let mut options = Options::default();
    // A bare `has(name)` is refused without it.
    options.root_presence = kind == Kindof::Fields || first;
    let looped = family == "firstloop";
    let separate = family.starts_with("sep") || looped;
    let set = (!separate).then(|| {
        let set = ProgramSet::compile(&texts, &options).unwrap();
        assert!(
            set.refused().is_empty(),
            "{family}-{}: filters refused: {:?}",
            kind.name(),
            set.refused()
        );
        set
    });
    let programs: Vec<Program> = if separate {
        texts
            .iter()
            .map(|t| Program::compile_with(t, &options).unwrap())
            .collect()
    } else {
        Vec::new()
    };
    let mut matched = Vec::new();
    if first {
        for i in 0..source.len() {
            let takes = set.as_ref().map_or_else(
                || source.program(&programs[0], i),
                |set| {
                    source.set(set, i, &mut matched);
                    matched.contains(&0)
                },
            );
            assert!(
                takes,
                "{family}-{}: the first filter misses record {i}",
                kind.name()
            );
        }
    }
    if numeric {
        // A filter that takes every record or none can break and leave the digest as it was.
        let mut taken = vec![0_usize; texts.len()];
        for i in 0..source.len() {
            if let Some(set) = &set {
                source.set(set, i, &mut matched);
                for &at in &matched {
                    taken[at] += 1;
                }
            } else {
                for (at, program) in programs.iter().enumerate() {
                    taken[at] += usize::from(source.program(program, i));
                }
            }
        }
        for (at, count) in taken.iter().enumerate() {
            assert!(
                (1..source.len()).contains(count),
                "{family}-{}: filter {at} takes {count} of {} records",
                kind.name(),
                source.len()
            );
        }
    }
    let called = family == "firstcall";
    let len = source.len();
    let work = move |i: usize| {
        if let (true, Some(set)) = (called, &set) {
            return source.first(set, i).map_or(0, |at| at as u64 + 1);
        }
        if let Some(set) = &set {
            source.set(set, i, &mut matched);
            return matched.len() as u64;
        }
        if looped {
            return programs
                .iter()
                .position(|p| source.program(p, i))
                .map_or(0, |at| at as u64 + 1);
        }
        programs
            .iter()
            .map(|p| u64::from(source.program(p, i)))
            .sum()
    };
    (len, work)
}

/// `firstset`: the twelve filters as one `ProgramSet`, which runs every filter.
/// `firstcall`: the same set's `first`, which stops at the first that takes the
/// record. `firstloop`: the same twelve as separate programs run in order,
/// stopping at the first that takes the record.
fn filter_arm(family: &'static str, kind: Kindof) -> Arm {
    let name = format!("{family}-{}", kind.name());
    // Setup checks the first filter takes every record, and on raw JSON and `Fields` the other
    // eleven name fields no record holds, so each of these returns 1 every iteration, and cycles
    // through the records, not a pass of them.
    let one_each = matches!(family, "firstcall" | "firstloop")
        || (family == "firstset" && kind != Kindof::Xml);
    if one_each {
        sizes::arm("W7", name, move || {
            let (len, mut work) = filter_work(family, kind);
            Box::new(move |i: usize| work(i % len)) as Iteration
        })
        .expect(1)
        .interference_sensitive(false)
    } else {
        sizes::batch("W7", name, move || {
            let (len, work) = filter_work(family, kind);
            sizes::pass(len, work)
        })
        .interference_sensitive(false)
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

/// `rowsfirst`: eight `==` rows on the first field and two filters on the
/// integer column, on one stage, with the rows read first. `rowslast`: the
/// rows on the first record's last field.
fn rows_first_arm(family: &'static str, kind: Kindof) -> Arm {
    sizes::batch("W7", format!("{family}-{}", kind.name()), move || {
        let source = Source::new(kind, false);
        let flat = &source.flat;
        let at = if family == "rowslast" {
            flat.head.len() - 1
        } else {
            0
        };
        let field = flat.head[at].path();
        // A key written twice reads its first value.
        let seen = flat
            .head
            .iter()
            .find(|f| f.path() == field)
            .expect("the field");
        let seen = seen.text.clone();
        let path = Path::from_keys([field]).expect("a path");
        let literals = std::iter::once(seen).chain((1..8).map(|i| format!("zz_{i}")));
        let mut builder = Reads::builder();
        let rows = LiteralRowSet::new_in(
            literals.map(|l| (path.clone(), l, Compare::Str)),
            &mut builder,
        );
        let options = Options::default().with_root_presence(true);
        let programs: Vec<Program> = [
            format!(
                "has({}) && int({}) > {}",
                flat.first, flat.column, flat.thresholds[3]
            ),
            format!("int({}) > {}", flat.column, flat.thresholds[8]),
        ]
        .iter()
        .map(|t| Program::compile_in(t, &options, &mut builder).unwrap())
        .collect();
        let reads = builder.build();
        let mut out = Vec::new();
        sizes::pass(source.len(), move |i| {
            if kind == Kindof::Json {
                let record = Json::new(source.flat.raw[i]);
                rows_then_programs(&rows, &programs, &reads, record, &mut out)
            } else {
                let record = &source.flat.parsed[i];
                rows_then_programs(&rows, &programs, &reads, record, &mut out)
            }
        })
    })
    .interference_sensitive(false)
}

/// Bytes gzipped.
fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// A syslog line from the corpus, repeated until its message runs to 64 KB.
fn big_syslog() -> Vec<u8> {
    let plan = ParsePlan::from_chain("syslog", &format::Formats::stock()).unwrap();
    let mut line = None;
    corpus::for_each_record("syslog", |r| {
        let mut fields = Fields::new();
        if line.is_none() && plan.parse(r.bytes, &mut fields).status() == ParseStatus::Parsed {
            line = Some(r.bytes.to_vec());
        }
    });
    let mut out = line.expect("the corpus has a syslog line");
    select(&out);
    let chunk = out.clone();
    while out.len() < 64 * 1024 {
        out.push(b' ');
        out.extend_from_slice(&chunk);
    }
    out
}

/// Each flat JSON record of the corpus with `fields` fields.
pub fn records_with(fields: std::ops::RangeInclusive<usize>, longest: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    corpus::for_each_record_of(&["json", "ndjson"], |r| {
        if r.bytes.len() <= longest
            && json_fields::fields(r.bytes)
                .is_some_and(|f| json_fields::is_flat(&f) && fields.contains(&f.len()))
        {
            out.push(r.bytes.to_vec());
        }
    });
    assert!(!out.is_empty(), "the corpus has no such record");
    out
}

/// The 64 shortest flat JSON records of the corpus with 3 to 8 fields. None runs
/// to 64 bytes: they are the closest the corpus has.
pub fn shortest_flat() -> Vec<Vec<u8>> {
    let mut all = records_with(3..=8, usize::MAX);
    all.sort_by_key(Vec::len);
    all.truncate(64);
    select_all(&all);
    all
}

/// The 64 KB syslog line, one record every iteration, parsed into five fields.
fn big_syslog_arm() -> Arm {
    sizes::arm("W7", "big-syslog", || {
        let plan = ParsePlan::from_chain("syslog", &format::Formats::stock()).unwrap();
        let line = big_syslog();
        let status = plan.parse(&line, &mut Fields::new()).status();
        assert_eq!(status, ParseStatus::Parsed, "the 64 KB syslog line");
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

fn size_arm(name: &'static str) -> Arm {
    sizes::batch("W7", name, move || {
        let ndjson = Ndjson::new();
        match name {
            "gzip-ndjson30" => {
                let plan =
                    ParsePlan::from_chain("gzip > ndjson", &format::Formats::stock()).unwrap();
                let records = records_with(28..=36, usize::MAX);
                select_all(&records);
                let zipped: Vec<Vec<u8>> = records.iter().map(|r| gzip(r)).collect();
                for (at, zip) in zipped.iter().enumerate() {
                    let status = plan.parse(zip, &mut Fields::new()).status();
                    assert_eq!(status, ParseStatus::Parsed, "gzipped record {at}");
                }
                let mut scratch = plan.scratch();
                sizes::pass(zipped.len(), move |i| {
                    let mut fields = Fields::new();
                    plan.parse_with(&zipped[i], &mut scratch, &mut fields);
                    fields.len() as u64
                })
            }
            "short-count" => {
                let lines = shortest_flat();
                sizes::pass(lines.len(), move |i| {
                    let mut out = Count::default();
                    ndjson.parse(&lines[i], &mut out).unwrap();
                    out.0
                })
            }
            _ => {
                let lines = shortest_flat();
                sizes::pass(lines.len(), move |i| {
                    let mut out = Fields::new();
                    ndjson.parse(&lines[i], &mut out).unwrap();
                    out.len() as u64
                })
            }
        }
    })
    .interference_sensitive(false)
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
        rules.extend(
            values
                .iter()
                .map(|value| format!(r#"{name} == "{value}""#))
                .filter(|text| Program::compile(text).is_ok()),
        );
    }
    assert!(
        rules.len() >= 500,
        "the corpus has {} rules, under 500",
        rules.len()
    );
    select_all(&rules);
    rules
}

/// `compile-routing`: the rules of [`corpus_rules`] compiled as one set.
fn compile_arm() -> Arm {
    sizes::arm("W7", "compile-routing", || {
        let texts = corpus_rules();
        assert!(ProgramSet::compile(&texts, &Options::default()).is_ok());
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
    arms.extend(["gzip-ndjson30", "short-count", "short-fields"].map(size_arm));
    arms
}

/// The routing set's compile.
#[must_use]
pub fn compile() -> Vec<Arm> {
    vec![compile_arm()]
}
