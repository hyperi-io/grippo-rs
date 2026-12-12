//! The rebuilt `Fields` held to the record it replaced, field by field, over
//! every parser-readable record in the corpus, whole and cut short.

use std::borrow::Cow;
use std::fmt::Debug;

use crate::sub::formats::format::register_stock;
use crate::sub::plan::plan::ParsePlan;
use grippo_testkit::corpus::{self, Record as CorpusRecord};

use super::oracle::{self, Fields as Old};
use super::{Spot, names_after, spot, write_strings};
use crate::sub::record::number::Number;
use crate::sub::record::parse::{
    FieldBuffers, FieldSink, FieldValue, Fields, Hint, Parsers, SinkMark,
};
use crate::sub::record::record::{Kind, Node, Reads, Record, Walk};

/// The corpus tags whose records a stock parser reads into fields.
const TAGS: [&str; 17] = [
    "syslog",
    "cef",
    "leef",
    "kv",
    "mixed",
    "access",
    "text",
    "cri",
    "ndjson",
    "csv",
    "tsv",
    "prometheus",
    "naughty",
    "cloud-alb",
    "cloud-s3",
    "cloud-vpc",
    "w3c",
];

/// Writes each field into the record before the rebuild and into the rebuilt
/// one, opened over the input and over none. A number reaches the old record
/// as the text the default body writes, as it did before the rebuild.
struct Tee<'a, 'b> {
    old: &'b mut Old<'a>,
    new: [&'b mut Fields<'a>; 2],
}

impl<'a> FieldSink<'a> for Tee<'a, '_> {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        for new in &mut self.new {
            new.field(name, value.clone());
        }
        self.old.field(name, value);
    }

    fn body_field(&mut self, name: &str, value: FieldValue<'a>) {
        for new in &mut self.new {
            new.body_field(name, value.clone());
        }
        self.old.body_field(name, value);
    }

    fn number(&mut self, name: &str, number: Number) {
        for new in &mut self.new {
            new.number(name, number);
        }
        self.old.number(name, number);
    }

    fn field_copy(&mut self, name: &str, bytes: &[u8], hint: Hint) {
        for new in &mut self.new {
            new.field_copy(name, bytes, hint);
        }
        self.old.field_copy(name, bytes, hint);
    }

    fn push_prefix(&mut self, prefix: &str) {
        for new in &mut self.new {
            new.push_prefix(prefix);
        }
        self.old.push_prefix(prefix);
    }

    fn pop_prefix(&mut self) {
        for new in &mut self.new {
            new.pop_prefix();
        }
        self.old.pop_prefix();
    }

    fn repeat(&mut self) {
        for new in &mut self.new {
            new.repeat();
        }
    }

    fn mark(&self) -> SinkMark {
        let mark = self.old.mark();
        assert!(self.new.iter().all(|new| new.mark() == mark), "marks agree");
        mark
    }

    fn rollback(&mut self, mark: SinkMark) {
        for new in &mut self.new {
            new.rollback(mark);
        }
        self.old.rollback(mark);
    }
}

/// What a read gave, as text: an `At` of either record prints the same.
fn shown<T: Debug, E: Debug>(got: &Result<T, E>) -> String {
    format!("{got:?}")
}

/// Every field as the old record holds it, against the new one's.
fn same_fields(old: &Old<'_>, new: &Fields<'_>) -> Result<(), String> {
    let old_rows: Vec<(&str, &[u8], Hint)> = old
        .as_slice()
        .iter()
        .map(|(n, v)| (n.as_str(), &*v.bytes, v.hint))
        .collect();
    let new_rows: Vec<(&str, &[u8], Hint)> = (0..new.len())
        .filter_map(|i| Some((new.name_at(i)?, new.bytes_at(i)?, new.hint_at(i)?)))
        .collect();
    if old_rows == new_rows {
        Ok(())
    } else {
        Err(format!("fields {old_rows:?} against {new_rows:?}"))
    }
}

/// Each name's keys, every prefix of them, one key past each, and a root key
/// no field has.
fn paths(old: &Old<'_>) -> Vec<Vec<String>> {
    let mut paths: Vec<Vec<String>> = vec![vec!["\u{0}none".to_owned()]];
    for (name, _) in old.as_slice() {
        let keys: Vec<String> = crate::sub::record::path::keys(name)
            .map(Cow::into_owned)
            .collect();
        for n in 1..=keys.len() {
            paths.push(keys[..n].to_vec());
        }
        let mut past = keys;
        past.push("x".to_owned());
        paths.push(past);
    }
    paths.sort_unstable();
    paths.dedup();
    paths
}

/// One place read every way a reader reads it, as text, on the old record.
fn read_old<'a>(old: &'a Old<'_>, at: oracle::FieldsAt<'a>) -> Vec<String> {
    vec![
        shown(&old.kind(at)),
        shown(&old.value(at)),
        shown(&old.value_exact(at)),
        shown(&old.scalar(at)),
        shown(&old.text(at)),
        shown(&old.bytes(at)),
        shown(&old.mount_bytes(at)),
    ]
}

/// The same reads on the new record.
fn read_new<'a>(new: &'a Fields<'_>, at: super::FieldsAt<'a>) -> Vec<String> {
    vec![
        shown(&new.kind(at)),
        shown(&new.value(at)),
        shown(&new.value_exact(at)),
        shown(&new.scalar(at)),
        shown(&new.text(at)),
        shown(&new.bytes(at)),
        shown(&new.mount_bytes(at)),
    ]
}

/// A node as text, its `At` printed: the two records' nodes print the same.
fn node<At: Debug>(n: &Node<'_, At>) -> String {
    format!(
        "{} {:?} {:?} {:?} {} {:?}",
        n.depth, n.key, n.kind, n.at, n.key_is_value, n.key_at
    )
}

/// `find`, `find_below`, every read, `find_all`, the walk and the write-back,
/// the same on both records.
fn same_reads(old: &Old<'_>, new: &Fields<'_>) -> Result<(), String> {
    let paths = paths(old);
    for path in &paths {
        let (o, n) = (old.find(path), new.find(path));
        if shown(&o) != shown(&n) {
            return Err(format!("find {path:?}: {o:?} against {n:?}"));
        }
        if let (Ok(o), Ok(n)) = (o, n) {
            let (ro, rn) = (read_old(old, o), read_new(new, n));
            if ro != rn {
                return Err(format!("reads at {path:?}: {ro:?} against {rn:?}"));
            }
            for cut in 1..path.len() {
                let (Ok(po), Ok(pn)) = (old.find(&path[..cut]), new.find(&path[..cut])) else {
                    continue;
                };
                let (bo, bn) = (
                    old.find_below(po, &path[cut..]),
                    new.find_below(pn, &path[cut..]),
                );
                if shown(&bo) != shown(&bn) {
                    return Err(format!(
                        "find_below {path:?} at {cut}: {bo:?} against {bn:?}"
                    ));
                }
            }
        }
    }

    let mut builder = Reads::builder();
    for path in &paths {
        builder.path(path);
    }
    let reads = builder.build();
    let (mut found_old, mut found_new) = (Vec::new(), Vec::new());
    old.find_all(&reads, |i, f| found_old.push((i, shown(&f))));
    new.find_all(&reads, |i, f| found_new.push((i, shown(&f))));
    if found_old != found_new {
        return Err(format!("find_all: {found_old:?} against {found_new:?}"));
    }

    let (mut walk_old, mut walk_new) = (Vec::new(), Vec::new());
    let wo = old.walk(|n| walk_old.push(n));
    let wn = new.walk(|n| walk_new.push(n));
    let (so, sn): (Vec<String>, Vec<String>) = (
        walk_old.iter().map(node).collect(),
        walk_new.iter().map(node).collect(),
    );
    if shown(&wo) != shown(&wn) || so != sn {
        return Err(format!("walk: {wo:?} {so:?} against {wn:?} {sn:?}"));
    }
    if old.read_whole() != new.read_whole() {
        return Err("read_whole".to_owned());
    }
    for (o, n) in walk_old.iter().zip(&walk_new) {
        let (ro, rn) = (read_old(old, o.at), read_new(new, n.at));
        if ro != rn {
            return Err(format!("reads at node {}: {ro:?} against {rn:?}", node(n)));
        }
    }
    same_write_back(old, new, &walk_old, &walk_new)
}

/// Every leaf the walk gives set to a string, and every list and object at
/// the root replaced whole: the same names, bytes and hints after.
fn same_write_back<'o, 'n>(
    old: &'o Old<'_>,
    new: &'n Fields<'_>,
    walk_old: &[Node<'o, oracle::FieldsAt<'o>>],
    walk_new: &[Node<'n, super::FieldsAt<'n>>],
) -> Result<(), String> {
    let leaf = |kind: Kind| !matches!(kind, Kind::List | Kind::Map);
    let mut edits_old = Vec::new();
    let mut edits_new = Vec::new();
    for (k, (o, n)) in walk_old.iter().zip(walk_new).enumerate() {
        if !leaf(o.kind) {
            continue;
        }
        let masked = format!("m{k}").into_bytes();
        let (so, sn) = (oracle::spot(old, o.at), spot(new, n.at));
        if shown(&so) != shown(&sn) {
            return Err(format!("spot {}: {so:?} against {sn:?}", node(n)));
        }
        let (Ok(so), Ok(sn)) = (so, sn) else {
            continue;
        };
        edits_old.push((so, masked.clone()));
        edits_new.push((sn, masked));
    }
    write_back_agrees(old, new, edits_old, edits_new)?;

    // A list or object at the root, written as one field.
    let (mut whole_old, mut whole_new) = (Vec::new(), Vec::new());
    for (o, n) in walk_old.iter().zip(walk_new) {
        if o.depth == 0 && !leaf(o.kind) {
            let (Ok(so), Ok(sn)) = (oracle::spot(old, o.at), spot(new, n.at)) else {
                continue;
            };
            whole_old.push((so, b"w".to_vec()));
            whole_new.push((sn, b"w".to_vec()));
        }
    }
    write_back_agrees(old, new, whole_old, whole_new)
}

fn write_back_agrees(
    old: &Old<'_>,
    new: &Fields<'_>,
    edits_old: Vec<(oracle::Spot, Vec<u8>)>,
    edits_new: Vec<(Spot, Vec<u8>)>,
) -> Result<(), String> {
    let after_old = oracle::names_after(old, &edits_old);
    let after_new = names_after(new, &edits_new)
        .map(|names| names.iter().map(str::to_owned).collect::<Vec<_>>());
    if shown(&after_old) != shown(&after_new) {
        return Err(format!("names_after: {after_old:?} against {after_new:?}"));
    }
    let (mut o, mut n) = (old.clone(), new.clone());
    let (wo, wn) = (
        oracle::write_strings(&mut o, edits_old),
        write_strings(&mut n, edits_new),
    );
    if shown(&wo) != shown(&wn) {
        return Err(format!("write_strings: {wo:?} against {wn:?}"));
    }
    same_fields(&o, &n).map_err(|e| format!("after write_strings: {e}"))?;
    // The written record reads the same too.
    if shown(&o.walk(|_| {})) != shown(&n.walk(|_| {})) {
        return Err("walk after write_strings".to_owned());
    }
    Ok(())
}

/// Rolled back to five marks and written on: the same fields as the old
/// record, so no arena or far byte a kept field uses is cut.
fn same_rollbacks(old: &Old<'_>, new: &Fields<'_>) -> Result<(), String> {
    let len = old.as_slice().len();
    let mut marks = vec![0, len / 3, len / 2, len.saturating_sub(1), len];
    marks.sort_unstable();
    marks.dedup();
    for keep in marks {
        let (mut o, mut n) = (old.clone(), new.clone());
        o.rollback(SinkMark(keep));
        n.rollback(SinkMark(keep));
        let tail = FieldValue::owned(b"after".to_vec(), Hint::Text);
        o.field("z", tail.clone());
        n.field("z", tail);
        o.number("n", Number::Int(7));
        n.number("n", Number::Int(7));
        same_fields(&o, &n).map_err(|e| format!("rollback to {keep}: {e}"))?;
    }
    Ok(())
}

/// How much of each record [`agree`] reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Depth {
    /// Every read on every copy of the record.
    Whole,
    /// Every read on the record over the input, and the fields of the rest.
    Cut,
}

/// One input through `plan` into both records, held to each other.
fn agree(
    plan: &ParsePlan,
    input: &[u8],
    spare: &mut FieldBuffers,
    depth: Depth,
) -> Result<usize, String> {
    let mut old = Old::new();
    let mut bare = Fields::new();
    let mut opened = std::mem::take(spare).open(input);
    plan.parse(
        input,
        &mut Tee {
            old: &mut old,
            new: [&mut bare, &mut opened],
        },
    );
    let copied: Fields<'static> = opened.clone().into_owned();
    for new in [&opened, &bare, &copied] {
        same_fields(&old, new)?;
    }
    same_reads(&old, &opened)?;
    if depth == Depth::Whole {
        same_reads(&old, &bare).map_err(|e| format!("over no input: {e}"))?;
        same_reads(&old, &copied).map_err(|e| format!("into_owned: {e}"))?;
        same_rollbacks(&old, &opened)?;
    }
    let fields = old.as_slice().len();
    *spare = opened.close();
    Ok(fields)
}

#[test]
fn rebuilt_fields_read_as_the_old_record_over_the_corpus() {
    let mut registry = Parsers::new();
    register_stock(&mut registry).unwrap();
    let mut spare = FieldBuffers::new();
    let (mut records, mut written, mut fields) = (0_usize, 0_usize, 0_usize);
    let mut faults = Vec::new();
    let runs: [(&[&str], &str); 4] = [
        (&TAGS, "auto*"),
        (&["kv", "syslog", "mixed"], "kv"),
        (&["json", "ndjson"], "ndjson"),
        (&["xml"], "xml"),
    ];
    for (tags, chain) in runs {
        let plan = ParsePlan::from_chain(chain, &registry).unwrap();
        corpus::for_each_record_of(tags, |r: &CorpusRecord<'_>| {
            records += 1;
            let whole = r.bytes;
            let cuts = [
                (whole, Depth::Whole),
                (&whole[..whole.len() / 2], Depth::Cut),
            ];
            for (input, depth) in cuts {
                match agree(&plan, input, &mut spare, depth) {
                    // A record that writes nothing whole is seldom read cut.
                    Ok(0) if depth == Depth::Whole => return,
                    Ok(n) => {
                        fields += n;
                        written += usize::from(depth == Depth::Whole);
                    }
                    Err(e) if faults.len() < 8 => {
                        faults.push(format!("{chain} on {}: {e}", r.at()));
                    }
                    Err(_) => {}
                }
            }
        });
    }
    assert!(faults.is_empty(), "{} faults: {faults:#?}", faults.len());
    // The committed tier alone writes 4,406 records, and the local tier adds more.
    assert!(
        written > 4_000,
        "{written} of {records} records wrote a field"
    );
    eprintln!(
        "rebuilt Fields agree on {records} records, {written} writing a field, \
         {fields} fields whole and cut in half"
    );
}
