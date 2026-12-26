// Project:   grippo
// File:      crates/grippo-testkit/src/corpus.rs
// Purpose:   The test corpus: manifest, licence checks and one record loop
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `crates/grippo-bench/benches/instr/fixtures/manifest.toml` names every source of data the
//! tests read.
//!
//! It's real-world data but `logtriage`, whose samples are made up, and
//! `lab-hec` and `lab-beats`, real shippers' output over made-up logs.
//!
//! Committed sources sit under `crates/grippo-bench/benches/instr/fixtures/<id>/`. Local ones sit in
//! the cache `scripts/corpus_fetch.py` fills, and are read only when present.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, OnceLock};

use crate::instructions::{not_counted, user_instructions};

#[cfg(test)]
const BSD: &str = "Redistribution and use in source and binary";

/// Each licence a committed source may carry, with words its text holds. The
/// last is a source whose page names no licence but says it may be freely
/// redistributed.
#[cfg(test)]
const COMMITTABLE: [(&str, &str); 11] = [
    ("MIT", "Permission is hereby granted, free of charge"),
    ("curl", "Permission to use, copy, modify, and distribute"),
    ("BSD-2-Clause", BSD),
    ("BSD-3-Clause", BSD),
    ("Apache-2.0", "Apache License"),
    ("CC0-1.0", "publicdomain/zero/1.0"),
    ("CC-BY-3.0", "Attribution 3.0"),
    ("CC-BY-4.0", "Attribution 4.0 International"),
    ("Unicode-3.0", "UNICODE LICENSE V3"),
    ("blessing", "blessing"),
    ("LicenseRef-freely-redistributed", "freely redistributed"),
];

/// Licences a quoted fixture row may carry and a corpus source may not.
#[cfg(test)]
const QUOTABLE: [(&str, &str); 1] = [("Unlicense", "released into the public domain")];

/// Whether `file` is `licence`'s text: named for it, and holding its words.
#[cfg(test)]
fn holds_licence(root: &Path, file: &str, licence: &str) -> bool {
    let named = file == "LICENSE"
        || (file.starts_with("LICENSES/") && file.ends_with(&format!("-{licence}.txt")));
    let words = COMMITTABLE.iter().chain(&QUOTABLE);
    let text = std::fs::read_to_string(root.join(file)).unwrap_or_default();
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    named && { words }.any(|&(id, words)| id == licence && text.contains(words))
}

/// Most bytes one committed source, and all of them, may hold, a gzipped
/// file counted at its packed size.
#[cfg(test)]
const SOURCE_CAP: u64 = 512 * 1024;
#[cfg(test)]
const TOTAL_CAP: u64 = 5 * 1024 * 1024;

/// Most bytes one gzipped file may unpack to, committed or local. The
/// largest local file unpacks to about 205 MiB.
const UNPACKED_CAP: u64 = 256 * 1024 * 1024;

/// The cost check: an input of at least `SCALE_MIN_COPIES` copies of a record
/// and `SCALE_BYTES` long, and one `SCALE_FACTOR` times longer, may differ in
/// instructions by at most `SCALE_BOUND`. Linear work differs by
/// `SCALE_FACTOR` (32), work that rereads the input from each position by its
/// square (1024). The short input holds several copies because one copy of a
/// record and two of it can take different paths in a reader. A seed over
/// `SCALE_SEED_CAP` bytes isn't grown, because 32 times its copies would run
/// for minutes.
const SCALE_MIN_COPIES: usize = 4;
const SCALE_BYTES: usize = 1_000;
const SCALE_FACTOR: usize = 32;
const SCALE_BOUND: u64 = 256;
/// A short run of fewer instructions is counted as this many.
const SCALE_FLOOR: u64 = 4_000;
/// The longest seed a cost check grows.
pub const SCALE_SEED_CAP: usize = 4 * 1024;
/// The work check's limit: linear work differs by `SCALE_FACTOR`, a reread of
/// the input from each position by its square.
const SCALE_WORK_BOUND: usize = 40;

/// How copies of a seed join into one input: before the first, between each,
/// and after the last.
#[derive(Debug, Clone, Copy)]
pub struct Join<'a> {
    pub open: &'a [u8],
    pub sep: &'a [u8],
    pub close: &'a [u8],
}

impl Join<'static> {
    /// Copies end to end.
    pub const NONE: Self = Self::between(b"");
    /// Copies on one line.
    pub const SPACE: Self = Self::between(b" ");
    /// Copies on their own lines.
    pub const LINES: Self = Self::between(b"\n");
    /// Copies as the elements of a JSON array.
    pub const ARRAY: Self = Self {
        open: b"[",
        sep: b",",
        close: b"]",
    };

    /// Copies with `sep` between them.
    pub const fn between(sep: &'static [u8]) -> Self {
        Self {
            open: b"",
            sep,
            close: b"",
        }
    }
}

impl Join<'_> {
    /// `copies` copies of `seed`, joined.
    #[must_use]
    pub fn repeat(&self, seed: &[u8], copies: usize) -> Vec<u8> {
        let mut out = self.open.to_vec();
        for i in 0..copies {
            if i > 0 {
                out.extend_from_slice(self.sep);
            }
            out.extend_from_slice(seed);
        }
        out.extend_from_slice(self.close);
        out
    }
}

/// A hit count may fall this far below its floor before a test fails.
const HIT_SLACK: f64 = 0.05;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Committed,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    Line,
    File,
}

#[derive(Debug)]
pub struct Source {
    pub id: String,
    pub url: String,
    pub licence: String,
    /// The licence text under `LICENSES/`, for a committed source.
    pub licence_file: Option<String>,
    /// The attribution notices NOTICE must carry, for an Apache-2.0 source
    /// whose own NOTICE file has some for what we take.
    pub notice: Option<String>,
    pub mode: Mode,
    pub files: Vec<File>,
}

#[derive(Debug)]
pub struct File {
    pub path: String,
    pub tags: Vec<String>,
    pub unit: Unit,
    pub keep: String,
    /// The size of what `keep` leaves, so a file cut by an older fetch isn't read as this one.
    pub bytes: Option<usize>,
    pub gzip: bool,
    /// The outer format a line file was written in, as `syslog` for a LEEF
    /// line carried in syslog. `None` for a file, and for a line file of
    /// several formats.
    pub format: Option<String>,
    /// How many leading lines of a line file are a header, not records, for a
    /// header no format rule tells, as a plain list of column names.
    pub headers: usize,
}

impl File {
    /// Where the file sits under its source's directory: the upstream path
    /// with a `.gz` dropped, `.lines` added for an extract, and `.gz` for a
    /// file kept gzipped.
    pub fn stored(&self) -> String {
        let base = self.path.strip_suffix(".gz").unwrap_or(&self.path);
        let lines = if self.keep.starts_with("extract") {
            ".lines"
        } else {
            ""
        };
        let gz = if self.gzip { ".gz" } else { "" };
        format!("{base}{lines}{gz}")
    }
}

/// One record of one file.
#[derive(Debug, Clone, Copy)]
pub struct Record<'a> {
    pub source: &'a str,
    pub file: &'a str,
    /// Line number from 1, or 0 for a whole file.
    pub line: usize,
    pub bytes: &'a [u8],
    pub unit: Unit,
}

impl Record<'_> {
    /// `source/file:line`, for a failure message.
    pub fn at(&self) -> String {
        format!("{}/{}:{}", self.source, self.file, self.line)
    }
}

static ROOT: OnceLock<PathBuf> = OnceLock::new();

/// Read the committed tier from `dir`, for a saved bench executable run away from its checkout.
///
/// # Panics
///
/// When the root is already another directory, set earlier or fixed by a read of the corpus, because
/// the manifest is read once and its files must come from the root it was read under.
pub fn set_root(dir: &Path) {
    let fixed = ROOT.get_or_init(|| dir.to_path_buf());
    assert!(
        fixed == dir,
        "the corpus root is {fixed:?} and can't move to {dir:?}"
    );
}

/// The committed tier's directory: [`set_root`]'s, else the checkout's `crates/grippo-bench/benches/instr/fixtures`, fixed at the first read.
pub fn root() -> PathBuf {
    ROOT.get_or_init(|| crate::repo().join("crates/grippo-bench/benches/instr/fixtures"))
        .clone()
}

/// The local tier's cache: `GRIPPO_CORPUS`, else `~/.cache/grippo-corpus`.
pub fn cache() -> Option<PathBuf> {
    let dir = std::env::var_os("GRIPPO_CORPUS")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".cache/grippo-corpus")))?;
    dir.is_dir().then_some(dir)
}

fn text<'t>(table: &'t toml::Table, key: &str, at: &str) -> &'t str {
    table
        .get(key)
        .and_then(toml::Value::as_str)
        .unwrap_or_else(|| panic!("manifest: {at} has no string {key}"))
}

fn read_file(f: &toml::Value, id: &str) -> File {
    let f = f.as_table().expect("manifest: a file is a table");
    let path = text(f, "path", id).to_owned();
    let unit = match text(f, "unit", &path) {
        "line" => Unit::Line,
        "file" => Unit::File,
        other => panic!("manifest: {path} has unit {other}"),
    };
    let tags: Vec<String> = f
        .get("tags")
        .and_then(toml::Value::as_array)
        .unwrap_or_else(|| panic!("manifest: {path} has no tags"))
        .iter()
        .map(|t| t.as_str().expect("a tag is a string").to_owned())
        .collect();
    assert_eq!(text(f, "sha256", &path).len(), 64, "{path}");
    let real = tags.iter().any(|t| t.starts_with("real-"));
    let bytes = f.get("bytes").and_then(toml::Value::as_integer);
    assert!(
        !real || bytes.is_some(),
        "manifest: {id}/{path} has no bytes"
    );
    File {
        keep: text(f, "keep", &path).to_owned(),
        bytes: bytes.map(|n| usize::try_from(n).expect("bytes is not negative")),
        gzip: f.get("gzip").and_then(toml::Value::as_bool) == Some(true),
        format: f
            .get("format")
            .and_then(toml::Value::as_str)
            .map(str::to_owned),
        headers: f
            .get("headers")
            .and_then(toml::Value::as_integer)
            .map_or(0, |n| usize::try_from(n).expect("headers is not negative")),
        path,
        tags,
        unit,
    }
}

fn read_source(s: &toml::Value) -> Source {
    let s = s.as_table().expect("manifest: a source is a table");
    let id = text(s, "id", "a source").to_owned();
    let mode = match text(s, "mode", &id) {
        "committed" => Mode::Committed,
        "local" => Mode::Local,
        other => panic!("manifest: {id} has mode {other}"),
    };
    let files: Vec<File> = s
        .get("file")
        .and_then(toml::Value::as_array)
        .unwrap_or_else(|| panic!("manifest: {id} has no [[source.file]]"))
        .iter()
        .map(|f| read_file(f, &id))
        .collect();
    Source {
        url: text(s, "url", &id).to_owned(),
        licence: text(s, "licence", &id).to_owned(),
        licence_file: s
            .get("licence_file")
            .and_then(toml::Value::as_str)
            .map(str::to_owned),
        notice: match s.get("needs_notice").and_then(toml::Value::as_bool) {
            Some(true) => Some(text(s, "notice", &id).to_owned()),
            Some(false) => None,
            None => panic!("manifest: {id} has no needs_notice"),
        },
        id,
        mode,
        files,
    }
}

pub static MANIFEST: LazyLock<Vec<Source>> = LazyLock::new(|| {
    let path = root().join("manifest.toml");
    let body = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let manifest: toml::Table = body.parse().unwrap_or_else(|e| panic!("{path:?}: {e}"));
    manifest
        .get("source")
        .and_then(toml::Value::as_array)
        .expect("manifest: no [[source]]")
        .iter()
        .map(read_source)
        .collect()
});

/// `bytes` read from `path`, held to the size `file`'s manifest row gives.
fn whole(path: &Path, file: &File, bytes: Vec<u8>) -> Vec<u8> {
    assert!(
        file.bytes.is_none_or(|n| n == bytes.len()),
        "{path:?} holds {} bytes and its manifest row {:?}, run scripts/corpus_fetch.py",
        bytes.len(),
        file.bytes
    );
    bytes
}

/// The file's bytes, or `None` for a local source the cache doesn't hold.
///
/// # Panics
///
/// When the file isn't the size its row gives, as one an older fetch cut isn't.
pub fn load(source: &Source, file: &File) -> Option<Vec<u8>> {
    let dir = match source.mode {
        Mode::Committed => root(),
        Mode::Local => cache()?,
    };
    let path = dir.join(&source.id).join(file.stored());
    if source.mode == Mode::Local && !path.is_file() {
        return None;
    }
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    if !file.gzip {
        return Some(whole(&path, file, raw));
    }
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(raw.as_slice())
        .take(UNPACKED_CAP + 1)
        .read_to_end(&mut out)
        .unwrap_or_else(|e| panic!("{path:?}: {e}"));
    assert!(
        out.len() as u64 <= UNPACKED_CAP,
        "{path:?} unpacks past {UNPACKED_CAP} bytes"
    );
    Some(whole(&path, file, out))
}

static COMMITTED_ONLY: AtomicBool = AtomicBool::new(false);
/// Whether [`files`] has read a tag that held whatever local files were here.
static LOOSE_READ: AtomicBool = AtomicBool::new(false);

/// Make [`files`] hold the same files on every host, whatever local files the cache holds.
///
/// A tag holds its committed files alone. A `real-` tag holds every one of its files, and one the
/// cache lacks panics.
///
/// # Panics
///
/// When a tag was read before this.
pub fn committed_only() {
    COMMITTED_ONLY.store(true, Ordering::Relaxed);
    let loose = LOOSE_READ.load(Ordering::Relaxed);
    assert!(!loose, "committed_only() comes before the first read");
}

/// Whether the cache holds every local file of `tags`, with a line to stderr where it doesn't.
pub fn fetched(tags: &[&str]) -> bool {
    let every = MANIFEST
        .iter()
        .flat_map(|s| s.files.iter().map(move |f| (s, f)));
    let tagged: Vec<_> = every
        .filter(|(_, f)| f.tags.iter().any(|t| tags.contains(&t.as_str())))
        .collect();
    let missing = lacking(&tagged, cache().as_deref());
    if !missing.is_empty() {
        eprintln!(
            "corpus {tags:?}: {} local files missing, run scripts/corpus_fetch.py",
            missing.len()
        );
    }
    missing.is_empty()
}

/// Each of `tagged` that is a local file the `tier` directory lacks, as `source/path`.
fn lacking(tagged: &[(&Source, &File)], tier: Option<&Path>) -> Vec<String> {
    let here = |source: &Source, file: &File| {
        source.mode == Mode::Committed
            || tier.is_some_and(|dir| dir.join(&source.id).join(file.stored()).is_file())
    };
    tagged
        .iter()
        .filter(|(source, file)| !here(source, file))
        .map(|(source, file)| format!("{}/{}", source.id, file.stored()))
        .collect()
}

/// Every file tagged `tag` that is here.
///
/// Committed files always are, local ones when the cache holds them. Each is
/// read as the iterator reaches it, so only one is held at a time. Prints one
/// line to stderr naming what the cache lacks, and one for each file gone by the
/// time it is read. A bench lists its arms on stdout.
pub fn files(tag: &str) -> impl Iterator<Item = (&'static Source, &'static File, Vec<u8>)> + use<> {
    let fixed = COMMITTED_ONLY.load(Ordering::Relaxed);
    LOOSE_READ.fetch_or(!fixed, Ordering::Relaxed);
    let real = tag.starts_with("real-");
    let tagged: Vec<(&'static Source, &'static File)> = MANIFEST
        .iter()
        .flat_map(|s| s.files.iter().map(move |f| (s, f)))
        .filter(|(s, f)| {
            f.tags.iter().any(|t| t == tag) && (s.mode == Mode::Committed || real || !fixed)
        })
        .collect();
    let missing = lacking(&tagged, cache().as_deref());
    assert!(
        missing.is_empty() || !fixed,
        "corpus {tag} lacks {missing:?}, run scripts/corpus_fetch.py"
    );
    if !missing.is_empty() {
        eprintln!(
            "corpus {tag}: {} local files skipped, run scripts/corpus_fetch.py",
            missing.len()
        );
    }
    let tag = tag.to_owned();
    tagged.into_iter().filter_map(move |(source, file)| {
        let Some(bytes) = load(source, file) else {
            let name = format!("{}/{}", source.id, file.stored());
            if !missing.contains(&name) {
                eprintln!("corpus {tag}: {name} went missing after the check, skipped");
            }
            return None;
        };
        Some((source, file, bytes))
    })
}

/// The bytes of the file `path` of source `id`.
pub fn file_bytes(id: &str, path: &str) -> Vec<u8> {
    MANIFEST
        .iter()
        .filter(|s| s.id == id)
        .flat_map(|s| s.files.iter().map(move |f| (s, f)))
        .find(|(_, f)| f.path == path)
        .and_then(|(s, f)| load(s, f))
        .unwrap_or_else(|| panic!("no {id}/{path}"))
}

/// Up to `n` distinct ASCII words of 3 letters or more in `bytes`, in order,
/// none a prefix of another, so an alternation of them keeps every one.
pub fn words(bytes: &[u8], n: usize) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for word in bytes
        .split(|b| !b.is_ascii_alphabetic())
        .filter(|w| w.len() >= 3)
    {
        if kept.len() == n {
            break;
        }
        let word = String::from_utf8_lossy(word);
        if !kept
            .iter()
            .any(|k| k.starts_with(&*word) || word.starts_with(k.as_str()))
        {
            kept.push(word.into_owned());
        }
    }
    kept
}

/// Each line of `bytes` with its number from 1, the line end and a CR before
/// it dropped. An empty line is skipped.
pub fn lines(bytes: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    bytes
        .split(|&b| b == b'\n')
        .enumerate()
        .map(|(i, l)| (i + 1, l.strip_suffix(b"\r").unwrap_or(l)))
        .filter(|(_, l)| !l.is_empty())
}

/// Run `f` on every record tagged `tag`: each line of a line file, or the
/// whole of a file one. Returns how many records ran.
pub fn for_each_record(tag: &str, mut f: impl FnMut(&Record<'_>)) -> usize {
    let mut n = 0;
    for (source, file, bytes) in files(tag) {
        let mut one = |line: usize, record: &[u8]| {
            f(&Record {
                source: &source.id,
                file: &file.path,
                line,
                bytes: record,
                unit: file.unit,
            });
            n += 1;
        };
        match file.unit {
            Unit::File => one(0, &bytes),
            Unit::Line => lines(&bytes).for_each(|(i, l)| one(i, l)),
        }
    }
    n
}

/// [`for_each_record`] over several tags, each record once.
pub fn for_each_record_of(tags: &[&str], mut f: impl FnMut(&Record<'_>)) -> usize {
    let mut seen = BTreeSet::new();
    let mut n = 0;
    for tag in tags {
        for_each_record(tag, |r| {
            if seen.insert((r.source.to_owned(), r.file.to_owned(), r.line)) {
                f(r);
                n += 1;
            }
        });
    }
    n
}

/// Every record tagged `tag`, or those of one source, held for the life of the process, the
/// files mixed so a run of any length reads each of them.
///
/// # Panics
///
/// When the corpus holds none.
pub fn mixed(tag: &str, source: Option<&str>) -> &'static [&'static [u8]] {
    let mut out: Vec<&'static [u8]> = Vec::new();
    for_each_record(tag, |r| {
        if source.is_none_or(|id| id == r.source) {
            out.push(Vec::leak(r.bytes.to_vec()));
        }
    });
    assert!(
        !out.is_empty(),
        "no {tag} record, run scripts/corpus_fetch.py"
    );
    mix(&mut out);
    Vec::leak(out)
}

/// The sources with a file tagged `tag`, in the manifest's order.
pub fn sources(tag: &str) -> Vec<&'static str> {
    let tagged = |s: &&Source| s.files.iter().any(|f| f.tags.iter().any(|t| t == tag));
    let found = MANIFEST.iter().filter(tagged);
    found.map(|s| s.id.as_str()).collect()
}

/// Put `items` in an order that steps about half their length each time.
pub fn mix<T: Copy>(items: &mut Vec<T>) {
    let n = items.len();
    let gcd = |mut a: usize, mut b: usize| {
        while b != 0 {
            (a, b) = (b, a % b);
        }
        a
    };
    if let Some(step) = (n / 2..=n + 1).find(|&step| gcd(step, n) == 1) {
        *items = (0..n).map(|i| items[i * step % n]).collect();
    }
}

/// `line` with `é`, then a lone `\xff`, put at its end and in front of its last
/// `=`, so the last value and the last key each take a valid and an invalid
/// UTF-8 byte sequence.
pub fn utf8_variants(line: &[u8]) -> Vec<Vec<u8>> {
    let eq = line.iter().rposition(|&b| b == b'=').unwrap_or(line.len());
    [&b"\xc3\xa9"[..], b"\xff"]
        .into_iter()
        .flat_map(|bad| [line.len(), eq].map(|at| [&line[..at], bad, &line[at..]].concat()))
        .collect()
}

/// What one test saw: per file and check, the records and the hits, and
/// every panic, mismatch and cost overrun.
#[derive(Debug, Default)]
pub struct Tally {
    seen: BTreeMap<(String, String), (usize, usize)>,
    problems: Vec<String>,
    /// The longest record of at most `SCALE_SEED_CAP` bytes a call has run,
    /// the seed of the cost check.
    longest: Vec<u8>,
    /// Where the cost check's short input starts, or 0 for `SCALE_BYTES`.
    scale_bytes: usize,
}

impl Tally {
    /// Count `record` under `check`, a hit when `hit`.
    pub fn count(&mut self, check: &str, record: &Record<'_>, hit: bool) {
        let key = (
            format!("{}/{}", record.source, record.file),
            check.to_owned(),
        );
        let e = self.seen.entry(key).or_default();
        e.0 += 1;
        e.1 += usize::from(hit);
    }

    /// Record a broken invariant.
    pub fn problem(&mut self, what: &str, record: &Record<'_>, detail: &str) {
        self.problems.push(format!(
            "{what} on {}: {detail}: {:?}",
            record.at(),
            String::from_utf8_lossy(&record.bytes[..record.bytes.len().min(300)])
        ));
    }

    /// Run `f` on `record`, recording a panic. `None` when it panicked. Time
    /// isn't held here, because an elapsed budget on one call fails when the
    /// host stalls the process. [`Self::scales`] holds cost instead.
    pub fn caught<T>(
        &mut self,
        what: &str,
        record: &Record<'_>,
        f: impl FnOnce() -> T,
    ) -> Option<T> {
        let len = record.bytes.len();
        if len > self.longest.len() && len <= SCALE_SEED_CAP {
            self.longest = record.bytes.to_vec();
        }
        match catch_unwind(AssertUnwindSafe(f)) {
            Ok(v) => Some(v),
            Err(p) => {
                let msg = p
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                    .unwrap_or_default();
                self.problem(what, record, &format!("panicked: {msg}"));
                None
            }
        }
    }

    /// Start the cost check's short input at `bytes` instead of `SCALE_BYTES`,
    /// for a reader whose cost per byte is higher below that length.
    pub const fn scale_from(&mut self, bytes: usize) {
        self.scale_bytes = bytes;
    }

    /// The longest record [`Self::caught`] has run, of at most `SCALE_SEED_CAP` bytes.
    pub fn longest(&self) -> &[u8] {
        &self.longest
    }

    /// [`Self::scales`] on [`Self::longest`].
    pub fn scales_longest(&mut self, what: &str, join: Join<'_>, run: impl FnMut(&[u8])) {
        let seed = self.longest.clone();
        self.scales(what, &seed, join, run);
    }

    /// Records a problem when `run` retires `SCALE_BOUND` times the
    /// instructions on an input `SCALE_FACTOR` times longer, built from copies
    /// of `seed`. A run that reread the input from each position would retire
    /// `SCALE_FACTOR` squared. An input `run` stops reading early costs the
    /// same at either length and passes. Without a counter only a panic fails.
    pub fn scales(&mut self, what: &str, seed: &[u8], join: Join<'_>, run: impl FnMut(&[u8])) {
        self.scales_built(what, seed, |seed, copies| join.repeat(seed, copies), run);
    }

    /// [`Self::scales`] on inputs `build` makes from `copies` copies of `seed`, for a format whose
    /// copies need more than a separator to stay one valid input.
    pub fn scales_built(
        &mut self,
        what: &str,
        seed: &[u8],
        build: impl Fn(&[u8], usize) -> Vec<u8>,
        mut run: impl FnMut(&[u8]),
    ) {
        if seed.is_empty() || seed.len() > SCALE_SEED_CAP {
            return;
        }
        let copies = SCALE_BYTES
            .max(self.scale_bytes)
            .div_ceil(seed.len())
            .max(SCALE_MIN_COPIES);
        let (short, long) = (build(seed, copies), build(seed, copies * SCALE_FACTOR));
        // The first runs fill what later ones reuse, and catch a panic where nothing counts. The
        // short input runs again on what the long one left.
        if catch_unwind(AssertUnwindSafe(|| {
            run(&short);
            run(&long);
            run(&short);
        }))
        .is_err()
        {
            self.flag(format!(
                "{what}: panicked on {copies} copies of a real record"
            ));
            return;
        }
        let mut count = |input: &[u8]| user_instructions(|| run(input));
        match (count(&short), count(&long)) {
            (Ok(few), Ok(many)) => {
                if many >= few.max(SCALE_FLOOR) * SCALE_BOUND {
                    self.flag(format!(
                        "{what}: {SCALE_FACTOR}x the input ({} bytes) took {many} instructions against {few}",
                        long.len()
                    ));
                }
            }
            (Err(why), _) | (_, Err(why)) => not_counted(what, &why),
        }
    }

    /// [`Self::scales`] counted in the reader's own work units. `run` returns
    /// what it concluded and the units it spent, and the long input must reach
    /// the same conclusion on less than `SCALE_WORK_BOUND` times the units.
    /// A unit count needs no counter, so it runs on every host.
    pub fn scales_work<O: PartialEq + std::fmt::Debug>(
        &mut self,
        what: &str,
        seed: &[u8],
        join: Join<'_>,
        mut run: impl FnMut(&[u8]) -> (O, usize),
    ) {
        if seed.is_empty() || seed.len() > SCALE_SEED_CAP {
            return;
        }
        let copies = SCALE_BYTES
            .max(self.scale_bytes)
            .div_ceil(seed.len())
            .max(SCALE_MIN_COPIES);
        let (short, long) = (
            join.repeat(seed, copies),
            join.repeat(seed, copies * SCALE_FACTOR),
        );
        let (Ok((outcome, few)), Ok((long_outcome, many))) = (
            catch_unwind(AssertUnwindSafe(|| run(&short))),
            catch_unwind(AssertUnwindSafe(|| run(&long))),
        ) else {
            self.flag(format!(
                "{what}: panicked on {copies} copies of a real record"
            ));
            return;
        };
        if outcome != long_outcome {
            self.flag(format!(
                "{what}: {SCALE_FACTOR}x the input changed the outcome from {outcome:?} to {long_outcome:?}"
            ));
        } else if many >= few.max(1) * SCALE_WORK_BOUND {
            self.flag(format!(
                "{what}: {SCALE_FACTOR}x the input ({} bytes) spent {many} units against {few}",
                long.len()
            ));
        }
    }

    /// Record a problem with no single record.
    fn flag(&mut self, detail: String) {
        self.problems.push(detail);
    }

    /// Fails on any problem, or on a committed file whose hits fell below its
    /// floor in this crate's `hits.toml`. A missing floor fails too, printing
    /// the rows to add, and so does a floor for a file and a check this test
    /// ran that never ran together.
    pub fn finish(self, what: &str) {
        let committed: BTreeSet<String> = MANIFEST
            .iter()
            .filter(|s| s.mode == Mode::Committed)
            .flat_map(|s| s.files.iter().map(move |f| format!("{}/{}", s.id, f.path)))
            .collect();
        let mut low = Vec::new();
        let mut absent = Vec::new();
        for ((file, check), (records, hits)) in &self.seen {
            if !committed.contains(file) {
                println!("{what} local {file} {check}: {hits} of {records}");
                continue;
            }
            let key = format!("{file} {check}");
            match FLOORS.get(&key) {
                None => absent.push(format!("{key:?} = {hits}")),
                Some(&floor) => {
                    #[allow(clippy::cast_precision_loss, reason = "counts far below 2^52")]
                    let (hits_f, least) = (*hits as f64, floor as f64 * (1.0 - HIT_SLACK));
                    if hits_f < least {
                        low.push(format!("{key}: {hits} of {records}, floor {floor}"));
                    }
                }
            }
        }
        let files: BTreeSet<&String> = self.seen.keys().map(|(file, _)| file).collect();
        let checks: BTreeSet<&String> = self.seen.keys().map(|(_, check)| check).collect();
        let mut lost = Vec::new();
        for file in files.iter().filter(|f| committed.contains(**f)) {
            for check in &checks {
                let pair = ((*file).clone(), (*check).clone());
                if !self.seen.contains_key(&pair) && FLOORS.contains_key(&format!("{file} {check}"))
                {
                    lost.push(format!("{file} {check}"));
                }
            }
        }
        let shown: Vec<&String> = self.problems.iter().take(20).collect();
        if !absent.is_empty() {
            println!(
                "{what}: no floor in crates/grippo-testkit/hits.toml for:\n{}",
                absent.join("\n")
            );
        }
        assert!(
            self.problems.is_empty(),
            "{what}: {} problems: {shown:#?}",
            self.problems.len()
        );
        assert!(low.is_empty(), "{what}: hit rate fell: {low:#?}");
        assert!(
            lost.is_empty(),
            "{what}: a floor's check never ran: {lost:#?}"
        );
        assert!(
            absent.is_empty(),
            "{what}: no floor in crates/grippo-testkit/hits.toml for:\n{}",
            absent.join("\n")
        );
    }
}

static FLOORS: LazyLock<BTreeMap<String, usize>> = LazyLock::new(|| {
    let path = crate::repo().join("crates/grippo-testkit/hits.toml");
    let body = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let table: toml::Table = body.parse().unwrap_or_else(|e| panic!("{path:?}: {e}"));
    table
        .iter()
        .map(|(k, v)| {
            let n = v
                .as_integer()
                .unwrap_or_else(|| panic!("hits.toml: {k} is not a count"));
            (
                k.clone(),
                usize::try_from(n).expect("a count is not negative"),
            )
        })
        .collect()
});

/// Each line trimmed, so an excerpt matches NOTICE however it is indented.
#[cfg(test)]
fn trimmed(text: &str) -> String {
    text.lines().map(str::trim).collect::<Vec<_>>().join("\n")
}

#[test]
fn a_local_tier_that_lacks_a_file_names_it() {
    let committed = MANIFEST
        .iter()
        .find(|s| s.mode == Mode::Committed)
        .expect("a committed source");
    let real = &committed.files[0];
    let local = Source {
        id: committed.id.clone(),
        url: String::new(),
        licence: String::new(),
        licence_file: None,
        notice: None,
        mode: Mode::Local,
        files: Vec::new(),
    };
    let mut gone = File {
        path: "no/such/file".to_owned(),
        tags: Vec::new(),
        unit: real.unit,
        keep: "whole".to_owned(),
        bytes: None,
        gzip: false,
        format: None,
        headers: 0,
    };
    let tier = root();
    assert_eq!(
        lacking(&[(&local, real)], Some(&tier)),
        Vec::<String>::new()
    );
    assert_eq!(
        lacking(&[(&local, real), (&local, &gone)], Some(&tier)),
        [format!("{}/no/such/file", committed.id)]
    );
    assert_eq!(lacking(&[(&local, real)], None).len(), 1);
    assert_eq!(load(&local, &gone), None);
    let held = |file: &File| whole(&tier, file, b"four".to_vec());
    assert_eq!(held(&gone), b"four");
    gone.bytes = Some(4);
    assert_eq!(held(&gone), b"four");
    gone.bytes = Some(5);
    assert!(catch_unwind(|| held(&gone)).is_err());
}

#[test]
fn the_root_is_fixed_by_its_first_use() {
    let fixed = root();
    set_root(&fixed);
    let moved = fixed.join("elsewhere");
    assert!(catch_unwind(|| set_root(&moved)).is_err());
    assert_eq!(root(), fixed);
}

#[test]
fn committed_sources_carry_a_licence_we_may_ship() {
    let root = crate::repo();
    let notice = trimmed(&std::fs::read_to_string(root.join("NOTICE")).expect("NOTICE"));
    let mut ids = BTreeSet::new();
    for s in MANIFEST.iter() {
        assert!(ids.insert(s.id.as_str()), "{} twice", s.id);
        if let Some(excerpt) = &s.notice {
            assert_eq!(
                s.licence, "Apache-2.0",
                "{}: only Apache-2.0 needs NOTICE",
                s.id
            );
            assert!(
                notice.contains(trimmed(excerpt.trim()).as_str()),
                "NOTICE lacks {}'s attribution notices: {excerpt}",
                s.id
            );
        }
        if s.mode != Mode::Committed {
            continue;
        }
        assert!(
            COMMITTABLE.iter().any(|(id, _)| *id == s.licence),
            "{} is committed under {}, which only a local source may carry",
            s.id,
            s.licence
        );
        let file = s
            .licence_file
            .as_deref()
            .unwrap_or_else(|| panic!("{} names no licence_file", s.id));
        // Data we generate ourselves ships under the repo's own LICENSE.
        assert!(
            holds_licence(&root, file, &s.licence),
            "{}: {file} isn't the {} text",
            s.id,
            s.licence
        );
    }
}

/// The licence text for each repository a fixture row quotes under a licence
/// other than Apache-2.0, whose text is grippo's own LICENSE.
#[cfg(test)]
const FIXTURE_LICENCES: [(&str, &str); 32] = [
    (
        "github.com/PyCQA/pycodestyle",
        "LICENSES/pycodestyle-MIT.txt",
    ),
    ("github.com/composer/composer", "LICENSES/composer-MIT.txt"),
    ("github.com/composer/semver", "LICENSES/semver-MIT.txt"),
    (
        "github.com/django/django",
        "LICENSES/django-BSD-3-Clause.txt",
    ),
    ("github.com/eslint/eslint", "LICENSES/eslint-MIT.txt"),
    ("github.com/expressjs/express", "LICENSES/express-MIT.txt"),
    (
        "github.com/jessesquires/template-jekyll-site",
        "LICENSES/template-jekyll-site-MIT.txt",
    ),
    (
        "github.com/laravel/framework",
        "LICENSES/laravel-framework-MIT.txt",
    ),
    ("github.com/moment/moment", "LICENSES/moment-MIT.txt"),
    ("github.com/nvm-sh/nvm", "LICENSES/nvm-MIT.txt"),
    (
        "github.com/pallets/click",
        "LICENSES/click-BSD-3-Clause.txt",
    ),
    (
        "github.com/pallets/flask",
        "LICENSES/flask-BSD-3-Clause.txt",
    ),
    (
        "github.com/pallets/jinja",
        "LICENSES/jinja-BSD-3-Clause.txt",
    ),
    (
        "github.com/pallets/werkzeug",
        "LICENSES/werkzeug-BSD-3-Clause.txt",
    ),
    ("github.com/psf/black", "LICENSES/black-MIT.txt"),
    ("github.com/pydantic/pydantic", "LICENSES/pydantic-MIT.txt"),
    ("github.com/pyenv/pyenv", "LICENSES/pyenv-MIT.txt"),
    ("github.com/pypa/pip", "LICENSES/pip-MIT.txt"),
    ("github.com/pypa/setuptools", "LICENSES/setuptools-MIT.txt"),
    ("github.com/pytest-dev/pytest", "LICENSES/pytest-MIT.txt"),
    ("github.com/rbenv/rbenv", "LICENSES/rbenv-MIT.txt"),
    (
        "github.com/scrapy/scrapy",
        "LICENSES/scrapy-BSD-3-Clause.txt",
    ),
    (
        "github.com/sebastianbergmann/phpunit",
        "LICENSES/phpunit-BSD-3-Clause.txt",
    ),
    (
        "github.com/sqlalchemy/sqlalchemy",
        "LICENSES/sqlalchemy-MIT.txt",
    ),
    ("github.com/symfony/symfony", "LICENSES/symfony-MIT.txt"),
    ("github.com/tj/git-extras", "LICENSES/git-extras-MIT.txt"),
    (
        "github.com/trimstray/nginx-admins-handbook",
        "LICENSES/nginx-admins-handbook-MIT.txt",
    ),
    ("github.com/twigphp/Twig", "LICENSES/Twig-BSD-3-Clause.txt"),
    (
        "github.com/validatorjs/validator.js",
        "LICENSES/validator.js-MIT.txt",
    ),
    ("github.com/vuejs/core", "LICENSES/vue-core-MIT.txt"),
    ("github.com/webpack/webpack", "LICENSES/webpack-MIT.txt"),
    ("github.com/yt-dlp/yt-dlp", "LICENSES/yt-dlp-Unlicense.txt"),
];

/// A URL's host and first two path segments, `github.com/owner/repo`.
#[cfg(test)]
fn repository(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let parts: Vec<&str> = rest.split('/').take(3).collect();
    (parts.len() == 3).then(|| parts.join("/"))
}

#[test]
fn every_fixture_row_quoting_a_repository_has_its_licence_text() {
    let root = crate::repo();
    let manifest: BTreeMap<String, &str> = MANIFEST
        .iter()
        .filter_map(|s| Some((repository(&s.url)?, s.licence_file.as_deref()?)))
        .collect();
    let mut dirs = vec![root.join("tests/fixtures")];
    let (mut missing, mut used) = (BTreeSet::new(), BTreeSet::new());
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("fixture dir") {
            let path = entry.expect("fixture entry").path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "jsonl") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a fixture is UTF-8");
            for line in text.lines() {
                let row: serde_json::Value = serde_json::from_str(line).expect("a row is JSON");
                let Some(repo) = row["source"].as_str().and_then(repository) else {
                    continue;
                };
                let licence = row["licence"].as_str().unwrap_or_default();
                let file = FIXTURE_LICENCES
                    .iter()
                    .find(|(r, _)| *r == repo)
                    .map(|&(_, file)| file)
                    .or_else(|| manifest.get(&repo).copied())
                    .or_else(|| (licence == "Apache-2.0").then_some("LICENSE"));
                let fits = file.is_some_and(|file| holds_licence(&root, file, licence));
                if fits {
                    used.insert(repo);
                } else {
                    missing.insert(format!("{repo} ({licence}) in {}", path.display()));
                }
            }
        }
    }
    assert!(missing.is_empty(), "no licence text for {missing:#?}");
    let unused: Vec<&str> = FIXTURE_LICENCES
        .iter()
        .map(|&(repo, _)| repo)
        .filter(|repo| !used.contains(*repo))
        .collect();
    assert!(unused.is_empty(), "no fixture row quotes {unused:?}");
}

/// Elastic License 2.0 lets no row of Elastic's integration tests into this
/// tree, so no fixture, bench, example or corpus source may be labelled as one.
#[test]
fn no_fixture_or_bench_row_is_labelled_as_elastics() {
    let root = crate::repo();
    let labels = ["elastic-compat", "elastic/"];
    // The corpus is other people's files as they wrote them.
    let corpus = root.join("crates/grippo-bench/benches/instr/fixtures");
    let mut dirs: Vec<PathBuf> = [
        "tests/fixtures",
        "crates/grippo/benches",
        "crates/grippo/examples",
        "crates/grippo-bench/benches",
    ]
    .iter()
    .map(|dir| root.join(dir))
    .collect();
    let mut found = Vec::new();
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("a source dir") {
            let path = entry.expect("a dir entry").path();
            if path.is_dir() {
                if path != corpus {
                    dirs.push(path);
                }
                continue;
            }
            let bytes = std::fs::read(&path).expect("a source file");
            let text = String::from_utf8_lossy(&bytes);
            if labels.iter().any(|label| text.contains(label)) {
                found.push(path);
            }
        }
    }
    assert!(found.is_empty(), "labelled as Elastic's: {found:#?}");
    let sources: Vec<&str> = MANIFEST
        .iter()
        .filter(|s| s.url.contains("elastic/integrations"))
        .map(|s| s.id.as_str())
        .collect();
    assert!(sources.is_empty(), "Elastic License 2.0: {sources:?}");
}

#[test]
fn committed_data_stays_under_its_caps_and_matches_the_manifest() {
    let mut total = 0;
    let mut named = BTreeSet::new();
    for s in MANIFEST.iter().filter(|s| s.mode == Mode::Committed) {
        let mut size = 0;
        for f in &s.files {
            let path = root().join(&s.id).join(f.stored());
            size += std::fs::metadata(&path)
                .unwrap_or_else(|e| panic!("{path:?}: {e}"))
                .len();
            named.insert(path);
        }
        assert!(size <= SOURCE_CAP, "{} holds {size} bytes", s.id);
        total += size;
    }
    assert!(total <= TOTAL_CAP, "the corpus holds {total} bytes");
    let mut stray = Vec::new();
    let mut walk = vec![root()];
    while let Some(dir) = walk.pop() {
        for entry in std::fs::read_dir(&dir).expect("corpus dir") {
            let path = entry.expect("corpus entry").path();
            if path.is_dir() {
                walk.push(path);
            } else if path != root().join("manifest.toml") && !named.contains(&path) {
                stray.push(path);
            }
        }
    }
    assert!(
        stray.is_empty(),
        "files the manifest doesn't name: {stray:#?}"
    );
}

#[test]
fn a_cost_that_grows_faster_than_its_input_is_a_problem() {
    fn linear(bytes: &[u8]) {
        for byte in bytes {
            std::hint::black_box(byte);
        }
    }
    fn rereads(bytes: &[u8]) {
        for at in 0..bytes.len() {
            linear(&bytes[at..]);
        }
    }
    let problems = |run: &mut dyn FnMut(&[u8])| {
        let mut tally = Tally::default();
        tally.scales("sum", b"a line of text", Join::SPACE, run);
        tally.problems.len()
    };
    assert_eq!(problems(&mut linear), 0);
    let mut longest = 0;
    let mut panics_after_a_long_input = |bytes: &[u8]| {
        assert!(bytes.len() >= longest, "{} after {longest}", bytes.len());
        longest = bytes.len();
    };
    assert_eq!(problems(&mut panics_after_a_long_input), 1);
    match user_instructions(|| ()) {
        Ok(_) => assert_eq!(problems(&mut rereads), 1),
        Err(why) => not_counted("a cost that grows", &why),
    }
}

#[test]
fn every_record_loop_reads_a_committed_source() {
    let mut tags: BTreeSet<&str> = BTreeSet::new();
    for s in MANIFEST.iter().filter(|s| s.mode == Mode::Committed) {
        for f in &s.files {
            tags.extend(f.tags.iter().map(String::as_str));
        }
    }
    let root = crate::repo();
    let mut dirs = vec![root.join("crates"), root.join("grippo-py")];
    let mut code = String::new();
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                // A name that starts with a `.` is a tool's own, such as a virtualenv.
                let name = path.file_name().unwrap().to_string_lossy();
                if !name.starts_with('.') && name != "fixtures" && name != "target" {
                    dirs.push(path);
                }
            } else if path.extension().is_some_and(|x| x == "rs" || x == "py") {
                code.push_str(&std::fs::read_to_string(&path).unwrap());
            }
        }
    }
    // These say what a file holds beside the tags that are read.
    let described = [
        "evtx-text",
        "evtx-xml",
        "meraki",
        "query-strings",
        "windows-time",
    ];
    for tag in tags {
        assert!(for_each_record(tag, |_| {}) > 0, "{tag} has no records");
        // Any other tag nothing names is a misspelling, or a file no test reads.
        let named = code.contains(&format!("\"{tag}\"")) || described.contains(&tag);
        assert!(named, "no code names the tag {tag}");
    }
}
