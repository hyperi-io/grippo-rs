// Project:   grippo
// File:      crates/grippo-bench-harness/src/lib.rs
// Purpose:   What every instruction bench shares: arms, the counted loop and the teardown checks
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A case's setup reads its fixture and builds its plans outside the counted
//! region, and returns an iteration the bench calls N times. Gungraun counts
//! only the bench call, and [`run`] hands the case back inside [`Done`], so
//! neither building nor freeing the setup reaches the count. [`teardown`] runs
//! after counting stops: it checks the completion count, the result digest and
//! the thread set, then prints one `BENCH_ROW ` JSON line.

#![allow(
    clippy::panic,
    clippy::expect_used,
    reason = "a failed bench check must stop the run"
)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::hint::black_box;
use std::path::{Path, PathBuf};

use gungraun::LibraryBenchmarkConfig;
use serde_json::{Value, json};
use xxhash_rust::xxh3::xxh3_64_with_seed;

pub use gungraun;

/// glibc's malloc cache raised to 4,096 entries, as every published A/B ran with it.
pub const TCACHE: &str = "glibc.malloc.tcache_count=4096";

/// Where [`corpus_root`] reads, passed through Gungraun's cleared environment.
pub const CORPUS_VAR: &str = "BENCH_CORPUS";

const ALLOCATOR_VAR: &str = "BENCH_ALLOCATOR";
const CLASS_VAR: &str = "BENCH_BUILD_CLASS";
const INVENTORY: &str = "instr-inventory";

/// One record or prepare iteration: the work, and a sum of what it made.
pub type Iteration = Box<dyn FnMut(usize) -> u64>;

/// One batch iteration: a sum of what it made, and how many records it completed.
pub type BatchIteration = Box<dyn FnMut(usize) -> (u64, u64)>;

/// What one completion is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// One record through the work.
    Record,
    /// A batch of B records, drained to its completion boundary inside the iteration.
    Batch,
    /// One compile, load or build an iteration.
    Prepare,
}

/// The allocator the bench binary links, which decides whether glibc's tunable applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Allocator {
    /// glibc malloc: the process takes [`TCACHE`] and asserts it.
    Glibc,
    /// Any other, named for the row.
    Named(&'static str),
}

impl Allocator {
    const fn label(self) -> &'static str {
        match self {
            Self::Glibc => "glibc",
            Self::Named(name) => name,
        }
    }
}

#[derive(Clone)]
struct Meta {
    name: String,
    n: usize,
    unit: Unit,
    b: usize,
    path: String,
    expect: Option<u64>,
    threads: Vec<String>,
    required: bool,
    control: bool,
}

enum Body {
    Record(Iteration),
    Batch(BatchIteration),
}

/// An arm's declaration, and its setup, which reads the fixture and builds the plans.
pub struct Arm {
    meta: Meta,
    setup: Box<dyn Fn() -> Body>,
}

impl Arm {
    /// A record arm of `n` iterations, whose setup runs only for the arm a bench id names.
    pub fn new(name: impl Into<String>, n: usize, setup: impl Fn() -> Iteration + 'static) -> Self {
        Self::build(name, n, 1, Unit::Record, move || Body::Record(setup()))
    }

    /// A batch arm of `n` iterations, each completing `b` records.
    pub fn batch(
        name: impl Into<String>,
        n: usize,
        b: usize,
        setup: impl Fn() -> BatchIteration + 'static,
    ) -> Self {
        Self::build(name, n, b, Unit::Batch, move || Body::Batch(setup()))
    }

    fn build(
        name: impl Into<String>,
        n: usize,
        b: usize,
        unit: Unit,
        setup: impl Fn() -> Body + 'static,
    ) -> Self {
        let meta = Meta {
            name: name.into(),
            n,
            unit,
            b,
            path: String::new(),
            expect: None,
            threads: Vec::new(),
            required: true,
            control: false,
        };
        Self {
            meta,
            setup: Box::new(setup),
        }
    }

    /// Mark a record arm as a prepare arm: each iteration is one compile, load or build.
    #[must_use]
    pub const fn prepare(mut self) -> Self {
        self.meta.unit = Unit::Prepare;
        self
    }

    /// The tier or branch the arm runs, so a path change shows as a change.
    #[must_use]
    pub fn path(mut self, label: impl Into<String>) -> Self {
        self.meta.path = label.into();
        self
    }

    /// The fixture's expected result digest, from an independent source and never the bench's own run.
    #[must_use]
    pub const fn expect(mut self, digest: u64) -> Self {
        self.meta.expect = Some(digest);
        self
    }

    /// The names of the threads setup starts, which teardown finds running and no others.
    #[must_use]
    pub fn threads(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.meta.threads = names.into_iter().map(Into::into).collect();
        self.meta.threads.sort_unstable();
        self
    }

    /// The workload's control: an arm the change under test doesn't touch, read as a drift check.
    #[must_use]
    pub const fn control(mut self) -> Self {
        self.meta.control = true;
        self
    }

    /// An arm a candidate may drop, where the baseline's inventory would otherwise require it.
    #[must_use]
    pub const fn optional(mut self) -> Self {
        self.meta.required = false;
        self
    }
}

/// An arm after setup, passed to the counted call.
pub struct Case {
    meta: Meta,
    workload: String,
    body: Body,
    allocator: String,
    class: String,
    fingerprint: u64,
    tasks: BTreeMap<u32, String>,
}

/// What the counted call returns: Gungraun drops it after counting stops, in [`teardown`].
pub struct Done {
    case: Case,
    sum: u64,
    completed: u64,
}

thread_local! {
    static FINGERPRINT: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Fold one selected record into this setup's fingerprint, so the row names what the arm read, in order.
///
/// A setup that selects nothing fails [`case`], because a row with no fingerprint can't show that two
/// sides read the same inputs.
pub fn select(record: &[u8]) {
    FINGERPRINT.set(Some(xxh3_64_with_seed(
        record,
        FINGERPRINT.get().unwrap_or(0),
    )));
}

/// [`select`] each of `records`, in order.
pub fn select_all<T: AsRef<[u8]>>(records: impl IntoIterator<Item = T>) {
    for record in records {
        select(record.as_ref());
    }
}

/// The config every group's `main!` takes.
///
/// It runs in the parent process only, so it also writes `instr-inventory-<executable>.jsonl`, one
/// `BENCH_ROW ` line an arm of `workloads` (a label such as `W1`, and its arms), into the run's output
/// directory. That is Gungraun's home, which a saved executable run outside cargo must be given with
/// `--home`. Each bench executable has its own file, written whole by a rename, so executables
/// sharing a home never read or clobber each other's inventory.
///
/// # Panics
///
/// When a workload doesn't have exactly one control arm, two of its arms share a row id, no home or
/// executable name can be found, or the output directory or the inventory can't be written, so no
/// run starts without a complete inventory.
#[must_use]
pub fn config(allocator: Allocator, workloads: &[(&str, Vec<Arm>)]) -> LibraryBenchmarkConfig {
    if let Err(why) = declared(workloads) {
        panic!("{why}");
    }
    let class = std::env::var(CLASS_VAR).unwrap_or_else(|_| "bench".into());
    let mut config = LibraryBenchmarkConfig::default();
    config.env(ALLOCATOR_VAR, allocator.label());
    config.env(CLASS_VAR, &class);
    if allocator == Allocator::Glibc {
        config.env("GLIBC_TUNABLES", TCACHE);
    }
    config.pass_through_env(CORPUS_VAR);
    let args: Vec<String> = std::env::args().collect();
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("the bench executable: {e}"));
    let stem = exe
        .file_stem()
        .expect("an executable name")
        .to_string_lossy();
    let dir = home(&args);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let path = dir.join(format!("{INVENTORY}-{stem}.jsonl"));
    let part = path.with_extension("jsonl.part");
    std::fs::write(&part, inventory(&class, workloads))
        .and_then(|()| std::fs::rename(&part, &path))
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    config
}

/// Each workload carries one control arm, the drift check every comparison is read against, and no
/// two arms with the same row id.
fn declared(workloads: &[(&str, Vec<Arm>)]) -> Result<(), String> {
    for (label, arms) in workloads {
        let n = arms.iter().filter(|arm| arm.meta.control).count();
        if n != 1 {
            return Err(format!("workload {label} has {n} control arms, needs one"));
        }
        let mut ids = BTreeMap::new();
        for arm in arms {
            if let Some(other) = ids.insert(row_id(label, &arm.meta.name), &arm.meta.name) {
                return Err(format!(
                    "workload {label}: arms {other} and {} share a row id",
                    arm.meta.name
                ));
            }
        }
    }
    Ok(())
}

/// The id a row of `arm` in `workload` is keyed by.
fn row_id(workload: &str, arm: &str) -> String {
    format!("{workload}/{}", arm.replace('-', "_"))
}

/// One `BENCH_ROW ` line in hyperi-ci's shape, `record` naming its kind and `extra` its own fields.
fn line(m: &Meta, workload: &str, class: &str, record: &str, extra: Value) -> String {
    let id = row_id(workload, &m.name);
    let unit = format!("{:?}", m.unit).to_lowercase();
    let mut row = json!({
        "record": record, "id": id, "kind": "w", "tool": "gungraun", "build_class": class,
        "n": m.n, "b": m.b, "unit": unit, "path_label": m.path, "arm": m.name, "workload": workload,
    });
    if let (Some(row), Value::Object(extra)) = (row.as_object_mut(), extra) {
        row.extend(extra);
    }
    format!("BENCH_ROW {row}")
}

fn inventory(class: &str, workloads: &[(&str, Vec<Arm>)]) -> String {
    let arms = workloads
        .iter()
        .flat_map(|(label, arms)| arms.iter().map(move |arm| (label, &arm.meta)));
    arms.map(|(label, m)| {
        let extra = json!({"required": m.required, "control": m.control, "threads": m.threads});
        line(m, label, class, "inventory", extra) + "\n"
    })
    .collect()
}

/// Gungraun's home, found as the runner finds it: `--home`, `GUNGRAUN_HOME`, then `CARGO_TARGET_DIR`,
/// then the target directory cargo names for a bench through `CARGO_TARGET_TMPDIR`.
fn home(args: &[String]) -> PathBuf {
    let flag = args.iter().enumerate().find_map(|(i, arg)| {
        let next = || {
            args.get(i + 1)
                .filter(|_| arg == "--home")
                .map(String::as_str)
        };
        arg.strip_prefix("--home=").or_else(next)
    });
    let var = |name| std::env::var_os(name).map(PathBuf::from);
    flag.map(PathBuf::from)
        .or_else(|| var("GUNGRAUN_HOME"))
        .or_else(|| var("CARGO_TARGET_DIR").map(|dir| dir.join("gungraun")))
        .or_else(|| var("CARGO_TARGET_TMPDIR").map(|dir| dir.with_file_name("gungraun")))
        .expect("no --home, GUNGRAUN_HOME or cargo bench environment: pass --home <dir> to a saved executable")
}

/// The `corpus` directory beside the executable, where a saved executable carries its fixtures.
#[must_use]
pub fn bundle() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join("corpus")).filter(|dir| dir.is_dir())
}

/// Where the fixtures are: `BENCH_CORPUS`, else the [`bundle`].
///
/// Never `CARGO_MANIFEST_DIR` and never the working directory, because a saved executable runs away
/// from its checkout and may start in a directory that holds some other corpus.
///
/// # Panics
///
/// When neither is set, so no run counts on inputs it wasn't given.
#[must_use]
pub fn corpus_root() -> PathBuf {
    let var = std::env::var_os(CORPUS_VAR).map(PathBuf::from);
    root_from(var, bundle()).unwrap_or_else(|why| panic!("{why}"))
}

fn root_from(var: Option<PathBuf>, bundle: Option<PathBuf>) -> Result<PathBuf, String> {
    var.or(bundle).ok_or_else(|| {
        format!(
            "no corpus: set {CORPUS_VAR} to a corpus directory, or put a `corpus` directory beside the executable"
        )
    })
}

/// The bytes of the fixture `rel` under [`corpus_root`].
///
/// # Panics
///
/// When the fixture is missing, so the run fails and never counts on less data.
#[must_use]
pub fn fixture(rel: impl AsRef<Path>) -> Vec<u8> {
    read_fixture(&corpus_root(), rel.as_ref())
}

fn read_fixture(root: &Path, rel: &Path) -> Vec<u8> {
    let path = root.join(rel);
    std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {}: {e}", path.display()))
}

fn tasks() -> BTreeMap<u32, String> {
    let dir = std::fs::read_dir("/proc/self/task").expect("/proc/self/task");
    dir.map(|entry| {
        let entry = entry.expect("a /proc/self/task entry");
        let tid = entry
            .file_name()
            .to_string_lossy()
            .parse()
            .expect("a thread id");
        let name = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        (tid, name.trim().to_owned())
    })
    .collect()
}

/// Build the arm `name` of workload `workload`'s `arms`, the setup a bench id names.
///
/// # Panics
///
/// When `arms` has no arm `name`, its setup [`select`]s no record, the run's config didn't set the
/// allocator, or under glibc malloc the run's `GLIBC_TUNABLES` lacks [`TCACHE`], so no count is
/// taken without them.
#[must_use]
#[track_caller]
pub fn case(workload: &str, arms: &[Arm], name: &str) -> Case {
    let var = |name| std::env::var(name).unwrap_or_default();
    let (allocator, class) = (var(ALLOCATOR_VAR), var(CLASS_VAR));
    build_case(
        workload,
        arms,
        name,
        [&allocator, &class, &var("GLIBC_TUNABLES")],
    )
}

#[track_caller]
fn build_case(workload: &str, arms: &[Arm], name: &str, env: [&str; 3]) -> Case {
    let [allocator, class, tunables] = env;
    assert!(
        !allocator.is_empty(),
        "{ALLOCATOR_VAR} unset: main! must take config()"
    );
    assert!(
        allocator != "glibc" || tunables.contains(TCACHE),
        "GLIBC_TUNABLES lacks {TCACHE}: {tunables:?}"
    );
    let Some(arm) = arms.iter().find(|arm| arm.meta.name == name) else {
        panic!("no arm {name}");
    };
    FINGERPRINT.set(None);
    let body = (arm.setup)();
    let Some(fingerprint) = FINGERPRINT.get() else {
        panic!("{name}: setup selected no record, so the row has no fingerprint");
    };
    Case {
        meta: arm.meta.clone(),
        workload: workload.to_owned(),
        body,
        allocator: allocator.to_owned(),
        class: class.to_owned(),
        fingerprint,
        tasks: tasks(),
    }
}

/// Run the case's iteration `n` times and return the sum, so nothing is optimised away.
///
/// The case comes back inside [`Done`]: Gungraun drops a bench's result after the count
/// stops, so the setup data the iteration holds is freed outside the count.
#[must_use]
pub fn run(mut case: Case) -> Done {
    let n = case.meta.n;
    let (sum, completed) = match &mut case.body {
        Body::Record(one) => {
            let mut sum = 0_u64;
            for i in 0..n {
                sum = sum.wrapping_add(black_box(one(black_box(i))));
            }
            (sum, n as u64)
        }
        Body::Batch(one) => {
            let (mut sum, mut completed) = (0_u64, 0_u64);
            for i in 0..n {
                let (result, done) = black_box(one(black_box(i)));
                sum = sum.wrapping_add(result);
                completed += done;
            }
            (sum, completed)
        }
    };
    Done {
        case,
        sum,
        completed,
    }
}

fn verify(done: &Done, now: &BTreeMap<u32, String>) -> Result<String, String> {
    let Done {
        case,
        sum,
        completed,
    } = done;
    let m = &case.meta;
    let want = (m.n * m.b) as u64;
    if *completed != want {
        return Err(format!(
            "{}: completed {completed}, expected N x B = {want}",
            m.name
        ));
    }
    if let Some(expect) = m.expect.filter(|expect| expect != sum) {
        return Err(format!(
            "{}: digest {sum}, fixture expects {expect}",
            m.name
        ));
    }
    let main = std::process::id();
    let mut threads: Vec<&str> = now
        .iter()
        .filter(|(t, _)| **t != main)
        .map(|(_, n)| n.as_str())
        .collect();
    threads.sort_unstable();
    if !now.keys().eq(case.tasks.keys()) || threads != m.threads {
        let (then, declared) = (&case.tasks, &m.threads);
        return Err(format!(
            "{}: threads {now:?} at teardown, {then:?} at setup, {declared:?} declared",
            m.name
        ));
    }
    let extra = json!({
        "fingerprint": case.fingerprint, "count": completed, "digest": sum,
        "digest_checked": m.expect.is_some(), "allocator": case.allocator, "threads": threads,
    });
    Ok(line(m, &case.workload, &case.class, "observed", extra))
}

/// A bench's `teardown`, run after counting stops.
///
/// It checks the completion count against N x B, the digest against the fixture's, and the thread set
/// against setup's and the arm's declared names, then prints the arm's observed `BENCH_ROW ` line.
///
/// # Panics
///
/// When a check fails, which fails the run.
#[allow(
    clippy::needless_pass_by_value,
    reason = "Gungraun passes the bench's result by value"
)]
pub fn teardown(done: Done) {
    match verify(&done, &tasks()) {
        Ok(row) => println!("{row}"),
        Err(why) => panic!("{why}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arms() -> Vec<Arm> {
        vec![
            Arm::new("tens", 4, || {
                select(b"tens");
                Box::new(|i| 10 * i as u64)
            })
            .expect(60),
            Arm::new("wrong", 4, || {
                select(b"wrong");
                Box::new(|_| 1)
            })
            .expect(5),
            Arm::batch("pairs", 3, 2, || {
                select(b"pairs");
                Box::new(|_| (1, 2))
            })
            .path("tier-2")
            .control(),
            Arm::new("short", 3, || {
                select(b"short");
                Box::new(|_| 1)
            })
            .prepare()
            .optional(),
            Arm::new("pooled", 1, || {
                select(b"pooled");
                Box::new(|_| 1)
            })
            .threads(["w-b", "w-a"]),
            Arm::new("blind", 1, || Box::new(|_| 1)),
        ]
    }

    /// A case whose setup saw the main thread and `pool`, since the test harness starts and ends threads.
    fn built(name: &str, pool: &[&str]) -> Case {
        let mut case = build_case("W1", &arms(), name, ["glibc", "bench", TCACHE]);
        case.tasks = BTreeMap::from([(std::process::id(), "main".to_owned())]);
        for (tid, name) in (1..).zip(pool) {
            case.tasks.insert(tid, (*name).to_owned());
        }
        case
    }

    fn observed(name: &str, pool: &[&str]) -> Result<Value, String> {
        let done = run(built(name, pool));
        let row = verify(&done, &done.case.tasks)?;
        Ok(
            serde_json::from_str(row.strip_prefix("BENCH_ROW ").expect("the prefix"))
                .expect("JSON"),
        )
    }

    #[test]
    fn checks_the_count_the_digest_and_the_threads() {
        let row = observed("tens", &[]).expect("a clean arm");
        let fields = [
            "record",
            "id",
            "kind",
            "tool",
            "build_class",
            "count",
            "digest",
            "threads",
        ];
        let want = [
            json!("observed"),
            json!("W1/tens"),
            json!("w"),
            json!("gungraun"),
            json!("bench"),
        ];
        assert!(fields.iter().zip(want).all(|(f, w)| row[*f] == w));
        assert_eq!(
            (&row["count"], &row["digest"], &row["threads"]),
            (&json!(4), &json!(60), &json!([]))
        );
        assert_eq!(
            observed("pairs", &[]).expect("a clean batch")["count"],
            json!(6)
        );
        assert_eq!(
            observed("pooled", &["w-a", "w-b"]).expect("the declared pool")["threads"],
            json!(["w-a", "w-b"])
        );
        for (name, pool, why) in [
            ("wrong", &[][..], "digest 4, fixture expects 5"),
            ("pooled", &["w-a"][..], "declared"),
            ("tens", &["extra"][..], "declared"),
        ] {
            assert!(
                observed(name, pool).is_err_and(|e| e.contains(why)),
                "{name}"
            );
        }
        let done = run(built("tens", &[]));
        let now = BTreeMap::from([
            (std::process::id(), "main".to_owned()),
            (1, "late".to_owned()),
        ]);
        assert!(verify(&done, &now).is_err_and(|e| e.contains("at teardown")));
        let mut done = run(built("short", &[]));
        done.completed -= 1;
        assert!(verify(&done, &done.case.tasks).is_err_and(|e| e.contains("expected N x B = 3")));
    }

    #[test]
    fn a_missing_arm_or_tunable_stops_the_run() {
        for (name, env) in [
            ("nope", ["glibc", "bench", TCACHE]),
            ("tens", ["glibc", "bench", ""]),
            ("tens", ["", "bench", TCACHE]),
        ] {
            let stopped = std::panic::catch_unwind(|| build_case("W1", &arms(), name, env));
            assert!(stopped.is_err(), "{name} {env:?}");
        }
        let _ = build_case("W1", &arms(), "tens", ["jemalloc", "bench", ""]);
    }

    #[test]
    fn the_inventory_has_a_line_an_arm_with_its_declaration() {
        let text = inventory("bench", &[("W1", arms())]);
        let rows: Vec<Value> = text
            .lines()
            .map(|l| {
                serde_json::from_str(l.strip_prefix("BENCH_ROW ").expect("the prefix"))
                    .expect("JSON")
            })
            .collect();
        assert_eq!(rows.len(), 6);
        let get = |row: usize, key: &str| rows[row][key].clone();
        assert_eq!(get(0, "record"), json!("inventory"));
        assert_eq!(
            (
                get(2, "b"),
                get(2, "unit"),
                get(2, "path_label"),
                get(2, "control")
            ),
            (json!(2), json!("batch"), json!("tier-2"), json!(true))
        );
        assert_eq!(
            (get(3, "unit"), get(3, "required")),
            (json!("prepare"), json!(false))
        );
        assert_eq!(
            (get(4, "id"), get(4, "threads")),
            (json!("W1/pooled"), json!(["w-a", "w-b"]))
        );
    }

    #[test]
    fn a_workload_needs_one_control_and_distinct_row_ids() {
        let arm = |name: &'static str| Arm::new(name, 1, || Box::new(|_| 0));
        assert!(declared(&[("W1", arms())]).is_ok());
        for (have, why) in [
            (vec![arm("plain")], "needs one"),
            (vec![arm("a").control(), arm("b").control()], "needs one"),
            (
                vec![arm("foo-bar").control(), arm("foo_bar")],
                "share a row id",
            ),
        ] {
            let got = declared(&[("W2", have)]).expect_err("an undeclarable workload");
            assert!(got.contains("W2") && got.contains(why), "{got}");
        }
    }

    #[test]
    fn the_fingerprint_follows_the_records_in_order() {
        let fingerprint = |records: &[&[u8]]| {
            FINGERPRINT.set(None);
            select_all(records);
            FINGERPRINT.get()
        };
        let (ab, ba) = (fingerprint(&[b"a", b"b"]), fingerprint(&[b"b", b"a"]));
        assert!(ab.is_some() && ab != ba && ab == fingerprint(&[b"a", b"b"]));
        assert!(fingerprint(&[]).is_none());
    }

    #[test]
    fn every_row_has_a_fingerprint_and_a_blind_setup_stops_the_run() {
        let tens = observed("tens", &[]).expect("a clean arm");
        let pairs = observed("pairs", &[]).expect("a clean batch");
        assert!(tens["fingerprint"].is_u64() && tens["fingerprint"] != pairs["fingerprint"]);
        let stopped = std::panic::catch_unwind(|| {
            build_case("W1", &arms(), "blind", ["glibc", "bench", TCACHE])
        });
        assert!(stopped.is_err());
    }

    #[test]
    fn home_reads_the_flag_in_either_form() {
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(home(&args(&["x", "--home", "/h"])), PathBuf::from("/h"));
        assert_eq!(home(&args(&["x", "--home=/h"])), PathBuf::from("/h"));
    }

    #[test]
    fn a_missing_fixture_stops_the_run() {
        let stopped = std::panic::catch_unwind(|| read_fixture(Path::new("/"), "no/such".as_ref()));
        assert!(stopped.is_err());
    }

    #[test]
    fn the_corpus_is_the_variable_then_the_bundle_and_never_the_working_directory() {
        let (var, bundle) = (Some(PathBuf::from("/v")), Some(PathBuf::from("/b")));
        assert_eq!(root_from(var.clone(), bundle.clone()), Ok("/v".into()));
        assert_eq!(root_from(None, bundle), Ok("/b".into()));
        assert_eq!(root_from(var, None), Ok("/v".into()));
        let why = root_from(None, None).expect_err("no corpus");
        assert!(
            why.contains(CORPUS_VAR) && why.contains("beside the executable"),
            "{why}"
        );
    }
}
