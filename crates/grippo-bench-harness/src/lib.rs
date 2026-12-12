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
//! neither building nor freeing the setup reaches the count. Setup ends with one untimed warm
//! iteration, read by an instruction counter on every thread, and the arm's reset. [`teardown`] runs
//! after counting stops: it checks the completion count, the run sum against the committed
//! one-iteration digest times N, the thread identities and the CPU slots, then appends one
//! `BENCH_ROW ` JSON line to `BENCH_ROWS_FILE` when the run sets one. Stdout carries no row. The row
//! has the `/proc/stat` ticks of each pinned CPU and its SMT sibling between setup and teardown,
//! the counted run's noise, and the host it ran on.

#![allow(
    clippy::panic,
    clippy::expect_used,
    reason = "a failed bench check must stop the run"
)]

mod pin;
mod sink;
mod sys;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::hint::black_box;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};

use gungraun::LibraryBenchmarkConfig;
use serde_json::{Value, json};
use xxhash_rust::xxh3::xxh3_64_with_seed;

pub use gungraun;
pub use pin::{Slot, loop_thread, worker_started};
pub use sink::Sink;

/// glibc's malloc cache raised to 4,096 entries, as every published A/B ran with it.
pub const TCACHE: &str = "glibc.malloc.tcache_count=4096";

/// Where [`corpus_root`] reads, passed through Gungraun's cleared environment.
pub const CORPUS_VAR: &str = "BENCH_FIXTURES";

/// The file a run collects each arm's observed row in, because Gungraun captures a perf run's stdout.
const ROWS_VAR: &str = "BENCH_ROWS_FILE";

/// Says once a process that a plain `cargo bench` (no rows file, or an empty one) records no rows.
static ROWS_UNSET: Once = Once::new();

const ALLOCATOR_VAR: &str = "BENCH_ALLOCATOR";
const CLASS_VAR: &str = "BENCH_BUILD_CLASS";

/// The cap on the slices setup builds, in bytes, which `config()` resolves for the counted process.
const CAP_VAR: &str = "BENCH_SLICE_CAP";

/// Where the cap came from: `grant`, `cgroup` or `meminfo`.
const CAP_SOURCE_VAR: &str = "BENCH_SLICE_CAP_SOURCE";

/// The grant `hyperi-ai remote` exports to an admitted job, in MiB.
const GRANT_VAR: &str = "HYPERI_BUDGET_MEM_MB";

/// The iteration count a diagnosis run gives every arm, read by [`config`].
const N_VAR: &str = "BENCH_N";

/// `BENCH_N` as a count: none when it is unset or empty, an error when it isn't a positive integer.
fn n_override(raw: Option<&str>) -> Result<Option<usize>, String> {
    let Some(text) = raw.filter(|text| !text.is_empty()) else {
        return Ok(None);
    };
    text.parse::<usize>()
        .ok()
        .filter(|n| *n > 0)
        .map(Some)
        .ok_or_else(|| format!("{N_VAR}={text}: not a positive integer"))
}

/// `BENCH_N` as the process sees it, where bytes that aren't UTF-8 are as bad a value as any.
fn n_from_env() -> Result<Option<usize>, String> {
    n_of(std::env::var(N_VAR))
}

fn n_of(var: Result<String, std::env::VarError>) -> Result<Option<usize>, String> {
    match var {
        Ok(text) => n_override(Some(&text)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(raw)) => {
            Err(format!("{N_VAR}={}: not a positive integer", raw.display()))
        }
    }
}

/// One record or prepare iteration: the work, and a sum of what it made. Every iteration returns the
/// arm's committed digest, so the sum of N is that digest times N.
pub type Iteration = Box<dyn FnMut(usize) -> u64>;

/// One batch iteration: its digest, and how many records it completed.
pub type BatchIteration = Box<dyn FnMut(usize) -> (u64, u64)>;

/// One record iteration of a returned-path arm: its output goes into the [`Sink`], and the harness
/// takes the digest from there.
pub type SunkIteration = Box<dyn FnMut(usize, &mut Sink)>;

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
#[allow(
    clippy::struct_excessive_bools,
    reason = "each flag is one of the inventory's own declarations"
)]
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
    warming: Warming,
    interference_sensitive: bool,
    digest_pending: bool,
    diagnosis_n: bool,
}

impl Meta {
    /// Count `n` iterations for a diagnosis run, and mark every row this meta writes. A cold arm
    /// keeps its one iteration a process.
    const fn diagnosis(&mut self, n: usize) {
        if !matches!(self.warming, Warming::Cold) {
            self.n = n;
            self.diagnosis_n = true;
        }
    }
}

/// How an arm's lazy init is warmed before the counted interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Warming {
    /// One untimed iteration, then the declared reset.
    Iteration,
    /// Setup's [`warm_throwaway`], for an arm that can't reset.
    Setup,
    /// None, so the count includes the lazy init.
    Cold,
}

enum Body {
    Record(Iteration),
    Batch(BatchIteration),
    Sunk(SunkIteration),
}

/// One bench function's workload: the label its rows carry (`W1`), the name of the function that
/// runs its arms, and the arms. A label may take several functions, and the first holds its control.
pub type Workload<'a> = (&'a str, &'a str, Vec<Arm>);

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
            warming: Warming::Iteration,
            // A false "insensitive" is the worse error, so an arm is sensitive until its author says otherwise.
            interference_sensitive: true,
            digest_pending: false,
            diagnosis_n: false,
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

    /// A returned-path record arm of `n` iterations. Each iteration puts its output into the [`Sink`]
    /// it is given, and the harness takes the digest from the sink.
    pub fn sunk(
        name: impl Into<String>,
        n: usize,
        setup: impl Fn() -> SunkIteration + 'static,
    ) -> Self {
        Self::build(name, n, 1, Unit::Record, move || Body::Sunk(setup()))
    }

    /// One iteration's expected result digest, from an independent source and never the bench's own
    /// run. Every iteration returns it, so a run of N returns it N times over. A setup with none
    /// stops the run, unless the arm is [`Arm::digest_pending`].
    ///
    /// An arm that cycles through records has no one digest. It becomes a [`Arm::batch`] arm, one
    /// pass over its records an iteration, and its digest is the sum of the pass.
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

    /// The arm's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.meta.name
    }

    /// The iteration count the arm declares.
    #[must_use]
    pub const fn n(&self) -> usize {
        self.meta.n
    }

    /// An arm that has no committed digest yet: its row writes `expect` null and `digest_checked`
    /// false, and the run lists it. Without this a setup with no digest stops the run.
    #[must_use]
    pub const fn digest_pending(mut self) -> Self {
        self.meta.digest_pending = true;
        self
    }

    /// An arm that can't reset its workload, which runs no warm iteration. Its setup warms the lazy
    /// init with [`warm_throwaway`], or the arm is [`Arm::cold`].
    #[must_use]
    pub const fn non_resettable(mut self) -> Self {
        self.meta.warming = Warming::Setup;
        self
    }

    /// A non-resettable arm whose setup can't warm its lazy init, so the count includes it. It runs
    /// one iteration a process, and the inventory refuses any other `n`.
    #[must_use]
    pub const fn cold(mut self) -> Self {
        self.meta.warming = Warming::Cold;
        self
    }

    /// Whether a job on the same host can change the arm's count: it runs two threads, or sits on a
    /// timer, retry or poll path. `false` is for a single-thread arm with none of those.
    #[must_use]
    pub const fn interference_sensitive(mut self, sensitive: bool) -> Self {
        self.meta.interference_sensitive = sensitive;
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
    tasks: Tasks,
    /// The `/proc/stat` ticks of each masked CPU at the end of setup, none for a run that isn't pinned.
    noise: Vec<Ticks>,
    /// One iteration's committed digest, none on a pending arm.
    expect: Option<u64>,
    /// The driver's record of the CPU it ran on.
    slot: Option<Arc<Slot>>,
    sink: Sink,
    /// The digest of the declared workload state, or of the selected inputs where none is declared.
    state: Box<dyn Fn() -> u64>,
    reset: Option<Box<dyn FnMut()>>,
    /// The state's digest as the counted interval starts.
    state_start: u64,
    warm: Warm,
    cap: Cap,
}

/// What setup's warm read found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Warm {
    /// The warm iteration's instructions, none where no counter was read or the arm is cold.
    count: Option<u64>,
}

/// The bound on the slices setup builds: a quarter of the run's memory, and where that came from.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Cap {
    bytes: u64,
    source: String,
}

/// A thread: its name, and the start time that tells it from a later thread that reuses its id.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Task {
    name: String,
    start: u64,
}

/// The process's threads by thread id.
type Tasks = BTreeMap<u32, Task>;

/// The CPU a pinned run counts on, its SMT sibling, and their `/proc/stat` ticks at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ticks {
    cpu: usize,
    sibling: Option<usize>,
    /// The CPU's busy and idle ticks, guest time left out because user time holds it.
    total: u64,
    /// The sibling's ticks outside idle and iowait, 0 without a sibling.
    sibling_busy: u64,
}

/// A kernel CPU list such as `3`, `3,11` or `3-4`, as `Cpus_allowed_list` and
/// `thread_siblings_list` write it.
fn cpu_list(text: &str) -> Option<Vec<usize>> {
    let mut cpus = Vec::new();
    for item in text.trim().split(',') {
        let (from, to) = item.split_once('-').unwrap_or((item, item));
        let (from, to): (usize, usize) = (from.parse().ok()?, to.parse().ok()?);
        cpus.extend(from..=to);
    }
    Some(cpus).filter(|cpus| !cpus.is_empty())
}

fn read_cpu_list(path: &Path) -> Option<Vec<usize>> {
    cpu_list(&std::fs::read_to_string(path).ok()?)
}

/// `cpu`'s SMT sibling, `None` without SMT.
fn sibling_of(cpu: usize) -> Option<usize> {
    let path = format!("/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list");
    read_cpu_list(Path::new(&path))?
        .into_iter()
        .find(|&other| other != cpu)
}

/// `cpu`'s total and busy ticks in a `/proc/stat` text: user, nice, system, idle, iowait, irq,
/// softirq and steal, busy being all but idle and iowait.
fn stat_ticks(stat: &str, cpu: usize) -> Option<(u64, u64)> {
    let name = format!("cpu{cpu}");
    let line = stat
        .lines()
        .find(|line| line.split_whitespace().next() == Some(name.as_str()))?;
    let ticks: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    let [user, nice, system, idle, iowait, irq, softirq, steal] = ticks[..] else {
        return None;
    };
    let busy = user + nice + system + irq + softirq + steal;
    Some((busy + idle + iowait, busy))
}

/// The ticks of `cpu` and `sibling` now, `None` when `/proc/stat` can't be read.
fn sample(cpu: usize, sibling: Option<usize>) -> Option<Ticks> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    let (total, _) = stat_ticks(&stat, cpu)?;
    let sibling_busy = match sibling {
        Some(other) => stat_ticks(&stat, other)?.1,
        None => 0,
    };
    Some(Ticks {
        cpu,
        sibling,
        total,
        sibling_busy,
    })
}

/// The ticks of each masked CPU at the end of setup. A run that records rows must read `/proc/stat`,
/// and any other run goes ahead with no noise fields.
fn noise_start(cpus: &[usize], records_rows: bool) -> Vec<Ticks> {
    let start: Option<Vec<Ticks>> = cpus
        .iter()
        .map(|&cpu| sample(cpu, sibling_of(cpu)))
        .collect();
    start.unwrap_or_else(|| {
        assert!(
            !records_rows,
            "{ROWS_VAR} is set, so the run must read /proc/stat"
        );
        Vec::new()
    })
}

/// The ticks of the CPUs `start` sampled, now.
fn noise_end(start: &[Ticks]) -> Option<Vec<Ticks>> {
    start.iter().map(|s| sample(s.cpu, s.sibling)).collect()
}

/// The row's `cpus` field from the setup and teardown samples, one entry for each masked CPU, and
/// no field where a sample is missing, which only a run that records no rows has.
fn noise_fields(start: &[Ticks], end: &[Ticks]) -> Value {
    if start.is_empty() || start.len() != end.len() {
        return json!({});
    }
    let cpus: Vec<Value> = start
        .iter()
        .zip(end)
        .map(|(s, e)| {
            json!({
                "cpu": s.cpu,
                "sibling_cpu": s.sibling,
                "interval_ticks": e.total.saturating_sub(s.total),
                "sibling_busy_ticks": s.sibling.map(|_| e.sibling_busy.saturating_sub(s.sibling_busy)),
            })
        })
        .collect();
    json!({ "cpus": cpus })
}

/// The value of `key` in one `/proc/cpuinfo` entry.
fn cpuinfo_field<'a>(entry: &'a str, key: &str) -> Option<&'a str> {
    entry.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        (k.trim() == key).then(|| v.trim())
    })
}

/// The model of `cpu` in a `/proc/cpuinfo` text, read from that CPU's own entry because hybrid and
/// big.LITTLE cores differ: x86's `model name`, else arm64's four ID fields in a fixed order, and
/// "" when the entry or a field is missing.
fn cpu_model(cpuinfo: &str, cpu: usize) -> String {
    let wanted = cpu.to_string();
    let Some(entry) = cpuinfo
        .split("\n\n")
        .find(|entry| cpuinfo_field(entry, "processor") == Some(wanted.as_str()))
    else {
        return String::new();
    };
    if let Some(name) = cpuinfo_field(entry, "model name") {
        return name.to_owned();
    }
    let ids = ["implementer", "variant", "part", "revision"]
        .map(|id| cpuinfo_field(entry, &format!("CPU {id}")).map(|v| format!("{id} {v}")));
    ids.into_iter()
        .collect::<Option<Vec<String>>>()
        .map_or_else(String::new, |ids| ids.join(" "))
}

/// The row's `host` field from the host name, `/proc/cpuinfo`, the pinned CPU and the kernel
/// release. A part that can't be read is "", which makes the row inconclusive.
fn host_fields(
    hostname: Option<&str>,
    cpuinfo: Option<&str>,
    cpu: Option<usize>,
    kernel: Option<&str>,
) -> Value {
    let model = cpuinfo
        .zip(cpu)
        .map_or_else(String::new, |(text, cpu)| cpu_model(text, cpu));
    json!({"host": {
        "hostname": hostname.map_or("", str::trim),
        "cpu_model": model,
        "kernel": kernel.map_or("", str::trim),
    }})
}

/// This host's `host` field for a run pinned to `cpu`.
fn host(cpu: Option<usize>) -> Value {
    let read = |path| std::fs::read_to_string(path).ok();
    let hostname = read("/proc/sys/kernel/hostname");
    let cpuinfo = read("/proc/cpuinfo");
    let kernel = read("/proc/sys/kernel/osrelease");
    host_fields(
        hostname.as_deref(),
        cpuinfo.as_deref(),
        cpu,
        kernel.as_deref(),
    )
}

/// What the counted call returns: Gungraun drops it after counting stops, in [`teardown`].
pub struct Done {
    case: Case,
    sum: u64,
    completed: u64,
    /// The bits any iteration's digest differed from the committed one in, zero when all matched.
    differ: u64,
}

/// What setup declares about the workload besides its inputs.
struct Declared {
    state: Option<Box<dyn Fn() -> u64>>,
    reset: Option<Box<dyn FnMut()>>,
    slices: u64,
    /// Setup ran a throwaway warm.
    throwaway: bool,
    /// The throwaway warm's instructions, where a counter was read.
    throwaway_count: Option<u64>,
}

impl Declared {
    const fn new() -> Self {
        Self {
            state: None,
            reset: None,
            slices: 0,
            throwaway: false,
            throwaway_count: None,
        }
    }
}

thread_local! {
    static FINGERPRINT: Cell<Option<u64>> = const { Cell::new(None) };
    static DECLARED: RefCell<Declared> = const { RefCell::new(Declared::new()) };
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

/// The xxh3-64 digest of `bytes` from seed 0, for an arm's declared state.
#[must_use]
pub fn digest_of(bytes: &[u8]) -> u64 {
    xxh3_64_with_seed(bytes, 0)
}

/// [`select`] each of `records`, in order.
pub fn select_all<T: AsRef<[u8]>>(records: impl IntoIterator<Item = T>) {
    for record in records {
        select(record.as_ref());
    }
}

/// Declare the workload state the counted interval starts from, as a digest of its inputs and what
/// setup builds from them, never the code's own caches or allocator state.
///
/// The harness takes it after setup, again after the warm iteration's reset, and again at teardown.
/// An arm that declares none starts from the inputs it [`select`]ed.
pub fn declare_state(digest: impl Fn() -> u64 + 'static) {
    DECLARED.with_borrow_mut(|declared| declared.state = Some(Box::new(digest)));
}

/// Declare how the arm puts its workload back after the warm iteration, by rebuilding its input or
/// rewinding its cursor. The reset starts and ends no thread.
pub fn declare_reset(reset: impl FnMut() + 'static) {
    DECLARED.with_borrow_mut(|declared| declared.reset = Some(Box::new(reset)));
}

/// Declare the bytes of the per-iteration slices setup built, which must fit the run's cap.
pub fn declare_slices(bytes: u64) {
    DECLARED.with_borrow_mut(|declared| declared.slices = bytes);
}

/// Run `warm` under the warm instruction counters.
///
/// It warms the code and lazy statics of the arm's path on a spare value that doesn't consume its
/// workload, so the arm's own buffers still grow inside the interval. A non-resettable arm calls it
/// from setup and reports the count as its `warm_count`, and a [`Arm::cold`] arm doesn't call it.
///
/// # Panics
///
/// When the run records rows and a counter can't be opened or read, `warm` starts or ends a thread,
/// or setup already ran a throwaway warm.
pub fn warm_throwaway(warm: impl FnOnce()) {
    let count = throwaway(warm, &tasks, rows_recorded())
        .unwrap_or_else(|why| panic!("the throwaway warm: {why}"));
    record_throwaway(count);
}

/// Note that setup ran its throwaway warm, with the count the warm read.
fn record_throwaway(count: Option<u64>) {
    DECLARED.with_borrow_mut(|declared| {
        assert!(
            !declared.throwaway,
            "setup ran two throwaway warms, and the second would replace the first's count"
        );
        declared.throwaway = true;
        declared.throwaway_count = count;
    });
}

/// Run `warm`, counted when `rows`, and fail when it started or ended a thread, since the counters
/// cover the threads that ran when it began.
fn throwaway(
    warm: impl FnOnce(),
    now: &dyn Fn() -> Tasks,
    rows: bool,
) -> Result<Option<u64>, String> {
    let before = now();
    let count = if rows {
        let tids: Vec<u32> = before.keys().copied().collect();
        let counted = sys::count_instructions(&tids, sys::current_tid(), pmu_bits(), warm);
        Some(counted.map_err(|why| why.to_string())?)
    } else {
        warm();
        None
    };
    let after = now();
    if identities(&after) != identities(&before) {
        return Err(format!(
            "it changed the threads: {after:?} after it, {before:?} before"
        ));
    }
    Ok(count)
}

/// Whether this run records rows: `BENCH_ROWS_FILE` is set and not empty.
fn rows_recorded() -> bool {
    std::env::var_os(ROWS_VAR).is_some_and(|rows| !rows.is_empty())
}

/// The config's high bits that name the pinned CPUs' PMU on a hybrid host, 0 elsewhere.
fn pmu_bits() -> u64 {
    let text = std::fs::read_to_string("/sys/bus/event_source/devices/cpu_core/type").ok();
    sys::pmu_config_bits(sys::pmu_type(text.as_deref()))
}

/// The slice cap in bytes, a quarter of the run's memory, and its source, from the grant in MiB, the
/// text of the cgroup's `memory.max` (`max` holds no number) and the text of `/proc/meminfo`, in that
/// order.
fn slice_cap(
    grant: Option<&str>,
    memory_max: Option<&str>,
    meminfo: Option<&str>,
) -> Result<Cap, String> {
    let number = |text: Option<&str>| text.and_then(|t| t.trim().parse::<u64>().ok());
    let available = meminfo.and_then(|text| {
        let line = text.lines().find_map(|l| l.strip_prefix("MemAvailable:"))?;
        let kib: u64 = line.split_whitespace().next()?.parse().ok()?;
        Some(kib.saturating_mul(1024))
    });
    let (bytes, source) = if let Some(mib) = number(grant).filter(|&mib| mib > 0) {
        (mib.saturating_mul(1 << 20), "grant")
    } else if let Some(max) = number(memory_max).filter(|&max| max > 0) {
        (max, "cgroup")
    } else if let Some(bytes) = available {
        (bytes, "meminfo")
    } else {
        return Err(format!(
            "no memory reading for the slice cap: set {GRANT_VAR}, or run where /proc/meminfo has MemAvailable"
        ));
    };
    Ok(Cap {
        bytes: bytes / 4,
        source: source.to_owned(),
    })
}

/// The cgroup v2 `memory.max` of this process, `None` outside one.
fn cgroup_memory_max() -> Option<String> {
    let own = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let path = own.lines().find_map(|line| line.strip_prefix("0::"))?;
    std::fs::read_to_string(format!("/sys/fs/cgroup{path}/memory.max")).ok()
}

/// This run's slice cap, read as `config()` runs.
fn slice_cap_now() -> Result<Cap, String> {
    let grant = std::env::var(GRANT_VAR).ok();
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok();
    slice_cap(
        grant.as_deref(),
        cgroup_memory_max().as_deref(),
        meminfo.as_deref(),
    )
}

/// The config every group's `main!` takes.
///
/// It runs in the parent process only, so it also writes `<target>-inventory.jsonl`, one `BENCH_ROW `
/// line an arm of `workloads`, into the run's output directory. That is Gungraun's home, which a
/// saved executable run outside cargo must be given with `--home`. The file is written whole by a
/// rename, so a reader never sees half of it.
///
/// `module` is the bench target and its group as Gungraun prints them (`instr::app`). Each line's
/// `bench_key` is `<module>::<function>::<id>`, the key of that arm's Gungraun result, so a count
/// finds the row it belongs to.
///
/// It resolves the fixtures once and hands the counted process that path as `BENCH_FIXTURES`. That's
/// `BENCH_FIXTURES` if set, else the `corpus` bundle beside the executable, else `checkout` (the
/// bench crate's corpus, from `env!("CARGO_MANIFEST_DIR")`) when cargo started the bench.
///
/// It also hands over the cap on the slices an arm's setup may build, a quarter of the run's memory,
/// as `BENCH_SLICE_CAP` in bytes and `BENCH_SLICE_CAP_SOURCE` (`grant`, `cgroup` or `meminfo`).
///
/// `BENCH_N`, when set, replaces every arm's iteration count for a diagnosis run of one arm, and unset
/// leaves each arm's count alone.
///
/// # Panics
///
/// When a workload doesn't have exactly one control arm, two arms share a row id or a bench key, no
/// fixtures, home or memory reading can be found, `BENCH_N` isn't a positive integer, or the output
/// directory or the inventory can't be written, so no run starts without a complete inventory.
#[must_use]
pub fn config(
    allocator: Allocator,
    module: &str,
    workloads: &[Workload<'_>],
    checkout: &Path,
) -> LibraryBenchmarkConfig {
    if let Err(why) = declared(module, workloads) {
        panic!("{why}");
    }
    if let Some(note) = pending_summary(workloads) {
        eprintln!("{note}");
    }
    let class = std::env::var(CLASS_VAR).unwrap_or_else(|_| "bench".into());
    let mut config = LibraryBenchmarkConfig::default();
    config.env(ALLOCATOR_VAR, allocator.label());
    config.env(CLASS_VAR, &class);
    if allocator == Allocator::Glibc {
        config.env("GLIBC_TUNABLES", TCACHE);
    }
    config.env(
        CORPUS_VAR,
        fixtures(checkout).unwrap_or_else(|why| panic!("{why}")),
    );
    if let Some(rows) = std::env::var_os(ROWS_VAR).filter(|rows| !rows.is_empty()) {
        let rows = std::path::absolute(&rows).unwrap_or_else(|e| panic!("{ROWS_VAR}: {e}"));
        config.env(ROWS_VAR, rows);
    }
    let cap = slice_cap_now().unwrap_or_else(|why| panic!("{why}"));
    config.env(CAP_VAR, cap.bytes.to_string());
    config.env(CAP_SOURCE_VAR, cap.source);
    let n = n_from_env().unwrap_or_else(|why| panic!("{why}"));
    if let Some(n) = n {
        config.env(N_VAR, n.to_string());
        eprintln!(
            "{N_VAR}={n}: every arm but a cold one counts {n} iterations, so this run is no gate result"
        );
    }
    let args: Vec<String> = std::env::args().collect();
    let path = home(&args).join(inventory_name(module));
    let text = inventory(&class, module, workloads, n).unwrap_or_else(|why| panic!("{why}"));
    write_inventory(&path, &text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    config
}

/// `text` at `path` through `<path>.<pid>.part` and a rename, creating the directory, so a reader
/// never sees half of it and two bench targets on one home never overwrite each other.
fn write_inventory(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let part = path.with_extension(format!("jsonl.{}.part", std::process::id()));
    std::fs::write(&part, text).and_then(|()| std::fs::rename(&part, path))
}

/// The arms with no committed digest, which run unchecked: how many, and their row ids.
fn pending_summary(workloads: &[Workload<'_>]) -> Option<String> {
    let ids: Vec<String> = workloads
        .iter()
        .flat_map(|(label, _, arms)| arms.iter().map(move |arm| (label, arm)))
        .filter(|(_, arm)| arm.meta.expect.is_none())
        .map(|(label, arm)| row_id(label, &arm.meta.name))
        .collect();
    (!ids.is_empty()).then(|| {
        format!(
            "digest_checked false: {} arms have no committed digest: {}",
            ids.len(),
            ids.join(" ")
        )
    })
}

/// Each workload carries one control arm, the drift check every comparison is read against, every
/// arm commits a digest or is on the pending list, no two arms share a row id or a bench key, and
/// no arm that names threads calls itself insensitive.
fn declared(module: &str, workloads: &[Workload<'_>]) -> Result<(), String> {
    let mut controls: BTreeMap<&str, usize> = BTreeMap::new();
    let mut ids: BTreeMap<String, &str> = BTreeMap::new();
    let mut keys: BTreeMap<String, String> = BTreeMap::new();
    for (label, function, arms) in workloads {
        *controls.entry(label).or_default() += arms.iter().filter(|arm| arm.meta.control).count();
        for arm in arms {
            let id = row_id(label, &arm.meta.name);
            if arm.meta.digest_pending && arm.meta.expect.is_some() {
                return Err(format!(
                    "{id} is on the pending list but commits a digest, so take it off the list"
                ));
            }
            committed(&id, arm.meta.expect, arm.meta.digest_pending)?;
            if !arm.meta.interference_sensitive && !arm.meta.threads.is_empty() {
                return Err(format!(
                    "{id} declares threads, so it can't be interference-insensitive"
                ));
            }
            if let Some(other) = ids.insert(id.clone(), &arm.meta.name) {
                return Err(format!(
                    "workload {label}: arms {other} and {} share a row id",
                    arm.meta.name
                ));
            }
            let key = bench_key(module, function, &arm.meta.name);
            if let Some(other) = keys.insert(key.clone(), id.clone()) {
                return Err(format!("{other} and {id} share the bench key {key}"));
            }
        }
    }
    match controls.into_iter().find(|&(_, n)| n != 1) {
        Some((label, n)) => Err(format!("workload {label} has {n} control arms, needs one")),
        None => Ok(()),
    }
}

/// The name Gungraun gives an arm's bench id: the arm's name as a Rust identifier.
fn bench_id(arm: &str) -> String {
    arm.replace('-', "_")
}

/// The id a row of `arm` in `workload` is keyed by, as the inventory writes it.
#[must_use]
pub fn row_id(workload: &str, arm: &str) -> String {
    format!("{workload}/{}", bench_id(arm))
}

/// The key of an arm's Gungraun result: its module path, then its bench id.
fn bench_key(module: &str, function: &str, arm: &str) -> String {
    format!("{module}::{function}::{}", bench_id(arm))
}

/// One `BENCH_ROW ` line in hyperi-ci's shape, `record` naming its kind and `extra` its own fields.
fn line(m: &Meta, workload: &str, class: &str, record: &str, extra: Value) -> String {
    let id = row_id(workload, &m.name);
    let unit = format!("{:?}", m.unit).to_lowercase();
    let mut row = json!({
        "record": record, "id": id, "kind": "w", "tool": "gungraun", "build_class": class,
        "n": m.n, "b": m.b, "unit": unit, "path_label": m.path, "arm": m.name, "workload": workload,
    });
    if m.diagnosis_n {
        row["diagnosis_n"] = json!(true);
    }
    if let (Some(row), Value::Object(extra)) = (row.as_object_mut(), extra) {
        row.extend(extra);
    }
    format!("BENCH_ROW {row}")
}

/// `<target>-inventory.jsonl`, the bench target being the first segment of `module`, so two targets
/// sharing a home keep separate inventories.
fn inventory_name(module: &str) -> String {
    let target = module.split("::").next().unwrap_or(module);
    format!("{target}-inventory.jsonl")
}

/// One inventory line an arm, or why a declaration can't be counted, before any arm runs.
fn inventory(
    class: &str,
    module: &str,
    workloads: &[Workload<'_>],
    n_override: Option<usize>,
) -> Result<String, String> {
    let arms = workloads.iter().flat_map(|(label, function, arms)| {
        arms.iter().map(move |arm| (label, function, &arm.meta))
    });
    arms.map(|(label, function, m)| {
        let key = bench_key(module, function, &m.name);
        let mut marked = m.clone();
        if let Some(n) = n_override {
            marked.diagnosis(n);
        }
        let m = &marked;
        let cold = m.warming == Warming::Cold;
        if cold && m.n != 1 {
            return Err(format!(
                "{}: a cold arm counts one iteration a process, and this one declares {}",
                row_id(label, &m.name),
                m.n
            ));
        }
        let extra = json!({
            "required": m.required, "control": m.control, "threads": m.threads, "bench_key": key,
            "resettable": m.warming == Warming::Iteration, "cold": cold,
            "interference_sensitive": m.interference_sensitive, "view_id": "none",
        });
        Ok(line(m, label, class, "inventory", extra) + "\n")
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
fn bundle() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join("corpus")).filter(|dir| dir.is_dir())
}

/// A set, non-empty `BENCH_FIXTURES`.
fn fixtures_var() -> Option<PathBuf> {
    std::env::var_os(CORPUS_VAR)
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
}

/// The fixtures a run reads: `BENCH_FIXTURES`, else the [`bundle`], else `checkout` when cargo
/// started this process.
///
/// Never `CARGO_MANIFEST_DIR` or the working directory at run time, because cargo's variables reach a
/// saved executable that anything cargo started launches, and a saved executable may start in a
/// directory that holds some other corpus.
fn fixtures(checkout: &Path) -> Result<PathBuf, String> {
    let var = fixtures_var().map(|dir| corpus_dir(&dir)).transpose()?;
    let checkout = started_by_cargo()
        .then(|| std::fs::canonicalize(checkout).ok())
        .flatten();
    fixtures_from(var, bundle(), checkout)
}

/// `dir` made absolute, because the counted process may start in another directory, and checked to
/// be a directory, so a mistyped `BENCH_FIXTURES` stops the run before any arm starts.
fn corpus_dir(dir: &Path) -> Result<PathBuf, String> {
    std::fs::canonicalize(dir)
        .ok()
        .filter(|dir| dir.is_dir())
        .ok_or_else(|| format!("{CORPUS_VAR}={}: not a directory", dir.display()))
}

fn fixtures_from(
    var: Option<PathBuf>,
    bundle: Option<PathBuf>,
    checkout: Option<PathBuf>,
) -> Result<PathBuf, String> {
    var.or(bundle).or(checkout).ok_or_else(|| {
        format!(
            "no fixtures: set {CORPUS_VAR} to a corpus directory, or put a `corpus` directory beside the executable"
        )
    })
}

/// Whether cargo is this process's parent, as it is for a bench `cargo bench` runs.
#[cfg_attr(
    not(target_os = "linux"),
    expect(
        clippy::missing_const_for_fn,
        reason = "off Linux the body is `false`, and on Linux it reads /proc"
    )
)]
fn started_by_cargo() -> bool {
    #[cfg(target_os = "linux")]
    {
        let parent = format!("/proc/{}/comm", std::os::unix::process::parent_id());
        std::fs::read_to_string(parent).is_ok_and(|comm| is_cargo(&comm))
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn is_cargo(comm: &str) -> bool {
    comm.trim_end() == "cargo"
}

/// The fixtures [`config`] resolved, read in the counted process from `BENCH_FIXTURES` alone.
///
/// # Panics
///
/// When `BENCH_FIXTURES` is unset or empty, because only a run [`config`] set up may count.
#[must_use]
pub fn corpus_root() -> PathBuf {
    root_from(fixtures_var()).unwrap_or_else(|why| panic!("{why}"))
}

fn root_from(var: Option<PathBuf>) -> Result<PathBuf, String> {
    var.ok_or_else(|| {
        format!("{CORPUS_VAR} unset: the bench's config() sets it for the counted process")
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

/// A thread's start time in `/proc/<pid>/task/<tid>/stat`: the 20th whitespace-separated field after
/// the last `)`, which is field 22 overall. The name in field 2 can hold spaces and brackets, so
/// counting from the first `)` or from the front would land on the wrong field.
fn start_time(stat: &str) -> Option<u64> {
    let (_, after) = stat.rsplit_once(')')?;
    after.split_whitespace().nth(19)?.parse().ok()
}

/// A `/proc/self/task/<tid>` file's text, `None` once the thread has exited between the directory
/// listing and the read.
///
/// # Panics
///
/// On any other read error.
fn read_task_file(path: &Path) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(e) if sys::thread_gone(&e) => None,
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

/// The threads of this process, each with its name and start time. A thread that exits while the
/// listing is read isn't in it.
fn tasks() -> Tasks {
    let dir = std::fs::read_dir("/proc/self/task").expect("/proc/self/task");
    dir.filter_map(|entry| {
        let entry = entry.expect("a /proc/self/task entry");
        let tid: u32 = entry
            .file_name()
            .to_string_lossy()
            .parse()
            .expect("a thread id");
        let name = read_task_file(&entry.path().join("comm"))?;
        let stat = read_task_file(&entry.path().join("stat"))?;
        let Some(began) = start_time(&stat) else {
            panic!("thread {tid}: no start time in its stat {stat:?}");
        };
        let name = name.trim().to_owned();
        Some((tid, Task { name, start: began }))
    })
    .collect()
}

/// Each thread's id and start time, which together tell a thread from a later one that reuses its id.
fn identities(tasks: &Tasks) -> Vec<(u32, u64)> {
    tasks.iter().map(|(tid, task)| (*tid, task.start)).collect()
}

/// Build the arm `name` of workload `workload`'s `arms`, the setup a bench id names, then pin the
/// run, warm it and reset it.
///
/// # Panics
///
/// When `arms` has no arm `name`, the arm commits no [`Arm::expect`] digest, its setup [`select`]s no
/// record or declares more slice bytes than the cap, the run's config didn't set the allocator or the
/// cap, or under glibc malloc the run's `GLIBC_TUNABLES` lacks [`TCACHE`], so no count is taken
/// without them. Also when a pin read back wrong, the warm iteration or the reset changed the thread
/// set, or the reset left the declared state changed. With `BENCH_ROWS_FILE` set, also when the
/// affinity mask can't carry a measured run, `/proc/stat` can't be read or the warm counters can't be
/// opened.
#[must_use]
#[track_caller]
pub fn case(workload: &str, arms: &[Arm], name: &str) -> Case {
    let var = |name| std::env::var(name).unwrap_or_default();
    let (allocator, class) = (var(ALLOCATOR_VAR), var(CLASS_VAR));
    let (cap, source) = (var(CAP_VAR), var(CAP_SOURCE_VAR));
    let rows = rows_recorded();
    let slot = pin::start(rows);
    let mut case = build_case(
        workload,
        arms,
        name,
        [&allocator, &class, &var("GLIBC_TUNABLES"), &cap, &source],
    );
    case.slot = slot;
    if let Some(n) = n_from_env().unwrap_or_else(|why| panic!("{why}")) {
        case.meta.diagnosis(n);
    }
    let counted: Vec<u32> = case
        .tasks
        .iter()
        .filter(|(_, task)| case.meta.threads.contains(&task.name))
        .map(|(tid, _)| *tid)
        .collect();
    if let Err(why) = pin::readback(&counted) {
        panic!("{name}: {why}");
    }
    let bits = if rows { pmu_bits() } else { 0 };
    warm_up(&mut case, rows, &tasks, bits).unwrap_or_else(|why| panic!("{why}"));
    case.noise = noise_start(&pin::cpus(), rows);
    case
}

/// The digest an arm commits: its own, none for an arm on the pending list, and an error for any
/// other arm without one, so a new arm can't ship unchecked.
fn committed(name: &str, expect: Option<u64>, pending: bool) -> Result<Option<u64>, String> {
    match (expect, pending) {
        (Some(_), _) | (None, true) => Ok(expect),
        (None, false) => Err(format!(
            "{name}: no committed expected digest, and the arm isn't on the pending list: call .expect(d) with one iteration's digest, from an independent source"
        )),
    }
}

#[track_caller]
fn build_case(workload: &str, arms: &[Arm], name: &str, env: [&str; 5]) -> Case {
    let [allocator, class, tunables, cap, cap_source] = env;
    assert!(
        !allocator.is_empty(),
        "{ALLOCATOR_VAR} unset: main! must take config()"
    );
    assert!(
        allocator != "glibc" || tunables.contains(TCACHE),
        "GLIBC_TUNABLES lacks {TCACHE}: {tunables:?}"
    );
    let cap = cap
        .parse::<u64>()
        .ok()
        .filter(|_| !cap_source.is_empty())
        .map(|bytes| Cap {
            bytes,
            source: cap_source.to_owned(),
        });
    let Some(cap) = cap else {
        panic!("{CAP_VAR} unset: main! must take config()");
    };
    let Some(arm) = arms.iter().find(|arm| arm.meta.name == name) else {
        panic!("no arm {name}");
    };
    let expect = committed(name, arm.meta.expect, arm.meta.digest_pending)
        .unwrap_or_else(|why| panic!("{why}"));
    FINGERPRINT.set(None);
    DECLARED.with_borrow_mut(|declared| *declared = Declared::new());
    let body = (arm.setup)();
    let Some(fingerprint) = FINGERPRINT.get() else {
        panic!("{name}: setup selected no record, so the row has no fingerprint");
    };
    let declared =
        DECLARED.with_borrow_mut(|declared| std::mem::replace(declared, Declared::new()));
    assert!(
        declared.slices <= cap.bytes,
        "{name}: setup builds {} bytes of slices, over the {} byte cap from {}",
        declared.slices,
        cap.bytes,
        cap.source
    );
    assert!(
        declared.reset.is_none() || declared.state.is_some(),
        "{name}: setup declares a reset and no state, so nothing would check that the reset worked"
    );
    let setup_warms = arm.meta.warming == Warming::Setup;
    assert!(
        declared.throwaway == setup_warms,
        "{name}: {}",
        if setup_warms {
            "a non_resettable() arm's setup warms it with warm_throwaway(), or the arm is cold()"
        } else {
            "a resettable arm is warmed by its warm iteration, which would replace the throwaway's count, and a cold() arm runs none: call non_resettable() or drop the throwaway"
        }
    );
    let state: Box<dyn Fn() -> u64> = declared
        .state
        .unwrap_or_else(|| Box::new(move || fingerprint));
    Case {
        meta: arm.meta.clone(),
        workload: workload.to_owned(),
        body,
        allocator: allocator.to_owned(),
        class: class.to_owned(),
        fingerprint,
        tasks: tasks(),
        noise: Vec::new(),
        expect,
        slot: None,
        sink: Sink::new(name, expect),
        state_start: state(),
        state,
        reset: declared.reset,
        warm: Warm {
            count: declared.throwaway_count,
        },
        cap,
    }
}

/// One warm iteration of `body`, whose sink output is checked like any other iteration's.
fn warm_once(body: &mut Body, sink: &mut Sink) {
    match body {
        Body::Record(one) => {
            black_box(one(black_box(0)));
        }
        Body::Batch(one) => {
            black_box(one(black_box(0)));
        }
        Body::Sunk(one) => {
            sink.begin_warm();
            one(black_box(0), sink);
            black_box(sink.finish());
        }
    }
}

/// Setup's last steps for a resettable arm: one untimed iteration under the warm counters, a check
/// that it started no thread, the arm's reset, and a check that the reset started none and left the
/// declared state as setup built it. A non-resettable arm runs none of it.
///
/// `now` reads the thread set, and `bits` is the counter config's PMU bits.
fn warm_up(case: &mut Case, rows: bool, now: &dyn Fn() -> Tasks, bits: u64) -> Result<(), String> {
    let name = case.meta.name.clone();
    case.state_start = (case.state)();
    if case.meta.warming != Warming::Iteration {
        return Ok(());
    }
    let before = case.state_start;
    let tids: Vec<u32> = case.tasks.keys().copied().collect();
    case.warm.count = if rows {
        let warm = || warm_once(&mut case.body, &mut case.sink);
        let counted = sys::count_instructions(&tids, sys::current_tid(), bits, warm)
            .map_err(|why| format!("{name}: the warm read: {why}"))?;
        Some(counted)
    } else {
        warm_once(&mut case.body, &mut case.sink);
        None
    };
    let after = now();
    if identities(&after) != identities(&case.tasks) {
        return Err(format!(
            "{name}: the warm iteration changed the threads: {after:?} after it, {:?} at setup",
            case.tasks
        ));
    }
    if let Some(reset) = case.reset.as_mut() {
        reset();
    }
    let reset = now();
    if identities(&reset) != identities(&after) {
        return Err(format!(
            "{name}: the reset started or ended a thread: {after:?} before it, {reset:?} after"
        ));
    }
    case.state_start = (case.state)();
    if case.state_start != before {
        return Err(format!(
            "{name}: the reset left the declared state at digest {}, and setup built {before}",
            case.state_start
        ));
    }
    Ok(())
}

/// Run the case's iteration `n` times and return the sum, so nothing is optimised away.
///
/// The case comes back inside [`Done`]: Gungraun drops a bench's result after the count
/// stops, so the setup data the iteration holds is freed outside the count.
///
/// # Panics
///
/// When a returned-path arm's iteration leaves a digest in its [`Sink`] other than the arm's
/// committed one, naming the iteration.
#[must_use]
pub fn run(mut case: Case) -> Done {
    let n = case.meta.n;
    let slot = case.slot.as_deref();
    let expect = case.expect;
    let (sum, completed, differ) = match (&mut case.body, expect) {
        (Body::Record(one), Some(d)) => records::<true>(one, n, d, slot),
        (Body::Record(one), None) => records::<false>(one, n, 0, slot),
        (Body::Batch(one), Some(d)) => batches::<true>(one, n, d, slot),
        (Body::Batch(one), None) => batches::<false>(one, n, 0, slot),
        (Body::Sunk(one), _) => {
            let sink = &mut case.sink;
            let mut sum = 0_u64;
            for i in 0..n {
                sink.begin();
                one(black_box(i), sink);
                sum = sum.wrapping_add(black_box(sink.finish()));
                note(slot);
            }
            (sum, n as u64, 0)
        }
    };
    Done {
        case,
        sum,
        completed,
        differ,
    }
}

#[allow(
    clippy::inline_always,
    reason = "an outlined loop costs the arm's whole-arm count a few instructions an iteration"
)]
#[inline(always)]
fn note(slot: Option<&Slot>) {
    if let Some(slot) = slot {
        slot.note();
    }
}

/// The counted loop of a record or prepare arm. With `CHECK`, each iteration's digest is folded
/// against the committed one without a branch, because a sum alone passes digests that cancel.
#[allow(
    clippy::inline_always,
    reason = "an outlined loop costs the arm's whole-arm count a few instructions an iteration"
)]
#[inline(always)]
fn records<const CHECK: bool>(
    one: &mut Iteration,
    n: usize,
    want: u64,
    slot: Option<&Slot>,
) -> (u64, u64, u64) {
    let (mut sum, mut differ) = (0_u64, 0_u64);
    for i in 0..n {
        let digest = black_box(one(black_box(i)));
        sum = sum.wrapping_add(digest);
        if CHECK {
            differ |= digest ^ want;
        }
        note(slot);
    }
    (sum, n as u64, differ)
}

/// The counted loop of a batch arm, folded like [`records`].
#[allow(
    clippy::inline_always,
    reason = "an outlined loop costs the arm's whole-arm count a few instructions an iteration"
)]
#[inline(always)]
fn batches<const CHECK: bool>(
    one: &mut BatchIteration,
    n: usize,
    want: u64,
    slot: Option<&Slot>,
) -> (u64, u64, u64) {
    let (mut sum, mut completed, mut differ) = (0_u64, 0_u64, 0_u64);
    for i in 0..n {
        let (digest, done) = black_box(one(black_box(i)));
        sum = sum.wrapping_add(digest);
        completed += done;
        if CHECK {
            differ |= digest ^ want;
        }
        note(slot);
    }
    (sum, completed, differ)
}

fn verify(done: &Done, now: &Tasks, end: Option<&[Ticks]>) -> Result<String, String> {
    let Done {
        case,
        sum,
        completed,
        differ,
    } = done;
    let m = &case.meta;
    let want = (m.n * m.b) as u64;
    if *completed != want {
        return Err(format!(
            "{}: completed {completed}, expected N x B = {want}",
            m.name
        ));
    }
    if let Some(expect) = case.expect {
        let times_n = expect.wrapping_mul(m.n as u64);
        if *sum != times_n {
            return Err(format!(
                "{}: digest {sum}, fixture expects {expect} x N = {times_n}",
                m.name
            ));
        }
        if *differ != 0 {
            return Err(format!(
                "{}: the digests sum to {expect} x N, and an iteration still returned one other than {expect}",
                m.name
            ));
        }
    }
    let main = std::process::id();
    let mut threads: Vec<&str> = now
        .iter()
        .filter(|(t, _)| **t != main)
        .map(|(_, task)| task.name.as_str())
        .collect();
    threads.sort_unstable();
    if identities(now) != identities(&case.tasks) || threads != m.threads {
        let (then, declared) = (&case.tasks, &m.threads);
        return Err(format!(
            "{}: threads {now:?} at teardown, {then:?} at setup, {declared:?} declared",
            m.name
        ));
    }
    if !case.noise.is_empty() && end.is_none() {
        return Err(format!("{}: /proc/stat unreadable at teardown", m.name));
    }
    let mut extra = json!({
        "fingerprint": case.fingerprint, "count": completed, "digest": sum, "expect": case.expect,
        "digest_checked": case.expect.is_some(), "allocator": case.allocator, "threads": threads,
        "state_digest": case.state_start, "end_state_digest": (case.state)(),
        "warm_count": case.warm.count, "cold": case.meta.warming == Warming::Cold,
        "slice_cap": case.cap.bytes, "slice_cap_source": case.cap.source,
        "view_id": "none",
    });
    if let (Some(extra), Value::Object(noise), Value::Object(host)) = (
        extra.as_object_mut(),
        noise_fields(&case.noise, end.unwrap_or_default()),
        host(case.noise.first().map(|t| t.cpu)),
    ) {
        extra.extend(noise);
        extra.extend(host);
    }
    Ok(line(m, &case.workload, &case.class, "observed", extra))
}

/// A bench's `teardown`, run after counting stops.
///
/// It reads `/proc/stat` first, then checks that no thread that ran the loop left its CPU, the
/// completion count against N x B, the run sum against the committed digest times N, and the thread
/// identities against setup's and the arm's declared names, then appends the arm's observed
/// `BENCH_ROW ` line to `BENCH_ROWS_FILE`, because Gungraun captures a perf run's stdout. Stdout
/// carries no row, so a run with that variable unset or empty records none and says so once in each
/// process.
///
/// # Panics
///
/// When a check fails, or the rows file can't be appended to, which fails the run.
#[allow(
    clippy::needless_pass_by_value,
    reason = "Gungraun passes the bench's result by value"
)]
pub fn teardown(done: Done) {
    let end = noise_end(&done.case.noise);
    if let Err(why) = pin::strays() {
        panic!("{}: {why}", done.case.meta.name);
    }
    match verify(&done, &tasks(), end.as_deref()) {
        Ok(row) => match std::env::var_os(ROWS_VAR).filter(|path| !path.is_empty()) {
            Some(path) => OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .and_then(|mut file| append_row(&mut file, &row))
                .unwrap_or_else(|e| panic!("{}: {e}", Path::new(&path).display())),
            None => ROWS_UNSET.call_once(|| eprintln!("{ROWS_VAR} unset: rows not recorded")),
        },
        Err(why) => panic!("{why}"),
    }
}

/// `row` and its newline in one write, so rows from two processes never share a line.
fn append_row(out: &mut impl Write, row: &str) -> std::io::Result<()> {
    out.write_all(format!("{row}\n").as_bytes())
}

/// Run these under nextest. The warm tests compare the process's thread set, which libtest's
/// parallel threads change, and the pin tests share one `RUN`.
#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::*;

    /// The run's environment as `config()` sets it: glibc with its tunable, and a 1 MB slice cap.
    const ENV: [&str; 5] = ["glibc", "bench", TCACHE, "1000000", "meminfo"];

    /// The digest a [`Sink`] holds after one record of `bytes`: its length as a little-endian u64,
    /// then the bytes, each chained from the last.
    fn folded(bytes: &[u8]) -> u64 {
        let digest = xxh3_64_with_seed(&(bytes.len() as u64).to_le_bytes(), 0);
        xxh3_64_with_seed(bytes, digest)
    }

    fn arms() -> Vec<Arm> {
        vec![
            Arm::new("tens", 4, || {
                select(b"tens");
                Box::new(|_| 15)
            })
            .expect(15),
            Arm::new("wrong", 4, || {
                select(b"wrong");
                Box::new(|_| 1)
            })
            .expect(5),
            Arm::batch("pairs", 3, 2, || {
                select(b"pairs");
                Box::new(|_| (1, 2))
            })
            .expect(1)
            .path("tier-2")
            .control(),
            Arm::new("short", 3, || {
                select(b"short");
                Box::new(|_| 1)
            })
            .expect(1)
            .prepare()
            .optional(),
            Arm::new("pooled", 1, || {
                select(b"pooled");
                Box::new(|_| 1)
            })
            .expect(1)
            .threads(["w-b", "w-a"]),
            Arm::new("blind", 1, || Box::new(|_| 1)).expect(1),
            Arm::new("bare", 1, || {
                select(b"bare");
                Box::new(|_| 1)
            }),
            Arm::new("drifting", 4, || {
                select(b"drifting");
                Box::new(|i| i as u64)
            })
            .expect(1),
            Arm::new("wide", 3, || {
                select(b"wide");
                Box::new(|_| u64::MAX)
            })
            .expect(u64::MAX),
            Arm::new("fixed", 1, || {
                select(b"fixed");
                Box::new(|_| 1)
            })
            .expect(1)
            .cold()
            .interference_sensitive(false),
            Arm::sunk("returned", 3, || {
                select(b"returned");
                Box::new(|_, sink| sink.record(b"ab"))
            })
            .expect(folded(b"ab")),
            Arm::sunk("changing", 3, || {
                select(b"changing");
                Box::new(|i, sink| sink.record(if i == 1 { b"xy" } else { b"ab" }))
            })
            .expect(folded(b"ab")),
            Arm::sunk("silent", 2, || {
                select(b"silent");
                Box::new(|_, _| {})
            })
            .expect(folded(b"ab")),
            Arm::new("listed", 3, || {
                select(b"listed");
                Box::new(|_| 5)
            })
            .digest_pending(),
        ]
    }

    fn task(name: &str, start: u64) -> Task {
        Task {
            name: name.to_owned(),
            start,
        }
    }

    /// The thread set of a process with nothing but its main thread.
    fn main_only() -> Tasks {
        BTreeMap::from([(std::process::id(), task("main", 1))])
    }

    /// A case whose setup saw the main thread and `pool`, since the test harness starts and ends threads.
    fn built(name: &str, pool: &[&str]) -> Case {
        let mut case = build_case("W1", &arms(), name, ENV);
        case.tasks = BTreeMap::from([(std::process::id(), task("main", 1))]);
        for (tid, name) in (1..).zip(pool) {
            case.tasks.insert(tid, task(name, u64::from(tid)));
        }
        case
    }

    fn observed(name: &str, pool: &[&str]) -> Result<Value, String> {
        let done = run(built(name, pool));
        let row = verify(&done, &done.case.tasks, None)?;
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
            (&row["n"], &row["expect"], &row["digest_checked"]),
            (&json!(4), &json!(15), &json!(true))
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
            ("wrong", &[][..], "digest 4, fixture expects 5 x N = 20"),
            ("drifting", &[][..], "digest 6, fixture expects 1 x N = 4"),
            ("pooled", &["w-a"][..], "declared"),
            ("tens", &["extra"][..], "declared"),
        ] {
            assert!(
                observed(name, pool).is_err_and(|e| e.contains(why)),
                "{name}"
            );
        }
        let done = run(built("tens", &[]));
        let now = BTreeMap::from([(std::process::id(), task("main", 1)), (1, task("late", 1))]);
        assert!(verify(&done, &now, None).is_err_and(|e| e.contains("at teardown")));
        let mut done = run(built("short", &[]));
        done.completed -= 1;
        assert!(
            verify(&done, &done.case.tasks, None).is_err_and(|e| e.contains("expected N x B = 3"))
        );
        let mut rows_file: Vec<u8> = Vec::new();
        for name in ["tens", "pairs"] {
            let done = run(built(name, &[]));
            let row = verify(&done, &done.case.tasks, None).expect("a clean arm");
            append_row(&mut rows_file, &row).expect("an in-memory write");
        }
        let text = String::from_utf8(rows_file).expect("UTF-8 rows");
        let ids: Vec<String> = text
            .lines()
            .map(|l| {
                let row: Value =
                    serde_json::from_str(l.strip_prefix("BENCH_ROW ").expect("the prefix"))
                        .expect("JSON");
                row["id"].as_str().expect("an id").to_owned()
            })
            .collect();
        assert!(
            text.ends_with('\n') && ids == ["W1/tens", "W1/pairs"],
            "{text}"
        );
    }

    #[test]
    fn the_run_sum_is_one_iterations_digest_times_n_and_a_setup_without_one_stops() {
        for (name, sum) in [
            ("tens", 60),
            ("pairs", 3),
            ("wide", u64::MAX.wrapping_mul(3)),
        ] {
            let done = run(built(name, &[]));
            assert_eq!(done.sum, sum, "{name}");
            verify(&done, &done.case.tasks, None).expect(name);
        }
        let stopped = std::panic::catch_unwind(|| build_case("W1", &arms(), "bare", ENV))
            .map(|_| ())
            .expect_err("a setup with no committed digest");
        let message = stopped.downcast_ref::<String>().expect("a formatted panic");
        assert!(
            message.contains("bare") && message.contains("expected digest"),
            "{message}"
        );
    }

    /// Digests that cancel across iterations, or differ only in the top bit under an even N, leave
    /// the sum at `d x N`. The per-iteration fold is what fails them.
    #[test]
    fn digests_that_cancel_or_differ_in_a_high_bit_fail_though_their_sum_passes() {
        let arms = vec![
            Arm::new("cancel", 4, || {
                select(b"cancel");
                Box::new(|i| match i {
                    0 => 16,
                    1 => 14,
                    _ => 15,
                })
            })
            .expect(15),
            Arm::new("high", 2, || {
                select(b"high");
                Box::new(|_| 15 ^ (1 << 63))
            })
            .expect(15),
            Arm::new("steady", 4, || {
                select(b"steady");
                Box::new(|_| 15)
            })
            .expect(15),
            Arm::new("varies", 4, || {
                select(b"varies");
                Box::new(|i| i as u64)
            })
            .digest_pending(),
        ];
        for (name, clean) in [
            ("cancel", false),
            ("high", false),
            ("steady", true),
            ("varies", true),
        ] {
            let mut case = build_case("W1", &arms, name, ENV);
            case.tasks = main_only();
            let done = run(case);
            let (n, expect) = (done.case.meta.n as u64, done.case.expect);
            if let Some(expect) = expect {
                assert_eq!(done.sum, expect.wrapping_mul(n), "{name}: the sum passes");
            }
            let got = verify(&done, &done.case.tasks, None);
            assert_eq!(got.is_ok(), clean, "{name}: {got:?}");
            if let Err(why) = got {
                assert!(why.contains("still returned one other than 15"), "{why}");
            }
        }
    }

    /// A cold row runs one iteration a process, so teardown checks the count and `d` at N = 1.
    #[test]
    fn a_cold_arm_of_one_iteration_is_checked_at_n_1() {
        let cold = |digest: u64| {
            Arm::new("cold-one", 1, move || {
                select(b"cold-one");
                Box::new(move |_| digest)
            })
            .expect(7)
            .cold()
        };
        let check = |digest: u64| {
            let mut case = build_case("W1", &[cold(digest)], "cold-one", ENV);
            case.tasks = main_only();
            let done = run(case);
            verify(&done, &done.case.tasks, None)
        };
        let clean = check(7).expect("a clean cold arm");
        let row: Value = serde_json::from_str(&clean["BENCH_ROW ".len()..]).expect("JSON");
        assert_eq!(
            (&row["n"], &row["count"], &row["digest"], &row["expect"]),
            (&json!(1), &json!(1), &json!(7), &json!(7))
        );
        assert_eq!(row["cold"], json!(true));
        let why = check(8).expect_err("a digest other than d at N = 1");
        assert!(why.contains("fixture expects 7 x N = 7"), "{why}");
    }

    /// The warm iteration is numbered 0, so a mismatch in the second counted iteration says 2.
    #[test]
    fn the_warm_iteration_leaves_the_counted_iteration_numbers_alone() {
        let stopped = std::panic::catch_unwind(|| {
            let mut case = built("changing", &[]);
            let then = [case.tasks.clone()];
            warmed(&mut case, &then).expect("a warm iteration");
            run(case)
        })
        .map(|_| ())
        .expect_err("a sink that changes in the second counted iteration");
        let message = stopped.downcast_ref::<String>().expect("a formatted panic");
        assert!(message.contains("iteration 2:"), "{message}");
    }

    /// A reset with no declared state checks nothing, and a throwaway warm must match the arm's
    /// declaration: a resettable arm's warm iteration would replace its count, a cold arm declared it
    /// runs none, and a non-resettable arm without one would count cold undeclared.
    #[test]
    fn a_reset_without_state_and_a_throwaway_the_arm_doesnt_declare_stop_setup() {
        fn arm(name: &'static str, warm: bool) -> Arm {
            Arm::new(name, 1, move || {
                select(name.as_bytes());
                if warm {
                    warm_throwaway(|| {});
                }
                Box::new(|_| 1)
            })
            .expect(1)
        }
        let reset_only = || {
            Arm::new("reset-only", 1, || {
                select(b"reset-only");
                declare_reset(|| {});
                Box::new(|_| 1)
            })
            .expect(1)
        };
        let throwaway = || arm("throwaway", true);
        let cold_warmed = || arm("cold-warmed", true).cold();
        let unwarmed = || arm("unwarmed", false).non_resettable();
        for (make, name, why) in [
            (
                reset_only as fn() -> Arm,
                "reset-only",
                "a reset and no state",
            ),
            (throwaway, "throwaway", "resettable arm is warmed"),
            (cold_warmed, "cold-warmed", "cold() arm runs none"),
            (unwarmed, "unwarmed", "or the arm is cold()"),
        ] {
            let stopped = std::panic::catch_unwind(|| build_case("W1", &[make()], name, ENV))
                .map(|_| ())
                .expect_err(name);
            let message = stopped.downcast_ref::<String>().expect("a formatted panic");
            assert!(message.contains(name) && message.contains(why), "{message}");
        }
    }

    #[test]
    fn a_pending_arm_runs_unchecked_and_any_other_arm_without_a_digest_stops() {
        let row = observed("listed", &[]).expect("a pending arm");
        assert_eq!(
            (&row["expect"], &row["digest_checked"], &row["digest"]),
            (&Value::Null, &json!(false), &json!(15))
        );
        let checked = observed("tens", &[]).expect("a digested arm");
        assert_eq!(checked["digest_checked"], json!(true));
        assert!(
            observed("wrong", &[]).is_err_and(|e| e.contains("fixture expects 5")),
            "a digested arm's mismatch fails even on a pending list"
        );
        for (expect, pending, want) in [
            (Some(7), false, Ok(Some(7))),
            (Some(7), true, Ok(Some(7))),
            (None, true, Ok(None)),
        ] {
            assert_eq!(
                committed("arm", expect, pending),
                want,
                "{expect:?} {pending}"
            );
        }
        let why = committed("new-arm", None, false).expect_err("an arm that can't ship unchecked");
        assert!(
            why.contains("new-arm") && why.contains("pending list"),
            "{why}"
        );
        let stopped = std::panic::catch_unwind(|| build_case("W1", &arms(), "bare", ENV))
            .map(|_| ())
            .expect_err("an arm off the list");
        let message = stopped.downcast_ref::<String>().expect("a formatted panic");
        assert!(message.contains("bare"), "{message}");
        let stale = vec![(
            "W1",
            "f",
            vec![
                Arm::new("old", 1, || Box::new(|_| 1))
                    .expect(1)
                    .digest_pending()
                    .control(),
            ],
        )];
        let why = declared("m", &stale).expect_err("a digest and a pending flag");
        assert!(
            why.contains("W1/old") && why.contains("pending list"),
            "{why}"
        );
        let summary = pending_summary(&[("W1", "f", arms())]).expect("two arms unchecked");
        assert!(
            summary.starts_with("digest_checked false: 2 arms")
                && summary.ends_with("W1/bare W1/listed"),
            "{summary}"
        );
        assert_eq!(pending_summary(&stale), None);
        assert_eq!(row_id("W2", "flat15-count"), "W2/flat15_count");
        assert_eq!(digest_of(b"ab"), xxh3_64_with_seed(b"ab", 0));
    }

    #[test]
    fn a_returned_value_reaches_the_sink_and_a_different_one_fails_naming_the_iteration() {
        let row = observed("returned", &[]).expect("an arm that sinks what it makes");
        assert_eq!(row["digest"], json!(folded(b"ab").wrapping_mul(3)));
        assert_eq!(row["expect"], json!(folded(b"ab")));
        assert_ne!(folded(b"ab"), folded(b"abx"));
        assert_ne!(folded(b"ab"), folded(b"a"));
        for (name, iteration) in [("changing", "iteration 2"), ("silent", "iteration 1")] {
            let stopped = std::panic::catch_unwind(|| run(built(name, &[])))
                .map(|_| ())
                .expect_err(name);
            let message = stopped.downcast_ref::<String>().expect("a formatted panic");
            assert!(
                message.contains(name) && message.contains(iteration),
                "{message}"
            );
        }
    }

    #[test]
    fn a_start_time_is_the_20th_field_after_the_last_bracket() {
        let stat = |name: &str, start: &str| {
            format!(
                "123 ({name}) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 {start} 21 22 23\n"
            )
        };
        for name in [
            "bash",
            "tokio runtime",
            "a) (b c",
            "x)y",
            "(",
            ")",
            "a b) S 9 9 9 (",
        ] {
            assert_eq!(start_time(&stat(name, "777")), Some(777), "{name:?}");
        }
        for bad in [
            "",
            "123 bash S 1 2 3",
            "123 (bash) S 1 2 3",
            "123 (bash) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18",
            stat("bash", "later").as_str(),
            stat("bash", "-1").as_str(),
        ] {
            assert_eq!(start_time(bad), None, "{bad:?}");
        }
        let (reused, same) = (
            BTreeMap::from([(7_u32, task("w", 100))]),
            BTreeMap::from([(7_u32, task("renamed", 100))]),
        );
        assert_eq!(identities(&reused), identities(&same));
        assert_ne!(
            identities(&reused),
            identities(&BTreeMap::from([(7_u32, task("w", 101))]))
        );
        let done = run(built("pooled", &["w-a", "w-b"]));
        let mut now = done.case.tasks.clone();
        verify(&done, &now, None).expect("the same threads");
        now.get_mut(&1).expect("thread 1").start += 1;
        let why = verify(&done, &now, None).expect_err("a reused thread id");
        assert!(why.contains("at teardown"), "{why}");
    }

    /// `warm_up` over a thread set a test controls, since the test harness starts and ends threads.
    fn warmed(case: &mut Case, then: &[Tasks]) -> Result<(), String> {
        let calls = Cell::new(0);
        let now = || {
            calls.set(calls.get() + 1);
            then[(calls.get() - 1).min(then.len() - 1)].clone()
        };
        warm_up(case, false, &now, 0)
    }

    #[test]
    fn the_warm_iteration_runs_once_and_the_reset_restores_the_declared_state() {
        let cursor = Rc::new(Cell::new(0_u64));
        let walker = |reset: bool| {
            let cursor = Rc::clone(&cursor);
            Arm::new("walker", 3, move || {
                select(b"walker");
                let (body, view, rewind) = (cursor.clone(), cursor.clone(), cursor.clone());
                declare_state(move || view.get());
                if reset {
                    declare_reset(move || rewind.set(0));
                }
                Box::new(move |_| {
                    body.set(body.get() + 1);
                    7
                })
            })
            .expect(7)
        };
        let prep = |arm: Arm| {
            let mut case = build_case("W1", &[arm], "walker", ENV);
            case.tasks = main_only();
            case
        };
        let same = vec![main_only()];
        let mut with_reset = prep(walker(true));
        assert_eq!(warmed(&mut with_reset, &same), Ok(()));
        assert_eq!((cursor.get(), with_reset.state_start), (0, 0));
        let done = run(with_reset);
        assert_eq!(cursor.get(), 3);
        let row = verify(&done, &done.case.tasks, None).expect("a clean walker");
        let row: Value = serde_json::from_str(&row["BENCH_ROW ".len()..]).expect("JSON");
        assert_eq!(
            (
                &row["state_digest"],
                &row["end_state_digest"],
                &row["warm_count"]
            ),
            (&json!(0), &json!(3), &Value::Null)
        );
        assert_eq!(
            (&row["cold"], &row["slice_cap"], &row["slice_cap_source"]),
            (&json!(false), &json!(1_000_000), &json!("meminfo"))
        );
        assert!(row.get("schedule").is_none(), "no sink-only arm: {row}");
        cursor.set(0);
        let why = warmed(&mut prep(walker(false)), &same).expect_err("no reset");
        assert!(
            why.contains("walker")
                && why.contains("left the declared state at digest 1, and setup built 0"),
            "{why}"
        );
        let mut grown = main_only();
        grown.insert(std::process::id() + 1, task("late", 5));
        for (then, why) in [
            (
                vec![grown.clone()],
                "the warm iteration changed the threads",
            ),
            (
                vec![same[0].clone(), grown],
                "the reset started or ended a thread",
            ),
        ] {
            cursor.set(0);
            let got = warmed(&mut prep(walker(true)), &then).expect_err(why);
            assert!(got.contains(why), "{got}");
        }
    }

    #[test]
    fn a_non_resettable_arm_runs_no_warm_iteration_and_a_cold_arm_no_throwaway() {
        let ran = Rc::new(Cell::new(0_u32));
        let arm = |cold: bool| {
            let ran = Rc::clone(&ran);
            let arm = Arm::new("once", 1, move || {
                select(b"once");
                let body = Rc::clone(&ran);
                if !cold {
                    let warm = Rc::clone(&ran);
                    warm_throwaway(move || warm.set(warm.get() + 10));
                }
                Box::new(move |_| {
                    body.set(body.get() + 1);
                    1
                })
            })
            .expect(1);
            if cold {
                arm.cold()
            } else {
                arm.non_resettable()
            }
        };
        for (cold, warmed_by_setup) in [(true, 0), (false, 10)] {
            ran.set(0);
            let mut case = build_case("W1", &[arm(cold)], "once", ENV);
            case.tasks = main_only();
            let then = [case.tasks.clone()];
            assert_eq!(warmed(&mut case, &then), Ok(()));
            assert_eq!(ran.get(), warmed_by_setup, "no warm iteration ran");
            assert_eq!(case.warm.count, None, "{cold}");
        }
        let inert = observed("fixed", &[]).expect("a cold arm");
        assert_eq!(inert["cold"], json!(true));
        let sunk = observed("returned", &[]).expect("a resettable arm");
        assert_eq!(sunk["cold"], json!(false));
    }

    #[test]
    fn the_slice_cap_is_a_quarter_of_the_grant_then_the_cgroup_then_meminfo() {
        let mem = "MemTotal:  999 kB\nMemAvailable:    4096 kB\nMemFree: 1 kB\n";
        let cap = |bytes: u64, source: &str| {
            Ok(Cap {
                bytes,
                source: source.to_owned(),
            })
        };
        let cases = [
            (Some("8"), Some("1000000"), Some(mem), cap(2 << 20, "grant")),
            (None, Some("4000000\n"), Some(mem), cap(1_000_000, "cgroup")),
            (None, Some("max\n"), Some(mem), cap(1 << 20, "meminfo")),
            (Some("junk"), None, Some(mem), cap(1 << 20, "meminfo")),
            (Some("0"), Some("0"), Some(mem), cap(1 << 20, "meminfo")),
            (None, None, Some(mem), cap(1 << 20, "meminfo")),
        ];
        for (grant, memory_max, meminfo, want) in cases {
            assert_eq!(
                slice_cap(grant, memory_max, meminfo),
                want,
                "{grant:?} {memory_max:?}"
            );
        }
        for meminfo in [
            None,
            Some("MemTotal: 1 kB\n"),
            Some("MemAvailable: lots kB\n"),
        ] {
            let why = slice_cap(None, Some("max"), meminfo).expect_err("no reading");
            assert!(
                why.contains(GRANT_VAR) && why.contains("MemAvailable"),
                "{why}"
            );
        }
        let slices = |bytes: u64| {
            Arm::new("sliced", 1, move || {
                select(b"sliced");
                declare_slices(bytes);
                Box::new(|_| 1)
            })
            .expect(1)
        };
        build_case("W1", &[slices(1_000_000)], "sliced", ENV);
        let stopped =
            std::panic::catch_unwind(|| build_case("W1", &[slices(1_000_001)], "sliced", ENV))
                .map(|_| ())
                .expect_err("slices over the cap");
        let message = stopped.downcast_ref::<String>().expect("a formatted panic");
        assert!(
            message.contains("sliced")
                && message.contains("over the 1000000 byte cap from meminfo"),
            "{message}"
        );
    }

    #[test]
    fn the_warm_counter_config_carries_the_pmu_type_and_counts_a_threads_work() {
        for (text, want) in [
            (Some("4\n"), Some(4)),
            (Some("10"), Some(10)),
            (Some("cpu"), None),
            (Some(""), None),
            (None, None),
        ] {
            assert_eq!(sys::pmu_type(text), want, "{text:?}");
        }
        assert_eq!(sys::pmu_config_bits(Some(4)), 4 << 32);
        assert_eq!(sys::pmu_config_bits(None), 0);
        let tids: Vec<u32> = tasks().keys().copied().collect();
        let work = || {
            black_box((0..100_000_u64).fold(0, |acc, x| black_box(acc ^ x)));
        };
        match sys::count_instructions(&tids, sys::current_tid(), pmu_bits(), work) {
            Ok(count) => assert!(
                count >= 100_000,
                "{count} instructions for 100,000 iterations"
            ),
            Err(why) => eprintln!("no warm count on this host: {why}"),
        }
    }

    /// The whole setup path on a real host: the mask check, the pins, the warm read under counters,
    /// the reset and the noise samples of every masked CPU.
    #[test]
    #[ignore = "needs a pinned run and the config's environment -- run: env BENCH_ALLOCATOR=glibc BENCH_BUILD_CLASS=bench GLIBC_TUNABLES=glibc.malloc.tcache_count=4096 BENCH_SLICE_CAP=1000000 BENCH_SLICE_CAP_SOURCE=meminfo BENCH_ROWS_FILE=target/bench-rows.jsonl taskset -c 0,2 cargo nextest run -p grippo-bench-harness --run-ignored all -E 'test(a_pinned_run_pins_warms_and_reads_each_masked_cpu)'"]
    fn a_pinned_run_pins_warms_and_reads_each_masked_cpu() {
        let mask = sys::affinity(None).expect("an affinity mask");
        let mut case = case("W1", &arms(), "tens");
        assert_eq!(pin::cpus(), mask);
        assert_eq!(
            case.noise.iter().map(|t| t.cpu).collect::<Vec<_>>(),
            mask,
            "one noise entry for each masked CPU"
        );
        let warm = case.warm.count.expect("a warm count");
        assert!(warm > 0, "the warm iteration retired {warm} instructions");
        assert_eq!(sys::affinity(None).expect("the pin"), vec![mask[0]]);
        case.tasks = main_only();
        let done = run(case);
        let end = noise_end(&done.case.noise).expect("a second /proc/stat read");
        pin::strays().expect("the driver stayed on its CPU");
        let row = verify(&done, &main_only(), Some(&end)).expect("a clean pinned row");
        let row: Value = serde_json::from_str(&row["BENCH_ROW ".len()..]).expect("JSON");
        let cpus = row["cpus"].as_array().expect("the cpus field");
        assert_eq!(cpus.len(), mask.len(), "{row}");
        assert_eq!(row["warm_count"], json!(warm));
        assert_eq!(row["cold"], json!(false));
        assert_ne!(row["host"]["cpu_model"], json!(""), "{row}");
        eprintln!("{row}");
        let slot = done.case.slot.as_deref().expect("the driver's slot");
        let tid = sys::current_tid();
        let calls = 100_000_u64;
        let counted = sys::count_instructions(&[tid], tid, 0, || {
            for _ in 0..calls {
                slot.note();
            }
        });
        eprintln!(
            "slot note: {:?} instructions a call",
            counted.map(|n| n / calls)
        );
    }

    /// The warm counters over threads that never run in the window: two named threads parked in setup.
    #[test]
    #[ignore = "needs a pinned run and the config's environment -- run: env BENCH_ALLOCATOR=glibc BENCH_BUILD_CLASS=bench GLIBC_TUNABLES=glibc.malloc.tcache_count=4096 BENCH_SLICE_CAP=1000000 BENCH_SLICE_CAP_SOURCE=meminfo BENCH_ROWS_FILE=target/bench-rows.jsonl taskset -c 0,2 cargo nextest run -p grippo-bench-harness --run-ignored all -E 'test(a_warm_read_counts_parked_threads_too)'"]
    fn a_warm_read_counts_parked_threads_too() {
        if sys::affinity(None).is_ok_and(|mask| mask.len() < 2) {
            eprintln!("skipped: a counted thread needs a second CPU in the mask");
            return;
        }
        let parked = Arm::new("parked", 2, || {
            select(b"parked");
            let (ready_tx, ready_rx) = std::sync::mpsc::channel();
            let held: Vec<_> = ["pk-a", "pk-b"]
                .map(|name| {
                    let (tx, rx) = std::sync::mpsc::channel::<()>();
                    let ready = ready_tx.clone();
                    let started = std::thread::Builder::new()
                        .name(name.into())
                        .spawn(move || {
                            worker_started();
                            ready.send(()).ok();
                            rx.recv().ok();
                        });
                    started.expect("a parked thread");
                    tx
                })
                .into();
            ready_rx.iter().take(2).for_each(drop);
            Box::new(move |_| {
                let _parked = &held;
                3
            })
        })
        .expect(3)
        .threads(["pk-a", "pk-b"]);
        let case = case("W1", &[parked], "parked");
        let warm = case.warm.count.expect("a warm count over three threads");
        assert!(warm > 0, "{warm}");
        assert!(case.tasks.len() >= 3, "{:?}", case.tasks);
    }

    #[test]
    fn a_cpu_list_reads_each_kernel_form() {
        for (text, want) in [
            ("3", Some(vec![3])),
            ("3,11\n", Some(vec![3, 11])),
            ("3-4", Some(vec![3, 4])),
            ("0-1,8-9", Some(vec![0, 1, 8, 9])),
            ("", None),
            ("3-x", None),
        ] {
            assert_eq!(cpu_list(text), want, "{text:?}");
        }
        let unreadable = std::env::temp_dir().join("grippo-no-such-cpu-list");
        assert_eq!(read_cpu_list(&unreadable), None);
    }

    #[test]
    fn the_host_field_names_the_pinned_cpu_and_is_empty_where_a_part_is_unreadable() {
        let hybrid =
            "processor\t: 0\nmodel name\t: Core P\n\nprocessor\t: 8\nmodel name\t: Core E\n";
        let arm = "processor\t: 0\nCPU implementer\t: 0x41\nCPU variant\t: 0x3\nCPU part\t: 0xd05\nCPU revision\t: 0\n\n\
                   processor\t: 4\nCPU implementer\t: 0x41\nCPU variant\t: 0x1\nCPU part\t: 0xd0c\nCPU revision\t: 1\n";
        let model = |cpuinfo, cpu| {
            host_fields(Some("bench\n"), cpuinfo, cpu, Some("7.0.0-48-generic\n"))["host"]
                ["cpu_model"]
                .clone()
        };
        let cases = [
            (Some(hybrid), Some(0), "Core P"),
            (Some(hybrid), Some(8), "Core E"),
            (
                Some(arm),
                Some(4),
                "implementer 0x41 variant 0x1 part 0xd0c revision 1",
            ),
            (
                Some(arm),
                Some(0),
                "implementer 0x41 variant 0x3 part 0xd05 revision 0",
            ),
            (Some(hybrid), Some(3), ""),
            (
                Some("processor\t: 0\nCPU implementer\t: 0x41\nCPU part\t: 0xd0c\n"),
                Some(0),
                "",
            ),
            (None, Some(0), ""),
            (Some(hybrid), None, ""),
        ];
        for (cpuinfo, cpu, want) in cases {
            assert_eq!(model(cpuinfo, cpu), json!(want), "{cpuinfo:?} cpu {cpu:?}");
        }
        assert_eq!(
            host_fields(
                Some("bench\n"),
                Some(hybrid),
                Some(0),
                Some("7.0.0-48-generic\n")
            ),
            json!({"host": {"hostname": "bench", "cpu_model": "Core P", "kernel": "7.0.0-48-generic"}})
        );
        assert_eq!(
            host_fields(None, None, None, None),
            json!({"host": {"hostname": "", "cpu_model": "", "kernel": ""}})
        );
        let row = observed("tens", &[]).expect("a clean arm");
        assert_eq!(row["host"], host(None)["host"], "{row}");
    }

    #[test]
    fn the_noise_fields_are_the_tick_deltas_and_absent_without_a_sample() {
        let stat = "cpu  9 9 9 9 9 9 9 9 0 0\ncpu3 100 5 50 1000 20 3 2 1 7 0\ncpu11 10 0 5 400 4 1 0 0 0 0\n";
        assert_eq!(stat_ticks(stat, 3), Some((1181, 161)));
        assert_eq!(stat_ticks(stat, 11), Some((420, 16)));
        assert_eq!(stat_ticks(stat, 4), None);
        assert_eq!(stat_ticks("cpu3 1 2\n", 3), None);
        let at = |total, sibling_busy, sibling| Ticks {
            cpu: 3,
            sibling,
            total,
            sibling_busy,
        };
        let fields = noise_fields(&[at(1000, 50, Some(11))], &[at(1400, 80, Some(11))]);
        assert_eq!(
            fields,
            json!({"cpus": [{"cpu": 3, "sibling_cpu": 11, "interval_ticks": 400, "sibling_busy_ticks": 30}]})
        );
        let alone = noise_fields(&[at(1000, 0, None)], &[at(1200, 0, None)]);
        assert_eq!(
            alone,
            json!({"cpus": [{"cpu": 3, "sibling_cpu": null, "interval_ticks": 200, "sibling_busy_ticks": null}]})
        );
        let other = |total| Ticks {
            cpu: 5,
            sibling: Some(13),
            total,
            sibling_busy: 0,
        };
        let two = noise_fields(
            &[at(1000, 0, None), other(10)],
            &[at(1200, 0, None), other(70)],
        );
        assert_eq!(
            two,
            json!({"cpus": [
                {"cpu": 3, "sibling_cpu": null, "interval_ticks": 200, "sibling_busy_ticks": null},
                {"cpu": 5, "sibling_cpu": 13, "interval_ticks": 60, "sibling_busy_ticks": 0},
            ]})
        );
        assert_eq!(noise_fields(&[], &[]), json!({}));
        assert_eq!(noise_fields(&[at(1000, 0, None)], &[]), json!({}));
        assert_eq!(
            noise_fields(&[at(1000, 0, None), other(1)], &[at(1200, 0, None)]),
            json!({})
        );
        let row = observed("tens", &[]).expect("a clean arm");
        assert!(row.get("cpus").is_none(), "{row}");
        let mut case = built("tens", &[]);
        case.noise = vec![at(1000, 0, None)];
        let done = run(case);
        let why = verify(&done, &done.case.tasks, None).expect_err("no teardown sample");
        assert!(why.contains("/proc/stat"), "{why}");
    }

    #[test]
    fn a_missing_arm_or_tunable_stops_the_run() {
        for (name, env) in [
            ("nope", ENV),
            ("tens", ["glibc", "bench", "", "1000000", "meminfo"]),
            ("tens", ["", "bench", TCACHE, "1000000", "meminfo"]),
            ("tens", ["glibc", "bench", TCACHE, "", "meminfo"]),
            ("tens", ["glibc", "bench", TCACHE, "lots", "meminfo"]),
            ("tens", ["glibc", "bench", TCACHE, "1000000", ""]),
        ] {
            let stopped = std::panic::catch_unwind(|| build_case("W1", &arms(), name, env));
            assert!(stopped.is_err(), "{name} {env:?}");
        }
        let _ = build_case(
            "W1",
            &arms(),
            "tens",
            ["jemalloc", "bench", "", "1000000", "meminfo"],
        );
    }

    #[test]
    fn the_inventory_has_a_line_an_arm_with_its_declaration() {
        let text = inventory("bench", "m::g", &[("W1", "f", arms())], None).expect("declarations");
        let rows: Vec<Value> = text
            .lines()
            .map(|l| {
                serde_json::from_str(l.strip_prefix("BENCH_ROW ").expect("the prefix"))
                    .expect("JSON")
            })
            .collect();
        assert_eq!(rows.len(), 14);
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
        assert_eq!(
            (get(0, "bench_key"), get(2, "bench_key")),
            (json!("m::g::f::tens"), json!("m::g::f::pairs"))
        );
        assert!(
            rows.iter()
                .all(|row| row["interference_sensitive"].is_boolean()),
            "every arm's line carries the key"
        );
        // Row 0 never declares it and counts as sensitive, row 9 declares itself insensitive and cold.
        for (row, resettable, cold, sensitive) in [(0, true, false, true), (9, false, true, false)]
        {
            assert_eq!(
                (
                    get(row, "resettable"),
                    get(row, "cold"),
                    get(row, "interference_sensitive"),
                    get(row, "view_id")
                ),
                (
                    json!(resettable),
                    json!(cold),
                    json!(sensitive),
                    json!("none")
                ),
                "row {row}"
            );
        }
        let cold = |n: usize| {
            let arm = Arm::new("cold", n, || Box::new(|_| 1)).expect(1).cold();
            inventory("bench", "m::g", &[("W1", "f", vec![arm])], None)
        };
        let why = cold(4).expect_err("a cold arm of 4 iterations");
        assert!(
            why.contains("W1/cold") && why.contains("declares 4"),
            "{why}"
        );
        let line = cold(1).expect("a cold arm of one iteration");
        assert!(line.contains(r#""cold":true"#), "{line}");
    }

    #[test]
    fn the_inventory_is_written_whole_through_a_part_file_into_a_created_directory() {
        let dir = std::env::temp_dir().join(format!("grippo-inventory-{}", std::process::id()));
        let home = dir.join("not/yet/there");
        let (instr, proof) = (
            home.join(inventory_name("instr::app")),
            home.join(inventory_name("proof::proof")),
        );
        write_inventory(&instr, "one\n").expect("a created directory");
        write_inventory(&proof, "two\n").expect("a second target in the same home");
        write_inventory(&instr, "three\n").expect("a rewrite");
        assert_eq!(std::fs::read_to_string(&instr).expect("instr"), "three\n");
        assert_eq!(std::fs::read_to_string(&proof).expect("proof"), "two\n");
        let mut names: Vec<String> = std::fs::read_dir(&home)
            .expect("the home")
            .map(|e| {
                e.expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["instr-inventory.jsonl", "proof-inventory.jsonl"]);
        let blocked = dir.join("instr-inventory.jsonl");
        std::fs::create_dir(&blocked).expect("a directory where the file goes");
        assert!(write_inventory(&blocked, "x").is_err());
        std::fs::remove_dir_all(&dir).expect("the temp dir goes");
    }

    #[test]
    fn a_workload_needs_one_control_and_distinct_row_ids_and_bench_keys() {
        let arm = |name: &'static str| Arm::new(name, 1, || Box::new(|_| 0)).expect(0);
        let digested: Vec<Arm> = arms().into_iter().filter(|a| a.name() != "bare").collect();
        assert!(declared("m", &[("W1", "f", digested)]).is_ok());
        let why = declared("m", &[("W1", "f", arms())]).expect_err("an arm with no digest");
        assert!(why.starts_with("W1/bare: no committed"), "{why}");
        // One label over two functions takes its control on one of them.
        let split = vec![
            ("W7", "filters", vec![arm("a").control()]),
            ("W7", "compile", vec![arm("b")]),
        ];
        assert!(declared("m", &split).is_ok());
        for (have, why) in [
            (vec![("W2", "f", vec![arm("plain")])], "needs one"),
            (
                vec![(
                    "W2",
                    "f",
                    vec![Arm::new("loose", 1, || Box::new(|_| 0)).control()],
                )],
                "isn't on the pending list",
            ),
            (
                vec![("W2", "f", vec![arm("a").control(), arm("b").control()])],
                "needs one",
            ),
            (
                vec![
                    ("W2", "f", vec![arm("a").control()]),
                    ("W2", "g", vec![arm("b").control()]),
                ],
                "needs one",
            ),
            (
                vec![("W2", "f", vec![arm("foo-bar").control(), arm("foo_bar")])],
                "share a row id",
            ),
            (
                vec![(
                    "W2",
                    "f",
                    vec![
                        arm("a")
                            .control()
                            .threads(["t"])
                            .interference_sensitive(false),
                    ],
                )],
                "can't be interference-insensitive",
            ),
            (
                vec![
                    ("W2", "f", vec![arm("a").control()]),
                    ("W3", "f", vec![arm("a").control()]),
                ],
                "share the bench key m::f::a",
            ),
        ] {
            let got = declared("m", &have).expect_err("an undeclarable workload");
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
        assert_eq!(tens["view_id"], "none");
        let stopped = std::panic::catch_unwind(|| build_case("W1", &arms(), "blind", ENV));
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
    fn the_fixtures_are_the_variable_then_the_bundle_then_the_checkout_under_cargo() {
        let path = |p: &str| Some(PathBuf::from(p));
        let cases = [
            (path("/v"), path("/b"), path("/c"), "/v"),
            (path("/v"), None, None, "/v"),
            (None, path("/b"), path("/c"), "/b"),
            (None, None, path("/c"), "/c"),
        ];
        for (var, bundle, checkout, want) in cases {
            assert_eq!(fixtures_from(var, bundle, checkout), Ok(want.into()));
        }
        let why = fixtures_from(None, None, None).expect_err("no fixtures");
        assert!(
            why.contains(CORPUS_VAR) && why.contains("beside the executable"),
            "{why}"
        );
        let here = std::env::current_dir().expect("a working directory");
        assert_eq!(
            corpus_dir(Path::new(".")),
            std::fs::canonicalize(&here).map_err(|e| e.to_string())
        );
        for bad in ["/no/such/corpus", file!()] {
            let why = corpus_dir(Path::new(bad)).expect_err(bad);
            assert!(why.contains(CORPUS_VAR) && why.contains(bad), "{why}");
        }
        assert_eq!(inventory_name("instr::app"), "instr-inventory.jsonl");
        assert_eq!(inventory_name("proof::proof"), "proof-inventory.jsonl");
        #[cfg(target_os = "linux")]
        {
            assert!(is_cargo("cargo\n") && is_cargo("cargo"));
            for comm in ["cargo-nextest\n", "gungraun-runner\n", "bash\n", ""] {
                assert!(!is_cargo(comm), "{comm:?}");
            }
        }
    }

    /// Set in a copy of this test executable that [`a_saved_executable_reads_its_bundle_or_stops`]
    /// runs, so [`saved_executable_child`] reports what it resolves.
    const CHILD_VAR: &str = "GRIPPO_HARNESS_SAVED_CHILD";

    #[test]
    fn saved_executable_child() {
        if std::env::var_os(CHILD_VAR).is_some() {
            let checkout = std::env::current_dir().expect("a working directory");
            println!("RESOLVED {:?}", fixtures(&checkout));
        }
    }

    #[test]
    fn a_saved_executable_reads_its_bundle_or_stops() {
        let dir = std::env::temp_dir().join(format!("grippo-harness-saved-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a temp dir");
        let exe = dir.join("saved");
        std::fs::copy(std::env::current_exe().expect("this executable"), &exe).expect("a copy");
        let resolve = || {
            let out = std::process::Command::new(&exe)
                .args(["tests::saved_executable_child", "--exact", "--nocapture"])
                .env(CHILD_VAR, "1")
                .env_remove(CORPUS_VAR)
                .current_dir(&dir)
                .output()
                .expect("the copy runs");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let nothing = resolve();
        assert!(nothing.contains("RESOLVED Err(\"no fixtures"), "{nothing}");
        std::fs::create_dir(dir.join("corpus")).expect("a bundle");
        let bundled = resolve();
        let want = format!("RESOLVED Ok({:?})", dir.join("corpus"));
        assert!(bundled.contains(&want), "{bundled}");
        std::fs::remove_dir_all(&dir).expect("the temp dir goes");
    }

    #[test]
    fn the_counted_process_reads_only_the_variable() {
        assert_eq!(root_from(Some("/v".into())), Ok("/v".into()));
        let why = root_from(None).expect_err("unset");
        assert!(why.contains(CORPUS_VAR), "{why}");
    }

    #[test]
    fn bench_n_replaces_every_count_only_when_it_is_set() {
        for unset in [None, Some("")] {
            assert_eq!(n_override(unset), Ok(None), "{unset:?}");
        }
        assert_eq!(n_override(Some("5000")), Ok(Some(5000)));
        assert_eq!(n_of(Err(std::env::VarError::NotPresent)), Ok(None));
        assert_eq!(n_of(Ok("12".to_owned())), Ok(Some(12)));
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let raw = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            let why = n_of(Err(std::env::VarError::NotUnicode(raw))).expect_err("not UTF-8");
            assert!(why.contains(N_VAR), "{why}");
        }
        for bad in ["0", "-1", "x", "1e6", " 5"] {
            let why = n_override(Some(bad)).expect_err(bad);
            assert!(why.contains(N_VAR) && why.contains(bad), "{why}");
        }
        let rows = |n| -> Vec<Value> {
            inventory("bench", "m::g", &[("W1", "f", arms())], n)
                .expect("declarations")
                .lines()
                .map(|l| {
                    let row = l.strip_prefix("BENCH_ROW ").expect("the prefix");
                    serde_json::from_str::<Value>(row).expect("JSON")
                })
                .collect()
        };
        let declared: Vec<Value> = arms().iter().map(|arm| json!(arm.meta.n)).collect();
        let gate = rows(None);
        let counts: Vec<Value> = gate.iter().map(|row| row["n"].clone()).collect();
        assert_eq!(counts, declared, "unset, the gate's counts stand");
        assert!(
            gate.iter().all(|row| row.get("diagnosis_n").is_none()),
            "unset, no inventory line is marked"
        );
        assert!(
            rows(Some(7))
                .iter()
                .all(|row| if row["cold"] == json!(true) {
                    row["n"] == json!(1) && row.get("diagnosis_n").is_none()
                } else {
                    row["n"] == json!(7) && row["diagnosis_n"] == json!(true)
                }),
            "set, every inventory line but the cold one has the count and the mark"
        );
        let mut case = built("tens", &[]);
        case.meta.diagnosis(3);
        let done = run(case);
        let row = verify(&done, &done.case.tasks, None).expect("a clean diagnosis run");
        let row: Value = serde_json::from_str(row.strip_prefix("BENCH_ROW ").expect("the prefix"))
            .expect("JSON");
        assert_eq!((&row["n"], &row["diagnosis_n"]), (&json!(3), &json!(true)));
        let gate = observed("tens", &[]).expect("a clean arm");
        assert!(gate.get("diagnosis_n").is_none(), "{gate}");
    }

    #[test]
    fn an_arm_whose_output_varies_by_record_graduates_as_one_pass_over_its_records() {
        let pass = |name: &'static str, outputs: [u64; 3]| {
            Arm::batch(name, 4, 3, move || {
                select(name.as_bytes());
                Box::new(move |_| (outputs.iter().sum(), 3))
            })
            .expect(12)
        };
        let arms = [pass("right", [3, 5, 4]), pass("wrong", [3, 5, 9])];
        for (name, clean) in [("right", true), ("wrong", false)] {
            let mut case = build_case("W1", &arms, name, ENV);
            case.tasks = main_only();
            let done = run(case);
            let got = verify(&done, &done.case.tasks, None);
            assert_eq!(got.is_ok(), clean, "{name}: {got:?}");
        }
    }

    #[test]
    fn a_thread_that_exits_during_the_listing_read_is_skipped() {
        assert!(sys::thread_gone(&std::io::Error::from(
            std::io::ErrorKind::NotFound
        )));
        #[cfg(target_os = "linux")]
        assert!(sys::thread_gone(&std::io::Error::from(
            rustix::io::Errno::SRCH
        )));
        assert!(!sys::thread_gone(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
        assert_eq!(
            read_task_file(Path::new("/proc/self/task/4294967295/stat")),
            None
        );
        let directory = std::panic::catch_unwind(|| read_task_file(Path::new("/proc/self/task")));
        assert!(directory.is_err(), "a read error that isn't an exit fails");
        let churn = std::thread::spawn(|| {
            for _ in 0..300 {
                std::thread::spawn(|| {}).join().ok();
            }
        });
        for _ in 0..300 {
            assert!(tasks().contains_key(&sys::current_tid()));
        }
        churn.join().expect("the churn ends");
    }

    #[test]
    fn a_second_throwaway_warm_in_one_setup_stops_it() {
        DECLARED.with_borrow_mut(|declared| *declared = Declared::new());
        record_throwaway(Some(5));
        let stopped = std::panic::catch_unwind(|| record_throwaway(Some(7)));
        assert!(
            stopped.is_err(),
            "the second warm replaced the first's count"
        );
        assert_eq!(
            DECLARED.with_borrow(|declared| declared.throwaway_count),
            Some(5)
        );
    }

    #[test]
    fn a_throwaway_warm_that_changes_the_threads_stops_setup() {
        let reads = std::cell::Cell::new(0);
        let spawns = || {
            reads.set(reads.get() + 1);
            let mut tasks = main_only();
            if reads.get() > 1 {
                tasks.insert(7, task("spawned", 9));
            }
            tasks
        };
        let why = throwaway(|| {}, &spawns, false).expect_err("a thread started");
        assert!(why.contains("changed the threads"), "{why}");
        assert_eq!(throwaway(|| {}, &main_only, false), Ok(None));
    }

    /// The verb reads its counter floor from `setup_only::bare` and asserts `setup_only::burnt` equals it.
    #[test]
    fn the_proof_bench_keeps_the_bare_and_burnt_ids() {
        let proof = include_str!("../benches/proof.rs");
        assert!(
            proof.contains(r#"["bare", "burnt"]"#),
            "the setup-only arms are no longer named bare and burnt"
        );
        for id in ["bare", "burnt"] {
            let attribute = format!(r#"#[bench::{id}("{id}")]"#);
            assert!(proof.contains(&attribute), "setup_only lost {attribute}");
        }
        for key in [
            "fn setup_only(",
            r#""proof::proof""#,
            r#"("P3", "setup_only""#,
        ] {
            assert!(proof.contains(key), "the bench key lost {key}");
        }
    }
}
