#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/speed_gate.py
# Purpose:   Say whether a step of work may land: right answers first, then its speed
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Say whether a step of work may land: right answers first, then its speed.

    speed_gate.py take v0.5.10 ~/gate/v0.5.10 --inputs .
    speed_gate.py step ~/gate/s1 --last ~/gate/v0.5.10 --release ~/gate/v0.5.10
    speed_gate.py step ~/gate/s2 --last ~/gate/s1 --release ~/gate/v0.5.10 --quick

Run directories share one parent, where every tree builds. Instructions and
allocations are counted in parallel, a process a CPU on all but two. A row a step
would report is first counted again on both sides, because a process's hash seeds
move some rows by several percent, and its finding gives the spread of those counts.
A part is one bench, saved after every arm, so a stopped run goes on from there. CPU time is held only between runs taken with
`--cpu-time`. The W rows always record it, as the frozen list asks. `RUN/gate.txt`
holds every finding. Exit 0 or 1, and 1 where a part, a listed row or a baseline a
row is held to has no figure. A quick step's untouched parts are the last step's, and
a full step into the same directory counts them.

Two runs compare only on one corpus. `--inputs TREE` counts an earlier release's library
on TREE's bench code, corpus and patched crates, and a row that library can't run has no baseline.

Every run is counted from one directory, `at` beside the run directories, in one
environment, as the length of either moves a count. So one gate runs under a
parent at a time.
"""

import argparse
import bisect
import contextlib
import csv
import dataclasses
import hashlib
import json
import math
import os
import queue
import re
import shutil
import statistics
import subprocess
import sys
import time
import tomllib
from collections import Counter
from collections.abc import (
    Callable,
    Collection,
    Generator,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import bench_optimised as bo
import bench_rows as br
import bench_vs_crates as bv
import success_table as st

# Percent over the baseline's figure: reported above the first, failed above the second.
# Instructions decide: CPU time on a shared host varies by a third, so it never fails.
LIMITS = {
    "instructions": (2.0, 5.0),
    "CPU time": (15.0, math.inf),
    "allocations": (2.0, 5.0),
    "bytes allocated": (2.0, 5.0),
}
# The figure an exception names for a row that was taken out on purpose.
GONE = "gone"
# Faster than this is reported too, because a check that stopped working looks faster.
FASTER_PCT = 5.0
# A core clock that moved more than this leaves CPU time unread.
CLOCK_PCT = 5.0
SHOWN = 40
UNREAD = "CPU time not read"
# The crate that picks each bench's records out of the corpus.
TESTKIT = "crates/grippo-testkit"
# The test data `instr_text` and `instr_scrub` read as well.
FIXTURES = "tests/fixtures"
# The Rust tests of a crate, which no bench builds.
TEST_SOURCE = re.compile(
    r"crates/[^/]+/(?:(?:src/(?:.*/)?)?tests/.*|src/(?:.*/)?(?:tests|\w+_tests?))\.rs"
)
# The `[patch.crates-io]` table of a workspace manifest.
PATCHES = re.compile(r"^\[patch\.crates-io\]\n(?:(?!\[).*\n)*", re.MULTILINE)
# The most instructions a counted run retires past its setup, about 2 s on the
# slower cores of the bench host.
CAP = 15_000_000_000
# The fewest iterations counted, for an arm whose iteration builds its patterns.
HANDFUL = 5
# Instructions the sizing probe's window holds before its figure is believed.
TRUSTED = 50_000_000
# The instructions a comparison's cheapest arm is counted over. The count of a
# run's setup varies by up to 460,000, which is under 0.1% of this.
WINDOW = 600_000_000
# The fewest calls allocations are read over, where N runs that far.
ALLOC_N = 1000
# The counts a row a step would report gets on each side. The noisiest row moves by 6%
# between counts.
REPEATS = 7
# The front of a Gungraun arm's name, as the app harness lists it.
APP = "instr::app::"
# The Gungraun runner the caller chose, as `staged` clears the environment.
RUNNER = os.environ.get("GUNGRAUN_RUNNER")


# The limit in percent and the reason of each figure of a row let past its own limit.
type Excused = dict[tuple[str, str], tuple[float, str]]


@dataclasses.dataclass(slots=True)
class Run:
    """One run directory: how it was counted, its rows and the parts that failed.

    `unfinished` is the arms each part lists and never counted, and `again` the repeated
    counts of a row, by figure.
    """

    meta: dict
    rows: dict[str, st.Reading]
    why: dict[str, str] = dataclasses.field(default_factory=dict)
    inherited: dict[str, str] = dataclasses.field(default_factory=dict)
    unfinished: dict[str, list[str]] = dataclasses.field(default_factory=dict)
    again: dict[str, dict[str, list[float]]] = dataclasses.field(default_factory=dict)


def part(bench: str) -> str:
    """Return the part a listed bench is counted in."""
    return st.source_of(f"{bench}/")


def digests(tree: Path) -> dict[str, str]:
    """Return the digest of every file of `tree` that a build reads."""
    roots = ("crates", ".cargo", "Cargo.toml", "Cargo.lock", FIXTURES)
    paths = [p for r in roots for p in (tree / r, *(tree / r).rglob("*"))]
    return {
        p.relative_to(tree).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()[:16]
        for p in paths
        if p.is_file() and "target" not in p.relative_to(tree).parts
    }


def input_paths(tree: Path) -> tuple[str, ...]:
    """Return every file and directory the rows a gate counts take their input from."""
    listed = [r for r in br.read_list(tree / br.LIST) if r.suite == "table"]
    return tuple(sorted({TESTKIT, *(path for row in listed for path in row.inputs)}))


def give_inputs(src: Path, tree: Path) -> None:
    """Put the bench code, corpus and patched crates of `tree` in place of `src`'s.

    A patch says how a rival is built, so both trees build the same rivals.
    """
    given, place = (root / "Cargo.toml" for root in (tree, src))
    if patches := PATCHES.search(given.read_text(encoding="utf-8")):
        rest = PATCHES.sub("", place.read_text(encoding="utf-8")).rstrip("\n")
        place.write_text(f"{rest}\n\n{patches[0]}", encoding="utf-8", newline="\n")
    for path in input_paths(tree):
        given, place = tree / path, src / path
        if given.is_dir():
            shutil.rmtree(place, ignore_errors=True)
            shutil.copytree(given, place, copy_function=shutil.copyfile)
        else:
            place.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(given, place)


def load(run: Path) -> Run:
    """Read a run directory."""
    taken = st.load(run)
    meta = json.loads((run / "meta.json").read_text(encoding="utf-8"))
    unfinished = {}
    for path in sorted((run / "before").glob("*.json")):
        saved = json.loads(path.read_text(encoding="utf-8"))
        done = set(saved.get("done") or ())
        if left := [arm for arm in saved.get("arms") or () if arm not in done]:
            unfinished[path.stem] = left
    return Run(meta, taken.rows, taken.why, taken.inherited, unfinished)


@dataclasses.dataclass(slots=True)
class Part:
    """One part's file, saved after every arm so a stopped run goes on from it.

    `inherited` names the run a quick step took it from uncounted, and `named` the row
    of each Gungraun arm.
    """

    path: Path
    rev: str = ""
    why: str = ""
    inherited: str = ""
    arms: list[str] | None = None
    named: dict[str, str] = dataclasses.field(default_factory=dict)
    done: list[str] = dataclasses.field(default_factory=list)
    rows: dict[str, dict] = dataclasses.field(default_factory=dict)
    sizes: dict[str, int] = dataclasses.field(default_factory=dict)

    @classmethod
    def read(cls, path: Path) -> "Part":
        """Return the part saved at `path`, or an empty one.

        A row with no figure isn't done, so the next take counts it again.
        """
        text = path.read_text(encoding="utf-8") if path.exists() else "{}"
        part = cls(path, **st.held(cls, json.loads(text)))
        pairs = zip(part.done, part.rows.items(), strict=True)
        counted = [(arm, row) for arm, row in pairs if row[1]["warm"] is not None]
        part.done = [arm for arm, _ in counted]
        part.rows = dict(row for _, row in counted)
        return part

    @property
    def name(self) -> str:
        """Return the part's name."""
        return self.path.stem

    def left(self) -> list[str]:
        """Return the arms still to count."""
        done = set(self.done)
        return [a for a in self.arms or [] if a not in done]

    def row(self, arm: str) -> str:
        """Return the row name of an arm."""
        return self.named.get(arm, f"{self.name}/{arm}")

    def keep(self, arm: str, row: str, got: st.Reading) -> None:
        """Add one arm's row and write the file whole, so a stop leaves the last one."""
        self.rows[row] = dataclasses.asdict(got)
        self.done.append(arm)
        self.save()

    def save(self) -> None:
        """Write the file."""
        record = dataclasses.asdict(self)
        del record["path"]
        new = self.path.with_suffix(".tmp")
        new.write_text(json.dumps(record, indent=1), encoding="utf-8", newline="\n")
        new.replace(self.path)

    def comparisons(self) -> dict[str, list[str]]:
        """Return the arms under each key that shares an N."""
        arms = self.arms or []
        if self.name == "app":
            return {f"app/{arm}": [arm] for arm in arms}
        rows = [self.row(arm) for arm in arms]
        return {
            key: [row.partition("/")[2] for row in group]
            for key, group in st.sized_together(rows).items()
        }


def free_cpus(jobs: int, cpu_time: bool) -> list[str]:
    """Return the CPUs to count on, a process each: all but two, or `jobs` of them.

    `cpu_time` takes one performance core: time read beside other work is noise.
    """
    cpus = sorted(os.sched_getaffinity(0))
    if cpu_time:
        return [st.hybrid_pin() or str(cpus[-1])]
    return [str(c) for c in (cpus[2:] or cpus)[: jobs or None]]


def pooled[T, R](
    jobs: Sequence[T],
    cpus: Sequence[str],
    work: Callable[[T, str], R],
    alone: Sequence[T] = (),
) -> Iterator[R]:
    """Yield `work(job, cpu)` as each job ends, one job a CPU at a time.

    The `alone` jobs run beside them, one after another, with no CPU of their own.
    """
    free: queue.SimpleQueue[str] = queue.SimpleQueue()
    for cpu in cpus:
        free.put(cpu)

    def pinned(job: T) -> R:
        cpu = free.get()
        try:
            return work(job, cpu)
        finally:
            free.put(cpu)

    with ThreadPoolExecutor(len(cpus)) as pool, ThreadPoolExecutor(1) as single:
        running = [pool.submit(pinned, job) for job in jobs]
        running += [single.submit(work, job, "") for job in alone]
        for done in as_completed(running):
            yield done.result()


def sized(costs: Sequence[float], window: int = WINDOW) -> int:
    """Return the N a comparison shares, from each arm's instructions an iteration.

    N gives the cheapest arm `window` instructions, unless that takes the dearest
    arm past CAP. The first fifth of N is unread warm-up: 200 calls at least while
    they cost the dearest arm no more than 1e9 instructions.
    """
    need = window / min(costs)
    room = CAP / max(costs)
    floor = st.N_MIN if st.N_MIN * max(costs) <= st.WINDOW else HANDFUL
    return int(max(min(need, room, st.N_MAX), floor))


def probe(exe: Path, arm: str, args: argparse.Namespace) -> float:
    """Return the instructions of one iteration of an arm past its warm fifth."""
    n = 10
    while True:
        low = st.counted(exe, arm, n // st.WARM, args)[st.INSTR]
        grew = st.counted(exe, arm, n, args)[st.INSTR] - low
        if grew >= TRUSTED or n >= st.N_MAX // 10:
            return max(grew / (n - n // st.WARM), 1.0)
        # A window this narrow is noise, so the next is ten times wider or more.
        n = min(int(n * max(10, 1.2 * TRUSTED / max(grew, 100_000))), st.N_MAX)


def first_calls(arms: Iterable[str]) -> bool:
    """Say whether `arms` are read at an N of 1, the first call of a fresh process."""
    return all(arm.endswith("-first") for arm in arms)


def alloc_n(n: int) -> int:
    """Return the iterations allocations are read over, a tenth of N."""
    return min(n, max(n // 10, ALLOC_N))


@contextlib.contextmanager
def staged(run_dir: Path) -> Generator[Path]:
    """Yield the one directory runs are counted from, holding `run_dir`'s binaries.

    A count moves by up to 2% with the length of the paths and the environment a
    process starts with, so both are the same for every run.
    """
    at = run_dir.parent / "at"
    # A directory without the gate's own file is someone else's, or the run itself.
    if at.is_symlink() or (at.exists() and not (at / st.OURS).is_file()):
        sys.exit(
            f"{at} isn't the gate's to clear: move it, or name the run another way"
        )
    shutil.rmtree(at, ignore_errors=True)
    at.mkdir(parents=True)
    (at / st.OURS).touch()
    home = Path.home()
    tier = os.environ.get("GRIPPO_CORPUS") or home / ".cache/grippo-corpus"
    (at / "tier").symlink_to(tier)
    binaries = run_dir / "bin/before"
    shutil.copytree(binaries, at, copy_function=os.link, dirs_exist_ok=True)
    held = dict(os.environ)
    os.environ.clear()
    os.environ["HOME"] = str(home)
    os.environ["PATH"] = f"{home}/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
    os.environ["GRIPPO_CORPUS"] = str(at / "tier")
    try:
        with contextlib.chdir(at):
            yield at
    finally:
        os.environ.clear()
        os.environ.update(held)


def example_row(exe: Path, arm: str, n: int, args: argparse.Namespace) -> st.Reading:
    """Count an arm's `n` iterations less a warm fifth of them, none where `n` is 1."""
    warm = n // st.WARM
    base = st.counted(exe, arm, warm, args)
    full = st.counted(exe, arm, n, args)
    span = n - warm
    clock = full["task-clock"] - base["task-clock"]
    got = st.Reading(
        warm=(full[st.INSTR] - base[st.INSTR]) / span,
        n=n,
        cpu_ns=max(clock, 0) / span,
        ghz=(full["cycles:u"] - base["cycles:u"]) / clock if clock > 0 else None,
    )
    got.allocs, got.alloc_bytes = st.allocated(exe, arm, alloc_n(n), args.shim)
    return got


def app_row(at: Path, arm: str, n: int) -> st.Reading:
    """Return the figures of the Gungraun arm `function::id` counted over `n` iterations."""
    env = {k: v for k, v in os.environ.items() if k != "GRIPPO_CORPUS"}
    # The harness counts BENCH_N iterations in place of the arm's own.
    env["BENCH_N"] = str(n)
    # A binary built without the variable looks for its runner on PATH.
    if RUNNER:
        env["PATH"] = f"{Path(RUNNER).parent}:{env['PATH']}"
    home = at / "gungraun-home"
    cmd = [str(at / "app"), "--bench", *st.GUNGRAUN_ARGS]
    cmd += ["--home", str(home), "--workspace-root", str(at), f"{APP}{arm}"]
    try:
        lines = bo.run(cmd, capture=True, env=env).splitlines()
    except subprocess.CalledProcessError as stop:
        return st.Reading(why=st.failure(stop))
    n_of = st.inventory_n(home / "instr-inventory.jsonl")
    rows = st.gungraun_rows(lines, n_of)
    return next(iter(rows.values()), st.Reading(why="no Gungraun row"))


def build(
    part: Part, src: Path, run: Path, features: Mapping[str, str], out: Path
) -> None:
    """Build a part under `out`, save its binary in the run and list its arms."""
    bins = run / "bin/before"
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / "target"))
    env["CARGO_BUILD_BUILD_DIR"] = str(out / "build")
    part.why, verb = "", "build"
    try:
        if part.name == "app":
            exe = st.build_gungraun(src, bins, env)
            verb = "run"
            listing = bo.run([str(exe), "--bench", "--list"], capture=True)
            part.arms = [
                line.removeprefix(APP).removesuffix(": benchmark")
                for line in listing.splitlines()
                if line.endswith(": benchmark")
            ]
            source = (src / br.APP / "main.rs").read_text(encoding="utf-8")
            rows = map("/".join, br.app_arms(source, listing))
            part.named = dict(zip(part.arms, rows, strict=True))
        elif part.name == "vs_crates":
            exe = st.build_bench(src, "grippo", "vs_crates", "grok", env)
            verb = "run"
            shutil.copy2(exe, bins / part.name)
            part.arms = bv.arms(exe, "")
            listing = st.check_listing(exe)
            (bins / "vs_crates.check").write_text(listing, encoding="utf-8")
        else:
            exe = bo.build_example(part.name, features[part.name], cwd=src, out=out)
            verb = "run"
            shutil.copy2(exe, bins / part.name)
            # Listing the arms runs the example's answer checks.
            part.arms = bo.arms(exe, "")
    except (
        subprocess.CalledProcessError,
        SystemExit,
        KeyError,
        OSError,
        ValueError,
    ) as stop:
        part.why = f"did not {verb} on before: {st.failure(stop)}"
    part.save()


def count(
    parts: Sequence[Part], at: Path, sizes: dict[str, int], args: argparse.Namespace
) -> None:
    """Size the comparisons that have no N, then count every arm left, saving each.

    The binaries are those staged `at`.
    """
    cpus = free_cpus(args.jobs, args.cpu_time)
    tiers: dict[str, str] = {}
    if (at / "vs_crates.check").exists():
        tiers = st.parse_check((at / "vs_crates.check").read_text(encoding="utf-8"))

    def pin(cpu: str) -> argparse.Namespace:
        return argparse.Namespace(**(vars(args) | {"pin": cpu}))

    def cost(job: tuple[Part, str, str], cpu: str) -> tuple:
        part, _, arm = job
        if part.name == "app":
            # The harness counts the iterations alone, with the setup left out.
            got = app_row(at, arm, 10)
            return job, None if got.warm is None else max(got.warm, 1.0), got.why
        try:
            return job, probe(at / part.name, arm, pin(cpu)), ""
        except st.Unreadable as stop:
            return job, None, str(stop)

    def read(job: tuple[Part, str, str], cpu: str) -> tuple:
        part, key, arm = job
        row = part.row(arm)
        if part.name == "app":
            got = app_row(at, arm, sizes[key])
        else:
            try:
                got = example_row(at / part.name, arm, sizes[key], pin(cpu))
            except st.Unreadable as stop:
                got = st.Reading(why=str(stop))
        # The list asks a time of every W row, compared or not.
        if not args.cpu_time and part.name != "app":
            got.cpu_ns = got.ghz = None
        got.tier = tiers.get(row, "")
        return job, row, got

    def split(found: list) -> tuple[list, list]:
        """Return the jobs for the CPUs, then the app jobs, which run beside them.

        With CPU time read the app jobs take the one CPU in turn with the rest.
        """
        apart = [j for j in found if j[0].name == "app" and not args.cpu_time]
        return [j for j in found if j[0].name != "app" or args.cpu_time], apart

    start = time.monotonic()
    listed = [(part, *item) for part in parts for item in part.comparisons().items()]
    sizes |= {key: 1 for _, key, arms in listed if first_calls(arms)}
    # Every arm of an unsized key is probed, the counted ones too, as they share its N.
    jobs, apart = split(
        [
            (part, key, arm)
            for part, key, arms in listed
            if key not in sizes and set(arms) & set(part.left())
            for arm in arms
        ]
    )
    probes: dict[str, list] = {}
    unprobed = Counter(key for _, key, _ in [*jobs, *apart])
    for (part, key, arm), found, why in pooled(jobs, cpus, cost, apart):
        if found:
            probes.setdefault(key, []).append(found)
        elif arm in part.left():
            part.keep(arm, part.row(arm), st.Reading(why=why))
        unprobed[key] -= 1
        # An N is saved with its last probe, so a stopped run sizes it once. A W arm's
        # cost an iteration moves with N, as its sink holds what it reads, and settles
        # by the count CAP allows.
        if not unprobed[key] and key in probes:
            sizes[key] = sized(probes[key], CAP if part.name == "app" else WINDOW)
            part.sizes[key] = sizes[key]
            part.save()
    print(
        f"sized {len(probes)} comparisons in {time.monotonic() - start:.0f} s",
        file=sys.stderr,
    )

    start = time.monotonic()
    jobs, apart = split(
        [
            (part, key, arm)
            for part, key, arms in listed
            for arm in arms
            if arm in part.left()
        ]
    )
    for (part, key, arm), row, got in pooled(jobs, cpus, read, apart):
        part.sizes[key] = sizes[key]
        part.keep(arm, row, got)
        if not part.left():
            print(f"{part.name}: {len(part.done)} arms counted", file=sys.stderr)
    print(
        f"counted {len(jobs) + len(apart)} arms in {time.monotonic() - start:.0f} s",
        file=sys.stderr,
    )


def recount(run_dir: Path, run: Run, rows: set[str], jobs: int) -> None:
    """Count `rows` of a run REPEATS times again, on the binaries it kept.

    Each figure becomes the median of its counts, on the run judged and on one it's
    held to alike, and `run.again` keeps them all. A row that can't be counted again
    loses its figure.
    """
    arms: dict[str, str] = {}
    for name in {st.source_of(row) for row in rows & run.rows.keys()}:
        held = Part.read(run_dir / "before" / f"{name}.json")
        if (run_dir / "bin/before" / name).exists():
            arms |= dict(zip(held.rows, held.done, strict=True))
    held = sorted(r for r in rows & arms.keys() if run.rows[r].warm is not None)
    if not held:
        return
    shim = run_dir.parent / "alloc_count.so"

    def once(row: str, cpu: str) -> dict[str, float | None]:
        source, got, arm = st.source_of(row), run.rows[row], arms[row]
        if source == "app":
            new = app_row(at, arm, got.n)
        else:
            args = argparse.Namespace(pin=cpu, tcache=bo.TCACHE, shim=shim)
            new = example_row(at / source, arm, got.n, args)
        if new.warm is None:
            raise st.Unreadable(new.why)
        return {name: getattr(new, name) for name in ("warm", "allocs", "alloc_bytes")}

    def again(row: str, cpu: str) -> None:
        try:
            seen = [once(row, cpu) for _ in range(REPEATS)]
        except st.Unreadable as stop:
            run.rows[row].warm, run.rows[row].why = None, f"counted again: {stop}"
            return
        run.again[row] = {
            name: [one[name] for one in seen]
            for name in seen[0]
            if seen[0][name] is not None
        }

    apart = [r for r in held if st.source_of(r) == "app"]
    pooled_rows = [r for r in held if r not in apart]
    cpus = free_cpus(jobs, False)
    with staged(run_dir) as at:
        for _ in pooled(pooled_rows, cpus, again, apart):
            pass
    st.settle(run.rows, run.again)


def inherit(last: Path, run: Path, parts: Iterable[str]) -> None:
    """Copy `parts` of the `last` run into `run`, marked with the run that counted them."""
    for name in parts:
        held = last / "before" / f"{name}.json"
        binary = last / "bin/before" / name
        if held.exists():
            record = json.loads(held.read_text(encoding="utf-8"))
            record["inherited"] = record.get("inherited") or last.name
            text = json.dumps(record, indent=1)
            copy = run / "before" / held.name
            copy.write_text(text, encoding="utf-8", newline="\n")
        if binary.exists():
            shutil.copy2(binary, run / "bin/before")
        if name == "app" and binary.exists():
            kept = run / "bin/before/corpus"
            shutil.copytree(binary.with_name("corpus"), kept, dirs_exist_ok=True)


def take(
    spec: str,
    run: Path,
    parts: set[str],
    earlier: Sequence[Path],
    jobs: int = 0,
    cpu_time: bool = False,
    inputs: Path | None = None,
    uncounted: Collection[str] = (),
) -> None:
    """Count `parts` of the tree `spec` names into `run`, skipping the arms it holds.

    Each row runs the iterations the first of the `earlier` runs to hold it ran, on the
    bench code and corpus of the `inputs` tree where one is given. The `uncounted` parts
    come from the last of them.
    """
    src = run.parent / "src"
    shim = run.parent / "alloc_count.so"
    args = argparse.Namespace(tcache=bo.TCACHE, shim=shim, jobs=jobs, cpu_time=cpu_time)
    os.environ["CARGO_TARGET_DIR"] = str(run.parent / "target")
    os.environ.pop("CARGO_BUILD_BUILD_DIR", None)
    # A bench newer than the library can leave code unused, which isn't the count's to fail.
    os.environ["CARGO_BUILD_WARNINGS"] = "warn"
    os.environ.setdefault("GRIPPO_CORPUS", str(Path.home() / ".cache/grippo-corpus"))
    rev = st.populate(src, spec)
    if inputs:
        give_inputs(src, inputs)
    record: dict[str, object] = dict(st.toolchain(src) | st.corpora(src))
    record["inputs"] = br.input_digest(src, input_paths(inputs or src))
    record["files"] = digests(src)
    if cpu_time:
        record["cpu_time"] = True
    run.mkdir(parents=True, exist_ok=True)
    meta = run / "meta.json"
    # It moves no count, so a run saved without it goes on.
    given = {"given": inputs is not None}
    if meta.exists():
        saved = json.loads(meta.read_text(encoding="utf-8"))
        if saved | given != record | given:
            sys.exit(f"{run} holds another tree or host: name a new run directory")
    record |= given
    meta.write_text(json.dumps(record), encoding="utf-8", newline="\n")
    bins = run / "bin/before"
    bins.mkdir(parents=True, exist_ok=True)
    (run / "before").mkdir(exist_ok=True)
    if uncounted:
        inherit(earlier[-1], run, uncounted)
    held = [Part.read(run / "before" / f"{name}.json") for name in sorted(parts)]
    held = [Part(p.path, sizes=p.sizes) if p.inherited else p for p in held]
    todo = [p for p in held if p.arms is None or p.why or p.left()]
    if not todo:
        return
    source = br.ROOT / "scripts/alloc_count.c"
    bo.run(["cc", "-shared", "-fPIC", "-O2", "-o", str(shim), str(source)])

    start = time.monotonic()
    features = st.examples(inputs or src)
    unbuilt = [
        p for p in todo if p.arms is None or p.why or not (bins / p.name).exists()
    ]
    for part in unbuilt:
        part.rev = rev

    width = len(free_cpus(jobs, False))
    order = sorted([*features, "vs_crates"])

    def slot(part: Part) -> int:
        # The app bench's link is the longest build, so it has a slot of its own.
        if part.name == "app" or width == 1:
            return width - 1
        return bisect.bisect_left(order, part.name) % (width - 1)

    def make(at: int) -> None:
        # A part builds in one directory take after take, which keeps what it built.
        # The names are of one length, so no count moves with the path.
        for part in unbuilt:
            if slot(part) == at:
                build(part, src, run, features, run.parent / f"build{at:02}")

    with ThreadPoolExecutor(width) as pool:
        list(pool.map(make, range(width)))
    print(
        f"built {len(unbuilt)} parts in {time.monotonic() - start:.0f} s",
        file=sys.stderr,
    )

    sizes: dict[str, int] = {}
    for other in earlier:
        sizes = st.load(other).sizes | sizes
    for part in held:
        sizes |= part.sizes
    with staged(run) as at:
        count([p for p in todo if not p.why], at, sizes, args)


def unheld(now: Run, base: Run, label: str, parts: set[str]) -> list[str]:
    """Return the rows of `now` that `base` should hold a figure for and doesn't.

    A bench the base's tree didn't have and an arm added to one it did have none. Nor
    has a row that a library taken on this run's inputs can't run.
    """
    given = base.meta.get("given") and base.meta["inputs"] == now.meta.get("inputs")
    benches = {st.source_of(row) for row in base.rows}
    found = []
    for name in sorted(parts & {st.source_of(row) for row in now.rows}):
        apart = {"vs_crates": br.VS_CRATES, "app": br.APP / "main.rs"}
        source = apart.get(name, br.EXAMPLES / f"{name}.rs")
        # Asked for a bench its tree never had, a run keeps the reason it built none.
        if source.as_posix() not in base.meta.get("files", (source.as_posix(),)):
            continue
        if why := base.why.get(name):
            if not (given and st.UNRUN.search(why)):
                found.append(f"no baseline: {name} in the {label} run: {why}")
        elif name not in benches:
            found.append(f"no baseline: the {label} run didn't count {name}")
        elif left := base.unfinished.get(name):
            stopped = f"stopped inside {name}, {len(left)} arms short, first {left[0]}"
            found.append(f"no baseline: the {label} run {stopped}")
    for row, got in sorted(now.rows.items()):
        was = base.rows.get(row)
        if was is None or got.warm is None or st.source_of(row) not in parts:
            continue
        if was.warm is None:
            if not (given and st.UNRUN.search(was.why)):
                found.append(f"no baseline: {row} in the {label} run: {was.why}")
        elif was.n != got.n:
            count = f"{got.n} iterations and {was.n} in the {label} run"
            found.append(f"not comparable: {row} was counted over {count}")
    return found


def broken(
    now: Run,
    bases: Mapping[str, Run],
    listed: Sequence[br.Listed],
    root: Path,
    parts: set[str],
    excused: Excused,
) -> list[str]:
    """Return the wrong answers and lost rows and figures, which fail at any speed."""
    found = [
        f"no rows: {p}: {why.replace(' on before', '')}"
        for p, why in now.why.items()
        if p in parts
    ]
    rows = {r: g for r, g in now.rows.items() if st.source_of(r) in parts}
    failed = sorted(r for r, g in rows.items() if g.warm is None)
    found += [f"no figure: {r}: {rows[r].why}" for r in failed]
    held = [
        r
        for r in listed
        if r.suite == "table"
        and part(r.bench) in parts - set(now.why)
        and f"{r.bench}/{r.arm}" not in failed
    ]
    cells: br.Rows = {
        (row.partition("/")[0], row.partition("/")[2]): {
            "after": st.shown(got.warm),
            "elapsed_after_ns": st.shown(got.cpu_ns),
        }
        for row, got in rows.items()
        if got.warm is not None
    }
    only = frozenset(r.bench for r in held)
    found += br.check(held, {"table": cells}, root, ["table"], only)
    for label, base in bases.items():
        found += unheld(now, base, label, parts)
    for label, run in {"this": now, **bases}.items():
        counted = {k: run.meta.get(k) for k in st.SAME}
        if counted != {k: now.meta.get(k) for k in st.SAME}:
            found.append(f"not comparable: the {label} run was counted as {counted}")
        for row, got in run.rows.items():
            if st.source_of(row) not in parts or got.warm is None:
                continue
            # Gungraun counts the W rows, and perf there gives no allocation figure.
            if got.allocs is None and st.source_of(row) != "app":
                found.append(f"missing figure: {row} has no allocations in {label} run")
            if (
                row not in now.rows
                and st.source_of(row) not in now.why
                and (row, GONE) not in excused
            ):
                found.append(f"row gone: {row} is in the {label} run and not this one")
    return found


# The `Reading` field of each figure a row's repeated counts give.
AGAIN = {
    "instructions": "warm",
    "allocations": "allocs",
    "bytes allocated": "alloc_bytes",
}


def reworked(
    now: Run, base: Run, listed: Sequence[br.Listed], parts: set[str]
) -> list[str]:
    """Return the benches whose own files, inputs included, differ between two runs."""
    new, old = (run.meta.get("files", {}) for run in (now, base))
    moved = {f for f in new.keys() | old.keys() if new.get(f) != old.get(f)}
    return sorted(
        {
            row.bench
            for row in listed
            if row.suite == "table"
            and part(row.bench) in parts
            and any(f == i or f.startswith(f"{i}/") for f in moved for i in row.inputs)
        }
    )


def noise(now: Run, base: Run, row: str, figure: str) -> str:
    """Return how far a figure's repeated counts range, the wider side, as text."""
    ranges = [
        100 * (max(seen) - min(seen)) / statistics.median(seen)
        for run in (now, base)
        if (seen := run.again.get(row, {}).get(AGAIN.get(figure, "")))
        and statistics.median(seen)
    ]
    return f", counts range {max(ranges):.1f}%" if ranges else ""


def speeds(
    now: Run,
    base: Run,
    label: str,
    parts: set[str],
    excused: Excused,
) -> list[tuple[bool, str]]:
    """Hold each row to the `base` run, returning whether each finding fails it."""
    found: list[tuple[bool, str]] = []
    # Another engine's arm moves with the code around it, never with grippo's speed.
    others = st.other_engines(now.rows)

    def say(fails: bool, text: str) -> None:
        if fails and row in others:
            fails, text = False, f"{text}, another engine's arm"
        kind = "FAIL" if fails else "report"
        found.append((fails, f"{kind:6} {row:40} vs {label:7} {text}"))

    # A time read beside other counts is noise.
    clocked = now.meta.get("cpu_time") and base.meta.get("cpu_time")
    for row, got in sorted(now.rows.items()):
        was = base.rows.get(row)
        if st.source_of(row) not in parts or was is None or was.warm is None:
            continue
        figures = [
            ("instructions", was.warm, got.warm),
            ("allocations", was.allocs, got.allocs),
            ("bytes allocated", was.alloc_bytes, got.alloc_bytes),
        ]
        clock = st.delta(was.ghz, got.ghz)
        if not clocked or was.cpu_ns is None or got.cpu_ns is None:
            pass
        elif clock is not None and abs(clock) <= CLOCK_PCT:
            figures.append(("CPU time", was.cpu_ns, got.cpu_ns))
        else:
            say(False, f"{UNREAD}: clock {was.ghz or 0:.2f} -> {got.ghz or 0:.2f} GHz")
        if was.allocs == 0 and got.allocs:
            size = f"{got.alloc_bytes:.3g} bytes an iteration"
            say(True, f"new allocation: 0 -> {got.allocs:.3g} blocks, {size}")
        for name, before, after in figures:
            change = st.delta(before, after)
            if change is None:
                continue
            report, fail = LIMITS[name]
            text = f"{name} {before:.1f} -> {after:.1f}, {change:+.1f}%"
            text += noise(now, base, row, name)
            limit, why = excused.get((row, name), (0.0, ""))
            if change >= max(fail, limit):
                say(True, text + (f", past its excused {limit:g}%" if why else ""))
            elif change > report:
                say(False, text + (f", excused: {why}" if change >= fail else ""))
            elif change < -max(FASTER_PCT, report) and name in (
                "instructions",
                "CPU time",
            ):
                say(False, f"{text}, faster: check it still does its work")
    return found


def verdict(
    problems: Sequence[str], found: Sequence[tuple[bool, str]]
) -> tuple[str, int]:
    """Return the short table with its one-line verdict, and the exit status."""
    fails = [text for failing, text in found if failing]
    unread = [text for _, text in found if UNREAD in text]
    notes = [text for failing, text in found if not failing and UNREAD not in text]
    notes.sort(key=lambda text: "faster:" in text)
    lines = [*problems[:SHOWN], *fails, *notes[:SHOWN]]
    if len(notes) > SHOWN:
        lines.append(f"{len(notes) - SHOWN} more reported rows not shown")
    if unread:
        first = unread[0].split(maxsplit=1)[1]
        lines.append(f"{len(unread)} comparisons, such as {first}")
    state = "FAIL" if problems or fails else "PASS"
    lost = f"{len(problems)} problems, " if problems else ""
    counts = f"{lost}{len(fails)} failures, {len(notes)} reported"
    lines.append(f"verdict: {state}, {counts}")
    return "\n".join(lines), int(state == "FAIL")


def touched(
    changed: Iterable[str], listed: Sequence[br.Listed], root: Path
) -> set[str] | None:
    """Return the benches whose code the `changed` files hold, or None for all of them."""
    manifest = (root / "crates/grippo/Cargo.toml").read_text(encoding="utf-8")
    features = tomllib.loads(manifest)["features"]
    text = (root / "crates/grippo/src/sub/mod.rs").read_text(encoding="utf-8")
    # Each module of sub/, with the features it's compiled under.
    mods = r"(?:#\[cfg\((.*?)\)\]\s*)?\bmod (\w+);"
    gates = {
        found[2]: set(re.findall(r'feature = "([^"]+)"', found[1] or ""))
        for found in re.finditer(mods, text.replace("pub mod", "mod"), re.DOTALL)
    }
    benches: set[str] = set()
    hit: set[str] = set()
    for path in changed:
        given = path.startswith((f"{st.CORPUS.as_posix()}/", f"{FIXTURES}/"))
        if not given and (path.endswith(".md") or TEST_SOURCE.fullmatch(path)):
            continue
        example = re.fullmatch(r"crates/grippo/examples/(instr_\w+)\.rs", path)
        module = re.fullmatch(r"crates/grippo/src/sub/(\w+)(?:\.rs|/.*)", path)
        format_ = re.match(r"crates/grippo/src/sub/formats/format/(\w+)", path)
        if example:
            benches.add(example[1])
        elif format_ and f"format-{format_[1]}" in features:
            hit.add(f"format-{format_[1]}")
        elif module and gates.get(module[1]):
            hit |= gates[module[1]]
        else:
            return None
    for row in listed:
        # An example builds with the default features as well as its own.
        todo = ["default", *row.features.split(",")]
        on: set[str] = set()
        while todo:
            name = todo.pop()
            if name in features and name not in on:
                on.add(name)
                todo += features[name]
        if on & hit:
            benches.add(row.bench)
    return benches


def exceptions(path: Path) -> tuple[Excused, list[str]]:
    """Return each excused figure's limit and reason, and the lines that lack one."""
    if not path.exists():
        return {}, []
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE))
    excused = {
        (r["row"], r["figure"]): (float(r["limit_pct"] or 0), r["reason"])
        for r in rows
        if (r["reason"] or "").strip()
        and (
            r["figure"] == GONE
            or (r["figure"] in LIMITS and br.is_figure(r["limit_pct"] or ""))
        )
    }
    bare = [r["row"] for r in rows if (r["row"], r["figure"]) not in excused]
    fault = "no figure, limit and reason for the exception of"
    return excused, [f"{fault} {row}" for row in bare]


def step(args: argparse.Namespace, listed: list[br.Listed], parts: set[str]) -> int:
    """Count the checkout into its run, then hold it to the last step and the release."""
    taken = parts
    if args.quick:
        old, new = load(args.last).meta["files"], digests(br.ROOT)
        changed = [p for p in old.keys() | new.keys() if old.get(p) != new.get(p)]
        benches = touched(changed, listed, br.ROOT)
        if benches is not None:
            # The app bench takes minutes to link, so a full step counts the W rows.
            taken = parts & {part(b) for b in benches} - {"app"}
            # A part this run counted is this tree's own, so it stays.
            for name in parts - taken:
                mine = Part.read(args.run / "before" / f"{name}.json")
                if mine.arms is not None and not mine.inherited:
                    taken.add(name)
        print(f"quick: {len(changed)} files changed, taking {sorted(taken)}")
    earlier = [args.release, args.last]
    given = (args.run, taken, earlier, args.jobs, args.cpu_time)
    take(str(br.ROOT), *given, uncounted=parts - taken)
    now = load(args.run)
    runs = {path: load(path) for path in (args.release, args.last)}
    bases = {"release": runs[args.release], "last": runs[args.last]}
    excused, problems = exceptions(br.ROOT / st.EXCEPTIONS)
    problems += broken(now, bases, listed, br.ROOT, parts, excused)

    def compare() -> list[tuple[bool, str]]:
        return [
            line
            for label, base in bases.items()
            for line in speeds(now, base, label, parts, excused)
        ]

    moved = {label: reworked(now, base, listed, parts) for label, base in bases.items()}
    found = compare()
    flagged = {line.split()[1] for _, line in found if "CPU time" not in line}
    if flagged:
        judged = {args.run: now, **runs}
        # An earlier binary would read this tree's files, so those rows keep one count.
        kept = {args.release: moved["release"], args.last: moved["last"]}
        for path, run in judged.items():
            left_out = kept.get(path, ()) if path != args.run else ()
            again = {r for r in flagged if r.partition("/")[0] not in left_out}
            recount(path, run, again, args.jobs)
        counts = {path.name: run.again for path, run in judged.items()}
        (args.run / st.RECOUNT).write_text(
            json.dumps(counts), encoding="utf-8", newline="\n"
        )
        print(f"{len(flagged)} rows counted again", file=sys.stderr)
        problems += [
            f"no figure: {row} in {path.name}: {run.rows[row].why}"
            for path, run in judged.items()
            for row in sorted(flagged & run.rows.keys())
            if run.rows[row].warm is None
        ]
        found = compare()
    text, status = verdict(problems, found)
    if inherited := sorted(now.inherited):
        text += f"\nnot counted here, the last step's stand: {', '.join(inherited)}"
    for label, benches in moved.items():
        if benches:
            text += f"\nbench or its input changed since {label}, which keeps one count"
            text += f" of each row: {', '.join(benches)}"
    everything = "\n".join([*problems, *(line for _, line in found)])
    (args.run / "gate.txt").write_text(
        everything + "\n", encoding="utf-8", newline="\n"
    )
    print(text)
    return status


def parse(argv: Sequence[str] | None) -> argparse.Namespace:
    """Parse the command line."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    modes = parser.add_subparsers(dest="mode", required=True)
    taking = modes.add_parser("take", help="count one tree into a run directory")
    taking.add_argument("spec", help="a revision, a tar archive or a directory")
    taking.add_argument("run", type=Path)
    taking.add_argument("--sizes-from", type=Path, action="append", default=[])
    taking.add_argument(
        "--inputs", type=Path, help="the tree whose bench code and corpus to count on"
    )
    stepping = modes.add_parser("step", help="count the checkout and hold it")
    stepping.add_argument("run", type=Path)
    stepping.add_argument("--last", type=Path, required=True)
    stepping.add_argument("--release", type=Path, required=True)
    stepping.add_argument("--quick", action="store_true", help="touched benches only")
    for mode in (taking, stepping):
        mode.add_argument("--only", default="", help="parts, comma separated")
        mode.add_argument("--jobs", type=int, default=0, help="CPUs to count on")
        mode.add_argument(
            "--cpu-time",
            action="store_true",
            help="read CPU time too, an arm at a time on a performance core",
        )
    args = parser.parse_args(argv)
    args.only = {s for s in args.only.split(",") if s}
    for name in ("run", "last", "release", "inputs"):
        if held := getattr(args, name, None):
            setattr(args, name, held.expanduser().resolve())
    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Take a run, or take one and say whether it may land."""
    args = parse(argv)
    listed = br.read_list(br.ROOT / br.LIST)
    parts = {part(r.bench) for r in listed if r.suite == "table"}
    examples = {name for name in br.manifest_features(br.ROOT) if "instr_" in name}
    if unlisted := sorted((examples | args.only) - parts):
        sys.exit(f"no rows on the list to count for {', '.join(unlisted)}")
    parts &= args.only or parts
    if args.mode == "step":
        return step(args, listed, parts)
    given = (args.sizes_from, args.jobs, args.cpu_time, args.inputs)
    take(args.spec, args.run, parts, *given)
    run = load(args.run)
    problems = broken(run, {}, listed, br.ROOT, parts, {})
    if args.inputs:
        unrun = [p for p in problems if st.UNRUN.search(p)]
        problems = [p for p in problems if p not in unrun]
        print(*unrun[:SHOWN], sep="\n")
        print(f"{len(unrun)} rows or parts this library can't run have no baseline")
    if all(got.warm is None for got in run.rows.values()):
        problems.append("no figure: not one row was counted")
    for problem in problems[:SHOWN]:
        print(problem)
    if problems:
        print(f"take failed: {len(problems)} problems")
    return int(bool(problems))


if __name__ == "__main__":
    raise SystemExit(main())
