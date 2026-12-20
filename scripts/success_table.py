#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/success_table.py
# Purpose:   Build two revisions the same way and write one TSV of every perf row
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Write one TSV with every perf row on two revisions, built the same way.

The rows are the instr_* examples, the vs_crates bench and the Gungraun benches
(the W1 to W7 arms of the instr bench, and the d set where the tree has it). Both
revisions are built in turn in one directory, release profile, with glibc's malloc
cache at 4096, and read on one host. A row's figure is the instructions an
iteration: the count at N less the count at a warm N a fifth the size, so a
one-time lazy build drops out. The count at N less the count at 0, which
bench_optimised.py reports, sits beside it. A Gungraun row is its count over the
N the harness's inventory gives the arm.

    git archive --format=tar.gz -o before.tar.gz bench/v040-ports
    hyperi-ai remote run --quiet -- scripts/success_table.py \\
        --before before.tar.gz --after HEAD --out success-table

The TSV is written under --out and printed. Tiers come from the benches that report
one (the vs_crates `check` listing). A row with no figure on a side says why in
`note`. `--only` takes example names, `vs_crates`, `app` or `dset`. The local
corpus tier is read from `GRIPPO_CORPUS`, else `~/.cache/grippo-corpus`, and the
W arms need all of it.

The two sides can run apart: the before side once, the after side later on the
same host and toolchain. `--side before` writes each source's readings to
`OUT/before/<source>.json`, one source a run where `--only` names one.
`--side after --before-from OUT` reads them, runs each row at the N the before
side ran it and writes the joined table. `--src` is the build directory, the same
path on both sides, because a build in another directory counts differently.

    scripts/success_table.py --side before --before before.tar.gz \\
        --only instr_csv --out ~/st/v040 --src ~/st/src
    scripts/success_table.py --side after --before-from ~/st/v040 --after HEAD \\
        --out ~/st/ga --src ~/st/src

Elapsed time for the W rows is a second pass on the bench host named by
`--bench-host`, under the lease `bench-<host>`, from the Gungraun binaries the
first pass saved in `OUT/bin`. The pass fills the elapsed columns of `table.tsv`.
The first pass leaves them empty, because a shared build host's task-clock isn't
a figure.

    scripts/success_table.py --reuse success-table --elapsed --pin 0 --warmup 45 \\
        --bench-host HOST
"""

import argparse
import csv
import dataclasses
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
# The committed corpus, from a checkout's root.
CORPUS = Path("crates/grippo-bench/benches/instr/fixtures")
sys.path.insert(0, str(SCRIPTS))
import bench_optimised as bo
import bench_vs_crates as bv

# Instructions the N-less-a-warm-N window should hold: long enough that the
# process's own noise falls under 0.1% of it, short enough to run in seconds.
WINDOW = 1_000_000_000
# Iterations of the run that sizes N, and the bounds on N.
PROBE = 200
N_MIN = 200
N_MAX = 100_000_000
# The warm run is a fifth of N.
WARM = 5
# Which workload each function of the Gungraun app group belongs to.
WORKLOADS = {
    "loader": "W1",
    "transform": "W2",
    "receiver": "W3",
    "agent": "W4",
    "hostile": "W5",
    "binary": "W6",
    "filters": "W7",
    "compile": "W7",
}
# Gungraun benches: group, package, bench, features, and the file that says a tree has it.
GUNGRAUN = (
    ("app", "grippo-bench", "instr", "", "crates/grippo-bench/benches/instr/main.rs"),
    ("dset", "grippo", "dset", "backtracking", "crates/grippo/benches/dset.rs"),
)
# Arms beside `grippo` that aren't a reader a developer would use instead.
NOT_ALTERNATIVES = {"instr_protobuf": ("decode",), "instr_cel_parse": ("refuse",)}
# Rows whose arm names no grippo segment, each held against the hand loops beside it.
PAIRED = {
    "instr_json_frame/lf-ndjson-chunk": ("instr_json_frame/lf-ndjson-memchr-chunk",),
    "instr_json_frame/lf-ndjson-each-chunk": (
        "instr_json_frame/lf-ndjson-memchr-chunk",
    ),
}
# The suffixes an instr_strmatch arm adds for another engine: the regex crate, aho-corasick
# under each match kind, and fancy-regex.
STRMATCH_ALTERNATIVES = ("-regex", "-ac-lf", "-ac", "-fancy")
# Rows (or whole sources) bench/v040-ports can't run on v0.4.0, and why.
NOT_PORTED = {
    "instr_digits": "the example counts a kernel file v0.4.0 does not have",
    "instr_ipset": "grippo::ip::IpSet does not exist at v0.4.0",
    "instr_text": "grippo::html does not exist at v0.4.0",
    "instr_fields_json": "its inputs are picked with Fields::write_json, new after v0.4.0",
    "instr_json_write": "its inputs are picked with Fields::write_json, new after v0.4.0",
    "instr_msgpack_frame": "StreamSplit::Msgpack does not exist at v0.4.0",
    "instr_scrub/text-pooled": "the arm calls scrub_text, which v0.4.0 does not have",
}
# Where a host mixes core types, the CPUs of the performance cores.
CORE_CPUS = Path("/sys/devices/cpu_core/cpus")
GUNGRAUN_ARGS = ("--default-tool=perf", "--output-format=json")
# perf names the user-space instruction count `instructions:u`, or
# `cpu_core/instructions/u` where the CPU mixes core types.
INSTRUCTIONS = re.compile(r"(?:\w+/)?instructions(?::u|/u)")
# Nanoseconds in each unit Gungraun gives a perf time metric.
TO_NS = {"ns": 1.0, "us": 1e3, "ms": 1e6, "s": 1e9}
COLUMNS = (
    "row",
    "group",
    "tier_before",
    "tier_after",
    "before",
    "after",
    "delta_pct",
    "n",
    "before_n0",
    "after_n0",
    "alt",
    "alt_after",
    "vs_alt_pct",
    "elapsed_before_ns",
    "elapsed_after_ns",
    "elapsed_delta_pct",
    "note",
)


class Unreadable(Exception):
    """A row gave no figure on one side."""


@dataclasses.dataclass(slots=True)
class Reading:
    """What one side gave for one row.

    Attributes:
        warm: Instructions an iteration, N less a warm N.
        from_zero: Instructions an iteration, N less 0.
        n: The iterations the run was sized to.
        tier: The tier the bench says ran, or empty.
        elapsed_ns: Nanoseconds an iteration, from a pinned Gungraun run.
        why: Why there is no figure, or empty.
    """

    warm: float | None = None
    from_zero: float | None = None
    n: int = 0
    tier: str = ""
    elapsed_ns: float | None = None
    why: str = ""


@dataclasses.dataclass(slots=True)
class Side:
    """One revision's built binaries and the Gungraun rows it counted.

    Attributes:
        name: `before` or `after`.
        rev: What the tree is called: a short revision, or its archive or directory.
        exes: The built binary of each source, by source name.
        arms: The arms of each source's binary.
        why: Why a source has no binary or rows, by source name.
        counted: Rows a Gungraun run already read, by row.
        tiers: The tier of each row the bench reports one for.
    """

    name: str
    rev: str
    exes: dict[str, Path] = dataclasses.field(default_factory=dict)
    arms: dict[str, list[str]] = dataclasses.field(default_factory=dict)
    why: dict[str, str] = dataclasses.field(default_factory=dict)
    counted: dict[str, Reading] = dataclasses.field(default_factory=dict)
    tiers: dict[str, str] = dataclasses.field(default_factory=dict)


def reason(text: str) -> str:
    """Return the line of a failure's output that says what went wrong."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for i, line in enumerate(lines):
        if "panicked at" in line or line.startswith("error"):
            return " ".join(lines[i : i + 2])[:200]
    return lines[-1][:200] if lines else "no output"


def failure(stop: BaseException) -> str:
    """Return what a failed command, or an exit, said."""
    if isinstance(stop, subprocess.CalledProcessError):
        return reason(f"{stop.stderr or ''}\n{stop.stdout or ''}") or str(stop)
    if isinstance(stop, SystemExit):
        return reason(str(stop.code))
    return reason(str(stop))


def git(*args: str, cwd: Path | None = None) -> str:
    """Run git and return its output."""
    return bo.run(["git", *args], capture=True, cwd=cwd).strip()


def populate(src: Path, spec: str) -> str:
    """Fill an empty `src` with the tree `spec` names and return what to call it.

    `spec` is a directory, a tar archive (`git archive` writes one), or a revision.
    Files take the time of extraction: cargo treats a source older than its last
    build as unchanged, and a commit's date is older than that build.
    """
    shutil.rmtree(src, ignore_errors=True)
    src.mkdir(parents=True)
    path = Path(spec)
    if path.is_dir():
        ignore = shutil.ignore_patterns(".git", "target")
        shutil.copytree(
            path, src, dirs_exist_ok=True, ignore=ignore, copy_function=shutil.copyfile
        )
        return path.name
    if path.is_file():
        subprocess.run(["tar", "-xmf", str(path), "-C", str(src)], check=True)
        return path.name
    rev = git("rev-parse", "--verify", f"{spec}^{{commit}}")
    archive = subprocess.Popen(["git", "archive", rev], stdout=subprocess.PIPE)
    subprocess.run(["tar", "-xm", "-C", str(src)], stdin=archive.stdout, check=True)
    if archive.wait():
        sys.exit(f"git archive {rev} failed")
    return rev[:9]


def counted(exe: Path, arm: str, n: int, args: argparse.Namespace) -> int:
    """Count the user instructions of `exe ARM N`, or raise Unreadable."""
    try:
        return bo.instructions(exe, arm, n, args.pin, args.tcache)
    except SystemExit as stop:
        raise Unreadable(failure(stop)) from None


def read_arm(
    exe: Path, arm: str, sizes: dict[str, int], key: str, args: argparse.Namespace
) -> Reading:
    """Read one arm: the setup count, then N less a warm N, then N less 0.

    `sizes` holds the N each comparison was sized to, so an arm and its
    alternatives, and the second revision, run the iterations the first did.
    """
    zero = counted(exe, arm, 0, args)
    if key not in sizes:
        per = max((counted(exe, arm, PROBE, args) - zero) / PROBE, 1.0)
        sizes[key] = int(min(max(args.window / per, N_MIN), N_MAX))
    n = sizes[key]
    warm_n = max(n // WARM, 1)
    base = counted(exe, arm, warm_n, args)
    full = counted(exe, arm, n, args)
    return Reading(warm=(full - base) / (n - warm_n), from_zero=(full - zero) / n, n=n)


def examples(tree: Path) -> dict[str, str]:
    """Return the features of each instr_* example of the tree's grippo crate."""
    text = bo.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"],
        capture=True,
        cwd=tree,
    )
    found: dict[str, str] = {}
    for package in json.loads(text)["packages"]:
        if package["name"] != "grippo":
            continue
        for target in package["targets"]:
            if "example" in target["kind"] and target["name"].startswith("instr_"):
                found[target["name"]] = ",".join(target.get("required-features", []))
    return found


def executable(output: str, name: str) -> Path:
    """Return the executable of target `name` from cargo's JSON messages."""
    for line in reversed(output.splitlines()):
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if message.get("executable") and message["target"]["name"] == name:
            return Path(message["executable"])
    raise Unreadable(f"no {name} executable built")


def build_bench(tree: Path, package: str, name: str, features: str) -> Path:
    """Build the release bench `name` of `package` and return its executable."""
    cmd = ["cargo", "build", "--release", "-p", package, "--bench", name]
    if features:
        cmd += ["--features", features]
    cmd.append("--message-format=json-render-diagnostics")
    return executable(bo.run(cmd, capture=True, cwd=tree), name)


def parse_check(listing: str) -> dict[str, str]:
    """Return the tier of each vs_crates grippo row, from its `check` listing."""
    found: dict[str, str] = {}
    for line in listing.splitlines()[1:]:
        cells = line.split("\t")
        if len(cells) >= 8 and cells[1] == "grippo" and cells[7]:
            found[f"vs_crates/{cells[0]}.grippo.{cells[2]}"] = cells[7]
    return found


def check_listing(exe: Path) -> str:
    """Run vs_crates `check` and return its listing."""
    done = subprocess.run(
        [str(exe), "check"],
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=bo.measured_env(bo.TCACHE),
    )
    return done.stdout


def inventory_n(path: Path) -> dict[str, int]:
    """Return the N of each arm, keyed `function::id`, from a harness inventory.

    Each line's `bench_key` is `<target>::<group>::<function>::<id>`.
    """
    if not path.exists():
        return {}
    found: dict[str, int] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.removeprefix("BENCH_ROW ").strip()
        if line.startswith("{"):
            row = json.loads(line)
            found["::".join(row["bench_key"].split("::")[-2:])] = int(row["n"])
    return found


def gungraun_rows(
    lines: Sequence[str], n_of: dict[str, int], group: str, clock: bool = False
) -> dict[str, Reading]:
    """Read one Reading a row from the JSON lines of a Gungraun perf run.

    `n_of` is keyed `function::id`, as inventory_n returns it. Elapsed time is read
    only where `clock` is set, which is the pinned pass on the bench host. Any other
    host shares its cores, so its task-clock isn't a figure.
    """
    out: dict[str, Reading] = {}
    for line in lines:
        if not line.startswith("{"):
            continue
        summary = json.loads(line)
        arm = re.search(r'"([^"]+)"', summary.get("description") or "")
        name = arm.group(1) if arm else summary["id"]
        function = summary["function_name"]
        row = f"{WORKLOADS.get(function, group)}/{name}"
        n = n_of.get(f"{function}::{summary['id']}")
        if n is None:
            out[row] = Reading(why=f"no inventory row for {function}::{summary['id']}")
            continue
        metrics: dict[str, float] = {}
        units: dict[str, str] = {}
        for profile in summary["profiles"]:
            if profile["tool"] != "Perf":
                continue
            for part in profile["data"]["parts"]:
                for event, got in part["metrics"].items():
                    new = got["values"]["new"]
                    metrics[event] = metrics.get(event, 0.0) + new["value"]
                    units[event] = new.get("unit", "")
        counted = [v for e, v in metrics.items() if INSTRUCTIONS.fullmatch(e)]
        if not counted:
            seen = ", ".join(sorted(metrics)) or "none"
            out[row] = Reading(why=f"Gungraun gave no instructions event, only {seen}")
            continue
        per = sum(counted) / n
        elapsed = None
        # perf names the event `task-clock:u`, or `task-clock` where the CPU mixes core types.
        tick = next((e for e in ("task-clock:u", "task-clock") if e in units), "")
        if clock and units.get(tick) in TO_NS:
            elapsed = metrics[tick] * TO_NS[units[tick]] / n
        out[row] = Reading(warm=per, from_zero=per, n=n, elapsed_ns=elapsed)
    return out


def run_gungraun(
    tree: Path,
    bench: tuple[str, str, str, str, str],
    side: Side,
    out: Path,
    args: argparse.Namespace,
) -> dict[str, Reading]:
    """Build a Gungraun bench in the tree, save it, run it pinned and read its rows.

    The saved binary gets the tree's corpus beside it, where the harness looks when
    no cargo started it.
    """
    group, package, name, features, _ = bench
    bin_dir = out / "bin" / side.name
    home = out / "gungraun-home" / side.name
    cmd = ["cargo", "bench", "-p", package, "--bench", name]
    if features:
        cmd += ["--features", features]
    built = bo.run(
        [*cmd, "--no-run", "--message-format=json-render-diagnostics"],
        capture=True,
        cwd=tree,
    )
    shutil.copy2(executable(built, name), bin_dir / group)
    shutil.rmtree(bin_dir / "corpus", ignore_errors=True)
    shutil.copytree(tree / CORPUS, bin_dir / "corpus")
    run = [*cmd, "--", *GUNGRAUN_ARGS, "--home", str(home)]
    if args.pin:
        run = ["taskset", "-c", args.pin, *run]
    inventory = home / f"{name}-inventory.jsonl"
    inventory.unlink(missing_ok=True)
    lines = bo.run(run, capture=True, cwd=tree).splitlines()
    n_of = inventory_n(inventory)
    args.n_of.setdefault(side.name, {}).setdefault(group, {}).update(n_of)
    return gungraun_rows(lines, n_of, group)


def wants(args: argparse.Namespace, source: str) -> bool:
    """Return whether `--only` leaves `source` in."""
    return not args.only or source in args.only


def build_side(src: Path, side: Side, out: Path, args: argparse.Namespace) -> None:
    """Build every row source of the tree at `src`, saving binaries under `out`."""
    bin_dir = out / "bin" / side.name
    bin_dir.mkdir(parents=True, exist_ok=True)

    def keep(source: str, exe: Path, listed: Sequence[str]) -> None:
        saved = bin_dir / source
        shutil.copy2(exe, saved)
        side.exes[source] = saved
        side.arms[source] = list(listed)

    caught = (subprocess.CalledProcessError, SystemExit, Unreadable, OSError)
    for name, features in examples(src).items():
        if not wants(args, name):
            continue
        try:
            exe = bo.build_example(name, features, cwd=src)
            keep(name, exe, bo.arms(exe, ""))
        except caught as stop:
            side.why[name] = f"did not build on {side.name}: {failure(stop)}"
    if (
        wants(args, "vs_crates")
        and (src / "crates/grippo/benches/vs_crates.rs").exists()
    ):
        try:
            exe = build_bench(src, "grippo", "vs_crates", "grok")
            keep("vs_crates", exe, bv.arms(exe, ""))
            listing = check_listing(exe)
            (bin_dir / "vs_crates.check").write_text(listing, encoding="utf-8")
            side.tiers.update(parse_check(listing))
        except caught as stop:
            side.why["vs_crates"] = f"did not build on {side.name}: {failure(stop)}"
    for bench in GUNGRAUN:
        group = bench[0]
        if not wants(args, group):
            continue
        if not (src / bench[4]).exists():
            side.why[group] = f"{bench[2]} is not in the {side.name} tree"
            continue
        try:
            side.counted.update(run_gungraun(src, bench, side, out, args))
        except caught as stop:
            side.why[group] = f"did not run on {side.name}: {failure(stop)}"


def source_of(row: str) -> str:
    """Return the source a row belongs to: its example, `vs_crates`, or Gungraun's group."""
    head = row.split("/", 1)[0]
    return "app" if re.fullmatch(r"W\d", head) else head


def measure(
    sides: Sequence[Side], args: argparse.Namespace, sizes: dict[str, int]
) -> dict[tuple[str, str], Reading]:
    """Read every row of every binary on each side, taking turns row by row.

    A row missing from `sizes` is sized on the first side that runs it, and added.
    """
    readings: dict[tuple[str, str], Reading] = {}
    for source in sorted({s for side in sides for s in side.exes}):
        arms = sorted({a for side in sides for a in side.arms.get(source, [])})
        ours = {key for arm in arms if (key := ours_key(source, arm)) is not None}
        for arm in arms:
            row = f"{source}/{arm}"
            for side in sides:
                exe = side.exes.get(source)
                if exe is None:
                    continue
                if arm not in side.arms[source]:
                    readings[side.name, row] = Reading(why=f"no arm {arm}")
                    continue
                try:
                    got = read_arm(exe, arm, sizes, size_key(source, arm, ours), args)
                except Unreadable as stop:
                    got = Reading(why=str(stop))
                got.tier = side.tiers.get(row, "")
                readings[side.name, row] = got
    return readings


def size_key(source: str, arm: str, ours: set[str]) -> str:
    """Return the key an arm's N is sized under: one per comparison.

    A grippo arm and its alternatives share an N, so a reader that warms up over
    many calls is held against the alternative at the same point on both curves.
    """
    if source == "vs_crates":
        rule, _, kind = arm.rsplit(".", 2)
        return f"{source}/{rule}.{kind}"
    key = ours_key(source, arm)
    if key is None:
        key = next((k for k in theirs_keys(source, arm) if k in ours), arm)
    return f"{source}/{key}"


def figure(got: Reading | None, field: str) -> float | None:
    """Return a field of a reading, or None where there is no reading."""
    return None if got is None else getattr(got, field)


def delta(before: float | None, after: float | None) -> float | None:
    """Return the change from `before` to `after` as a percent."""
    if before is None or after is None or not before:
        return None
    return 100 * (after - before) / before


def alternatives(rows: dict[str, Reading]) -> dict[str, tuple[str, float]]:
    """Return, for each grippo row, the cheapest alternative arm and its figure.

    A vs_crates row `rule.grippo.kind` is held against the other engines of its
    rule and kind. In an example, an arm is grippo's where a `/` segment starts
    `grippo` or is `lowered`, and every other arm that shares the rest of its path
    (and its `-miss` suffix) is an alternative, bar those in `NOT_ALTERNATIVES`.
    instr_strmatch names the alternative of an arm `X` as `X-regex`, and a row in
    `PAIRED` is held against the hand loops it lists.
    """
    best: dict[str, tuple[str, float]] = {}

    def offer(key: str, name: str, got: Reading) -> None:
        if got.warm is not None and (key not in best or got.warm < best[key][1]):
            best[key] = (name, got.warm)

    ours: dict[str, dict[str, list[str]]] = {}
    for row in rows:
        source, arm = row.split("/", 1)
        if source != "vs_crates" and (key := ours_key(source, arm)) is not None:
            ours.setdefault(source, {}).setdefault(key, []).append(row)
    for row, got in rows.items():
        source, arm = row.split("/", 1)
        if source == "vs_crates":
            rule, engine, kind = arm.rsplit(".", 2)
            if engine != "grippo":
                offer(f"vs_crates/{rule}.grippo.{kind}", engine, got)
        elif source in ours and arm not in NOT_ALTERNATIVES.get(source, ()):
            if ours_key(source, arm) is not None:
                continue
            for key in theirs_keys(source, arm):
                for target in ours[source].get(key, ()):
                    offer(target, arm, got)
    for row, hand_loops in PAIRED.items():
        for hand in hand_loops:
            if hand in rows and row in rows:
                offer(row, hand.split("/", 1)[1], rows[hand])
    return best


def split_miss(segment: str) -> tuple[str, str]:
    """Return a path segment without its `-miss` suffix, and the suffix."""
    return (segment[:-5], "-miss") if segment.endswith("-miss") else (segment, "")


def strmatch_suffix(arm: str) -> str | None:
    """Return the suffix an instr_strmatch arm adds for another engine, or None."""
    return next((s for s in STRMATCH_ALTERNATIVES if arm.endswith(s)), None)


def ours_key(source: str, arm: str) -> str | None:
    """Return the key a grippo arm shares with its alternatives, or None for another arm."""
    if source == "instr_strmatch":
        return None if strmatch_suffix(arm) else arm
    segments = [split_miss(s) for s in arm.split("/")]
    for at, (name, _) in enumerate(segments):
        if name.startswith("grippo") or name == "lowered":
            rest = [s[0] for i, s in enumerate(segments) if i != at]
            return "/".join(rest) + "".join(s[1] for s in segments)
    return None


def theirs_keys(source: str, arm: str) -> list[str]:
    """Return the keys an arm that isn't grippo's might share with a grippo arm."""
    if source == "instr_strmatch":
        suffix = strmatch_suffix(arm)
        return [arm[: -len(suffix)]] if suffix else []
    segments = [split_miss(s) for s in arm.split("/")]
    miss = "".join(s[1] for s in segments)
    return [
        "/".join(s[0] for i, s in enumerate(segments) if i != at) + miss
        for at in range(len(segments))
    ]


def shown(value: float | None, places: int = 1) -> str:
    """Return a figure as a cell, empty where there is none."""
    return "" if value is None else f"{value:.{places}f}"


def note_for(side: Side, row: str, got: Reading | None) -> str:
    """Return why a side has no figure for a row, or empty."""
    if got is not None and got.warm is not None:
        return ""
    known = NOT_PORTED.get(row, NOT_PORTED.get(source_of(row)))
    if side.name == "before" and known:
        return f"no before: {known}"
    if got is None:
        why = side.why.get(source_of(row)) or "the row is not in that tree"
        return f"no {side.name}: {why}"
    return f"no {side.name}: {got.why}"


def table(
    sides: Sequence[Side], readings: dict[tuple[str, str], Reading]
) -> list[dict[str, str]]:
    """Join the two sides' readings into one dict a row, in row order."""
    for side in sides:
        for row, got in side.counted.items():
            got.tier = side.tiers.get(row, "")
            readings[side.name, row] = got
    names = sorted({row for (_, row) in readings})
    after_rows = {r: readings[("after", r)] for r in names if ("after", r) in readings}
    best = alternatives(after_rows)
    rows: list[dict[str, str]] = []
    for row in names:
        b = readings.get(("before", row))
        a = readings.get(("after", row))
        either = a or b
        alt_name, alt_value = best.get(row, ("", None))
        notes = [note_for(side, row, readings.get((side.name, row))) for side in sides]
        rows.append(
            {
                "row": row,
                "group": source_of(row),
                "tier_before": b.tier if b else "",
                "tier_after": a.tier if a else "",
                "before": shown(figure(b, "warm")),
                "after": shown(figure(a, "warm")),
                "delta_pct": shown(delta(figure(b, "warm"), figure(a, "warm")), 2),
                "n": str(either.n) if either else "",
                "before_n0": shown(figure(b, "from_zero")),
                "after_n0": shown(figure(a, "from_zero")),
                "alt": alt_name,
                "alt_after": shown(alt_value),
                "vs_alt_pct": shown(delta(alt_value, figure(a, "warm")), 2),
                "elapsed_before_ns": shown(figure(b, "elapsed_ns")),
                "elapsed_after_ns": shown(figure(a, "elapsed_ns")),
                "elapsed_delta_pct": shown(
                    delta(figure(b, "elapsed_ns"), figure(a, "elapsed_ns")), 2
                ),
                "note": "; ".join(n for n in notes if n),
            }
        )
    return rows


def write_tsv(rows: Sequence[dict[str, str]], path: Path) -> None:
    """Write the rows as a TSV with a header."""
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=COLUMNS, delimiter="\t", lineterminator="\n"
        )
        writer.writeheader()
        writer.writerows(rows)


def summarise(rows: Sequence[dict[str, str]], gate: float) -> str:
    """Return the counts, and the rows that got slower, lose, or move with the baseline."""
    both = [r for r in rows if r["before"] and r["after"]]
    no_before = sum(1 for r in rows if not r["before"] and r["after"])
    no_after = sum(1 for r in rows if r["before"] and not r["after"])
    neither = sum(1 for r in rows if not r["before"] and not r["after"])
    counts = (
        f"rows {len(rows)}, both sides {len(both)}, no before {no_before}, "
        f"no after {no_after}, neither {neither}"
    )
    lines = [counts]
    # A before of zero has no percentage, so its delta is empty.
    measured = [r for r in both if r["delta_pct"]]
    slower = sorted(
        (r for r in measured if float(r["delta_pct"]) > gate),
        key=lambda r: -float(r["delta_pct"]),
    )
    lines.append(f"slower than before by more than {gate}%: {len(slower)}")
    lines += [f"  {r['row']} {r['delta_pct']}%" for r in slower]
    # An after-only row has no before, but its after figure still loses or wins to the alternative.
    losing = [r for r in rows if r["vs_alt_pct"] and float(r["vs_alt_pct"]) > 0]
    lines.append(f"losing to the best alternative on the after side: {len(losing)}")
    lines += [f"  {r['row']} {r['vs_alt_pct']}% over {r['alt']}" for r in losing]
    moved = []
    for r in rows:
        for side in ("before", "after"):
            warm, zero = r[side], r[f"{side}_n0"]
            if warm and zero and abs(float(warm) - float(zero)) > 0.005 * float(warm):
                moved.append(f"{r['row']} {side} {zero} -> {warm}")
    lines.append(f"figures the warm baseline moves by more than 0.5%: {len(moved)}")
    lines += [f"  {m}" for m in moved]
    return "\n".join(lines)


def lease_command(name: str, take: bool) -> list[str]:
    """The hyperi-ai command that takes the named lease exclusively, or drops it."""
    if take:
        return ["hyperi-ai", "coord", "lease", "take", name, "--mode", "exclusive"]
    return ["hyperi-ai", "coord", "lease", "drop", name]


def lease(args: argparse.Namespace, take: bool) -> None:
    """Take or drop the bench lease, or stop: a pass that can't take it didn't run."""
    if args.lease_held:
        return
    name = f"bench-{args.bench_host}"
    if shutil.which("hyperi-ai") is None:
        sys.exit(f"hyperi-ai is not on PATH: take {name}, then pass --lease-held")
    bo.run(lease_command(name, take), check=take)


def hybrid_pin(cpus: Path = CORE_CPUS) -> str:
    """Return a performance-core CPU on a host that mixes core types, else empty.

    A run that moves between core types has its count split over two PMUs, and
    bench_optimised.py rejects a split count.
    """
    if not cpus.exists():
        return ""
    return re.split(r"[-,]", cpus.read_text(encoding="utf-8").strip())[0]


def cpu_set(pin: str) -> set[int]:
    """Return the CPUs a `--pin` list names, such as `0`, `2,4` or `0-3`."""
    cpus: set[int] = set()
    for part in pin.split(","):
        first, _, last = part.partition("-")
        cpus.update(range(int(first), int(last or first) + 1))
    return cpus


def warm_core(seconds: int, pin: str) -> None:
    """Keep the pinned CPUs busy, so they reach their steady clock before the timed arms.

    This process moves onto `pin` for the spin and back afterwards. With no `pin` it
    spins on whichever CPU it is on.
    """
    before = os.sched_getaffinity(0)
    if pin:
        os.sched_setaffinity(0, cpu_set(pin))
    try:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            pass
    finally:
        os.sched_setaffinity(0, before)


def elapsed_pass(reuse: Path, args: argparse.Namespace) -> dict[str, dict[str, float]]:
    """Run each side's saved Gungraun app bench here, and return nanoseconds a row."""
    if platform.node() != args.bench_host and not args.any_host:
        sys.exit(f"elapsed time is read on {args.bench_host}, not {platform.node()}")
    n_of = json.loads((reuse / "n.json").read_text(encoding="utf-8"))
    lease(args, take=True)
    try:
        warm_core(args.warmup, args.pin)
        found: dict[str, dict[str, float]] = {}
        for side in ("before", "after"):
            home = reuse / "gungraun-home" / side
            home.mkdir(parents=True, exist_ok=True)
            run = [str(reuse / "bin" / side / "app"), "--bench", *GUNGRAUN_ARGS]
            run += ["--home", str(home), "--workspace-root", str(reuse)]
            if args.pin:
                run = ["taskset", "-c", args.pin, *run]
            lines = bo.run(run, capture=True).splitlines()
            rows = gungraun_rows(lines, n_of[side]["app"], "app", clock=True)
            found[side] = {r: g.elapsed_ns for r, g in rows.items() if g.elapsed_ns}
        return found
    finally:
        lease(args, take=False)


def merge_elapsed(
    rows: Sequence[dict[str, str]], found: dict[str, dict[str, float]]
) -> list[dict[str, str]]:
    """Return the rows with the elapsed columns filled from the pinned pass."""
    merged = []
    for row in rows:
        before = found.get("before", {}).get(row["row"])
        after = found.get("after", {}).get(row["row"])
        merged.append(
            row
            | {
                "elapsed_before_ns": shown(before),
                "elapsed_after_ns": shown(after),
                "elapsed_delta_pct": shown(delta(before, after), 2),
            }
        )
    return merged


def tree_digest(root: Path) -> str:
    """Return a digest of every file's path and bytes under `root`, or empty where it's missing."""
    if not root.is_dir():
        return ""
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(f"{path.relative_to(root)}\0".encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()[:16]


def toolchain(src: Path) -> dict[str, str]:
    """Return what a split run must share with its other side: host, build path, rustc."""
    rustc = bo.run(["rustc", "-vV"], capture=True, cwd=SCRIPTS.parent).strip()
    return {"host": platform.node(), "src": str(src), "rustc": rustc}


def corpora(src: Path) -> dict[str, str]:
    """Return digests of the tree's committed corpus and of the local corpus tier."""
    return {
        "corpus": tree_digest(src / CORPUS),
        "local_corpus": tree_digest(Path(os.environ["GRIPPO_CORPUS"])),
    }


def save_before(
    out: Path,
    side: Side,
    readings: dict[tuple[str, str], Reading],
    sizes: dict[str, int],
    args: argparse.Namespace,
) -> None:
    """Write each source's readings on `side` to `OUT/before/<source>.json`."""
    rows = {row: got for (name, row), got in readings.items() if name == side.name}
    for row, got in side.counted.items():
        got.tier = side.tiers.get(row, "")
        rows[row] = got
    by_source: dict[str, dict[str, Reading]] = {}
    for row, got in rows.items():
        by_source.setdefault(source_of(row), {})[row] = got
    keep = out / "before"
    keep.mkdir(parents=True, exist_ok=True)
    for source in set(by_source) | set(side.why):
        got = by_source.get(source, {})
        record = {
            "rev": side.rev,
            "why": side.why.get(source, ""),
            "rows": {row: dataclasses.asdict(r) for row, r in got.items()},
            "sizes": {row: sizes[row] for row in got if row in sizes},
            "n_of": args.n_of.get(side.name, {}).get(source, {}),
        }
        (keep / f"{source}.json").write_text(
            json.dumps(record, indent=1), encoding="utf-8", newline="\n"
        )


def load_before(
    path: Path, args: argparse.Namespace
) -> tuple[Side, dict[tuple[str, str], Reading], dict[str, int]]:
    """Read the before side save_before wrote under `path`: the side, its readings and sizes."""
    side = Side("before", "")
    readings: dict[tuple[str, str], Reading] = {}
    sizes: dict[str, int] = {}
    for file in sorted((path / "before").glob("*.json")):
        record = json.loads(file.read_text(encoding="utf-8"))
        side.rev = record["rev"]
        if record["why"]:
            side.why[file.stem] = record["why"]
        for row, got in record["rows"].items():
            readings["before", row] = Reading(**got)
        sizes.update(record["sizes"])
        if record["n_of"]:
            args.n_of.setdefault("before", {})[file.stem] = record["n_of"]
    if not readings and not side.why:
        sys.exit(f"{path / 'before'} holds no before readings")
    return side, readings, sizes


def read_tsv(path: Path) -> list[dict[str, str]]:
    """Read a TSV that write_tsv wrote."""
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle, delimiter="\t"))


def parse(argv: Sequence[str] | None) -> argparse.Namespace:
    """Parse the command line."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    tree = "a revision, a tar archive (git archive -o) or a directory"
    parser.add_argument("--before", default="bench/v040-ports", help=tree)
    parser.add_argument("--after", default="HEAD", help=tree)
    parser.add_argument("--out", type=Path, default=Path("success-table"))
    parser.add_argument("--only", default="", help="sources to run, comma separated")
    parser.add_argument(
        "--side",
        choices=("both", "before", "after"),
        default="both",
        help="run one side, the after side against a saved before side",
    )
    parser.add_argument(
        "--before-from", type=Path, help="the --out of a --side before run"
    )
    parser.add_argument(
        "--src", type=Path, help="the build directory (default: OUT/src)"
    )
    parser.add_argument(
        "--pin",
        default="",
        help="a CPU to pin the runs to (default: a performance core where the "
        "host mixes core types, so perf counts in one PMU)",
    )
    parser.add_argument("--tcache", type=int, default=bo.TCACHE)
    parser.add_argument("--window", type=float, default=WINDOW, help="instructions")
    parser.add_argument(
        "--gate", type=float, default=2.0, help="percent for the summary"
    )
    parser.add_argument(
        "--elapsed", action="store_true", help="the W rows' second pass"
    )
    parser.add_argument("--reuse", type=Path, help="an earlier --out, for --elapsed")
    parser.add_argument(
        "--bench-host",
        default="",
        help="the bench host's name, with --elapsed: its lease is bench-<host>",
    )
    parser.add_argument("--any-host", action="store_true", help="skip the host check")
    parser.add_argument(
        "--lease-held", action="store_true", help="skip taking the lease"
    )
    parser.add_argument(
        "--warmup", type=int, default=45, help="seconds, with --elapsed"
    )
    args = parser.parse_args(argv)
    args.only = {s for s in args.only.split(",") if s}
    args.n_of = {}
    # A shared bench slot hands the job its CPU, and other jobs run on the rest.
    if shared_cpu := os.environ.get("HYPERI_AI_BENCH_CPU"):
        if args.elapsed:
            parser.error("a shared bench slot counts instructions only: drop --elapsed")
        args.pin = shared_cpu
    if not args.elapsed and not args.pin:
        args.pin = hybrid_pin()
    if args.elapsed and not args.reuse:
        parser.error("--elapsed reads saved binaries: pass --reuse OUT")
    if args.elapsed and not args.bench_host:
        parser.error("--elapsed runs on the bench host: pass --bench-host HOST")
    if (args.side == "after") != (args.before_from is not None):
        parser.error("--before-from goes with --side after, and only there")
    if args.before_from:
        args.before_from = args.before_from.expanduser().resolve()
    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Build both revisions, read every row and write the TSV."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="replace")
    args = parse(argv)
    if args.elapsed:
        found = elapsed_pass(args.reuse, args)
        tsv = args.reuse / "table.tsv"
        write_tsv(merge_elapsed(read_tsv(tsv), found), tsv)
        print(tsv.read_text(encoding="utf-8"), end="")
        return 0
    out = args.out.expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    src = (args.src.expanduser() if args.src else out / "src").resolve()
    # Every build, from either tree, goes to one target directory beside `src`, and a
    # build directory elsewhere would count differently.
    os.environ["CARGO_TARGET_DIR"] = str(src.parent / "target")
    os.environ.pop("CARGO_BUILD_BUILD_DIR", None)
    os.environ.setdefault("GRIPPO_CORPUS", str(Path.home() / ".cache/grippo-corpus"))
    here = toolchain(src)
    sides: list[Side] = []
    readings: dict[tuple[str, str], Reading] = {}
    sizes: dict[str, int] = {}
    notes: list[str] = []
    then: dict[str, str] = {}
    if args.side == "after":
        before, readings, sizes = load_before(args.before_from, args)
        sides.append(before)
        then = json.loads((args.before_from / "meta.json").read_text(encoding="utf-8"))
        for key, value in here.items():
            if then.get(key) != value and not args.any_host:
                sys.exit(
                    f"the before side's {key} was {then.get(key)!r}, not {value!r}"
                )
    runs = [
        Side(s, getattr(args, s))
        for s in ("before", "after")
        if args.side in ("both", s)
    ]
    try:
        for side in runs:
            side.rev = populate(src, side.rev)
            build_side(src, side, out, args)
        if args.side == "both":
            # Both sides' binaries read their corpus from the after tree.
            populate(src, args.after)
        here |= corpora(src)
        readings |= measure(runs, args, sizes)
    finally:
        shutil.rmtree(src, ignore_errors=True)
    if args.side == "before":
        save_before(out, runs[0], readings, sizes, args)
        (out / "meta.json").write_text(
            json.dumps(here, indent=1), encoding="utf-8", newline="\n"
        )
        before, readings, _ = load_before(out, args)
        runs = [before]
    if args.side == "after":
        notes = [
            f"{key} differs from the before side's: {then.get(key)} -> {here[key]}"
            for key in ("corpus", "local_corpus")
            if then.get(key) != here[key]
        ]
        (out / "bin" / "before").mkdir(parents=True, exist_ok=True)
        for saved in ("app", "corpus"):
            was = args.before_from / "bin" / "before" / saved
            if was.is_dir():
                shutil.copytree(was, out / "bin/before" / saved, dirs_exist_ok=True)
            elif was.exists():
                shutil.copy2(was, out / "bin/before" / saved)
    sides += runs
    rows = table(sides, readings)
    (out / "n.json").write_text(json.dumps(args.n_of), encoding="utf-8", newline="\n")
    tsv = out / "table.tsv"
    write_tsv(rows, tsv)
    summary = "\n".join([*notes, summarise(rows, args.gate)])
    (out / "summary.txt").write_text(summary + "\n", encoding="utf-8", newline="\n")
    revs = " ".join(f"{side.name} {side.rev}" for side in sides)
    print(f"{platform.node()} {revs}", file=sys.stderr)
    print(tsv.read_text(encoding="utf-8"), end="")
    print(summary, file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
