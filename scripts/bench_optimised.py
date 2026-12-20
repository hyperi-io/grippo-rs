#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/bench_optimised.py
# Purpose:   Build a bench on the optimised path: PGO through cargo-pgo, then BOLT
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Build one bench the way a release ships, then print its path or run it.

The target flags come from .cargo/config.toml and fat LTO from
[profile.release]. A run of the bench trains the profile, and BOLT rewrites
the result from a second run. Needs cargo-pgo, the llvm-tools-preview
component, and llvm-bolt with merge-fdata for --bolt.

    scripts/bench_optimised.py lines --features format-ndjson,format-csv --bolt --run

With --instructions it runs an instruction example (examples/instr_*.rs)
instead: each arm under `perf stat -e instructions:u` at N and at 0,
reported as (the count at N less the count at 0) / N, with the spread of the
repeats. --control builds the tree twice and reads the second against the first.
--base REV builds REV, then the working tree, at one path and reads the tree
against REV: a build in another directory moves the counts with no code change.
A row past the 2% gate exits 1. A static-string arm can pass it from rodata
alignment alone, so read such a row's `--top` listing before blaming the code.

    scripts/bench_optimised.py instr_lines --instructions --control \\
        --features format-ndjson,json
    scripts/bench_optimised.py instr_scrub --instructions --base ga/beta \\
        --features scrub,record,parse

The quiet bench host builds and counts in one job, pinned to a core. A build host has
no ga/beta ref, so give --base a SHA from the branch's own history, such as
`git merge-base HEAD ga/beta`, because the sync ships only that history:

    hyperi-ai remote run --quiet -- scripts/bench_optimised.py instr_time \\
        --instructions --features time-tz --base BASE_SHA --pin 0
"""

import argparse
import contextlib
import copy
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Generator
from pathlib import Path

# BOLT reads a PLT as 16-byte slots and mold's header is 32, so a build for
# BOLT links with lld whatever linker the host is set up with.
RELOCS = (
    "target.x86_64-unknown-linux-gnu.rustflags="
    '["-C", "link-arg=-Wl,--emit-relocs", "-C", "link-arg=-fuse-ld=lld"]'
)
# Percent. An arm whose repeats agree exactly still moves this much between two
# builds of one tree, from the allocator and hash seeds. The gate is 2%.
NOISE_FLOOR = 0.01
# Percent. The change an always-on edit may add to an arm, which `--against` checks.
GATE = 2.0
# glibc's per-thread malloc cache. Its state differs between processes and moves
# instruction counts by about 3%, so every measured run raises it unless `--tcache` says.
TCACHE = 4096
# Iterations: the first probe that sizes N, the least N, the most N for an
# instruction count and the most N for a timed run.
PROBE_N = 100
MIN_N = 100
INSTRUCTIONS_N = 100_000
MAX_N = 100_000_000
# What `--side` counts beside instructions, for the first build only.
SIDE_EVENTS = ("cycles:u", "branch-misses:u")
# A function line of callgrind_annotate: the cost, then the name after an optional percentage.
ANNOTATED = re.compile(r"^\s*([\d,]+)\s+(?:\(\s*[\d.]+%\)\s+)?(\S.*)$")
# Valgrind appends the hash of a Rust symbol, which differs between two builds.
SYMBOL_HASH = re.compile(r"::h[0-9a-f]{16}")
# Later flags win, so these undo the repo's own target flags.
BASELINE = (
    "target.x86_64-unknown-linux-gnu.rustflags="
    '["-C", "target-cpu=x86-64", "-C", "target-feature=-pclmulqdq"]'
)
BOLT_FLAGS = [
    "-reorder-blocks=ext-tsp",
    "-reorder-functions=cdsort",
    "-split-functions",
    "-split-all-cold",
    "-icf=all",
]


def measured_env(tcache: int) -> dict[str, str]:
    """The environment for a measured run: GLIBC_TUNABLES with the malloc cache at `tcache`.

    Any GLIBC_TUNABLES already set is kept, and the cache setting goes last.
    """
    env = dict(os.environ)
    existing = env.get("GLIBC_TUNABLES", "")
    setting = f"glibc.malloc.tcache_count={tcache}"
    env["GLIBC_TUNABLES"] = f"{existing}:{setting}" if existing else setting
    return env


def run(
    cmd: list[str],
    *,
    capture: bool = False,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> str:
    """Run `cmd` in `cwd`, echoing it, and return its stdout when captured."""
    print("+", " ".join(cmd), file=sys.stderr)
    done = subprocess.run(
        cmd,
        check=check,
        capture_output=capture,
        cwd=cwd,
        env=env,
        encoding="utf-8",
        errors="replace",
    )
    return done.stdout or ""


def bench_executable(cmd: list[str], bench: str) -> Path:
    """Build `cmd` and return the newest `bench` executable it left.

    cargo-pgo reads cargo's JSON itself and prints no artefact path.
    """
    run([*cmd, "--no-run"])
    meta = run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"], capture=True
    )
    dirs = json.loads(meta)
    # A cargo with a separate build directory keeps bench executables there.
    root = Path(dirs.get("build_directory") or dirs["target_directory"])
    found = [
        f
        for f in root.glob(f"**/release/**/{bench}-*")
        if f.is_file() and not f.suffix and f.stat().st_mode & 0o111
    ]
    if not found:
        sys.exit(f"no {bench} executable under {root}")
    return max(found, key=lambda f: f.stat().st_mtime)


def bolt(exe: Path, seconds: str) -> Path:
    """Instrument `exe`, run it for `seconds` a bench, and return the rewrite."""
    fdata = exe.with_suffix(".fdata")
    inst = exe.with_name(exe.name + ".inst")
    run(
        [
            "llvm-bolt",
            str(exe),
            "-instrument",
            "-o",
            str(inst),
            f"--instrumentation-file={fdata}",
        ]
    )
    run([str(inst), "--bench", "--profile-time", seconds])
    bolted = exe.with_name(exe.name + ".bolt")
    run(["llvm-bolt", str(exe), "-o", str(bolted), f"-data={fdata}", *BOLT_FLAGS])
    return bolted


def build_example(
    name: str, features: str, cwd: Path | None = None, out: Path | None = None
) -> Path:
    """Build the release example `name` from the tree at `cwd` and return it.

    With `out`, cargo's target and build directories go under it, so the build
    neither reads nor replaces the checkout's own artefacts.
    """
    cmd = ["cargo", "build", "--release", "-p", "grippo", "--example", name]
    if features:
        cmd += ["--features", features]
    cmd.append("--message-format=json-render-diagnostics")
    env = None
    if out:
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(out / "target")
        env["CARGO_BUILD_BUILD_DIR"] = str(out / "build")
    built = run(cmd, capture=True, cwd=cwd, env=env)
    for line in reversed(built.splitlines()):
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        target = message.get("target", {})
        if message.get("executable") and target.get("name") == name:
            return Path(message["executable"])
    sys.exit(f"no {name} executable built")


@contextlib.contextmanager
def build_pair(name: str, features: str, rev: str) -> Generator[tuple[Path, Path]]:
    """Build the example `name` at `rev`, then at the working tree, in one place.

    The same code built in another directory counts differently, so both builds
    run in turn in one worktree, with cargo's output kept apart from the
    checkout's. The worktree stays until the block ends, because an example
    reads its corpus from the tree it was built in: both read the working
    tree's.

    Args:
        name: The example to build.
        features: Its cargo features.
        rev: The revision to build first, as A.

    Yields:
        The executable built at `rev`, then the one built at the working tree.
    """
    root = Path(run(["git", "rev-parse", "--show-toplevel"], capture=True).strip())
    git = ["git", "-C", str(root)]
    head = run([*git, "rev-parse", "HEAD"], capture=True).strip()
    # Bytes, so a CRLF line in the diff still matches the file it patches.
    changes = subprocess.run(
        [*git, "diff", "--binary", "HEAD"], check=True, capture_output=True
    ).stdout
    untracked = run(
        [*git, "ls-files", "--others", "--exclude-standard", "-z"], capture=True
    )
    held = Path(tempfile.mkdtemp(prefix=".bench-pair-", dir=root.parent))
    src = held / "src"
    try:
        run([*git, "worktree", "add", "--detach", str(src), rev])
        base = held / f"{name}.base"
        shutil.copy2(build_example(name, features, src, held), base)
        run(["git", "checkout", "--quiet", "--detach", head], cwd=src)
        if changes:
            patch = held / "tree.patch"
            patch.write_bytes(changes)
            run(["git", "apply", "--binary", str(patch)], cwd=src)
        for path in filter(None, untracked.split("\0")):
            (src / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / path, src / path, follow_symlinks=False)
        tree = held / f"{name}.tree"
        shutil.copy2(build_example(name, features, src, held), tree)
        yield base, tree
    finally:
        run([*git, "worktree", "remove", "--force", str(src)], check=False)
        shutil.rmtree(held, ignore_errors=True)
        run([*git, "worktree", "prune"], check=False)
        listed = run([*git, "worktree", "list", "--porcelain"], capture=True)
        if held.exists() or str(src) in listed:
            print(f"left behind: {held}, see `git worktree list`", file=sys.stderr)


def counts(
    exe: Path, mode: str, n: int, pin: str, events: tuple[str, ...], *, tcache: int
) -> dict[str, int]:
    """The `events` that `exe MODE N` counts, from one `perf stat` run."""
    cmd = ["perf", "stat", "-x,", "-e", ",".join(events), "--", str(exe), mode, str(n)]
    if pin:
        cmd = ["taskset", "-c", pin, *cmd]
    done = subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=measured_env(tcache),
    )
    if done.returncode:
        sys.exit(f"{' '.join(cmd)} failed:\n{done.stderr}")
    # A hybrid CPU reports one line a core type, such as `cpu_core/instructions/u`,
    # and the type the run wasn't on is `<not counted>`, so the lines add. A run
    # that moved between types has each line scaled up from part of the run.
    total = dict.fromkeys(events, 0)
    for line in done.stderr.splitlines():
        cells = line.split(",")
        if len(cells) > 4 and cells[0].isdigit() and float(cells[4] or 100) < 100:
            sys.exit(f"perf scaled a count, so pin the run with --pin:\n{line}")
        if len(cells) > 2 and cells[0].isdigit():
            for event in events:
                if event.split(":")[0] in cells[2]:
                    total[event] += int(cells[0])
    for event, count in total.items():
        if not count:
            sys.exit(f"perf gave no {event} count:\n{done.stderr}")
    return total


def instructions(exe: Path, mode: str, n: int, pin: str, tcache: int) -> int:
    """The user instructions `exe MODE N` retires, from `perf stat`."""
    return counts(exe, mode, n, pin, ("instructions:u",), tcache=tcache)[
        "instructions:u"
    ]


def callgrind(exe: Path, mode: str, n: int, pin: str, tcache: int) -> int:
    """The instructions `exe MODE N` executes under Callgrind, for `--callgrind`.

    Callgrind counts on a simulated CPU, so the count is the same on a busy build
    host and with no hardware counter, at about 50 times the run's time.
    """
    cmd = [
        "valgrind",
        "--tool=callgrind",
        "--callgrind-out-file=/dev/null",
        str(exe),
        mode,
        str(n),
    ]
    if pin:
        cmd = ["taskset", "-c", pin, *cmd]
    done = subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=measured_env(tcache),
    )
    if done.returncode:
        sys.exit(f"{' '.join(cmd)} failed:\n{done.stderr}")
    found = re.search(r"Collected : (\d+)", done.stderr)
    if not found:
        sys.exit(f"callgrind gave no count:\n{done.stderr}")
    return int(found.group(1))


def profile(
    exe: Path, mode: str, n: int, pin: str, tcache: int, inclusive: bool
) -> Counter[str]:
    """Return the cost of each function in `exe MODE N` under Callgrind.

    Args:
        exe: The built example.
        mode: The arm to run.
        n: Iterations the arm runs.
        pin: A CPU to pin the run to, or "".
        tcache: glibc's malloc cache count for the run.
        inclusive: Whether a function's cost counts what it calls.

    Returns:
        The instructions of each function, its name without the symbol hash.
    """
    with tempfile.TemporaryDirectory(dir=exe.parent) as scratch:
        out = Path(scratch) / "callgrind.out"
        cmd = [
            "valgrind",
            "--tool=callgrind",
            f"--callgrind-out-file={out}",
            str(exe),
            mode,
            str(n),
        ]
        if pin:
            cmd = ["taskset", "-c", pin, *cmd]
        subprocess.run(
            cmd,
            check=True,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            env=measured_env(tcache),
        )
        annotate = ["callgrind_annotate", "--auto=no", "--threshold=100"]
        if inclusive:
            annotate.append("--inclusive=yes")
        text = subprocess.run(
            [*annotate, str(out)],
            check=True,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        ).stdout
    cost: Counter[str] = Counter()
    listed = False
    for line in text.splitlines():
        if "file:function" in line:
            listed = True
        elif listed and (found := ANNOTATED.match(line)):
            name = SYMBOL_HASH.sub("", found[2].rsplit(" [", 1)[0])
            cost[name.removeprefix("???:")] += int(found[1].replace(",", ""))
    return cost


def print_profile(exe: Path, mode: str, n: int, args: argparse.Namespace) -> None:
    """Print the `--top` costliest functions of one iteration of `mode`.

    An iteration is the profile at `n` less the profile at 0, over `n`, as for the
    counts, once by each function's own cost and once with what it calls.

    Args:
        exe: The built example.
        mode: The arm to profile.
        n: Iterations the arm runs.
        args: The parsed command line.
    """
    for inclusive in (False, True):
        full = profile(exe, mode, n, args.pin, args.tcache, inclusive)
        base = profile(exe, mode, 0, args.pin, args.tcache, inclusive)
        each = {name: (full[name] - base[name]) / n for name in full}
        print(f"\n{mode}, {'inclusive' if inclusive else 'self'}, an iteration:")
        for name, cost in sorted(each.items(), key=lambda kv: -kv[1])[: args.top]:
            print(f"  {cost:>16,.0f}  {name}")


def side_events(
    exe: Path, mode: str, args: argparse.Namespace
) -> dict[str, tuple[float, float]]:
    """Each of `SIDE_EVENTS` an iteration of `exe`: (the count at N less the count at 0) / N.

    Cycles move with whatever else the host runs, so `N` grows until the arm runs for
    `--seconds`, the estimate is the median of the repeats, and the spread is the
    middle half over the median, as for elapsed time.
    """
    timed = copy.copy(args)
    timed.elapsed = True
    n = iterations(exe, mode, timed)
    found: dict[str, list[float]] = {event: [] for event in SIDE_EVENTS}
    for _ in range(args.repeats):
        base = counts(exe, mode, 0, args.pin, SIDE_EVENTS, tcache=args.tcache)
        full = counts(exe, mode, n, args.pin, SIDE_EVENTS, tcache=args.tcache)
        for event in SIDE_EVENTS:
            found[event].append((full[event] - base[event]) / n)
    return {
        event: (statistics.median(v), spread(v, statistics.median))
        for event, v in found.items()
    }


def elapsed(exe: Path, mode: str, n: int, pin: str, tcache: int) -> float:
    """Seconds `exe MODE N` takes, for the elapsed-time pass."""
    cmd = [str(exe), mode, str(n)]
    if pin:
        cmd = ["taskset", "-c", pin, *cmd]
    start = time.perf_counter()
    subprocess.run(cmd, check=True, capture_output=True, env=measured_env(tcache))
    return time.perf_counter() - start


def warm(exe: Path, mode: str, args: argparse.Namespace) -> None:
    """Keep the pinned core busy for `--warmup` seconds, so it reaches its steady clock."""
    end = time.monotonic() + args.warmup
    while time.monotonic() < end:
        elapsed(exe, mode, args.n or PROBE_N, args.pin, args.tcache)


def iterations(exe: Path, mode: str, args: argparse.Namespace) -> int:
    """`N` for an arm: `--n`, else enough to run for `--seconds`.

    An instruction count is exact well below the old fixed N of 100,000, so it
    stays the cap there, and an arm that builds its patterns on every pass
    counts in seconds instead of minutes.
    """
    if args.n:
        return args.n
    setup = statistics.median(
        elapsed(exe, mode, 0, args.pin, args.tcache) for _ in range(3)
    )
    cap = MAX_N if args.elapsed else INSTRUCTIONS_N
    probe = PROBE_N
    while True:
        took = statistics.median(
            elapsed(exe, mode, probe, args.pin, args.tcache) for _ in range(3)
        )
        # A probe has to dwarf the start of a process, or it sizes N from noise.
        if took - setup >= 0.25 or probe >= cap:
            break
        probe = min(probe * 8, cap)
    each = max((took - setup) / probe, 1e-9)
    return max(MIN_N, min(int(args.seconds / each), cap))


def per_iteration(
    exes: list[Path], mode: str, args: argparse.Namespace
) -> tuple[int, list[list[float]]]:
    """One estimate a repeat for each of `exes`: (the count at N less the count at 0) / N.

    The count at 0 is the setup, the corpus read and the plans built, so it
    drops out along with the process's own start. The binaries take turns
    inside a repeat, in the opposite order each repeat, so a host that drifts
    moves them alike. Returns `N` and the estimates for each binary.
    """
    measure = elapsed if args.elapsed else callgrind if args.callgrind else instructions
    centre = statistics.median if args.elapsed else statistics.mean
    n = iterations(exes[0], mode, args)
    setups: list[list[float]] = [[] for _ in exes]
    runs: list[list[float]] = [[] for _ in exes]
    for r in range(args.repeats):
        for i in turns(len(exes), r):
            setups[i].append(measure(exes[i], mode, 0, args.pin, args.tcache))
    for r in range(args.repeats):
        for i in turns(len(exes), r):
            total = measure(exes[i], mode, n, args.pin, args.tcache)
            runs[i].append((total - centre(setups[i])) / n)
    return n, runs


def turns(count: int, repeat: int) -> list[int]:
    """The order `count` binaries run in on repeat `repeat`: reversed on odd ones."""
    order = list(range(count))
    return order[::-1] if repeat % 2 else order


def spread(runs: list[float], centre=statistics.mean) -> float:
    """How far the repeats range, as a percent of their centre.

    Instruction counts centre on the mean and range from the lowest to the
    highest repeat. Elapsed time centres on the median and ranges over the
    middle half, since the host stalls for a repeat or two and one stall would
    otherwise set the spread.
    """
    middle = centre(runs)
    if not middle:
        return 0.0
    if centre is statistics.median and len(runs) >= 4:
        low, _, high = statistics.quantiles(runs, n=4, method="inclusive")
        return 100 * (high - low) / middle
    return 100 * (max(runs) - min(runs)) / middle


def arms(exe: Path, wanted: str) -> list[str]:
    """The arms of `exe`, or those of `wanted`, a comma list."""
    listed = subprocess.run(
        [str(exe), "list"], check=True, capture_output=True, encoding="utf-8"
    ).stdout.split()
    if not wanted:
        return listed
    chosen = wanted.split(",")
    missing = [a for a in chosen if a not in listed]
    if missing:
        sys.exit(f"{exe.name} has no arm {missing}, it has {listed}")
    return chosen


def shown(value: float, unit: str) -> str:
    """An estimate as the table prints it: ns for elapsed time, else a count."""
    return f"{value * 1e9:,.1f} ns" if unit == "elapsed" else f"{value:,.1f}"


def report(rows: list[tuple[str, float, float]], unit: str) -> None:
    """Print a markdown table of an estimate and its spread a row."""
    print(f"| Arm | {unit} an iteration | Spread over the repeats |")
    print("| --- | --- | --- |")
    for arm, value, wide in rows:
        print(f"| {arm} | {shown(value, unit)} | {wide:.2f}% |")


def report_side(
    rows: list[tuple[str, float]], sides: dict[str, dict[str, tuple[float, float]]]
) -> None:
    """Print the `--side` counts of each arm beside its instructions."""
    print(
        "\n| Arm | Instructions | Cycles | Spread | Branch misses | Spread | Cycles an instruction |"
    )
    print("| --- | --- | --- | --- | --- | --- | --- |")
    for mode, instr in rows:
        cycles, cycles_spread = sides[mode]["cycles:u"]
        misses, misses_spread = sides[mode]["branch-misses:u"]
        print(
            f"| {mode} | {instr:,.1f} | {cycles:,.1f} | {cycles_spread:.2f}% "
            f"| {misses:,.2f} | {misses_spread:.2f}% | {cycles / instr:.3f} |"
        )


def compare(
    rows: list[tuple[str, float, float, float, float]], unit: str, control: bool
) -> bool:
    """Print B against A a row and return whether every row held.

    A control row holds when B is within the wider spread of the two, or
    `NOISE_FLOOR` where counting instructions. Any other row holds unless B
    adds more than `GATE` percent to A, so a faster row always holds.
    """
    held = True
    floor = 0.0 if unit == "elapsed" else NOISE_FLOOR
    head = "Within the spread" if control else "Within the gate"
    print(f"| Arm | A | B | Change | Spread | {head} |")
    print("| --- | --- | --- | --- | --- | --- |")
    for arm, a, b, wide_a, wide_b in rows:
        change = 100 * (b - a) / a if a else 0.0
        reach = max(wide_a, wide_b, floor)
        limit = reach if control else GATE
        ok = abs(change) <= limit if control else change <= limit
        held &= ok
        print(
            f"| {arm} | {shown(a, unit)} | {shown(b, unit)} | {change:+.3f}% "
            f"| {reach:.3f}% | {'yes' if ok else 'NO'} |"
        )
    return held


def instruction_mode(args: argparse.Namespace) -> None:
    """Run an example's arms and print the instructions an iteration each.

    `--control` builds the same tree twice and reads the second build against
    the first, or with `--against` reads that build as the second. An arm that
    moves more than its spread, or `NOISE_FLOOR`, voids the run, since a change
    can't be told from what a build alone does.

    Elapsed time (`--elapsed`) is the same loop on a clock. It waits for a
    host kept for it: pinned to one core with `--pin 0`, a `--warmup` of 45 s
    and the bench lease. Nothing publishes it from any other host.

    `--base REV` builds REV as A and the working tree as B in one directory,
    the one way to read a change against the gate.
    """
    if args.base:
        with build_pair(args.bench, args.features, args.base) as (first, second):
            args.against = second
            run_builds(args, first, arms(first, args.arms))
        return
    first = args.exe or build_example(args.bench, args.features)
    names = arms(first, args.arms)
    # A copy, as `--control` builds over `first`, in a directory of its own
    # beside it, as a temp mount may not run it.
    held = Path(tempfile.mkdtemp(prefix=".bench-first-", dir=first.parent))
    keep = held / first.name
    try:
        shutil.copy2(first, keep)
        run_builds(args, keep, names)
    finally:
        shutil.rmtree(held, ignore_errors=True)


def run_builds(args: argparse.Namespace, keep: Path, names: list[str]) -> None:
    """Run each arm of `names` on `keep` and any second build, and print them.

    Args:
        args: The parsed command line.
        keep: The copy of the first build.
        names: The arms to run.
    """
    unit = "elapsed" if args.elapsed else "instructions"
    other: Path | None = args.against
    if args.control and other is None:
        run(["cargo", "clean", "--release", "--package", "grippo"])
        other = build_example(args.bench, args.features)
    exes = [keep] if other is None else [keep, other]
    if args.elapsed and args.warmup:
        warm(keep, names[0], args)
    rows = []
    sides: dict[str, dict[str, tuple[float, float]]] = {}
    n_of: dict[str, int] = {}
    centre = statistics.median if args.elapsed else statistics.mean
    for mode in names:
        n_of[mode], runs = per_iteration(exes, mode, args)
        if args.raw:
            scale = 1e9 if args.elapsed else 1.0
            for exe, r in zip(exes, runs, strict=True):
                values = [round(v * scale, 2) for v in r]
                print(f"# {mode} {exe.name}: {values}", file=sys.stderr)
        rows.append((mode, [(centre(r), spread(r, centre)) for r in runs]))
        if args.side and not args.elapsed:
            sides[mode] = side_events(exes[0], mode, args)
    print(
        f"{args.bench}, {args.repeats} repeats, {platform.node()}, "
        f"{time.strftime('%Y-%m-%d')}"
    )
    print("N: " + ", ".join(f"{mode} {n:,}" for mode, n in n_of.items()))
    report([(mode, both[0][0], both[0][1]) for mode, both in rows], unit)
    if sides:
        report_side([(mode, both[0][0]) for mode, both in rows], sides)
    if args.top:
        for mode, n in n_of.items():
            print_profile(keep, mode, n, args)
    if other is None:
        return
    if args.control:
        heading = "same tree built a second time"
    elif args.base:
        heading = f"working tree, built where {args.base} was"
    else:
        heading = str(other)
    print(f"\nB, the {heading}, against A, the first:")
    held = compare(
        [(m, a[0], b[0], a[1], b[1]) for m, (a, b) in rows], unit, args.control
    )
    if args.control and not held:
        sys.exit("the control moved past its spread: the run is void")
    if not held:
        sys.exit(f"a row moved past the {GATE}% gate")


def main() -> None:
    """Parse the arguments and build the bench."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("bench", help="a bench, or with --instructions an example")
    parser.add_argument(
        "--instructions",
        action="store_true",
        help=(
            "count the user instructions of each arm of an example workload, with "
            "GLIBC_TUNABLES setting glibc's malloc cache to --tcache for every run"
        ),
    )
    parser.add_argument(
        "--side",
        action="store_true",
        help="with --instructions, also count cycles:u and branch-misses:u of the first build",
    )
    parser.add_argument("--arms", default="", help="arms to run, comma separated")
    parser.add_argument(
        "--n", type=int, help="iterations an arm runs, in place of sizing to --seconds"
    )
    parser.add_argument(
        "--tcache",
        type=int,
        default=TCACHE,
        help="glibc's malloc cache count for every run",
    )
    parser.add_argument("--repeats", type=int, default=3, help="runs for each count")
    parser.add_argument("--control", action="store_true", help="build twice, compare")
    parser.add_argument("--elapsed", action="store_true", help="time, not instructions")
    parser.add_argument(
        "--callgrind",
        action="store_true",
        help="with --instructions, count under Callgrind in place of perf stat",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=0,
        help="with --callgrind, also list the TOP costliest functions of each arm's first build",
    )
    parser.add_argument("--pin", default="", help="a CPU to pin the runs to")
    parser.add_argument("--warmup", type=int, default=0, help="seconds, with --elapsed")
    parser.add_argument(
        "--seconds",
        type=float,
        default=2.0,
        help="the time an arm's run takes: N grows to fit, up to 100,000 for a count",
    )
    parser.add_argument(
        "--raw", action="store_true", help="print each repeat to stderr"
    )
    parser.add_argument(
        "--exe", type=Path, help="a built example to run as A, in place of a build"
    )
    parser.add_argument(
        "--against",
        type=Path,
        help="a second build of the example as B: arms take turns, B read against A",
    )
    parser.add_argument(
        "--base",
        default="",
        help="a revision to build as A, with the working tree as B, both in one place",
    )
    parser.add_argument("--features", default="")
    parser.add_argument("--bolt", action="store_true", help="BOLT the PGO binary")
    parser.add_argument("--run", action="store_true", help="run the result")
    parser.add_argument("--profile-time", default="5", help="seconds a bench trains")
    parser.add_argument(
        "--baseline",
        action="store_true",
        help="build for plain x86-64, as a consumer with no target flags does",
    )
    args = parser.parse_args()
    if args.base and (args.exe or args.against or args.control):
        parser.error("--base builds both sides: drop --exe, --against and --control")
    if args.callgrind and args.elapsed:
        parser.error("--callgrind counts instructions: drop --elapsed")
    if args.callgrind and not args.instructions:
        parser.error("--callgrind counts an example's instructions: add --instructions")
    if args.callgrind and args.side:
        parser.error("--side counts with perf stat: drop it with --callgrind")
    if args.top and not args.callgrind:
        parser.error("--top lists Callgrind's functions: add --callgrind")
    # A shared bench slot hands the job its CPU, and other jobs run on the rest.
    if shared_cpu := os.environ.get("HYPERI_AI_BENCH_CPU"):
        if args.elapsed:
            parser.error("a shared bench slot counts instructions only: drop --elapsed")
        args.pin = shared_cpu
    if args.instructions or args.elapsed:
        instruction_mode(args)
        return
    cargo = ["-p", "grippo", "--bench", args.bench]
    if args.features:
        cargo += ["--features", args.features]
    if args.baseline:
        cargo += ["--config", BASELINE]
    run(
        [
            "cargo",
            "pgo",
            "bench",
            "--",
            *cargo,
            "--",
            "--profile-time",
            args.profile_time,
        ]
    )
    optimise = ["cargo", "pgo", "optimize", "bench", "--", *cargo]
    if args.bolt:
        optimise += ["--config", RELOCS]
    exe = bench_executable(optimise, args.bench)
    if args.bolt:
        exe = bolt(exe, args.profile_time)
    print(exe)
    if args.run:
        run([str(exe), "--bench"])


if __name__ == "__main__":
    main()
