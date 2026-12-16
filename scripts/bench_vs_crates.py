#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/bench_vs_crates.py
# Purpose:   Read time, CPU time, instructions and allocations a record from the vs_crates bench
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Run the arms of the vs_crates bench and print what one record costs.

`vs_crates ARM N` runs N records of one arm, so a figure for one record is the
difference between two run lengths over the difference in N. The start of the
process and the setup, which read the corpus and compile the rule, drop out of
it. Each repeat runs every arm, so a host that drifts moves them alike.

    scripts/bench_vs_crates.py --exe ./vs_crates --pin 0 --warmup 45
    scripts/bench_vs_crates.py --exe ./vs_crates --allocs

Without --allocs each run is under `perf stat -e task-clock,instructions:u`,
and the table has elapsed time, CPU time and instructions a record. With it the
bench runs under jemalloc with its thread cache off, which counts every malloc
call of the process, the C library of the grok crate's engine included.
"""

import argparse
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path

# glibc's per-thread malloc cache. Its state differs between processes and moves
# instruction counts by about 3%, so every measured run raises it.
TCACHE = "glibc.malloc.tcache_count=4096"
JEMALLOC = "/usr/lib/x86_64-linux-gnu/libjemalloc.so.2"
# With the thread cache off, jemalloc's nmalloc counts every call. The options
# leave the one table this script reads: the totals of arena 0.
JEMALLOC_CONF = "tcache:false,stats_print:true,stats_print_opts:mdlxe"


def measured_env(allocs: bool) -> dict[str, str]:
    """The environment of a measured run."""
    env = dict(os.environ)
    if allocs:
        env["LD_PRELOAD"] = JEMALLOC
        env["MALLOC_CONF"] = JEMALLOC_CONF
        return env
    existing = env.get("GLIBC_TUNABLES", "")
    env["GLIBC_TUNABLES"] = f"{existing}:{TCACHE}" if existing else TCACHE
    return env


def arms(exe: Path, wanted: str) -> list[str]:
    """The arms of `exe`, or those `wanted` names, a comma list of arms or arm prefixes."""
    listed = subprocess.run(
        [str(exe), "list"], check=True, capture_output=True, encoding="utf-8"
    ).stdout.split()
    if not wanted:
        return listed
    prefixes = wanted.split(",")
    chosen = [a for a in listed if any(a.startswith(p) for p in prefixes)]
    missing = [p for p in prefixes if not any(a.startswith(p) for a in listed)]
    if missing:
        sys.exit(f"{exe.name} has no arm starting {missing}")
    return chosen


def perf_counts(stderr: str) -> dict[str, float]:
    """The CPU seconds and user instructions `perf stat -x,` printed on stderr.

    A hybrid CPU reports one line a core type, and the type the run wasn't on is
    `<not counted>`, so the lines add. A count perf scaled from part of the run is
    refused, as bench_optimised refuses it.
    """
    out: dict[str, float] = {}
    for line in stderr.splitlines():
        cells = line.split(",")
        if len(cells) < 3 or not cells[0].replace(".", "", 1).isdigit():
            continue
        if len(cells) > 4 and float(cells[4] or 100) < 100:
            sys.exit(f"perf scaled a count, so pin the run with --pin:\n{line}")
        if "task-clock" in cells[2]:
            out["cpu"] = out.get("cpu", 0.0) + float(cells[0]) / 1e3
        elif "instructions" in cells[2]:
            out["instr"] = out.get("instr", 0.0) + float(cells[0])
    return out


def run_once(exe: Path, arm: str, n: int, args: argparse.Namespace) -> dict[str, float]:
    """One run of `exe ARM N`: elapsed seconds, CPU seconds and user instructions."""
    cmd = [str(exe), arm, str(n)]
    if not args.allocs and args.perf:
        cmd = ["perf", "stat", "-x,", "-e", "task-clock,instructions:u", "--", *cmd]
    if args.pin:
        cmd = ["taskset", "-c", args.pin, *cmd]
    start = time.perf_counter()
    done = subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=measured_env(args.allocs),
    )
    took = time.perf_counter() - start
    if done.returncode:
        sys.exit(f"{' '.join(cmd)} failed:\n{done.stderr}")
    out = {"wall": took}
    if args.allocs:
        # The `total:` row: allocated bytes, nmalloc, a rate, ndalloc, a rate, nrequests.
        totals = [
            ln.split() for ln in done.stderr.splitlines() if ln.startswith("total:")
        ]
        if not totals:
            sys.exit(f"jemalloc printed no totals for {arm}:\n{done.stderr}")
        out["allocs"] = float(totals[0][2])
        return out
    out.update(perf_counts(done.stderr))
    return out


def length(exe: Path, arm: str, args: argparse.Namespace) -> int:
    """A run length that keeps the arm busy for `--seconds`, or `--records` when set."""
    if args.records:
        return args.records
    zero = statistics.median(run_once(exe, arm, 0, args)["wall"] for _ in range(3))
    probe = 20_000
    while True:
        some = statistics.median(
            run_once(exe, arm, probe, args)["wall"] for _ in range(3)
        )
        # A probe has to dwarf the start of a process, or it sizes N from noise.
        if some - zero >= 0.05 or probe >= 200_000_000:
            break
        probe *= 10
    each = max((some - zero) / probe, 1e-9)
    return max(probe, min(int(args.seconds / each), 200_000_000))


def spread(values: list[float]) -> float:
    """The middle half of the repeats as a percent of their median.

    A shared host stalls one repeat now and then, and the full range would show
    only that.
    """
    middle = statistics.median(values)
    if not middle:
        return 0.0
    if len(values) >= 4:
        low, _, high = statistics.quantiles(values, n=4, method="inclusive")
        return 100 * (high - low) / middle
    return 100 * (max(values) - min(values)) / middle


def slopes(
    exe: Path, names: list[str], args: argparse.Namespace
) -> tuple[dict[str, int], dict[str, dict[str, list[float]]]]:
    """Per arm, per figure, the cost of one record in each repeat."""
    sizes = {a: length(exe, a, args) for a in names}
    found: dict[str, dict[str, list[float]]] = {a: {} for a in names}
    for _ in range(args.repeats):
        for arm in names:
            long_n = sizes[arm]
            short_n = long_n // 4
            short = run_once(exe, arm, short_n, args)
            long = run_once(exe, arm, long_n, args)
            for key in long:
                if key in short:
                    found[arm].setdefault(key, []).append(
                        (long[key] - short[key]) / (long_n - short_n)
                    )
    return sizes, found


def report(
    sizes: dict[str, int], found: dict[str, dict[str, list[float]]], allocs: bool
) -> None:
    """Print a markdown row an arm."""
    if allocs:
        print("| Arm | Allocations a record |")
        print("| --- | --- |")
        for arm, got in found.items():
            print(f"| {arm} | {statistics.median(got['allocs']):.2f} |")
        return
    print(
        "| Arm | Records | ns a record | CPU ns a record | Instructions a record | Spread |"
    )
    print("| --- | --- | --- | --- | --- | --- |")
    for arm, got in found.items():
        wall = statistics.median(got["wall"]) * 1e9
        cpu = f"{statistics.median(got['cpu']) * 1e9:,.1f}" if "cpu" in got else "-"
        instr = f"{statistics.median(got['instr']):,.1f}" if "instr" in got else "-"
        print(
            f"| {arm} | {sizes[arm]:,} | {wall:,.1f} | {cpu} | {instr} "
            f"| {spread(got['wall']):.1f}% |"
        )


def main() -> None:
    """Parse the arguments, warm the host, run every arm and print the table."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--exe", type=Path, required=True, help="the built vs_crates bench"
    )
    parser.add_argument(
        "--arms", default="", help="arms or arm prefixes to run, comma separated"
    )
    parser.add_argument("--repeats", type=int, default=5, help="runs for each count")
    parser.add_argument(
        "--seconds", type=float, default=1.0, help="the longest run of an arm"
    )
    parser.add_argument(
        "--records",
        type=int,
        default=0,
        help="the longest run, in records, for every arm: a count needs no more than a few thousand",
    )
    parser.add_argument("--pin", default="", help="a CPU to pin the runs to")
    parser.add_argument(
        "--warmup", type=int, default=0, help="seconds to keep the core busy first"
    )
    parser.add_argument(
        "--allocs", action="store_true", help="count malloc calls under jemalloc"
    )
    parser.add_argument(
        "--no-perf", dest="perf", action="store_false", help="time only"
    )
    args = parser.parse_args()
    names = arms(args.exe, args.arms)
    end = time.monotonic() + args.warmup
    while time.monotonic() < end:
        run_once(args.exe, names[0], 200_000, args)
    sizes, found = slopes(args.exe, names, args)
    print(
        f"{args.exe.name}, {args.repeats} repeats, {platform.node()}, "
        f"{time.strftime('%Y-%m-%d')}, pinned to {args.pin or 'no CPU'}"
    )
    report(sizes, found, args.allocs)


if __name__ == "__main__":
    main()
