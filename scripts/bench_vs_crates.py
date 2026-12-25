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
import sys
import time
from pathlib import Path

import bench_optimised as bo

EVENTS = ("task-clock", "instructions:u")
JEMALLOC = "/usr/lib/x86_64-linux-gnu/libjemalloc.so.2"
# With the thread cache off, jemalloc's nmalloc counts every call. The options
# leave the one table this script reads: the totals of arena 0.
JEMALLOC_CONF = "tcache:false,stats_print:true,stats_print_opts:mdlxe"


def arms(exe: Path, wanted: str) -> list[str]:
    """The arms of `exe`, or those `wanted` names, a comma list of arms or arm prefixes."""
    listed = bo.arms(exe, "")
    prefixes = [p for p in wanted.split(",") if p]
    if missing := [p for p in prefixes if not any(a.startswith(p) for a in listed)]:
        sys.exit(f"{exe.name} has no arm starting {missing}")
    return [a for a in listed if a.startswith(tuple(prefixes))] if prefixes else listed


def run_once(exe: Path, arm: str, n: int, args: argparse.Namespace) -> dict[str, float]:
    """One run of `exe ARM N`: elapsed and CPU nanoseconds, instructions or mallocs."""
    if args.allocs:
        env = dict(os.environ, LD_PRELOAD=JEMALLOC, MALLOC_CONF=JEMALLOC_CONF)
        printed = bo.pinned([str(exe), arm, str(n)], args.pin, env)
        # The `total:` row: allocated bytes, nmalloc, a rate, ndalloc, a rate, nrequests.
        totals = [ln.split() for ln in printed.splitlines() if ln.startswith("total:")]
        if not totals:
            sys.exit(f"jemalloc printed no totals for {arm}:\n{printed}")
        return {"allocs": float(totals[0][2])}
    start = time.perf_counter()
    if args.perf:
        events = tuple(e for e in EVENTS if bo.has_event(e, args.pin))
        got = bo.counts(exe, arm, n, args.pin, events, tcache=bo.TCACHE)
    else:
        got = {}
        bo.pinned([str(exe), arm, str(n)], args.pin, bo.measured_env(bo.TCACHE))
    return {"elapsed": (time.perf_counter() - start) * 1e9, **got}


def slopes(
    exe: Path, names: list[str], args: argparse.Namespace
) -> tuple[dict[str, int], dict[str, dict[str, list[float]]]]:
    """Per arm, per figure, the cost of one record in each repeat."""
    sized = argparse.Namespace(
        **vars(args), n=args.records, elapsed=True, tcache=bo.TCACHE
    )
    sizes = {a: bo.iterations(exe, a, sized) for a in names}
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
        middle = {key: statistics.median(each) for key, each in got.items()}
        shown = [
            f"{middle[key]:,.1f}" if key in middle else "-"
            for key in ("elapsed", *EVENTS)
        ]
        spread = bo.spread(got["elapsed"], statistics.median)
        print(f"| {arm} | {sizes[arm]:,} | {' | '.join(shown)} | {spread:.1f}% |")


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
