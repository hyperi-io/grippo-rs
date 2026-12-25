"""Tests for bench_optimised: what a comparison holds, and which flags it takes."""

import argparse
import platform
import shutil
import subprocess
import sys
from pathlib import Path

import bench_optimised as bo
import pytest


@pytest.mark.parametrize(
    ("before", "after", "control", "held"),
    [
        (100, 102, False, True),
        (100, 102.1, False, False),
        (100, 50, False, True),
        (100, 100.02, True, False),
        (0, 999, False, False),
        (100, 0, False, False),
        (100, -1, False, False),
        (100, float("nan"), False, False),
    ],
)
def test_a_row_holds_inside_its_limit_and_only_with_two_counts(
    before: float, after: float, control: bool, held: bool
) -> None:
    rows = [("arm", before, after, 0.0, 0.0)]
    assert bo.compare(rows, "instructions", control) is held


@pytest.mark.parametrize("flag", ["--baseline", "--bolt", "--run"])
@pytest.mark.parametrize("mode", ["--instructions", "--elapsed"])
def test_a_flag_an_example_run_would_ignore_is_an_error(
    flag: str, mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "argv", ["bench_optimised.py", "instr_ua", mode, flag])
    with pytest.raises(SystemExit) as stopped:
        bo.main()
    assert stopped.value.code == 2


def test_perf_counts_add_the_lines_of_each_core_type() -> None:
    printed = (
        "1000.5,msec,task-clock,1000500000,100.00,,\n"
        "9000,,cpu_core/instructions/u,800,100.00,,\n"
        "<not counted>,,cpu_atom/instructions/u,0,0.00,,\n"
    )

    counts = bo.perf_counts(printed, ("task-clock", "instructions:u"))

    assert counts == {"task-clock": 1_000_500_000, "instructions:u": 9000}


def test_perf_counts_keep_an_event_that_never_happened() -> None:
    printed = "0,,cpu_core/ld_blocks.store_forward/u,800,100.00,,\n"
    assert bo.perf_counts(printed, (bo.HELD_LOADS,)) == {bo.HELD_LOADS: 0}


@pytest.mark.parametrize(
    ("instr", "cycles", "loads", "cells"),
    [
        (800.0, 400.0, 16.0, "0.500 | 16.00 | 52.0%"),
        (800.0, 400.0, 0.0, "0.500 | 0.00 | 0.0%"),
        (800.0, 400.0, None, "0.500 | - | -"),
        (800.0, 0.0, 16.0, "0.000 | 16.00 | -"),
        (800.0, -4.0, 16.0, "- | 16.00 | -"),
        (0.0, 400.0, 16.0, "- | 16.00 | 52.0%"),
    ],
    ids=["held", "none held", "not counted", "no cycles", "under 0", "no instructions"],
)
def test_side_rows_give_the_share_of_cycles_held_loads_cost(
    instr: float,
    cycles: float,
    loads: float | None,
    cells: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    side = {"cycles:u": (cycles, 0.1), "branch-misses:u": (1.0, 0.0)}
    if loads is not None:
        side[bo.HELD_LOADS] = (loads, 0.0)
    bo.report_side([("arm", instr)], [side])
    assert capsys.readouterr().out.rstrip().endswith(f"| {cells} |")


@pytest.mark.parametrize(
    ("printed", "exits", "counted"),
    [
        ("0,,cpu_core/ld_blocks.store_forward/u,800,100.00,,", 0, True),
        ("<not supported>,,ld_blocks.store_forward:u,0,100.00,,", 0, False),
        ("<not counted>,,ld_blocks.store_forward:u,0,100.00,,", 0, False),
        ("event syntax error: 'ld_blocks.store_forward:u'", 129, False),
    ],
    ids=["a number", "not supported", "not counted", "unknown"],
)
def test_an_event_counts_only_where_perf_gives_it_a_number(
    printed: str,
    exits: int,
    counted: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    perf = tmp_path / "perf"
    perf.write_text(
        f'#!/bin/sh\necho "{printed}" >&2\nexit {exits}\n', encoding="utf-8"
    )
    perf.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    bo.has_event.cache_clear()
    assert bo.has_event(bo.HELD_LOADS, "") is counted


@pytest.mark.parametrize(
    ("printed", "says"),
    [
        ("9000,,instructions:u,800,50.00,,\n", "perf scaled a count"),
        ("<not counted>,,instructions:u,0,0.00,,\n", "perf gave no instructions:u"),
    ],
    ids=["scaled", "none"],
)
def test_perf_counts_refuse_a_count_that_is_not_whole(printed: str, says: str) -> None:
    with pytest.raises(SystemExit, match=says):
        bo.perf_counts(printed, ("instructions:u",))


@pytest.mark.parametrize("callgrind", [False, True])
def test_a_second_build_prints_after_the_first_and_callgrind_gates_nothing(
    callgrind: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    side = {"cycles:u": (1.0, 0.0), "branch-misses:u": (0.0, 0.0)}
    monkeypatch.setattr(bo, "per_iteration", lambda *_: (9, [[100.0], [200.0]]))
    monkeypatch.setattr(bo, "side_events", lambda exes, *_: [side for _ in exes])
    flags = dict.fromkeys(("elapsed", "control", "raw", "top", "base"), False)
    args = argparse.Namespace(
        **flags, bench="x", repeats=1, side=True, callgrind=callgrind, against="b"
    )

    if callgrind:
        bo.run_builds(args, Path("a"), ["arm"])
    else:
        with pytest.raises(SystemExit, match="a row moved past"):
            bo.run_builds(args, Path("a"), ["arm"])

    out = capsys.readouterr().out
    assert out.index("| arm | 100.0 | 1.0 |") < out.index("| arm, B | 200.0 | 1.0 |")
    assert ("gates nothing" in out) is callgrind


ALLOCATES = """
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
  static void *volatile held;
  void *out;
  for (int n = atoi(argv[2]); n > 0; n--) {
    if (!strcmp(argv[1], "malloc")) held = malloc(10);
    if (!strcmp(argv[1], "calloc")) held = calloc(3, 5);
    if (!strcmp(argv[1], "realloc")) held = realloc(held, 40);
    if (!strcmp(argv[1], "aligned")) held = aligned_alloc(64, 64);
    if (!strcmp(argv[1], "memalign") && !posix_memalign(&out, 64, 128)) held = out;
  }
}
"""


@pytest.mark.skipif(
    platform.libc_ver()[0] != "glibc" or not shutil.which("cc"),
    reason="the shim wraps glibc's allocator",
)
def test_the_shim_counts_every_way_to_ask_for_a_block(tmp_path: Path) -> None:
    exe, shim = tmp_path / "asks", tmp_path / "count.so"
    code = tmp_path / "asks.c"
    code.write_text(ALLOCATES, encoding="utf-8")
    source = Path(bo.__file__).with_name("alloc_count.c")
    subprocess.run(["cc", "-O0", "-o", str(exe), str(code)], check=True)
    subprocess.run(["cc", "-shared", "-fPIC", "-o", str(shim), str(source)], check=True)

    def a_call(mode: str) -> tuple[int, int]:
        two, five = (bo.allocations(exe, mode, n, shim) for n in (2, 5))
        return (five[0] - two[0]) // 3, (five[1] - two[1]) // 3

    sizes = {"malloc": 10, "calloc": 15, "realloc": 40, "aligned": 64, "memalign": 128}
    assert {mode: a_call(mode) for mode in sizes} == {
        mode: (1, size) for mode, size in sizes.items()
    }
