"""Tests for the perf counts bench_vs_crates reads from `perf stat -x,`."""

import bench_vs_crates
import pytest


def test_perf_counts_adds_the_lines_of_each_core_type() -> None:
    stderr = (
        "1000.5,msec,task-clock,1000500000,100.00,,\n"
        "9000,,instructions:u,800,100.00,,\n"
        "<not counted>,,instructions:u,0,0.00,,\n"
    )

    counts = bench_vs_crates.perf_counts(stderr)

    assert counts["cpu"] == pytest.approx(1.0005)
    assert counts["instr"] == 9000


def test_perf_counts_refuses_a_count_perf_scaled_from_part_of_the_run() -> None:
    with pytest.raises(SystemExit, match="perf scaled a count"):
        bench_vs_crates.perf_counts("9000,,instructions:u,800,50.00,,\n")
