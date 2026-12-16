"""Tests for how_fast: the crate labels from Cargo.lock, the cycle cross-check and the TSV."""

import argparse
import subprocess
from collections.abc import Iterator
from pathlib import Path

import how_fast
import pytest

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CEL_A = "git+https://example.com/cel?rev=a"
CEL_B = "git+https://example.com/cel?rev=b"
LOCK_TEXT = f"""\
version = 4

[[package]]
name = "grippo"
version = "0.1.0"
dependencies = [
 "csv",
 "regex 1.10.6",
]

[[package]]
name = "grippo-bench"
version = "0.1.0"
dependencies = [
 "bench-harness",
 "cel 0.16.1 ({CEL_A})",
 "csv",
 "regex 1.11.0",
]

[[package]]
name = "bench-harness"
version = "0.2.0"
source = "{REGISTRY}"
dependencies = [
 "cel 0.16.1 ({CEL_B})",
]

[[package]]
name = "cel"
version = "0.16.1"
source = "{CEL_A}#aaaa"

[[package]]
name = "cel"
version = "0.16.1"
source = "{CEL_B}#bbbb"

[[package]]
name = "csv"
version = "1.4.0"
source = "{REGISTRY}"

[[package]]
name = "regex"
version = "1.10.6"
source = "{REGISTRY}"

[[package]]
name = "regex"
version = "1.11.0"
source = "{REGISTRY}"

[[package]]
name = "orphan"
version = "9.9.9"
source = "{REGISTRY}"
"""


@pytest.fixture
def lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    path = tmp_path / "Cargo.lock"
    path.write_text(LOCK_TEXT, encoding="utf-8", newline="\n")
    monkeypatch.setattr(how_fast, "LOCK", path)
    how_fast.lock_graph.cache_clear()
    yield
    how_fast.lock_graph.cache_clear()


def test_locked_names_the_versions_the_members_reach(lock: None) -> None:
    assert how_fast.locked("csv") == "csv 1.4.0"
    assert how_fast.locked("cel") == "cel 0.16.1"


def test_a_crate_locked_twice_names_both_reached_versions(lock: None) -> None:
    assert how_fast.locked("regex") == "regex 1.10.6, 1.11.0"


def test_a_crate_no_member_reaches_is_refused(lock: None) -> None:
    with pytest.raises(SystemExit, match="orphan"):
        how_fast.locked("orphan")


def cycle_row(grippo_cycles: float | None, alt_cycles: float | None) -> how_fast.Row:
    """A counted row whose alternative takes 3 times grippo's instructions."""
    pair = how_fast.Pair(
        "Read CSV", "csv 1.4.0", "grippo", "csv", how_fast.Equal.ASSERTED
    )
    return how_fast.Row(
        pair,
        how_fast.Figures(100.0, 1.0, grippo_cycles),
        how_fast.Figures(300.0, 1.0, alt_cycles),
        True,
        "setup assert",
    )


@pytest.mark.parametrize("grippo_cycles", [-1050.2, 0.0])
def test_cycle_agreement_skips_a_pair_whose_cycle_count_is_not_positive(
    grippo_cycles: float,
) -> None:
    rows = [cycle_row(grippo_cycles, 900.0), cycle_row(120.0, 300.0)]
    assert how_fast.cycle_agreement(rows) == (1, [], 1)


def test_report_says_how_many_pairs_it_skipped_for_cycles(
    capsys: pytest.CaptureFixture[str],
) -> None:
    how_fast.report([cycle_row(-1050.2, 900.0), cycle_row(120.0, 300.0)])
    out = capsys.readouterr().out
    assert "1 pair skipped for a cycle count that is not positive" in out


def test_finish_writes_the_tsv_before_the_report_can_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_report(rows: list[how_fast.Row]) -> None:
        raise RuntimeError("report failed")

    monkeypatch.setattr(how_fast, "report", failing_report)
    out = tmp_path / "how_fast.tsv"
    with pytest.raises(RuntimeError, match="report failed"):
        how_fast.finish([cycle_row(-1050.2, 900.0)], "abc123", out)
    lines = out.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "\t".join(how_fast.COLUMNS)
    assert len(lines) == 2


def test_the_cycles_pass_sizes_an_example_to_side_seconds() -> None:
    opts = argparse.Namespace(side_repeats=3, pin="0", side_seconds=0.3)
    example = how_fast.Group("instr_demo", "example", 20, 3)
    bench = how_fast.Group("vs_demo", "bench", 5000, 3)

    side = how_fast.side_namespace(example, opts)

    assert (side.n, side.seconds) == (0, 0.3)
    assert how_fast.side_namespace(bench, opts).n == 5000


def test_stream_splits_pair_frame_each_with_the_matched_hand_loop() -> None:
    pairs = {(pair.grippo, pair.alt) for pair in how_fast.JSON_FRAME.pairs}
    matched = {
        (grippo, alt)
        for grippo, alt in pairs
        if grippo.split("-")[0] in {"lf", "nul", "counted", "seq"}
    }
    assert matched == {
        ("lf-each-reuse", "lf-memchr"),
        ("lf-each-chunk", "lf-memchr-chunk"),
        ("nul-each-reuse", "nul-memchr"),
        ("nul-each-chunk", "nul-memchr-chunk"),
        ("counted-each-reuse", "counted-hand-checked"),
        ("counted-each-chunk", "counted-hand-checked-chunk"),
        ("seq-each-reuse", "seq-split-sonic"),
        ("seq-each-chunk", "seq-split-sonic-chunk"),
    }


def test_each_pair_names_the_alternative_its_hand_loop_runs() -> None:
    named = {
        (pair.grippo, pair.alt): pair.alternative for pair in how_fast.JSON_FRAME.pairs
    }
    assert "memchr" in named[("lf-each-reuse", "lf-memchr")]
    assert "receiver's checks" in named[("counted-each-reuse", "counted-hand-checked")]
    assert "sonic-rs" in named[("seq-each-reuse", "seq-split-sonic")]


def test_msgpack_marker_pairs_read_the_split_each_arms() -> None:
    pairs = {(pair.grippo, pair.alt) for pair in how_fast.MSGPACK_FRAME.pairs}
    assert ("split-each-reuse", "marker") in pairs
    assert ("split-each-chunk", "marker-chunk") in pairs
    assert ("split-reuse", "marker") not in pairs


def test_the_namespace_gives_per_iteration_the_flags_it_reads() -> None:
    args = how_fast.namespace(20, 3, "0", 0)

    assert (args.elapsed, args.callgrind) == (False, False)


def test_a_group_whose_example_fails_its_setup_is_left_out_not_fatal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(exe: Path, mode: str) -> list[str]:
        raise subprocess.CalledProcessError(101, [str(exe), "list"])

    monkeypatch.setattr(how_fast.bench_optimised, "arms", refuse)
    pair = how_fast.Pair(
        "Read CSV", "csv 1.4.0", "grippo", "csv", how_fast.Equal.ASSERTED
    )
    group = how_fast.Group("instr_demo", "example", 20, 3, (pair,))

    got = how_fast.run_group(group, Path("demo"), argparse.Namespace(), {})

    assert [(r.counted, r.note) for r in got] == [(False, "instr_demo list exited 101")]
