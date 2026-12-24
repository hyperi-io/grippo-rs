"""Tests for how_fast: the crate labels, the measuring, the figures and the chart."""

import argparse
import subprocess
import xml.etree.ElementTree as ET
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


def flat(ratio: float) -> how_fast.Reading:
    return how_fast.Reading(100.0, 100.0 * ratio, ratio, ratio, ratio)


def raced(
    grippo: str, alt: str, instructions: float, cycles: float, counted: bool = True
) -> how_fast.Row:
    """A row of the CSV job against csv, its ratios as given."""
    pair = how_fast.Pair("Read CSV", "csv 1.4.0", grippo, alt, how_fast.Equal.ASSERTED)
    readings = flat(instructions), flat(cycles)
    return how_fast.Row(pair, *readings, counted, "setup assert", n=500)


def test_a_reading_is_a_ratio_a_repeat() -> None:
    got = how_fast.Reading.of([10.0, 10.0, 20.0], [30.0, 20.0, 20.0])

    assert got == how_fast.Reading(10.0, 20.0, 2.0, 1.0, 3.0)


@pytest.mark.parametrize("count", [0.0, -3.0])
def test_a_repeat_with_no_count_is_no_reading(count: float) -> None:
    with pytest.raises(RuntimeError, match="no count over 0"):
        how_fast.Reading.of([10.0, count], [30.0, 20.0])


def test_a_figure_takes_the_fastest_rival_a_case() -> None:
    rows = [
        raced("a", "slow", 9.0, 9.0),
        raced("a", "fast", 2.0, 3.0),
        raced("b", "slow", 5.0, 1.5),
        raced("c", "slow", 4.0, 7.0),
    ]

    got = how_fast.Figure.of("Read CSV", "the csv crate", rows)

    assert (got.ratios, got.cycles) == ((2.0, 4.0, 5.0), (3.0, 7.0, 1.5))
    assert (got.middle, got.least) == (4.0, "a vs fast")
    assert (got.less, got.most) == (3.0, 4.0)


def test_the_arms_of_a_race_take_turns_at_one_n(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ran = []

    def counts(
        exe: Path, arm: str, n: int, pin: str, events: tuple[str, ...], *, tcache: int
    ) -> dict[str, int]:
        ran.append((arm, n))
        each = {"grippo": 10, "csv": 30}[arm]
        return dict.fromkeys(events, 777 + each * n)

    monkeypatch.setattr(how_fast.bench_optimised, "counts", counts)
    fits = {"grippo": 9000, "csv": 100}
    monkeypatch.setattr(how_fast, "sized", lambda exe, arm, *_: fits[arm])
    opts = argparse.Namespace(repeats=2, pin="0", seconds=1.0)

    n, found = how_fast.measure(Path("demo"), ["grippo", "csv"], opts)

    assert n == how_fast.SLOWEST * 100
    assert found["grippo"]["instructions:u"] == [10.0, 10.0]
    assert found["csv"]["cycles:u"] == [30.0, 30.0]
    assert [arm for arm, _ in ran[::2]] == ["grippo", "csv", "csv", "grippo"]
    assert {count for _, count in ran} == {n, n // how_fast.WARM}


def test_finish_writes_a_tsv_that_reads_back_before_the_report_can_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_report(rows: list[how_fast.Row]) -> None:
        raise RuntimeError("report failed")

    monkeypatch.setattr(how_fast, "report", failing_report)
    out = tmp_path / "how_fast.tsv"
    rows = [raced("grippo-stream", "csv-stream", 3.0, 2.0)]
    with pytest.raises(RuntimeError, match="report failed"):
        how_fast.finish(rows, "abc123", out)
    (got,) = how_fast.load_tsv(out)
    assert (got.instructions, got.cycles) == (rows[0].instructions, rows[0].cycles)
    assert (got.counted, got.n) == (True, 500)


def every_row() -> list[how_fast.Row]:
    """Every pair the harness lists, twice as fast, and three times on a time row."""
    rows = [
        how_fast.Row(pair, flat(2.0), flat(2.0), True, pair.equal)
        for group in how_fast.GROUPS
        for pair in group.pairs
    ]
    rows += [
        how_fast.Row(pair, flat(3.0), flat(3.0), True, pair.equal)
        for pair in how_fast.time_pairs(
            [
                f"{row}/{arm}"
                for row in how_fast.TIME_ROWS
                for arm in ("grippo-parse", "jiff-1.1.1-x", "chrono-0.4.46-y")
            ]
        )
    ]
    return rows


def test_a_table_needs_every_pair_the_harness_lists() -> None:
    rows = every_row()
    assert how_fast.missing(rows) == []
    assert len(how_fast.readme_figures(rows)) == len(
        {row[:2] for row in how_fast.README_ROWS}
    )
    for gone in (0, -1):
        lost = [row for at, row in enumerate(rows) if at != gone % len(rows)]
        assert len(how_fast.missing(lost)) == 1
        with pytest.raises(SystemExit, match="1 pairs weren't counted"):
            how_fast.readme_figures(lost)
    rows[0].counted = False
    with pytest.raises(SystemExit, match="1 pairs weren't counted"):
        how_fast.readme_figures(rows)


def test_a_timestamp_row_the_example_lost_stops_the_run() -> None:
    with pytest.raises(SystemExit, match="no grippo arm for iso_z"):
        how_fast.time_pairs(["iso_offset/grippo-parse", "iso_offset/jiff-1.1.1-x"])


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
        ("lf-ndjson-each-reuse", "lf-ndjson-memchr"),
        ("lf-ndjson-each-chunk", "lf-ndjson-memchr-chunk"),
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


def test_a_group_whose_example_fails_its_setup_is_left_out_not_fatal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(exe: Path, mode: str) -> list[str]:
        raise subprocess.CalledProcessError(101, [str(exe), "list"])

    monkeypatch.setattr(how_fast.bench_optimised, "arms", refuse)
    pair = how_fast.Pair(
        "Read CSV", "csv 1.4.0", "grippo", "csv", how_fast.Equal.ASSERTED
    )
    group = how_fast.Group("instr_demo", "example", 3, (pair,))

    got = how_fast.run_group(group, Path("demo"), argparse.Namespace())

    assert [(r.counted, r.note) for r in got] == [(False, "instr_demo list exited 101")]


def figure(job: str, alternative: str, *ratios: float) -> how_fast.Figure:
    return how_fast.Figure(job, alternative, ratios, ratios)


def figures() -> list[how_fast.Figure]:
    return [
        figure("Run a grok pattern", "the `grok` crate", 1.6, 20.3, 351.7),
        figure("Read CSV", "the csv crate", 5.26),
        figure("Read INI or TOML", "the crates & friends", 0.77, 1.03),
    ]


def test_the_table_gives_the_middle_case_the_range_and_the_cycles() -> None:
    assert how_fast.table_lines(figures())[2:] == [
        "| Run a grok pattern | the `grok` crate | 20.3x | 1.6x to 352x | 20.3x |",
        "| Read CSV | the csv crate | 5.3x |  | 5.3x |",
        "| Read INI or TOML | the crates & friends | 0.9x | 0.8x to 1.0x | 0.9x |",
    ]


def test_the_readme_gives_the_lower_count_and_refuses_a_loss() -> None:
    of = {row[:2]: 9.0 for row in how_fast.README_ROWS}
    shown = [how_fast.Figure(*key, (ratio,), (4.0,)) for key, ratio in of.items()]

    lines = how_fast.readme_lines(shown)

    assert lines[-1].startswith("| CEL filters | 4.0x less CPU than the cel crate's")
    losing = [figure(f.job, f.alternative, 0.9) for f in shown]
    with pytest.raises(SystemExit, match="reads 0.90x less CPU: reword it"):
        how_fast.readme_lines(losing)


def py_row(job: str, case: str, ratio: str, same_as: str = "") -> dict[str, str]:
    spread = {"ratio_low": ratio, "ratio_high": ratio, "same_as": same_as}
    times = {"grippo_ns": "1000.4", "stdlib_ns": "2000" if ratio else ""}
    return {"job": job, "case": case, "ratio": ratio} | spread | times


def test_the_python_readme_takes_the_faster_library_call() -> None:
    rows = [py_row(job, "one", "3.0") for _, job, _, _ in how_fast.PY_ROWS]
    rows += [
        py_row("Timestamps", "web", "40.0"),
        py_row("Timestamps", "web, cut up", "2.0", same_as="web"),
        py_row("Timestamps", "syslog", "5.0"),
        py_row("Timestamps", "ISO 8601 time", "0.5"),
        py_row("Scrub", "syslog lines", ""),
    ]

    readme, page = how_fast.py_lines(rows)

    assert "| Regex | 3.0x less time than `re` |" in readme
    assert any(" | 2.0x to 5.0x less time than " in line for line in readme)
    assert "| | ISO 8601 time | 1,000 | 2,000 | 2.0x more time | 0.5x |" in page
    assert not any("Scrub" in line for line in page)


@pytest.mark.parametrize(
    ("ratio", "says"),
    [(1.05, "about the same"), (1.06, "1.1x less time"), (0.8, "1.2x more time")],
)
def test_a_time_within_five_percent_is_a_tie(ratio: float, says: str) -> None:
    assert how_fast.py_say(ratio) == says


def test_a_table_is_replaced_and_the_page_around_it_kept() -> None:
    page = "a\n\n| Job | x |\n| --- | --- |\n| b | 1 |\n\n| Other |\n"

    got = how_fast.with_table(page, "| Job |", ["| Job | y |", "| --- | --- |"])

    assert got == "a\n\n| Job | y |\n| --- | --- |\n\n| Other |\n"
    with pytest.raises(ValueError, match="values to unpack"):
        how_fast.with_table(page + page, "| Job |", [])


def test_largest_first_orders_rows_by_their_middle_case() -> None:
    shown = [figure("a", "x", 1, 2, 90), figure("b", "x", 9), figure("c", "x", 5)]

    assert "".join(f.job for f in how_fast.largest_first(shown)) == "bca"


def drawn(svg: str) -> ET.Element:
    return ET.fromstring(svg)


def texts(root: ET.Element, weight: str | None) -> list[str]:
    tag = "{http://www.w3.org/2000/svg}text"
    return [
        t.text or ""
        for t in root.iter(tag)
        if t.get("font-weight") == weight and t.get("text-anchor") is None
    ]


def test_the_chart_rows_and_labels_follow_the_table_order() -> None:
    shown = figures()
    root = drawn(how_fast.chart_svg(shown, how_fast.THEMES["light"]))

    table_cells = [line.split(" | ")[2] for line in how_fast.table_lines(shown)[2:]]
    assert texts(root, "600") == table_cells
    ys = [
        float(t.get("y", "0"))
        for t in root.iter("{http://www.w3.org/2000/svg}text")
        if t.get("text-anchor") == "end" and t.get("font-size") == "13"
    ]
    assert ys == sorted(ys)
    assert len(ys) == len(shown)


def test_a_row_draws_its_range_and_its_middle_case() -> None:
    svg = how_fast.chart_svg(
        [figure("Split a stream", "a marker walk", 0.7, 0.8, 4)],
        how_fast.THEMES["dark"],
    )
    root = drawn(svg)

    dot = next(root.iter("{http://www.w3.org/2000/svg}circle"))
    assert float(dot.get("cx", "0")) == pytest.approx(how_fast.axis_x(0.8), abs=0.05)
    span = [
        (float(line.get("x1", "0")), float(line.get("x2", "0")))
        for line in root.iter("{http://www.w3.org/2000/svg}line")
        if line.get("stroke-width") == "2"
    ]
    ends = how_fast.axis_x(0.7), how_fast.axis_x(4)
    assert span == [pytest.approx(ends, abs=0.05)]
    assert texts(root, "600") == ["0.8x"]


def test_labels_drop_backticks_and_escape_markup() -> None:
    root = drawn(how_fast.chart_svg(figures(), how_fast.THEMES["light"]))
    everything = "".join(
        t.text or "" for t in root.iter("{http://www.w3.org/2000/svg}text")
    )

    assert "`" not in everything
    assert "against the crates & friends" in everything


def test_every_page_with_a_figure_takes_it_from_the_run(tmp_path: Path) -> None:
    tsv, py_tsv = tmp_path / "how-fast.tsv", tmp_path / "py.tsv"
    lines = [how_fast.tsv_line(row, "abc123") for row in every_row()]
    tsv.write_text(
        "\n".join(["\t".join(how_fast.COLUMNS), *lines, ""]), encoding="utf-8"
    )
    cells = [py_row(job, "web", "7.0") for _, job, _, _ in how_fast.PY_ROWS]
    text = "\n".join("\t".join(row.values()) for row in cells)
    py_tsv.write_text("\t".join(cells[0]) + f"\n{text}\n", encoding="utf-8")

    pages = how_fast.published(tsv, py_tsv)

    assert {path.name for path in pages} == {
        "README.md",
        "performance.md",
        "benchmarks.md",
        "python.md",
        "how-fast-light.svg",
        "how-fast-dark.svg",
    }
    assert (
        "| Read CSV | the csv crate | 2.0x |"
        in pages[how_fast.ROOT / "docs/performance.md"]
    )
    for name in ("README.md", "grippo-py/README.md"):
        text = pages[how_fast.ROOT / name]
        old = (how_fast.ROOT / name).read_text(encoding="utf-8")
        assert (text != old, len(text.splitlines())) == (True, len(old.splitlines()))


def luminance(colour: str) -> float:
    channels = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [
        c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels
    ]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


@pytest.mark.parametrize("name", ["light", "dark"])
def test_the_palette_meets_text_and_line_contrast_on_its_canvas(name: str) -> None:
    theme = how_fast.THEMES[name]

    assert contrast(theme.ink, theme.canvas) >= 4.5
    assert contrast(theme.muted, theme.canvas) >= 4.5
    assert contrast(theme.grid, theme.canvas) >= 3.0
    assert contrast(theme.dot, theme.canvas) >= 3.0


@pytest.mark.parametrize(
    ("fits", "n"),
    [
        ([1_000_000, 900_000], 1_000_000),
        ([1_000_000, 10_000], 150_000),
        ([1_000_000, 100], 100_000),
    ],
    ids=["level", "capped", "floor"],
)
def test_the_arms_of_a_race_share_an_n_the_fastest_can_be_read_at(
    fits: list, n: int
) -> None:
    assert how_fast.shared_n(fits, 0.2) == n
