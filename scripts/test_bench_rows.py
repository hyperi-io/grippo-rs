"""Tests for bench_rows: each way of passing a run by breaking it fails and names the row."""

import csv
import io
from collections.abc import Iterator
from pathlib import Path

import bench_rows as br
import pytest

MANIFEST = """\
[[example]]
name = "instr_demo"
required-features = ["strmatch", "time"]
"""
SOURCE = 'const HAY: &str = include_str!("demo-data.txt");\n'
ARMS = [("instr_demo", "grippo"), ("instr_demo", "hand")]


@pytest.fixture
def tree(tmp_path: Path) -> Iterator[Path]:
    """A checkout with one example and the data file it includes."""
    examples = tmp_path / br.EXAMPLES
    examples.mkdir(parents=True)
    (tmp_path / "crates/grippo/Cargo.toml").write_text(MANIFEST, encoding="utf-8")
    (examples / "instr_demo.rs").write_text(SOURCE, encoding="utf-8")
    (examples / "demo-data.txt").write_text("one two\n", encoding="utf-8")
    br.input_digest.cache_clear()
    yield tmp_path
    br.input_digest.cache_clear()


def table(after: dict[tuple[str, str], str]) -> dict[str, br.Rows]:
    """Return a run of the `table` suite holding each arm's figure."""
    return {"table": {arm: {"after": figure} for arm, figure in after.items()}}


def checked(tree: Path, after: dict[tuple[str, str], str]) -> list[str]:
    """Return what a run of `after` fails on, against the list of the two arms."""
    listed = br.table_rows(tree, ARMS)
    br.input_digest.cache_clear()
    return br.check(listed, table(after), tree, ["table"])


WHOLE = dict.fromkeys(ARMS, "100.0")


def test_a_whole_run_passes(tree: Path) -> None:
    assert checked(tree, WHOLE) == []


@pytest.mark.parametrize(
    ("after", "problem"),
    [
        (
            {("instr_demo", "grippo"): "100.0"},
            "missing row: table instr_demo/hand",
        ),
        (
            WHOLE | {("instr_demo", "hand"): ""},
            "missing metric: table instr_demo/hand has no after",
        ),
        (
            WHOLE | {("instr_demo", "hand"): "nan"},
            "no figure: table instr_demo/hand has after 'nan'",
        ),
        (
            WHOLE | {("instr_demo", "hand"): "0.0"},
            "no figure: table instr_demo/hand has after '0.0'",
        ),
        (
            WHOLE | {("instr_demo", "other"): "5.0"},
            "not on the list: table instr_demo/other",
        ),
    ],
    ids=["deleted arm", "lost figure", "nan", "zero", "unlisted row"],
)
def test_a_broken_run_names_the_row(
    tree: Path, after: dict[tuple[str, str], str], problem: str
) -> None:
    assert checked(tree, after) == [problem]


def test_an_input_that_moved_names_the_rows_it_feeds(tree: Path) -> None:
    listed = br.table_rows(tree, ARMS)
    (tree / br.EXAMPLES / "demo-data.txt").write_text("one owt\n", encoding="utf-8")
    br.input_digest.cache_clear()

    (problem,) = br.check(listed, table(WHOLE), tree, ["table"])

    assert problem.startswith("input moved: table instr_demo/grippo and 1 more rows")
    assert "demo-data.txt" in problem


def test_a_directory_a_bench_reads_as_it_runs_is_an_input(tree: Path) -> None:
    source = tree / br.EXAMPLES / "instr_demo.rs"
    path = 'concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/scrub/")'
    source.write_text(f"{SOURCE}const DIR: &str = {path};\n", encoding="utf-8")

    assert "tests/fixtures/scrub" in br.bench_inputs(tree, "instr_demo")


def test_moved_features_are_named(tree: Path) -> None:
    listed = br.table_rows(tree, ARMS)
    manifest = tree / "crates/grippo/Cargo.toml"
    manifest.write_text(MANIFEST.replace(', "time"', ""), encoding="utf-8")

    (problem,) = br.check(listed, table(WHOLE), tree, ["table"])

    assert problem.startswith("features moved: table instr_demo/")
    assert "'strmatch', not 'strmatch,time'" in problem


def test_a_suite_with_no_run_fails(tree: Path) -> None:
    listed = br.table_rows(tree, ARMS)

    assert br.check(listed, {}, tree, ["table"]) == [
        "missing run: table, 2 rows not checked"
    ]


def test_a_partial_run_is_held_to_the_benches_it_names(tree: Path) -> None:
    listed = br.table_rows(tree, ARMS)
    other = br.Listed(
        "table",
        "instr_other",
        "grippo",
        "",
        listed[0].inputs,
        listed[0].sha256,
        ("after",),
    )

    only = frozenset({"instr_demo"})

    assert br.check([*listed, other], table(WHOLE), tree, ["table"], only) == []


@pytest.mark.parametrize(
    ("cells", "problem"),
    [
        (
            {"grippo_median": "", "counted": "yes"},
            "missing metric: how_fast j/a has no grippo_median",
        ),
        (
            {"grippo_median": "9.0", "counted": "no"},
            "moved: how_fast j/a has counted 'no', not 'yes'",
        ),
    ],
)
def test_a_pair_that_lost_a_figure_or_left_the_table_is_named(
    cells: dict[str, str], problem: str
) -> None:
    row = br.Listed(
        "how_fast", "j", "a", "", ("x",), "", ("grippo_median", "counted=yes")
    )

    assert br.row_problems(row, cells) == [problem]


def test_answers_of_one_length_give_another_digest() -> None:
    same = br.answers("case", ["ab", "cd"], str.upper)

    assert br.answers("case", ["ab", "cd"], str.upper) == same
    assert br.answers("case", ["cd", "ab"], str.upper) != same
    assert br.answers("case", ["ab", "cd"], str.swapcase) == same
    assert br.answers("case", ["ab", "cd"], str) != same


def test_a_row_whose_every_answer_is_empty_times_no_work() -> None:
    assert br.answers("case", ["miss", "a=1"], lambda line: "=" in line)
    with pytest.raises(br.Disagreement, match="case: every answer is empty"):
        br.answers("case", ["miss", "gone"], lambda line: "=" in line)


@pytest.mark.parametrize(
    ("theirs", "says"),
    [
        (lambda line: line.replace("b", "x"), "input 1 'b=2': grippo 'b=2'"),
        (int, "input 0 'a=1': ValueError"),
    ],
    ids=["differs", "raises"],
)
def test_a_disagreement_names_the_input(theirs: object, says: str) -> None:
    with pytest.raises(br.Disagreement) as stop:
        br.answers("case", ["a=1", "b=2"], str, theirs)

    assert f"case: {says}" in str(stop.value)


def test_a_disagreement_of_a_batch_call_names_the_record() -> None:
    with pytest.raises(br.Disagreement, match=r"case: input 1 'b': grippo 'B'"):
        br.answers(
            "case",
            [["a", "b"]],
            lambda lines: [line.upper() for line in lines],
            lambda lines: ["A", "b"],
        )


def test_a_moved_answer_names_the_python_row() -> None:
    row = br.Listed(
        "py", "Scrub", "syslog", "", ("x",), "", ("grippo_ns",), "0123456789abcdef"
    )

    assert br.row_problems(row, {"grippo_ns": "5", "answer": "fedcba9876543210"}) == [
        (
            "answer moved: py Scrub/syslog gives 'fedcba9876543210', "
            "not '0123456789abcdef'"
        )
    ]


def test_a_python_run_reads_by_job_and_case(tmp_path: Path) -> None:
    path = tmp_path / "py.tsv"
    path.write_text(
        'job\tcase\tgrippo\tgrippo_ns\nRegex\tone, two\tm("x")\t4.0\n', encoding="utf-8"
    )

    suite, rows = br.read_run(path)

    assert suite == "py"
    assert rows["Regex", "one, two"]["grippo"] == 'm("x")'


def test_a_how_fast_row_keeps_its_name_across_crate_versions() -> None:
    cells = {"job": "Read CSV", "grippo_arm": "grippo", "alt_arm": "csv"}

    old = br.how_fast_key(cells | {"alternative": "csv 1.4.0"})

    assert old == br.how_fast_key(cells | {"alternative": "csv 1.5.0"})
    assert old == ("Read CSV | csv", "grippo vs csv")


def test_the_list_reads_back_as_written(tree: Path) -> None:
    listed = br.table_rows(tree, ARMS)
    text = io.StringIO()
    br.write_list(listed, text)
    path = tree / "bench-rows.tsv"
    path.write_text(text.getvalue(), encoding="utf-8", newline="\n")

    assert br.read_list(path) == listed


def test_one_bench_freezes_again_and_every_other_row_stays(tree: Path) -> None:
    kept = br.Listed("py", "Scrub", "records", "", ("a",), "0", ("grippo_ns",), "ab")
    fresh = br.table_rows(tree, [("instr_demo", "grippo"), ("instr_demo", "new")])
    held = [*br.table_rows(tree, ARMS), kept]

    assert br.refrozen(held, fresh, frozenset({"instr_demo"})) == [kept, *fresh]


@pytest.mark.parametrize(
    "argv",
    [
        ["freeze"],
        ["freeze", "--py", "py.tsv"],
        ["freeze", "--only", "instr_demo", "--py", "py.tsv"],
    ],
    ids=["neither", "one run", "both forms"],
)
def test_freeze_takes_both_runs_or_the_benches_alone(argv: list[str]) -> None:
    with pytest.raises(SystemExit):
        br.parse(argv)


def test_each_gungraun_arm_takes_its_workload_and_name() -> None:
    source = (
        '#[bench::flat15_count("flat15-count")]\n'
        '#[bench::control("control")]\n'
        "fn loader(arm: Case) -> Done {\n"
        '#[bench::compile_routing("compile-routing")]\n'
        "fn compile(arm: Case) -> Done {\n"
    )
    listing = (
        "instr::app::loader::flat15_count: benchmark\n"
        "instr::app::compile::compile_routing: benchmark\n"
        "\n2 tests, 0 benchmarks\n"
    )

    assert br.app_arms(source, listing) == [
        ("W1", "flat15-count"),
        ("W7", "compile-routing"),
    ]


def test_the_command_fails_a_run_short_of_a_listed_row(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    br.input_digest.cache_clear()
    digest = br.input_digest(br.ROOT, ("LICENSE",))
    listed = [
        br.Listed("py", "Scrub", case, "", ("LICENSE",), digest, ("grippo_ns",))
        for case in ("syslog", "json")
    ]
    rows = tmp_path / "bench-rows.tsv"
    with rows.open("w", encoding="utf-8", newline="") as handle:
        br.write_list(listed, handle)
    run = tmp_path / "py.tsv"
    run.write_text("job\tcase\tgrippo_ns\nScrub\tsyslog\t5\n", encoding="utf-8")

    argv = ["check", "--rows", str(rows), "--suite", "py", str(run)]

    assert br.main(argv) == 1
    assert "missing row: py Scrub/json" in capsys.readouterr().out


def test_the_committed_list_names_each_row_once() -> None:
    with (br.ROOT / br.LIST).open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE))

    keys = [(r["suite"], r["bench"], r["arm"]) for r in rows]

    assert len(set(keys)) == len(keys)
    assert {suite for suite, _, _ in keys} == set(br.SUITES)


def test_a_page_that_shows_another_run_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = [tmp_path / suite for suite in ("how_fast", "py")]
    shown, old = tmp_path / "shown.md", tmp_path / "old.md"
    shown.write_text("9.1x\n", encoding="utf-8")
    old.write_text("8.7x\n", encoding="utf-8")
    monkeypatch.setattr(br, "ROOT", tmp_path)
    monkeypatch.setattr(br, "read_run", lambda path: (path.name, {}))
    monkeypatch.setattr(
        br.how_fast, "published", lambda *_: dict.fromkeys((shown, old), "9.1x\n")
    )

    assert br.unpublished(*runs) == ["not this run's figures: old.md"]
