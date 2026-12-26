# Project:   grippo
# File:      scripts/test_speed_gate.py
# Purpose:   Tests for speed_gate: each fault fails or is reported, and names the row
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Run with `python3 -m pytest scripts/test_speed_gate.py`."""

import argparse
import dataclasses
import json
import os
from itertools import cycle, pairwise
from pathlib import Path
from typing import Any

import bench_rows as br
import pytest
import speed_gate as sg
import success_table as st

ROW, HAND = "instr_demo/grippo", "instr_demo/hand"
PARALLEL = {"host": "h", "src": "s", "rustc": "r", "corpus": "c", "local_corpus": "l"}
BENCH = "crates/grippo/examples/instr_demo.rs"
META = PARALLEL | {"cpu_time": True, "files": {BENCH: "1"}}
INPUT = "crates/grippo/Cargo.toml"


def reading(**over: Any) -> st.Reading:
    """Return a row's figures, 100 instructions and no allocation unless `over` says."""
    base: dict[str, Any] = {"warm": 100.0, "cpu_ns": 50.0, "ghz": 3.0}
    base |= {"allocs": 0.0, "alloc_bytes": 0.0}
    return st.Reading(**(base | over))


def run(grippo: st.Reading | None = None, **over: Any) -> sg.Run:
    """Return a run of the two rows, with `grippo` in place of the first."""
    rows = {ROW: grippo or reading(), HAND: reading()}
    fields: dict[str, Any] = {"meta": META, "rows": rows}
    return sg.Run(**(fields | over))


def held(
    now: sg.Run,
    root: Path,
    was: sg.Run | None = None,
    excused: sg.Excused | None = None,
) -> list[str]:
    """Return what `now` fails on before speed, in a checkout that lists both rows."""
    manifest = root / INPUT
    manifest.parent.mkdir(parents=True)
    text = '[[example]]\nname = "instr_demo"\nrequired-features = ["strmatch"]\n'
    manifest.write_text(text, encoding="utf-8")
    br.input_digest.cache_clear()
    digest = br.input_digest(root, (INPUT,))
    listed = [
        br.Listed("table", "instr_demo", arm, "strmatch", (INPUT,), digest, ("after",))
        for arm in ("grippo", "hand")
    ]
    bases = {"last": was or run()}
    return sg.broken(now, bases, listed, root, {"instr_demo"}, excused or {})


def judged(now: sg.Run, was: sg.Run, excused: sg.Excused | None = None) -> list:
    """Return the speed findings of `now` against `was`."""
    return sg.speeds(now, was, "last", {"instr_demo"}, excused or {})


def test_two_equal_runs_pass(tmp_path: Path) -> None:
    assert held(run(), tmp_path) == []
    assert sg.verdict([], judged(run(), run())) == (
        "verdict: PASS, 0 failures, 0 reported",
        0,
    )


@pytest.mark.parametrize(
    ("now", "says"),
    [
        (
            run(reading(warm=None, why="panicked at x.rs: answers differ")),
            "no figure: instr_demo/grippo: panicked at x.rs: answers differ",
        ),
        (run(rows={ROW: reading()}), "missing row: table instr_demo/hand"),
        (run(rows={ROW: reading()}), "row gone: instr_demo/hand is in the last run"),
        (run(reading(allocs=None)), "missing figure: instr_demo/grippo has no alloc"),
        (run(rows={}, why={"instr_demo": "E0432"}), "no rows: instr_demo: E0432"),
        *(
            (run(meta=META | {key: "other"}), "not comparable: the last run")
            for key in PARALLEL
        ),
    ],
    ids=["answer", "deleted-row", "gone-row", "figure", "build", *PARALLEL],
)
def test_a_broken_run_fails_and_still_shows_the_speeds(
    tmp_path: Path, now: sg.Run, says: str
) -> None:
    problems = held(now, tmp_path)
    text, status = sg.verdict(problems, [(False, "row +3.0%")])

    assert status == 1
    assert says in text
    assert "row +3.0%" in text
    assert text.endswith(f"FAIL, {len(problems)} problems, 0 failures, 1 reported")


def test_a_row_with_no_figure_is_named_once(tmp_path: Path) -> None:
    now = run(reading(warm=None, why="panicked"))

    assert held(now, tmp_path) == [f"no figure: {ROW}: panicked"]


def test_a_step_with_a_lost_row_reads_the_speed_of_the_rest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    folders = {name: kept_run(tmp_path / name) for name in ("v1", "s1", "s2")}
    for name, folder in folders.items():
        (folder / "meta.json").write_text(json.dumps(META), encoding="utf-8")
        part = sg.Part(folder / "before/instr_demo.json")
        part.keep("grippo", ROW, reading(warm=106.0 if name == "s2" else 100.0))
        if name != "s2":
            part.keep("hand", HAND, reading())
    monkeypatch.setattr(sg, "take", lambda *rest, **named: None)
    args = argparse.Namespace(
        quick=False, jobs=0, cpu_time=False, run=folders["s2"], last=folders["s1"]
    )
    args.release = folders["v1"]

    assert sg.step(args, [], {"instr_demo"}) == 1
    text = capsys.readouterr().out
    assert "row gone: instr_demo/hand is in the last run" in text
    assert "instructions 100.0 -> 106.0, +6.0%" in text


@pytest.mark.parametrize(
    ("was", "says"),
    [
        (run(rows={}, why={"instr_demo": "E0432"}), "no baseline: instr_demo in the"),
        (run(rows={}), "no baseline: the last run didn't count instr_demo"),
        (run(reading(warm=None, why="perf died")), "in the last run: perf died"),
        (run(reading(n=10)), "counted over 0 iterations and 10 in the last run"),
    ],
    ids=["build", "part", "figure", "iterations"],
)
def test_a_baseline_with_no_figure_fails_the_gate(
    tmp_path: Path, was: sg.Run, says: str
) -> None:
    text, status = sg.verdict(held(run(), tmp_path, was), [])

    assert status == 1
    assert says in text


def test_a_baseline_stopped_inside_a_part_fails_the_gate(tmp_path: Path) -> None:
    folder = kept_run(tmp_path / "v1")
    (folder / "meta.json").write_text(json.dumps(META), encoding="utf-8")
    part = sg.Part(folder / "before/instr_demo.json", arms=["hand", "grippo"])
    part.keep("hand", HAND, reading())

    problems = held(run(), tmp_path, sg.load(folder))

    says = "the last run stopped inside instr_demo, 1 arms short, first grippo"
    assert problems == [f"no baseline: {says}"]
    part.arms = ["hand"]
    part.save()
    assert held(run(), tmp_path / "whole", sg.load(folder)) == []


def test_a_bench_or_an_arm_the_baseline_tree_lacked_needs_no_baseline(
    tmp_path: Path,
) -> None:
    before_the_bench = run(rows={}, meta=META | {"files": {}})
    asked_for_it = dataclasses.replace(before_the_bench, why={"instr_demo": "KeyError"})
    before_the_arm = run(rows={HAND: reading()})

    assert held(run(), tmp_path / "bench", before_the_bench) == []
    assert held(run(), tmp_path / "asked", asked_for_it) == []
    assert held(run(), tmp_path / "arm", before_the_arm) == []


@pytest.mark.parametrize(
    ("why", "change", "excused"),
    [
        ("error[E0432]: unresolved import `heck`", {}, True),
        ("error: the package 'grippo' does not contain this feature: ua", {}, True),
        ("thread 'main' panicked at x.rs: answers differ", {}, True),
        ("error: linking with `cc` failed: exit status: 1", {}, False),
        ("perf scaled a count", {}, False),
        ("error[E0432]: unresolved import `heck`", {"given": False}, False),
        ("error[E0432]: unresolved import `heck`", {"inputs": "j"}, False),
    ],
    ids=["call", "feature", "answer", "linker", "perf", "a step", "other inputs"],
)
def test_only_a_row_the_earlier_library_cannot_run_needs_no_baseline(
    tmp_path: Path, why: str, change: dict[str, object], excused: bool
) -> None:
    meta = META | {"inputs": "i", "given": True} | change
    now = run(meta=META | {"inputs": "i", "given": False})
    unbuilt = run(rows={}, why={"instr_demo": why}, meta=meta)
    uncounted = run(reading(warm=None, why=why), meta=meta)

    assert (held(now, tmp_path / "bench", unbuilt) == []) is excused
    assert (held(now, tmp_path / "arm", uncounted) == []) is excused


def test_a_library_is_counted_on_the_bench_code_and_corpus_of_another_tree(
    tmp_path: Path,
) -> None:
    old, new = tmp_path / "old", tmp_path / "new"
    library = "crates/grippo/src/lib.rs"
    data = f"{st.CORPUS}/log.txt"
    for tree in (old, new):
        for path in (BENCH, library, data, f"{sg.TESTKIT}/src/lib.rs"):
            (tree / path).parent.mkdir(parents=True, exist_ok=True)
            (tree / path).write_text(tree.name, encoding="utf-8")
    patch = '[patch.crates-io]\ncel = { git = "fork" }\n'
    rivals = '# as it ships\nregex = { git = "own" }\n'
    head = "[profile.release]\nlto = {}\n\n"
    for tree, text in (
        (old, head.format(1) + patch),
        (new, head.format(2) + patch + rivals),
    ):
        (tree / "Cargo.toml").write_text(text, encoding="utf-8")
    (old / st.CORPUS / "gone.txt").write_text("old", encoding="utf-8")
    inputs = (BENCH, st.CORPUS.as_posix())
    listed = br.Listed("table", "instr_demo", "grippo", "", inputs, "", ("after",))
    python = dataclasses.replace(listed, suite="py", inputs=("how_fast.py",))
    (new / br.LIST).parent.mkdir(parents=True)
    with (new / br.LIST).open("w", encoding="utf-8") as handle:
        br.write_list([listed, python], handle)

    sg.give_inputs(old, new)

    given = sg.input_paths(new)
    assert "how_fast.py" not in given
    assert br.input_digest(old, given) == br.input_digest(new, given)
    assert (old / library).read_text(encoding="utf-8") == "old"
    manifest = (old / "Cargo.toml").read_text(encoding="utf-8")
    assert manifest == head.format(1) + patch + rivals


@pytest.mark.parametrize(
    ("now", "fails", "says"),
    [
        ({"warm": 105.0}, True, "instructions 100.0 -> 105.0, +5.0%"),
        ({"warm": 106.0}, True, "instructions 100.0 -> 106.0, +6.0%"),
        ({"warm": 103.0}, False, "instructions 100.0 -> 103.0, +3.0%"),
        ({"warm": 92.0}, False, "faster: check it still does its work"),
        ({"cpu_ns": 70.0}, False, "CPU time 50.0 -> 70.0, +40.0%"),
        ({"cpu_ns": 45.0}, False, "0 reported"),
        ({"cpu_ns": 70.0, "ghz": 2.5}, False, "not read: clock 3.00 -> 2.50 GHz"),
        ({"cpu_ns": None, "ghz": None}, False, "0 reported"),
        ({"allocs": 1.0, "alloc_bytes": 8.0}, True, "new allocation: 0 -> 1 blocks"),
    ],
    ids=[
        "5pct",
        "6pct",
        "3pct",
        "faster",
        "cpu",
        "cpu-noise",
        "clock",
        "no-cpu",
        "allocation",
    ],
)
def test_a_speed_fault_names_the_row(now: dict, fails: bool, says: str) -> None:
    text, status = sg.verdict([], judged(run(reading(**now)), run()))

    assert status == int(fails)
    assert says in text
    assert ROW in text or says == "0 reported"


def test_slower_rows_come_first_and_the_rest_are_counted() -> None:
    faster = [(False, f"row{n} faster: check it") for n in range(sg.SHOWN + 1)]
    text, status = sg.verdict([], [*faster, (False, "row +3.0%")])

    assert status == 0
    assert text.startswith("row +3.0%\n")
    assert "2 more reported rows not shown" in text


def test_cpu_time_is_held_only_between_runs_that_timed_one_arm_at_a_time() -> None:
    parallel = run(reading(cpu_ns=70.0), meta=PARALLEL)

    assert judged(parallel, run()) == []
    assert judged(run(reading(cpu_ns=70.0)), run(meta=PARALLEL)) == []


def kept_run(folder: Path, *binaries: str) -> Path:
    """Make a run directory that holds `binaries`, each with the run's name in it."""
    for sub in ("before", "bin/before"):
        (folder / sub).mkdir(parents=True)
    for name in binaries:
        (folder / "bin/before" / name).write_text(folder.name, encoding="utf-8")
    return folder


def test_every_run_is_counted_from_one_path_in_one_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = []
    for name in ("v0.5.10", "s1"):
        monkeypatch.setenv("SESSION", name * 3)
        with sg.staged(kept_run(tmp_path / name, "instr_demo")) as at:
            ran = (at / "instr_demo").read_text(encoding="utf-8")
            seen.append((at, Path.cwd(), dict(os.environ), ran))

    assert seen[0][:3] == seen[1][:3]
    assert [ran for *_, ran in seen] == ["v0.5.10", "s1"]
    assert "SESSION" not in seen[0][2]
    assert os.environ["SESSION"] == "s1s1s1"


def test_an_app_row_runs_the_gungraun_runner_the_caller_chose(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = tmp_path / "s1/bin/before/app"
    kept_run(tmp_path / "s1", "app")
    runner = tmp_path / "pinned/gungraun-runner"
    runner.parent.mkdir()
    runner.write_text("#!/bin/sh\necho pinned >&2\nexit 1\n", encoding="utf-8")
    app.write_text("#!/bin/sh\nexec gungraun-runner\n", encoding="utf-8")
    for each in (app, runner):
        each.chmod(0o755)
    monkeypatch.setattr(sg, "RUNNER", str(runner))

    with sg.staged(tmp_path / "s1") as at:
        got = sg.app_row(at, "loader::flat15_count", 10)

    assert "pinned" in got.why


@pytest.mark.parametrize("name", ["s1", "at"])
def test_a_directory_the_gate_did_not_make_is_kept(tmp_path: Path, name: str) -> None:
    others = tmp_path / "at/notes"
    others.parent.mkdir()
    others.write_text("kept", encoding="utf-8")
    others.with_name("tier").symlink_to(tmp_path)
    folder = kept_run(tmp_path / name, "instr_demo")

    with pytest.raises(SystemExit, match="name the run another way"):
        sg.staged(folder).__enter__()

    assert others.read_text(encoding="utf-8") == "kept"
    assert (folder / "bin/before/instr_demo").exists()


def test_a_source_directory_the_gate_did_not_make_is_kept(tmp_path: Path) -> None:
    tree, src = tmp_path / "tree", tmp_path / "gate/src"
    tree.mkdir()
    (tree / "Cargo.toml").write_text("new", encoding="utf-8")
    src.mkdir(parents=True)
    (src / "work.rs").write_text("kept", encoding="utf-8")
    (src.parent / "at").mkdir()
    (src.parent / "at/tier").symlink_to(tmp_path)

    with pytest.raises(SystemExit, match="isn't the gate's to clear"):
        st.populate(src, str(tree))
    assert (src / "work.rs").read_text(encoding="utf-8") == "kept"

    (src / st.OURS).touch()
    assert st.populate(src, str(tree)) == "tree"
    assert sorted(p.name for p in src.iterdir()) == [st.OURS, "Cargo.toml"]


@pytest.mark.parametrize("spec", ["gate/src", "gate/src/crates", "gate"])
def test_a_tree_the_build_directory_overlaps_is_kept(tmp_path: Path, spec: str) -> None:
    kept = tmp_path / "gate/src/crates/lib.rs"
    kept.parent.mkdir(parents=True)
    kept.write_text("kept", encoding="utf-8")
    (tmp_path / "gate/src" / st.OURS).touch()

    with pytest.raises(SystemExit, match="hold one another"):
        st.populate(tmp_path / "gate/src", str(tmp_path / spec))

    assert kept.read_text(encoding="utf-8") == "kept"


def test_a_take_that_lost_a_part_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def take(spec: str, folder: Path, *rest: object) -> None:
        kept_run(folder)
        (folder / "meta.json").write_text(json.dumps(PARALLEL), encoding="utf-8")
        sg.Part(folder / "before/app.json", why="did not run on before: gone").save()

    monkeypatch.setattr(sg, "take", take)

    assert sg.main(["take", ".", str(tmp_path / "s1"), "--only", "app"]) == 1
    assert "no rows: app: did not run: gone" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("why", "counted", "status"),
    [
        ("panicked at x.rs: answers differ", True, 0),
        ("panicked at x.rs: answers differ", False, 1),
        ("perf scaled a count", True, 1),
    ],
    ids=["an answer", "no figure at all", "perf"],
)
def test_a_take_on_given_inputs_fails_on_what_the_library_does_not_explain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    why: str,
    counted: bool,
    status: int,
) -> None:
    def take(spec: str, folder: Path, *rest: object) -> None:
        kept_run(folder)
        (folder / "meta.json").write_text(json.dumps(PARALLEL), encoding="utf-8")
        part = sg.Part(folder / "before/instr_csv.json")
        part.keep("lost", "instr_csv/lost", reading(warm=None, why=why))
        for row in listed if counted else ():
            part.keep(row.arm, f"{row.bench}/{row.arm}", reading())

    whole = br.read_list(br.ROOT / br.LIST)
    listed = [r for r in whole if r.suite == "table" and r.bench == "instr_csv"]
    monkeypatch.setattr(sg, "take", take)
    monkeypatch.setattr(sg.br, "check", lambda *rest: [])
    argv = ["take", "v1", str(tmp_path / "v1"), "--inputs", ".", "--only", "instr_csv"]

    assert sg.main(argv) == status


def test_a_run_saved_before_it_named_its_inputs_tree_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = kept_run(tmp_path / "v1", "instr_demo")
    unbuilt_tree(monkeypatch, tmp_path, {}, lambda *rest: None)
    monkeypatch.setattr(sg, "give_inputs", lambda src, tree: None)
    meta = folder / "meta.json"
    sg.take("v1", folder, {"instr_demo"}, [], inputs=tmp_path)
    whole = json.loads(meta.read_text(encoding="utf-8"))
    assert whole["given"] is True
    del whole["given"]
    meta.write_text(json.dumps(whole), encoding="utf-8")

    sg.take("v1", folder, {"instr_demo"}, [], inputs=tmp_path)

    assert json.loads(meta.read_text(encoding="utf-8")) == whole | {"given": True}
    monkeypatch.setattr(st, "corpora", lambda src: {"corpus": "other"})
    with pytest.raises(SystemExit, match="another tree or host"):
        sg.take("v1", folder, {"instr_demo"}, [], inputs=tmp_path)


def counted_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, seeds: list[int]
) -> sg.Run:
    """Count a flagged row again, each process taking the next of `seeds`."""
    folder = kept_run(tmp_path / "s1", "instr_demo")
    part = sg.Part(folder / "before/instr_demo.json")
    part.keep("grippo", ROW, reading(n=1000))
    # What an iteration costs under each hash seed, and two ways of allocating.
    costs, heap = iter(seeds), cycle([2.0, 3.0])

    def counted(exe: Path, arm: str, n: int, args: object) -> dict[str, int]:
        if n < 1000:
            return {st.INSTR: 7, "cycles:u": 0, "task-clock": 0}
        cost = next(costs)
        if not cost:
            raise st.Unreadable("perf died")
        return {st.INSTR: 7 + 800 * cost, "cycles:u": 0, "task-clock": 0}

    def allocated(exe: Path, arm: str, n: int, shim: Path) -> tuple[float, float]:
        got = next(heap)
        return got, got * 8

    monkeypatch.setattr(st, "counted", counted)
    monkeypatch.setattr(st, "allocated", allocated)
    now = run(reading(n=1000, warm=120.0))

    sg.recount(folder, now, {ROW}, 0)
    return now


def test_a_flagged_row_takes_the_median_of_its_counts_and_gives_their_range(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seeds = [110, 100, 105, 120, 101, 108, 104]

    now = counted_again(tmp_path, monkeypatch, seeds)

    got = now.rows[ROW]
    assert (got.warm, got.allocs, got.alloc_bytes) == (105.0, 2.0, 16.0)
    assert now.rows[HAND] == reading()
    was = run(reading(allocs=2.0, alloc_bytes=16.0))
    assert "105.0, +5.0%, counts range 19.0%" in judged(now, was)[0][1]


def test_a_row_that_cannot_be_counted_again_loses_its_figure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = counted_again(tmp_path, monkeypatch, [110, 0])

    assert now.rows[ROW].warm is None
    assert now.rows[ROW].why == "counted again: perf died"


def test_a_step_keeps_its_repeated_counts_for_the_release_page(tmp_path: Path) -> None:
    before, after = (tmp_path / name for name in ("v1", "v2"))
    for folder in (before, after):
        part = sg.Part(kept_run(folder) / "before/instr_demo.json")
        part.keep("grippo", ROW, reading())
    counts = {"v1": {ROW: {"warm": [90.0, 91.0, 99.0]}}}
    (after / st.RECOUNT).write_text(json.dumps(counts), encoding="utf-8")

    assert st.load(before, after).rows[ROW].warm == 91.0
    assert st.load(after, after).rows[ROW].warm == 100.0


def test_a_full_take_counts_what_a_quick_step_inherited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = kept_run(tmp_path / "s2", "instr_demo")
    part = sg.Part(folder / "before/instr_demo.json", arms=["grippo"], inherited="s1")
    part.sizes = {"instr_demo/": 1000}
    part.keep("grippo", ROW, reading())
    assert sg.st.load(folder).inherited == {"instr_demo": "s1"}
    built, left = [], []

    def count(parts: list[sg.Part], at: Path, sizes: dict, args: object) -> None:
        left.extend(parts)
        assert sizes == {"instr_demo/": 1000}

    unbuilt_tree(monkeypatch, tmp_path, {}, count)
    monkeypatch.setattr(sg, "build", lambda part, *rest: built.append(part.name))
    sg.take("spec", folder, {"instr_demo"}, [])

    assert built == ["instr_demo"]
    assert [(p.name, p.inherited, p.rows) for p in left] == [("instr_demo", "", {})]


def unbuilt_tree(
    monkeypatch: pytest.MonkeyPatch, home: Path, files: dict[str, str], count: Any
) -> None:
    """Have a take read a tree of `files` and leave its counts to `count`."""
    monkeypatch.setattr(st, "populate", lambda src, spec: "rev")
    monkeypatch.setattr(st, "toolchain", lambda src: dict(PARALLEL))
    monkeypatch.setattr(st, "corpora", lambda src: {})
    monkeypatch.setattr(st, "examples", lambda src: {"instr_demo": ""})
    monkeypatch.setattr(sg, "digests", lambda src: files)
    monkeypatch.setattr(sg, "input_paths", lambda src: ())
    monkeypatch.setattr(sg, "build", lambda *args: None)
    monkeypatch.setattr(sg, "count", count)
    monkeypatch.setattr(sg.bo, "run", lambda *args, **kwargs: "")
    monkeypatch.setenv("CARGO_TARGET_DIR", "")
    monkeypatch.setenv("GRIPPO_CORPUS", str(home))


LIBRARY = "crates/grippo/src/sub/ua/parse.rs"
OTHER = "instr_other/grippo"


@pytest.mark.parametrize(
    ("changed", "again", "cells"),
    [
        (LIBRARY, {"v1", "s2"}, "90 | 105 | +16.7"),
        (BENCH, {"s2"}, "100 | 105 | +5.0"),
    ],
)
def test_a_quick_step_marks_what_it_took_and_its_medians_reach_the_page(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    changed: str,
    again: set[str],
    cells: str,
) -> None:
    release, step = kept_run(tmp_path / "v1", "instr_demo", "instr_other"), "s2"
    for name, row in (("instr_demo", ROW), ("instr_other", OTHER)):
        part = sg.Part(release / f"before/{name}.json", arms=["grippo"])
        part.keep("grippo", row, reading(n=1000))
    files = {LIBRARY: "1", BENCH: "1"}
    given = {"inputs": br.input_digest(tmp_path, ()), "files": files}
    (release / "meta.json").write_text(json.dumps(PARALLEL | given), encoding="utf-8")
    listed = [
        br.Listed("table", bench, "grippo", feature, (source,), "", ("after",))
        for bench, feature, source in (
            ("instr_demo", "ua", BENCH),
            ("instr_other", "strmatch", "other.rs"),
        )
    ]
    seeds = iter([110, 100, 105, 120, 101, 108, 104])
    folder = tmp_path / step

    def count(parts: list[sg.Part], at: Path, sizes: dict, args: object) -> None:
        assert [part.name for part in parts] == ["instr_demo"]
        parts[0].arms = ["grippo"]
        parts[0].keep("grippo", ROW, reading(n=1000, warm=120.0))
        (folder / "bin/before/instr_demo").write_text(step, encoding="utf-8")

    def counted(exe: Path, arm: str, n: int, args: object) -> dict[str, int]:
        ours = exe.read_text(encoding="utf-8") == step
        cost = 0 if n < 1000 else next(seeds) if ours else 90
        return {st.INSTR: 7 + 800 * cost, "cycles:u": 0, "task-clock": 0}

    unbuilt_tree(monkeypatch, tmp_path, files | {changed: "2"}, count)
    monkeypatch.setattr(st, "counted", counted)
    monkeypatch.setattr(st, "allocated", lambda *_: (0.0, 0.0))
    args = argparse.Namespace(quick=True, jobs=0, cpu_time=False, run=folder)
    args.last = args.release = release
    sg.step(args, listed, {"instr_demo", "instr_other"})

    counts = json.loads((folder / st.RECOUNT).read_text(encoding="utf-8"))
    assert {name for name, rows in counts.items() if rows} == again
    monkeypatch.setattr(st, "SCRIPTS", tmp_path / "scripts")
    (tmp_path / br.LIST).parent.mkdir(parents=True)
    with (tmp_path / br.LIST).open("w", encoding="utf-8") as handle:
        br.write_list(listed, handle)
    header = "row\tfigure\tlimit_pct\treason\n"
    (tmp_path / st.EXCEPTIONS).write_text(header, encoding="utf-8")
    with pytest.raises(SystemExit, match="holds instr_other as v1 counted it"):
        st.main([str(release), str(folder)])

    other = sg.Part.read(folder / "before/instr_other.json")
    other.inherited = ""
    other.save()
    assert st.main([str(release), str(folder)]) == 0
    page = (tmp_path / st.PAGE).read_text(encoding="utf-8")
    assert f"| {ROW} |  | {cells} |" in page


def test_a_file_a_build_reads_is_digested_wherever_the_tree_is(tmp_path: Path) -> None:
    tree = tmp_path / "target/src"
    fixture = f"{sg.FIXTURES}/scrub/a.txt"
    for path in (BENCH, fixture, "crates/grippo/target/out.rs", "docs/a.md"):
        (tree / path).parent.mkdir(parents=True, exist_ok=True)
        (tree / path).write_text("text", encoding="utf-8")

    assert sg.digests(tree).keys() == {BENCH, fixture}


def test_an_exception_holds_to_its_limit_and_still_reports(tmp_path: Path) -> None:
    path = tmp_path / "speed-exceptions.tsv"
    lines = ["row\tfigure\tlimit_pct\treason", f"{HAND}\tinstructions\t12\t"]
    lines.append(f"{ROW}\tinstructions\t12\tmore checks")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    excused, bare = sg.exceptions(path)

    found = judged(run(reading(warm=110.0)), run(), excused)
    past = judged(run(reading(warm=112.0)), run(), excused)
    other = judged(run(reading(allocs=11.0)), run(reading(allocs=10.0)), excused)

    assert bare == [f"no figure, limit and reason for the exception of {HAND}"]
    assert [fails for fails, _ in found] == [False]
    assert "+10.0%, excused: more checks" in found[0][1]
    assert [fails for fails, _ in past] == [True]
    assert "+12.0%, past its excused 12%" in past[0][1]
    assert [fails for fails, _ in other] == [True]


def test_a_row_taken_out_on_purpose_needs_its_reason(tmp_path: Path) -> None:
    extra = {ROW: reading(), HAND: reading(), "instr_demo/old": reading()}
    was = run(rows=extra)
    path = tmp_path / "speed-exceptions.tsv"
    lines = ["row\tfigure\tlimit_pct\treason", "instr_demo/old\tgone\t\tnever fair"]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    dropped, bare = sg.exceptions(path)

    assert bare == []
    gone = "row gone: instr_demo/old is in the last run and not this one"
    assert held(run(), tmp_path / "a", was) == [gone]
    assert held(run(), tmp_path / "b", was, dropped) == []


def test_slow_drift_fails_the_release_though_each_step_passed() -> None:
    steps = [run(reading(warm=100.0 * 1.015**n)) for n in range(6)]
    for last, now in pairwise(steps):
        assert judged(now, last) == []

    found = judged(steps[5], steps[0])

    assert [fails for fails, _ in found] == [True]
    assert "+7.7%" in found[0][1]


@pytest.mark.parametrize(
    ("changed", "holds", "lacks"),
    [
        ("crates/grippo/src/sub/formats/format/csv.rs", "instr_csv", "instr_ua"),
        ("crates/grippo/src/sub/ua/parse.rs", "instr_ua", "instr_csv"),
        ("crates/grippo/examples/instr_ini.rs", "instr_ini", "instr_csv"),
    ],
    ids=["format", "module", "example"],
)
def test_a_change_takes_the_benches_its_feature_builds(
    changed: str, holds: str, lacks: str
) -> None:
    benches = sg.touched([changed], br.read_list(br.ROOT / br.LIST), br.ROOT)

    assert benches is not None
    assert holds in benches
    assert lacks not in benches


def test_a_shared_file_takes_all_and_a_test_file_takes_none() -> None:
    listed = br.read_list(br.ROOT / br.LIST)

    assert sg.touched(["crates/grippo/src/lib.rs"], listed, br.ROOT) is None
    corpus = f"{st.CORPUS}/uap-core"
    data = f"{sg.FIXTURES}/scrub/a.txt"
    for path in ("Cargo.lock", f"{corpus}/tests/a.rs", f"{corpus}/README.md", data):
        assert sg.touched([path], listed, br.ROOT) is None
    tests = ["tests/a.rs", "src/sub/ua/tests.rs", "src/sub/ua/tests/b.rs", "README.md"]
    found = [f"crates/grippo/{path}" for path in tests]
    assert sg.touched(found, listed, br.ROOT) == set()


@pytest.mark.parametrize(
    ("moved", "named"),
    [
        (BENCH, ["instr_demo"]),
        (f"{st.CORPUS}/new.log", ["W1"]),
        ("crates/grippo/src/lib.rs", []),
    ],
    ids=["bench source", "corpus file", "library"],
)
def test_a_bench_that_reads_other_files_is_named(moved: str, named: list) -> None:
    listed = [
        br.Listed("table", "instr_demo", "grippo", "", (BENCH,), "", ("after",)),
        br.Listed("table", "W1", "flat", "", (str(st.CORPUS),), "", ("after",)),
    ]
    now = run(meta=META | {"files": {BENCH: "1", moved: "2"}})

    assert sg.reworked(now, run(), listed, {"instr_demo", "app"}) == named


def test_a_w_row_needs_no_allocation_figure() -> None:
    now = sg.Run(META, {"W1/flat": reading(allocs=None, alloc_bytes=None)})

    found = sg.broken(now, {"last": now}, [], br.ROOT, {"app"}, {})

    assert not [line for line in found if "missing figure" in line]
    assert sg.speeds(now, now, "last", {"app"}, {}) == []


@pytest.mark.parametrize(
    ("costs", "n"),
    [
        ([1000.0], 600_000),
        ([10_000.0, 1000.0], 600_000),
        ([1000.0, 10_000_000.0], 1500),
        ([5_000_000.0], 200),
        ([20_000_000.0], 30),
        ([2_000_000_000.0], 5),
    ],
    ids=["window", "cheapest", "capped", "warm-up", "dear", "handful"],
)
def test_a_comparison_is_sized_by_its_instructions(costs: list, n: int) -> None:
    assert sg.sized(costs) == n


def test_a_stopped_part_goes_on_at_the_next_arm(tmp_path: Path) -> None:
    (tmp_path / "before").mkdir()
    part = sg.Part(tmp_path / "before/instr_demo.json", arms=["grippo", "hand"])
    part.keep("grippo", ROW, reading())

    assert st.load(tmp_path).rows == {ROW: reading()}
    part.arms = ["grippo", "hand", "lost"]
    part.keep("lost", "instr_demo/lost", reading(warm=None, why="perf died"))

    again = sg.Part.read(part.path)

    assert again.left() == ["hand", "lost"]
    assert again.rows.keys() == {ROW}


def test_a_w_arm_that_failed_has_the_name_of_its_row(tmp_path: Path) -> None:
    app = kept_run(tmp_path / "s1", "app") / "bin/before/app"
    app.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    app.chmod(0o755)
    arm = "loader::flat15_count"
    part = sg.Part(tmp_path / "s1/before/app.json", arms=[arm])
    part.named = {arm: "W1/flat15-count"}

    with sg.staged(tmp_path / "s1") as at:
        sg.count([part], at, {}, argparse.Namespace(jobs=1, cpu_time=False))

    assert part.rows["W1/flat15-count"]["warm"] is None


@pytest.mark.parametrize(
    ("row", "fails"),
    [
        ("instr_csv/csv", False),
        ("instr_set/turn/miss", False),
        ("instr_csv/grippo", True),
        ("instr_msgpack_frame/split-chunk", True),
        ("instr_http/httparse", True),
    ],
    ids=["raced", "not-raced", "grippo", "grippo-split", "grippo-helped"],
)
@pytest.mark.parametrize("now", [{"warm": 109.0}, {"allocs": 2.0}])
def test_only_a_grippo_arm_fails_on_its_speed(row: str, fails: bool, now: dict) -> None:
    beside = {"instr_csv/grippo": reading(), "instr_http/grippo": reading()}
    beside[row] = reading()
    base = sg.Run(META, beside)
    moved = sg.Run(META, beside | {row: reading(**now)})

    found = sg.speeds(moved, base, "last", {st.source_of(row)}, {})

    assert {failing for failing, _ in found} == {fails}
    assert all(row in text for _, text in found)


@pytest.mark.parametrize("arm", ["cold-list-first", "cold-list"])
def test_a_first_call_is_counted_once_in_a_fresh_process(
    arm: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked = []

    def counted(_exe: Path, _arm: str, n: int, _args: object) -> dict[str, int]:
        asked.append(n)
        return {st.INSTR: 7_000_000 + 1000 * n, "task-clock": n, "cycles:u": n}

    monkeypatch.setattr(st, "counted", counted)
    monkeypatch.setattr(st, "allocated", lambda *_: (0.0, 0.0))
    (tmp_path / "before").mkdir()
    part = sg.Part(tmp_path / "before/instr_demo.json", arms=[arm])
    args = argparse.Namespace(jobs=1, cpu_time=False, shim=None)
    sg.count([part], tmp_path, {}, args)

    assert (sorted(asked) == [0, 1]) == arm.endswith("-first")


def test_every_exception_on_the_list_has_its_figure_limit_and_reason() -> None:
    _, bare = sg.exceptions(br.ROOT / st.EXCEPTIONS)

    assert bare == []


def test_a_bench_with_no_rows_on_the_list_stops_the_gate() -> None:
    with pytest.raises(SystemExit, match="no rows on the list to count for instr_nope"):
        sg.main(["take", "HEAD", "/nowhere/run", "--only", "instr_nope"])
