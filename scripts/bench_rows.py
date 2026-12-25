#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/bench_rows.py
# Purpose:   The frozen list of bench rows, and the check of a run against it
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Check a bench run against the frozen list of rows in docs/data/bench-rows.tsv.

The list has one line a row: its suite (`table` for speed_gate.py, `how_fast`
for how_fast.py, `py` for grippo-py/benches/how_fast.py), bench and arm, the cargo
features, the files its input comes from with their sha256, the figures a run
must fill (`name=value` where the figure must hold that value), and for a Python
row the digest of grippo's answers.

    scripts/bench_rows.py check how-fast.tsv py.tsv
    hyperi-ai remote run -- python3 scripts/bench_rows.py freeze \\
        --how-fast docs/data/how-fast.tsv --py py.tsv > target/rows.tsv
    mv target/rows.tsv docs/data/bench-rows.tsv

`check` fails on a listed row the run lacks, a figure a row lacks, an answer or
an input whose digest moved, features that moved and a row the list doesn't have.
Given both runs, it also fails on a page or chart that shows other figures.
Run it in the tree that was measured, because it hashes the inputs there. It holds
the two how_fast.py runs to the list, and speed_gate.py holds its own.

`freeze` builds and lists every Rust arm, so it runs where the benches build, and
takes the how_fast and Python rows from a run of each. Freeze again after a
deliberate change to a bench or its input, and read the diff. grippo-py's harness
takes `--rows ''` to give the new answers. `freeze --only instr_new` builds the
`table` benches it names and keeps every other row as the list has it.
"""

import argparse
import csv
import dataclasses
import functools
import hashlib
import math
import re
import sys
import tomllib
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, TextIO

import bench_optimised as bo
import bench_vs_crates as bv
import how_fast
import success_table as st

ROOT = Path(__file__).resolve().parent.parent
LIST = st.LIST
SUITES = ("table", "how_fast", "py")
COLUMNS = (
    "suite",
    "bench",
    "arm",
    "features",
    "input",
    "sha256",
    "metrics",
    "answer",
)
EXAMPLES = Path("crates/grippo/examples")
VS_CRATES = Path("crates/grippo/benches/vs_crates.rs")
APP = Path("crates/grippo-bench/benches/instr")
PY_INPUTS = (
    "grippo-py/benches/how_fast.py",
    "grippo-py/tests/_corpus.py",
    st.CORPUS.as_posix(),
)
# The features success_table.py builds vs_crates with.
VS_CRATES_FEATURES = "grok"
HOW_FAST_FIGURES = (
    "grippo_median",
    "alt_median",
    "ratio",
    "grippo_ns",
    "alt_ns",
    "time_ratio",
)
# A directory of the tree a bench source reads as it runs.
READ = re.compile(r'env!\("CARGO_MANIFEST_DIR"\),\s*"/\.\./\.\./([^"]+?)/?"')
# A module or a data file a bench source pulls in, relative to that source.
PULLED = re.compile(r'#\[path = "([^"]+)"\]|include_(?:str|bytes)!\(\s*"([^"]+)"')

Cells = Mapping[str, str]
Rows = dict[tuple[str, str], Cells]


@dataclasses.dataclass(frozen=True, slots=True)
class Listed:
    """One row of the frozen list.

    Attributes:
        suite: The harness that gives the row.
        bench: The example, bench or job.
        arm: The arm or case.
        features: The cargo features the bench builds with.
        inputs: The files and directories the row's input comes from.
        sha256: The digest of `inputs`.
        metrics: The figures a run must fill.
        answer: The digest of grippo's answers, or empty where the bench checks them.
    """

    suite: str
    bench: str
    arm: str
    features: str
    inputs: tuple[str, ...]
    sha256: str
    metrics: tuple[str, ...]
    answer: str = ""

    @property
    def name(self) -> str:
        """Return the row as a message names it."""
        return f"{self.suite} {self.bench}/{self.arm}"


class Disagreement(Exception):
    """An input the two sides of a row read differently, or one of them raised on."""


def answers(
    case: str,
    items: Iterable[Any],
    ours: Callable[[Any], Any],
    theirs: Callable[[Any], Any] | None = None,
) -> str:
    """Return the digest of grippo's answers to `items` in order.

    Args:
        case: The row, which a failure names.
        items: The inputs.
        ours: grippo's answer to one input, as a value to compare.
        theirs: The other side's answer, where the row has another side.

    Returns:
        The first 16 hex digits of the sha256 of every answer's `repr`.

    Raises:
        Disagreement: Naming the input, where a side raises or the two differ, or the
            row, where every answer is empty and so times no work.
    """
    digest = hashlib.sha256()
    worked = False
    for at, item in enumerate(items):
        try:
            got = ours(item)
            other = got if theirs is None else theirs(item)
        except Exception as why:
            raise Disagreement(f"{case}: input {at} {item!r:.160}: {why!r}") from why
        if got != other:
            # A batch call takes a list, so the record that differs is named.
            if isinstance(item, list):
                for n, (record, a, b) in enumerate(zip(item, got, other, strict=False)):
                    if a != b:
                        at, item, got, other = n, record, a, b
                        break
            raise Disagreement(
                f"{case}: input {at} {item!r:.160}: grippo {got!r:.160}, "
                f"the other side {other!r:.160}"
            )
        worked = worked or bool(got)
        said = repr(got).encode("utf-8", "surrogatepass")
        digest.update(len(said).to_bytes(8, "little"))
        digest.update(said)
    if not worked:
        raise Disagreement(f"{case}: every answer is empty")
    return digest.hexdigest()[:16]


@functools.cache
def input_digest(root: Path, inputs: tuple[str, ...]) -> str:
    """Return a digest of each input's path and bytes, or `missing` where one is gone."""
    digest = hashlib.sha256()
    for given in inputs:
        path = root / given
        if path.is_dir():
            found = st.tree_digest(path)
        elif path.is_file():
            found = hashlib.sha256(path.read_bytes()).hexdigest()
        else:
            return "missing"
        digest.update(f"{given}\0{found}\0".encode())
    return digest.hexdigest()[:16]


def pulled_in(root: Path, sources: Iterable[Path]) -> tuple[str, ...]:
    """Return the files a bench's input comes from, relative to `root`.

    They are `sources`, the modules and data files those pull in, and the corpus
    where one of them reads it. A library source under `src/` is the code being
    measured and Cargo.lock names the crate versions, so neither is an input.
    """
    root = root.resolve()
    todo = [root / s for s in sources]
    found: set[str] = set()
    corpus = False
    while todo:
        path = todo.pop().resolve()
        relative = path.relative_to(root)
        name = relative.as_posix()
        if name in found or "src" in relative.parts or path.name == "Cargo.lock":
            continue
        found.add(name)
        if path.suffix != ".rs":
            continue
        text = path.read_text(encoding="utf-8")
        corpus = corpus or "grippo_testkit" in text or "corpus::" in text
        found.update(READ.findall(text))
        todo += [path.parent / (mod or data) for mod, data in PULLED.findall(text)]
    if corpus:
        found.add(st.CORPUS.as_posix())
    return tuple(sorted(found))


def bench_inputs(root: Path, bench: str) -> tuple[str, ...]:
    """Return the inputs of a Rust bench: an example, `vs_crates` or a `W` workload."""
    if bench == "vs_crates":
        return pulled_in(root, [VS_CRATES])
    if re.fullmatch(r"W\d", bench):
        sources = [p.relative_to(root) for p in (root / APP).glob("*.rs")]
        whole = APP.as_posix()
        pulled = pulled_in(root, sources)
        outside = [p for p in pulled if not p.startswith(f"{whole}/")]
        return (whole, *outside)
    return pulled_in(root, [EXAMPLES / f"{bench}.rs"])


def manifest_features(root: Path) -> dict[str, str]:
    """Return the features each Rust bench of the `table` suite builds with."""
    text = (root / "crates/grippo/Cargo.toml").read_text(encoding="utf-8")
    found = {
        example["name"]: ",".join(example.get("required-features", []))
        for example in tomllib.loads(text).get("example", [])
    }
    return found | {"vs_crates": VS_CRATES_FEATURES}


def read_list(path: Path) -> list[Listed]:
    """Read the frozen list."""
    with path.open(encoding="utf-8", newline="") as handle:
        rows = csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE)
        return [
            Listed(
                row["suite"],
                row["bench"],
                row["arm"],
                row["features"],
                tuple(row["input"].split(",")),
                row["sha256"],
                tuple(row["metrics"].split(",")),
                row["answer"],
            )
            for row in rows
        ]


def write_list(rows: Iterable[Listed], handle: TextIO) -> None:
    """Write the list, a row a line, in suite, bench and arm order."""
    handle.write("\t".join(COLUMNS) + "\n")
    for row in sorted(rows, key=lambda r: (SUITES.index(r.suite), r.bench, r.arm)):
        cells = (
            row.suite,
            row.bench,
            row.arm,
            row.features,
            ",".join(row.inputs),
            row.sha256,
            ",".join(row.metrics),
            row.answer,
        )
        handle.write("\t".join(cells) + "\n")


def how_fast_key(cells: Cells) -> tuple[str, str]:
    """Return the bench and arm a how_fast row is listed as, free of crate versions."""
    return (
        f"{cells['job']} | {how_fast.unversioned(cells['alternative'])}",
        f"{cells['grippo_arm']} vs {cells['alt_arm']}",
    )


def read_run(path: Path) -> tuple[str, Rows]:
    """Read a run's TSV and return its suite and its rows by bench and arm."""
    with path.open(encoding="utf-8", newline="") as handle:
        header = handle.readline().rstrip("\r\n").split("\t")
        handle.seek(0)
        rows = list(csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE))
    if "grippo_arm" in header:
        suite, keys = "how_fast", [how_fast_key(row) for row in rows]
    elif "grippo_ns" in header:
        suite, keys = "py", [(row["job"], row["case"]) for row in rows]
    else:
        sys.exit(f"{path} is not a TSV of either how_fast.py")
    if twice := [key for key, count in Counter(keys).items() if count > 1]:
        sys.exit(f"{path} holds {twice[0][0]}/{twice[0][1]} twice")
    return suite, dict(zip(keys, rows, strict=True))


def is_figure(text: str) -> bool:
    """Return whether `text` is a count or a time: a finite number over 0."""
    try:
        return 0 < float(text) < math.inf
    except ValueError:
        return False


def row_problems(row: Listed, got: Cells | None) -> list[str]:
    """Return what a run lacks of one listed row."""
    if got is None:
        return [f"missing row: {row.name}"]
    found: list[str] = []
    for metric in row.metrics:
        name, must, value = metric.partition("=")
        if not got.get(name):
            found.append(f"missing metric: {row.name} has no {name}")
        elif must and got[name] != value:
            found.append(f"moved: {row.name} has {name} {got[name]!r}, not {value!r}")
        elif not must and not is_figure(got[name]):
            found.append(f"no figure: {row.name} has {name} {got[name]!r}")
    if row.answer and got.get("answer") != row.answer:
        found.append(
            f"answer moved: {row.name} gives {got.get('answer')!r}, not {row.answer!r}"
        )
    return found


def tree_problems(listed: Sequence[Listed], root: Path) -> list[str]:
    """Return the inputs and features of `listed` that the tree at `root` has moved."""
    moved: dict[tuple[str, str, tuple[str, ...]], list[Listed]] = {}
    for row in listed:
        if input_digest(root, row.inputs) != row.sha256:
            moved.setdefault((row.suite, row.bench, row.inputs), []).append(row)
    found = [
        f"input moved: {rows[0].name} and {len(rows) - 1} more rows of its bench, "
        f"from {', '.join(inputs)}"
        for (_, _, inputs), rows in moved.items()
    ]
    features = manifest_features(root)
    changed = {
        row.bench: row
        for row in listed
        if row.suite == "table" and features.get(row.bench, "") != row.features
    }
    found += [
        f"features moved: {row.name} builds with {features.get(row.bench, '')!r}, "
        f"not {row.features!r}"
        for row in changed.values()
    ]
    return found


def check(
    listed: Sequence[Listed],
    runs: Mapping[str, Rows],
    root: Path,
    suites: Sequence[str],
    only: frozenset[str] = frozenset(),
) -> list[str]:
    """Return every way the runs of `suites` fail the list, a line each.

    Args:
        listed: The frozen list.
        runs: The rows of each suite's run.
        root: The tree that was measured.
        suites: The suites to hold the runs to.
        only: The benches a partial run holds, or none for every bench.
    """
    wanted = [r for r in listed if r.suite in suites and (not only or r.bench in only)]
    found: list[str] = []
    for suite in suites:
        rows = [r for r in wanted if r.suite == suite]
        got = runs.get(suite)
        if got is None:
            found.append(f"missing run: {suite}, {len(rows)} rows not checked")
            continue
        for row in rows:
            found += row_problems(row, got.get((row.bench, row.arm)))
        known = {(r.bench, r.arm) for r in listed if r.suite == suite}
        for bench, arm in got:
            if (bench, arm) in known or (only and bench not in only):
                continue
            found.append(f"not on the list: {suite} {bench}/{arm}")
    return found + tree_problems(wanted, root)


def unpublished(*runs: Path) -> list[str]:
    """Return each page and chart that doesn't show the figures of the two `runs`."""
    paths = {read_run(path)[0]: path for path in runs}
    pages = how_fast.published(paths["how_fast"], paths["py"])
    return [
        f"not this run's figures: {path.relative_to(ROOT)}"
        for path, text in pages.items()
        if path.read_text(encoding="utf-8") != text
    ]


def app_arms(source: str, listing: str) -> list[tuple[str, str]]:
    """Return each Gungraun arm as its workload and name.

    Args:
        source: The text of the instr bench's main.rs, which names each id's arm.
        listing: What the bench prints for `--list`.
    """
    names: dict[tuple[str, str], str] = {}
    held: list[tuple[str, str]] = []
    for line in source.splitlines():
        if found := re.match(r'#\[bench::(\w+)\("([^"]+)"\)\]', line.strip()):
            held.append((found[1], found[2]))
        elif found := re.match(r"fn (\w+)\(", line):
            names.update({(found[1], bench_id): name for bench_id, name in held})
            held = []
    arms = []
    for line in listing.splitlines():
        if found := re.fullmatch(r"instr::app::(\w+)::(\w+): benchmark", line.strip()):
            arms.append((st.WORKLOADS[found[1]], names[found[1], found[2]]))
    return arms


def built(root: Path, kind: str, name: str, features: str) -> Path:
    """Build the example or bench `name` with `features` and return its executable.

    The debug profile gives the arm names a release build does, in far less time.
    """
    cmd = ["cargo", "build", "-p", "grippo", f"--{kind}", name]
    if features:
        cmd += ["--features", features]
    cmd.append("--message-format=json-render-diagnostics")
    return st.executable(bo.run(cmd, capture=True, cwd=root), name)


def built_arms(root: Path, only: frozenset[str] = frozenset()) -> list[tuple[str, str]]:
    """Build the `table` suite's Rust benches, or those `only` names, and list arms."""
    found: list[tuple[str, str]] = []
    for name, features in st.examples(root).items():
        if not only or name in only:
            exe = built(root, "example", name, features)
            found += [(name, arm) for arm in bo.arms(exe, "")]
    if not only or "vs_crates" in only:
        exe = built(root, "bench", "vs_crates", VS_CRATES_FEATURES)
        found += [("vs_crates", arm) for arm in bv.arms(exe, "")]
    if not only or any(re.fullmatch(r"W\d", name) for name in only):
        cmd = ["cargo", "bench", "-p", "grippo-bench", "--bench", "instr"]
        listing = bo.run([*cmd, "--", "--list"], capture=True, cwd=root)
        source = (root / APP / "main.rs").read_text(encoding="utf-8")
        arms = app_arms(source, listing)
        found += [(job, arm) for job, arm in arms if not only or job in only]
    return found


def table_rows(root: Path, arms: Iterable[tuple[str, str]]) -> list[Listed]:
    """Return the `table` suite's rows for `arms`."""
    features = manifest_features(root)
    rows = []
    for bench, arm in arms:
        inputs = bench_inputs(root, bench)
        # The W rows are timed as well as counted.
        timed = ("elapsed_after_ns",) if re.fullmatch(r"W\d", bench) else ()
        rows.append(
            Listed(
                "table",
                bench,
                arm,
                features.get(bench, ""),
                inputs,
                input_digest(root, inputs),
                ("after", *timed),
            )
        )
    return rows


def how_fast_rows(root: Path, run: Rows) -> list[Listed]:
    """Return the `how_fast` suite's rows from a run of how_fast.py."""
    targets = {
        (pair.job, pair.grippo, pair.alt): group.target
        for group in how_fast.GROUPS
        for pair in group.pairs
    }
    features = how_fast.features_of(how_fast.GROUPS)
    rows = []
    for (bench, arm), cells in run.items():
        if not (cells["grippo_median"] and cells["alt_median"]):
            sys.exit(f"how_fast {bench}/{arm} has no figures: {cells['note']}")
        key = (cells["job"], cells["grippo_arm"], cells["alt_arm"])
        target = targets.get(key) or how_fast.lister(cells["grippo_arm"])
        inputs = bench_inputs(root, target)
        filled = tuple(name for name in HOW_FAST_FIGURES if cells[name])
        rows.append(
            Listed(
                "how_fast",
                bench,
                arm,
                features,
                inputs,
                input_digest(root, inputs),
                (*filled, f"counted={cells['counted']}"),
            )
        )
    return rows


def py_rows(root: Path, run: Rows) -> list[Listed]:
    """Return the `py` suite's rows from a run of grippo-py's how_fast.py."""
    digest = input_digest(root, PY_INPUTS)
    return [
        Listed(
            "py",
            job,
            case,
            "",
            PY_INPUTS,
            digest,
            ("grippo_ns", "stdlib_ns", "ratio") if cells["stdlib"] else ("grippo_ns",),
            cells["answer"],
        )
        for (job, case), cells in run.items()
    ]


def refrozen(
    listed: Iterable[Listed], fresh: Iterable[Listed], benches: frozenset[str]
) -> list[Listed]:
    """Return `listed` with the `table` rows of `benches` replaced by `fresh`."""
    kept = [r for r in listed if r.suite != "table" or r.bench not in benches]
    return [*kept, *fresh]


def parse(argv: Sequence[str] | None) -> argparse.Namespace:
    """Parse the command line."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    modes = parser.add_subparsers(dest="mode", required=True)
    checking = modes.add_parser("check", help="hold runs to the list")
    checking.add_argument("runs", nargs="+", type=Path, help="the TSV of each run")
    checking.add_argument("--rows", type=Path, default=ROOT / LIST)
    checking.add_argument(
        "--suite", choices=SUITES[1:], help="the one suite the runs hold"
    )
    freezing = modes.add_parser("freeze", help="print a new list")
    freezing.add_argument("--how-fast", type=Path)
    freezing.add_argument("--py", type=Path)
    freezing.add_argument("--only", default="", help="table benches to freeze alone")
    args = parser.parse_args(argv)
    if args.mode == "freeze":
        args.only = frozenset(s for s in args.only.split(",") if s)
        runs = (args.how_fast, args.py)
        if any(runs) if args.only else not all(runs):
            parser.error("freeze takes --how-fast and --py, or --only alone")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Check runs against the list, or print a new one."""
    args = parse(argv)
    if args.mode == "freeze":
        if args.only:
            arms = built_arms(ROOT, args.only)
            if missing := args.only - {bench for bench, _ in arms}:
                sys.exit(f"no table bench gave an arm for {', '.join(sorted(missing))}")
            fresh = table_rows(ROOT, arms)
            rows = refrozen(read_list(ROOT / LIST), fresh, args.only)
        else:
            how_fast_run, py_run = read_run(args.how_fast)[1], read_run(args.py)[1]
            rows = table_rows(ROOT, built_arms(ROOT))
            rows += how_fast_rows(ROOT, how_fast_run) + py_rows(ROOT, py_run)
        write_list(rows, sys.stdout)
        return 0
    listed = read_list(args.rows)
    runs: dict[str, Rows] = {}
    for path in args.runs:
        suite, rows = read_run(path)
        if suite in runs:
            sys.exit(f"{path} is a second run of {suite}")
        runs[suite] = rows
    suites = [args.suite] if args.suite else SUITES[1:]
    problems = check(listed, runs, ROOT, suites)
    if not problems and not args.suite:
        problems = unpublished(*args.runs)
    for problem in problems:
        print(problem)
    held = sum(r.suite in suites for r in listed)
    print(f"{held} listed rows checked, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
