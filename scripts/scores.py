#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/scores.py
# Purpose:   Count the lines and the bench rows behind each primitive's score
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Work out `grippo::score` from its evidence, docs/data/scores.tsv.

    scripts/scores.py check            recount the lines, print what is out of date
    scripts/scores.py write            write the new counts and the table of marks
    scripts/scores.py bench PROGRAM    count each arm of PROGRAM

A mark is how many of its bands, in the evidence's header, a job's figure reaches.

`bench` takes a program that prints its arms for `list` and runs one N times for
`ARM N`. It prints one cell a case, grippo's instructions over its fastest rival's:

    hyperi-ai remote run --bench -- sh -c 'cargo build --release -p grippo \\
        --example instr_fields --features field,convert,uri &&
        python3 scripts/scores.py bench "$CARGO_TARGET_DIR/release/examples/instr_fields"'

A line is one with code on it, outside tests. A row's `source` lists files, each
with the items counted in it where the row isn't the whole file. `shared` in the
header is what the listed files hold that no row counts.
"""

import argparse
import math
import re
import subprocess
import sys
from pathlib import Path

import bench_optimised as bo

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "docs" / "data" / "scores.tsv"
SOURCE = ROOT / "crates" / "grippo" / "src" / "sub"
MARKS = SOURCE / "core" / "score" / "marks.tsv"
# A count may drift by this share before the evidence is stale.
DRIFT = 0.1
# Iterations of the short and the long run, whose difference leaves the setup out.
RUNS = (20_000, 120_000)

ITEM = re.compile(
    r"(?:pub(?:\([^)]*\))? )?(?:const |static |unsafe |fn |struct |enum |macro_rules! )+"
    r"(?P<name>\w+)"
)
CASE = re.compile(r"\S+ (?P<ours>0*[1-9]\d*)/(?P<rival>0*[1-9]\d*) \S.*")
TEST_ITEM = re.compile(r"#\[cfg\((?:test|all\(test)")


def items(path: Path) -> dict[str, int]:
    """Return the lines of code in a Rust file by top-level item, tests left out.

    rustfmt closes an indented item on a line of its own indent.
    """
    found: dict[str, int] = {}
    name, held, test = "", 0, False
    inner = ""
    for line in path.read_text(encoding="utf-8").splitlines():
        code = line.strip()
        if not code or code.startswith("//"):
            continue
        indent = line.removesuffix(line.lstrip())
        if inner:
            if indent == inner and code.endswith((";", "}", ",")):
                inner = ""
            continue
        if TEST_ITEM.match(code):
            test, inner = not indent, indent
            continue
        if line.startswith("#"):
            held += 1
            continue
        if not line.startswith((" ", "}", ")", "]")):
            head = ITEM.match(line)
            name = "#test" if test else head["name"] if head else ""
            test = False
        found[name] = found.get(name, 0) + 1 + held
        held = 0
    found.pop("#test", None)
    return found


def test_module(path: Path) -> bool:
    """Return True for a file its parent module declares for tests alone."""
    folder = path.parent
    parents = (folder / "mod.rs", folder.with_suffix(".rs"))
    declared = rf"#\[cfg\(test\)\]\n(?:#\[.*\n)*(?:pub(?:\(.*\))? )?mod {path.stem};"
    return any(
        parent.is_file() and re.search(declared, parent.read_text(encoding="utf-8"))
        for parent in parents
    )


def files(name: str) -> list[Path]:
    """Return a source's Rust files that aren't tests, from a file or a folder."""
    path = SOURCE / name
    if path.is_file():
        return [path]
    found = sorted(path.rglob("*.rs"))
    if not found:
        raise ValueError(f"no source {name}")
    ours = [f for f in found if "tests" not in f.relative_to(SOURCE).parts]
    return [f for f in ours if not test_module(f)]


def lines_of(source: str) -> tuple[int, dict[Path, set[str]]]:
    """Return a row's lines and which items of which files they are."""
    total, taken = 0, {}
    for part in source.split():
        name, _, wanted = part.partition("#")
        for path in files(name):
            held = items(path)
            names = set(wanted.split(",")) if wanted else set(held)
            if missing := names - set(held):
                raise ValueError(f"{name} has no {', '.join(sorted(missing))}")
            total += sum(held[n] for n in names)
            taken.setdefault(path, set()).update(names)
    return total, taken


def read() -> tuple[list[str], list[str], list[dict[str, str]]]:
    """Return the evidence's header lines, its columns and its rows."""
    text = EVIDENCE.read_text(encoding="utf-8").splitlines()
    head = [line for line in text if line.startswith("#")]
    columns, *rows = [line.split("\t") for line in text if not line.startswith("#")]
    return head, columns, [dict(zip(columns, row, strict=True)) for row in rows]


def recount() -> tuple[list[str], list[str], list[dict[str, str]]]:
    """Return the evidence with its lines counted again."""
    head, columns, rows = read()
    claimed: dict[Path, set[str]] = {}
    for row in rows:
        if row["source"] == "-":
            continue
        total, taken = lines_of(row["source"])
        row["lines"] = str(total)
        for path, names in taken.items():
            if both := claimed.get(path, set()) & names:
                raise ValueError(f"{row['job']}: {path.name} {both} is counted twice")
            claimed.setdefault(path, set()).update(names)
    shared = sum(
        count
        for path, names in claimed.items()
        for name, count in items(path).items()
        if name not in names
    )
    head = [f"# shared\t{shared}" if h.startswith("# shared\t") else h for h in head]
    return head, columns, rows


def ratio(cell: str) -> float | None:
    """Return the geometric mean of a bench cell's rival over grippo.

    Raises:
        ValueError: A case isn't `name grippo/rival rival-name`, with counts over 0.
    """
    if cell == "-":
        return None
    ratios = []
    for case in cell.split(";"):
        read = CASE.fullmatch(case.strip())
        if not read:
            raise ValueError(f"{case.strip()!r} is no case of a bench cell")
        ratios.append(int(read["rival"]) / int(read["ours"]))
    return math.prod(ratios) ** (1 / len(ratios))


def marks(head: list[str], row: dict[str, str]) -> list[str]:
    """Return a row's marks for common, faster and small, `-` for one not counted."""
    held = dict(line.removeprefix("# ").split("\t", 1) for line in head if "\t" in line)
    bands = {name: [float(b) for b in text.split("\t")] for name, text in held.items()}
    ratios = [r for r in (ratio(row["rust"]), ratio(row["python"])) if r is not None]
    share = None
    if row["projects"] != "-":
        share = 100 * int(row["projects"]) / bands["projects"][0]
    faster = min(ratios, default=None)
    small = int(row["lines"])
    return [
        "-" if share is None else str(sum(share >= b for b in bands["common"])),
        "-" if faster is None else str(sum(faster >= b for b in bands["faster"])),
        str(sum(small <= b for b in bands["small"])),
    ]


def table(head: list[str], rows: list[dict[str, str]]) -> str:
    """Return the table the crate holds, a row for each job grippo does."""
    out = ["job\treaders\tcommon\tfaster\tsmall"]
    out += [
        "\t".join([row["job"], row["readers"], *marks(head, row)])
        for row in rows
        if row["readers"] != "-"
    ]
    return "\n".join([*out, ""])


def stale() -> list[str]:
    """Return each count that drifted past `DRIFT`, and a table of marks that moved."""
    old_head, _, old = read()
    head, _, rows = recount()
    pairs = [
        (row["job"], was["lines"], row["lines"])
        for was, row in zip(old, rows, strict=True)
    ]
    pairs += [
        ("shared", was.split("\t")[1], now.split("\t")[1])
        for was, now in zip(old_head, head, strict=True)
        if was.startswith("# shared\t")
    ]
    found = [
        f"{name}: {was} lines written, {now} counted"
        for name, was, now in pairs
        if abs(int(now) - int(was)) > DRIFT * int(now)
    ]
    if MARKS.read_text(encoding="utf-8") != table(old_head, old):
        found.append(f"{MARKS.name} isn't what the evidence gives")
    return found


def write() -> None:
    """Write the evidence with its lines counted again, and the table of marks."""
    head, columns, rows = recount()
    body = ["\t".join(columns), *("\t".join(row.values()) for row in rows)]
    EVIDENCE.write_text("\n".join([*head, *body, ""]), "utf-8", newline="\n")
    MARKS.write_text(table(head, rows), "utf-8", newline="\n")


def slope(program: Path, arm: str) -> float:
    """Return an arm's instructions an iteration, from the least of three runs."""
    low, high = (
        min(bo.instructions(program, arm, n, "0", bo.TCACHE) for _ in range(3))
        for n in RUNS
    )
    return (high - low) / (RUNS[1] - RUNS[0])


def case_and_side(arm: str) -> tuple[str, str]:
    """Return an arm's case and whose arm it is, from `CASE-SIDE` or `SIDE/CASE`."""
    if "/" in arm:
        side, _, case = arm.partition("/")
    else:
        case, _, side = arm.rpartition("-")
    return case, side


def bench(program: Path) -> None:
    """Print a cell for each case: grippo, its fastest rival and the rival's name."""
    run = subprocess.run(
        [str(program), "list"],
        capture_output=True,
        check=True,
        encoding="utf-8",
        errors="replace",
    )
    cases: dict[str, dict[str, float]] = {}
    for arm in run.stdout.split():
        case, side = case_and_side(arm)
        cases.setdefault(case, {})[side] = slope(program, arm)
        print(f"{arm}\t{cases[case][side]:.1f}", file=sys.stderr, flush=True)
    for case, sides in cases.items():
        ours = sides.pop("grippo")
        rival = min(sides, key=sides.__getitem__)
        print(f"{case} {ours:.0f}/{sides[rival]:.0f} {rival}", flush=True)


def main() -> int:
    """Run the command asked for."""
    parser = argparse.ArgumentParser(description="The evidence behind grippo::score.")
    verbs = parser.add_subparsers(dest="verb", required=True)
    verbs.add_parser("check")
    verbs.add_parser("write")
    verbs.add_parser("bench").add_argument("program", type=Path)
    args = parser.parse_args()
    if args.verb == "bench":
        bench(args.program)
    elif args.verb == "write":
        write()
    elif moved := stale():
        print("\n".join(moved))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
