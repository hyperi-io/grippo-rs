# Project:   grippo
# File:      tests/fixtures/csv/skipinitialspace.py
# Purpose:   Write skipinitialspace.jsonl: CSV lines and the fields Python's csv module reads from them
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Python's `csv.reader(..., skipinitialspace=True)` is the reference for
`CsvConfig::skip_initial_space`. Each output line is one CSV line, its
delimiter and the fields Python reads, for the generated lines and the
corpus's own CSV files.

Run from the repo root: `python3 -I tests/fixtures/csv/skipinitialspace.py`.
"""

import csv
import json
import pathlib
import random

DELIMITERS = [",", ";", "\t", " ", "|"]
CORPUS = pathlib.Path(
    "crates/grippo-bench/benches/instr/fixtures/jc/tests/fixtures/generic"
)
CORPUS_FILES = ["csv-deniro.csv", "csv-cities.csv", "csv-homes.csv", "csv-doublequoted.csv"]
OUT = pathlib.Path(__file__).with_suffix(".jsonl")


def field(rng: random.Random, delimiter: str) -> str:
    """One field: empty, plain, or quoted, with spaces around it."""
    lead = " " * rng.choice([0, 0, 1, 2, 3])
    kind = rng.choice(["empty", "plain", "plain", "quoted", "quoted"])
    if kind == "empty":
        return lead
    if kind == "plain":
        alphabet = "ab1 .-" if delimiter != " " else "ab1.-"
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 6)))
        return lead + text + " " * rng.choice([0, 0, 1])
    inner = "".join(
        rng.choice(["a", "b", " ", delimiter, '""', ",", ";"]) for _ in range(rng.randint(0, 6))
    )
    tail = rng.choice(["", "", "", " ", "x"])
    return lead + '"' + inner + '"' + tail


def generated(rng: random.Random) -> list[tuple[str, str]]:
    lines = []
    for delimiter in DELIMITERS:
        for _ in range(80):
            fields = [field(rng, delimiter) for _ in range(rng.randint(1, 5))]
            line = delimiter.join(fields)
            if line:
                lines.append((delimiter, line))
    return lines


def corpus() -> list[tuple[str, str]]:
    lines = []
    for name in CORPUS_FILES:
        text = (CORPUS / name).read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines()[:40]:
            if line and line.count('"') % 2 == 0:
                lines.append((",", line))
    return lines


def main() -> None:
    rng = random.Random(4180)
    with OUT.open("w", encoding="utf-8", newline="\n") as out:
        for delimiter, line in generated(rng) + corpus():
            fields = next(csv.reader([line], delimiter=delimiter, skipinitialspace=True))
            row = {"delimiter": delimiter, "line": line, "fields": fields}
            out.write(json.dumps(row, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
