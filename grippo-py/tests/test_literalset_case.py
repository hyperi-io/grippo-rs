# Project:   grippo
# File:      grippo-py/tests/test_literalset_case.py
# Purpose:   LiteralSet's ASCII case folding against re.IGNORECASE | re.ASCII
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""`LiteralSet(..., ascii_case_insensitive=True)` against Python's `re`."""

import re
from pathlib import Path

import pytest
from grippo import LiteralSet

CORPUS = (
    Path(__file__).resolve().parents[2]
    / "crates"
    / "grippo-bench"
    / "benches"
    / "instr"
    / "fixtures"
)

# Logs whose level, action and result words come in mixed case: syslog, web,
# firewall, cloud audit and endpoint samples.
LOGS = ["own-syslog", "logtriage/samples"]

WORDS = [
    "error",
    "WARN",
    "Warning",
    "fail",
    "Failed",
    "denied",
    "deny",
    "Accept",
    "accepted",
    "permit",
    "notice",
    "info",
    "critical",
    "Invalid user",
    "connection",
    "Built",
    "Teardown",
    "root",
]


def corpus_lines() -> list[str]:
    """Every line of the logs above."""
    lines = []
    for name in LOGS:
        path = CORPUS / name
        files = (
            sorted(p for p in path.rglob("*") if p.is_file())
            if path.is_dir()
            else [path]
        )
        for file in files:
            lines.extend(
                file.read_text(encoding="utf-8", errors="replace").splitlines()
            )
    return lines


def oracle(literals: list[str], boundary: bool) -> re.Pattern[str]:
    """The literals as one ASCII-folding regex, the longest first."""
    alts = "|".join(re.escape(v) for v in sorted(literals, key=len, reverse=True))
    if boundary:
        alts = rf"(?<![A-Za-z0-9])(?:{alts})(?![A-Za-z0-9])"
    return re.compile(alts, re.IGNORECASE | re.ASCII)


@pytest.mark.parametrize("boundary", [True, False])
def test_real_log_lines_match_re_ignorecase_ascii(boundary: bool) -> None:
    lines = corpus_lines()
    assert len(lines) > 1_000, len(lines)
    found = 0
    folded = LiteralSet(WORDS, boundary=boundary, ascii_case_insensitive=True)
    regex = oracle(WORDS, boundary)
    for line in lines:
        want = [(m.start(), m.end(), m.group(0).lower()) for m in regex.finditer(line)]
        got = [(s, e, WORDS[i].lower()) for s, e, i in folded.find_all(line)]
        assert got == want, line
        found += len(got)
    assert found > 1_000, found


def test_case_variants_fold_and_the_default_does_not() -> None:
    text = "ERROR error Error eRrOr erro errors"
    assert LiteralSet(["error"]).find_all(text) == [(6, 11, 0), (29, 34, 0)]
    folded = LiteralSet(["error"], ascii_case_insensitive=True)
    assert folded.find_all(text) == [
        (0, 5, 0),
        (6, 11, 0),
        (12, 17, 0),
        (18, 23, 0),
        (29, 34, 0),
    ]
    with_boundary = LiteralSet(["error"], boundary=True, ascii_case_insensitive=True)
    assert with_boundary.find_all(text) == [
        (0, 5, 0),
        (6, 11, 0),
        (12, 17, 0),
        (18, 23, 0),
    ]


def test_only_ascii_folds() -> None:
    folded = LiteralSet(
        ["kelvin", "\u00e9t\u00e9", "strasse"], ascii_case_insensitive=True
    )
    # KELVIN SIGN, upper-case E acute and a sharp s fold under full Unicode rules.
    assert folded.find_all("\u212aelvin \u00c9T\u00c9 stra\u00dfe") == []
    assert folded.find_all("KELVIN \u00e9T\u00e9 STRASSE") == [
        (0, 6, 0),
        (7, 10, 1),
        (11, 18, 2),
    ]


def test_literals_that_fold_alike_report_the_first() -> None:
    folded = LiteralSet(["Error", "ERROR", "error"], ascii_case_insensitive=True)
    assert len(folded) == 3
    assert folded.find_all("error ERROR") == [(0, 5, 0), (6, 11, 0)]
    longer = LiteralSet(["ERR", "Error"], ascii_case_insensitive=True)
    assert longer.find_all("ERRORS err") == [(0, 5, 1), (7, 10, 0)]


def test_a_boundary_sees_the_text_not_the_fold() -> None:
    folded = LiteralSet(["deny"], boundary=True, ascii_case_insensitive=True)
    assert folded.find_all("DENY xDENY DENYx deny_") == [(0, 4, 0), (17, 21, 0)]
