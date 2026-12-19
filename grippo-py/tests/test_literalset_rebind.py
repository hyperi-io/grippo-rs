#  Project:   grippo
#  File:      grippo-py/tests/test_literalset_rebind.py
#  Purpose:   LiteralSet, now bound on grippo's own literal scan, keeps the answers it gave
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`LiteralSet` over real corpus words against the regex alternation that defines its answer.

Each set size takes a different scan inside grippo: one literal, two to 64 on
Teddy, past 64 on an automaton, and the folded forms of each.
"""

import random
import re

import pytest
from _regex_lines import corpus_lines
from grippo import LiteralSet

LINES = corpus_lines()
WORDS = sorted({w for line in LINES for w in re.findall(r"[A-Za-z0-9._-]{2,12}", line)})


def oracle(
    literals: list[str], text: str, *, boundary: bool, fold: bool
) -> list[tuple[int, int, int]]:
    """The leftmost, longest-first matches of the literals as one alternation."""
    first = {}
    for position, literal in enumerate(literals):
        first.setdefault(literal, position)
    alts = "|".join(re.escape(v) for v in sorted(first, key=len, reverse=True))
    if not alts:
        return []
    if boundary:
        alts = rf"(?<![A-Za-z0-9])(?:{alts})(?![A-Za-z0-9])"
    flags = re.IGNORECASE | re.ASCII if fold else 0
    lookup: dict[str, int] = {}
    for k, v in first.items():
        lookup.setdefault(k.lower() if fold else k, v)
    return [
        (m.start(), m.end(), lookup[m.group(0).lower() if fold else m.group(0)])
        for m in re.finditer(alts, text, flags)
    ]


@pytest.mark.parametrize("fold", [False, True])
@pytest.mark.parametrize("boundary", [False, True])
@pytest.mark.parametrize("size", [1, 2, 7, 64, 65, 300])
def test_a_literal_set_agrees_with_the_alternation_over_the_corpus(
    size: int, boundary: bool, fold: bool
) -> None:
    draw = random.Random(size)
    literals = draw.sample(WORDS, size)
    # A repeated literal and a literal that is the start of another, in every set.
    literals += [literals[0], literals[-1][:2] + "x"]
    lexicon = LiteralSet(literals, boundary=boundary, ascii_case_insensitive=fold)
    assert len(lexicon) == len(literals)
    hits = 0
    for line in LINES:
        want = oracle(literals, line, boundary=boundary, fold=fold)
        assert lexicon.find_all(line) == want, line
        hits += len(want)
    assert hits > 0


@pytest.mark.parametrize(
    ("literals", "text", "kwargs", "found"),
    [
        (["ab"], "ABab", {"ascii_case_insensitive": True}, [(0, 2, 0), (2, 4, 0)]),
        (["straße"], "STRASSE", {"ascii_case_insensitive": True}, []),
        (["é"], "É", {"ascii_case_insensitive": True}, []),
        (["a", "ab", "abc"], "abcab", {}, [(0, 3, 2), (3, 5, 1)]),
        (["x"], "\ud800x\ud800", {}, [(1, 2, 0)]),
        (["�"], "a\ud800b", {}, [(1, 2, 0)]),
        (["\U0001f600"], "é\U0001f600é", {}, [(1, 2, 0)]),
    ],
)
def test_ascii_folding_and_non_ascii_indices(
    literals: list[str],
    text: str,
    kwargs: dict[str, bool],
    found: list[tuple[int, int, int]],
) -> None:
    assert LiteralSet(literals, **kwargs).find_all(text) == found
