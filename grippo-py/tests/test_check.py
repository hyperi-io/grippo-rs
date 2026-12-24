#  Project:   grippo
#  File:      grippo-py/tests/test_check.py
#  Purpose:   A definition of your own passes the check, and a broken one fails it
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`grippo.check` over definitions that hold and ones broken on purpose."""

import subprocess
import sys

import pytest
from grippo import check
from grippo.grok import GrokBuildError


def test_a_definition_that_takes_its_text_passes() -> None:
    lines = {"on AB1234 now": "AB1234", "no asset": None}
    assert check.pattern("ASSET", "[A-Z]{2}[0-9]{4}", lines) == []


@pytest.mark.parametrize(
    ("regex", "lines", "error", "why"),
    [
        ("[A-Z", {"A": "A"}, GrokBuildError, "don't compile"),
        ("[A-Z]+", {"on AB1": "AB1"}, AssertionError, "expected 'AB1', got 'AB'"),
        ("[A-Z]+", {"on": None}, AssertionError, "no line you gave"),
    ],
)
def test_a_broken_definition_says_why(
    regex: str, lines: dict[str, str | None], error: type[Exception], why: str
) -> None:
    with pytest.raises(error, match=why):
        check.pattern("ASSET", regex, lines)


def test_what_is_worth_a_look_is_returned() -> None:
    notes = check.pattern("WORD", "(?:(?<each>[a-z])-?)+", {"a-b": "a-b"})
    assert ["own WORD" in notes[0], "regex engine" in notes[-1]] == [True, True]


def test_importing_grippo_does_not_load_it() -> None:
    code = "import grippo, sys; sys.exit('grippo.check' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0
