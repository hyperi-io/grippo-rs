#  Project:   grippo
#  File:      grippo-py/tests/test_spans.py
#  Purpose:   Every span the binding returns is a str index
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""A span slices the Python `str` it came from, whatever characters precede it.

The Rust side counts bytes, so a text with two-, three- and four-byte
characters before a match tells the two forms apart.
"""

import pytest
from grippo import Field, LiteralSet

# One, two, three and four bytes a character, in front of each match.
PREFIX = "aé€\U0001f600 "
TEXT = f"{PREFIX}10.1.2.3 {PREFIX}00:1b:63:84:45:e6 {PREFIX}end"


@pytest.mark.parametrize(
    ("name", "found"),
    [("IPV4", "10.1.2.3"), ("MAC", "00:1b:63:84:45:e6")],
)
def test_a_field_span_slices_the_str_it_came_from(name: str, found: str) -> None:
    field = Field(name)
    ((start, end),) = field.find_all(TEXT)
    assert TEXT[start:end] == found
    assert field.scan(TEXT, start) == end
    assert len(TEXT.encode("utf-8")) > len(TEXT)


def test_a_literal_span_slices_the_str_it_came_from() -> None:
    found = LiteralSet(["end", "10.1.2.3"]).find_all(TEXT)
    assert [(TEXT[start:end], index) for start, end, index in found] == [
        ("10.1.2.3", 1),
        ("end", 0),
    ]


def test_a_span_stays_a_str_index_after_a_lone_surrogate() -> None:
    text = "\ud800" + TEXT
    ((start, end),) = Field("IPV4").find_all(text)
    assert text[start:end] == "10.1.2.3"
