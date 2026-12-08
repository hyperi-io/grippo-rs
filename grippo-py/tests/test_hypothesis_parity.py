#  Project:   grippo
#  File:      grippo-py/tests/test_hypothesis_parity.py
#  Purpose:   Generated inputs against oracles the binding doesn't share code with
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Generated texts and records, the binding against an independent answer.

A literal set is read against a plain loop, a literal pattern against `re`, a
lowered CEL filter against the cel-rust fallback, and the scrub entry points
against each other.
"""

import json
import re
import string

from _extras import optional
from grippo import Field, LiteralSet, Program, ProgramSet, Refusal, Scrubber, StrMatcher

hypothesis = optional("hypothesis")
st = optional("hypothesis.strategies")
given = hypothesis.given
settings = hypothesis.settings

# Text with astral and combining characters, where byte and `str` indices differ.
TEXTS = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="\x00"),
    max_size=80,
)
# Text dense in what the field scanners read.
DENSE = st.text(alphabet="0123456789abcdefABCDEF.:- @xzé\U0001f600", max_size=80)
LITERALS = st.lists(
    st.text(alphabet="abé\U0001f600 1", min_size=1, max_size=4),
    min_size=1,
    max_size=6,
)

SETTINGS = settings(max_examples=300, deadline=None)

SCRUBBER = Scrubber()


def alnum(char: str) -> bool:
    return char.isascii() and char.isalnum()


def naive_find_all(
    text: str, literals: list[str], *, boundary: bool
) -> list[tuple[int, int, int]]:
    """Leftmost, longest at a start, none overlapping: a plain loop over `text`."""
    found = []
    at = 0
    while at < len(text):
        fits = []
        for index, literal in enumerate(literals):
            end = at + len(literal)
            if not text.startswith(literal, at):
                continue
            if boundary and (
                (at > 0 and alnum(text[at - 1]))
                or (end < len(text) and alnum(text[end]))
            ):
                continue
            fits.append((-len(literal), index, end))
        if fits:
            _, index, end = min(fits)
            found.append((at, end, index))
            at = end
        else:
            at += 1
    return found


@given(text=TEXTS, literals=LITERALS, boundary=st.booleans())
@SETTINGS
def test_a_literal_set_reads_as_a_plain_loop_does(
    text: str, literals: list[str], boundary: bool
) -> None:
    found = LiteralSet(literals, boundary=boundary).find_all(text)
    assert found == naive_find_all(text, literals, boundary=boundary)


@given(text=TEXTS, literals=LITERALS)
@SETTINGS
def test_a_literal_pattern_matches_where_re_finds_it(
    text: str, literals: list[str]
) -> None:
    pattern = "|".join(re.escape(literal) for literal in literals)
    assert StrMatcher(pattern).is_match(text) is (re.search(pattern, text) is not None)
    assert StrMatcher(f"^(?:{pattern})").is_match(text) is (
        re.match(pattern, text) is not None
    )


@given(text=DENSE, name=st.sampled_from(["IPV4", "MAC", "UUID", "INT", "PORT"]))
@SETTINGS
def test_field_spans_are_str_indices_that_read_back_whole(text: str, name: str) -> None:
    field = Field(name)
    spans = field.find_all(text)
    edge = 0
    for start, end in spans:
        assert edge <= start < end <= len(text)
        assert field.fullmatch(text[start:end])
        assert field.scan(text, start) is not None
        edge = end


@given(text=DENSE, name=st.sampled_from(["IPV4", "MAC", "UUID"]))
@SETTINGS
def test_a_field_finds_what_its_regex_finds_in_re(text: str, name: str) -> None:
    field = Field(name)
    oracle = [
        m.span()
        for m in re.finditer(field.regex, text, re.ASCII)
        if m.end() > m.start()
    ]
    assert field.find_all(text) == oracle


@given(text=TEXTS)
@SETTINGS
def test_the_scrub_entry_points_agree(text: str) -> None:
    out, report = SCRUBBER.scrub_text(text)
    assert SCRUBBER.scrub_text_or_none(text) == (None if out == text else out)
    assert report.changed is (out != text)
    assert (SCRUBBER.scrub_value({"note": text})[0]["note"]) == out


CREDENTIALS = st.sampled_from(["password", "api_key", "token", "secret"])
VALUES = st.text(alphabet=string.ascii_letters + string.digits, min_size=6, max_size=24)


@given(name=CREDENTIALS, value=VALUES, pad=st.text(alphabet="-_. ", max_size=10))
@SETTINGS
def test_a_credential_value_never_survives_a_scrub(
    name: str, value: str, pad: str
) -> None:
    text = f"{pad} {name}={value} {pad}"
    out, report = SCRUBBER.scrub_text(text)
    assert value not in out
    assert report.changed
    assert all(count > 0 for *_, count in report.counts())


RECORD = st.fixed_dictionaries(
    {},
    optional={
        "level": st.sampled_from(["info", "warn", "error"]),
        "status": st.integers(min_value=-1000, max_value=1000),
        "msg": st.text(alphabet="abc é", max_size=8),
        "ok": st.booleans(),
    },
)
FILTERS = st.sampled_from(
    [
        'level == "error"',
        'level != "info"',
        "status == 200",
        "status > 100",
        "status <= 0",
        "ok",
        "!ok",
        "has(level)",
        'level == "error" && status > 100',
        'level == "warn" || ok',
        'level in ["info", "warn"]',
        'msg.startsWith("a")',
        "!(status > 100)",
    ]
)


def outcome(program: Program, record: str) -> str:
    result = program.eval(record)
    return result.error or str(bool(result))


@given(record=RECORD, text=FILTERS)
@SETTINGS
def test_a_lowered_filter_answers_as_cel_does(record: dict, text: str) -> None:
    body = json.dumps(record)
    try:
        lowered = Program.compile(text)
    except Refusal:
        return
    # A comprehension is outside what grippo lowers, so the same filter behind one runs on cel.
    cel = Program.compile(f"[1].exists(t, t == 1) && ({text})", fallback=True)
    assert (lowered.engine, cel.engine) == ("lowered", "cel")
    assert outcome(lowered, body) == outcome(cel, body)
    assert outcome(lowered, body) == outcome(lowered, body.encode())


@given(record=RECORD, texts=st.lists(FILTERS, min_size=1, max_size=6))
@SETTINGS
def test_a_program_set_matches_what_each_program_does(
    record: dict, texts: list[str]
) -> None:
    body = json.dumps(record)
    chosen = ProgramSet.compile(texts)
    left_out = {at for at, _ in chosen.refused()}
    expected = []
    for at, text in enumerate(texts):
        if at in left_out:
            continue
        if Program.compile(text).matches(body):
            expected.append(at)
    assert chosen.matching(body) == expected
