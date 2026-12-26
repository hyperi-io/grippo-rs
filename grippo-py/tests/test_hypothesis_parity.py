#  Project:   grippo
#  File:      grippo-py/tests/test_hypothesis_parity.py
#  Purpose:   Generated inputs against oracles the binding doesn't share code with
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Generated texts and records, the binding against an independent answer.

A literal set is read against a plain loop, a literal pattern against `re`, a
lowered CEL filter against the cel-rust fallback, the same filter on a parsed
record against its JSON, and the scrub entry points against each other.
"""

import datetime
import enum
import itertools
import json
import math
import re
import string
import types
from collections import ChainMap, OrderedDict, defaultdict
from collections.abc import Mapping
from typing import Any

from grippo import (
    Field,
    LiteralSet,
    Program,
    ProgramSet,
    Scrubber,
    StrMatcher,
    ValueProgram,
)
from hypothesis import given, settings
from hypothesis import strategies as st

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
        # A bare field such as `ok` compiles only as a value, so a filter compares it.
        "ok == true",
        "!(ok == true)",
        'msg.contains("b")',
        'level == "error" && status > 100',
        'level == "warn" || ok == true',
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
    # Every filter here lowers, so a refusal is a regression and fails the test.
    lowered = Program.compile(text)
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
    assert chosen.refused() == []
    expected = [
        at for at, text in enumerate(texts) if Program.compile(text).matches(body)
    ]
    assert chosen.matching(body) == expected


class Level(enum.IntEnum):
    LOW = 1


class Word(enum.StrEnum):
    A = "a"


# The values a parsed record holds that JSON rewrites, rounds or has no form for.
ODD_VALUES: list[Any] = [
    None,
    True,
    False,
    0,
    1,
    -1,
    500,
    2**53 + 1,
    2**63 - 1,
    2**63,
    -(2**63),
    -(2**63) - 1,
    2**64 - 1,
    2**64,
    2**70,
    -(2**70),
    10**400,
    Level.LOW,
    0.0,
    -0.0,
    1.0,
    0.1,
    2.0**53,
    2.0**63,
    1e300,
    5e-324,
    math.inf,
    -math.inf,
    math.nan,
    "",
    "a",
    "ab",
    "nan",
    "inf",
    "12",
    "\u00e9\u20ac",
    'q"\\',
    "\ud800",
    "a\udfff",
    "\ufffd",
    "x" * 70,
    Word.A,
    b"a",
    datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC),
    {1, 2},
    object(),
]
KEYS = st.sampled_from(["a", "b", "a.b", "k", "\ufffd", "\ud800"])


def mappings(values: st.SearchStrategy[Any]) -> st.SearchStrategy[Any]:
    """Return each kind of mapping over `values`."""
    plain = st.dictionaries(KEYS, values, max_size=4)
    return st.one_of(
        plain,
        plain,
        plain.map(OrderedDict),
        plain.map(types.MappingProxyType),
        plain.map(lambda d: defaultdict(lambda: "made", d)),
        st.tuples(plain, plain).map(lambda pair: ChainMap(*pair)),
    )


VALUES = st.recursive(
    st.one_of(st.sampled_from(ODD_VALUES), st.integers(), st.floats()),
    lambda held: st.one_of(
        st.lists(held, max_size=3),
        st.lists(held, max_size=3).map(tuple),
        mappings(held),
    ),
    max_leaves=8,
)


def written(value: Any) -> str:
    """Return the JSON a program reads a parsed value as."""
    if isinstance(value, str):
        return json.dumps(re.sub("[\ud800-\udfff]", "\ufffd", str(value)))
    if isinstance(value, float) and not math.isfinite(value):
        return json.dumps(str(float(value)))
    if value is None or isinstance(value, bool | int | float):
        return json.dumps(value)
    if isinstance(value, Mapping):
        members = (f"{written(key)}:{written(value[key])}" for key in value)
        return "{" + ",".join(members) + "}"
    if isinstance(value, list | tuple):
        return "[" + ",".join(map(written, value)) + "]"
    return "{}"


PATHS = [
    "a",
    "b",
    "k",
    "a.b",
    "a.b.k",
    "b.a.b",
    'a["a.b"]',
    'k["\ufffd"]',
    'b["\ufffd"].k',
]
CHECKS = [
    "{} == 1",
    "{} != 1",
    "{} >= 500",
    "{} < 0.5",
    "{} == 9007199254740993",
    "{} == 9223372036854775808u",
    "{} > 1180591620717411303424.0",
    "{} == true",
    "{} == null",
    '{} == "a"',
    '{} != "\ufffd"',
    '{} > "a"',
    '{} in ["a", "nan", "12"]',
    "{} in [1, 2, 500]",
    '{}.startsWith("a")',
    '{}.endsWith("b")',
    '{}.contains("n")',
    '{}.matches("^[a-z]+$")',
    "size({}) == 1",
    "size({}) > 1",
    "int({}) == 12",
]
CHECK = st.one_of(
    st.builds(str.format, st.sampled_from(CHECKS), st.sampled_from(PATHS)),
    # `has()` takes a path of names alone.
    st.sampled_from([f"has({path})" for path in PATHS if "[" not in path]),
)
TEXT = st.recursive(
    CHECK,
    lambda held: st.one_of(
        st.builds("({}) && ({})".format, held, held),
        st.builds("({}) || ({})".format, held, held),
        st.builds("!({})".format, held),
    ),
    max_leaves=5,
)
OPTIONS = st.sampled_from(
    [
        {"dotted_root_keys": dotted, "missing_parent_false": parent}
        for dotted, parent in itertools.product((False, True), repeat=2)
    ]
)


def answer(call: Any, record: Any) -> tuple[type, str]:
    """Return the type and text of what `call` gives or raises, `-0.0` and `1.0` kept apart."""
    try:
        got = call(record)
    except ValueError as error:
        got = error
    return type(got), repr(got)


@given(
    record=mappings(VALUES),
    texts=st.lists(TEXT, min_size=1, max_size=12),
    options=OPTIONS,
)
@settings(max_examples=2_000, deadline=None)
def test_a_parsed_record_answers_as_its_json_does(
    record: Any, texts: list[str], options: dict[str, bool]
) -> None:
    options = {"allow_regex": True, "root_presence": True, **options}
    body = written(record)
    for text in texts:
        program = Program.compile(text, **options)
        assert answer(program.eval, record) == answer(program.eval, body), text
        assert program.matches(record) is program.matches(body), text
    held = ProgramSet.compile(texts, **options)
    assert held.outcomes(record) == held.outcomes(body)
    assert held.matching(record) == held.matching(body)
    assert held.first(record) == held.first(body)


@given(record=mappings(VALUES), path=st.sampled_from(PATHS), options=OPTIONS)
@settings(max_examples=2_000, deadline=None)
def test_a_value_of_a_parsed_record_is_its_jsons(
    record: Any, path: str, options: dict[str, bool]
) -> None:
    body = written(record)
    for text in (path, f"{path} + 1", f'{path} == 1 ? {path} : "n"', f"{path} + a"):
        program = ValueProgram.compile(text, root_presence=True, **options)
        assert answer(program.eval, record) == answer(program.eval, body), text
