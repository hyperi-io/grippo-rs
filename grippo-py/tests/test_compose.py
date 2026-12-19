#  Project:   grippo
#  File:      grippo-py/tests/test_compose.py
#  Purpose:   Composed parts build the parser the grok pattern they spell builds
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`grippo.compose`: each part and join, and parity with the grok text on syslog."""

import pickle

import grippo
import pytest
from _corpus import committed_files
from grippo.compose import (
    Chars,
    ComposeError,
    Part,
    end,
    field,
    literal,
    one_of,
    run,
    start,
    until,
    until_next,
)
from grippo.grok import Grok


def pri_line() -> Part:
    return (
        literal("<")
        .then(field("NONNEGINT").named("pri"))
        .then(literal(">"))
        .then(until(" ").named("host"))
        .then(field("GREEDYDATA").named("msg"))
    )


def test_parts_build_a_parser_that_reads_a_line() -> None:
    parser = pri_line().build("compose:pri")
    assert isinstance(parser, Grok)
    assert parser.name == "compose:pri"
    assert parser.parse("<34>web01 disk full") == {
        "pri": "34",
        "host": "web01",
        "msg": "disk full",
    }
    assert parser.parse(b"<34>web01 disk full") == parser.parse("<34>web01 disk full")
    assert parser.parse("no priority") is None


def test_a_composed_parser_answers_as_the_grok_text_over_the_syslog_corpus() -> None:
    composed = pri_line().build("compose:pri")
    text = Grok("grok:pri", "<%{NONNEGINT:pri}>%{DATA:host} %{GREEDYDATA:msg}")
    seen = 0
    for file in committed_files(["syslog"]):
        for line in file.texts():
            assert composed.parse(line) == text.parse(line), line
            seen += 1
    assert seen > 100


def test_a_part_is_unchanged_by_the_join_that_uses_it() -> None:
    digits = run(Chars.range("0", "9")).named("n")
    first = digits.then(literal("x")).build("compose:a")
    second = digits.then(literal("y")).build("compose:b")
    assert first.parse("12x") == {"n": "12"}
    assert second.parse("12y") == {"n": "12"}
    assert first.parse("12y") is None


def test_run_takes_a_character_set_and_its_bounds() -> None:
    hex_digits = Chars.range("0", "9").or_(Chars.range("a", "f"))
    row = [
        (run(hex_digits), "ff09 z", "ff09"),
        (run(hex_digits).at_least(3), "ff09 z", "ff09"),
        (run(hex_digits).at_least(5), "ff09 z", None),
        (run(hex_digits).at_most(2), "ff09 z", "ff"),
        (run(hex_digits).at_least(2).at_most(2), "ff09 z", "ff"),
        (run(Chars.of("ab")), "abba!", "abba"),
        (run(Chars.but(" ")), "ab cd", "ab"),
        (run(Chars.of("é")), "é!", "é"),
    ]
    for part, line, expected in row:
        parser = start().then(part.named("v")).build("compose:run")
        got = parser.parse(line)
        assert (got and got["v"]) == expected, (line, expected)


def test_a_hint_types_the_named_field() -> None:
    digits = run(Chars.range("0", "9"))
    row = [
        ("int", "12", 12),
        ("float", "12", 12.0),
        ("text", "12", "12"),
    ]
    for hint, line, expected in row:
        got = start().then(digits.named("n").typed(hint)).build("compose:t").parse(line)
        assert got == {"n": expected}
        assert got is not None
        assert type(got["n"]) is type(expected)
    flag = start().then(one_of(["true", "false"]).named("b").typed("bool"))
    assert flag.build("compose:b").parse("false") == {"b": False}


def test_or_optional_and_one_of_choose_between_parts() -> None:
    parser = (
        start()
        .then(literal("v").then(field("INT").named("ver")).optional())
        .then(one_of(["GET", "POST"]).named("verb"))
        .then(literal("!").or_(literal("?")))
        .then(end())
        .build("compose:choice")
    )
    assert parser.parse("v2POST!") == {"ver": "2", "verb": "POST"}
    assert parser.parse("GET?") == {"verb": "GET"}
    assert parser.parse("GET.") is None
    assert parser.parse("v2PUT!") is None


def test_until_next_stops_where_the_rest_matches() -> None:
    parser = (
        start()
        .then(until_next().named("a"))
        .then(literal("="))
        .then(field("GREEDYDATA").named("b"))
    )
    assert parser.build("compose:next").parse("k=v=w") == {"a": "k", "b": "v=w"}


def test_a_dotted_name_is_a_nested_name() -> None:
    parser = field("WORD").named("http.verb").build("compose:dot")
    assert parser.parse("GET") == {"http.verb": "GET"}


def test_a_long_line_through_a_composed_parser_releases_the_gil() -> None:
    parser = start().then(until("!").named("body")).build("compose:long")
    before = grippo._detached_calls()
    assert parser.parse("x" * 9000 + "!") == {"body": "x" * 9000}
    assert grippo._detached_calls() == before + 1


@pytest.mark.parametrize(
    "part",
    [
        field("NOPE").named("a"),
        field("WORD").named(""),
        field("WORD").named("a:b"),
        field("WORD").named("a}"),
        field("WORD").typed("int"),
        field("WORD").named("a").typed("ip"),
        field("WORD").named("a").typed("timestamp"),
        literal("a").at_least(2),
        literal("a").at_most(2),
        one_of([]),
        until(""),
        run(Chars.of("")),
        run(Chars.of("a")).at_most(0),
        run(Chars.of("a")).at_least(3).at_most(2),
        start().named("a"),
    ],
)
def test_parts_that_dont_make_a_parser_raise_compose_error(part: Part) -> None:
    with pytest.raises(ComposeError):
        part.build("compose:bad")


def test_compose_error_is_a_value_error_and_a_grippo_error() -> None:
    assert issubclass(ComposeError, ValueError)
    assert issubclass(ComposeError, grippo.GrippoError)
    assert ComposeError.__module__ == "grippo.compose"
    copy = pickle.loads(pickle.dumps(ComposeError("why")))  # noqa: S301
    assert (type(copy), str(copy)) == (ComposeError, "why")


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: Chars.range("ab", "c"), ValueError),
        (lambda: Chars.range("a", ""), ValueError),
        (lambda: one_of("abc"), TypeError),
        (lambda: one_of(5), TypeError),  # type: ignore[arg-type]
        (lambda: one_of([1]), TypeError),  # type: ignore[list-item]
        (lambda: literal(5), TypeError),  # type: ignore[arg-type]
        (lambda: run("abc"), TypeError),  # type: ignore[arg-type]
        (lambda: literal("a").typed("integer"), ValueError),
        (lambda: literal("a").then("b"), TypeError),  # type: ignore[arg-type]
        (lambda: run(Chars.of("a")).at_least(-1), OverflowError),
    ],
)
def test_a_wrong_argument_raises_the_error_python_would(
    call: object, error: type[Exception]
) -> None:
    with pytest.raises(error):
        call()  # type: ignore[operator]
