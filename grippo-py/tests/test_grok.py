#  Project:   grippo
#  File:      grippo-py/tests/test_grok.py
#  Purpose:   Grok parsers, the library and expand answer as the Rust API does
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`grippo.grok` over the real corpus, and each option and error by a table.

`tests/fixtures/py_parity_grok.json` holds the Rust side, written by
`crates/grippo/tests/py_parity_grok.rs`, which fails when the file goes stale.
It lists the parsers too, so each is built here from the same spec.
"""

import hashlib
import json
import pickle
import struct
import threading
from typing import Any

import grippo
import pytest
from _corpus import FIXTURES, CorpusFile, committed_files
from grippo import StrMatcher, _grippo
from grippo.grok import (
    MAX_CAPTURES,
    Capture,
    Expanded,
    Grok,
    GrokBuildError,
    GrokError,
    GrokParseError,
    Library,
    chrono_date_pattern,
    date_pattern,
    expand,
)

GOLDEN = json.loads((FIXTURES / "py_parity_grok.json").read_text(encoding="utf-8"))
SPECS = {spec["name"]: spec for spec in GOLDEN["specs"]}
REPLACEMENT = "�"


class Feed:
    """Digest input: each part written with its length, as the Rust side does."""

    def __init__(self) -> None:
        self.sha = hashlib.sha256()

    def bytes(self, part: bytes) -> None:
        self.sha.update(struct.pack("<Q", len(part)))
        self.sha.update(part)

    def number(self, n: int) -> None:
        self.sha.update(struct.pack("<Q", n))

    def value(self, value: object) -> None:
        # bool is an int, so it goes first.
        if isinstance(value, bool):
            self.bytes(b"b")
            self.bytes(b"true" if value else b"false")
        elif isinstance(value, int):
            self.bytes(b"i")
            self.bytes(str(value).encode())
        elif isinstance(value, float):
            self.bytes(b"f")
            self.bytes(struct.pack("<d", value))
        else:
            assert isinstance(value, str)
            self.bytes(b"s")
            self.bytes(value.encode())

    def fields(self, fields: dict[str, object]) -> None:
        self.number(len(fields))
        for name, value in fields.items():
            self.bytes(name.encode())
            if isinstance(value, list):
                self.bytes(b"l")
                self.number(len(value))
                for each in value:
                    self.value(each)
            else:
                self.value(value)

    def hexdigest(self) -> str:
        return self.sha.hexdigest()


def build(spec: dict[str, Any]) -> Grok:
    return Grok(
        f"grok:{spec['name']}",
        spec["patterns"],
        dialect=spec["dialect"],
        span=spec["span"],
        drop_empty=spec["drop_empty"],
        lossy_utf8=spec["lossy_utf8"],
    )


def spec_files(spec: dict[str, Any]) -> list[CorpusFile]:
    if spec["file"] is None:
        return list(committed_files(spec["tags"]))
    key = spec["file"]
    return [f for f in committed_files(["mixed"]) if f.key == key]


def digest(parser: Grok, file: CorpusFile, *, raw: bool) -> tuple[int, int, str]:
    records: list[bytes] | list[str] = file.records() if raw else file.texts()
    feed = Feed()
    matched = 0
    for record in records:
        found = parser.parse_indexed(record)
        if found is None:
            feed.number(0)
            continue
        matched += 1
        index, fields = found
        feed.number(index + 1)
        feed.fields(fields)
    return len(records), matched, feed.hexdigest()


@pytest.mark.parametrize("name", SPECS)
def test_a_parser_answers_what_the_rust_api_answers_over_the_corpus(name: str) -> None:
    spec = SPECS[name]
    parser = build(spec)
    files = spec_files(spec)
    expected = GOLDEN["digests"][name]
    assert {f.key for f in files} == set(expected)
    for file in files:
        records, matched, sha = digest(parser, file, raw=spec["raw"])
        row = expected[file.key]
        assert (records, matched, sha) == (
            row["records"],
            row["matched"],
            row["sha256"],
        ), file.key


def test_the_readme_example_reads_as_it_says() -> None:
    parser = Grok("grok:web", "%{IPORHOST:client} %{WORD:verb} %{NUMBER:bytes:int}")
    assert parser.parse("10.0.0.7 GET 512") == {
        "client": "10.0.0.7",
        "verb": "GET",
        "bytes": 512,
    }
    assert parser.parse("nothing here") is None


def test_the_corpus_has_one_line_only_the_lossy_parser_reads() -> None:
    (file,) = spec_files(SPECS["nginx-error-lossy"])
    plain, lossy = build(SPECS["nginx-error"]), build(SPECS["nginx-error-lossy"])
    lines = file.records()
    [bad] = [line for line in lines if not _is_utf8(line)]
    assert b"\xfc" in bad
    assert plain.parse(bad) is None
    fields = lossy.parse(bad)
    assert fields is not None
    assert fields["level"] == "info"
    assert fields["message"].endswith('"\x16\x03\x01\x02\x00\x01\x00\x01�\x03\x03"')
    # Every other line reads the same, and the option reads one line more.
    others = [line for line in lines if line is not bad]
    assert plain.parse_many(others) == lossy.parse_many(others)
    assert (
        sum(r is not None for r in lossy.parse_many(lines))
        == sum(r is not None for r in plain.parse_many(lines)) + 1
    )


def _is_utf8(line: bytes) -> bool:
    try:
        line.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


WHOLE = "^%{WORD:verb} %{GREEDYDATA:rest}$"
LOSSY_ROWS: list[
    tuple[bytes | str, dict[str, object] | None, dict[str, object] | None]
] = [
    (b"GET /a\xffb", None, {"verb": "GET", "rest": f"/a{REPLACEMENT}b"}),
    (b"GET /a\xff\xfeb", None, {"verb": "GET", "rest": f"/a{REPLACEMENT * 2}b"}),
    (b"GET /\xe2\x82", None, {"verb": "GET", "rest": f"/{REPLACEMENT}"}),
    (b"\xff", None, None),
    (
        b"GET /caf\xc3\xa9",
        {"verb": "GET", "rest": "/café"},
        {"verb": "GET", "rest": "/café"},
    ),
    ("GET /café", {"verb": "GET", "rest": "/café"}, {"verb": "GET", "rest": "/café"}),
    ("", None, None),
]


@pytest.mark.parametrize(("line", "plain", "lossy"), LOSSY_ROWS)
def test_lossy_utf8_reads_each_invalid_sequence_as_one_replacement(
    line: bytes | str,
    plain: dict[str, object] | None,
    lossy: dict[str, object] | None,
) -> None:
    assert Grok("grok:p", WHOLE, span="whole").parse(line) == plain
    assert Grok("grok:l", WHOLE, span="whole", lossy_utf8=True).parse(line) == lossy


def test_lossy_utf8_is_off_unless_asked() -> None:
    parser = Grok("grok:p", "%{WORD:verb} %{GREEDYDATA:rest}")
    assert parser.parse(b"GET /a\xffb") == {"verb": "GET", "rest": "/a"}
    lossy = Grok("grok:l", "%{WORD:verb} %{GREEDYDATA:rest}", lossy_utf8=True)
    assert lossy.parse(b"GET /a\xffb") == {"verb": "GET", "rest": f"/a{REPLACEMENT}b"}


TYPED = "%{INT:n:int} %{NUMBER:f:float} %{WORD:b:boolean} %{WORD:t}"
TYPED_ROWS: list[tuple[str, dict[str, object] | None]] = [
    ("7 2.5 true x", {"n": 7, "f": 2.5, "b": True, "t": "x"}),
    ("-0007 3 false y", {"n": -7, "f": 3.0, "b": False, "t": "y"}),
    # A boolean that isn't `true` or `false` stays text.
    ("7 2.5 yes x", {"n": 7, "f": 2.5, "b": "yes", "t": "x"}),
    # A whole number past 64 bits is exact in a Python int.
    (f"{2**70} 1 true x", {"n": 2**70, "f": 1.0, "b": True, "t": "x"}),
    (f"-{2**64} 1 true x", {"n": -(2**64), "f": 1.0, "b": True, "t": "x"}),
    ("7 2.5 true", None),
    ("x 2.5 true x", None),
    ("", None),
]


@pytest.mark.parametrize(("line", "expected"), TYPED_ROWS)
def test_a_typed_capture_is_the_python_type_its_suffix_names(
    line: str, expected: dict[str, object] | None
) -> None:
    parser = Grok("grok:typed", TYPED)
    got = parser.parse(line)
    assert got == expected
    if got is not None:
        assert {k: type(v) for k, v in got.items()} == {
            k: type(v)
            for k, v in expected.items()  # type: ignore[union-attr]
        }
    assert parser.parse(line.encode()) == expected


@pytest.mark.parametrize("text", ["1_2", " 12 ", "\u0661\u0662", "1_" + "0" * 30, "+"])
def test_an_int_is_a_sign_and_digits_as_grok_reads_one(text: str) -> None:
    # `int` itself takes all but the last.
    assert Grok("grok:n", "^%{DATA:n:int}$").parse(text) == {"n": text}


def test_a_float_that_isnt_a_number_stays_text() -> None:
    parser = Grok("grok:f", "%{DATA:f:float}$")
    assert parser.parse("abc") == {"f": "abc"}
    assert parser.parse("1e999") == {"f": "1e999"}


def test_a_name_captured_twice_is_a_list_and_a_nested_name_is_dotted() -> None:
    parser = Grok("grok:twice", "%{WORD:w} %{WORD:w} %{WORD:w} %{WORD:[a][b]}")
    for _ in range(10):
        assert parser.parse("x y z q") == {"w": ["x", "y", "z"], "a.b": "q"}


def test_parse_indexed_names_the_pattern_and_parse_many_keeps_order() -> None:
    parser = Grok("grok:list", ["^%{INT:n}$", "^%{WORD:w}$"], span="whole")
    assert parser.parse_indexed("42") == (0, {"n": "42"})
    assert parser.parse_indexed(b"abc") == (1, {"w": "abc"})
    assert parser.parse_indexed("!") is None
    lines = ["42", b"abc", "!", ""]
    assert parser.parse_many(lines) == [{"n": "42"}, {"w": "abc"}, None, None]
    assert parser.parse_many(iter(lines)) == parser.parse_many(lines)
    assert parser.parse_many([]) == []


def test_a_result_is_its_own_dict_whichever_field_list_it_has() -> None:
    # Six field lists, past the four a parser keeps a ready-made dict for.
    parser = Grok(
        "grok:lists",
        "^%{WORD:a}(?: %{INT:b:int})?(?: %{WORD:c})?(?: %{WORD:d})?$",
        span="whole",
    )
    cases = {
        "x": {"a": "x"},
        "x 1": {"a": "x", "b": 1},
        "x y": {"a": "x", "c": "y"},
        "x 1 y": {"a": "x", "b": 1, "c": "y"},
        "x y z": {"a": "x", "c": "y", "d": "z"},
        "x 1 y z": {"a": "x", "b": 1, "c": "y", "d": "z"},
    }
    for _ in range(3):
        for line, expected in cases.items():
            got = parser.parse(line)
            assert got == expected
            assert list(got) == list(expected)
            assert parser.parse(line.encode()) == expected
            got["a"] = "changed"
            got["extra"] = None
    lines = list(cases) * 2
    assert parser.parse_many(lines) == [cases[line] for line in lines]
    first, second = parser.parse_many(["x 1", "x 1"])
    assert first is not second
    first["b"] = 2
    assert second == {"a": "x", "b": 1}


def test_a_layout_is_by_name_so_each_line_keeps_its_own_types() -> None:
    parser = Grok("grok:same", ["^%{INT:n:int}$", "^%{WORD:n}$"], span="whole")
    for _ in range(3):
        assert parser.parse("42") == {"n": 42}
        assert parser.parse("abc") == {"n": "abc"}
        assert type(parser.parse("7")["n"]) is int  # type: ignore[index]
    dropped = Grok("grok:drop", "^%{WORD:a} %{DATA:b}$", span="whole", drop_empty=True)
    for _ in range(3):
        assert dropped.parse("x y") == {"a": "x", "b": "y"}
        assert dropped.parse("x ") == {"a": "x"}


def test_a_run_of_records_that_repeat_a_name_leaves_the_clean_list_kept() -> None:
    """A dict made from a kept layout holds that layout's key objects, so two share them."""
    parser = Grok(
        "grok:repeat",
        "^%{WORD:first} %{WORD:second}(?: %{WORD:first})?$",
        span="whole",
    )
    for _ in range(40):
        assert parser.parse("one two three") == {
            "first": ["one", "three"],
            "second": "two",
        }
    clean = [parser.parse(f"w{i} x{i}") for i in range(3)]
    assert clean == [{"first": f"w{i}", "second": f"x{i}"} for i in range(3)]
    assert all(a is b for a, b in zip(clean[1], clean[2], strict=True))


@pytest.mark.parametrize("line", [None, 1, 1.5, [], ["a"], bytearray(b"a"), {"a": 1}])
def test_a_line_that_isnt_bytes_or_str_is_a_type_error(line: object) -> None:
    parser = Grok("grok:w", "%{WORD:w}")
    for call in (parser.parse, parser.parse_indexed):
        with pytest.raises(TypeError, match="bytes or str"):
            call(line)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        parser.parse_many([line])  # type: ignore[list-item]


@pytest.mark.parametrize("lines", ["abc", b"abc", 5, None])
def test_lines_that_arent_an_iterable_of_lines_are_a_type_error(lines: object) -> None:
    with pytest.raises(TypeError):
        Grok("grok:w", "%{WORD:w}").parse_many(lines)  # type: ignore[arg-type]


def test_a_lone_surrogate_in_a_str_reads_as_the_replacement_character() -> None:
    parser = Grok("grok:s", "^%{GREEDYDATA:rest}$", span="whole")
    assert parser.parse("a\ud800b") == {"rest": f"a{REPLACEMENT}b"}


def test_the_options_change_what_a_parser_reads() -> None:
    # span: any part of the line, or all of it.
    assert Grok("g", "%{WORD:w}").parse("-- ab --") == {"w": "ab"}
    assert Grok("g", "%{WORD:w}", span="whole").parse("-- ab --") is None
    # drop_empty writes no field for an empty capture.
    assert Grok("g", "a%{DATA:d}b").parse("ab") == {"d": ""}
    assert Grok("g", "a%{DATA:d}b", drop_empty=True).parse("ab") == {}
    # aliases add definitions for these patterns alone, library replaces the stock ones.
    assert Grok("g", "%{MINE:m}", aliases={"MINE": "[xy]+"}).parse("xyz") == {"m": "xy"}
    mine = Library.empty()
    mine.add("MINE", "q+")
    assert Grok("g", "%{MINE:m}", library=mine).parse("aqq") == {"m": "qq"}
    with pytest.raises(GrokBuildError):
        Grok("g", "%{WORD:w}", library=mine)
    # unknown: what a name nothing defines expands to.
    assert Grok("g", "%{NOPE:n}!", unknown=".+?").parse("abc!") == {"n": "abc"}
    with pytest.raises(GrokBuildError):
        Grok("g", "%{NOPE:n}!")
    # the Oniguruma classes: ASCII by default, Unicode with ascii_classes=False.
    pattern = r"^(?<w>\w+)$"
    onig = Grok("g", pattern, dialect="oniguruma", span="whole")
    assert onig.parse("café") is None
    unicode = Grok("g", pattern, dialect="oniguruma", ascii_classes=False)
    assert unicode.parse("café") is not None


def test_backtracking_patterns_opt_in_by_place() -> None:
    pattern = "%{WORD:w}(?=!)"
    with pytest.raises(GrokBuildError):
        Grok("g", pattern)
    parser = Grok("g", ["^%{INT:n}$", pattern], backtracking=[1])
    assert parser.tier == "Backtracking"
    assert parser.parse("abc!") == {"w": "abc"}
    assert parser.parse("abc") is None
    with pytest.raises(ValueError, match="backtracking names pattern 2"):
        Grok("g", ["a", "b"], backtracking=[2])


def test_strict_refuses_a_pattern_the_native_steps_cant_run() -> None:
    assert Grok("g", "%{WORD:a} %{INT:b}", strict=True).tier == "Field"
    loose = Grok("g", "(?:%{INT:n},)+")
    assert loose.tier == "Regex"
    assert loose.blocked == ["a repeated group with a capture"]
    with pytest.raises(GrokBuildError, match="runs on the regex"):
        Grok("g", "(?:%{INT:n},)+", strict=True)


def test_tier_blocked_and_explain_say_where_a_pattern_runs() -> None:
    parser = Grok("grok:plan", ["%{WORD:a} %{INT:b}"])
    assert parser.name == "grok:plan"
    assert parser.tier == "Field"
    assert parser.blocked == [None]
    assert "%{" not in parser.explain()
    assert parser.explain().startswith("0: ")
    assert repr(parser) == "Grok('grok:plan')"


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"dialect": "klingon"}, ValueError),
        ({"span": "middle"}, ValueError),
        ({"patterns": []}, GrokBuildError),
        ({"patterns": "%{NOPE}"}, GrokBuildError),
        ({"patterns": "%{WORD"}, GrokBuildError),
        ({"patterns": 5}, TypeError),
        ({"patterns": [5]}, TypeError),
        ({"dialect": "java"}, GrokBuildError),
        ({"dialect": "python"}, GrokBuildError),
        ({"aliases": 5}, TypeError),
        ({"aliases": {"A": 1}}, TypeError),
    ],
)
def test_a_parser_that_cant_be_built_raises(
    kwargs: dict[str, Any], error: type[Exception]
) -> None:
    args = {"patterns": "%{WORD:w}", "name": "g"} | kwargs
    with pytest.raises(error):
        Grok(args.pop("name"), args.pop("patterns"), **args)


def test_a_version_is_read_without_its_v() -> None:
    parser = Grok("g", "^%{WORD:app}/v?%{SEMVER:version} %{GREEDYDATA:rest}$")
    found = parser.parse("agent/v8.15.0 started")
    assert found == {"app": "agent", "version": "8.15.0", "rest": "started"}
    assert parser.parse("agent/10.0.0.1 started") is None


def test_a_pattern_that_doesnt_expand_has_a_grok_error_as_its_cause() -> None:
    with pytest.raises(GrokBuildError, match="pattern 0") as caught:
        Grok("g", "%{NOPE:x}")
    assert isinstance(caught.value.__cause__, GrokError)
    assert "NOPE" in str(caught.value.__cause__)


def test_from_config_reads_a_dict_as_grippos_config_does() -> None:
    config = {
        "patterns": ["^%{INT:n} %{MINE:m}$"],
        "library": {"MINE": "[a-z]+"},
        "span": "whole",
        "drop_empty": True,
    }
    parser = Grok.from_config("grok:cfg", config)
    assert parser.name == "grok:cfg"
    assert parser.parse("5 abc") == {"n": "5", "m": "abc"}
    assert parser.parse("5 ABC") is None
    for bad in ({"patterns": ["x"], "nope": 1}, {"patterns": "x"}, {"span": "mid"}):
        with pytest.raises(ValueError, match="grok config"):
            Grok.from_config("g", bad)
    with pytest.raises(GrokBuildError):
        Grok.from_config("g", {})
    with pytest.raises(TypeError):
        Grok.from_config("g", [])  # type: ignore[arg-type]


def test_the_library_holds_the_stock_definitions_and_what_is_added() -> None:
    stock, empty = Library(), Library.empty()
    assert stock.get("WORD") is not None
    assert "WORD" in stock.names()
    assert stock.names() == sorted(stock.names())
    assert empty.names() == []
    assert empty.get("WORD") is None
    empty.add("A", "a+")
    empty.add_file("# a comment\n\nB b+\nC   c+\n")
    empty.add_json('{"D": "d+", "A": "aa+"}')
    assert [empty.get(n) for n in "ABCD"] == ["aa+", "b+", "c+", "d+"]
    assert empty.names() == ["A", "B", "C", "D"]
    stock.add("WORD", "w+")
    assert stock.get("WORD") == "w+"
    assert Library().get("WORD") != "w+"
    assert repr(empty) == "Library(4 definitions)"
    for bad in ("[]", '{"A": 1}', "nope", ""):
        with pytest.raises(GrokError):
            empty.add_json(bad)
    assert empty.names() == ["A", "B", "C", "D"]


def test_expand_writes_a_pattern_as_a_regex_and_its_captures() -> None:
    expanded = expand(
        "%{WORD:verb} %{WORD:w:lowercase} %{WORD:x:nullif(-)} %{INT:n:int}"
    )
    assert isinstance(expanded, Expanded)
    assert expanded.captures == [
        Capture("verb", "text", None),
        Capture("w", "text", "lowercase"),
        Capture("x", "text", "nullif(-)"),
        Capture("n", "int", None),
    ]
    assert expanded.regex.count("(?P<g") == 4 or "g0" in expanded.regex
    plain = expand("%{WORD:verb}!")
    assert StrMatcher(plain.regex).is_match("GET!")
    assert not StrMatcher(plain.regex).is_match("GET")
    assert expand("%{MINE:m}", library=_library("MINE", "q+")).captures == [
        Capture("m", "text", None)
    ]
    assert expand("%{WORD:a}", dialect="pcre").captures == [Capture("a", "text", None)]


def _library(name: str, definition: str) -> Library:
    library = Library.empty()
    library.add(name, definition)
    return library


@pytest.mark.parametrize(
    ("pattern", "kwargs", "error"),
    [
        ("%{NOPE:x}", {}, GrokError),
        ("%{WORD:x", {}, GrokError),
        ("%{WORD:x:wrong}", {}, GrokError),
        ("%{WORD:a}", {"dialect": "java"}, GrokError),
        ("%{WORD:a}", {"dialect": "elvish"}, ValueError),
    ],
)
def test_expand_raises_for_a_pattern_it_cant_read(
    pattern: str, kwargs: dict[str, Any], error: type[Exception]
) -> None:
    with pytest.raises(error):
        expand(pattern, **kwargs)


def test_a_definition_that_reaches_itself_is_a_grok_error() -> None:
    loop = Library.empty()
    loop.add("A", "%{B}")
    loop.add("B", "%{A}")
    with pytest.raises(GrokError, match="refers to itself"):
        expand("%{A}", library=loop)


def test_date_pattern_writes_a_layout_as_the_regex_that_matches_it() -> None:
    regex = StrMatcher("^" + date_pattern("%Y-%m-%d %H:%M:%S") + "$")
    assert regex.is_match("2026-12-19 07:30:01")
    assert not regex.is_match("2026-13-19 07:30:01")
    assert not regex.is_match("2026-12-19")
    chrono = StrMatcher("^" + chrono_date_pattern("%Y-%m-%dT%H:%M:%S%.f%:z") + "$")
    assert chrono.is_match("2026-12-19T07:30:01.25+10:00")
    assert not chrono.is_match("2026-12-19 07:30:01")
    for bad in ("%c", "%Z"):
        with pytest.raises(GrokError):
            date_pattern(bad)
    with pytest.raises(GrokError):
        chrono_date_pattern("%Q")


def test_a_date_capture_is_the_text_it_matched() -> None:
    parser = Grok("g", "%{TIMESTAMP_ISO8601:ts:date(%Y-%m-%d %H:%M:%S)}")
    assert parser.parse("at 2026-12-19 07:30:01 ok") == {"ts": "2026-12-19 07:30:01"}


def test_the_capture_limit_is_the_rust_one() -> None:
    assert MAX_CAPTURES == _grippo.GROK_MAX_CAPTURES == 64
    pattern = " ".join(f"%{{WORD:f{i}}}" for i in range(MAX_CAPTURES))
    assert (
        Grok("g", pattern).parse(" ".join("w" * 3 for _ in range(MAX_CAPTURES)))
        is not None
    )


def test_a_search_past_its_budget_raises_a_grok_parse_error() -> None:
    parser = Grok("g", r"^(?:a|aa)+(?=b)$", backtracking=[0], span="whole")
    assert parser.tier == "Backtracking"
    with pytest.raises(GrokParseError, match="the backtracking budget") as caught:
        parser.parse("a" * 30 + "c")
    assert isinstance(caught.value, grippo.GrippoError)
    with pytest.raises(GrokParseError):
        parser.parse_many(["a" * 30 + "c"])
    assert parser.parse("aab") is None


def test_a_long_line_releases_the_gil_and_a_short_one_does_not() -> None:
    parser = Grok("g", "%{WORD:w}")
    before = grippo._detached_calls()
    assert parser.parse("short line") == {"w": "short"}
    assert grippo._detached_calls() == before
    assert parser.parse("x" * 8192) == {"w": "x" * 8192}
    assert grippo._detached_calls() == before + 1


def test_one_parser_reads_on_many_threads() -> None:
    parser = Grok("g", "^%{IPV4:ip} %{INT:n:int}$", span="whole")
    lines = [f"10.0.0.{i % 250} {i}" for i in range(500)]
    expected = [{"ip": f"10.0.0.{i % 250}", "n": i} for i in range(500)]
    results: list[list[dict[str, object] | None]] = []

    def work() -> None:
        results.append(parser.parse_many(lines))

    threads = [threading.Thread(target=work) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(results) == 8
    assert all(r == expected for r in results)


def test_the_exceptions_are_grippo_errors_and_survive_pickle() -> None:
    for error in (GrokError, GrokBuildError):
        assert issubclass(error, grippo.GrippoError)
        assert issubclass(error, ValueError)
        assert error.__module__ == "grippo.grok"
        copy = pickle.loads(pickle.dumps(error("why")))  # noqa: S301
        assert type(copy) is error
        assert str(copy) == "why"
    assert Capture.__module__ == Expanded.__module__ == "grippo.grok"
    assert issubclass(GrokParseError, grippo.GrippoError)
    assert not issubclass(GrokParseError, ValueError)
    assert grippo.grok.GrokError is GrokError


@pytest.mark.parametrize("name", SPECS)
def test_a_parsers_signature_passes_every_line_it_parses(name: str) -> None:
    spec = SPECS[name]
    parser = build(spec)
    signature = parser.signature()
    assert isinstance(signature, grippo.Signature)
    checked = 0
    for file in spec_files(spec):
        records: list[bytes] | list[str] = (
            file.records() if spec["raw"] else file.texts()
        )
        for record in records[:2000]:
            if parser.parse(record) is not None:
                assert signature.may_match(record), (file.key, record[:80])
                checked += 1
    assert checked > 0


@pytest.mark.parametrize("name", SPECS)
def test_a_parser_prices_itself_as_the_cost_table_does(name: str) -> None:
    cost = build(SPECS[name]).cost()
    if cost is None:
        return
    assert isinstance(cost, grippo.cost.Cost)
    assert cost.label() > 0
    assert cost.hit.ns(100) > 0
    assert cost.band() >= 0


def test_a_list_of_patterns_and_a_backtracking_one_have_no_single_price() -> None:
    # The cost table holds x86_64 rows only, so no grok has a price elsewhere.
    priced = any(grippo.cost.of(name) is not None for name in grippo.cost.primitives())
    assert (Grok("g", "%{IP:ip} %{WORD:w}").cost() is not None) == priced
    assert Grok("g", ["%{IP:ip}", "%{WORD:w}"]).cost() is None
    assert Grok("g", ["^%{INT:n}$", "%{WORD:w}(?=!)"], backtracking=[1]).cost() is None


def test_a_pattern_with_a_literal_needs_it_and_one_without_needs_none() -> None:
    assert not Grok("g", "fw: %{IP:ip}").signature().literal_free
    assert Grok("g", "fw: %{IP:ip}").signature().may_match("fw: 10.0.0.1")
    assert not Grok("g", "fw: %{IP:ip}").signature().may_match("no match 10.0.0.1")
    assert Grok("g", "%{GREEDYDATA:all}").signature().literal_free
