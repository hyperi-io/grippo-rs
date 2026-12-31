#  Project:   grippo
#  File:      grippo-py/tests/test_text.py
#  Purpose:   The text modules answer what the Rust API answers, and what real data says
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`grippo.convert`, `domain`, `html`, `uri`, `windows`, `ua` and `ip`.

The tables are the Rust tests' own. The Public Suffix List's and the URL
standard's test files, uap-core's rules and the Sysmon command lines of the
corpus give the answers where the data holds them, and Python's own `int`,
`float`, `urllib.parse` and `ipaddress` answer where they read the same.
"""

import ipaddress
import json
import math
import re
import string
import threading
import urllib.parse
from configparser import ConfigParser
from typing import Any

import pytest
from _corpus import CORPUS, committed_files
from grippo import (
    _detached_calls,
    convert,
    domain,
    html,
    ip,
    ua,
    uri,
    windows,
)
from grippo.text import (
    collapse_whitespace,
    escape_line_breaks,
    expand_vars,
    name_words,
    to_camel_case,
    to_kebab_case,
    to_pascal_case,
    to_snake_case,
)
from grippo.uri import java, percent, whatwg
from grippo.windows import powershell
from hypothesis import given, settings
from hypothesis import strategies as st

# ---------------------------------------------------------------- convert

INT_ROWS = [
    ("hex_or_decimal", " 0x1F ", 31),
    ("hex_or_decimal", "010", 10),
    ("hex_or_decimal", "-5", -5),
    ("hex_or_decimal", "+7", 7),
    ("hex_or_decimal", "9223372036854775807", 2**63 - 1),
    ("hex_or_decimal", "-9223372036854775808", -(2**63)),
    ("hex_or_decimal", "0x-1", "not_integer"),
    ("hex_or_decimal", "", "not_integer"),
    ("hex_or_decimal", "1.5", "not_integer"),
    ("hex_or_decimal", "9223372036854775808", "out_of_range"),
    ("hex_or_decimal", "9" * 30, "out_of_range"),
    ("auto_radix", "010", 8),
    ("auto_radix", "0x-1F", -31),
    ("auto_radix", "-0x1F", "not_integer"),
    ("auto_radix", "0b101", 5),
    ("auto_radix", "0o17", 15),
    ("auto_radix", "12", 12),
    ("auto_radix", " 12", "not_integer"),
    ("decimal", "-12", -12),
    ("decimal", "0x10", "not_integer"),
    ("java", "-0x1F", -31),
    ("java", "0x1F", 31),
    ("java", "010", 10),
    ("java", "0X1F", "not_integer"),
    ("java", "+0x1F", "not_integer"),
    ("java", " 443 ", "not_integer"),
    ("java", "1.9", "not_integer"),
    ("java", "0x8000000000000000", "out_of_range"),
    ("java_decode", "-0x1F", -31),
    ("java_decode", "+0X1F", 31),
    ("java_decode", "#ff", 255),
    ("java_decode", "-#10", -16),
    ("java_decode", "010", 8),
    ("java_decode", "-9223372036854775808", -(2**63)),
    ("java_decode", "-0x8000000000000000", -(2**63)),
    ("java_decode", "0x-1F", "not_integer"),
    ("java_decode", " 10", "not_integer"),
    ("java_decode", "", "not_integer"),
    ("java_decode", "0x8000000000000000", "out_of_range"),
]


@pytest.mark.parametrize(("syntax", "text", "want"), INT_ROWS)
def test_parse_int(syntax: str, text: str, want: int | str) -> None:
    if isinstance(want, int):
        assert convert.parse_int(text, syntax=syntax) == want
        return
    with pytest.raises(convert.ConvertError) as caught:
        convert.parse_int(text, syntax=syntax)
    assert caught.value.kind == want
    assert isinstance(caught.value, ValueError)


FLOAT_ROWS: list[tuple[str, str, int, float | str]] = [
    ("rust", "1e3", 64, 1000.0),
    ("rust", " .5 ", 64, 0.5),
    ("rust", "inf", 64, math.inf),
    ("rust", "0.1", 32, 0.1),
    ("rust", "16777217", 32, 16777216.0),
    ("rust", "abc", 64, "not_float"),
    ("rust", "", 64, "not_float"),
    ("rust", "1.5f", 64, "not_float"),
    ("java", "1.5f", 64, 1.5),
    ("java", "2D", 64, 2.0),
    ("java", "-Infinity", 64, -math.inf),
    ("java", "inf", 64, "not_float"),
    ("java", "nan", 64, "not_float"),
]


@pytest.mark.parametrize(("syntax", "text", "width", "want"), FLOAT_ROWS)
def test_parse_float(syntax: str, text: str, width: int, want: float | str) -> None:
    if isinstance(want, str):
        with pytest.raises(convert.ConvertError) as caught:
            convert.parse_float(text, width=width, syntax=syntax)
        assert caught.value.kind == want
        return
    assert convert.parse_float(text, width=width, syntax=syntax) == want
    assert math.isnan(convert.parse_float("NaN"))
    assert math.isnan(convert.parse_float("NaN", syntax="java"))


JAVA_DOUBLE_ROWS: list[tuple[float, str]] = [
    (0.0, "0.0"),
    (-0.0, "-0.0"),
    (100.0, "100.0"),
    (0.001, "0.001"),
    (0.0001, "1.0E-4"),
    (9_999_999.0, "9999999.0"),
    (10_000_000.0, "1.0E7"),
    (1e23, "1.0E23"),
    (0.1 + 0.2, "0.30000000000000004"),
    (5e-324, "4.9E-324"),
    (1.7976931348623157e308, "1.7976931348623157E308"),
    (math.inf, "Infinity"),
    (-math.inf, "-Infinity"),
    (math.nan, "NaN"),
]


@pytest.mark.parametrize(("value", "want"), JAVA_DOUBLE_ROWS)
def test_java_format_double(value: float, want: str) -> None:
    assert convert.java_format_double(value) == want


@pytest.mark.parametrize(
    ("text", "want"),
    [
        ("  a b\t\n", "a b"),
        ("\x00\x1f a \x1f", "a"),
        ("\u00a0a\u00a0", "\u00a0a\u00a0"),
        ("", ""),
        ("   ", ""),
    ],
)
def test_java_trim(text: str, want: str) -> None:
    assert convert.java_trim(text) == want


BOOL_ROWS = [
    ("rust", " TRUE ", True),
    ("rust", "False", False),
    ("rust", "yes", None),
    ("rust", "1", None),
    ("java", "tRuE", True),
    ("java", " true", None),
]


@pytest.mark.parametrize(("syntax", "text", "want"), BOOL_ROWS)
def test_parse_bool(syntax: str, text: str, want: bool | None) -> None:
    if want is None:
        with pytest.raises(convert.ConvertError, match="true or false"):
            convert.parse_bool(text, syntax=syntax)
    else:
        assert convert.parse_bool(text, syntax=syntax) is want


@pytest.mark.parametrize(("word", "want"), ConfigParser.BOOLEAN_STATES.items())
def test_parse_bool_words_are_configparsers(word: str, want: bool) -> None:
    for text in (word, word.upper(), f" {word.title()}\n"):
        assert convert.parse_bool_words(text) is want


@pytest.mark.parametrize("text", ["", "y", "t", "enabled", "01", "\uff11", "yes no"])
def test_parse_bool_words_refuses_other_text(text: str) -> None:
    with pytest.raises(convert.ConvertError, match="true or false"):
        convert.parse_bool_words(text)


IP_ROWS = [
    ("rust", "  10.0.0.1 ", ("10.0.0.1", "10.0.0.1")),
    ("rust", "::1", ("::1", "::1")),
    ("rust", "2001:0db8:0:0:0:0:0:1", ("2001:0db8:0:0:0:0:0:1", "2001:db8::1")),
    ("rust", "010.0.0.1", None),
    ("rust", "fe80::1%eth0", None),
    ("java", "fe80::1%eth0", ("fe80::1%eth0", "fe80::1")),
    ("java", "1.2.3.4%eth0", None),
    ("java", " 1.2.3.4", None),
]


@pytest.mark.parametrize(("syntax", "text", "want"), IP_ROWS)
def test_parse_ip(syntax: str, text: str, want: tuple[str, str] | None) -> None:
    if want is None:
        with pytest.raises(convert.ConvertError) as caught:
            convert.parse_ip(text, syntax=syntax)
        assert caught.value.kind == "not_ip"
    else:
        found = convert.parse_ip(text, syntax=syntax)
        assert found == want
        assert (found.text, found.addr) == want


VALUE_ROWS: list[tuple[str, Any, Any]] = [
    ("to_int", 5, 5),
    ("to_int", "0x10", 16),
    ("to_int", -(2**63), -(2**63)),
    ("to_int", True, "not_integer"),
    ("to_int", None, "not_integer"),
    ("to_int", 1.0, "not_integer"),
    ("to_int", [1], "not_integer"),
    ("to_int", {"a": 1}, "not_integer"),
    ("to_int", "x", "not_integer"),
    ("to_int", 2**63, "out_of_range"),
    ("to_int", 2**64, "out_of_range"),
    ("to_float", 2**64, 2.0**64),
    ("to_float", -(10**30), -1e30),
    ("to_float", 10**400, "out_of_range"),
    ("to_bool", 2**64, "not_boolean"),
    ("to_ip", -(2**64), "not_ip"),
    ("to_float", 3, 3.0),
    ("to_float", 1.25, 1.25),
    ("to_float", "inf", math.inf),
    ("to_float", math.inf, math.inf),
    ("to_float", "1e2", 100.0),
    ("to_float", True, "not_float"),
    ("to_float", None, "not_float"),
    ("to_bool", True, True),
    ("to_bool", "False", False),
    ("to_bool", 1, "not_boolean"),
    ("to_bool", None, "not_boolean"),
    ("to_ip", 5, "not_ip"),
    ("to_ip", None, "not_ip"),
]


@pytest.mark.parametrize(("name", "value", "want"), VALUE_ROWS)
def test_value_forms(name: str, value: Any, want: Any) -> None:
    func = getattr(convert, name)
    if isinstance(want, str) and want.startswith(("not_", "out_")):
        with pytest.raises(convert.ConvertError) as caught:
            func(value)
        assert caught.value.kind == want
    else:
        assert func(value) == want
        assert type(func(value)) is type(want)


def test_value_forms_at_single_width_and_other_types() -> None:
    assert convert.to_float(16777217, width=32) == 16777216.0
    assert convert.to_float(0.1, width=32) == 0.1
    assert convert.to_ip(" 1.2.3.4 ") == ("1.2.3.4", "1.2.3.4")
    with pytest.raises(TypeError):
        convert.to_int(b"5")
    with pytest.raises(TypeError):
        convert.to_ip(object())


def test_truncate_and_narrow() -> None:
    assert convert.truncate(-1.9) == -1
    assert convert.truncate(2.0**62) == 2**62
    for bad, kind in (
        (2.0**63, "out_of_range"),
        (-math.inf, "out_of_range"),
        (math.nan, "not_integer"),
    ):
        with pytest.raises(convert.ConvertError) as caught:
            convert.truncate(bad)
        assert caught.value.kind == kind
    assert convert.narrow(0.1, width=32) == 0.1
    assert convert.narrow(16777217.0, width=32) == 16777216.0
    assert convert.narrow(0.1) == 0.1


@pytest.mark.parametrize(
    "call",
    [
        lambda: convert.parse_float("1", width=16),
        lambda: convert.parse_int("1", syntax="octal"),
        lambda: convert.parse_bool("true", syntax="c"),
        lambda: convert.narrow(1.0, width=0),
        lambda: convert.parse_float("1", width=-1),
        lambda: convert.to_float("1", width=2**80),
        lambda: convert.narrow(1.0, width=-(2**80)),
    ],
)
def test_convert_bad_arguments(call: Any) -> None:
    with pytest.raises(ValueError, match="is one of|width is"):
        call()


@given(st.integers(min_value=-(2**63), max_value=2**63 - 1))
def test_decimal_ints_read_as_python_reads_them(n: int) -> None:
    assert convert.parse_int(str(n), syntax="decimal") == n
    assert convert.to_int(n) == n


@given(st.one_of(st.integers(min_value=2**63), st.integers(max_value=-(2**63) - 1)))
def test_ints_past_64_bits_are_out_of_range(n: int) -> None:
    with pytest.raises(convert.ConvertError) as caught:
        convert.parse_int(str(n), syntax="decimal")
    assert caught.value.kind == "out_of_range"


@given(st.floats(allow_nan=False))
def test_floats_read_as_python_reads_them(x: float) -> None:
    assert convert.parse_float(repr(x)) == x


# ----------------------------------------------------------------- domain

DOMAIN_ROWS = [
    ("www.example.com", "fold", ("com", "example.com", "www", "icann")),
    ("a.example.co.uk", "fold", ("co.uk", "example.co.uk", "a", "icann")),
    ("B.ROOT-SERVERS.NET", "fold", ("NET", "ROOT-SERVERS.NET", "B", "icann")),
    ("B.ROOT-SERVERS.NET", "as_given", ("NET", "ROOT-SERVERS.NET", "B", "unlisted")),
    ("WWW.EXAMPLE.CO.UK", "as_given", ("UK", "CO.UK", "WWW.EXAMPLE", "unlisted")),
    ("WWW.EXAMPLE.CO.UK", "fold", ("CO.UK", "EXAMPLE.CO.UK", "WWW", "icann")),
    ("example.com.", "fold", ("com", "example.com", None, "icann")),
    ("com", "fold", ("com", None, None, "icann")),
    ("localhost", "fold", ("localhost", None, None, "unlisted")),
    (
        "a.b.example.blogspot.com",
        "fold",
        ("blogspot.com", "example.blogspot.com", "a.b", "private"),
    ),
    ("", "fold", None),
    (".", "fold", None),
    (".com", "fold", None),
    ("a" * 254, "fold", None),
]


@pytest.mark.parametrize(("name", "case", "want"), DOMAIN_ROWS)
def test_domain_split(name: str, case: str, want: tuple[Any, ...] | None) -> None:
    got = domain.split(name, case=case)
    assert got == want
    if got is not None:
        assert got.known is (got.kind != "unlisted")


SPLIT_WITH_ROWS = [
    ("co.uk", {"name_is_suffix": "suffix_only"}, ("co.uk", None, None, "icann")),
    ("co.uk", {"name_is_suffix": "whole"}, ("co.uk", "co.uk", None, "icann")),
    ("co.uk", {"name_is_suffix": "error"}, None),
    (
        "ntp.ubuntu.com.",
        {"trailing_dot": "keep"},
        ("com.", "ubuntu.com.", "ntp", "icann"),
    ),
    (
        "ntp.ubuntu.com.",
        {"trailing_dot": "strip"},
        ("com", "ubuntu.com", "ntp", "icann"),
    ),
    ("ntp.ubuntu.com.", {"trailing_dot": "error"}, None),
    ("WWW.Example.COM", {}, ("COM", "Example.COM", "WWW", "icann")),
]


@pytest.mark.parametrize(("name", "rules", "want"), SPLIT_WITH_ROWS)
def test_domain_split_with(
    name: str, rules: dict[str, str], want: tuple[Any, ...] | None
) -> None:
    assert domain.split_with(name, **rules) == want


def test_domain_bad_arguments() -> None:
    with pytest.raises(ValueError, match="case is one of"):
        domain.split("a.com", case="lower")
    with pytest.raises(ValueError, match="trailing_dot is one of"):
        domain.split_with("a.com", trailing_dot="drop")


PSL_CALL = re.compile(r"checkPublicSuffix\((null|'[^']*'),\s*(null|'[^']*')\);")


def psl_rows() -> list[tuple[str, str | None]]:
    rows = []
    for source in committed_files(["domain-psl"]):
        for line in source.records():
            found = PSL_CALL.match(line.decode("utf-8").strip())
            if not found or found.group(1) == "null":
                continue
            wanted = found.group(2)
            rows.append(
                (
                    found.group(1).strip("'"),
                    None if wanted == "null" else wanted.strip("'"),
                )
            )
    return rows


def test_registrable_domains_match_the_public_suffix_list_tests() -> None:
    rows = psl_rows()
    assert len(rows) > 60
    wrong = []
    for name, want in rows:
        found = domain.split(name)
        got = found.registrable if found else None
        if (got.lower() if got else None) != want:
            wrong.append((name, want, got))
    # The list the test file was cut from can be newer than the one compiled in.
    assert len(wrong) <= 3, wrong


# ------------------------------------------------------------------- html

HTML_ROWS = [
    ("<p>one</p><p>two</p>", "\none\n\ntwo\n"),
    ("<b>bold</b> and <SPAN class=x>span</SPAN>", "bold and span"),
    ("a<br/>b", "a\nb"),
    ("x<!-- note -->y", "xy"),
    ("x<!-- unclosed >", "x"),
    ("a<![CDATA[<b>&amp;</b>]]>z", "a<b>&</b>z"),
    ("<script>if (a<b) x()</script>after", "\nafter"),
    ("<script>never closed", ""),
    ("1 < 2 > 0", "1 < 2 > 0"),
    ("<a href='x>y'>t</a>", "t"),
    ("<p>caf\u00e9 &eacute;</p>", "\ncaf\u00e9 \u00e9\n"),
    ("<i>&amp;lt;</i>", "&lt;"),
    ("<i>&#65;&#x42;&#X43;</i>", "ABC"),
    ("<i>&#xD800;&#55296;</i>", "\ufffd\ufffd"),
    ("<i>x</i>&#xD86C;&#XdC01;three", "x\U0002b001three"),
    ("<i>&am<b></b>p;</i>", "&"),
    ("plain &amp; text", "plain & text"),
    ("a & b &zz; &amp; c", "a & b &zz; & c"),
    ("", ""),
]


@pytest.mark.parametrize(("text", "want"), HTML_ROWS)
def test_strip_html(text: str, want: str) -> None:
    assert html.strip_html(text) == want


def test_strip_html_gives_back_text_it_does_not_change_and_lets_go_of_the_gil() -> None:
    text = "a < b & c"
    assert html.strip_html(text) is text
    big = "<p>x &amp; y</p>" * 1000
    before = _detached_calls()
    assert html.strip_html(big) == "\nx & y\n" * 1000
    assert _detached_calls() > before


# -------------------------------------------------------------------- text

LINE_BREAK_ROWS = [
    ("", ""),
    ("plain", "plain"),
    ("a\x85b", "a\\u0085b"),
    ("\x80\x9f", "\\u0080\\u009f"),
    ("x\u2028y\u2029z", "x\\u2028y\\u2029z"),
    ("\xa0\u2027\u202a\n\t", "\xa0\u2027\u202a\n\t"),
    ("\ud800\x85", "\ud800\\u0085"),
    (b"a\xc2\x85b", b"a\\u0085b"),
    (b"\xff\xe2\x80\xa8", b"\xff\\u2028"),
    (b"plain", b"plain"),
]


@pytest.mark.parametrize(("line", "want"), LINE_BREAK_ROWS)
def test_escape_line_breaks(line: str | bytes, want: str | bytes) -> None:
    have = escape_line_breaks(line)
    assert have == want
    assert type(have) is type(line)
    assert (have is line) == (line == want)


def test_escape_line_breaks_takes_only_text() -> None:
    with pytest.raises(TypeError, match="str or bytes"):
        escape_line_breaks(5)  # type: ignore[call-overload]


def test_escaped_naughty_strings_read_back_as_json() -> None:
    corpus = (CORPUS / "naughty-strings" / "blns.txt").read_text(encoding="utf-8")
    breaks = re.compile("[\x80-\x9f\u2028\u2029]")
    held = 0
    for line in corpus.split("\n"):
        escaped = escape_line_breaks(json.dumps(line, ensure_ascii=False))
        assert not breaks.search(escaped), line
        assert json.loads(escaped) == line
        held += bool(breaks.search(line))
    assert held == 3


# -------------------------------------------------------------------- uri

SPLIT_ROWS = [
    ("https://u:p@h:8/a?q#f", ("https", "u:p", "h", "8", "/a", "q", "f")),
    ("/a/b", (None, None, None, None, "/a/b", None, None)),
    ("", (None, None, None, None, "", None, None)),
    ("a:b", ("a", None, None, None, "b", None, None)),
    ("1a:b", (None, None, None, None, "1a:b", None, None)),
    ("//h", (None, None, "h", None, "", None, None)),
    ("x://", ("x", None, "", None, "", None, None)),
    ("x://a@b@c:", ("x", "a@b", "c", "", "", None, None)),
    ("x://[::1]:9/", ("x", None, "[::1]", "9", "/", None, None)),
    ("a?b#c?d", (None, None, None, None, "a", "b", "c?d")),
    ("/\u00e9?\u00e9#\u00e9", (None, None, None, None, "/\u00e9", "\u00e9", "\u00e9")),
]


@pytest.mark.parametrize(("text", "want"), SPLIT_ROWS)
def test_uri_split(text: str, want: tuple[Any, ...]) -> None:
    assert uri.split(text) == want


@pytest.mark.parametrize(
    ("path", "want"),
    [
        ("/samples/setup.com", "com"),
        ("/a/b.tar.gz", "gz"),
        ("/config/", None),
        ("/a.b/c", None),
        ("/a.", None),
        ("/.profile", "profile"),
        ("subdomain.domain.tld", None),
        ("", None),
        ("/\u00e9.\u00e9", "\u00e9"),
    ],
)
def test_uri_extension(path: str, want: str | None) -> None:
    assert uri.extension(path) == want


BAD = "bad"
PERCENT_ROWS = [
    # text, form, uri, lenient
    ("a+b", "a b", "a+b", "a+b"),
    ("a%20b", "a b", "a b", "a b"),
    ("%c3%a9", "\u00e9", "\u00e9", "\u00e9"),
    ("100%", BAD, BAD, "100%"),
    ("%zz", BAD, BAD, "%zz"),
    ("%%41", BAD, BAD, "%A"),
    ("%\u00e9" + "1", BAD, BAD, "%\u00e91"),
    ("%FF", "\ufffd", "\ufffd", "\ufffd"),
    ("ab%C3+%A9", "ab\ufffd \ufffd", "ab\ufffd+\ufffd", "ab\ufffd+\ufffd"),
    ("\u00e9%41", "\u00e9A", "\u00e9A", "\u00e9A"),
    ("", "", "", ""),
]


@pytest.mark.parametrize(("text", "form", "uri_", "lenient"), PERCENT_ROWS)
def test_percent_decode_by_mode(text: str, form: str, uri_: str, lenient: str) -> None:
    for mode, want in (("form", form), ("uri", uri_), ("lenient", lenient)):
        if want == BAD:
            with pytest.raises(percent.PercentError) as caught:
                percent.decode(text, mode)
            assert caught.value.kind == "bad_escape"
        else:
            assert percent.decode(text, mode) == want
    assert percent.decode(text) == lenient


def test_percent_errors_carry_where_they_are() -> None:
    with pytest.raises(percent.PercentError) as caught:
        percent.decode("\u00e9\u00e9%zz", "uri")
    assert (caught.value.kind, caught.value.offset) == ("bad_escape", 2)
    assert "at byte" not in str(caught.value)
    with pytest.raises(percent.PercentError) as caught:
        percent.decode("ab%C3+%A9", "form", utf8="error")
    assert (caught.value.kind, caught.value.valid_up_to) == ("utf8", 2)
    assert percent.decode("100%", bad_escape="keep") == "100%"
    assert percent.decode("a+b", plus="space") == "a b"
    with pytest.raises(ValueError, match="mode is one of"):
        percent.decode("a", "strict")


def escapish() -> st.SearchStrategy[str]:
    return st.text(alphabet=st.sampled_from(list("%+ab0129AFzZ\u00e9/ ")), max_size=24)


@settings(max_examples=300, deadline=None)
@given(escapish())
def test_lenient_percent_decode_is_urllib_unquote(text: str) -> None:
    assert percent.decode(text) == urllib.parse.unquote(text, errors="replace")


@settings(max_examples=300, deadline=None)
@given(escapish())
def test_form_percent_decode_is_unquote_plus_where_it_decodes(text: str) -> None:
    try:
        got = percent.decode(text, "form")
    except percent.PercentError:
        return
    assert got == urllib.parse.unquote_plus(text, errors="replace")


JAVA_ROWS = [
    (
        "http://10.24.7.61/samples/setup.com",
        ("uri", "http", None, "10.24.7.61", None, "/samples/setup.com", None, None),
    ),
    (
        "/api/v1/status/fan-log?zone=lab",
        (
            "uri",
            None,
            None,
            None,
            None,
            "/api/v1/status/fan-log",
            "zone=lab",
            None,
        ),
    ),
    (
        "http://u:p@h:80/a%20b?x%20y#f",
        ("uri", "http", "u:p", "h", 80, "/a%20b", "x%20y", "f"),
    ),
    (
        "mailto:someone@example.com#top",
        ("opaque", "mailto", None, None, None, None, None, "top"),
    ),
    ("", None),
    ("203.0.113.24:8080/index.html", None),
    ("hxxp://c2[.]example[.]net/stage/two", None),
]


@pytest.mark.parametrize(("text", "want"), JAVA_ROWS)
def test_java_parts(text: str, want: tuple[Any, ...] | None) -> None:
    got = java.parts(text)
    if want is None:
        assert got is None
    else:
        assert got is not None
        assert got[:8] == want


def test_java_decodes_what_the_getters_decode() -> None:
    got = java.parts("http://u:p@h:80/a%20b?x%20y#f")
    assert got is not None
    assert (got.decoded_path, got.decoded_query) == ("/a b", "x y")
    assert (got.username, got.password) == ("u", "p")
    assert java.parts("http://h/p")._replace(user_info="a").password is None  # type: ignore[union-attr]


def wpt_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for source in committed_files(["uri"]):
        if not source.key.endswith("urltestdata.json"):
            continue
        cases.extend(
            c
            for c in json.loads(source.read())
            if isinstance(c, dict) and c.get("base") in (None, "about:blank")
        )
    return cases


def test_whatwg_reads_the_url_standards_own_test_data() -> None:
    cases = wpt_cases()
    assert len(cases) > 400
    wrong = []
    for case in cases:
        got = whatwg.parse(case["input"])
        if case.get("failure"):
            if got is not None:
                wrong.append((case["input"], "parsed", got.href))
            continue
        if got is None:
            wrong.append((case["input"], "failed", case["href"]))
            continue
        host = got.host or ""
        want = (
            case["href"],
            case["protocol"].removesuffix(":"),
            case["username"],
            case["password"],
            case["hostname"],
            case["port"],
            case["pathname"],
            case["search"].removeprefix("?"),
            case["hash"].removeprefix("#"),
        )
        have = (
            got.href,
            got.scheme,
            got.username,
            got.password,
            host,
            "" if got.port is None else str(got.port),
            got.path,
            got.query or "",
            got.fragment or "",
        )
        if want != have:
            wrong.append((case["input"], want, have))
    # The `url` crate differs from the standard's data on `file:` paths, `xn--` labels
    # and trailing spaces in opaque paths: 29 of 575 cases.
    assert len(wrong) <= len(cases) // 15, wrong[:5]


def test_whatwg_accessors_and_value_semantics() -> None:
    url = whatwg.parse("HTTP://EXAMPLE.com:80/a/../b?x=1&x=2#f")
    assert url is not None
    assert (url.href, str(url)) == ("http://example.com/b?x=1&x=2#f",) * 2
    assert (url.port, url.port_or_known) == (None, 80)
    assert url.query_pairs() == [("x", "1"), ("x", "2")]
    assert url == whatwg.parse("http://example.com/b?x=1&x=2#f")
    assert len({url, whatwg.parse("http://example.com/b?x=1&x=2#f")}) == 1
    assert repr(url) == "WhatwgUri('http://example.com/b?x=1&x=2#f')"
    assert whatwg.parse("/relative") is None
    assert whatwg.parse("") is None


# ---------------------------------------------------------------- windows


def crt_reference(line: str) -> list[str]:
    """The C runtime's rules as one pass over characters."""
    chars = list(line)
    at = 0
    program = []
    in_quotes = False
    while at < len(chars):
        c = chars[at]
        if c == '"':
            in_quotes = not in_quotes
        elif c in " \t" and not in_quotes:
            break
        else:
            program.append(c)
        at += 1
    args = ["".join(program)]
    while True:
        while at < len(chars) and chars[at] in " \t":
            at += 1
        if at >= len(chars):
            return args
        arg: list[str] = []
        in_quotes = False
        while at < len(chars):
            c = chars[at]
            at += 1
            if c in " \t" and not in_quotes:
                break
            if c == "\\":
                slashes = 1
                while at < len(chars) and chars[at] == "\\":
                    slashes += 1
                    at += 1
                if at < len(chars) and chars[at] == '"':
                    at += 1
                    arg.extend("\\" * (slashes // 2))
                    if slashes % 2 == 1:
                        arg.append('"')
                    elif in_quotes and at < len(chars) and chars[at] == '"':
                        at += 1
                        arg.append('"')
                    else:
                        in_quotes = not in_quotes
                else:
                    arg.extend("\\" * slashes)
            elif c == '"':
                if in_quotes and at < len(chars) and chars[at] == '"':
                    at += 1
                    arg.append('"')
                else:
                    in_quotes = not in_quotes
            else:
                arg.append(c)
        args.append("".join(arg))


def values(line: str, **kw: str) -> list[str]:
    return [a.value for a in windows.normalized(line, **kw)]


MICROSOFT_ROWS = [
    ('"a b c" d e', ["a b c", "d", "e"]),
    ('"ab\\"c" "\\\\" d', ['ab"c', "\\", "d"]),
    ('a\\\\\\b d"e f"g h', ["a\\\\\\b", "de fg", "h"]),
    ('a\\\\\\"b c d', ['a\\"b', "c", "d"]),
    ('a\\\\\\\\"b c" d e', ["a\\\\b c", "d", "e"]),
    ('a"b"" c d', ['ab" c d']),
    ('p "a""b c"', ["p", 'a"b c']),
    ('p """"', ["p", '"']),
    ('p "a b  ', ["p", "a b  "]),
]


@pytest.mark.parametrize(("args", "want"), MICROSOFT_ROWS)
def test_microsoft_table(args: str, want: list[str]) -> None:
    got = values(f"prog {args}")
    assert got[0] == "prog"
    assert got[1:] == want


def test_program_name_and_spans() -> None:
    assert values('"C:\\Program Files\\a.exe" x') == ["C:\\Program Files\\a.exe", "x"]
    assert values("C:\\Program Files\\a.exe x") == ["C:\\Program", "Files\\a.exe", "x"]
    assert values(" x") == ["", "x"]
    assert values("") == [""]
    assert windows.argv("   ") == [(0, 0)]
    assert windows.argv(" x") == [(0, 0), (1, 2)]
    line = 'prog  "a b"  c\\"d \t"e f"g "open one'
    spans = windows.argv(line)
    assert [line[a:b] for a, b in spans] == [
        "prog",
        '"a b"',
        'c\\"d',
        '"e f"g',
        '"open one',
    ]


def test_pair_closes_rule() -> None:
    assert values('p "a""b c"', rule="pair_closes") == ["p", 'a"b', "c"]
    assert values('p "a""b c"', rule="crt") == ["p", 'a"b c']
    with pytest.raises(ValueError, match="rule is one of"):
        windows.argv("p", rule="go")


def test_spans_are_str_indices_on_non_ascii_lines() -> None:
    line = 'pr\u00e9 \u00fc\u00f1 "\u00e9 \u00e9" z'
    found = windows.normalized(line)
    assert [line[a:b] for (a, b), _ in found] == [
        "pr\u00e9",
        "\u00fc\u00f1",
        '"\u00e9 \u00e9"',
        "z",
    ]
    assert [v for _, v in found] == ["pr\u00e9", "\u00fc\u00f1", "\u00e9 \u00e9", "z"]


def sysmon_command_lines() -> list[str]:
    lines = []
    for source in committed_files(["xml-lines"]):
        for text in source.texts():
            for tag in ("Name='CommandLine'>", 'Name="CommandLine">'):
                for chunk in text.split(tag)[1:]:
                    body = chunk.split("</Data>")[0]
                    for entity, char in (
                        ("&lt;", "<"),
                        ("&gt;", ">"),
                        ("&quot;", '"'),
                        ("&apos;", "'"),
                        ("&amp;", "&"),
                    ):
                        body = body.replace(entity, char)
                    if body:
                        lines.append(body)
    return lines


def test_real_sysmon_command_lines_read_as_an_independent_reader_reads_them() -> None:
    lines = sysmon_command_lines()
    assert len(lines) >= 100
    for line in lines:
        found = windows.normalized(line)
        assert [v for _, v in found] == crt_reference(line), line
        end = 0
        for (a, b), _ in found:
            assert end <= a <= b <= len(line)
            end = b
        assert [span for span, _ in found] == windows.argv(line)


@given(st.text(alphabet=st.sampled_from(list('ab \t"\\\u00e9')), max_size=30))
def test_windows_matches_the_reference_on_any_line(line: str) -> None:
    assert values(line) == crt_reference(line)


def test_powershell() -> None:
    text = "Connect-Db \u2013Password \u201chunter 2\u201d -Port 5432"
    assert [v for _, v in powershell.normalized(text)] == [
        "Connect-Db",
        "-Password",
        "hunter 2",
        "-Port",
        "5432",
    ]
    assert [text[a:b] for a, b in powershell.args(text)][2] == "\u201chunter 2\u201d"
    assert [v for _, v in powershell.normalized("a`nb 'it''s' \"q`\"x\"")] == [
        "a\nb",
        "it's",
        'q"x',
    ]
    assert powershell.args("") == []


def test_long_command_lines_let_go_of_the_gil() -> None:
    line = "prog " + "arg " * 2000
    before = _detached_calls()
    assert len(windows.argv(line)) == 2001
    assert len(powershell.args(line)) == 2001
    assert _detached_calls() >= before + 2


# --------------------------------------------------------------------- ip

NET_ROWS = [
    ("10.0.0.0/8", "10.1.2.3", True),
    ("10.0.0.0/8", "11.0.0.1", False),
    ("192.168.0.1/24", "192.168.0.200", True),
    ("fe80::/10", "fe80::1", True),
    ("fe80::/10", "fec0::1", False),
    ("10.0.0.0/8", "::ffff:10.0.0.1", False),
    ("0.0.0.0/0", "255.255.255.255", True),
    ("::1/128", "::1", True),
]


@pytest.mark.parametrize(("net", "addr", "want"), NET_ROWS)
def test_network_contains(net: str, addr: str, want: bool) -> None:
    network = ip.IpNetwork.parse(net)
    assert network.contains(addr) is want
    assert (addr in network) is want
    assert network.contains(ipaddress.ip_address(addr)) is want
    assert ip.IpNetwork.parse(net.encode()) == network


def test_network_shape() -> None:
    net = ip.IpNetwork.parse("192.168.0.1/24")
    assert (net.addr, net.prefix_len, str(net)) == ("192.168.0.1", 24, "192.168.0.1/24")
    assert str(net.masked()) == "192.168.0.0/24"
    assert net != net.masked()
    assert net.masked() == ip.IpNetwork("192.168.0.77", 24).masked()
    assert len({net, ip.IpNetwork.parse("192.168.0.1/24")}) == 1
    assert repr(net) == "IpNetwork('192.168.0.1/24')"
    assert net.contains_network(ip.IpNetwork.parse("192.168.0.128/25"))
    assert not ip.IpNetwork.parse("192.168.0.128/25").contains_network(net)


@pytest.mark.parametrize(
    "text",
    [
        "10.0.0.0",
        "10.0.0.0/",
        "10.0.0.0/08",
        "10.0.0.0/33",
        "::/129",
        "fe80::1%en0/64",
        "x/8",
        "10.0.0.0/1000",
    ],
)
def test_network_refuses_what_is_not_cidr(text: str) -> None:
    with pytest.raises(ip.IpNetworkError):
        ip.IpNetwork.parse(text)


@pytest.mark.parametrize("prefix_len", [2**80, -(2**80)])
def test_a_prefix_out_of_range_is_a_value_error(prefix_len: int) -> None:
    with pytest.raises(ValueError, match="0 to 255"):
        ip.IpNetwork("10.0.0.0", prefix_len)


def test_an_int_past_the_digit_limit_is_no_bool_and_no_address() -> None:
    for call, kind in (
        (convert.to_bool, "not_boolean"),
        (convert.to_ip, "not_ip"),
        (convert.to_int, "out_of_range"),
        (convert.to_float, "out_of_range"),
    ):
        for value in (10**400, -(10**5000)):
            with pytest.raises(convert.ConvertError) as caught:
                call(value)
            assert caught.value.kind == kind


def test_network_argument_types() -> None:
    with pytest.raises(TypeError):
        ip.IpNetwork.parse(5)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ip.IpNetwork.parse("10.0.0.0/8").contains(5)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="not an IP address"):
        ip.IpNetwork.parse("10.0.0.0/8").contains("nope")
    with pytest.raises(ip.IpNetworkError):
        ip.IpNetwork("10.0.0.0", 33)
    with pytest.raises(ValueError, match="0 to 255"):
        ip.IpNetwork("10.0.0.0", -1)
    with pytest.raises(ip.IpNetworkError):
        ip.IpNetwork.parse("\ud800/24")


class Shown(ipaddress.IPv4Address):
    """An address that prints as another one."""

    def __str__(self) -> str:
        return "127.0.0.1"


def test_an_address_object_is_its_bytes_and_not_what_it_prints() -> None:
    outside, scoped = Shown("192.0.2.1"), ipaddress.IPv6Address("fe80::1%eth0")
    assert not ip.IpNetwork.parse("127.0.0.0/8").contains(outside)
    assert not ip.IpSet(["loopback"]).contains(outside)
    assert ip.IpNetwork.parse("fe80::/10").contains(scoped)
    assert ip.IpSet(["fe80::/10"]).contains(scoped)
    held = ipaddress.ip_interface("10.1.2.3/8")
    assert ip.IpNetwork.parse("10.1.2.0/24").contains(held)
    assert not ip.IpSet(["10.0.0.0/16"]).contains(held)


def test_an_address_object_is_asked_for_its_packed_bytes_once() -> None:
    asked = []

    class Loopback:
        @property
        def packed(self) -> bytes:
            asked.append(1)
            return bytes(15) + b"\x01"

    assert ip.IpSet(["::1/128"]).contains(Loopback())  # type: ignore[arg-type]
    assert asked == [1]


SET_ROWS = [
    (["private", "8.8.8.0/24"], "mapped", "10.0.0.1", True),
    (["private", "8.8.8.0/24"], "mapped", "8.8.8.8", True),
    (["private", "8.8.8.0/24"], "mapped", "1.1.1.1", False),
    (["private"], "mapped", "::ffff:10.0.0.1", True),
    (["private"], "apart", "::ffff:10.0.0.1", False),
    (["private"], "apart", "fd00::1", True),
    (["loopback"], "mapped", "127.9.9.9", True),
    (["public"], "mapped", "10.0.0.1", False),
    (["public"], "mapped", "9.9.9.9", True),
    (["::/0"], "mapped", "1.2.3.4", True),
    (["::/0"], "apart", "1.2.3.4", False),
    ([], "mapped", "1.2.3.4", False),
]


@pytest.mark.parametrize(("entries", "families", "addr", "want"), SET_ROWS)
def test_ipset(entries: list[str], families: str, addr: str, want: bool) -> None:
    held = ip.IpSet(entries, families=families)
    assert held.contains(addr) is want
    assert (addr in held) is want
    assert held.contains(ipaddress.ip_address(addr)) is want


def test_ipset_bad_entries() -> None:
    with pytest.raises(ip.IpSetError) as caught:
        ip.IpSet(["10.0.0.0/8", "nonsense"])
    assert caught.value.index == 1
    with pytest.raises(ip.IpSetError) as caught:
        ip.IpSet(["::ffff:10.0.0.0/104"])
    assert caught.value.index == 0
    assert ip.IpSet(["::ffff:10.0.0.0/104"], families="apart").contains(
        "::ffff:10.0.0.9"
    )
    with pytest.raises(TypeError, match="not one str"):
        ip.IpSet("10.0.0.0/8")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="families is one of"):
        ip.IpSet([], families="both")


nets = st.one_of(st.ip_addresses(v=4), st.ip_addresses(v=6)).flatmap(
    lambda a: st.integers(0, a.max_prefixlen).map(lambda p: (str(a), p))
)


@settings(max_examples=300, deadline=None)
@given(nets, st.one_of(st.ip_addresses(v=4), st.ip_addresses(v=6)))
def test_containment_is_ipaddress_containment(net: tuple[str, int], addr: Any) -> None:
    text, prefix = net
    reference = ipaddress.ip_network(f"{text}/{prefix}", strict=False)
    network = ip.IpNetwork(text, prefix)
    expected = addr.version == reference.version and addr in reference
    assert network.contains(addr) is expected
    assert ip.IpSet([f"{text}/{prefix}"], families="apart").contains(addr) is expected
    assert network.masked().addr == str(reference.network_address)


# --------------------------------------------------------------------- ua

RULES: dict[str, list[dict[str, Any]]] = {
    "user_agent_parsers": [
        {"regex": r"(Firefox)/(\d+)\.(\d+)"},
        {"regex": r"(Chrome)/(\d+)\.(\d+)\.(\d+)", "family_replacement": "Chrome $1"},
    ],
    "os_parsers": [
        {"regex": r"(Windows NT) (\d+)\.(\d+)", "os_replacement": "Windows"},
        {"regex": r"(Linux)"},
    ],
    "device_parsers": [
        {
            "regex": r"(iPhone)",
            "regex_flag": "i",
            "brand_replacement": "Apple",
            "model_replacement": "$1",
        },
    ],
}


def test_ua_parser_reads_a_rule_table() -> None:
    parser = ua.UaParser(RULES)
    text = "Mozilla/5.0 (Windows NT 10.0; iphone) Firefox/133.0"
    found = parser.parse(text)
    assert found.user_agent == ("Firefox", "133", "0", None, None)
    assert found.os == ("Windows", "10", "0", None, None)
    assert found.device == ("iphone", "Apple", "iphone")
    assert parser.user_agent(text) == found.user_agent
    assert parser.os(text) == found.os
    assert parser.device(text) == found.device
    assert parser.parse("curl/8") == (None, None, None)
    assert parser.user_agent("Chrome/1.2.3 Linux").family == "Chrome Chrome"  # type: ignore[union-attr]
    assert ua.UaParser(json.dumps(RULES)).parse(text) == found
    assert ua.UaParser(json.dumps(RULES).encode()).parse(text) == found
    assert sum(parser.tier_counts("user_agent").values()) == 2
    with pytest.raises(ValueError, match="domain is one of"):
        parser.tier_counts("browser")


def test_tier_counts_are_one_shape_wherever_they_are_returned() -> None:
    from grippo import StrMatcherSet, Tier

    tiers = [t.value for t in Tier]
    parser = ua.UaParser(RULES)
    counts = [parser.tier_counts(d) for d in ("user_agent", "os", "device")]
    counts.append(StrMatcherSet(["password", r"\d+-\d+", "^start"]).tier_counts())
    for found in counts:
        assert type(found) is dict
        assert list(found) == tiers
        assert all(type(n) is int for n in found.values())


def test_ua_bad_tables() -> None:
    with pytest.raises(ua.UaError):
        ua.UaParser({"user_agent_parsers": [{"regex": "("}]})
    with pytest.raises(ua.UaError):
        ua.UaParser(
            {"user_agent_parsers": [{"regex": "Fire", "family_replacement": "$1"}]}
        )
    with pytest.raises(ValueError, match="not a rule table"):
        ua.UaParser({"user_agent_parsers": 5})
    with pytest.raises(ValueError, match="not a rule table"):
        ua.UaParser("{")
    for listed in ("[]", " \n[]", b"[[], [], []]"):
        with pytest.raises(ValueError, match="not a rule table"):
            ua.UaParser(listed)
    assert ua.UaParser({}).parse("anything") == (None, None, None)


def uap_rules() -> dict[str, Any]:
    yaml = pytest.importorskip("yaml")
    path = CORPUS / "uap-core" / "regexes.yaml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_uap_core_rules_read_real_user_agents() -> None:
    parser = ua.UaParser(uap_rules())
    strings = [t for source in committed_files(["ua"]) for t in source.texts()]
    assert len(strings) > 1000
    families: dict[str, int] = {}
    for text in strings:
        found = parser.parse(text)
        for part in (found.user_agent, found.os, found.device):
            if part is not None:
                assert isinstance(part.family, str)
        if found.user_agent is not None:
            families[found.user_agent.family] = (
                families.get(found.user_agent.family, 0) + 1
            )
    assert families.get("Firefox", 0) > 20
    assert families.get("Chrome", 0) > 20
    chrome = parser.parse(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    )
    assert chrome.user_agent is not None
    assert chrome.user_agent[:3] == ("Chrome", "120", "0")
    assert chrome.os is not None
    assert chrome.os[:2] == ("Windows", "10")


def test_one_ua_parser_serves_many_threads() -> None:
    parser = ua.UaParser(RULES)
    text = "Mozilla/5.0 (Windows NT 10.0) Firefox/133.0 " + "x" * 5000
    wrong: list[object] = []

    def work() -> None:
        for _ in range(200):
            found = parser.parse(text)
            if found.user_agent is None or found.user_agent.family != "Firefox":
                wrong.append(found)

    threads = [threading.Thread(target=work) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not wrong


# ------------------------------------------------------------------ shared


def test_text_arguments_must_be_str() -> None:
    for call in (
        lambda: domain.split(b"a.com"),  # type: ignore[arg-type]
        lambda: html.strip_html(1),  # type: ignore[arg-type]
        lambda: uri.split(None),  # type: ignore[arg-type]
        lambda: windows.argv(b"p"),  # type: ignore[arg-type]
        lambda: convert.parse_int(5),  # type: ignore[arg-type]
    ):
        with pytest.raises(TypeError):
            call()


def test_lone_surrogates_read_as_replacement_characters() -> None:
    assert windows.argv("a \ud800 b") == [(0, 1), (2, 3), (4, 5)]
    assert uri.split("x:\ud800?q")[4] == "\ufffd"
    assert html.strip_html("<b>\ud800</b>") == "\ufffd"
    # So does a text the call has nothing else to change in.
    assert html.strip_html("\ud800") == "\ufffd"
    assert uri.percent.decode("\ud800", "uri") == "\ufffd"
    assert collapse_whitespace("\ud800") == "\ufffd"


# ----------------------------------------------------------- white space, variables


def real_lines() -> list[str]:
    """Return the lines of the templates, commands, prose and odd strings of the corpus."""
    found: list[str] = []
    for entry in committed_files(
        ["env-templates", "commands", "prose", "naughty", "names"]
    ):
        found.extend(entry.texts())
    assert len(found) > 1_000
    return found


def test_collapse_whitespace_reads_as_split_and_join() -> None:
    # str.split takes these four as well.
    more = re.compile("[\x1c-\x1f]")
    for line in real_lines():
        have = collapse_whitespace(line)
        if not more.search(line):
            assert have == " ".join(line.split()), line
        assert (have is line) == (have == line)
    assert collapse_whitespace(" a\x1cb\u3000 ") == "a\x1cb"
    spaces = [c for c in map(chr, range(0x110000)) if c.isspace()]
    kept = [c for c in spaces if collapse_whitespace(f"a{c}b") != "a b"]
    assert kept == ["\x1c", "\x1d", "\x1e", "\x1f"]


def test_expand_vars_reads_as_string_template() -> None:
    values = {
        name: f"<{name}>" for name in ("BAR", "A", "AWS", "b", "DomainNetBiosName")
    }
    names: list[str] = []
    for line in real_lines():
        have = expand_vars(line, values.get)
        assert have == string.Template(line).safe_substitute(values), line
        assert (have is line) == (have == line)
        expand_vars(line, names.append)
    assert len(names) > 100
    assert {"AWS::Region", "NOTSET-", "BAR"} <= set(names)


def test_names_read_as_the_two_regexes_read_them() -> None:
    """The recipe takes a word at each case turn, as grippo does, and joins with `_`."""
    head, tail = re.compile(r"([A-Z]+)([A-Z][a-z])"), re.compile(r"([a-z0-9])([A-Z])")
    lines = [t for e in committed_files(["audit-json"]) for t in e.texts()]
    names = {n for t in lines for n in re.findall(r'"([A-Za-z]+)"', t)}
    assert len(names) > 200
    for name in names:
        want = tail.sub(r"\1_\2", head.sub(r"\1_\2", name)).lower()
        words = want.split("_")
        assert to_snake_case(name) == want
        assert to_kebab_case(name) == want.replace("_", "-")
        assert to_pascal_case(name) == "".join(w.capitalize() for w in words)
        assert to_camel_case(want) == words[0] + "".join(map(str.capitalize, words[1:]))
        assert [w.lower() for w in name_words(name)] == words
    kept = "user_id2"
    assert to_snake_case(kept) is kept


def test_expand_vars_raises_what_the_function_raises() -> None:
    with pytest.raises(ZeroDivisionError):
        expand_vars("$A $B", lambda name: str(1 // (name != "A")))
    with pytest.raises(TypeError):
        expand_vars("$A", lambda name: 5)  # type: ignore[arg-type, return-value]
