#  Project:   grippo
#  File:      grippo-py/tests/test_fields.py
#  Purpose:   Field scanners and literal sets held to Python's re
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Each field reads as its own regex does, and a literal set as an alternation does."""

import ipaddress
import random
import re
import time
from collections.abc import Callable
from typing import Any

import pytest
from grippo import FIELD_NAMES, Field, LiteralSet, PathSet, read_path

# Fields whose regex Python's re reads with the same meaning.
ORACLE_FIELDS = [
    "IPV4",
    "IPV6",
    "IP",
    "MAC",
    "UUID",
    "HOSTNAME",
    "IPORHOST",
    "EMAILADDRESS",
    "EMAILLOCALPART",
    "TIMESTAMP_ISO8601",
    "BASE16NUM",
    "INT",
    "NUMBER",
    "POSINT",
    "NONNEGINT",
    "WORD",
    "USERNAME",
    "WINPATH",
    "URIPROTO",
    "LOGLEVEL",
    "QUOTEDSTRING",
]

PIECES = [
    "1",
    "12",
    "255",
    "300",
    ".",
    ":",
    "-",
    "a",
    "F",
    "fe80",
    "dead",
    "beef",
    "0x",
    "@",
    "example",
    "com",
    " ",
    "\t",
    "_",
    "+",
    "=",
    "\u00e9",
    "\u0663",
    "\U0001f389",
    "Z",
    "T",
    "2026-11-30",
    "10:00",
    "\\",
    "C:",
    "/",
    "INFO",
    "warn",
    '"',
    "'",
]


def corpus(seed: int, count: int) -> list[str]:
    """Texts drawn from `PIECES`, the same for every run."""
    draw = random.Random(seed)
    return [
        "".join(draw.choice(PIECES) for _ in range(draw.randint(1, 8)))
        for _ in range(count)
    ]


TEXTS = corpus(7, 400) + [
    "",
    "from 10.0.0.1 to 192.168.1.20:443",
    "mac 00:1a:2b:3c:4d:5e via eth0",
    "mail bob@example.com, ann.lee+x@mail.example.org",
    "id 12345678-1234-5678-1234-567812345678 done",
    "fe80::1%eth0 and ::ffff:10.0.0.1",
    "2026-11-30T10:00:00Z 2026-11-30 10:00:01.5+10:00",
]


@pytest.mark.parametrize("name", ORACLE_FIELDS)
def test_a_field_finds_what_its_regex_finds(name: str) -> None:
    field = Field(name)
    regex = re.compile(field.regex)
    for text in TEXTS:
        want = [m.span() for m in regex.finditer(text) if m.end() > m.start()]
        assert field.find_all(text) == want, repr(text)
        assert field.fullmatch(text) is (regex.fullmatch(text) is not None), repr(text)


@pytest.mark.parametrize(
    ("name", "text", "matches"),
    [
        ("MAC", "00:1a:2B:3c:4D:5e", True),
        ("MAC", "00-1a-2b-3c-4d-5e", True),
        ("MAC", "001a.2b3c.4d5e", True),
        ("MAC", "00:1a:2b:3c:4d", False),
        ("MAC", "00:1a:2b:3c:4d:5e:6f", False),
        ("UUID", "12345678-1234-5678-1234-567812345678", True),
        ("UUID", "ABCDEF01-1234-5678-1234-567812345678", True),
        ("UUID", "12345678-1234-5678-1234-56781234567", False),
        ("IPV4", "10.0.0.1", True),
        ("IPV4", "999.1.1.1", False),
        ("IPV4", "1.2.3", False),
        ("IPV4", "1.2.3.4.5", False),
        ("IPV6", "2001:db8::1", True),
        ("IPV6", "::1", True),
        ("IPV6", "::", True),
        ("IPV6", "1:2:3:4:5:6:7:8", True),
        ("IPV6", "fe80::1%eth0", True),
        ("IPV6", "2001:DB8::A", True),
        ("IPV6", "1:2:3:4:5:6:7", False),
        ("IPV6", "1:2:3:4:5:6:7:8:9", False),
        ("IPV6", "1::2::3", False),
        ("IPV6", "12345::1", False),
        ("IPV6", "gggg::1", False),
        ("IPV6", "10.0.0.1", False),
        ("IPV6", "", False),
        ("IP", "2001:db8::1", True),
        ("IP", "10.0.0.1", True),
        ("IP", "1::2::3", False),
        ("IPORHOST", "2001:db8::1", True),
        ("IPORHOST", "db-1.example.com", True),
        ("EMAILADDRESS", "bob@example.com", True),
        ("EMAILADDRESS", "bob.smith+tag@mail.example.co.uk", True),
        ("EMAILADDRESS", "1bob@example.com", True),
        ("EMAILADDRESS", "bob..smith@example.com", False),
        ("EMAILADDRESS", "bob@", False),
        ("HOSTNAME", "db-1.example.com", True),
        ("HOSTNAME", "example.com.", True),
        ("HOSTNAME", "-bad.example.com", False),
        ("TIMESTAMP_ISO8601", "2026-11-30T10:00:00Z", True),
        ("TIMESTAMP_ISO8601", "2026-11-30 10:00", True),
        ("TIMESTAMP_ISO8601", "30/11/2026", False),
        ("INT", "\u0663\u0664", False),
        ("INT", "", False),
    ],
)
def test_a_sample_value_is_classified(name: str, text: str, matches: bool) -> None:
    assert Field(name).fullmatch(text) is matches
    assert (re.fullmatch(Field(name).regex, text) is not None) is matches


@pytest.mark.parametrize(
    ("name", "text", "spans"),
    [
        ("IPV4", "from 10.0.0.1 to 192.168.1.20:443", [(5, 13), (17, 29)]),
        ("IPV4", "\u00e9 10.0.0.1", [(2, 10)]),
        ("IPV4", "\U0001f389 10.0.0.1", [(2, 10)]),
        ("IPV4", "\ud800 10.0.0.1 \udcff", [(2, 10)]),
        ("MAC", "mac 00:1a:2b:3c:4d:5e via eth0", [(4, 21)]),
        ("EMAILADDRESS", "to bob@example.com, ann@example.org.", [(3, 18), (20, 36)]),
        ("UUID", "id 12345678-1234-5678-1234-567812345678.", [(3, 39)]),
        ("INT", "a \u0661\u0662 b", []),
        ("UNIXPATH", "see /caf\u00e9/x now", [(4, 11)]),
        ("IPV4", "no address here", []),
        ("IPV6", "from 2001:db8::1 to ::1.", [(5, 16), (20, 23)]),
        ("IPV6", "[2001:db8::1]:443", [(1, 12)]),
        ("IPV6", "\u00e9 fe80::1%eth0", [(2, 14)]),
    ],
)
def test_find_all_answers_in_str_indices(
    name: str, text: str, spans: list[tuple[int, int]]
) -> None:
    found = Field(name).find_all(text)
    assert found == spans
    for start, end in found:
        assert Field(name).fullmatch(text[start:end])


def test_scan_reads_from_an_index() -> None:
    ipv4 = Field("IPV4")
    line = "\u00e9 ip=10.0.0.1 x"
    assert ipv4.scan(line, 5) == 13
    assert ipv4.scan(line) is None
    assert ipv4.scan(line, len(line)) is None
    assert ipv4.scan(line, len(line) + 5) is None
    assert Field("INT").scan("x\u0661", 1) is None
    assert Field("UNIXPATH").scan("/caf\u00e9/x") == 7
    assert Field("GREEDYDATA").scan("abc", 3) == 3


def test_validate_holds_a_match_to_the_stricter_check() -> None:
    strict = Field("IPV4", validate=True)
    assert not strict.fullmatch("999.1.1.1")
    assert strict.fullmatch("10.0.0.1")
    assert strict.find_all("999.1.1.1 10.0.0.1") == [(10, 18)]
    assert Field("IPV4").find_all("999.1.1.1 10.0.0.1") == [(10, 18)]
    assert not Field("PORT", validate=True).fullmatch("70000")
    assert Field("PORT", validate=True).fullmatch("443")
    assert Field("MAC", validate=True).fullmatch("00:1a:2b:3c:4d:5e")


@pytest.mark.parametrize(
    ("name", "text", "valid"),
    [
        ("IPV6", "2001:db8::1", True),
        ("IPV6", "::", True),
        ("IPV6", "1:2:3:4:5:6:7::", True),
        ("IPV6", "::ffff:1.2.3.4", True),
        ("IPV6", "64:ff9b::1.2.3.4", True),
        ("IPV6", "1:2:3:4:5:6:1.2.3.4", True),
        ("IPV6", "::ffff:1.2.3.256", False),
        ("IPV6", "::ffff:01.2.3.4", False),
        ("IPV6", "1::2::3", False),
        ("IPV6", "12345::1", False),
        ("IPV6", ":::::", False),
        ("IPV6", "1:2:3:4:5:6:7:8:9", False),
        ("IP", "2001:db8::1", True),
        ("IP", "1.2.3.4", True),
        ("IP", "999.1.1.1", False),
        ("IP", "1::2::3", False),
        ("IPORHOST", "2001:db8::1", True),
        ("IPORHOST", "db-1.example.com", True),
        ("IPORHOST", "1::2::3", False),
    ],
)
def test_validate_reads_an_ip_address_as_the_standard_library_does(
    name: str, text: str, valid: bool
) -> None:
    assert Field(name, validate=True).fullmatch(text) is valid
    if name != "IPORHOST":
        try:
            ipaddress.ip_address(text)
        except ValueError:
            assert not valid, text
        else:
            assert valid, text


@pytest.mark.parametrize(
    ("name", "text", "spans"),
    [
        ("IPV6", "::ffff:1.2.3.4", [(0, 14)]),
        ("IPV6", "to 64:ff9b::1.2.3.4 ok", [(3, 19)]),
        ("IPV6", "2001:db8::1x", []),
        ("IPV6", "from 12345::1", []),
        ("IPV6", "1::2::3", []),
        ("IPV6", "1:2:3:4:5:6:7:8:9", []),
        ("IPV6", "2001:db8::1.", [(0, 11)]),
        ("IPV6", "2001:db8::1.5", []),
        ("IPV6", "2001:db8::1: up", [(0, 11)]),
        ("IPV6", "fe80::1%eth0:80", [(0, 12)]),
        ("IPV6", "1::2::3 and 2001:db8::7", [(12, 23)]),
        ("IP", "1::2::3 10.0.0.1", [(8, 16)]),
        ("IP", "10.0.0.1:80", [(0, 8)]),
        ("IPV4", "1.2.3.256 10.0.0.1", [(10, 18)]),
    ],
)
def test_validate_takes_an_address_whole_and_standing_alone(
    name: str, text: str, spans: list[tuple[int, int]]
) -> None:
    assert Field(name, validate=True).find_all(text) == spans


def test_fields_are_named_as_grok_names_them() -> None:
    assert isinstance(FIELD_NAMES, tuple)
    for name in [
        "IPV4",
        "MAC",
        "UUID",
        "EMAILADDRESS",
        "HOSTNAME",
        "TIMESTAMP_ISO8601",
    ]:
        assert name in FIELD_NAMES
        assert Field(name).name == name
    assert repr(Field("MAC")) == "Field('MAC')"
    with pytest.raises(ValueError, match="no field named"):
        Field("MACADDR")
    with pytest.raises(TypeError):
        Field("MAC").find_all(b"00:1a:2b:3c:4d:5e")


@pytest.mark.parametrize(
    ("text", "spans"),
    [
        ("v1.2.3 to 1.3.0-rc.1", [(1, 6), (10, 20)]),
        ("\u00e9 8.15.0+b", [(2, 10)]),
        ("10.0.0.1 1.2 3.15.0rc1 app-1.2.3.jar", []),
    ],
)
def test_semver_finds_a_whole_version(text: str, spans: list[tuple[int, int]]) -> None:
    assert Field("SEMVER").find_all(text) == spans
    assert "SEMVER" in FIELD_NAMES


def test_a_field_lists_the_lookarounds_its_regex_writes_in_order() -> None:
    assert Field("IPV4").edges == ["(?<![0-9])", "(?![0-9])"]
    assert Field("IPV4", validate=True).edges == Field("IPV4").edges
    assert Field("GREEDYDATA").edges == []
    with_edges = 0
    for name in FIELD_NAMES:
        field = Field(name)
        at = 0
        for edge in field.edges:
            at = field.regex.index(edge, at) + len(edge)
        with_edges += bool(field.edges)
    assert with_edges > 3


LEXICON_PIECES = [
    "host",
    "host1",
    "db",
    "db-1",
    "10.0.0.1",
    "alice",
    "alice.smith",
    "\u00e9",
    "a1",
]
GLUE = [" ", ".", "-", "", "x", "1", ",", "\u00e9", "\ud800"]


def lexicon_cases(seed: int, count: int) -> list[tuple[list[str], str]]:
    """Lexicons and texts that hold their literals, the same for every run."""
    draw = random.Random(seed)
    cases = []
    for _ in range(count):
        literals = draw.sample(LEXICON_PIECES, draw.randint(1, len(LEXICON_PIECES)))
        parts = [draw.choice(LEXICON_PIECES + GLUE) for _ in range(draw.randint(0, 10))]
        cases.append((literals, "".join(parts)))
    return cases


def alternation(literals: list[str], boundary: bool) -> re.Pattern[str]:
    """The literals as one regex, the longest first, with ASCII-alnum lookarounds."""
    alts = "|".join(re.escape(v) for v in sorted(literals, key=len, reverse=True))
    if boundary:
        return re.compile(rf"(?<![A-Za-z0-9])(?:{alts})(?![A-Za-z0-9])")
    return re.compile(alts)


@pytest.mark.parametrize("boundary", [True, False])
def test_a_literal_set_finds_what_the_alternation_finds(boundary: bool) -> None:
    for literals, text in lexicon_cases(11, 600):
        regex = alternation(literals, boundary)
        want = [(m.start(), m.end(), m.group(0)) for m in regex.finditer(text)]
        found = LiteralSet(literals, boundary=boundary).find_all(text)
        assert [(s, e, literals[i]) for s, e, i in found] == want, (literals, text)


@pytest.mark.parametrize(
    ("literals", "text", "found"),
    [
        (["host", "host1"], "host1 host12 xhost host", [(0, 5, 1), (19, 23, 0)]),
        (["db", "db-1"], "db-12 db-1", [(0, 2, 0), (6, 10, 1)]),
        (["bob"], "\ud800 bob \u00e9bob", [(2, 5, 0), (7, 10, 0)]),
        (["bob", "bob"], "bob", [(0, 3, 0)]),
        ([], "anything", []),
        (["x"], "", []),
    ],
)
def test_a_literal_set_takes_the_longest_that_fits_its_boundary(
    literals: list[str], text: str, found: list[tuple[int, int, int]]
) -> None:
    lexicon = LiteralSet(literals, boundary=True)
    assert lexicon.find_all(text) == found
    assert len(lexicon) == len(literals)


def test_a_literal_set_refuses_what_would_match_everywhere() -> None:
    with pytest.raises(ValueError, match="empty"):
        LiteralSet(["a", ""])
    with pytest.raises(TypeError, match="iterable of str"):
        LiteralSet("abc")
    with pytest.raises(TypeError):
        LiteralSet(["a", 1])
    with pytest.raises(TypeError):
        LiteralSet(["a"], True)


def test_a_rejected_port_consumes_its_digits() -> None:
    port = Field("PORT", validate=True)
    assert port.find_all("70000") == []
    assert port.find_all("123456") == []
    assert port.find_all("port 8080") == [(5, 9)]


def _seconds(call: Callable[[Any], object], given: Any) -> float:
    start = time.perf_counter()
    call(given)
    return time.perf_counter() - start


# A call, what to give one `n` long, and an `n` to start from.
GROWTH: dict[str, tuple[Callable[[Any], object], Callable[[int], Any], int]] = {
    "find_all of a long miss": (Field("WINPATH").find_all, lambda n: "a" * n, 8_000),
    "find_all of matches a scan reads": (
        Field("NUMBER").find_all,
        lambda n: "1.5 " * n,
        8_000,
    ),
    "find_all of matches a lookaround reads": (
        Field("IPV4").find_all,
        lambda n: "1.2.3.4 " * n,
        8_000,
    ),
    "a path set of one long path": (
        PathSet,
        lambda n: [".".join(["a"] * n)],
        1_000,
    ),
    "a path set of one wide level": (
        PathSet,
        lambda n: [f"a.b.c{at}" for at in range(n)],
        1_000,
    ),
    "a path whose keys are absent": (
        lambda path: read_path('{"body": "' + "a" * 8 * len(path) + '"}', path),
        lambda n: ["absent"] * n,
        1_000,
    ),
}


@pytest.mark.parametrize("case", GROWTH)
def test_a_call_costs_what_its_input_is_long(case: str) -> None:
    call, make, n = GROWTH[case]
    call(make(8))  # the first call builds what the rest share
    # 16x the input: linear time costs about 16x and quadratic about 256x, so the
    # bound sits at their geometric midpoint with 4x of host noise either side.
    # Taking turns spreads the runs past one busy moment on the host.
    short, long = make(n), make(16 * n)
    turns = [(_seconds(call, short), _seconds(call, long)) for _ in range(40)]
    ratio = min(turn[1] for turn in turns) / min(turn[0] for turn in turns)
    assert ratio < 64, ratio


def test_a_lookaround_field_finds_one_match_past_a_long_run_of_misses() -> None:
    # IPV4's regex does not compile, so every position is read by its scan.
    text = "x" * 200_000 + " 10.1.2.3 " + "y" * 200_000
    assert Field("IPV4").find_all(text) == [(200_001, 200_009)]
