#  Project:   grippo
#  File:      grippo-py/tests/test_pygrok.py
#  Purpose:   grippo.pygrok against pygrok 1.0.0
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Every answer and every error of `grippo.pygrok` is held to pygrok's own."""

import copy
import locale
import pickle
import random
import sys
import warnings
from collections.abc import Sequence
from itertools import islice
from pathlib import Path
from typing import Any

import pytest
from _corpus import committed_files
from _regex_lines import corpus_lines
from grippo import pygrok as ours
from grippo._pygrok_native import _FIELDS

with warnings.catch_warnings():
    # pygrok's source has an invalid escape sequence.
    warnings.simplefilter("ignore")
    import pygrok as theirs

DEFAULTS = theirs.Grok("").predefined_patterns
LINES = corpus_lines() + [
    line
    for file in committed_files(["real-syslog", "real-access", "syslog", "access"])
    for line in islice(file.texts(), 60)
]


def outcome(call: Any, *args: Any) -> Any:
    """Return what `call` gives, a dict as its items in order, or the type it raises."""
    try:
        found = call(*args)
    except Exception as why:  # noqa: BLE001
        return type(why)
    return list(found.items()) if isinstance(found, dict) else found


def differ(pattern: Any, lines: Sequence[Any], *args: Any) -> list[Any]:
    """Return each line, or the constructor alone, that the two libraries read differently."""
    made = [outcome(module.Grok, pattern, *args) for module in (ours, theirs)]
    mine, other = made
    if isinstance(mine, type) or isinstance(other, type):
        return [] if mine is other else [(pattern, "constructor", *made)]
    if mine.type_mapper != other.type_mapper:
        return [(pattern, mine.type_mapper, other.type_mapper)]
    rows = (
        (line, outcome(mine.match, line), outcome(other.match, line)) for line in lines
    )
    return [(pattern, *row) for row in rows if row[1] != row[2]]


def test_the_default_patterns_are_pygroks() -> None:
    mine = ours.Grok("").predefined_patterns
    # pygrok opens its UTF-8 files in the host's encoding, which garbles `ä` on Windows.
    host = locale.getpreferredencoding(do_setlocale=False)
    assert {n: p.regex_str for n, p in mine.items()} == {
        n: p.regex_str.encode(host).decode("utf-8") for n, p in DEFAULTS.items()
    }
    assert str(mine["INT"]) == str(DEFAULTS["INT"])


@pytest.mark.parametrize("name", sorted(DEFAULTS))
def test_a_default_pattern_answers_as_pygrok(name: str) -> None:
    assert differ(f"%{{{name}:whole}}", LINES) == []


MADE = [
    (
        "%{WORD:name} is %{WORD:gender}, %{NUMBER:age:int}",
        ["gary is male, 25", "x", ""],
    ),
    ("%{NUMBER:n:int}", ["25", "2.5", "x"]),
    ("%{NUMBER:n:float} %{WORD:w:str}", ["2.5 a", "-1 b"]),
    ("(?:%{INT:n:int})?x", ["x", "5x"]),
    ("%{INT:a:float}|%{WORD:a:int}", ["5", "word"]),
    ("%{WORD:a} %{WORD:a}", ["x y", "x"]),
    ("(?:%{INT:a}|%{WORD:a})", ["5", "x"]),
    ("%{WORD:a} %{INT:b:int}|%{INT:b} %{WORD:a}", ["x 5", "5 x"]),
    ("%{NOPE}", []),
    ("%{NOPE:x:int}", []),
    ("%{URN}", []),
    ("%{WORD:1a}", []),
    ("%{WORD:a-b}", ["x", "%{WORD:a-b}"]),
    ("%{WORD:a:b:c}", ["x"]),
    ("%%{WORD:a}", ["%x", "x"]),
    ("%{WORD:cafe\u0301}", ["x"]),
    ("%{WORD:caf\u00e9}", ["x"]),
    ("(", []),
    ("a**", []),
    ("", ["", "x"]),
    ("^%{WORD:a}$", ["x", "x\n", "x\ny", "\nx"]),
    (r"\A%{DATA:a}\Z", ["x", "x\n", "x\ny"]),
    ("(?i)get %{WORD:a}", ["GET x", "get y"]),
    ("a (?i:get) %{WORD:a}", ["a GET x", "A get y"]),
    ("(?:foo){e<=1}%{WORD:a}", ["fox1", "foob"]),
    ("a{e}", ["b", "a{e}"]),
    ("[[:alpha:]]+%{INT:a}", ["ab5", ":]5"]),
    (r"(?P<q>['\"])%{DATA:a}(?P=q)", ["'x'", "\"y'"]),
    (r"(?<=a)%{WORD:a}", ["ab", "a b"]),
    (r"%{IP:ip}[ ,;]+%{WORD:w}", ["10.0.0.7 x", "fe80::1%eth0,y", "::ffff:1.2.3.4;z"]),
    (r"%{GREEDYDATA:a}%{INT:b}", ["a 10", "\ud800 5", "10"]),
    (
        r"(?P<a>\w+)\s(?P<b>\d+)",
        ["\u00e9\u0301t\u00e9 \u0665", "x\u200c 1", "\u00b2x 2"],
    ),
    (r"\b%{WORD:a}\b", ["\u00b2x", "x\u200dy z", "caf\u00e9 x", "\u00bd"]),
    (r"(?P<a>[a-\d]+|[\w-.]+|[]x]|[^]y])", ["a-5", "x-.", "]", "z"]),
    ("%{WORD:a}", [b"x", None, 5, bytearray(b"x")]),
    (b"%{WORD:a}", []),
    (5, []),
]


@pytest.mark.parametrize(("pattern", "lines"), MADE, ids=[repr(row[0]) for row in MADE])
def test_a_made_up_pattern_answers_as_pygrok(pattern: Any, lines: list[Any]) -> None:
    assert differ(pattern, lines) == []


FILES = {
    "one": "# a comment\n\nVERB GET|POST\nTAG  [a-z]+-%{INT:n:int}  \nLONE\n",
    "two": "PATHS %{URIPATH}\nONLY PUT|HEAD\nONLY HEAD\n",
}
CUSTOM: list[tuple[str, dict[str, Any], list[str]]] = [
    ("%{VERB:v}", {}, ["GET x", "HEAD x"]),
    ("%{VERB:v}", {"VERB": "x+"}, ["GET x", "xx"]),
    ("%{ONLY:v}", {}, ["PUT x", "HEAD x"]),
    ("%{TAG:t}", {}, ["ab-5", "ab-"]),
    ("%{PATHS:p:int}", {}, ["/5", "x"]),
    ("%{LON:x}", {}, ["E"]),
    ("%{INT:x:int}", {"INT": "[a-z]+"}, ["5", "x"]),
    ("%{A}", {"A": "%{INT:x:int}"}, ["5", "%{INT:x:int}"]),
    ("%{A} %{B:b}", {"A": "%{INT:x:int}", "B": "%{WORD:c}"}, ["5 x"]),
    ("%{IP:x}", {"IPV4": "nope"}, ["10.0.0.7", "nope", "::1"]),
    ("%{A}", {"A": 5}, []),
    ("%{A}", {"A": b"x+"}, ["xxx"]),
    ("%{A:v}", {"A": ["x"]}, ["x"]),
    ("%{A}", {"A-B": "x", "A": "%{A-B}"}, ["x", "%{A-B}"]),
    ("%{A}", {"A": "%{cafe\u0301:v}", "cafe\u0301": "x"}, ["x"]),
    ("%{A}", {"A": "%{WORD:cafe\u0301}"}, ["x"]),
]


@pytest.mark.parametrize(("pattern", "custom", "lines"), CUSTOM)
def test_custom_definitions_answer_as_pygrok(
    tmp_path: Path, pattern: str, custom: dict[str, Any], lines: list[str]
) -> None:
    for name, text in FILES.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    assert differ(pattern, lines, str(tmp_path), custom) == []


@pytest.mark.parametrize("args", [("/no/such/dir",), (None, None)])
def test_a_bad_argument_raises_as_pygrok(args: tuple[Any, ...]) -> None:
    assert isinstance(outcome(ours.Grok, "x", *args), type)
    assert differ("x", [], *args) == []


@pytest.mark.parametrize("text", ["%{A}", "%{A}%{A}", "%{A:x}", "%{A}" * 2000])
def test_a_definition_of_itself_raises(text: str) -> None:
    with pytest.raises(RecursionError, match="refers to itself"):
        ours.Grok("%{A}", custom_patterns={"A": text})


def test_the_attributes_are_pygroks() -> None:
    mine, other = (module.Grok("%{INT:n:int} %{WORD:w}") for module in (ours, theirs))
    assert set(vars(other)) <= set(dir(mine))
    assert mine.regex_obj.pattern == other.regex_obj.pattern
    assert mine.regex_obj.search("x 5 y").groupdict() == {"n": "5", "w": "y"}
    assigned = theirs.Grok("(?P<z>a)").regex_obj
    for grok in (mine, other):
        grok.type_mapper["w"] = "int"
        assert grok.match("5 6") == {"n": 5, "w": 6}
        grok.regex_obj = assigned
        assert grok.match("bab") == {"z": "a"}


@pytest.mark.parametrize("pattern", ["%{INT:a:int} %{WORD:w}", "%{WORD:a} %{WORD:a}"])
def test_a_grok_copies_and_pickles(pattern: str) -> None:
    grok = ours.Grok(pattern)
    want = grok.match("5 6 x")
    assert want is not None
    for each in (
        copy.copy(grok),
        copy.deepcopy(grok),
        *(
            pickle.loads(pickle.dumps(grok, protocol))  # noqa: S301
            for protocol in range(pickle.HIGHEST_PROTOCOL + 1)
        ),
    ):
        assert each.match("5 6 x") == want


@pytest.mark.parametrize("groups", [255, 256, 10_001])
def test_a_wide_pattern_gives_every_field(groups: int) -> None:
    grok = ours.Grok("".join(f"(?P<f{n}>a)" for n in range(groups)))
    assert (grok._matcher is None) is (groups > 255)
    assert grok.match("a" * groups) == {f"f{n}": "a" for n in range(groups)}


PIECES = (
    "a b 5 - . \\. \\d \\w \\s \\S \\W \\b \\B ^ $ .* .*? .+ x? x*+ x++ x{2} x{,2} x{1,3}? "
    "x{2}? [a-c] [^a-c] [\\w-.] [a-] []a] [^]a] [.+-=] [a\\]b] [[a] [&&a] [a||b] [\\d-x] "
    "[x\\-z] ( (?: (?> (?= (?! ) ) ) ) | | * + ? {2} (?i) \\/ \\Z \\A \\< # % ] } { \\h \\n "
    "%{INT:i} %{INT} %{WORD:w} %{DATA:d} %{GREEDYDATA:g} %{NOTSPACE:n} %{IP:p} %{QS:q} "
    "%{YEAR:y} %{TIME:t} %{USER:u} %{HOSTNAME:h} %{SPACE} %{NUMBER:f:float} %{MONTH:m}"
)
TEXTS = (
    [
        "",
        "a",
        "ab 5",
        "a.b-c",
        "5 a\n",
        "\n",
        "xx",
        "x",
        "xxx",
        "a b",
        "]",
        "[a]",
        "&a|b",
    ]
    + ["-", "}", "{", "10.0.0.7 GET", 'a "q\\"s" b', "2026 12:30:05", "#%", "%", "/\\<"]
    + ["Jan 5 Mar", "AB x", "aab5-=:", "\u00e9 \u00b2 5", "caf\u00e9", "_a5", "a\nb"]
    + ["  a  ", "5.5", "x-z", ":1", "::1", "5\r", "\r5", "a\r\n", "\n5\n", "a\x0b5\x85"]
)


# The defaults docs/pygrok.md names as run by `regex`.
ON_REGEX = (
    "BACULA_LOGLINE BASE16FLOAT BASE16NUM CISCOFW106100 CISCOFW313005 HAPROXYDATE HAPROXYHTTP "
    "HAPROXYHTTPBASE HAPROXYTCP HAPROXYTIME HTTPD_ERRORLOG MONGO_QUERY MONGO_SLOWQUERY "
    "NAGIOSLOGLINE RAILS3 RAILS3FOOT RAILS3HEAD RAILS3PROFILE RPROCESSING RT_FLOW1 RT_FLOW2 "
    "RT_FLOW3 RUUID SYSLOGPAMSESSION"
)


def test_the_other_defaults_run_on_grippo() -> None:
    on_regex = {
        name
        for name in DEFAULTS
        if isinstance(grok := outcome(ours.Grok, f"%{{{name}:x}}"), ours.Grok)
        and grok._matcher is None
    }
    assert on_regex == set(ON_REGEX.split())


EVERYDAY = [
    "%{SYSLOGBASE} %{GREEDYDATA:message}",
    r"^%{SYSLOGTIMESTAMP:t} %{HOSTNAME:h} %{DATA:p}(?:\[%{POSINT:pid:int}\])?: %{GREEDYDATA:m}$",
    "^%{COMBINEDAPACHELOG}$",
    r"%{IPORHOST:ip} .*\[%{HTTPDATE:t}\] %{QS:request} %{NUMBER:status:int}",
    "%{TIMESTAMP_ISO8601:t} %{LOGLEVEL:level} %{GREEDYDATA:m}$",
    "%{IP:src}:%{POSINT:port:int}",
    "%{IP:ip} %{WORD:word}",
    "%{WORD:key}=%{NUMBER:value:float}$",
]


@pytest.mark.parametrize("pattern", EVERYDAY)
def test_an_everyday_pattern_runs_on_grippo(pattern: str) -> None:
    assert ours.Grok(pattern)._matcher is not None
    assert differ(pattern, LINES + [line + "\n" for line in LINES[:200]]) == []


SCANNED = (
    'user.name-1 -42 +3.14 007 GET /a/b?x=1&y=2 "q\\"s" \'it\' C:\\dir\\f.txt 2026 23:59:60 12:30:05.123 '
    "10.0.0.7 256.1.1.1 ::1 fe80::1%eth0 2001:db8::7 ::ffff:1.2.3.4 1:2:3:4:5:6:7:8 a.example.com "
    "123e4567-e89b-12d3-a456-426614174000"
)
PAST_ASCII = "\u0665 \u096b \uff15 \u00e9 \u0416 \u4e2d \u0301 \u00b2 \u200d \u00a0 \u2028 \u0130 \U0001d7d8"


@pytest.mark.parametrize("name", _FIELDS)
def test_a_scanner_answers_as_pygrok_past_ascii(name: str) -> None:
    lines = [
        line
        for value in SCANNED.split()
        for char in PAST_ASCII.split(" ")
        for cut in range(len(value) + 1)
        for line in (
            value[:cut] + char + value[cut:],
            f"{value[:cut]} {char}{value[cut:]}",
        )
    ]
    for pattern in (f"%{{{name}:x}}", f"^%{{{name}:x}}$", f" %{{{name}:x}} "):
        grok = ours.Grok(pattern)
        assert grok._matcher is not None
        assert differ(pattern, lines)[:5] == []


def test_a_pattern_grippo_runs_needs_no_regex_package(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "regex", None)
    assert ours.Grok("%{WORD:a}").match("x") == {"a": "x"}
    with pytest.raises(ImportError, match="pip install regex"):
        ours.Grok("%{WORD:a} %{WORD:a}")


def test_random_patterns_answer_as_pygrok() -> None:
    rng = random.Random(1)
    pieces = PIECES.split()
    wrong, compiled = [], 0
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for _ in range(3000):
            pattern = "".join(rng.choices(pieces, k=rng.randint(1, 7)))
            pattern += ")" * max(0, pattern.count("(") - pattern.count(")"))
            wrong += differ(pattern, TEXTS)
            compiled += not isinstance(outcome(theirs.Grok, pattern), type)
    assert wrong[:5] == []
    assert compiled > 1000
