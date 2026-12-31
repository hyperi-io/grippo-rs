#  Project:   grippo
#  File:      grippo-py/tests/test_regex.py
#  Purpose:   `from grippo import regex` gives the answers of the `regex` package
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`grippo.regex` beside the `regex` package, over log lines and generated patterns and texts."""

import copy
import pickle
import random
import subprocess
import sys
import types
from collections.abc import Callable, Iterator
from itertools import islice
from typing import Any

import pytest
import regex
from _regex_lines import corpus_lines
from grippo import _grippo
from grippo import re as our_re
from grippo import regex as ours

LINES = corpus_lines()

# `regex`'s own `splititer` gives the last piece for ever once it has made `maxsplit` splits.
MOST = 200

TAKEN: list[tuple[Any, int]] = [
    ("error|fail|denied", 0),
    ("[Ee]rr|[Ww]arn", regex.UNICODE),
    ("GET|POST", regex.V0),
    (b"error|fail", 0),
    ("[0-9]+", 0),
    ("[a-z]{3,}?-", 0),
    ("(?P<key>[a-z]+)=(?P<value>[0-9a-f]+)", 0),
    ("(([0-9]+)[.]([0-9]+))[.]", 0),
    ("^([a-z]+): ([a-z]+)$", 0),
    (r"(\w+)=(\S+)", 0),
    (r"(\w+)=[ \t]*(\d+)", regex.ASCII),
    (r"^(\S+)\s+(\S+)\s+(\S+)", 0),
    (r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", 0),
    (r"[A-Za-z_][A-Za-z0-9_]*\(\)", 0),
    (rb"(?P<key>\w+)\s*=(\d+)", 0),
    (rb"[a-z]+:", regex.ASCII | regex.V0),
    (r"\s+", 0),
    (r"\s+$", 0),
    (r"([^\s=]+)=(\S+)", 0),
    ("[^ ]+", 0),
    (r"\w{1,20}-\w{1,20}", 0),
]

LEFT: list[tuple[Any, int]] = [
    ("", 0),
    ("error", 0),
    ("x*", 0),
    (r"\b\d{1,3}(?:\.\d{1,3}){3}\b", 0),
    (r"\b(ERROR|WARN|INFO|DEBUG)\b", 0),
    (r"user[= ](\S+)", 0),
    (r"/(?:[\w.-]+/)*[\w.-]+", 0),
    (r"\p{Lu}\p{Ll}+", 0),
    ("(?:error){e<=1}", 0),
    ("(?P<a>[a-z]+)=|(?P<a>[0-9]+)", 0),
    ("(?|([a-z]+)=|([0-9]+):)", 0),
    ("[a-z]++[0-9]", 0),
    ("[a-z]+", regex.IGNORECASE),
    ("[a-z]+", regex.IGNORECASE | regex.FULLCASE),
    ("(?i)stra\u00dfe", regex.V1),
    ("[a-z]+=", regex.REVERSE),
    ("[[a-z]--[aeiou]]+", regex.V1),
    ("[a-z]+", regex.V1),
    ("(?V1)[a-z]+", 0),
    ("(?r)[0-9]+", 0),
    ("a |b", regex.VERBOSE),
    ("^[a-z]+$", regex.MULTILINE),
    (".+-", regex.DOTALL),
    (b"[a-z]+", regex.LOCALE),
    ("[a-z]+|[a-z0-9]+", regex.POSIX),
    ("(?<=[a-z]+)=", 0),
    ("[a-z]+", regex.BESTMATCH),
    ("[\u00e9a]+", 0),
    ("\ud800|a", 0),
]

BAD: list[tuple[Any, Any]] = [
    ("[a-z", 0),
    ("(", 0),
    (r"[a-z]+\2", 0),
    ("[a-z]+", regex.V0 | regex.V1),
    ("[a-z]+", regex.A | regex.U),
    (b"[a-z]+", regex.U),
    (r"\L<words>", 0),
    (None, 0),
    (["a"], 0),
    ("[a-z]+", "x"),
    ("[a-z]+", None),
]


class Text(str):
    """A `str` that is not exactly one."""


TEXTS: list[Any] = [
    "",
    "key=0a1f x=9 key =\t12\n",
    "abc: def\n",
    "2026-12-30 08:01:02 main() GET /a/b-c.d 10.0.0.1 [ERROR] user=bob",
    "d\u00e9j\u00e0=caf\u00e9-7 \u0661\u0662=\u4e2d\u6587 err- fail",
    "a\x1cb\x85c\xa0d=1\u2028x \U0001f600=2\n\n",
    "caf\ud800=1 error",
    Text("key=1 error"),
    b"key=1 error: fail\n",
    b"caf\xc3\xa9=1 \xff\xfe=2",
    bytearray(b"key=12 error"),
    memoryview(b"key=12 error"),
    5,
    None,
]

TEMPLATES: list[Any] = [
    "-",
    "",
    r"[\1]",
    r"\g<0>\n",
    r"\2\1",
    r"\g<key>",
    r"\x41\u0041\N{BULLET}\101",
    r"\q",
    "\u00e9",
    "\ud800",
    b"-",
    rb"\1\g<0>",
    3,
    None,
    lambda m: m[0] + m[0],
    lambda _: None,
    lambda _: 5,
    lambda m: m.group(1),
]

NAMES = ["search", "match", "prefixmatch", "fullmatch"]


def name_of(kind: type) -> str:
    return f"{kind.__module__}.{kind.__qualname__}"


def seen(value: Any) -> object:
    """Return what `value` is as plain data, a match by every attribute and method it has."""
    kind = name_of(type(value))
    if isinstance(value, (list, tuple)):
        return kind, [seen(v) for v in value]
    if isinstance(value, dict):
        return kind, [(seen(k), seen(v)) for k, v in value.items()]
    if isinstance(value, SystemError) and isinstance(value.__cause__, TypeError):
        # Below 3.13, `regex` can raise this for a template that isn't text, as it imports a
        # module with that error pending.
        return "builtins.AttributeError"
    if isinstance(value, BaseException):
        return kind
    if isinstance(value, (regex.Pattern, ours.Pattern)):
        names = ("pattern", "flags", "groups", "groupindex", "named_lists")
        return kind, repr(value), [seen(getattr(value, name)) for name in names]
    if isinstance(value, (regex.Match, ours.Match)):
        return kind, [(name, tried(value, call)) for name, call in OF_MATCH]
    return kind, value


def tried(on: Any, call: Callable[[Any], Any]) -> object:
    try:
        return seen(call(on))
    except Exception as error:  # noqa: BLE001 -- each error is an answer to compare
        return seen(error)


def detached(m: Any) -> object:
    m.detach_string()
    return m.string, m[0], m.span(), m.groups(), repr(m)


def of_match() -> Iterator[tuple[str, Callable[[Any], Any]]]:
    """Yield each attribute and method of a match, named."""
    for name in (
        *("pos", "endpos", "string", "regs", "lastindex", "lastgroup", "re"),
        *("partial", "fuzzy_counts", "fuzzy_changes", "nope"),
    ):
        yield name, lambda m, name=name: getattr(m, name)
    keys: list[tuple[Any, ...]] = [
        *((), (0,), (1,), (2,), (-1,), (99,), (True,), (10**30,), ("key",)),
        *(("nope",), (None,), (1.0,), (0, 1), ("key", 0), (0, 0, 99)),
    ]
    many = ("group", "start", "end", "span", "captures", "starts", "ends", "spans")
    for name in many:
        for key in keys:
            yield f"{name}{key}", lambda m, name=name, key=key: getattr(m, name)(*key)
    for name in ("groups", "groupdict", "capturesdict", "allcaptures", "allspans"):
        yield name, lambda m, name=name: getattr(m, name)()
    yield "defaults", lambda m: (m.groups(1), m.groupdict(default="x"))
    for call in (repr, len, bool, lambda m: list(iter(m))):
        yield getattr(call, "__name__", ""), call
    for at in (0, -1, slice(0, 2), "key", 99):
        yield f"[{at}]", lambda m, at=at: m[at]
    for template in TEMPLATES:
        yield f"expand {template!r}", lambda m, t=template: m.expand(t)
    yield "expandf", lambda m: m.expandf("{0}-{1}")
    yield "copy", lambda m: (copy.copy(m) is m, copy.deepcopy(m) is m)
    yield "copied", lambda m: (copy.copy(m).regs, copy.copy(m).pos, copy.copy(m) == m)
    yield "set", lambda m: setattr(m, "pos", 1)
    yield "detach", detached


OF_MATCH = list(of_match())


def calls(text: Any, rng: random.Random) -> Iterator[tuple[str, Callable[[Any], Any]]]:
    """Yield each method of a pattern with arguments for it, named."""
    size = len(text) if hasattr(text, "__len__") else 3
    ends = [None, 0, 1, size // 2, size, size + 2, -1, -size, 1.5, 10**30, True]
    windows: list[tuple[Any, ...]] = [(), (None, None), (0, size), (rng.choice(ends),)]
    windows += [(rng.choice(ends), rng.choice(ends)) for _ in range(3)]
    more: dict[str, Any] = rng.choice(
        [{}, {"concurrent": False, "timeout": None}, {"timeout": 30}, {"nope": 1}]
    )
    for window in windows:
        for name in NAMES:
            yield (
                f"{name}{window}{more}",
                lambda p, n=name, w=window: getattr(p, n)(text, *w, **more),
            )
        for name in ("findall", "finditer"):
            for how in ({}, {"overlapped": True}, {"overlapped": False}):
                yield (
                    f"{name}{window}{how}",
                    lambda p, n=name, w=window, how=how: drained(
                        getattr(p, n)(text, *w, **how)
                    ),
                )
        yield f"scanner{window}", lambda p, w=window: scan(p.scanner(text, *w))
    for name in NAMES:
        yield f"{name} partial", lambda p, n=name: getattr(p, n)(text, partial=True)
    yield "by name", lambda p: p.search(string=text, pos=0, endpos=size)
    yield "by place", lambda p: p.findall(text, None, None, False, None, None)
    yield "too many", lambda p: p.search(text, 0, 1, None, None, None, None)
    yield "none", lambda p: p.search()
    for count in (0, 1, -1, 1.5, None):
        yield f"split({count})", lambda p, c=count: p.split(text, c)
        yield f"splititer({count})", lambda p, c=count: drained(p.splititer(text, c))
    for repl in TEMPLATES:
        count = rng.choice([0, 0, 1, 2, -1, None])
        for name in ("sub", "subn", "subf", "subfn"):
            yield (
                f"{name}({repl!r}, {count})",
                lambda p, n=name, r=repl, c=count: getattr(p, n)(r, text, c),
            )
    yield "sub in", lambda p: p.sub("<>", text, 0, 1, size - 1)
    yield "sub by name", lambda p: p.sub(repl="-", string=text, count=1, pos=1)
    yield "same", lambda p: p.sub("-", text) is text


def brief(found: Any) -> object:
    """Return what tells one match of many from another."""
    if not isinstance(found, (regex.Match, ours.Match)):
        return found
    return name_of(type(found)), found.regs, found.pos, found.endpos, found.groupdict()


def drained(found: Any) -> object:
    if not hasattr(found, "__next__"):
        return found
    return (
        name_of(type(found)),
        iter(found) is found,
        [brief(m) for m in islice(found, MOST)],
    )


def scan(scanner: Any) -> object:
    steps = [scanner.match, scanner.search, scanner.match, scanner.search]
    return (
        name_of(type(scanner)),
        scanner.pattern,
        [brief(step()) for step in steps],
        next(scanner, "end"),
    )


def apart(want: Any, got: Any) -> tuple[Any, Any]:
    """Return the first part in which two answers differ."""
    if isinstance(want, (list, tuple)) and len(want) == len(got):
        for one, other in zip(want, got, strict=True):
            if one != other:
                return apart(one, other)
    return want, got


def differing(
    pattern: Any, flags: Any, texts: list[Any], rng: random.Random
) -> list[Any]:
    """Return every call on a pattern the two modules answer differently."""
    theirs, mine = (
        tried(m, lambda m: m.compile(pattern, flags)) for m in (regex, ours)
    )
    if theirs != mine:
        return [(pattern, flags, theirs, mine)]
    if not isinstance(theirs, tuple):
        return []
    both = [m.compile(pattern, flags) for m in (regex, ours)]
    differ = []
    for text in texts:
        for name, call in calls(text, rng):
            want, got = (tried(p, call) for p in both)
            if want != got:
                differ.append((pattern, flags, text, name, *apart(want, got)))
    return differ


def test_grippo_takes_the_patterns_said_to_run_on_it() -> None:
    for pattern, flags in TAKEN + LEFT:
        took = type(ours.compile(pattern, flags)) is _grippo._RegexPattern
        assert took == ((pattern, flags) in TAKEN), pattern


@pytest.mark.parametrize(("pattern", "flags"), [*TAKEN, *LEFT, *BAD])
def test_a_pattern_answers_as_regex_does(pattern: Any, flags: Any) -> None:
    rng = random.Random(repr(pattern))
    lines: list[Any] = rng.sample(LINES, 6)
    if isinstance(pattern, bytes):
        lines = [line.encode() for line in lines]
    differ = differing(pattern, flags, TEXTS + lines, rng)
    assert differ[:3] == [], len(differ)


PIECES = [
    *("[a-z]", "[0-9]", r"\w", r"\d", r"\s", r"\S", "[^ ]", r"[^\s=]", r"[\w.-]"),
    *("[A-Fa-f0-9]", "=", ":", "-", r"\.", " ", r"\[", "a", "x", "_", r"[\d:]"),
]
COUNTS = ["", "", "+", "*", "?", "+?", "*?", "{2}", "{1,3}", "{2,}", "{,3}", "{0,2}?"]
PARTS = ["key", "=", "0", "12", ".", "-", ":", " ", "\n", "a", "x", "_", "[", "err"]
ODD = [
    "\u00e9",
    "\u0301",
    "\u0438",
    "\u0558",
    "\u0661",
    "\u4e2d",
    "\x1c",
    "\xa0",
    "\U0001f600",
    "\u1e9e",
]


def made_up(rng: random.Random) -> str:
    if rng.random() < 0.15:
        words = rng.sample(["err", "fail", "GET", "[Pp]ut", "a", "x=", "in|out"], 3)
        return "|".join(words[: rng.randint(1, 3)])
    row = ""
    for number in range(rng.randint(1, 5)):
        item = rng.choice(PIECES) + rng.choice(COUNTS)
        opened = rng.choice(["", "", "(", "(?:", f"(?P<n{number}>", "(?P<key>"])
        row += f"{opened}{item})" if opened else item
    return rng.choice(["", "", "^"]) + row + rng.choice(["", "", "$"])


def test_a_made_up_pattern_answers_as_regex_does() -> None:
    rng, took = random.Random(1), 0
    differ: list[Any] = []
    for _ in range(500):
        pattern: Any = made_up(rng)
        parts = PARTS + (ODD if rng.random() < 0.3 else [])
        texts: list[Any] = [
            "".join(rng.choices(parts, k=rng.randint(0, 24))) for _ in range(2)
        ]
        flags = rng.choice([0, 0, 0, regex.A, regex.V0, regex.I])
        if rng.random() < 0.25:
            pattern, texts = pattern.encode(), [t.encode() for t in texts]
        differ += differing(pattern, flags, texts, rng)
        made = tried(ours, lambda m, a=(pattern, flags): m.compile(*a))
        if isinstance(made, tuple):
            took += type(ours.compile(pattern, flags)) is _grippo._RegexPattern
    assert differ[:3] == [], len(differ)
    assert took > 60


def on(name: str, *args: Any, **more: Any) -> tuple[str, Callable[[Any], Any]]:
    return name, lambda module: drained(getattr(module, name)(*args, **more))


def test_each_function_answers_as_regex_s() -> None:
    differ = []
    for pattern, flags in [*TAKEN, *LEFT, *BAD]:
        for text in TEXTS:
            both = (pattern, text)
            for name, call in (
                *(on(n, *both, flags) for n in (*NAMES, "findall", "finditer")),
                *(on(n, *both, 0, flags) for n in ("split", "splititer")),
                on("sub", pattern, r"<\g<0>>", text, 0, flags),
                on("subn", pattern, "-", text, count=1, flags=flags),
                on("subf", pattern, "{0}", text, flags=flags),
                on("subfn", pattern, "{0}", text, flags=flags),
                on("search", *both, flags, 1, partial=True),
                on("findall", *both, flags, overlapped=True),
                on("search", *both, flags, timeout=30),
                on("search", *both, flags, nope=1),
                on("search", *both, flags, ignore_unused=True, nope=1),
                on("compile", pattern, flags, cache_pattern=False),
                on("Regex", pattern, flags),
                on("template", pattern, flags),
                on("escape", text),
                on("escape", text, special_only=False, literal_spaces=True),
            ):
                want, got = (tried(module, call) for module in (regex, ours))
                if want != got:
                    differ.append((pattern, flags, text, name, *apart(want, got)))
    assert differ[:3] == [], len(differ)


def test_every_public_name_of_regex_is_here() -> None:
    def public(of: Any) -> set[str]:
        return {name for name in dir(of) if not name.startswith("_")}

    assert public(regex) - set(dir(ours)) == set()
    assert ours.__all__ == regex.__all__
    assert ours.Regex is ours.compile
    for kind in ("Pattern", "Match"):
        theirs = getattr(regex, kind)
        methods = {n for n in public(theirs) if callable(getattr(theirs, n))}
        assert methods - set(dir(getattr(ours, kind))) == set()


def test_the_default_version_is_the_package_s() -> None:
    def same(run: Callable[[Any], Any]) -> None:
        assert tried(ours, run) == tried(regex, run)

    try:
        ours.DEFAULT_VERSION = regex.V1
        assert regex.DEFAULT_VERSION is ours.DEFAULT_VERSION is regex.V1
        same(lambda m: m.compile("[a-z]+"))
        same(lambda m: m.findall("[[a-z]--[b]]", "abc"))
        same(lambda m: m.search("[a-z]+", "abc", m.V0))
    finally:
        regex.DEFAULT_VERSION = regex.V0
    same(lambda m: m.compile("[a-z]+"))


@pytest.mark.parametrize("pattern", ["[a-z]+=", "x*"])
def test_the_types_take_either_library_s_object(pattern: str) -> None:
    mine = ours.compile(pattern)
    found = mine.search("ab=1")
    assert isinstance(mine, ours.Pattern) and isinstance(found, ours.Match)
    assert not isinstance(mine, our_re.Pattern)
    assert not isinstance(found, our_re.Match)
    assert not issubclass(type(mine), our_re.Pattern)
    assert ours.Match.group(found, 0) == found[0]
    assert ours.Match.captures(found, 0) == [found[0]]
    assert ours.Pattern.findall(mine, "ab=1") == mine.findall("ab=1")
    assert list(ours.Pattern.splititer(mine, "ab=1")) == mine.split("ab=1")
    for same in (pickle.loads(pickle.dumps(mine)), copy.copy(mine)):
        assert seen(same) == seen(regex.compile(pattern))


@pytest.mark.parametrize("name", ["Pattern", "Match"])
def test_a_type_of_the_module_is_as_closed_as_regex_s(name: str) -> None:
    kind = getattr(ours, name)
    assert pickle.loads(pickle.dumps(kind)) is kind
    for refused in (
        lambda k: k(),
        lambda k: setattr(k, "x", 1),
        lambda k: types.new_class("Sub", (k,)),
        lambda k: k.group(5) if name == "Match" else k.search(5, ""),
    ):
        errors = []
        for each in (getattr(regex, name), kind):
            with pytest.raises(TypeError) as error:
                refused(each)
            errors.append(str(error.value))
        assert errors[0] == errors[1]


def test_a_pattern_equals_itself_and_regex_s() -> None:
    mine = ours.compile("[a-z]+")
    assert mine is ours.compile("[a-z]+")
    assert mine != ours.compile("[a-z]+", cache_pattern=False)
    assert mine != ours.compile("[a-z]+", ours.A)
    assert mine != "[a-z]+"
    handed = mine.search("abc", partial=True)
    assert handed.re == mine and mine == handed.re
    assert hash(handed.re) == hash(mine)


def test_the_cache_is_bounded_and_purged() -> None:
    kept = ours.compile("[a-z]+")
    for number in range(2 * ours._MAXCACHE):
        ours.compile(f"[a-z]+{number}")
    assert len(ours._cache) <= ours._MAXCACHE
    ours.purge()
    assert not ours._cache
    assert ours.compile("[a-z]+") is not kept
    assert ours.cache_all(None) is True
    ours.cache_all(False)
    try:
        assert ours.compile("[0-9]+") is not ours.compile("[0-9]+")
    finally:
        ours.cache_all(True)


def test_without_regex_the_import_says_to_keep_it() -> None:
    script = "import sys; sys.modules['regex'] = None; from grippo import regex"
    run = subprocess.run(
        [sys.executable, "-c", script],
        stderr=subprocess.PIPE,
        encoding="utf-8",
        check=False,
    )
    assert run.stderr.splitlines()[-1] == (
        "ImportError: `from grippo import regex` runs on the `regex` package,"
        " so keep it installed"
    )
