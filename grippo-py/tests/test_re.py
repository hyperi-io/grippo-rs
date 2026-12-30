#  Project:   grippo
#  File:      grippo-py/tests/test_re.py
#  Purpose:   `from grippo import re` gives the answers of Python's `re`
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`grippo.re` beside the interpreter's own `re`, over the corpus and the texts `re` treats apart.

`scripts/py_re_check.py` runs CPython's own `test_re.py` and generated cases.
"""

import array
import copy
import faulthandler
import html
import inspect
import json
import pickle
import re
import subprocess
import sys
import threading
import warnings
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from _instructions import instructions
from _regex_lines import corpus_lines
from grippo import _grippo
from grippo import re as ours

LINES = corpus_lines()

TAKEN: list[tuple[Any, int]] = [
    ("error|fail|denied", 0),
    ("(?:sess|act)ion", 0),
    (r"[a-d]-|\n\-", re.ASCII),
    ("[Ee]rr|[Ww]arn", re.UNICODE),
    ("[ab][xy]", 0),
    ("a?c", 0),
    ("[a|b&~]-", 0),
    ("(?:|b)a", 0),
    ("[0-9]+", 0),
    ("[a-z]{3,}?-", 0),
    ("(?P<key>[a-z]+)=(?P<value>[0-9a-f]+)", 0),
    ("(([0-9]+)[.]([0-9]+))[.]", 0),
    ("[0-9][a-z]", 0),
    ("^([a-z]+): ([a-z]+)$", 0),
    (r"(\w+)=[ \t]*(\d+)", re.ASCII),
    (rb"(?P<key>\w+)\s*=(\d+)", 0),
    (r"\s+", 0),
    (r"\s+$", 0),
    (r"([^\s=]+)=(\S+)", 0),
    (r"^\S{2,3}$", 0),
    ("[^ ]+", re.ASCII),
]

LEFT: list[tuple[Any, int]] = [
    ("", 0),
    ("error", 0),
    ("id=[0-9]+", 0),
    ("(id)[0-9]+", 0),
    ("([0-9])([a-z])", 0),
    ("^[0-9][a-z]", 0),
    ("[^,]+", 0),
    (".+", 0),
    (r"\W+", 0),
    (r"[\S ]+", 0),
    (r"\s{3}", 0),
    (r"\w{64}-\w{65}", 0),
    (r"\w\w", 0),
    (r"(\S{2})", 0),
    (r"(\s+)$", 0),
    (r"[a-z]+\s*=", 0),
    (r"-?\s+", 0),
    (rb"\S+", 0),
    (rb"[--9]+", 0),
    (rb"[^--9]+", 0),
    ("^([a-z]+): (.+)$", 0),
    (rb"[^,]+", 0),
    ("%|,|!=", 0),
    ("[0-9]*", 0),
    ("[0-9]++a", 0),
    ("([a-z]+=)+", 0),
    ("([a-z]=){0}([0-9]+)", 0),
    ("[a-z]+(?=:)", 0),
    ("(?P<a>[a-z]+)(?P=a)", 0),
    ("[a-z]+|[0-9]+", 0),
    ("[a-d]", 0),
    ("fooa|foob", 0),
    ("(a|b)", 0),
    ("(?P<n>a|b)", 0),
    ("(?:foo|bar)[0-9]", 0),
    ("a|b|ab", 0),
    ("a|b|", 0),
    ("[ab]*", 0),
    ("[ab]??", 0),
    ("(?:a|b)+", 0),
    ("[^a]", 0),
    ("[ab].", 0),
    ("^a|b", 0),
    ("a|b$", 0),
    (r"\ba|b", 0),
    (r"\d|a", re.ASCII),
    ("(?i:a|b)", 0),
    ("[\u00e9a]", 0),
    ("\ud800|a", 0),
    (b"[a-z]+$", 0),
    ("[a-z]+", re.IGNORECASE),
    (".+-", re.DOTALL),
    ("a|b", re.VERBOSE),
    (b"a|b", re.LOCALE),
]


# `Pattern.match` under its name from Python 3.15 on.
HELD = [
    name for name in ("match", "prefixmatch", "fullmatch") if hasattr(re.Pattern, name)
]


def view(m: Any) -> object:
    if m is None:
        return None
    named = (m.lastindex, m.lastgroup, m.groupdict(), repr(m), outcome(iter, m))
    return (m.regs, m.groups(), m.group(), type(m.group()), m.pos, m.endpos, named)


def outcome(call: Callable[..., Any], *args: Any) -> object:
    try:
        return call(*args)
    except Exception as error:  # noqa: BLE001 -- each error is an answer to compare
        return type(error), str(error)


def known_here(pattern: Any) -> bool:
    """Return whether grippo's `\\w` and `\\d` are the running Python's, 3.14, or not in `pattern`."""
    text = pattern if isinstance(pattern, str) else ""
    return sys.version_info[:2] == (3, 14) or not re.search(r"\\[wd]", text)


@pytest.mark.parametrize(("pattern", "flags"), TAKEN)
def test_a_pattern_grippo_takes_answers_as_re_does(pattern: Any, flags: int) -> None:
    mine, theirs = ours.compile(pattern, flags), re.compile(pattern, flags)
    assert type(mine) is _grippo._RePattern
    for name in ("pattern", "flags", "groups", "groupindex"):
        assert getattr(mine, name) == getattr(theirs, name)
    assert repr(mine) == repr(theirs)
    assert not [n for n in dir(theirs) if not hasattr(mine, n)]
    text_template = r"<\1\g<0>>" if theirs.groups else r"<\g<0>>"
    template = text_template if isinstance(pattern, str) else text_template.encode()
    for line in LINES:
        text = line if isinstance(pattern, str) else line.encode()
        for at in (0, 3):
            for name in ("search", *HELD):
                assert view(getattr(mine, name)(text, at)) == view(
                    getattr(theirs, name)(text, at)
                )
            both = [[view(m) for m in p.finditer(text, at)] for p in (mine, theirs)]
            assert both[0] == both[1]
            assert mine.findall(text, at) == theirs.findall(text, at)
        assert mine.split(text, 2) == theirs.split(text, 2)
        assert mine.subn(template, text) == theirs.subn(template, text)
        assert mine.sub(lambda m: m[0] * 2, text) == theirs.sub(
            lambda m: m[0] * 2, text
        )


@pytest.mark.parametrize(("pattern", "flags"), LEFT)
def test_any_other_pattern_is_re_s_own(pattern: Any, flags: int) -> None:
    assert type(ours.compile(pattern, flags)) is re.Pattern


@pytest.mark.parametrize(
    "pattern",
    [r"\s+", r"[^\s]+", r"\S+", r"\S{2,3}", r"\w+", r"[\w-]+", r"\w{2,3}", r"\d+"],
)
def test_a_class_has_the_members_it_has_in_re(pattern: str) -> None:
    # A lone surrogate would send the whole text to `re`.
    every = "".join(
        c for c in map(chr, range(sys.maxunicode + 1)) if not "\ud800" <= c <= "\udfff"
    )
    mine = ours.compile(pattern)
    assert (type(mine) is _grippo._RePattern) is known_here(pattern)
    assert mine.findall(every) == re.findall(pattern, every)


def test_grippo_takes_the_kinds_the_speed_table_says() -> None:
    table = Path(__file__).parents[2] / "scripts" / "py_re_kinds.json"
    for kind in json.loads(table.read_text(encoding="utf-8"))["kinds"]:
        pattern = kind["pattern"]
        taken = type(ours.compile(pattern)) is _grippo._RePattern
        assert taken == (kind["taken"] and known_here(pattern)), pattern


def test_a_bad_pattern_and_a_doubtful_one_are_reported_by_re() -> None:
    with pytest.raises(re.error, match="unterminated subpattern"):
        ours.compile("(a")
    with pytest.warns(FutureWarning, match="Possible nested set") as seen:
        ours.compile("[[a]")
    assert seen[0].filename == __file__


class Text(str):
    __slots__ = ()

    def __getitem__(self, _key: object) -> str:
        return "wrong"

    def __len__(self) -> int:
        return 1


class Markup(str):
    """As `markupsafe.Markup`, its own methods escape and give its own type."""

    __slots__ = ()

    def __getitem__(self, key: Any) -> "Markup":
        return type(self)(super().__getitem__(key))

    def join(self, parts: Iterable[str]) -> "Markup":
        return type(self)(super().join(map(html.escape, parts)))


class Bytes(bytes):
    __slots__ = ()


# Patterns with a class that has some characters past U+07FF and not others.
PARTIAL = [
    r"^[\w-]{1,80}$",
    r"(\w{1,20})-(\w{1,20})",
    r"(?P<b>\w+)=(\S+)",
    r"\w{2,3}",
    r"[\w-]+$",
    r"\d+",
    r"\s+",
    r"\S+",
    r"([^\s=]+)=(\S+)",
    r"^\S{2,30}$",
    r"\w{1,11}",
]
WIDE = [
    "\u4e2d\u6587-12=\u4e2d ab-c=d",
    "ab-c=1 \u3000\u4e2d",
    "\u4e2d",
    "\U0001f600ab-cd=1\u3000",
    "x" * 5000 + "-\u4e2d=1",
    "\u4e2d\u6587-12=\u4e2d ab-c=d " * 100,
]
# U+07FF is the last character of two bytes.
NARROW = [
    "ab-12=cd ef",
    "\u03b1\u03b2\u03b3-\u0434\u0430=\u03b1 \u0661",
    "caf\u00e9\u00a0-12=\u00e9t\u00e9",
    "\u07ff-\u07c0=1",
]


def first_search(pattern: str, text: str) -> object:
    """Search `text` by a pattern no search has built an engine for."""
    ours.purge()
    return ours.compile(pattern).search(text)


# The first has as few copies of `\w` as any whose engine is dear.
DEAR = [r"\w{1,11}", r"(\w{1,20})-(\w{1,20})", r"^[\w-]{1,80}$"]


@pytest.mark.parametrize(
    "pattern", [*DEAR[:2], r"\w{1,10}", r"\d{1,20}", *PARTIAL[2:9]]
)
def test_a_short_wide_text_goes_to_re_where_the_engine_is_dear(pattern: str) -> None:
    found = ours.compile(pattern).search("\u4e2d \u6587-\u4e2d1=1")
    assert (type(found) is re.Match) is (pattern in DEAR or not known_here(pattern))


@pytest.mark.parametrize("pattern", DEAR)
def test_a_wide_text_builds_no_dear_engine(pattern: str) -> None:
    for text in WIDE[:4]:
        # The cheapest engine takes 10 million, a search by `re` 1.2 in a debug build.
        assert instructions(first_search, pattern, text) < 5_000_000


def each_place(pattern: Any, text: str) -> list[Any]:
    """Return the match at each character of `text`, as a lexer takes them."""
    return [pattern.match(text, i) for i in range(len(text))]


@pytest.mark.parametrize(
    "read",
    [
        lambda n: ours.compile(r"\s+X").search(" " * n + "\u4e2d"),
        lambda n: ours.compile(r"\s+X").search(" " * n + "\u4e2d", 0, n),
        lambda n: each_place(ours.compile(r"\w{1,20}"), "\u00e9 " * 4 * n),
        lambda n: list(ours.compile(r"\w+").finditer("a \u4e2d\u6587 " * n)),
        lambda n: ours.compile(r"\w{1,20}").sub(lambda m: m[0], "ab \u4e2d " * n),
        # `re` reads a text with a lone surrogate.
        lambda n: [m.group() for m in ours.finditer("a|b", "a" * n + "\udc80")],
    ],
)
def test_twice_the_text_takes_twice_the_work(read: Callable[[int], object]) -> None:
    read(10)
    once, twice = (instructions(read, n) for n in (4_000, 8_000))
    assert twice < 2.5 * once


@pytest.mark.parametrize(
    ("pattern", "text"),
    [
        *((pattern, text) for pattern in PARTIAL for text in WIDE + NARROW),
        ("[bB]c", "a\ud800bc\udfffbc"),
        ("[bB]c", "\U0001f600bc\u00e9bc"),
        ("[bB]c", "bc" + "\u00e9" * 5000 + "bc"),
        ("[bB]c", "bc" + "a" * 5000 + "bc"),
        ("[bB]c", Text("abc\u00e9bc")),
        ("[bB]c", Text("bc")),
        ("[bB]c", Markup("<bc>&Bc")),
        ("([bB]+)=(c+)", Markup("<b=c>")),
        (b"[bB]c", Bytes(b"abc bc")),
        ("[bB]c", b"abc"),
        ("[bB]c", bytearray(b"abc")),
        ("[bB]c", memoryview(b"xaxbxcx")[1::2]),
        ("[bB]c", array.array("H", b"abc bc")),
        (b"[bB]c", b"abc\xffbc"),
        (b"[bB]c", bytearray(b"abc")),
        (b"[bB]c", memoryview(b"xbcxbc")),
        (b"[bB]c", memoryview(b"xaxbxcx")[1::2]),
        (b"[bB]c", array.array("H", b"abc bc")),
        (b"[bB]c", "abc"),
        ("([bB]+)=(c+)", "a\ud800b=c\udfffb=c"),
        ("([bB]+)=(c+)", "\U0001f600b=c\u00e9b=cc"),
        ("([bB]+)=(c+)", "b=c" + "\u00e9" * 5000 + "b=c"),
        ("(?P<b>[bB]+)=(c+)", Text("ab=c\u00e9b=c")),
        (b"([bB]+)=(c+)", bytearray(b"ab=c\xc3b=cc")),
        ("[bB]c", None),
        ("[bB]c", 7),
    ],
)
def test_each_kind_of_text_gives_re_s_answer(pattern: Any, text: Any) -> None:
    calls: list[Callable[[Any], object]] = [
        lambda p: view(p.search(text)),
        lambda p: p.search(text).re == p,
        lambda p: view(p.search(text, 1, 5)),
        lambda p: view(p.match(text)),
        lambda p: view(p.match(text, 1)),
        lambda p: view(p.match(text, 4, 6)),
        lambda p: view(p.fullmatch(text, 0, 2)),
        lambda p: view(p.fullmatch(text, -1, 5)),
        lambda p: view(p.fullmatch(text)),
        lambda p: [view(m) for m in p.finditer(text)],
        lambda p: p.findall(text),
        lambda p: p.split(text),
        lambda p: p.sub(p.pattern[:0], text),
        lambda p: p.sub(b"<\\g<0>>" if p.pattern[:0] == b"" else r"<\g<0>>", text),
        lambda p: p.sub(lambda m: m[0][:1], text),
        lambda p: type(p.sub(p.pattern, text)),
        lambda p: p.subn(p.pattern[:0], text, 1),
        lambda p: p.split(text, 1),
        lambda p: p.split(text, -1),
        lambda p: p.subn(p.pattern[:0], text, -1),
        lambda p: p.subn(lambda m: m[0][:1], text, -1),
        lambda p: p.findall(text, 1, 6),
        lambda p: [view(m) for m in p.finditer(text, 2, 9)],
        lambda p: [view(p.scanner(text, 1).search()), view(p.scanner(text).match())],
        lambda p: p.search(text).expand(r"<\g<0>>"),
        lambda p: p.search(text).string is text,
    ]
    mine, theirs = ours.compile(pattern), re.compile(pattern)
    assert (type(mine) is _grippo._RePattern) == known_here(pattern)
    for call in calls:
        assert outcome(call, mine) == outcome(call, theirs)


def test_both_kinds_are_instances_of_the_modules_types() -> None:
    for pattern in ("a|b", "a*?b"):
        compiled = ours.compile(pattern)
        assert isinstance(compiled, ours.Pattern)
        assert issubclass(type(compiled), ours.Pattern)
        assert isinstance(compiled.search("ab"), ours.Match)
        assert ours.compile(compiled) is compiled
        assert pickle.loads(pickle.dumps(compiled)) == compiled  # noqa: S301
        assert copy.copy(compiled) is copy.deepcopy(compiled) is compiled
    assert not isinstance("a", ours.Pattern)
    assert ours.Pattern[str].__origin__ is ours.Pattern
    with pytest.raises(TypeError, match=r"cannot create 're\.Match' instances"):
        ours.Match()


@pytest.mark.parametrize("pattern", ["a|b", "a*?b"])
def test_a_method_of_the_modules_types_takes_either_object(pattern: str) -> None:
    mine = ours.compile(pattern)
    assert type(mine) is _grippo._RePattern
    found = ours.Pattern.finditer(mine, "ab b")
    assert list(map(ours.Match.group, found)) == re.findall(pattern, "ab b")


def test_a_method_of_the_modules_types_is_as_re_s() -> None:
    for name, call in [("split", ("a,b", ",")), ("search", ("abc", "x"))]:
        with pytest.raises(TypeError):
            getattr(ours.Pattern, name)(*call)
    assert ours.Pattern.search(re.compile("b"), "abc")
    assert ours.Match.group.__qualname__ == "Match.group"
    assert pickle.loads(pickle.dumps(ours.Pattern.search)) is ours.Pattern.search  # noqa: S301
    assert type(ours.compile("a|b").groupindex) is type(re.compile("a|b").groupindex)


@pytest.mark.parametrize("name", ["Pattern", "Match"])
def test_a_type_of_the_module_is_as_closed_as_re_s(name: str) -> None:
    mine, theirs = getattr(ours, name), getattr(re, name)
    calls: list[Callable[[Any], object]] = [
        lambda kind: type("Child", (kind,), {}),
        lambda kind: type("Child", (dict, kind), {}),
        lambda kind: setattr(kind, "x", 1),
        lambda kind: delattr(kind, "_kinds"),
        lambda kind: delattr(kind, "__doc__"),
    ]
    for call in calls:
        assert outcome(call, mine) == outcome(call, theirs)
    for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
        assert pickle.loads(pickle.dumps(mine, protocol)) is mine  # noqa: S301
    assert copy.deepcopy(mine) is mine


def test_a_pattern_equals_the_one_re_compiles() -> None:
    rows: list[tuple[Any, int]] = [("a|b", 0), ("a|b", re.ASCII), (b"a|b", 0)]
    rows += [(b"a|b", re.ASCII), ("b|a", 0), (r"\s+", 0)]
    for row in rows:
        mine = ours.compile(*row)
        assert type(mine) is _grippo._RePattern
        assert {re.compile(*row): 1}[mine] == 1
        for other in rows:
            want = re.compile(*row) == re.compile(*other)
            assert (mine == ours.compile(*other)) is want
            assert (mine == re.compile(*other)) is want
            assert (re.compile(*other) == mine) is want
            assert (mine != re.compile(*other)) is not want
        assert mine != row[0]


def test_a_group_that_is_none_is_no_group() -> None:
    for name in ("start", "end", "span", "group", "__getitem__"):
        mine, theirs = (
            getattr(m.search("xa"), name)
            for m in (ours.compile("a|b"), re.compile("a|b"))
        )
        assert outcome(mine, None) == outcome(theirs, None)
        if theirs.__text_signature__:
            assert mine.__text_signature__ == theirs.__text_signature__


def test_a_buffer_is_read_as_it_is_now() -> None:
    def rest_of(pattern: Any, method: str, to: int) -> object:
        text = bytearray(b"ac ab")
        found = getattr(pattern, method)(text)
        step = found.search if method == "scanner" else found.__next__
        first = step()
        text[1] = to
        return first.group(), [view(m) for m in iter(step, None)][:1] if to else view(
            step()
        )

    def replaced(pattern: Any, to: int) -> object:
        text = bytearray(b"ac--b-")

        def replace(_m: object) -> bytes:
            text[1:4] = bytes([to]) * 3
            return b"X"

        return pattern.subn(replace, text)

    def resized(pattern: Any) -> object:
        text = bytearray(b"ab")
        return pattern.sub(lambda _m: text.append(1), text)

    def group(pattern: Any) -> object:
        text = bytearray(b"--ab")
        m = pattern.search(text)
        text[2] = 98
        del text[3:]
        return m.group(), m.span()

    mine, theirs = ours.compile(b"a|b"), re.compile(b"a|b")
    assert type(mine) is _grippo._RePattern
    for to in (98, 45):
        assert outcome(replaced, mine, to) == outcome(replaced, theirs, to)
        for method in ("finditer", "scanner"):
            want = outcome(rest_of, theirs, method, to)
            assert outcome(rest_of, mine, method, to) == want
    assert outcome(resized, mine) == outcome(resized, theirs)
    assert outcome(group, mine) == outcome(group, theirs)


@pytest.mark.skipif(not hasattr(re, "_subx"), reason="Python 3.11 alone has these")
def test_the_template_functions_of_python_3_11_work() -> None:
    for module in (ours, re):
        pattern = module.compile("([a-z]+)")
        m = pattern.search("ab")
        assert module._subx(pattern, r"\1!")(m) == "ab!"
        assert module._expand(pattern, m, r"\1!") == "ab!"


@pytest.mark.parametrize(
    "read",
    [
        lambda p, text: list(p.finditer(text)),
        lambda p, text: list(iter(p.scanner(text).search, None)),
        lambda p, text: p.sub(lambda m: "-", text),
    ],
)
def test_a_step_a_match_keeps_the_gil(read: Callable[[Any, str], object]) -> None:
    pattern = ours.compile("[a-z]+=")
    before = _grippo._detached_calls()
    read(pattern, "ab= " * 5_000)
    assert _grippo._detached_calls() == before
    pattern.search("-" * 5_000)
    assert _grippo._detached_calls() == before + 1


@pytest.mark.parametrize(
    "share",
    [
        lambda p, text: partial(iter, p.finditer(text)),
        lambda p, text: partial(iter, p.scanner(text).search, None),
    ],
    ids=["finditer", "scanner"],
)
def test_two_threads_drain_one_iterator(share: Callable[[Any, str], Any]) -> None:
    pattern = ours.compile("[a-z]+=")
    assert type(pattern) is _grippo._RePattern
    found = share(pattern, ("x=" + "." * 8_192) * 1_000)
    together = threading.Barrier(2)

    def drain() -> int:
        together.wait()
        matches, count = found(), 0
        while True:
            try:
                next(matches)
            except StopIteration:
                return count
            except ValueError as busy:
                # With no GIL, a step the other thread is in is rejected and takes nothing.
                assert "already executing" in str(busy)
            else:
                count += 1

    # A thread that waits with the GIL held stops any timeout but this one.
    faulthandler.dump_traceback_later(60, exit=True)
    with ThreadPoolExecutor(2) as pool:
        counts = [job.result() for job in [pool.submit(drain) for _ in range(2)]]
    faulthandler.cancel_dump_traceback_later()
    assert sum(counts) == 1_000


# The first compile on `re` asks for the pattern again, as a signal handler might.
REENTRANT = """
import re._compiler as compiler
from grippo import _grippo, re

real, inner = compiler.compile, []
def compile(pattern, flags):
    if not inner:
        inner.append(None)
        inner[0] = hash(found)
    return real(pattern, flags)
found = re.compile("a+b")
assert type(found) is _grippo._RePattern
compiler.compile = compile
assert hash(found) == inner[0]
"""


def test_a_pattern_is_usable_while_re_compiles_it() -> None:
    subprocess.run([sys.executable, "-c", REENTRANT], check=True, timeout=60)


def test_the_module_leaves_re_as_it_was() -> None:
    assert sys.modules["re"] is re
    assert type(re.compile("grippo leaves this")) is re.Pattern
    ours.compile("grippo|keeps this")
    assert not any("grippo|keeps this" in key for key in re._cache)  # type: ignore[attr-defined]
    ours.purge()
    assert not ours._cache
    assert ours.error is re.error
    assert ours.I is re.IGNORECASE
    assert inspect.signature(ours.sub) == inspect.signature(re.sub)
    if sys.version_info >= (3, 13):
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            assert ours.sub("a", "b", "aa", 1) == "ba"
        assert [w.filename for w in seen] == [__file__]


def test_templates_are_bounded_in_all_and_purged() -> None:
    patterns = [ours.compile(f"([{c}x]+)=") for c in "abcd"]
    assert all(type(p) is _grippo._RePattern for p in patterns)
    templates = [f"\\g<1>-{n}" for n in range(200)]
    before = [sys.getrefcount(t) for t in templates]
    want = [f"x-{n}" for n in range(200)]
    for pattern in patterns:
        assert [pattern.sub(t, "x=") for t in templates] == want
    held = sum(sys.getrefcount(t) for t in templates) - sum(before)
    assert 0 < held <= 512
    on_re = ours.compile("(x+)(?==)")
    assert type(on_re) is re.Pattern
    assert on_re.sub(templates[0], "x=") == "x-0="
    ours.purge()
    assert [sys.getrefcount(t) for t in templates] == before


class Index:
    """A key whose `__index__` gives or raises `what`."""

    __hash__ = None  # type: ignore[assignment]

    def __init__(self, what: Any) -> None:
        self.what = what

    def __index__(self) -> int:
        if isinstance(self.what, Exception):
            raise self.what
        return self.what


@pytest.mark.parametrize("call", ["group", "start", "end", "span", "__getitem__"])
def test_a_group_key_raises_what_it_raises_on_re(call: str) -> None:
    errors = [
        ValueError("bad"),
        OverflowError("bad"),
        IndexError("bad"),
        TypeError("bad"),
    ]
    keys = [
        *map(Index, [*errors, 1, 2, -1, 1 << 80, "1"]),
        [],
        -1,
        1 << 80,
        True,
        None,
        "k",
        "no",
    ]
    mine, theirs = (m.compile("(?P<k>[a-z]+)=").search("ab=") for m in (ours, re))
    assert type(mine) is _grippo._ReMatch
    for key in keys:
        want = outcome(getattr(theirs, call), key)
        assert outcome(getattr(mine, call), key) == want, key


def test_a_template_is_read_as_re_reads_it() -> None:
    templates: list[Any] = ["\\g<0>-\\n", "\\1", "\\g<no>", "\\q", "\\", 5, Text("t")]
    templates += [b"x", b"\\g<0>", bytearray(b"-"), bytearray(b"\\n"), None, [], {}]
    mine, theirs = ours.compile("ab|c"), re.compile("ab|c")
    assert type(mine) is _grippo._RePattern
    for template in templates:
        for text in ("abc", "x"):
            want = outcome(theirs.subn, template, text)
            assert outcome(mine.subn, template, text) == want, template
        if isinstance(template, Text):
            continue  # `re` never stops reading a text with no last index
        want = outcome(theirs.search("ab").expand, template)
        assert outcome(mine.search("ab").expand, template) == want, template
