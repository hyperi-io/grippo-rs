#  Project:   grippo
#  File:      grippo-py/tests/test_threads.py
#  Purpose:   Long calls release the GIL, threads share the objects, and memory stays flat
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Which calls release the GIL, read from a counter and never from a clock.

Every release in the binding goes through one helper that counts it, and
`grippo._detached_calls()` reads the count. A test reads it before a call and
after, and the difference says whether that call let go of the GIL. A call keeps
the GIL while its work is cheap. Text of 4096 bytes or more releases it, and so
does a short text that gives a boundary `LiteralSet.find_all` a candidate bound past 128.
A compile, a scrub and a call that runs on cel release it at any length. The tail
holds a smoke test for four threads and a memory test over repeated calls.
"""

import sys
import sysconfig
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from grippo import (
    CredentialMatcher,
    Field,
    Formats,
    LiteralSet,
    ParsePlan,
    Program,
    ProgramSet,
    Scrubber,
    ScrubRules,
    StrMatcher,
    ValueProgram,
    _detached_calls,
    is_credential_name,
    mask_text,
    mask_url_userinfo,
    names,
    url_passwords,
    url_userinfos,
)
from grippo._grippo import _PygrokMatcher
from grippo.framing import Frame
from grippo.grok import Grok
from grippo.pygrok import Grok as Pygrok
from grippo.text import collapse_whitespace

GIL_BUILD = not sysconfig.get_config_var("Py_GIL_DISABLED")

LINE = "2026-12-06T10:00:00Z web-1 sshd[411]: from 10.1.2.3 mac 00:1b:63:84:45:e6\n"

SCRUBBER = Scrubber()
MATCHER = StrMatcher(r"\d{1,3}(\.\d{1,3}){3} .* never")
IPV4 = Field("IPV4")
PYGROK = Pygrok("%{WORD:w} never")
LITERALS = LiteralSet(["sshd", "mac", "10.1.2.3", "never"])
# Every run of `a` is a literal, so a text of `a` matches at each start many times over.
DENSE_LITERALS = ["a" * n for n in range(1, 65)]
# A comprehension is outside what grippo lowers, so it runs on cel-rust.
CEL = Program.compile("a.all(x, x > 0)", fallback=True)
CEL_SET = ProgramSet.compile(["a.all(x, x > 0)"], fallback=True)

# The text length where a call bounded by its text starts to release the GIL.
CUTOFF = 4096


QUIET = "2026-12-06T10:00:00Z web-1 kernel: link up, queue depth nominal, no errors\n"
# Candidates, accepted or not, a short text may give a boundary `LiteralSet.find_all` before it releases the GIL.
CANDIDATE_BUDGET = 128


def text(length: int) -> str:
    return (LINE * (length // len(LINE) + 1))[:length]


def quiet(length: int) -> str:
    """Text with no address, mac or literal in it, so a scan finds nothing."""
    return (QUIET * (length // len(QUIET) + 1))[:length]


def dense_hits(length: int) -> int:
    """The hits `DENSE_LITERALS` find in `length` letters `a`: each start matches up to 64 times."""
    return sum(min(64, length - start) for start in range(length))


def released(call: Callable[[], object]) -> int:
    """Return how many times `call` released the GIL."""
    before = _detached_calls()
    call()
    return _detached_calls() - before


# Calls over text with nothing to find: the GIL is held below the cutoff.
BOUNDED = {
    "StrMatcher.is_match": lambda t: MATCHER.is_match(t),
    "Field.scan": lambda t: IPV4.scan(t),
    "Field.fullmatch": lambda t: IPV4.fullmatch(t),
    "Field.find_all": lambda t: IPV4.find_all(t),
    "LiteralSet.find_all": lambda t: LITERALS.find_all(t),
    "mask_text": lambda t: mask_text(t, "***"),
    "mask_url_userinfo": lambda t: mask_url_userinfo(t),
    "url_passwords": lambda t: url_passwords(t),
    "url_userinfos": lambda t: url_userinfos(t),
    "collapse_whitespace": lambda t: collapse_whitespace(t),
    "pygrok.Grok.match": lambda t: PYGROK.match(t),
}
# The scrubbers release the GIL whatever the length.
ALWAYS = {
    "Scrubber.scrub_text": lambda t: SCRUBBER.scrub_text(t),
    "Scrubber.scrub_text_or_none": lambda t: SCRUBBER.scrub_text_or_none(t),
    "Scrubber.scrub_value": lambda t: SCRUBBER.scrub_value({"msg": t}),
}

LENGTHS = [0, 1, 64, CUTOFF - 1, CUTOFF, CUTOFF + 1, 4 * CUTOFF]


@pytest.mark.parametrize("length", LENGTHS)
@pytest.mark.parametrize("name", BOUNDED)
def test_a_call_keeps_the_gil_while_its_work_is_cheap(name: str, length: int) -> None:
    assert released(lambda: BOUNDED[name](quiet(length))) == int(length >= CUTOFF)


@pytest.mark.parametrize("length", LENGTHS)
@pytest.mark.parametrize("name", ALWAYS)
def test_a_scrubber_always_releases_the_gil(name: str, length: int) -> None:
    assert released(lambda: ALWAYS[name](text(length))) == 1


@pytest.mark.parametrize("length", [0, 1, 11, 12, 64, 65, CUTOFF - 1, CUTOFF])
@pytest.mark.parametrize("boundary", [False, True])
def test_a_short_text_releases_the_gil_once_its_candidate_bound_passes_the_budget(
    boundary: bool, length: int
) -> None:
    """With `boundary` every overlapping hit is a candidate, at most one a literal length at each start.

    The bound is the text's length times the lesser of that and the literal count, so 64
    literals keep the GIL at 11 letters (121) and release it at 12 (144). Without a boundary
    the answer is the candidates, so the GIL is held below the cutoff.

    With `boundary` only a match of the whole text has no letter beside it.
    """
    literals = LiteralSet(DENSE_LITERALS, boundary=boundary)
    bound = length * min(len(DENSE_LITERALS), length) if boundary else 0
    expected = int(bound > CANDIDATE_BUDGET or length >= CUTOFF)
    found: list[tuple[int, int, int]] = []
    assert released(lambda: found.extend(literals.find_all("a" * length))) == expected
    if boundary:
        assert found == ([(0, length, length - 1)] if 0 < length <= 64 else [])
    else:
        assert len(found) == -(-length // 64)
        if length:
            assert found[0] == (0, min(length, 64), min(length, 64) - 1)


@pytest.mark.parametrize(
    ("copies", "releases"), [(0, 0), (1, 0), (2, 1), (3, 1), (200, 1)]
)
def test_the_literal_count_raises_the_candidate_bound(
    copies: int, releases: int
) -> None:
    """The bound for 100 letters is 100 for one literal, which holds the GIL, and 200 for two.

    Every candidate is rejected, since a letter sits beside each, so the result is empty either way.
    """
    rejecting = LiteralSet(["a"] * copies, boundary=True)
    found: list[tuple[int, int, int]] = []
    assert released(lambda: found.extend(rejecting.find_all("a" * 100))) == releases
    assert found == []


REPLACEMENT = "\ufffd"
ON_REPLACEMENT = LiteralSet([REPLACEMENT])
REPLACEMENT_MATCHER = StrMatcher(REPLACEMENT)
# Each call, and its answer for a text whose lone surrogate, or U+FFFD, is at index `at`
# and is followed by "10.1.2.3". The first two match only where U+FFFD sits.
SURROGATE_CALLS = {
    "LiteralSet.find_all on U+FFFD": (
        lambda t: ON_REPLACEMENT.find_all(t),
        lambda at: [(at, at + 1, 0)],
    ),
    "StrMatcher.is_match on U+FFFD": (
        lambda t: REPLACEMENT_MATCHER.is_match(t),
        lambda at: True,
    ),
    "Field.find_all on the address": (
        lambda t: IPV4.find_all(t),
        lambda at: [(at + 1, at + 9)],
    ),
    "Field.scan on the address": (
        lambda t: IPV4.scan(t, t.index("10.1.2.3")),
        lambda at: at + 9,
    ),
    # The text holds more than the address, so the whole-text match is False either way.
    "Field.fullmatch on the address": (
        lambda t: IPV4.fullmatch(t),
        lambda at: False,
    ),
}
ENCODED_LENGTHS = [64, CUTOFF - 1, CUTOFF, 4 * CUTOFF]


def surrogate_text(encoded_length: int) -> tuple[str, str, int]:
    """Return a text with a lone surrogate, its U+FFFD twin, and the surrogate's index.

    Each is exactly `encoded_length` bytes encoded, since the surrogate and U+FFFD are 3 bytes.
    """
    tail = "10.1.2.3"
    filler = quiet(encoded_length - 3 - len(tail))
    text = filler + "\ud800" + tail
    twin = filler + REPLACEMENT + tail
    assert len(text.encode("utf-8", "surrogatepass")) == encoded_length
    assert len(twin.encode("utf-8")) == encoded_length
    return text, twin, len(filler)


@pytest.mark.parametrize("encoded_length", ENCODED_LENGTHS)
@pytest.mark.parametrize("name", SURROGATE_CALLS)
def test_a_lone_surrogate_gives_the_replacement_answer_and_the_same_release(
    name: str, encoded_length: int
) -> None:
    """Python hands over the bytes under the GIL, and Rust replaces the surrogate released.

    The text is `encoded_length` bytes in all, so 4095 keeps the GIL and 4096 releases it.
    A surrogate left unreplaced finds nothing on the first two calls. The text and
    its twin give the same explicit answer and the same release count.
    """
    call, expected_at = SURROGATE_CALLS[name]
    text, twin, at = surrogate_text(encoded_length)
    for each in (text, twin):
        answer: list[object] = []
        releases = released(lambda a=answer, e=each: a.append(call(e)))
        assert releases == int(encoded_length >= CUTOFF)
        assert answer == [expected_at(at)]


class Hooked(str):
    """A `str` whose own `encode` returns bytes that are not its text."""

    def encode(self, encoding: str = "utf-8", errors: str = "strict") -> bytes:  # ty: ignore[invalid-method-override]
        return b"hooked"


@pytest.mark.parametrize("encoded_length", [64, CUTOFF])
@pytest.mark.parametrize("name", SURROGATE_CALLS)
def test_a_str_subclass_cannot_hook_how_the_text_is_encoded(
    name: str, encoded_length: int
) -> None:
    """The text is encoded by `str.encode` itself, so an override of `encode` is ignored."""
    call, expected_at = SURROGATE_CALLS[name]
    text, _, at = surrogate_text(encoded_length)
    assert call(Hooked(text)) == call(text) == expected_at(at)


class CleanHooked(str):
    """A `str` whose `encode` returns clean bytes while its text holds secrets."""

    def encode(self, encoding: str = "utf-8", errors: str = "strict") -> bytes:  # ty: ignore[invalid-method-override]
        return b"nothing to see here"


@pytest.mark.parametrize("surrogate", ["", "\ud800"])
def test_a_str_subclass_cannot_hide_text_from_scrub_text(surrogate: str) -> None:
    text = CleanHooked(f"{surrogate}password=hunter2 mail bob@example.com")
    out, report = SCRUBBER.scrub_text(text)
    assert "hunter2" not in out
    assert "bob@example.com" not in out
    assert report.changed


@pytest.mark.parametrize("surrogate", ["", "\ud800"])
def test_a_str_subclass_cannot_hide_text_from_scrub_text_or_none(
    surrogate: str,
) -> None:
    text = CleanHooked(f"{surrogate}password=hunter2 mail bob@example.com")
    out = SCRUBBER.scrub_text_or_none(text)
    assert out is not None
    assert "hunter2" not in out
    assert "bob@example.com" not in out


CEL_CALLS = {
    "Program.eval": lambda record: CEL.eval(record),
    "Program.matches": lambda record: CEL.matches(record),
    "ProgramSet.matching": lambda record: CEL_SET.matching(record),
}


@pytest.mark.parametrize("name", CEL_CALLS)
def test_a_cel_call_releases_the_gil(name: str) -> None:
    """cel's work isn't bounded by the record's length, so a short record releases it too."""
    assert released(lambda: CEL_CALLS[name]('{"a": [1, 2, 3]}')) == 1


LOWERED = Program.compile('a == "y"')
LOWERED_SET = ProgramSet.compile(['a == "y"', 'a != "z"'])
LOWERED_VALUE = ValueProgram.compile("a")
LOWERED_CALLS = {
    "Program.eval": LOWERED.eval,
    "Program.matches": LOWERED.matches,
    "ProgramSet.matching": LOWERED_SET.matching,
    "ValueProgram.eval": LOWERED_VALUE.eval,
}


def record(length: int) -> bytes:
    """A JSON record of exactly `length` bytes, its one field `a`."""
    return b'{"a":"' + b"x" * (length - 8) + b'"}'


@pytest.mark.parametrize("length", [8, 64, CUTOFF - 1, CUTOFF, 4 * CUTOFF])
@pytest.mark.parametrize("name", LOWERED_CALLS)
def test_a_lowered_call_keeps_the_gil_below_the_cutoff(name: str, length: int) -> None:
    assert released(lambda: LOWERED_CALLS[name](record(length))) == int(
        length >= CUTOFF
    )


RULES = ScrubRules(layers=["field"])
COMPILES = {
    "Program.compile": lambda: Program.compile('a == "y"'),
    "ValueProgram.compile": lambda: ValueProgram.compile("a"),
    "ProgramSet.compile": lambda: ProgramSet.compile(['a == "y"']),
    "StrMatcher": lambda: StrMatcher("a"),
    "LiteralSet": lambda: LiteralSet(["abc", "def"], boundary=True),
    "ScrubRules": lambda: ScrubRules(layers=["field"]),
    "pygrok.Grok": lambda: _PygrokMatcher("a", []),
    "ScrubRules.policy": lambda: RULES.policy(layers=["field"]),
}


@pytest.mark.parametrize("name", COMPILES)
def test_a_compile_releases_the_gil_once(name: str) -> None:
    assert released(COMPILES[name]) == 1


def test_a_scrubber_releases_the_gil_for_its_rules_and_for_its_policy() -> None:
    """A `Scrubber` compiles its rules and builds its policy, one release each."""
    assert released(lambda: Scrubber(layers=["field"])) == 2


def cel_text(length: int) -> str:
    """A CEL expression of `length` bytes that `names` reads: `a` joined by `&&`, then blanks."""
    body = "a" + " && a" * max(0, (length - 1) // 5)
    return body + " " * (length - len(body))


@pytest.mark.parametrize("length", [8, 64, CUTOFF - 1, CUTOFF, 4 * CUTOFF])
def test_names_releases_the_gil_at_every_length(length: int) -> None:
    assert released(lambda: names(cel_text(length))) == 1


def test_one_scrubber_in_four_threads_gives_one_answer() -> None:
    text = LINE * 200 + "password=hunter2hunter2\n"
    expected = SCRUBBER.scrub_text(text)[0]
    seen: list[str] = []

    def work() -> None:
        for _ in range(50):
            seen.append(SCRUBBER.scrub_text(text)[0])

    pool = [threading.Thread(target=work) for _ in range(4)]
    for thread in pool:
        thread.start()
    for thread in pool:
        thread.join()
    assert len(seen) == 200
    assert set(seen) == {expected}
    assert "hunter2hunter2" not in expected


def test_threads_sharing_one_parser_all_get_dicts_from_its_kept_layout() -> None:
    """A dict from the kept layout holds its key objects, a plain build makes new ones."""
    grok = Grok(
        "grok:shared", "^%{WORD:first} %{WORD:second} %{INT:n:int}$", span="whole"
    )
    plan = ParsePlan("kv")
    lines = [f"w{i} x{i} {i}" for i in range(400)]
    kv_lines = [f"alpha={i} beta=x{i} gamma={i}" for i in range(400)]
    start = threading.Barrier(8)
    plain: list[int] = []

    def work() -> None:
        # The first record of each parser fixes the key objects this thread's dicts should hold.
        grok_keys = tuple(grok.parse(lines[0]) or ())
        kv_keys = tuple(plan.parse(kv_lines[0]).fields)
        start.wait()
        for line, kv_line in zip(lines * 5, kv_lines * 5, strict=True):
            got = grok.parse(line)
            assert got is not None
            if any(a is not b for a, b in zip(got, grok_keys, strict=True)):
                plain.append(1)
            fields = plan.parse(kv_line).fields
            if any(a is not b for a, b in zip(fields, kv_keys, strict=True)):
                plain.append(1)

    pool = [threading.Thread(target=work) for _ in range(8)]
    for thread in pool:
        thread.start()
    for thread in pool:
        thread.join()
    assert plain == []


KEPT = {f"kept{i}": "x" for i in range(40)}
SHARED = dict(KEPT)
SHARING = Formats.empty()
SHARING.register("mine", lambda _: SHARED)
SHARED_PLAN = ParsePlan("mine", formats=SHARING)
EVERY_KEPT = Program.compile(f"[{', '.join(KEPT)}].all(x, x == 'x')", fallback=True)
CHANGING: dict[str, tuple[dict[str, object] | set[str], Callable[[Any], object]]] = {
    "scrub_value": (dict(KEPT), lambda d: SCRUBBER.scrub_value(d)[0]),
    "scrub_value, nested": (
        dict(KEPT),
        lambda d: SCRUBBER.scrub_value([d], max_strings=None)[0][0],
    ),
    "scrub_value, no limits": (
        dict(KEPT),
        lambda d: SCRUBBER.scrub_value([d], max_strings=None, max_nodes=None)[0][0],
    ),
    "scrub_fields": (dict(KEPT), lambda d: SCRUBBER.scrub_fields(d)[0]),
    "Frame": (dict.fromkeys(KEPT, b"x"), lambda d: Frame(b"r", d).context),
    "Program on cel": (dict(KEPT), lambda d: KEPT if EVERY_KEPT.matches(d) else ()),
    "a parser's own dict": (SHARED, lambda _: SHARED_PLAN.parse(b"x").fields),
    "CredentialMatcher": (
        set(KEPT),
        lambda s: filter(CredentialMatcher(s).matches, KEPT),
    ),
    "is_credential_name": (
        set(KEPT),
        lambda s: (k for k in KEPT if is_credential_name(k, extra=s)),
    ),
}


@pytest.mark.parametrize("name", CHANGING)
def test_a_container_another_thread_changes_is_read_whole(name: str) -> None:
    held, call = CHANGING[name]
    done = threading.Event()

    def change() -> None:
        while not done.is_set():
            for i in range(20):
                if isinstance(held, dict):
                    held[f"more{i}"] = held["kept0"]
                else:
                    held.add(f"more{i}")
            for i in range(20):
                held.pop(f"more{i}") if isinstance(held, dict) else held.remove(
                    f"more{i}"
                )

    # It reads the set once a name, 40 times a round, and each read waits for the writer.
    rounds = 50 if name == "is_credential_name" else 2_000
    writer = threading.Thread(target=change)
    writer.start()
    try:
        for _ in range(rounds):
            assert KEPT.keys() <= set(call(held)), name  # type: ignore[call-overload]
    finally:
        done.set()
        writer.join()


@pytest.mark.skipif(GIL_BUILD, reason="only a free-threaded build can drop the GIL")
def test_importing_grippo_leaves_the_gil_off() -> None:
    assert sys._is_gil_enabled() is False  # noqa: SLF001


def resident_kib() -> int:
    for row in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
        if row.startswith("VmRSS:"):
            return int(row.split()[1])
    raise AssertionError("no VmRSS")


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="reads /proc/self/status"
)
@pytest.mark.parametrize(
    "name",
    ["scrub_text", "scrub_value", "StrMatcher", "Field", "LiteralSet", "Program"],
)
def test_repeated_calls_keep_memory_flat(name: str) -> None:
    text = LINE * 3 + "token=ghp_abcdefghijklmnopqrstuvwxyz0123456789"
    record = '{"a": "y", "b": [1, 2, {"c": null}]}'
    calls: dict[str, Callable[[], object]] = {
        "scrub_text": lambda: SCRUBBER.scrub_text(text),
        "scrub_value": lambda: SCRUBBER.scrub_value({"msg": text, "k": [text, 1]}),
        "StrMatcher": lambda: StrMatcher("[a-z]+@[a-z]+").is_match(text),
        "Field": lambda: (Field("IPV4").find_all(text), Field("MAC").scan(text, 0)),
        "LiteralSet": lambda: LiteralSet(["sshd", "mac"]).find_all(text),
        "Program": lambda: (
            Program.compile('a == "y"').eval(record),
            ProgramSet.compile(['a == "y"', 'a != "z"']).matching(record),
        ),
    }
    call = calls[name]
    for _ in range(1_000):
        call()
    before = resident_kib()
    for _ in range(6_000):
        call()
    grown = resident_kib() - before
    assert grown < 2_048, f"{name} grew {grown} KiB over 6000 calls"
