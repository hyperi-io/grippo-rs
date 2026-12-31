#  Project:   grippo
#  File:      grippo-py/tests/test_places.py
#  Purpose:   A read from an index of a text that isn't ASCII: the place it finds, and what it counts
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""A character's byte is counted from the place last asked about, so a loop of reads is linear.

`re` is the reference for the places. The counts are of characters, not of time.
"""

import random
import re
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest
from grippo import Field, StrMatcher
from grippo import re as grippo_re
from grippo._grippo import _counted_characters

LINE = "caf\u00e9=12 \u20ac9,50 \U0001f600 na\u00efve user\u2028 ok 10.0.0.1 "
SIZES = [400, 4_000, 40_000]
WORD = re.compile(r"\w+")
OURS = StrMatcher(r"\w+", dialect="python")
BOTH = pytest.mark.parametrize(
    ("mine", "theirs"),
    [(OURS, WORD), (grippo_re.compile("user|ok"), re.compile("user|ok"))],
    ids=["StrMatcher", "grippo.re"],
)


def text_of(size: int, line: str = LINE) -> str:
    return (line * (size // len(line) + 1))[:size]


def tokens(pattern: Any, text: str, *end: int) -> list[tuple[int, int]]:
    at, spans = 0, []
    while found := pattern.search(text, at, *end):
        spans.append(found.span())
        at = found.end()
    return spans


def expected(pattern: Any, text: str, *end: int) -> list[tuple[int, int]]:
    return [m.span() for m in pattern.finditer(text, 0, *end)]


def ints(text: str) -> list[tuple[int, int]]:
    scan = Field("INT").scan
    ends = ((at, scan(text, at)) for at in range(len(text)))
    return [(at, end) for at, end in ends if end is not None]


@BOTH
@pytest.mark.parametrize("size", SIZES)
@pytest.mark.parametrize("cut", [None, 0, 200], ids=["open", "endpos", "inner endpos"])
def test_a_loop_of_searches_counts_the_text_a_fixed_number_of_times(
    mine: Any, theirs: Any, size: int, cut: int | None
) -> None:
    text = text_of(size)
    end = () if cut is None else (size - cut,)
    before = _counted_characters()
    assert tokens(mine, text, *end) == expected(theirs, text, *end)
    assert size // 2 < _counted_characters() - before <= 64 * size


@pytest.mark.parametrize("size", SIZES)
def test_a_loop_of_scans_counts_the_text_a_fixed_number_of_times(size: int) -> None:
    text = text_of(size)
    before = _counted_characters()
    found = ints(text)
    assert size // 2 < _counted_characters() - before <= 64 * size
    assert found[:3] == [(5, 7), (6, 7), (9, 10)]


@pytest.mark.parametrize("size", SIZES)
# A list of texts is matched in a slice of the text, which counts nothing.
@pytest.mark.parametrize(("pattern", "least"), [("user|ok", 0), ("[0-9]+", 1)])
def test_a_match_at_each_index_counts_the_text_a_fixed_number_of_times(
    pattern: str, least: int, size: int
) -> None:
    text = text_of(size)
    mine, theirs = (module.compile(pattern) for module in (grippo_re, re))
    before = _counted_characters()
    found = [at for at in range(size) if mine.match(text, at)]
    assert least * size // 2 <= _counted_characters() - before <= 64 * size
    assert found == [at for at in range(size) if theirs.match(text, at)]


def test_two_texts_read_in_turn_each_keep_their_place() -> None:
    texts = [text_of(20_000, line) for line in (LINE, LINE[3:])]
    places, spans = [0] * 2, [[] for _ in texts]
    before = _counted_characters()
    for _ in range(3_000):
        for i, text in enumerate(texts):
            if found := OURS.search(text, places[i]):
                spans[i].append(found.span())
                places[i] = found.end()
    assert 20_000 < _counted_characters() - before <= 64 * 40_000
    assert spans == [expected(WORD, text)[:3_000] for text in texts]


def test_a_place_asked_for_again_counts_the_match_alone() -> None:
    text = text_of(4_000)
    first = OURS.search(text, 1_500, 2_500)
    before = _counted_characters()
    assert OURS.search(text, 1_500, 2_500).span() == first.span()
    assert _counted_characters() - before == first.end() - 1_500


def test_any_order_of_places_agrees_with_re() -> None:
    draw = random.Random(7)
    for size in (1, 60, 129, 300, 5_000):
        text = text_of(size)
        for _ in range(400):
            pos, end = draw.randint(-2, size + 2), draw.randint(-2, size + 2)
            ours, theirs = OURS.search(text, pos, end), WORD.search(text, pos, end)
            assert (ours and ours.span()) == (theirs and theirs.span()), (pos, end)


DIGIT = StrMatcher("0")
# Each reads the "0" at index 201 of a run of "\u00e90".
READS: dict[str, Callable[[str], object]] = {
    "scan": lambda text: Field("INT").scan(text, 201) == 202,
    "search": lambda text: DIGIT.search(text, 201).span() == (201, 202),
    "finditer": lambda text: next(DIGIT.finditer(text, 201)).span() == (201, 202),
}


@pytest.mark.parametrize("read", READS.values(), ids=READS)
def test_a_text_at_a_freed_ones_address_keeps_no_place_of_it(
    read: Callable[[str], object],
) -> None:
    others = [text_of(1_000), text_of(1_000, LINE[::-1])]
    reused = 0
    for size in range(400, 3_000):
        # The two texts have the same stored bytes, so one hash, and as much UTF-8.
        freed = "\u30e9" * size
        address = id(freed)
        assert Field("INT").scan(freed, 201) is None
        assert OURS.search(freed, 201).span() == (201, size)
        del freed
        # A text just searched is held, so its address is not free.
        assert id("\u00e90" * size) != address
        for other in others:
            OURS.search(other, 500)
        # A free-threaded build gives a freed block out again once its page has no other.
        texts = ["\u00e90" * size for _ in range(200)]
        text = next((text for text in texts if id(text) == address), None)
        if text is None:
            continue
        assert read(text)
        reused += 1
        if reused == 3:
            return
    raise AssertionError(f"an address came back {reused} times")


def test_a_thread_that_ends_lets_its_texts_go() -> None:
    text = text_of(2_000)
    count = sys.getrefcount(text)
    threads = [threading.Thread(target=OURS.search, args=(text, 900)) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    threads.clear()
    del thread
    until = time.monotonic() + 10
    while sys.getrefcount(text) != count and time.monotonic() < until:
        # A reference an ended thread let go is dropped by a later call.
        OURS.search("a", 0)
        time.sleep(0.01)
    assert sys.getrefcount(text) == count


@pytest.mark.parametrize("where", ["main", "a thread that ended", "a daemon thread"])
def test_a_process_may_exit_while_a_text_is_held(where: str) -> None:
    run = {
        "main": "search()",
        "a thread that ended": "t = Thread(target=search); t.start(); t.join()",
        "a daemon thread": (
            "done = Event()\n"
            "def held():\n    search()\n    done.set()\n    Event().wait()\n"
            "Thread(target=held, daemon=True).start()\ndone.wait()"
        ),
    }[where]
    code = (
        "from threading import Event, Thread\n"
        "from grippo import StrMatcher\n"
        "text = 'caf\\u00e9 ' * 500\n"
        "def search():\n    assert StrMatcher('a').search(text, 1000)\n"
        f"{run}\nprint('done')"
    )
    done = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )
    assert (done.returncode, done.stdout, done.stderr) == (0, "done\n", "")


def test_a_subclass_with_its_own_length_and_hash_reads_as_its_text() -> None:
    class Odd(str):
        __slots__ = ()

        def __len__(self) -> int:
            return 3

        def __hash__(self) -> int:
            return 7

        __eq__ = str.__eq__

    for line in (LINE, LINE[::-1]):
        text = text_of(1_000, line)
        found = OURS.search(Odd(text), 500)
        assert found.span() == WORD.search(text, 500).span()
        assert Field("INT").scan(Odd(text), 500) == Field("INT").scan(text, 500)
        for limit in (0, 2):
            assert OURS.split(Odd(text), limit) == WORD.split(text, limit)
            swapped = OURS.sub(lambda m: m.group()[::-1], Odd(text), limit)
            assert swapped == WORD.sub(lambda m: m.group()[::-1], text, limit)


def test_bytes_with_a_length_of_their_own_split_whole() -> None:
    class Odd(bytes):
        __slots__ = ()

        def __len__(self) -> int:
            return 3

    commas = StrMatcher(",")
    assert commas.split(Odd(b"one,two,three")) == [b"one", b"two", b"three"]
    assert commas.sub(lambda _: b";", Odd(b"one,two,three")) == b"one;two;three"


@BOTH
def test_a_text_with_a_lone_surrogate_reads_from_an_index(
    mine: Any, theirs: Any
) -> None:
    text = text_of(1_000).replace("na", "\udce9a")
    count = sys.getrefcount(text)
    assert tokens(mine, text) == expected(theirs, text)
    assert expected(grippo_re.compile(theirs.pattern), text) == expected(theirs, text)
    scan = Field("INT").scan
    plain = text.replace("\udce9", "\ufffd")
    assert [scan(text, at) for at in range(1_000)] == [
        scan(plain, at) for at in range(1_000)
    ]
    assert sys.getrefcount(text) == count


@BOTH
def test_threads_that_share_a_text_find_the_same_places(mine: Any, theirs: Any) -> None:
    texts = [text_of(4_000), text_of(4_000, LINE[::-1])]
    wanted = [expected(theirs, text) for text in texts]
    start, wrong = threading.Barrier(8), []

    def run(turn: int) -> None:
        start.wait()
        for i in range(6):
            which = (turn + i) % 2
            if tokens(mine, texts[which]) != wanted[which]:
                wrong.append((turn, i))

    threads = [threading.Thread(target=run, args=(turn,)) for turn in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not wrong
