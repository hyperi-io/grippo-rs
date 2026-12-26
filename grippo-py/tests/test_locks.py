#  Project:   grippo
#  File:      grippo-py/tests/test_locks.py
#  Purpose:   No call waits for a lock while it stops the thread that has it, and no object leaks
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""A thread that waits for a lock with the GIL held stops every other thread.

Each case runs in a process of its own, because a hang here stops the whole interpreter and
no test could then report it.
"""

import gc
import subprocess
import sys
import weakref
from collections.abc import Callable
from typing import Any

import pytest
from grippo import Formats, ParsePlan, StrMatcher
from grippo.framing import Frame, frames
from grippo.record import LayerPlan

# Runs `work` in a second thread for as long as `look` runs here.
BESIDE = """
import sys
from threading import Thread
sys.setswitchinterval(1e-5)
busy = [True]
def beside(work, look, turns=3_000):
    def run():
        while busy:
            work()
    thread = Thread(target=run)
    thread.start()
    for _ in range(turns):
        look()
    busy.clear()
    thread.join()
"""

# Makes each garbage collection call `work`. Before 3.12 one can start at any new object.
FINALISED = """
import gc
def finalised(work):
    class Loop:
        def __init__(self):
            self.me = self
        def __del__(self):
            work()
            Loop()
    Loop()
    gc.set_threshold(1, 1, 1)
"""

CASES = {
    "a scanner's getters": """
from grippo.framing import Scanner
scanner, chunk = Scanner(), b"x" * 1_000_000 + b"\\n"
beside(lambda: scanner.feed(chunk), lambda: (scanner.held, scanner.consumed, scanner.discarding))
""",
    "a scanner two threads feed": """
from grippo.framing import Scanner
scanner, chunk = Scanner(), b"x" * 1_000_000 + b"\\n"
beside(lambda: scanner.feed(chunk), lambda: scanner.feed(b"y\\n"))
""",
    "a writer": """
from grippo.framing import Writer
writer, record = Writer(), b"x" * 1_000_000
beside(lambda: writer.frame(record), writer.finish)
""",
    "a transcoder": """
from grippo.charset import Transcoder
transcoder, chunk = Transcoder("windows-1252"), b"x" * 1_000_000
beside(lambda: transcoder.push(chunk), lambda: transcoder.charset)
""",
    "a framing plan's state": """
from grippo.framing import FrameState, FramingPlan
plan, state, chunk = FramingPlan({"kind": "stream"}), FrameState(), b"x" * 1_000_000 + b"\\n"
beside(lambda: plan.frame(chunk, state), lambda: plan.flush(state))
""",
    "a factory that asks for the formats": """
from grippo import Formats
formats = Formats.stock()
formats.register("mine", lambda record: None)
formats.register_factory("mine", lambda _: formats.formats() and (lambda record: {"a": "b"}))
assert formats.parser("mine").parse(b"x") == {"a": "b"}
""",
    "a factory that adds a format": """
from grippo import Formats
formats, asked = Formats.stock(), []
formats.register("mine", lambda record: None)
def factory(settings):
    asked.append(settings)
    formats.register("other", lambda record: None)
    return lambda record: {"a": "b"}
formats.register_factory("mine", factory)
assert "other" in formats and asked == [None]
assert formats.parser("mine").parse(b"x") == {"a": "b"}
assert asked == [None]
""",
    "a parser whose end asks for the formats": """
from grippo import Formats
formats, seen = Formats.stock(), []
class Parse:
    def __call__(self, record):
        return None
    def __del__(self):
        seen.append(len(formats))
formats.register("mine", Parse())
formats.register("mine", lambda record: None)
assert seen == [len(formats)]
""",
    "a grok error that asks for its library": """
from grippo.grok import GrokError, Library
library = Library.empty()
def init(self, *args):
    library.names()
    ValueError.__init__(self, *args)
GrokError.__init__ = init
try:
    library.add_json("{")
except GrokError:
    pass
else:
    raise SystemExit("the text isn't an object")
""",
    "a CSV reader that refuses a chunk": """
from grippo import ParseError
from grippo.format import CsvReader
reader = CsvReader({"header": ["a"]})
def bad():
    try:
        reader.feed(b'"x"y\\n', last=True)
    except ParseError:
        pass
beside(bad, bad, 20_000)
""",
    "a CSV reader and the garbage collector": """
from grippo.format import CsvReader
reader = CsvReader({"header": ["a"]})
finalised(lambda: reader.feed(b""))
for _ in range(20):
    assert reader.feed(b"x\\n" * 500) == [{"a": "x"}] * 500
""",
    "a Prometheus reader and the garbage collector": """
from grippo.format import PrometheusReader
reader = PrometheusReader()
reader.line("# TYPE up gauge")
finalised(lambda: reader.family)
kept = [reader.family for _ in range(2_000)]
assert all(family["name"] == "up" for family in kept)
""",
    "formats that change while they are collected": """
import gc
from grippo import Formats, ParsePlan
class Mine:
    def __init__(self):
        self.formats = Formats.stock()
        self.formats.register("mine", self.parse)
        self.formats.register_factory("made", lambda settings: self.parse)
        self.plan = ParsePlan("mine > made", {"made": {}}, formats=self.formats)
    def parse(self, record):
        return {"a": "b"}
mine, plans = Mine(), []
def change():
    mine.formats.register("mine", mine.parse)
    plans[:] = [ParsePlan("mine", formats=mine.formats), Mine().plan]
    assert mine.plan.parse(b"x").fields == {"a": "b"}
beside(change, gc.collect, 200)
gc.collect()
assert [plan.parse(b"x").fields for plan in plans] == [{"a": "b"}] * 2
""",
    "a call that runs while its plan is collected": """
import gc
from grippo import Formats, ParsePlan
class Mine:
    def parse(self, record):
        gc.collect()
        return {"a": self.word}
def once():
    mine = Mine()
    mine.word, formats = "b" * 9, Formats.stock()
    formats.register("mine", mine.parse)
    mine.plan = ParsePlan("mine", formats=formats)
    assert mine.plan.parse(b"x" * 5_000).fields == {"a": "b" * 9}
beside(once, once, 50)
""",
    "formats that outlive the interpreter": """
import grippo
from grippo import Formats, ParsePlan
class Mine:
    def parse(self, record):
        return {"a": "b"}
mine, formats = Mine(), Formats.stock()
formats.register("mine", mine.parse)
formats.register_factory("made", lambda settings: mine.parse)
mine.plan = grippo.kept = ParsePlan("mine > made", {"made": {}}, formats=formats)
mine.formats = formats
""",
}


@pytest.mark.parametrize("code", CASES.values(), ids=CASES)
def test_a_lock_is_never_waited_for_by_the_thread_that_stops_its_holder(
    code: str,
) -> None:
    done = subprocess.run(
        [sys.executable, "-c", f"{BESIDE}{FINALISED}{code}\nprint('done')"],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )
    assert (done.returncode, done.stdout, done.stderr) == (0, "done\n", "")


class Text(str):
    """A text that can hold what was found in it."""


class Source:
    """A source that keeps the frames read from it."""

    kept: Any

    def read(self, size: int) -> bytes:
        return b""


def match_and_text() -> object:
    text = Text("a1")
    text.kept = StrMatcher("1").search(text)
    return text


def result_in_its_own_fields() -> object:
    holder = Text("x")
    result = ParsePlan("ndjson").parse(b'{"a": 1}')
    result.fields["me"] = (result, holder)
    return holder


def frames_of_their_source() -> object:
    source = Source()
    source.kept = frames(source)
    return source


def decoded_frames_of_their_source() -> object:
    source = Source()
    source.kept = frames(source, encoding="utf16le")
    return source


class Raw(bytes):
    """Bytes that can hold the frame made of them."""


def frame_of_its_own_bytes() -> object:
    raw, holder = Raw(b"a"), Text("x")
    raw.kept = (Frame(raw), holder)
    return holder


def frame_inside_its_own_context() -> object:
    raw, holder = Raw(b"a"), Text("x")
    raw.kept = (Frame(b"b", {"scope": raw}), holder)
    return holder


class Mine:
    """An object with a parser of its own, which can keep what the parser is registered in."""

    kept: Any

    def parse(self, record: bytes) -> dict[str, str]:
        return {"a": "b"}

    def build(self, settings: object) -> Callable[[bytes], dict[str, str]]:
        return self.parse


def registered() -> tuple[Mine, Formats]:
    mine, formats = Mine(), Formats.stock()
    formats.register("mine", mine.parse, detect=["MINE "])
    formats.register_factory("made", mine.build)
    return mine, formats


def formats_of_their_parser() -> object:
    mine, mine.kept = registered()
    return mine


def plans_of_their_parser() -> object:
    mine, formats = registered()
    mine.kept = [
        ParsePlan("mine", formats=formats),
        ParsePlan("auto", formats=formats),
        ParsePlan("made > made:other", {"made:other": {"a": 1}}, formats=formats),
    ]
    return mine


def parsers_of_their_parser() -> object:
    mine, formats = registered()
    mine.kept = (
        formats.parser("mine"),
        formats.parser("made", {"a": 1}),
        LayerPlan("mine", formats=formats),
        formats,
    )
    return mine


def factory_in_place_of_its_parser() -> object:
    mine, mine.kept = registered()
    mine.kept.register("made", mine.parse)
    mine.kept.register_factory("made", mine.build)
    return mine


OWNERS: list[Mine] = []
SHARED = Formats.stock()
SHARED.register_factory("made", lambda settings: OWNERS[-1].parse)


def plan_of_formats_that_live_on() -> object:
    OWNERS.append(Mine())
    OWNERS[-1].kept = ParsePlan("made", {"made": {}}, formats=SHARED)
    return OWNERS.pop()


@pytest.mark.parametrize(
    "made",
    [
        formats_of_their_parser,
        plans_of_their_parser,
        parsers_of_their_parser,
        factory_in_place_of_its_parser,
        plan_of_formats_that_live_on,
        match_and_text,
        result_in_its_own_fields,
        frames_of_their_source,
        decoded_frames_of_their_source,
        frame_of_its_own_bytes,
        frame_inside_its_own_context,
    ],
)
def test_an_object_that_holds_itself_is_collected(made: Callable[[], object]) -> None:
    left = weakref.ref(made())
    gc.collect()
    assert left() is None


def test_a_parser_lives_while_anything_can_run_it() -> None:
    mine, formats = registered()
    left, plan = weakref.ref(mine), ParsePlan("mine", formats=formats)
    parser, made = formats.parser("mine"), ParsePlan("made", formats=formats)
    mine.kept = [formats, plan, parser, made, ParsePlan("auto", formats=formats)]
    del mine, formats
    record = b"MINE x"
    for held in (parser, made, plan):
        gc.collect()
        got = held.parse(record)
        assert (got if isinstance(got, dict) else got.fields) == {"a": "b"}
    del plan, parser, held
    gc.collect()
    assert made.parse(record).fields == {"a": "b"}
    del made
    gc.collect()
    assert left() is None


class Factory:
    """A factory whose parsers don't keep it."""

    def build(self, settings: object) -> Callable[[bytes], dict[str, str]]:
        return lambda record: {"a": "b"}


def test_a_parser_does_not_keep_the_factory_that_made_it() -> None:
    made, formats = Factory(), Formats.stock()
    factory = weakref.ref(made)
    # One name has a parser ready, which its factory's first one replaces.
    formats.register("ready", lambda record: None)
    formats.register_factory("ready", made.build)
    formats.register_factory("made", made.build)
    kept = (
        ParsePlan("ready", formats=formats),
        ParsePlan("made", formats=formats),
        ParsePlan("made", {"made": {}}, formats=formats),
        LayerPlan("made", formats=formats),
        formats.parser("ready"),
    )
    del made, formats
    gc.collect()
    assert factory() is None
    assert [plan.parse(b"x").fields for plan in kept[:3]] == [{"a": "b"}] * 3


def test_a_replaced_parser_goes_once_no_plan_runs_it() -> None:
    mine, formats = registered()
    left = weakref.ref(mine)
    other, plan = (
        ParsePlan("ndjson", formats=formats),
        ParsePlan("mine", formats=formats),
    )
    formats.register("mine", lambda record: None, detect=["MINE "])
    formats.register_factory("made", lambda settings: lambda record: None)
    del mine
    assert plan.parse("MINE x").fields == {"a": "b"}
    del plan
    assert left() is None
    assert other.parse('{"a": 1}').fields == {"a": 1}
