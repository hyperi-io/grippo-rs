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
from grippo import ParsePlan, StrMatcher
from grippo.framing import Frame, frames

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


@pytest.mark.parametrize(
    "made",
    [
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
