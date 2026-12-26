#  Project:   grippo
#  File:      grippo-py/tests/test_framing.py
#  Purpose:   grippo.framing answers what the Rust framing API answers over the corpus
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`tests/fixtures/py_parity_framing.json` holds the Rust side, written by
`crates/grippo/tests/py_parity_framing.rs`, which fails when the file goes stale.
Each digest covers one corpus file, in the order the golden lists them.
"""

import hashlib
import io
import json
import pickle
import struct
import threading
from collections.abc import Callable, Iterator

import pytest
from _corpus import FIXTURES, committed_files
from grippo import GrippoError
from grippo.framing import (
    CutFrame,
    Frame,
    FrameError,
    FrameState,
    FramingPlan,
    MalformedFrame,
    OversizeFrame,
    Scanner,
    WriteError,
    Writer,
    frames,
    write_frames,
)

GOLDEN = json.loads((FIXTURES / "py_parity_framing.json").read_text(encoding="utf-8"))
DIGESTS = GOLDEN["digests"]


def corpus() -> list[tuple[str, bytes]]:
    files = [(f.key, f.read()) for f in committed_files(GOLDEN["tags"])]
    return [(key, raw) for key, raw in files if len(raw) <= GOLDEN["max_file"]]


FILES = corpus()


class Feed:
    """Digest input: each part written with its length, as the Rust side does."""

    def __init__(self) -> None:
        self.sha = hashlib.sha256()

    def bytes(self, part: bytes) -> None:
        self.sha.update(struct.pack("<Q", len(part)))
        self.sha.update(part)

    def number(self, n: int) -> None:
        self.sha.update(struct.pack("<Q", n))

    def hexdigest(self) -> str:
        return self.sha.hexdigest()[:8]


def digest_item(feed: Feed, item: object) -> None:
    if isinstance(item, bytes):
        feed.number(0)
        feed.bytes(item)
    elif isinstance(item, OversizeFrame):
        feed.number(1)
        feed.number(item.len)
        feed.number(int(item.cut))
        feed.number(int(item.head is not None))
        feed.bytes(item.head or b"")
    elif isinstance(item, MalformedFrame):
        feed.number(2)
        feed.number(item.offset)
        feed.bytes(item.reason.encode())
    else:
        assert isinstance(item, CutFrame)
        feed.number(3)
        feed.number(item.len)


def digest_items(items: list[object]) -> str:
    feed = Feed()
    for item in items:
        digest_item(feed, item)
    return feed.hexdigest()


def streams(name: str) -> list[tuple[str, bytes]]:
    """Return the files as stream setting `name` reads them."""
    if name != "json_seq":
        return FILES
    # A JSON sequence has an RS before each line.
    return [
        (key, b"".join(b"\x1e" + line for line in io.BytesIO(raw)))
        for key, raw in FILES
    ]


def whole(settings: dict[str, object], raw: bytes) -> list[object]:
    scanner = Scanner(**settings)
    return [*scanner.feed(raw), *scanner.feed(b"", eof=True)]


def chunked(settings: dict[str, object], raw: bytes, size: int) -> list[object]:
    scanner = Scanner(**settings)
    items: list[object] = []
    for at in range(0, len(raw), size):
        items.extend(scanner.feed(raw[at : at + size]))
    items.extend(scanner.feed(b"", eof=True))
    return items


def read_back(settings: dict[str, object], raw: bytes) -> list[object]:
    return list(frames(io.BytesIO(raw), **settings))


def test_the_golden_covers_the_files_read() -> None:
    keys = Feed()
    for key, _ in FILES:
        keys.bytes(key.encode())
    assert (len(FILES), keys.hexdigest()) == (GOLDEN["files"], GOLDEN["files_sha"])


@pytest.mark.parametrize("name", sorted(GOLDEN["streams"]))
def test_the_scanner_digests_as_rust_does(name: str) -> None:
    settings = GOLDEN["streams"][name]
    for (key, raw), want in zip(streams(name), DIGESTS["scanner"][name], strict=True):
        assert digest_items(whole(settings, raw)) == want, key
        assert digest_items(chunked(settings, raw, 997)) == want, key
        assert digest_items(read_back(settings, raw)) == want, key


@pytest.mark.parametrize("name", sorted(GOLDEN["streams"]))
def test_a_stream_frames_alike_at_every_read_size(name: str) -> None:
    settings = GOLDEN["streams"][name]
    for key, raw in streams(name):
        if len(raw) > 3000:
            continue
        want = whole(settings, raw)
        for size in (1, 5, 64):
            assert chunked(settings, raw, size) == want, (key, size)


@pytest.mark.parametrize(
    "split", ["lf", "nul", "octet_counted", "json_concat", "json_seq", "json_array"]
)
def test_the_writer_digests_as_rust_does(split: str) -> None:
    for (key, raw), want in zip(FILES, DIGESTS["writer"][split], strict=True):
        writer = Writer(split)
        feed = Feed()
        out = b""
        for record in (i for i in whole({}, raw) if isinstance(i, bytes)):
            try:
                framed = writer.frame(record)
            except WriteError as e:
                feed.bytes(str(e).encode())
            else:
                out += framed
                feed.bytes(framed)
        out += writer.finish()
        feed.bytes(out)
        assert feed.hexdigest() == want, key


def plan_digest(
    feed: Feed, frames_made: list[Frame], error: GrippoError | None
) -> None:
    feed.number(len(frames_made))
    for frame in frames_made:
        feed.bytes(frame.bytes)
    feed.bytes(str(error).encode() if error else b"")


def run_plan(step: Callable[[], list[Frame]], feed: Feed) -> None:
    try:
        made = step()
    except FrameError as e:
        plan_digest(feed, e.frames, e)
    else:
        plan_digest(feed, made, None)


@pytest.mark.parametrize("name", sorted(DIGESTS["plan"]))
def test_the_plan_digests_as_rust_does(name: str) -> None:
    kind = "w3c" if name == "w3c_lines" else name
    plan = FramingPlan({"kind": kind})
    for (key, raw), want in zip(FILES, DIGESTS["plan"][name], strict=True):
        state = FrameState()
        feed = Feed()
        if name == "w3c_lines":
            inputs = [line.removesuffix(b"\r") for line in raw.split(b"\n")]
        else:
            inputs = [raw]
        for chunk in inputs:
            run_plan(lambda c=chunk, s=state: plan.frame(c, s), feed)
        run_plan(lambda s=state: plan.finish(s), feed)
        assert feed.hexdigest() == want, key


# Stream settings, the bytes in, and the items out.
SCANS = [
    ("lf", [b"a\nb\r\n\nc"], [b"a", b"b"], b"c"),
    ("lf", [b"a\r\nb\n"], [b"a", b"b"], b""),
    ("nul", [b"a\0b\0c"], [b"a", b"b"], b"c"),
    ("json_concat", [b'{"a":1}[2]', b" 3 "], [b'{"a":1}', b"[2]", b"3"], b""),
    ("json_array", [b'[1, {"a": 2}', b"]"], [b"1", b'{"a": 2}'], b""),
]


@pytest.mark.parametrize(("split", "chunks", "records", "tail"), SCANS)
def test_a_scanner_frames_the_chunks_it_is_fed(
    split: str, chunks: list[bytes], records: list[bytes], tail: bytes
) -> None:
    scanner = Scanner(split)
    got: list[object] = []
    for chunk in chunks:
        got.extend(scanner.feed(chunk))
    assert got == records
    assert scanner.held == len(tail)
    got.extend(scanner.feed(b"", eof=True))
    assert got == records + ([tail] if tail else [])


def test_octet_counted_frames_are_read_across_chunks() -> None:
    scanner = Scanner("octet_counted")
    assert scanner.feed(b"15 <13>hello w") == []
    assert scanner.held == 14
    assert scanner.feed(b"orld<14>bye\n") == [b"<13>hello world", b"<14>bye"]
    assert (scanner.consumed, scanner.held) == (26, 0)


def test_a_scanner_reads_str_and_bytearray_and_drops_a_bom() -> None:
    assert Scanner().feed("a\nb\n") == [b"a", b"b"]
    assert Scanner().feed(bytearray(b"a\nb\n")) == [b"a", b"b"]
    assert Scanner().feed(b"\xef\xbb\xbfa\n") == [b"a"]
    assert Scanner(strip_bom=False).feed(b"\xef\xbb\xbfa\n") == [b"\xef\xbb\xbfa"]
    assert Scanner(carriage_returns="keep").feed(b"a\r\n") == [b"a\r"]


def test_an_oversize_frame_is_an_item_not_an_error() -> None:
    scanner = Scanner(max_bytes=4, keep_head=3)
    items = scanner.feed(b"abcdefghij")
    assert items == [] and scanner.discarding
    items = scanner.feed(b"kl\nok\n")
    assert items == [OversizeFrame(13, False, b"abc"), b"ok"]
    assert not scanner.discarding
    cut = Scanner(max_bytes=4).feed(b"abcdefghij", eof=True)
    assert cut == [OversizeFrame(10, False, None)]


def test_malformed_json_and_a_cut_array_are_items() -> None:
    assert [type(i) for i in Scanner("json_array").feed(b"x[1,2", eof=True)] == [
        MalformedFrame
    ]
    items = Scanner("json_array").feed(b'[1,{"a":', eof=True)
    assert items[0] == b"1"
    assert isinstance(items[-1], CutFrame)
    cut = Scanner("json_concat").feed(b'{"a":', eof=True)
    assert cut == [CutFrame(5)]


def test_msgpack_limits_drop_the_rest_of_the_stream_at_the_value_past_them() -> None:
    """A value with more containers or values than the limits allow is malformed."""
    nested = b"\x91\x91\xc0"
    # The third container opens at offset 5, after the 3 bytes of the first value.
    items = Scanner("msgpack", max_depth=2).feed(nested + b"\x91\x91\x91\xc0" + b"\xc0")
    assert items[0] == nested
    assert isinstance(items[1], MalformedFrame) and items[1].offset == 5
    assert len(items) == 2
    # Past the default 64 only a higher limit frames it.
    deep = b"\x91" * 100 + b"\xc0"
    assert Scanner("msgpack", max_depth=100).feed(deep) == [deep]
    (bad,) = Scanner("msgpack").feed(deep)
    assert isinstance(bad, MalformedFrame) and bad.offset == 64
    # A value is its own count and every item of every array and map in it.
    items = Scanner("msgpack", max_values=3).feed(b"\x92\x01\x02\x93\x01\x02\x03\xc0")
    assert items[0] == b"\x92\x01\x02"
    assert isinstance(items[1], MalformedFrame) and items[1].offset == 3
    assert len(items) == 2
    # A header that declares more is refused before its items arrive.
    (bad,) = Scanner("msgpack", max_values=1000).feed(b"\xdd\xff\xff\xff\xff")
    assert isinstance(bad, MalformedFrame) and bad.offset == 0


def test_msgpack_limits_reach_the_writer_and_the_file_readers() -> None:
    writer = Writer("msgpack", max_values=3)
    assert writer.frame(b"\x92\x01\x02") == b"\x92\x01\x02"
    with pytest.raises(WriteError):
        writer.frame(b"\x93\x01\x02\x03")
    out = io.BytesIO()
    with pytest.raises(WriteError):
        write_frames([b"\x91\x91\xc0"], out, "msgpack", max_depth=1)
    stream = b"\x92\x01\x02\x91\x01"
    assert list(frames(io.BytesIO(stream), "msgpack", max_values=3)) == [
        b"\x92\x01\x02",
        b"\x91\x01",
    ]
    (bad,) = frames(io.BytesIO(b"\x93\x01\x02\x03"), "msgpack", max_values=3)
    assert isinstance(bad, MalformedFrame)


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: Scanner("tab"), ValueError),
        (lambda: Scanner(max_bytes=-1), OverflowError),
        (lambda: Scanner(carriage_returns="drop"), ValueError),
        (lambda: Scanner(encoding="utf16le"), ValueError),
        (lambda: Writer(encoding="bom"), ValueError),
        (lambda: Scanner().feed(5), TypeError),
        (lambda: frames(object()), TypeError),
    ],
)
def test_a_bad_argument_raises(call: Callable[[], object], error: type) -> None:
    with pytest.raises(error):
        call()


WRITES = [
    ("lf", [b"a", b"b c"], b"a\nb c\n"),
    ("nul", [b"a", b"b"], b"a\0b\0"),
    ("octet_counted", [b"<13>hello world"], b"15 <13>hello world"),
    ("json_concat", [b'{"a":1}', b"2"], b'{"a":1}\n2\n'),
    ("json_seq", [b"[1]"], b"\x1e[1]\n"),
    ("json_array", [b'{"a":1}', b"2"], b'[{"a":1},2]'),
    ("json_array", [], b"[]"),
]


@pytest.mark.parametrize(("split", "records", "stream"), WRITES)
def test_a_writer_frames_what_a_scanner_reads_back(
    split: str, records: list[bytes], stream: bytes
) -> None:
    writer = Writer(split)
    out = b"".join(writer.frame(r) for r in records) + writer.finish()
    assert out == stream
    sink = io.BytesIO()
    write_frames(records, sink, split)
    assert sink.getvalue() == stream
    assert list(frames(io.BytesIO(stream), split)) == records


REFUSED = [
    ("lf", b"a\nb", "delimiter", {}),
    ("lf", b"", "empty", {}),
    ("lf", b"a\r", "carriage_return", {}),
    ("nul", b"a\0b", "delimiter", {}),
    ("octet_counted", b"hello", "not_counted", {}),
    ("json_array", b"1 2", "not_one_value", {}),
    ("json_concat", b"{", "not_one_value", {}),
    ("lf", b"\xef\xbb\xbfa", "byte_order_mark", {}),
    ("lf", b"abcd", "too_long", {"max_bytes": 3}),
]


@pytest.mark.parametrize(("split", "record", "kind", "settings"), REFUSED)
def test_a_writer_refuses_a_record_that_would_not_read_back(
    split: str, record: bytes, kind: str, settings: dict[str, int]
) -> None:
    with pytest.raises(WriteError) as caught:
        Writer(split, **settings).frame(record)
    assert caught.value.kind == kind
    assert isinstance(caught.value, GrippoError | ValueError)
    sink = io.BytesIO()
    with pytest.raises(WriteError):
        write_frames([record], sink, split, **settings)
    assert sink.getvalue() == b""


def test_write_frames_writes_the_records_before_a_refused_one() -> None:
    sink = io.BytesIO()
    with pytest.raises(WriteError):
        write_frames([b"a", b"b\nc", b"d"], sink)
    assert sink.getvalue() == b"a\n"


class ShortWrites(io.RawIOBase):
    """A file object that takes 3 bytes a write."""

    def __init__(self) -> None:
        self.data = b""

    def writable(self) -> bool:
        return True

    def write(self, data: bytes) -> int:
        self.data += bytes(data[:3])
        return min(3, len(data))


def test_write_frames_follows_short_writes_and_takes_a_text_file() -> None:
    sink = ShortWrites()
    write_frames([b"abcdef", b"gh"], sink)
    assert sink.data == b"abcdef\ngh\n"
    text = io.StringIO()
    write_frames(["x", "y"], text)
    assert text.getvalue() == "x\ny\n"
    with pytest.raises(TypeError, match="not one str"):
        write_frames("xy", text)


class Flaky(io.RawIOBase):
    """A file object whose first read raises."""

    def __init__(self, data: bytes) -> None:
        self.data, self.failed = data, False

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if not self.failed:
            self.failed = True
            raise OSError("disk went away")
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk


def test_frames_reads_a_file_object_and_surfaces_its_errors() -> None:
    it = frames(Flaky(b"a\nb\n"))
    assert iter(it) is it
    with pytest.raises(OSError, match="disk went away"):
        next(it)
    assert list(it) == [b"a", b"b"]
    assert list(frames(io.StringIO("é\nb\n"))) == ["é".encode(), b"b"]


class Slow:
    """A source whose reads time out between two chunks."""

    def __init__(self, error: type[OSError], codec: str) -> None:
        self.steps = ["a\nb", error, error, error, "c\n", ""]
        self.codec = codec

    def read(self, size: int) -> bytes:
        step = self.steps.pop(0)
        if isinstance(step, str):
            return step.encode(self.codec)
        raise step


@pytest.mark.parametrize(
    ("encoding", "codec"), [(None, "utf-8"), ("utf16le", "utf-16-le")]
)
@pytest.mark.parametrize("error", [TimeoutError, BlockingIOError])
def test_a_source_that_times_out_again_and_again_never_ends(
    error: type[OSError], encoding: str | None, codec: str
) -> None:
    it = frames(Slow(error, codec), encoding=encoding)
    assert next(it) == b"a"
    for _ in range(3):
        with pytest.raises(error):
            next(it)
    assert list(it) == [b"bc"]


class Steps:
    """A source whose reads give or raise each of `steps`, then the end."""

    def __init__(self, *steps: object) -> None:
        self.steps = list(steps)

    def read(self, size: int) -> object:
        step = self.steps.pop(0) if self.steps else b""
        if isinstance(step, type):
            raise step
        return step


@pytest.mark.parametrize(
    ("encoding", "codec"), [(None, "utf-8"), ("utf16le", "utf-16-le")]
)
def test_a_read_that_gives_none_has_nothing_yet(
    encoding: str | None, codec: str
) -> None:
    data = "a\nb\u00e9\n".encode(codec)
    cut = len(data) - len("\n".encode(codec)) - 1
    it = frames(Steps(data[:cut], None, None, None, data[cut:]), encoding=encoding)
    assert next(it) == b"a"
    for _ in range(3):
        with pytest.raises(BlockingIOError, match="nothing to read yet"):
            next(it)
    assert list(it) == ["b\u00e9".encode()]


@pytest.mark.parametrize("error", [OSError, InterruptedError])
def test_a_decoded_source_that_fails_twice_never_ends(error: type[OSError]) -> None:
    le = "utf-16-le"
    steps = Steps("a\nb".encode(le), error, error, "c\n".encode(le))
    it = frames(steps, encoding="utf16le")  # type: ignore[arg-type]
    assert next(it) == b"a"
    for _ in range(2):
        with pytest.raises(error):
            next(it)
    assert list(it) == [b"bc"]


def test_a_decoded_source_gives_bytes() -> None:
    it = frames(io.StringIO("A\n"), encoding="utf16le")
    with pytest.raises(TypeError, match="with an encoding gives bytes, not str"):
        next(it)
    with pytest.raises(TypeError, match="gives bytes, not str"):
        frames(io.StringIO("A\n"), encoding="bom").rest()


@pytest.mark.parametrize(
    ("encoding", "codec"), [(None, "utf-8"), ("utf16le", "utf-16-le")]
)
def test_rest_keeps_what_it_read_when_a_read_fails(
    encoding: str | None, codec: str
) -> None:
    one, two, three = (text.encode(codec) for text in ("a\nb\nc", "d\ne", "\n"))
    it = frames(Steps(one, TimeoutError, two, None, three), encoding=encoding)
    with pytest.raises(TimeoutError):
        it.rest()
    with pytest.raises(BlockingIOError):
        it.rest()
    assert next(it) == b"a"
    assert it.rest() == [b"b", b"cd", b"e"]
    assert it.rest() == []


@pytest.mark.parametrize(
    ("data", "kwargs"),
    [
        (b"a\nb\nc", {}),
        (b"", {}),
        (b"abcdef\nok\n", {"max_bytes": 4}),
        (b"{}  x", {"split": "json_concat"}),
        ("é\n".encode("utf-16-le"), {"encoding": "utf16le"}),
    ],
)
def test_rest_gives_what_iterating_gives(
    data: bytes, kwargs: dict[str, object]
) -> None:
    assert frames(io.BytesIO(data), **kwargs).rest() == list(  # type: ignore[arg-type]
        frames(io.BytesIO(data), **kwargs)  # type: ignore[arg-type]
    )


def test_rest_takes_up_after_next_and_keeps_frames_when_the_source_fails() -> None:
    it = frames(io.BytesIO(b"a\nb\nc\n"))
    assert next(it) == b"a"
    assert it.rest() == [b"b", b"c"]
    assert it.rest() == []
    flaky = frames(Flaky(b"a\nb\n"))
    with pytest.raises(OSError, match="disk went away"):
        flaky.rest()
    assert flaky.rest() == [b"a", b"b"]


@pytest.mark.parametrize(
    ("encoding", "bom"),
    [("utf16le", b"\xff\xfe"), ("utf16be", b"\xfe\xff"), ("bom", b"\xff\xfe")],
)
def test_frames_decodes_a_stream_that_is_not_utf8(encoding: str, bom: bytes) -> None:
    text = "café ok\nsecond €\n"
    codec = "utf-16-be" if encoding == "utf16be" else "utf-16-le"
    raw = bom + text.encode(codec)
    assert list(frames(io.BytesIO(raw), encoding=encoding)) == [
        b"caf\xc3\xa9 ok",
        b"second \xe2\x82\xac",
    ]


def test_frames_gives_oversize_and_malformed_items() -> None:
    items = list(frames(io.BytesIO(b"abcdef\nok\n"), max_bytes=4))
    assert items == [OversizeFrame(7, False, None), b"ok"]
    items = list(frames(io.BytesIO(b"{}  x"), "json_concat"))
    assert items[0] == b"{}" and isinstance(items[1], MalformedFrame)


def test_the_items_pickle_and_compare() -> None:
    items = [
        OversizeFrame(9, True, b"abc"),
        OversizeFrame(9, False),
        MalformedFrame(3, "why"),
        CutFrame(7),
    ]
    for item in items:
        assert pickle.loads(pickle.dumps(item)) == item  # noqa: S301
        assert hash(pickle.loads(pickle.dumps(item))) == hash(item)  # noqa: S301
    assert len({*items, *items}) == len(items)
    assert OversizeFrame(9, True, b"abc") != OversizeFrame(9, True, b"abd")
    assert "OversizeFrame(len=9" in repr(items[0])


def test_a_scanner_is_safe_to_share_between_threads() -> None:
    import threading

    scanner = Scanner()
    out: list[int] = []

    def feed() -> None:
        out.append(sum(isinstance(i, bytes) for i in scanner.feed(b"x\n" * 500)))

    threads = [threading.Thread(target=feed) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(out) == 2000


class Reentrant:
    """A source whose `read()` iterates the frames it feeds."""

    frames: Iterator[object]

    def read(self, size: int) -> bytes:
        next(self.frames)
        return b""


@pytest.mark.parametrize("encoding", [None, "utf16le"])
def test_a_read_that_iterates_its_own_frames_raises_and_never_hangs(
    encoding: str | None,
) -> None:
    source = Reentrant()
    source.frames = iter(frames(source, encoding=encoding))
    caught: list[BaseException] = []

    def run() -> None:
        try:
            next(source.frames)
        except Exception as error:  # noqa: BLE001
            caught.append(error)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout=10)
    assert not worker.is_alive(), "re-entering the frames deadlocked"
    assert caught


@pytest.mark.parametrize("split", ["octet_counted", "msgpack"])
def test_frames_refuses_at_the_call_a_split_that_decoding_would_change(split):
    with pytest.raises(ValueError, match="encoding isn't utf8"):
        frames(io.BytesIO(b"3 abc"), split=split, encoding="utf16le")
