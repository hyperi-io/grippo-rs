#  Project:   grippo
#  File:      grippo-py/tests/test_charset_decode.py
#  Purpose:   grippo.charset and grippo.decode read corpus text back as Python's codecs write it
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Real corpus text goes through Python's own encoders and back through grippo."""

import base64
import gzip
import pickle
import struct
import zlib

import pytest
from _corpus import committed_files
from grippo import GrippoError
from grippo.charset import Charset, TranscodeError, Transcoder
from grippo.decode import DecodeError, Decoder

TEXT = "\n".join(
    t for f in committed_files(["syslog", "kv", "text"]) for t in f.texts()[:40]
)
RAW = TEXT.encode()
assert len(RAW) > 5000


def push_all(transcoder: Transcoder, data: bytes, size: int) -> str:
    out = [transcoder.push(data[at : at + size]) for at in range(0, len(data), size)]
    return "".join(out) + transcoder.push(b"", last=True)


@pytest.mark.parametrize("size", [1, 3, 4096, 10**9])
@pytest.mark.parametrize(
    ("label", "codec"),
    [
        ("utf-16le", "utf-16-le"),
        ("UTF-16BE", "utf-16-be"),
        ("utf-8", "utf-8"),
        ("latin1", "cp1252"),
    ],
)
def test_a_transcoder_reads_text_at_any_chunk_size(
    label: str, codec: str, size: int
) -> None:
    text = (
        TEXT.encode("cp1252", errors="replace").decode("cp1252")
        if codec == "cp1252"
        else TEXT
    )
    data = text.encode(codec, errors="replace")
    assert push_all(Transcoder(label), data, size) == text
    assert push_all(Transcoder(Charset.for_label(label)), data, size) == text


LABELS = [
    ("latin1", "windows-1252"),
    ("iso-8859-1", "windows-1252"),
    (" UTF-8 ", "UTF-8"),
    ("utf-16", "UTF-16LE"),
    ("utf-16be", "UTF-16BE"),
    ("shift_jis", "Shift_JIS"),
    ("replacement", None),
    ("not-a-charset", None),
    ("", None),
]


@pytest.mark.parametrize(("label", "name"), LABELS)
def test_a_label_finds_its_charset(label: str, name: str | None) -> None:
    charset = Charset.for_label(label)
    assert (charset.name if charset else None) == name
    if charset:
        assert str(charset) == name
        assert charset == Charset.for_label(name)
        assert hash(charset) == hash(Charset.for_label(name))


@pytest.mark.parametrize(
    ("data", "name", "length"),
    [
        (b"\xef\xbb\xbfabc", "UTF-8", 3),
        (b"\xff\xfea\x00", "UTF-16LE", 2),
        (b"\xfe\xff\x00a", "UTF-16BE", 2),
        (b"abc", None, 0),
        (b"", None, 0),
    ],
)
def test_a_byte_order_mark_names_its_charset(
    data: bytes, name: str | None, length: int
) -> None:
    found = Charset.for_bom(data)
    assert (found[0].name, found[1]) == (name, length) if found else name is None


def test_the_charset_constants_and_sniffing() -> None:
    assert Charset.UTF_8.name == "UTF-8"
    assert {Charset.UTF_16LE, Charset.UTF_16LE} == {Charset.for_label("utf-16le")}
    sniffer = Transcoder.sniffing()
    assert sniffer.push(b"\xfe\xff\x00h\x00i", last=True) == "hi"
    assert sniffer.charset == Charset.UTF_16BE
    assert Transcoder.sniffing().push("é".encode(), last=True) == "é"
    assert Transcoder(Charset.UTF_16LE).push(b"\xff\xfeh\x00", last=True) == "h"


def test_a_malformed_sequence_is_replaced_or_rejected() -> None:
    bad = "ok".encode("utf-16-le") + b"\x00\xd8" + "!".encode("utf-16-le")
    assert Transcoder("utf-16le").push(bad, last=True) == "ok�!"
    strict = Transcoder("utf-16le", on_malformed="reject")
    with pytest.raises(TranscodeError) as caught:
        strict.push(bad, last=True)
    error = caught.value
    assert (error.kind, error.charset, error.partial) == ("malformed", "UTF-16LE", "ok")
    assert isinstance(error, GrippoError | ValueError)
    assert error.offset is not None
    copy = pickle.loads(pickle.dumps(error))  # noqa: S301
    assert (copy.kind, copy.partial, copy.offset) == (
        error.kind,
        error.partial,
        error.offset,
    )
    with pytest.raises(TranscodeError) as again:
        strict.push(b"x")
    assert again.value.kind == "finished"


def test_a_transcoder_holds_what_a_chunk_end_cuts() -> None:
    transcoder = Transcoder("utf-8")
    euro = "€".encode()
    assert transcoder.push(euro[:1]) == ""
    assert transcoder.push(euro[1:]) == "€"
    assert transcoder.push(euro[:2], last=True) == "�"
    with pytest.raises(TranscodeError, match="after the last"):
        transcoder.push(b"x")


@pytest.mark.parametrize(
    "call",
    [
        lambda: Transcoder("nope"),
        lambda: Transcoder("utf-8", on_malformed="skip"),
        lambda: Transcoder.sniffing(on_malformed="skip"),
    ],
)
def test_a_bad_transcoder_argument_raises_value_error(call: object) -> None:
    with pytest.raises(ValueError):  # noqa: PT011
        call()  # type: ignore[operator]


def test_a_transcoder_takes_a_charset_or_a_label_only() -> None:
    with pytest.raises(TypeError):
        Transcoder(5)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Transcoder("utf-8").push(5)  # type: ignore[arg-type]


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def snappy_framed(data: bytes) -> bytes:
    masked = (((crc32c(data) >> 15) | (crc32c(data) << 17)) + 0xA282EAD8) & 0xFFFFFFFF
    body = struct.pack("<I", masked) + data
    return b"\xff\x06\x00\x00sNaPpY" + b"\x01" + struct.pack("<I", len(body))[:3] + body


ENCODED = [
    ("base64", base64.b64encode(RAW)),
    ("base64url", base64.urlsafe_b64encode(RAW)),
    ("hex", RAW.hex().encode()),
    ("hex", RAW.hex().upper().encode()),
    ("gzip", gzip.compress(RAW, mtime=0)),
    ("gzip", gzip.compress(RAW[:100], mtime=0) + gzip.compress(RAW[100:], mtime=0)),
    ("zlib", zlib.compress(RAW)),
    ("snappy", snappy_framed(RAW[:2000])),
    ("utf16le", TEXT.encode("utf-16-le")),
    ("utf16be", TEXT.encode("utf-16-be")),
    ("charset:windows-1252", TEXT.encode("cp1252", errors="replace")),
]


@pytest.mark.parametrize(
    ("name", "data"), ENCODED, ids=[f"{n}-{i}" for i, (n, _) in enumerate(ENCODED)]
)
def test_a_decoder_reads_what_python_writes(name: str, data: bytes) -> None:
    want = RAW[:2000] if name == "snappy" else RAW
    if name.startswith(("utf16", "charset")):
        want = (
            TEXT.encode("cp1252", errors="replace").decode("cp1252").encode()
            if name.startswith("charset")
            else RAW
        )
    assert Decoder(name).decode(data) == want
    assert Decoder(name).decode(bytearray(data)) == want


def test_snappy_raw_and_wrapped_base64_and_rsyslog() -> None:
    assert Decoder("snappy_raw").decode(b"\x05\x10hello") == b"hello"
    wrapped = base64.encodebytes(RAW)
    assert Decoder("base64", skip_whitespace=True).decode(wrapped) == RAW
    with pytest.raises(DecodeError):
        Decoder("base64").decode(wrapped)
    assert Decoder("rsyslog").decode(b"a#011b#012") == b"a\tb\n"
    assert Decoder("rsyslog", prefix="\\").decode(b"a\\011b") == b"a\tb"
    high = Decoder("rsyslog", escaped="controls_and_high")
    assert high.decode(b"caf#303#251") == "café".encode()
    assert (
        Decoder("charset", charset="latin1").decode("é".encode("latin1"))
        == "é".encode()
    )
    assert Decoder("charset:latin1").decode(b"\xe9") == "é".encode()


FAILURES = [
    ("base64", b"!!!!", "malformed"),
    ("hex", b"zz", "malformed"),
    ("hex", b"abc", "malformed"),
    ("gzip", b"not gzip", "malformed"),
    ("gzip", gzip.compress(b"abcdef", mtime=0)[:-4], "malformed"),
    ("zlib", b"not zlib", "malformed"),
    ("zlib", zlib.compress(b"abc") + b"x", "malformed"),
    ("snappy_raw", b"\xff\xff\xff\xff\xff\xffx", "malformed"),
]


@pytest.mark.parametrize(("name", "data", "kind"), FAILURES)
def test_input_that_is_not_the_codecs_raises_decode_error(
    name: str, data: bytes, kind: str
) -> None:
    with pytest.raises(DecodeError) as caught:
        Decoder(name).decode(data)
    error = caught.value
    assert (error.kind, isinstance(error, GrippoError | ValueError)) == (kind, True)
    assert error.reason
    copy = pickle.loads(pickle.dumps(error))  # noqa: S301
    assert (copy.kind, copy.offset, copy.reason, str(copy)) == (
        error.kind,
        error.offset,
        error.reason,
        str(error),
    )


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("gzip", gzip.compress(bytes(1 << 20), mtime=0)),
        ("zlib", zlib.compress(bytes(1 << 20))),
        ("hex", b"00" * 2000),
        ("base64", base64.b64encode(bytes(2000))),
        ("rsyslog", b"#011" * 2000),
    ],
)
def test_output_past_max_bytes_raises_limit(name: str, data: bytes) -> None:
    decoder = Decoder(name, max_bytes=1000)
    assert decoder.max_bytes == 1000
    with pytest.raises(DecodeError) as caught:
        decoder.decode(data)
    assert caught.value.kind == "limit"


def test_the_stock_decoders_and_their_names() -> None:
    stock = Decoder.stock()
    names = {d.name for d in stock}
    assert {
        "base64",
        "base64url",
        "hex",
        "gzip",
        "zlib",
        "snappy",
        "utf8",
        "rsyslog",
    } <= names
    assert "zstd" not in names
    for decoder in stock:
        assert Decoder(decoder.name).codec == decoder.codec
    assert Decoder("gzip:big", max_bytes=5).name == "gzip:big"
    assert Decoder("gzip").max_bytes == 16 << 20
    assert repr(Decoder("hex")) == "Decoder('hex')"


BAD_DECODERS = [
    ("zstd", {}),
    ("nope", {}),
    ("gzip", {"max_bytes": 0}),
    ("hex", {"skip_whitespace": True}),
    ("gzip", {"charset": "utf-8"}),
    ("charset", {}),
    ("charset:not-a-page", {}),
    ("rsyslog", {"prefix": "ab"}),
    ("rsyslog", {"prefix": "é"}),
    ("rsyslog", {"escaped": "all"}),
    ("gzip", {"prefix": "#"}),
]


@pytest.mark.parametrize(
    ("name", "settings"), BAD_DECODERS, ids=[f"{n}-{s}" for n, s in BAD_DECODERS]
)
def test_a_bad_decoder_raises_value_error(
    name: str, settings: dict[str, object]
) -> None:
    with pytest.raises(ValueError):  # noqa: PT011
        Decoder(name, **settings)  # type: ignore[arg-type]
