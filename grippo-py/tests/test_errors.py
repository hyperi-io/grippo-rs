#  Project:   grippo
#  File:      grippo-py/tests/test_errors.py
#  Purpose:   A panic is an Exception and each error type has a trigger
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""A Rust panic raises `PanicError`, an `Exception`, and never kills the interpreter.

pyo3 raises a bare panic as `PanicException`, a `BaseException` that
`except Exception` misses. The binding catches it and raises `PanicError`.
"""

import base64
import inspect
import io
import itertools
import pickle
from collections.abc import Callable
from types import MappingProxyType
from typing import Any

import grippo
import pytest
from grippo import (
    Field,
    GrippoError,
    LiteralSet,
    PanicError,
    Program,
    ProgramSet,
    Refusal,
    Scrubber,
    ScrubRules,
    StrMatcher,
    ValueProgram,
    _grippo,
    names,
)

JUNK = [
    None,
    0,
    -1,
    2**70,
    1.5,
    float("nan"),
    "",
    "x",
    "\ud800",
    b"",
    b"\xff",
    [],
    [None],
    ["a", 1],
    {},
    object(),
]


def test_panic_error_is_an_exception_and_no_base_exception() -> None:
    assert issubclass(PanicError, Exception)
    assert issubclass(PanicError, GrippoError)
    assert [c.__name__ for c in PanicError.__mro__] == [
        "PanicError",
        "GrippoError",
        "Exception",
        "BaseException",
        "object",
    ]


def test_a_panic_is_caught_by_except_exception() -> None:
    panic = getattr(_grippo, "_panic", None)
    if panic is None:
        pytest.skip("a release build has no panic hook")
    try:
        panic("boom")
    except Exception as caught:  # noqa: BLE001
        assert type(caught) is PanicError
        assert str(caught) == "boom"
    else:
        pytest.fail("the panic hook returned")


@pytest.mark.parametrize(
    ("call", "error", "message"),
    [
        (lambda: Scrubber(layers=[]), ValueError, "layers is empty"),
        (lambda: Scrubber(layers=["nope"]), ValueError, "no layer named"),
        (lambda: Scrubber(redaction="nope"), ValueError, "redaction is"),
        (lambda: Scrubber(redaction="hash"), ValueError, "needs hash_key"),
        (
            lambda: Scrubber(redaction="mask", hash_key=b"k" * 16),
            ValueError,
            "hash_key",
        ),
        (
            lambda: Scrubber(redaction="hash", hash_key=b"short"),
            ValueError,
            "short_hash_key",
        ),
        (lambda: Scrubber(config="[["), ValueError, "."),
        (lambda: Scrubber(only_rules=["no-such-rule"]), ValueError, "no-such-rule"),
        (lambda: Scrubber(credential_terms=["--"]), ValueError, "."),
        (
            lambda: Scrubber(allow=[MappingProxyType({"nope": []})]),
            ValueError,
            "no key",
        ),
        (lambda: Scrubber().scrub_value({}, max_depth=1001), ValueError, "1000"),
        (lambda: ScrubRules(layers=["nope"]), ValueError, "no layer named"),
        (lambda: ScrubRules(layers=["secret"]).policy(layers=["pii"]), ValueError, "."),
        (lambda: grippo.known_rules("[["), ValueError, "."),
        (lambda: grippo.is_credential_name("a", extra=["--"]), ValueError, "."),
        (lambda: Field("NOPE"), ValueError, "no field named"),
        (lambda: LiteralSet("abc"), TypeError, "iterable of str"),
        (lambda: LiteralSet([1]), TypeError, "."),
        (lambda: LiteralSet([""]), ValueError, "empty"),
        (lambda: StrMatcher(""), ValueError, "empty"),
        (lambda: StrMatcher("("), ValueError, "."),
        (lambda: Program.compile("a == 1").eval(1), TypeError, "bytes or str"),
        (lambda: ProgramSet.compile("a == 1"), TypeError, "."),
        (lambda: ValueProgram.compile("a").eval("{}"), ValueError, "missing_root"),
        (lambda: names("'"), Refusal, "no closing quote"),
    ],
)
def test_each_bad_argument_raises_the_error_its_docs_name(
    call: object, error: type[Exception], message: str
) -> None:
    with pytest.raises(error, match=message) as caught:
        call()  # ty: ignore[call-non-callable]
    assert not isinstance(caught.value, PanicError)


def test_a_refusal_is_a_grippo_error_and_not_a_value_error() -> None:
    with pytest.raises(GrippoError) as caught:
        Program.compile("a < b")
    assert type(caught.value) is Refusal
    assert not isinstance(caught.value, ValueError | TypeError | PanicError)


def instances() -> list[object]:
    return [
        Scrubber(),
        ScrubRules(),
        Field("IPV4"),
        LiteralSet(["a"]),
        StrMatcher("a"),
        Program.compile("a == 1"),
        ValueProgram.compile("a"),
        ProgramSet.compile(["a == 1"]),
        names("a"),
        Scrubber().scrub_text("a")[1],
    ]


def callables() -> list[tuple[str, object]]:
    found: list[tuple[str, object]] = []
    for name in grippo.__all__:
        item = getattr(grippo, name)
        is_error = inspect.isclass(item) and issubclass(item, Exception)
        if callable(item) and not is_error:
            found.append((name, item))
    for instance in instances():
        for name in dir(instance):
            attr = getattr(instance, name)
            if not name.startswith("_") and callable(attr):
                found.append((f"{type(instance).__name__}.{name}", attr))
    for cls in (Program, ValueProgram, ProgramSet):
        found.append((f"{cls.__name__}.compile", cls.compile))
    return found


def test_no_junk_argument_panics_or_escapes_as_a_base_exception() -> None:
    calls = 0
    for name, function in callables():
        for count in (0, 1, 2):
            for args in itertools.product(JUNK, repeat=count):
                try:
                    function(*args)  # ty: ignore[call-non-callable]
                except PanicError as error:
                    pytest.fail(f"{name}{args!r} panicked: {error}")
                except Exception:  # noqa: BLE001, S110
                    pass
                calls += 1
    assert calls > 5_000


SOAP_FAULT = (
    b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
    b"<s:Fault><faultcode>s:Client</faultcode><faultstring>bad</faultstring>"
    b"</s:Fault></s:Body></s:Envelope>"
)


def _after_the_last_chunk() -> None:
    decoder = grippo.charset.Transcoder("utf-16le")
    decoder.push(b"", last=True)
    decoder.push(b"a")


def _to_records(doc: bytes) -> Callable[[], object]:
    return lambda: grippo.xml.to_records(doc)


# The class is the one grippo's own Rust error gives, as `Classify` reads it.
ERROR_CLASSES: list[tuple[str, Callable[[], object], type[Exception], str]] = [
    (
        "convert not an integer",
        lambda: grippo.convert.parse_int("x"),
        grippo.convert.ConvertError,
        "malformed",
    ),
    (
        "convert out of range",
        lambda: grippo.convert.parse_int("9" * 30),
        grippo.convert.ConvertError,
        "range",
    ),
    (
        "percent bad escape",
        lambda: grippo.uri.percent.decode("%zz", "uri"),
        grippo.uri.percent.PercentError,
        "malformed",
    ),
    (
        "ua rule that doesn't build",
        lambda: grippo.ua.UaParser({"user_agent_parsers": [{"regex": "("}]}),
        grippo.ua.UaError,
        "malformed",
    ),
    (
        "ip network shape",
        lambda: grippo.ip.IpNetwork.parse("nonsense"),
        grippo.ip.IpNetworkError,
        "malformed",
    ),
    (
        "ip network prefix",
        lambda: grippo.ip.IpNetwork("10.0.0.0", 33),
        grippo.ip.IpNetworkError,
        "range",
    ),
    (
        "ip set entry",
        lambda: grippo.ip.IpSet(["10.0.0.0/8", "nonsense"]),
        grippo.ip.IpSetError,
        "malformed",
    ),
    (
        "ip set mapped prefix",
        lambda: grippo.ip.IpSet(["::ffff:10.0.0.0/104"]),
        grippo.ip.IpSetError,
        "refused",
    ),
    (
        "plan chain",
        lambda: grippo.ParsePlan("syslog >"),
        grippo.ChainError,
        "malformed",
    ),
    (
        "plan limit of zero",
        lambda: grippo.ParsePlan("kv", max_depth=0),
        grippo.PlanError,
        "range",
    ),
    (
        "plan unknown format",
        lambda: grippo.ParsePlan("nosuchformat"),
        grippo.ResolveError,
        "missing",
    ),
    (
        "plan format the build lacks",
        lambda: grippo.ParsePlan("zstd"),
        grippo.ResolveError,
        "refused",
    ),
    (
        "parser input",
        lambda: grippo.format.parse("ndjson", '{"a": 1'),
        grippo.ParseError,
        "malformed",
    ),
    (
        "grok definitions",
        lambda: grippo.grok.Library().add_json("nope"),
        grippo.grok.GrokError,
        "malformed",
    ),
    (
        "grok build of an unknown name",
        lambda: grippo.grok.Grok("g", "%{NOPE:n}!"),
        grippo.grok.GrokBuildError,
        "missing",
    ),
    (
        "grok backtracking budget",
        lambda: grippo.grok.Grok(
            "g", r"^(?:a|aa)+(?=b)$", backtracking=[0], span="whole"
        ).parse("a" * 30 + "c"),
        grippo.grok.GrokParseError,
        "limit",
    ),
    (
        "compose shape",
        lambda: (
            grippo.compose.run(grippo.compose.Chars.of("a"))
            .at_least(3)
            .at_most(2)
            .build("compose:bad")
        ),
        grippo.compose.ComposeError,
        "malformed",
    ),
    (
        "frame over its cap",
        lambda: grippo.framing.FramingPlan({"kind": "stream", "max_bytes": 4}).frame(
            b"abcdefgh\nok\n"
        ),
        grippo.framing.FrameError,
        "limit",
    ),
    (
        "frame that doesn't read",
        lambda: grippo.framing.FramingPlan({"kind": "w3c"}).frame(
            b"2024-01-15 09:00:01 1.2.3.4"
        ),
        grippo.framing.FrameError,
        "malformed",
    ),
    (
        "write of a record that wouldn't read back",
        lambda: grippo.framing.write_frames([b"b\nc"], io.BytesIO()),
        grippo.framing.WriteError,
        "refused",
    ),
    (
        "transcode of a bad sequence",
        lambda: grippo.charset.Transcoder("utf-16le", on_malformed="reject").push(
            b"\x00\xd8", last=True
        ),
        grippo.charset.TranscodeError,
        "malformed",
    ),
    (
        "transcode after the last chunk",
        _after_the_last_chunk,
        grippo.charset.TranscodeError,
        "state",
    ),
    (
        "decode of input that isn't the codec's",
        lambda: grippo.decode.Decoder("base64").decode(base64.encodebytes(b"x" * 99)),
        grippo.decode.DecodeError,
        "malformed",
    ),
    (
        "time text of the wrong shape",
        lambda: grippo.time.parse(grippo.time.TimeFormat.iso(), "not a time"),
        grippo.time.TimeError,
        "malformed",
    ),
    (
        "time parts that make no instant",
        lambda: grippo.time.parse(grippo.time.TimeFormat.iso(), "2026-13-01T00:00:00Z"),
        grippo.time.RangeError,
        "range",
    ),
    (
        "time zone that names none",
        lambda: grippo.time.parse(
            grippo.time.TimeFormat.iso(), "2026-01-01T00:00:00", zone="Mars/Olympus"
        ),
        grippo.time.ZoneError,
        "malformed",
    ),
    (
        "time format that doesn't build",
        lambda: grippo.time.TimeFormat.strptime("%Y %?"),
        grippo.time.FormatError,
        "malformed",
    ),
    (
        "regex search past its step limit",
        lambda: grippo.StrMatcher(r"^(a+)+\1b", backtracking=True).search(
            "a" * 60 + "c"
        ),
        grippo.BacktrackLimitError,
        "limit",
    ),
    (
        "xml that isn't well formed",
        _to_records(b"<a><b>1</c></a>"),
        grippo.xml.XmlError,
        "malformed",
    ),
    (
        "xml with a doctype",
        _to_records(b"<!DOCTYPE a><a/>"),
        grippo.xml.XmlError,
        "refused",
    ),
    (
        "soap fault",
        _to_records(SOAP_FAULT),
        grippo.xml.SoapFault,
        "external",
    ),
    (
        "cel that isn't an expression",
        lambda: Program.compile("1 +"),
        Refusal,
        "malformed",
    ),
]


@pytest.mark.parametrize(
    ("trigger", "error", "want"),
    [row[1:] for row in ERROR_CLASSES],
    ids=[row[0] for row in ERROR_CLASSES],
)
def test_every_error_reports_the_class_grippo_gives_it(
    trigger: Callable[[], object], error: type[Exception], want: str
) -> None:
    with pytest.raises(error) as caught:
        trigger()
    assert type(caught.value) is error
    assert isinstance(caught.value, GrippoError)
    assert caught.value.error_class == want
    copy = pickle.loads(pickle.dumps(caught.value))  # noqa: S301
    assert copy.error_class == want


def test_an_error_grippo_gives_no_class_has_none() -> None:
    assert PanicError("boom").error_class is None
    with pytest.raises(grippo.PlanError) as caught:
        grippo.ParsePlan.from_config({"chain": "kv", "nosuchkey": 1})
    assert caught.value.error_class is None


def test_a_parse_error_held_on_a_result_is_classed_too() -> None:
    result = grippo.ParsePlan("ndjson", fallback="reject").parse('{"a": 1')
    assert result.error is not None
    assert result.error.error_class == "malformed"


def _long(prefix: str = "") -> str:
    return prefix + "n" * (1 << 20)


# What the message still says, and a call that quotes a long name.
LONG_NAMES: list[tuple[str, Callable[[], object]]] = [
    ("closes <r>", lambda: grippo.xml.to_records(f"<r></{_long()}></r>".encode())),
    ("expected", lambda: grippo.xml.XmlConfig({_long(): 1})),
    ("no field named", lambda: Field(_long())),
    ("expected", lambda: grippo.grok.Grok.from_config("g", {_long(): 1})),
    ("not one character", lambda: grippo.compose.Chars.range(_long(), "z")),
    ("no charset labelled", lambda: grippo.charset.Transcoder(_long())),
    ("dialect is one of", lambda: StrMatcher("a", dialect=_long())),
    ("no tier named", lambda: StrMatcher("a", min_tier=_long())),
    ("letter Q", lambda: grippo.time.TimeFormat.strptime(_long("Q"), "java")),
    ("profile is one of", lambda: grippo.time.TimeFormat.iso(profile=_long())),
    ("expected", lambda: grippo.framing.FramingPlan({"kind": _long()})),
    ("no layer named", lambda: ScrubRules(layers=[_long()])),
    ("redaction is", lambda: Scrubber(redaction=_long())),
    ("not an IP address", lambda: grippo.ip.IpNetwork(_long(), 8)),
    (
        "bytes or str, not",
        lambda: grippo.ParsePlan("ndjson").parse(type(_long(), (), {})()),
    ),
    (
        "repeats",
        lambda: grippo.read_path(f'{{"{_long()}":1,"{_long()}":2}}', [_long()]),
    ),
    ("regex syntax error", lambda: StrMatcher(_long("("))),
    ("regex syntax error", lambda: grippo.StrMatcherSet([_long("(")])),
    ("glob", lambda: grippo.GlobMatcher(_long("["))),
    (
        "start pattern",
        lambda: grippo.framing.FramingPlan({"kind": "multi_line", "start": _long("(")}),
    ),
    (
        "pair_pattern",
        lambda: grippo.format.kv_pairs("a=1", {"pair_pattern": _long("(")}),
    ),
    (
        "an ipaddress address, not",
        lambda: grippo.ip.IpNetwork(type(_long(), (), {"packed": 5})(), 8),
    ),
]


@pytest.mark.parametrize(
    ("why", "call"), LONG_NAMES, ids=[str(i) for i in range(len(LONG_NAMES))]
)
def test_a_long_name_is_cut_in_the_message(
    why: str, call: Callable[[], object]
) -> None:
    with pytest.raises((GrippoError, ValueError, TypeError)) as caught:
        call()
    assert not isinstance(caught.value, PanicError)
    shown = str(caught.value)
    assert why in shown
    assert "n" * 50 in shown and "n" * 65 not in shown and "..." in shown


@pytest.mark.parametrize(
    "quoting",
    [
        lambda name: grippo.convert.to_int(type(name, (), {})()),
        lambda name: grippo.PathSet([grippo.path.Path.whole_key_first(name)]),
    ],
    ids=["type", "path"],
)
def test_a_name_with_spaces_is_cut_past_64_bytes(
    quoting: Callable[[str], object],
) -> None:
    name = ("ab " * 22)[:64]
    for given, shown in ((name, name), (name + "b", name + "...")):
        with pytest.raises((ValueError, TypeError)) as caught:
            quoting(given)
        assert shown in str(caught.value) and name + "b" not in str(caught.value)


class _Unprintable:
    def __str__(self) -> str:
        raise RuntimeError("no text")


@pytest.mark.parametrize("why", ["a \ud800", None, 5, b"x", _Unprintable()])
@pytest.mark.parametrize("span", [(0, 1), None, (1,), (10**5000, _Unprintable())])
def test_a_refusal_built_in_python_always_has_text(why: Any, span: Any) -> None:
    refusal = grippo.Refusal(why, span, "malformed")
    assert isinstance(str(refusal), str)
    assert refusal.why is why and refusal.span is span
    if why == "a \ud800" and span == (0, 1):
        assert str(refusal).startswith("a ") and str(refusal).endswith(" at 0..1")
    assert isinstance(str(grippo.ParseError(why, None, why)), str)


def test_a_cut_message_leaves_the_attributes_whole() -> None:
    name = _long()
    with pytest.raises(grippo.ResolveError) as caught:
        grippo.ParsePlan(name)
    assert caught.value.name == name and len(str(caught.value)) < 1024
    document = f'<?xml version="1.0" encoding="{name}"?><r/>'
    with pytest.raises(grippo.xml.XmlError) as refused:
        grippo.xml.to_records(document.encode())
    assert refused.value.label == name and len(str(refused.value)) < 1024
    with pytest.raises(grippo.Refusal) as unread:
        Program.compile("1 " + name[:90_000])
    assert name[:90_000] in unread.value.why and len(str(unread.value)) < 1024
