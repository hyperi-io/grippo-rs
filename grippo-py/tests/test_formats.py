#  Project:   grippo
#  File:      grippo-py/tests/test_formats.py
#  Purpose:   ParsePlan, Formats and the format parsers answer as the Rust API does
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`ParsePlan` and the format parsers, over the committed corpus and edge records.

`tests/fixtures/py_formats_parity.json` holds the Rust side, written by
`crates/grippo/tests/py_formats_parity.rs`, which fails when the file goes stale.
"""

import base64
import hashlib
import json
import math
import pickle
import struct
import threading
from collections.abc import Callable
from enum import Enum
from typing import get_type_hints

import grippo
import pytest
from _corpus import FIXTURES, committed_files
from grippo import (
    ChainError,
    Formats,
    GrippoError,
    ParseError,
    ParsePlan,
    PlanError,
    ResolveError,
    TraceStep,
    _detached_calls,
)
from grippo import format as formats
from grippo._rows import _FieldValue
from grippo.framing import FrameError, FrameState, FramingPlan

GOLDEN = json.loads((FIXTURES / "py_formats_parity.json").read_text(encoding="utf-8"))

SYSLOG_5424 = (
    "<165>1 2026-11-26T11:22:33.003Z mymachine.example.com evntslog - ID47 "
    '[exampleSDID@32473 iut="3" eventSource="App"] An application event'
)
SYSLOG_3164 = (
    "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8"
)
CEF = "CEF:0|Security|threatmanager|1.0|100|worm successfully stopped|10|src=10.0.0.1 dst=2.1.2.2 spt=1232"


class Feed:
    """Digest input: each part written with its length, as the Rust side does."""

    def __init__(self) -> None:
        self.sha = hashlib.sha256()

    def bytes(self, part: bytes) -> None:
        self.sha.update(struct.pack("<Q", len(part)))
        self.sha.update(part)

    def number(self, n: int) -> None:
        self.sha.update(struct.pack("<Q", n))


def byte_at(text: str, index: int) -> int:
    return len(text[:index].encode("utf-8"))


def plan_digest(plan: ParsePlan, texts: list[str]) -> str:
    feed = Feed()
    for text in texts:
        result = plan.parse(text)
        feed.bytes(result.status.encode())
        feed.number(result.layers)
        rest = result.rest
        feed.number(0 if rest is None else byte_at(text, rest[0]) + 1)
        feed.number(0 if rest is None else byte_at(text, rest[1]) + 1)
        feed.bytes((result.format or "").encode())
        items = result.items()
        feed.number(len(items))
        for name, _ in items:
            feed.bytes(name.encode())
        try:
            feed.bytes(plan.parse_json(text).encode())
        except ValueError:
            feed.bytes(b"\x00error")
    return feed.sha.hexdigest()


def golden_rows() -> list[tuple[str, str, list[str]]]:
    rows = []
    for entry in GOLDEN["chains"]:
        for file in committed_files(entry["tags"]):
            rows.append((entry["chain"], file.key, file.texts()))
    return rows


@pytest.mark.parametrize(
    ("chain", "key", "texts"), golden_rows(), ids=lambda v: str(v)[:40]
)
def test_a_plan_answers_what_the_rust_plan_answers_over_the_corpus(
    chain: str, key: str, texts: list[str]
) -> None:
    want = GOLDEN["digests"][chain][key]
    assert len(texts) == want["records"], key
    assert plan_digest(ParsePlan(chain), texts) == want["sha256"], f"{chain} over {key}"


def test_the_golden_names_every_chain_it_covers() -> None:
    assert set(GOLDEN["digests"]) == {e["chain"] for e in GOLDEN["chains"]}
    assert all(GOLDEN["digests"].values())


# --- what a parse returns -------------------------------------------------


def test_a_chain_hands_the_message_to_the_next_format() -> None:
    plan = ParsePlan("syslog > cef")
    result = plan.parse(f"<134>Nov 26 11:22:33 host {CEF}")
    assert result.status == "parsed"
    assert result.layers == 2
    assert result.format == "syslog"
    assert result.fields["hostname"] == "host"
    assert result.fields["cef.src"] == "10.0.0.1"
    assert result.fields["cef.device_vendor"] == "Security"
    assert result.error is None


def test_a_value_is_typed_by_what_the_parser_read_it_as() -> None:
    big = "123456789012345678901234567890"
    fields = (
        ParsePlan("ndjson")
        .parse(
            f'{{"n": 12, "f": 1.5, "b": true, "s": "x", "o": {{"a": 1}}, "big": {big}}}'
        )
        .fields
    )
    assert fields == {"n": 12, "f": 1.5, "b": True, "s": "x", "o.a": 1, "big": int(big)}
    assert type(fields["n"]) is int
    assert type(fields["b"]) is bool
    syslog = ParsePlan("syslog").parse(SYSLOG_5424).fields
    assert (syslog["pri"], syslog["facility"], syslog["severity"]) == (165, 20, 5)
    assert syslog["version"] == "1"


def test_a_name_written_twice_keeps_the_first_in_fields_and_both_in_items() -> None:
    result = ParsePlan("kv").parse("a=1 b=2 a=3")
    assert result.fields == {"a": "1", "b": "2"}
    assert result.items() == [("a", "1"), ("b", "2"), ("a", "3")]
    json_twice = ParsePlan("ndjson").parse('{"a":1,"a":2}')
    assert json_twice.fields == {"a": 1}
    assert json_twice.items() == [("a", 1), ("a", 2)]
    once = ParsePlan("kv").parse("a=1 b=2")
    assert once.items() == list(once.fields.items())


def test_a_run_of_records_that_repeat_a_name_leaves_the_clean_list_kept() -> None:
    """A dict made from a kept layout holds that layout's key objects, so two share them."""
    plan = ParsePlan("kv")
    for _ in range(40):
        assert plan.parse("alpha=1 beta=2 alpha=3").items() == [
            ("alpha", "1"),
            ("beta", "2"),
            ("alpha", "3"),
        ]
    clean = [plan.parse(f"alpha={i} beta=x{i}").fields for i in range(3)]
    assert clean == [{"alpha": str(i), "beta": f"x{i}"} for i in range(3)]
    assert all(a is b for a, b in zip(clean[1], clean[2], strict=True))


def test_a_plan_writes_the_same_dict_for_a_field_list_it_has_seen_before() -> None:
    # More distinct field lists than a plan keeps, each parsed three times over, with
    # a name written twice and a miss between them.
    plan = ParsePlan("csv")
    kv = ParsePlan("kv")
    for _ in range(3):
        for count in range(1, 24):
            line = ",".join(f"v{i}" for i in range(count))
            result = plan.parse(line)
            want = {f"column_{i + 1}": f"v{i}" for i in range(count)}
            assert result.fields == want
            assert list(result.fields) == list(want)
            result.fields["extra"] = "changed"
            assert plan.parse(line).fields == want
        twice = kv.parse("a=1 b=2 a=3")
        assert twice.fields == {"a": "1", "b": "2"}
        assert twice.items() == [("a", "1"), ("b", "2"), ("a", "3")]
        assert kv.parse("a=1 b=2").fields == {"a": "1", "b": "2"}
        assert kv.parse("not kv at all").fields == {}


@pytest.mark.parametrize("record", ["", "not a known format", "<", "\x00"])
def test_a_miss_is_a_result_not_an_exception(record: str) -> None:
    result = ParsePlan("cef").parse(record)
    assert result.status == "fallback"
    assert result.missed
    assert result.fields == {}
    assert result.format is None


def test_reject_makes_a_miss_a_rejection() -> None:
    result = ParsePlan("cef", fallback="reject").parse("plain text")
    assert result.status == "rejected"
    assert result.fields == {}


@pytest.mark.parametrize(
    ("chain", "record", "kind", "offset"),
    [
        ("ndjson", '{"a": }', "malformed", 6),
        ("ndjson", '{"a": 1', "incomplete", 7),
        ("xml", "<a><b></a>", "malformed", 6),
        ("kv", 'a="unterminated', "malformed", 2),
    ],
)
def test_a_broken_record_carries_a_parse_error(
    chain: str, record: str, kind: str, offset: int
) -> None:
    result = ParsePlan(chain, fallback="reject").parse(record)
    assert result.status == "rejected"
    assert result.fields == {}
    assert result.rest == (0, len(record))
    error = result.error
    assert isinstance(error, ParseError)
    assert isinstance(error, GrippoError)
    assert (error.kind, error.offset) == (kind, offset)
    assert str(error).endswith(f"at byte {offset}")
    copy = pickle.loads(pickle.dumps(error))  # noqa: S301
    assert (copy.kind, copy.offset, copy.reason) == (kind, offset, error.reason)
    _, steps = ParsePlan(chain, fallback="reject").parse_traced(record)
    assert [step.event for step in steps] == ["error", "rejected"]
    assert (steps[0].error.kind, steps[0].error.offset) == (kind, offset)


def test_rest_is_in_str_indices_for_text_and_byte_offsets_for_bytes() -> None:
    plan = ParsePlan("syslog > cef", detect_bodies=False)
    text = "<134>Nov 26 11:22:33 host héllo wörld"
    from_text = plan.parse(text)
    from_bytes = plan.parse(text.encode("utf-8"))
    assert from_text.status == from_bytes.status == "fallback"
    assert from_text.rest == (26, 37)
    assert from_bytes.rest == (26, 39)
    assert text[26:37] == "héllo wörld"
    assert text.encode("utf-8")[26:39].decode("utf-8") == "héllo wörld"


def test_bytes_and_text_parse_alike() -> None:
    plan = ParsePlan("syslog")
    assert plan.parse(SYSLOG_5424).fields == plan.parse(SYSLOG_5424.encode()).fields


def test_text_that_is_not_utf8_stays_bytes() -> None:
    assert ParsePlan("kv").parse(b"a=\xff\xfe b=ok").fields == {
        "a": b"\xff\xfe",
        "b": "ok",
    }


@pytest.mark.parametrize("record", [None, 12, ["a"], bytearray(b"a=1")])
def test_a_record_that_is_not_bytes_or_str_is_a_type_error(record: object) -> None:
    plan = ParsePlan("kv")
    with pytest.raises(TypeError):
        plan.parse(record)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        plan.parse_json(record)  # type: ignore[arg-type]


def test_parse_many_keeps_order_and_rejects_a_bad_item() -> None:
    plan = ParsePlan("kv")
    results = plan.parse_many(["a=1", b"b=2", "c=3"])
    assert [next(iter(r.fields)) for r in results] == ["a", "b", "c"]
    with pytest.raises(TypeError):
        plan.parse_many(["a=1", 5])  # type: ignore[list-item]
    for one in ("a=1", b"a=1"):
        with pytest.raises(TypeError):
            plan.parse_many(one)  # type: ignore[arg-type]
    assert plan.parse_many([]) == []


def test_parse_json_nests_dotted_names_and_reads_numbers_by_reading() -> None:
    plan = ParsePlan("ndjson")
    assert plan.parse_json('{"a": {"b": 1}, "x": -0}') == '{"a":{"b":1},"x":0}'
    assert plan.parse_json("{}", reading="cel") == "{}"
    nested = ParsePlan("syslog > cef").parse_json(f"<134>Nov 26 11:22:33 host {CEF}")
    assert json.loads(nested)["cef"]["src"] == "10.0.0.1"
    with pytest.raises(ValueError, match="reading"):
        plan.parse_json("{}", reading="loose")  # type: ignore[arg-type]


def test_a_trace_names_each_hop() -> None:
    plan = ParsePlan("syslog > cef")
    result, steps = plan.parse_traced(f"<134>Nov 26 11:22:33 host {CEF}")
    assert result.status == "parsed"
    assert steps == [
        TraceStep(0, None, "record", None, "syslog", "parsed", None, True),
        TraceStep(1, 0, "body", None, "cef", "parsed", None, True),
    ]
    _, missed = ParsePlan("cef", fallback="reject").parse_traced("plain")
    assert [step.event for step in missed] == ["rejected"]


def test_detects_says_whether_a_hop_picks_by_signature() -> None:
    assert ParsePlan("auto").detects
    assert ParsePlan("syslog").detects
    assert not ParsePlan("syslog", detect_bodies=False).detects


# --- building a plan ------------------------------------------------------


@pytest.mark.parametrize(
    ("chain", "offset"),
    [("syslog >", 8), ("> syslog", 0), ("Syslog", 0), ("field(", 6), ("a b", 2)],
)
def test_a_string_that_is_not_a_chain_raises_chain_error_with_its_offset(
    chain: str, offset: int
) -> None:
    with pytest.raises(ChainError) as caught:
        ParsePlan(chain)
    assert isinstance(caught.value, PlanError)
    assert isinstance(caught.value, ValueError)
    assert isinstance(caught.value, GrippoError)
    assert caught.value.offset == offset
    assert str(caught.value).endswith(f"at byte {offset}")
    copy = pickle.loads(pickle.dumps(caught.value))  # noqa: S301
    assert (type(copy), copy.offset, str(copy)) == (
        ChainError,
        caught.value.offset,
        str(caught.value),
    )


@pytest.mark.parametrize(
    ("chain", "kind"),
    [
        ("nosuchformat", "unknown"),
        ("syslog:a.b", "dotted_instance"),
    ],
)
def test_a_name_the_registry_cannot_build_raises_resolve_error(
    chain: str, kind: str
) -> None:
    with pytest.raises(ResolveError) as caught:
        ParsePlan(chain)
    assert caught.value.kind == kind
    assert caught.value.name == chain.split(" ")[0]
    copy = pickle.loads(pickle.dumps(caught.value))  # noqa: S301
    assert (copy.kind, copy.name) == (kind, caught.value.name)


def test_a_format_this_build_lacks_names_its_feature() -> None:
    assert grippo.missing_feature("syslog") is None
    assert grippo.missing_feature("base64") is None
    assert grippo.missing_feature("zstd") == "decode-zstd"
    assert grippo.missing_feature("nosuchformat") is None
    with pytest.raises(ResolveError) as caught:
        ParsePlan("zstd")
    assert caught.value.kind == "feature_off"
    assert "decode-zstd" in str(caught.value)


@pytest.mark.parametrize(
    "keywords",
    [
        {"max_depth": 0},
        {"max_depth": 65},
        {"max_invocations": 0},
        {"max_invocations": 70000},
    ],
)
def test_a_limit_out_of_range_is_a_plan_error(keywords: dict[str, int]) -> None:
    with pytest.raises(PlanError):
        ParsePlan("syslog", **keywords)


def test_settings_a_parser_rejects_are_a_resolve_error() -> None:
    for settings in ({"cef": {}}, {"syslog": {"nosuchkey": 1}}):
        with pytest.raises(ResolveError) as caught:
            ParsePlan("syslog", settings)
        assert caught.value.kind == "settings"
    with pytest.raises(TypeError):
        ParsePlan("syslog", ["syslog"])  # type: ignore[arg-type]


def test_settings_reach_the_parser() -> None:
    plain = ParsePlan("syslog").parse(SYSLOG_5424).fields
    named = (
        ParsePlan("syslog", {"syslog": {"levels": "names"}}).parse(SYSLOG_5424).fields
    )
    assert plain["facility"] == 20
    assert named["facility"] == "local4"
    assert named["severity"] == "notice"


def test_an_instance_name_is_reported_with_its_stock_format() -> None:
    plan = ParsePlan("syslog:edge", {"syslog:edge": {"levels": "names"}})
    result = plan.parse(SYSLOG_5424)
    assert (result.format, result.instance) == ("syslog", "syslog:edge")


def test_from_config_reads_the_framing_keys_and_rejects_unknown_ones() -> None:
    plan = ParsePlan.from_config({"chain": "kv", "fallback": "reject", "max_depth": 2})
    assert plan.parse("a=1").fields == {"a": "1"}
    assert plan.parse("plain").status == "rejected"
    ParsePlan.from_config({"chain": "kv", "framing": {"kind": "none"}})
    with pytest.raises(PlanError, match="nosuchkey"):
        ParsePlan.from_config({"chain": "kv", "nosuchkey": 1})
    with pytest.raises(PlanError, match="kind"):
        ParsePlan.from_config({"chain": "kv", "framing": {"type": "none"}})
    with pytest.raises(PlanError):
        ParsePlan.from_config({})


def test_a_plan_over_an_empty_registry_resolves_nothing() -> None:
    empty = Formats.empty()
    assert len(empty) == 0
    with pytest.raises(ResolveError):
        ParsePlan("syslog", formats=empty)
    assert (
        ParsePlan("syslog", formats=Formats.stock()).parse(SYSLOG_5424).status
        == "parsed"
    )


# --- Formats and the helpers ----------------------------------------------


def test_the_stock_registry_holds_the_formats_this_wheel_builds() -> None:
    stock = Formats.stock()
    names = stock.formats()
    assert names == sorted(names)
    assert set(names) == {
        "aws_alb", "aws_elb", "aws_nlb", "aws_s3", "aws_vpc_flow", "base64", "base64url",
        "beats", "cef", "charset", "charset:windows-1252", "cri", "csv", "dissect",
        "dotenv", "gelf", "grok", "gzip", "headers", "hec", "hex", "http", "ini", "kv",
        "leef", "msgpack", "ndjson", "otlp", "properties", "protobuf", "query", "rsyslog",
        "snappy", "snappy_raw", "syslog", "syslog_nopri", "toml", "uri", "utf16be",
        "utf16le", "utf8", "xml", "yaml", "zlib",
    }  # fmt: skip
    assert "syslog" in stock
    assert "nosuchformat" not in stock
    assert len(stock) == len(names)
    assert "gzip" in stock
    assert "zstd" not in stock


@pytest.mark.parametrize(
    ("name", "ok"),
    [
        ("syslog", True),
        ("kv:app", True),
        ("grok:fw_1", True),
        ("Syslog", False),
        ("", False),
        ("kv:a.b", False),
        ("kv:", False),
        ("1kv", False),
        ("auto", False),
    ],
)
def test_valid_parser_name(name: str, ok: bool) -> None:
    assert grippo.valid_parser_name(name) is ok


def test_decode_max_bytes_is_the_decoders_cap() -> None:
    assert grippo.DECODE_MAX_BYTES == 16 << 20


@pytest.mark.parametrize(
    ("pri", "pair"),
    [(0, (0, 0)), (13, (1, 5)), (165, (20, 5)), (191, (23, 7))],
)
def test_syslog_pri_splits_and_joins(pri: int, pair: tuple[int, int]) -> None:
    assert formats.syslog.split_pri(pri) == pair
    assert formats.syslog.join_pri(*pair) == pri


@pytest.mark.parametrize("bad", [192, 1000])
def test_a_pri_past_191_is_a_value_error(bad: int) -> None:
    with pytest.raises(ValueError, match="191"):
        formats.syslog.split_pri(bad)
    with pytest.raises(ValueError, match="facility"):
        formats.syslog.join_pri(24, 0)
    with pytest.raises(ValueError, match="severity"):
        formats.syslog.join_pri(0, 8)


def test_syslog_tables_agree_with_the_codes() -> None:
    syslog = formats.syslog
    assert len(syslog.FACILITIES) == 24
    assert len(syslog.SEVERITIES) == 8
    assert syslog.MAX_PRI == 191
    for code, name in enumerate(syslog.FACILITIES):
        assert syslog.facility_name(code) == name
        assert syslog.facility_code(name) == code
    for code, name in enumerate(syslog.SEVERITIES):
        assert syslog.severity_name(code) == name
        assert syslog.severity_code(name) == code
    assert syslog.severity_word(6) == "informational"
    assert syslog.facility_name(24) is None
    assert syslog.severity_name(8) is None
    assert syslog.severity_word(8) is None
    assert syslog.facility_code("LOCAL4") is None
    assert syslog.severity_code("") is None
    with pytest.raises(OverflowError):
        syslog.facility_name(256)


# --- one parser on its own ------------------------------------------------


def test_a_format_parser_reads_its_format_and_declines_another() -> None:
    parser = formats.parser("cef")
    assert parser.name == "cef"
    assert isinstance(parser.tier, str)
    assert parser.parse(CEF)["src"] == "10.0.0.1"  # type: ignore[index]
    assert parser.parse("hello") is None
    assert formats.parse("syslog", SYSLOG_3164) is not None
    assert formats.syslog.parse(SYSLOG_5424.encode()) is not None
    assert formats.syslog.parse("not syslog") is None
    assert formats.parse("gelf", '{"version": "1.1"') is None


def test_a_standalone_parse_raises_parse_error_for_a_broken_record() -> None:
    with pytest.raises(ParseError) as caught:
        formats.parse("ndjson", '{"a": 1')
    assert isinstance(caught.value, GrippoError)
    assert (caught.value.kind, caught.value.offset) == ("incomplete", 7)
    copy = pickle.loads(pickle.dumps(caught.value))  # noqa: S301
    assert (copy.kind, copy.offset, copy.reason) == (
        caught.value.kind,
        caught.value.offset,
        caught.value.reason,
    )


def test_a_standalone_format_that_needs_settings_says_so() -> None:
    with pytest.raises(ResolveError) as caught:
        formats.parser("dissect")
    assert caught.value.kind == "settings"
    with pytest.raises(ResolveError):
        formats.parser("nosuchformat")
    with pytest.raises(TypeError):
        formats.parser("cef").parse(5)  # type: ignore[arg-type]


def test_access_log_formats_build_a_parser_from_the_format_string() -> None:
    line = (
        '10.1.2.3 - alice [26/Nov/2026:11:22:33 +1100] "GET /a?b=1 HTTP/1.1" 200 512 '
        '"-" "curl/8.0"'
    )
    combined = '%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"'
    fields = formats.access.apache(combined).parse(line)
    assert fields == {
        "remote_host": "10.1.2.3",
        "remote_logname": "-",
        "remote_user": "alice",
        "time": "26/Nov/2026:11:22:33 +1100",
        "request": "GET /a?b=1 HTTP/1.1",
        "status": "200",
        "bytes_sent": "512",
        "referer": "-",
        "user_agent": "curl/8.0",
    }
    nginx = formats.access.nginx(
        '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent'
        ' "$http_referer" "$http_user_agent"'
    )
    assert nginx.parse(line)["remote_addr"] == "10.1.2.3"  # type: ignore[index]
    assert nginx.parse("not an access line") is None
    with pytest.raises(ValueError, match="translates"):
        formats.access.apache("%{unterminated")


# --- streams --------------------------------------------------------------


def csv_rows() -> list[tuple[str, bytes]]:
    return [(file.key, file.read()) for file in committed_files(["csv"])]


@pytest.mark.parametrize(("key", "data"), csv_rows(), ids=lambda v: str(v)[:40])
def test_a_csv_stream_reads_the_same_records_however_it_is_split(
    key: str, data: bytes
) -> None:
    config = {"header_row": True, "ragged": "kept"}
    whole = formats.CsvReader(config).feed(data, last=True)
    assert whole, key
    for size in (1, 7, 64, 1000):
        reader = formats.CsvReader(config)
        rows = []
        for start in range(0, len(data), size):
            rows += reader.feed(data[start : start + size])
        rows += reader.feed(b"", last=True)
        assert rows == whole, f"{key} split at {size}"


def test_a_csv_header_names_the_fields_and_a_bad_config_is_refused() -> None:
    reader = formats.CsvReader({"header_row": True})
    rows = reader.feed(b'id,name\n1,"a,b"\n2,c\n', last=True)
    assert rows == [{"id": "1", "name": "a,b"}, {"id": "2", "name": "c"}]
    assert formats.CsvReader().feed(b"", last=True) == []
    with pytest.raises(ValueError, match=r"header|ragged|max_bytes"):
        formats.CsvReader({"header_row": True, "header": ["a"]})
    with pytest.raises(ValueError):
        formats.CsvReader({"nosuchkey": 1})
    with pytest.raises(TypeError):
        formats.CsvReader().feed("text")  # type: ignore[arg-type]


def test_a_csv_record_over_max_bytes_raises_parse_error() -> None:
    reader = formats.CsvReader({"header_row": True, "max_bytes": 16})
    with pytest.raises(ParseError) as caught:
        reader.feed(b"a,b\n" + b"x" * 64 + b"\n")
    assert (caught.value.kind, caught.value.offset) == ("limit", None)
    with pytest.raises(ParseError, match="before finish ended it"):
        reader.feed(b"1,2\n")
    # `last` ends the stream whatever it raises, so the next one reads.
    for bad in (b"", b"x" * 64 + b"\n"):
        with pytest.raises(ParseError):
            reader.feed(bad, last=True)
        assert reader.feed(b"a\n1\n", last=True) == [{"a": "1"}]


def fed(data: bytes, split: str) -> int:
    reader = formats.CsvReader({"header_row": True})
    sizes = {"whole": [data], "lines": data.splitlines(keepends=True)}
    chunks = sizes.get(split, [data[i : i + 1] for i in range(len(data))])
    count = sum(len(reader.feed(chunk)) for chunk in chunks)
    return count + len(reader.feed(b"", last=True))


@pytest.mark.parametrize("split", ["whole", "lines", "bytes"])
def test_a_csv_header_far_longer_than_its_rows_is_refused(split: str) -> None:
    long = b"a" * 4096 + b"\n"
    assert fed(long + b"x\n" * 100, split) == 100
    # The header counts as input, so these names stay under 1 KiB a byte.
    assert fed(b"a" * 3000 + b"\n" + b"x\n" * 1000, split) == 1000
    with pytest.raises(ParseError, match="column names longer"):
        fed(long + b"x\n" * 4096, split)


PROMETHEUS = [
    "# HELP http_requests_total The total number of HTTP requests.",
    "# TYPE http_requests_total counter",
    'http_requests_total{method="post",code="200"} 1027 1395066363000',
    "http_requests_total 3",
    "# a plain comment",
    "",
]


def test_prometheus_keeps_the_family_its_directives_named() -> None:
    reader = formats.PrometheusReader()
    assert reader.family is None
    assert reader.line(PROMETHEUS[0]) is None
    assert reader.line(PROMETHEUS[1].encode()) is None
    assert reader.family == {
        "name": "http_requests_total",
        "type": "counter",
        "help": "The total number of HTTP requests.",
        "unit": None,
    }
    sample = reader.line(PROMETHEUS[2])
    assert sample == {
        "labels.method": "post",
        "labels.code": "200",
        "name": "http_requests_total",
        "value": 1027.0,
        "timestamp": 1395066363000,
        "type": "counter",
    }
    assert reader.line(PROMETHEUS[3]) == {
        "name": "http_requests_total",
        "value": 3.0,
        "type": "counter",
    }
    assert reader.line(PROMETHEUS[4]) is None
    assert reader.line(PROMETHEUS[5]) is None
    with pytest.raises(ParseError):
        reader.line("# TYPE x nosuchtype")
    with pytest.raises(ParseError):
        reader.line("metric{unterminated 1")


def test_prometheus_sample_is_a_named_row_with_the_labels_in_order() -> None:
    reader = formats.PrometheusReader()
    assert reader.sample("# TYPE http_requests_total counter") is None
    sample = reader.sample(PROMETHEUS[2].encode())
    assert sample == (
        "http_requests_total",
        [("method", "post"), ("code", "200")],
        1027.0,
        1395066363000.0,
        "counter",
    )
    assert isinstance(sample, formats.PrometheusSample)
    assert (sample.name, sample.value, sample.kind) == (
        "http_requests_total",
        1027.0,
        "counter",
    )
    bare = reader.sample("http_requests_total 3")
    assert (bare.labels, bare.timestamp) == ([], None)
    repeated = formats.PrometheusReader().sample('m{a="1",b="x",a="2"} NaN')
    assert repeated.labels == [("a", "1"), ("b", "x"), ("a", "2")]
    assert math.isnan(repeated.value)
    assert repeated.kind is None
    for comment in ("# a plain comment", "# HELP m help", ""):
        assert formats.PrometheusReader().sample(comment) is None


def test_prometheus_sample_refuses_what_line_refuses() -> None:
    for broken in ("metric{unterminated 1", 'up{a="1" 1', "up", "# TYPE x nosuchtype"):
        with pytest.raises(ParseError):
            formats.PrometheusReader().sample(broken)
        with pytest.raises(ParseError):
            formats.PrometheusReader().line(broken)


def test_prometheus_sample_reads_real_exposition_lines_as_line_does() -> None:
    compared = broken = 0
    for file in committed_files(["prometheus"]):
        by_line, by_sample = formats.PrometheusReader(), formats.PrometheusReader()
        for text in file.read().split(b"\n"):
            try:
                fields = by_line.line(text)
            except ParseError:
                with pytest.raises(ParseError):
                    by_sample.sample(text)
                broken += 1
                continue
            sample = by_sample.sample(text)
            if fields is None:
                assert sample is None, (file.key, text)
                continue
            assert sample is not None, (file.key, text)
            assert sample.name == fields["name"], (file.key, text)
            assert sample.kind == fields.get("type"), (file.key, text)
            assert sample.timestamp == fields.get("timestamp"), (file.key, text)
            value = float(fields["value"])
            assert sample.value == value or (
                math.isnan(sample.value) and math.isnan(value)
            ), (file.key, text)
            names = [name for name, _ in sample.labels]
            if len(set(names)) == len(names):
                got = {f"labels.{name}": value for name, value in sample.labels}
                want = {k: v for k, v in fields.items() if k.startswith("labels.")}
                assert got == want, (file.key, text)
            compared += 1
    assert compared > 20
    assert broken > 0


def test_hec_takes_any_object_with_an_event_only_when_lenient() -> None:
    record = '{"event":"x","channel":"c","host":"h"}'
    assert formats.parse("hec", record) is None
    lenient = {"lenient": True}
    assert formats.parse("hec", record, lenient) == {"message": "x", "host": "h"}
    assert formats.parse("hec", '{"event":"x"}', lenient) == {"message": "x"}
    assert formats.parse("hec", '{"channel":"c"}', lenient) is None
    assert formats.parse("hec", '["event"]', lenient) is None
    with pytest.raises(ResolveError) as caught:
        formats.parse("hec", record, {"lenient": 1})
    assert caught.value.kind == "settings"
    with pytest.raises(ResolveError):
        formats.parse("hec", record, {"nosuchkey": True})


def test_a_csv_dialect_reads_padding_around_quotes_as_elasticsearch_does() -> None:
    line = b'a, "b,c" ,  d  \n'
    plain = formats.CsvReader().feed(line, last=True)
    assert plain == [
        {"column_1": "a", "column_2": ' "b', "column_3": 'c" ', "column_4": "  d  "}
    ]
    es = formats.CsvReader({"dialect": "elasticsearch"}).feed(line, last=True)
    assert es == [{"column_1": "a", "column_2": "b,c", "column_3": "  d  "}]
    trimmed = {"dialect": "elasticsearch", "trim": "fields"}
    quoted = b'a,  " x "  ,  y  \n'
    assert formats.CsvReader(trimmed).feed(quoted, last=True) == [
        {"column_1": "a", "column_2": " x ", "column_3": "y"}
    ]
    with pytest.raises(ValueError, match="dialect"):
        formats.CsvReader({"dialect": "elasticsearch", "skip_initial_space": True})
    with pytest.raises(ValueError, match="space"):
        formats.CsvReader({"dialect": "elasticsearch", "quote": "\t"})
    with pytest.raises(ValueError):
        formats.CsvReader({"dialect": "oracle"})


def test_dissect_keeps_a_trailing_line_break_when_asked() -> None:
    settings = {"pattern": "%{a} %{b}"}
    assert formats.parse("dissect", b"1 2\r\n", settings) == {"a": "1", "b": "2"}
    kept = {**settings, "trim_line_end": False}
    assert formats.parse("dissect", b"1 2\r\n", kept) == {"a": "1", "b": "2\r\n"}


ES = {"reading": "elasticsearch", "pair": ",", "separator": "="}


@pytest.mark.parametrize(
    ("line", "settings", "pairs"),
    [
        ("a=1 b=2", None, [("a", "1"), ("b", "2")]),
        ('msg="say \\"hi\\" now" n=3', None, [("msg", 'say "hi" now'), ("n", "3")]),
        ("a.b=1 a=2", None, [("a.b", "1"), ("a", "2")]),
        ("flag a=1", None, [("a", "1")]),
        ("flag a=1", {"standalone": True}, [("flag", "true"), ("a", "1")]),
        ("a=1;b=2", {"pair": ";"}, [("a", "1"), ("b", "2")]),
        ("", None, []),
        # The Elasticsearch kv processor's reading: no quotes, a first-separator split.
        ("a=1,b=2,,", ES, [("a", "1"), ("b", "2")]),
        ("a=b=c,d= x ", ES, [("a", "b=c"), ("d", " x ")]),
        ('msg="x y",n=3', ES, [("msg", '"x y"'), ("n", "3")]),
        ("a.b=1,a.b=2", ES, [("a.b", "1"), ("a.b", "2")]),
        (
            'a=(x),b="y",c={z},d=[1',
            {**ES, "strip_brackets": True},
            [("a", "x"), ("b", "y"), ("c", "{z}"), ("d", "1")],
        ),
        (
            "Group: 7, Interface: eth1, Reason: slow, then stalled",
            {
                "reading": "elasticsearch",
                "pair_pattern": r",(?=[A-za-z1-9\s]+:)",
                "separator_pattern": r":\s*",
            },
            [("Group", "7"), (" Interface", "eth1"), (" Reason", "slow, then stalled")],
        ),
        (
            "src=192.0.2.10 dst=198.51.100.7",
            {**ES, "pair": " "},
            [("src", "192.0.2.10"), ("dst", "198.51.100.7")],
        ),
    ],
)
def test_kv_pairs_are_the_keys_and_values_a_line_reads_as(
    line: str, settings: dict[str, object] | None, pairs: list[tuple[str, str]]
) -> None:
    assert formats.kv_pairs(line, settings) == pairs


def test_kv_pairs_refuse_a_broken_line_and_bad_settings() -> None:
    with pytest.raises(ParseError):
        formats.kv_pairs('a="open')
    with pytest.raises(ValueError):
        formats.kv_pairs("a=1", {"pair": "="})
    with pytest.raises(ValueError):
        formats.kv_pairs("a=1", {"nosuchkey": 1})


@pytest.mark.parametrize("line", ["a=1,,b=2", ",a=1", "a=1,b", "", 'a="x,y"'])
def test_the_elasticsearch_kv_reading_fails_a_line_the_processor_fails(
    line: str,
) -> None:
    with pytest.raises(ParseError):
        formats.kv_pairs(line, ES)
    with pytest.raises(ParseError):
        formats.parse("kv", line, ES)


def test_the_elasticsearch_kv_reading_refuses_what_it_cannot_honour() -> None:
    for settings in (
        {"reading": "elasticsearch"},
        {**ES, "standalone": True},
        {**ES, "quote": "'"},
        {**ES, "next_key": True},
        {**ES, "pair_pattern": "a(?=b)c"},
        {"strip_brackets": True},
    ):
        with pytest.raises(ValueError, match="kv"):
            formats.kv_pairs("a=1", settings)


def test_the_elasticsearch_kv_reading_parses_a_line_into_fields() -> None:
    settings = {**ES, "pair": "; "}
    line = "Node=alpha01; Peer Address=192.0.2.15; Error Message=No answer in time."
    assert formats.parse("kv", line, settings) == {
        "Node": "alpha01",
        "Peer Address": "192.0.2.15",
        "Error Message": "No answer in time.",
    }


# --- the GIL and threads --------------------------------------------------


def test_a_long_record_releases_the_gil_and_a_short_one_keeps_it() -> None:
    plan = ParsePlan("kv")
    before = _detached_calls()
    plan.parse("a=1 b=2")
    assert _detached_calls() == before
    plan.parse(" ".join(f"k{i}={i}" for i in range(2000)))
    assert _detached_calls() > before


def test_threads_parse_the_same_plan_without_mixing_records() -> None:
    plan = ParsePlan("kv")
    failures: list[str] = []

    def work(tag: int) -> None:
        for n in range(300):
            result = plan.parse(f"thread={tag} n={n}")
            if result.fields != {"thread": str(tag), "n": str(n)}:
                failures.append(f"{tag}/{n}: {result.fields}")

    threads = [threading.Thread(target=work, args=(t,)) for t in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not failures[:3]


# --- config and binary formats --------------------------------------------

DESCRIPTORS = bytes.fromhex(
    "0a24"  # FileDescriptorSet.file
    + "0a07" + b"t.proto".hex()  # name
    + "120174"  # package t
    + "220e" + "0a014d" + "1209" + "0a0161" + "1801" + "2001" + "2805"  # message M { int32 a = 1; }
    + "6206" + b"proto3".hex()  # syntax
)  # fmt: skip


@pytest.mark.parametrize(
    ("name", "record", "want"),
    [
        ("ini", "[s]\nk=v\n", {"s.k": "v"}),
        ("properties", "a=1\nb=2", {"a": "1", "b": "2"}),
        ("dotenv", "A=1\nB=2", {"A": "1", "B": "2"}),
        ("headers", "Host: h\r\nX: y\r\n", {"headers.host": "h", "headers.x": "y"}),
        (
            "http",
            "GET /x HTTP/1.1\r\nHost: h\r\n\r\n",
            {"method": "GET", "path": "/x", "version": "1.1", "headers.host": "h"},
        ),
        ("msgpack", bytes([0x81, 0xA1, 0x61, 0x01]), {"a": 1}),
        (
            "msgpack",
            bytes([0x92, 0x07, 0x81, 0xA1, 0x6B, 0x02]),
            {"[0]": 7, "[1].k": 2},
        ),
        ("query", "a=1&b=two", {"a": "1", "b": "two"}),
        ("yaml", "a: 1\nb: [1, 2]\n", {"a": 1, "b": 1}),
        ("toml", "a = 1\n[t]\nb = 'x'\n", {"a": 1, "t.b": "x"}),
    ],
)
def test_the_config_and_binary_formats_read_their_records(
    name: str, record: str | bytes, want: dict[str, object]
) -> None:
    assert formats.parse(name, record) == want
    assert ParsePlan(name).parse(record).fields == want


def test_a_protobuf_message_reads_through_its_config_dict() -> None:
    config = {
        "descriptors": base64.b64encode(DESCRIPTORS).decode(),
        "message": "t.M",
    }
    assert formats.parse("protobuf", bytes([0x08, 0x96, 0x01]), config) == {"a": 150}
    plan = ParsePlan("protobuf", {"protobuf": config})
    assert plan.parse(bytes([0x08, 0x2A])).fields == {"a": 42}
    with pytest.raises(ResolveError) as caught:
        formats.parser("protobuf")
    assert caught.value.kind == "settings"
    with pytest.raises(ResolveError):
        formats.parser("protobuf", {**config, "message": "t.Missing"})
    with pytest.raises(ResolveError):
        formats.parser("protobuf", {"descriptors": "!!", "message": "t.M"})


@pytest.mark.parametrize(
    ("content_type", "want"),
    [
        ("application/json; charset=utf-8", "ndjson"),
        (b"Application/XML", "xml"),
        ("application/ld+json", "ndjson"),
        ("application/atom+xml", "xml"),
        ("text/csv", "csv"),
        ("application/x-protobuf", "protobuf"),
        ("text/plain", None),
        ("", None),
    ],
)
def test_http_body_format_names_the_stock_parser(
    content_type: str | bytes, want: str | None
) -> None:
    assert formats.http.body_format(content_type) == want
    with pytest.raises(TypeError):
        formats.http.body_format(5)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("data", "want"),
    [
        (bytes([0x81, 0xA1, 0x61, 0x01]), True),
        (bytes([0x92, 0x01, 0x02]), True),
        (bytes([0xDE, 0x00, 0x01, 0xA1, 0x61, 0x01]), True),
        (bytes([0xDC, 0x90, 0x61, 0xFF]), True),
        ("\u0710\u0720\u0717".encode(), False),
        (b'{"a":1}', False),
        (bytes([0xC0]), False),
        (b"", False),
    ],
)
def test_msgpack_looks_like_takes_a_map_or_array_marker_on_bytes_that_arent_text(
    data: bytes, want: bool
) -> None:
    assert formats.msgpack_looks_like(data) is want
    with pytest.raises(TypeError):
        formats.msgpack_looks_like("text")  # type: ignore[arg-type]


def test_auto_never_picks_msgpack() -> None:
    plan = ParsePlan("auto")
    for data in (bytes([0x81, 0xA1, 0x61, 0x01]), bytes([0x80]), b"\x80 caf\xe9"):
        assert plan.parse(data).format != "msgpack"


def test_a_w3c_file_reads_by_its_fields_line() -> None:
    reader = formats.W3cReader()
    assert reader.names is None
    with pytest.raises(ParseError, match="Fields"):
        reader.line("a b")
    assert reader.line("#Software: IIS") is None
    assert reader.line("#Fields: date time cs-method") is None
    assert reader.names == ["date", "time", "cs-method"]
    assert reader.line(b"2026-12-19 11:00:00 GET") == {
        "date": "2026-12-19",
        "time": "11:00:00",
        "cs-method": "GET",
    }
    with pytest.raises(ParseError, match="expected 3"):
        reader.line("a b")
    assert formats.W3cReader(["x", "y"]).line("1 2") == {"x": "1", "y": "2"}


# --- parsers written in Python --------------------------------------------


def mine(record: bytes) -> dict[str, object] | None:
    if not record.startswith(b"MINE "):
        return None
    key, _, value = record[5:].partition(b"=")
    return {
        "key": key.decode(),
        "n": int(value),
        "ok": True,
        "f": 1.5,
        "tags": ["a"],
        "skip": None,
    }


def test_a_python_parser_runs_in_a_chain_with_typed_fields() -> None:
    registry = Formats.stock()
    registry.register("mine", mine)
    plan = ParsePlan("mine", formats=registry)
    assert plan.parse("MINE a=3").fields == {
        "key": "a",
        "n": 3,
        "ok": True,
        "f": 1.5,
        "tags": ["a"],
    }
    assert plan.parse("other").status == "fallback"
    assert "mine" in registry
    assert "mine" not in Formats.stock()
    assert registry.parser("mine").parse(b"MINE z=1") == {
        "key": "z", "n": 1, "ok": True, "f": 1.5, "tags": ["a"],
    }  # fmt: skip


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ('[{"z": 1, "z": 3}]', [{"z": 1}]),
        ('[{"b": 1, "a": [{"k": {"x": 1}, "k": 2}], "b": 3}]', [{"b": 1, "a": [{"k": {"x": 1}}]}]),
        ('[{"k": [1, -2, 9223372036854775808]}]', [{"k": [1, -2, 2**63]}]),
        ('[{"k": [18446744073709551616, -9223372036854775809]}]', [{"k": [2.0**64, -(2.0**63)]}]),
        ('[{"k": [1.0, 1e2, 0.1, -0]}]', [{"k": [1.0, 100.0, 0.1, -0.0]}]),
        ('[{"k": ["\\u00e9\\ud83d\\ude00", true, null]}]', [{"k": ["\u00e9\U0001f600", True, None]}]),
        ('[{"k": 1e999}]', '[{"k": 1e999}]'),
    ],
)  # fmt: skip
def test_a_list_reads_as_python_with_the_first_of_two_equal_keys(
    text: str, value: object
) -> None:
    got = Formats.stock().parser("ndjson").parse(f'{{"a": {text}}}')
    # `repr` tells 1 from 1.0 and -0.0 from 0.0, and shows the order of a dict's keys.
    assert repr(got) == repr({"a": value})


@pytest.mark.parametrize(("depth", "reads"), [(127, True), (128, False)])
def test_a_list_past_the_depth_json_reads_stays_text(depth: int, reads: bool) -> None:
    registry = Formats.stock()
    registry.register(
        "deep", lambda record: {"a": nested(depth), "nan": [float("nan")]}
    )
    got = ParsePlan("deep", formats=registry).parse("x").fields
    assert got["a"] == (nested(depth) if reads else "[" * depth + "]" * depth)
    assert got["nan"] == "[NaN]"


def nested(depth: int) -> list[object]:
    value: list[object] = []
    for _ in range(depth - 1):
        value = [value]
    return value


def test_a_python_parsers_number_is_its_value_whatever_its_class_prints() -> None:
    class Loud(float):
        def __repr__(self) -> str:
            return "Loud"

    class Code(int, Enum):
        SEVEN = 7

    registry = Formats.stock()
    registry.register("mine", lambda record: {"f": Loud(1.5), "c": Code.SEVEN})
    got = ParsePlan("mine", formats=registry).parse("x").fields
    assert got == {"f": 1.5, "c": 7}
    assert [type(value) for value in got.values()] == [float, int]


def test_detect_literals_gate_the_python_parser_and_let_auto_pick_it() -> None:
    registry = Formats.stock()
    calls: list[bytes] = []

    def counted(record: bytes) -> dict[str, object] | None:
        calls.append(record)
        return mine(record)

    registry.register("tagged", counted, detect=["MINE "])
    chain = ParsePlan("syslog > tagged", formats=registry)
    nested = chain.parse("<1>Nov 26 11:22:33 h MINE a=3").fields
    assert nested["tagged.n"] == 3
    assert ParsePlan("auto", formats=registry).parse("MINE a=3").format == "tagged"
    calls.clear()
    assert ParsePlan("tagged", formats=registry).parse("no marker").status == "fallback"
    assert calls == []


def test_a_python_parser_that_raises_gives_a_parse_error_result() -> None:
    registry = Formats.stock()
    registry.register("boom", lambda record: 1 / 0)
    result = ParsePlan("boom", fallback="reject", formats=registry).parse("x")
    assert result.status == "rejected"
    assert result.error is not None
    assert result.error.kind == "other"
    assert "division by zero" in result.error.reason
    registry.register("badvalue", lambda record: {1: "x"})
    assert (
        ParsePlan("badvalue", fallback="reject", formats=registry).parse("x").error.kind
        == "other"
    )


def test_registering_a_bad_parser_is_refused() -> None:
    registry = Formats.stock()
    with pytest.raises(ResolveError) as caught:
        registry.register("Bad", mine)
    assert caught.value.kind == "bad_name"
    with pytest.raises(ResolveError) as caught:
        registry.register("cef", mine)
    assert caught.value.kind == "undetectable"
    with pytest.raises(TypeError):
        registry.register("x", 5)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        registry.register("y", mine, detect=[1])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        registry.register("y", mine, detect="MINE")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        registry.register("z", mine, detect=[""])


def test_a_factory_builds_a_python_parser_from_each_name_settings() -> None:
    registry = Formats.stock()
    registry.register_factory(
        "fac", lambda settings: lambda record: {"s": str(settings)}
    )
    assert ParsePlan("fac", {"fac": {"a": 1}}, formats=registry).parse("x").fields == {
        "s": "{'a': 1}"
    }
    assert ParsePlan("fac", formats=registry).parse("x").fields == {"s": "None"}
    registry.register_factory("bad", lambda settings: 5)
    with pytest.raises(ResolveError, match="callable"):
        ParsePlan("bad", formats=registry)
    with pytest.raises(ResolveError):
        registry.register_factory("Bad", lambda settings: mine)
    with pytest.raises(TypeError):
        registry.register_factory("x", 5)  # type: ignore[arg-type]


def finishes(call: Callable[[], object], seconds: float = 10) -> bool:
    worker = threading.Thread(target=call, daemon=True)
    worker.start()
    worker.join(timeout=seconds)
    return not worker.is_alive()


def test_a_factory_that_calls_back_into_its_registry_does_not_deadlock() -> None:
    registry = Formats.stock()
    seen: list[int] = []

    def factory(settings: object) -> Callable[[bytes], dict[str, object] | None]:
        seen.append(len(registry))
        registry.parser("syslog")
        registry.register("again", mine)
        return mine

    registry.register_factory("fac", factory)
    assert finishes(lambda: registry.parser("fac"))
    assert finishes(lambda: ParsePlan("fac", formats=registry))
    assert finishes(lambda: grippo._grippo.format_parser("fac", formats=registry))
    assert len(seen) == 3
    assert "again" in registry


def test_a_python_parser_takes_the_gil_per_call_from_many_threads() -> None:
    registry = Formats.stock()
    registry.register("mine", mine)
    plan = ParsePlan("mine", formats=registry)
    failures: list[object] = []

    def work(tag: int) -> None:
        for n in range(200):
            fields = plan.parse(f"MINE t{tag}={n}").fields
            if (fields["key"], fields["n"]) != (f"t{tag}", n):
                failures.append(fields)

    threads = [threading.Thread(target=work, args=(t,)) for t in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not failures[:3]


@pytest.mark.parametrize(
    ("name", "record", "field", "want"),
    [
        ("hec", '{"event":"login","host":"web-1"}', "host", "web-1"),
        ("hec", r'{"event":"say \"hi\"","host":"web-1"}', "message", 'say "hi"'),
        (
            "beats",
            '{"@metadata":{"beat":"filebeat"},"message":"up"}',
            "@metadata.beat",
            "filebeat",
        ),
        ("uri", "https://example.com:8080/a/b?q=1#top", "host", "example.com"),
        ("uri", "https://example.com:8080/a/b?q=1#top", "port", 8080),
    ],
)
def test_the_dialects_and_uri_read_a_record_through_a_plan(
    name: str, record: str, field: str, want: object
) -> None:
    assert ParsePlan(name).parse(record).fields[field] == want
    assert formats.parse(name, record)[field] == want  # type: ignore[index]
    assert ParsePlan(name).parse("").status == "fallback"


# --- framing through a plan -----------------------------------------------

FRAMINGS = [
    ("stream", {"kind": "stream"}, [b"ab", b"c\nd", b"e\n"]),
    (
        "multi_line",
        {"kind": "multi_line"},
        [b"ERROR boom", b"\tat a.B.c(B.java:1)", b"INFO next"],
    ),
    ("none", {"kind": "none", "trim_cr": True}, [b"a=1\r", b"b=2\r"]),
    ("json_array", {"kind": "json_array"}, [b'[1,{"a":2},"x"]']),
]


def feed_all(framer: object, inputs: list[bytes]) -> tuple[list[bytes], list[bytes]]:
    state = FrameState()
    made = [f.bytes for chunk in inputs for f in framer.frame(chunk, state)]  # type: ignore[attr-defined]
    return made, [f.bytes for f in framer.finish(state)]  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("config", "inputs"),
    [row[1:] for row in FRAMINGS],
    ids=[row[0] for row in FRAMINGS],
)
def test_a_plan_frames_as_the_framing_plan_of_its_config_does(
    config: dict[str, object], inputs: list[bytes]
) -> None:
    plan = ParsePlan.from_config({"chain": "kv", "framing": config})
    assert feed_all(plan, inputs) == feed_all(FramingPlan(config), inputs)
    assert sum(len(part) for part in feed_all(plan, inputs)) > 0


def test_a_plan_frames_a_syslog_file_into_the_records_it_then_parses() -> None:
    lines = [r for f in committed_files(["syslog"]) for r in f.records()][:500]
    plan = ParsePlan.from_config({"chain": "syslog", "framing": {"kind": "stream"}})
    state = FrameState()
    made = [f.bytes for f in plan.frame(b"\n".join(lines) + b"\n", state)]
    made += [f.bytes for f in plan.finish(state)]
    assert made == lines
    assert [plan.parse(record).status for record in made] == [
        plan.parse(line).status for line in lines
    ]


def test_a_plan_releases_a_held_record_on_flush_and_finish_and_frames_alone_without_state() -> (
    None
):
    plan = ParsePlan.from_config(
        {"chain": "kv", "framing": {"kind": "multi_line", "timeout_ms": 1000}}
    )
    state = FrameState()
    assert plan.frame(b"ERROR boom", state, now=10.0) == []
    assert plan.flush(state, now=10.5) == []
    assert [f.bytes for f in plan.flush(state, now=11.0)] == [b"ERROR boom"]
    held = ParsePlan.from_config({"chain": "kv", "framing": {"kind": "stream"}})
    assert [f.bytes for f in held.frame(b"x\ny")] == [b"x"]
    state = FrameState()
    assert held.frame(b"x\ny", state)[0].bytes == b"x"
    assert [f.bytes for f in held.finish(state)] == [b"y"]
    for bad in (5, None):
        with pytest.raises(TypeError):
            held.frame(bad)  # type: ignore[arg-type]
    with pytest.raises(FrameError) as caught:
        ParsePlan.from_config(
            {"chain": "kv", "framing": {"kind": "stream", "max_bytes": 4}}
        ).frame(b"abcdefgh\nok\n")
    assert caught.value.kind == "too_long"


@pytest.mark.parametrize("call", [formats.parse, formats.syslog.parse])
def test_a_parse_call_s_types_resolve(call: Callable[..., object]) -> None:
    assert get_type_hints(call)["return"] == dict[str, _FieldValue] | None
