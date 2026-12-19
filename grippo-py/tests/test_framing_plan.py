#  Project:   grippo
#  File:      grippo-py/tests/test_framing_plan.py
#  Purpose:   grippo.framing.FramingPlan splits and joins inputs as the Rust framers do
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The plan's rows are the Rust framer tests' (`src/up_tests/framer.rs`), through a dict config."""

import json
import pickle

import pytest
from _corpus import committed_files
from grippo.framing import Frame, FrameError, FramingPlan, FrameState


def bodies(frames: list[Frame]) -> list[bytes]:
    return [f.bytes for f in frames]


def run(config: dict[str, object], inputs: list[bytes], **limits: int) -> list[bytes]:
    """The records of `inputs` fed one source in turn, then its end."""
    plan = FramingPlan(config, **limits)
    state = FrameState()
    out: list[bytes] = []
    for chunk in inputs:
        out += bodies(plan.frame(chunk, state))
    return out + bodies(plan.finish(state))


CRI = {"kind": "container", "format": "cri"}
JSON_FILE = {"kind": "container", "format": "json_file"}

ROWS = [
    (
        "cri P pieces join to the F",
        CRI,
        [b"T1 stdout P ab\n", b"T2 stdout P cd\nT3 stdout F ef\n"],
        [b"T1 stdout F abcdef"],
    ),
    (
        "cri stdout and stderr join apart",
        CRI,
        [b"T stdout P a\nT stderr F err\nT stdout F b\n"],
        [b"T stderr F err", b"T stdout F ab"],
    ),
    (
        "cri tags join in order",
        CRI,
        [b"T stdout P:x a\n", b"T stdout F:y b"],
        [b"T stdout F:x:y ab"],
    ),
    (
        "cri a P with no F is released as a piece",
        CRI,
        [b"T stdout P a\n", b"T stdout P b\n"],
        [b"T stdout P ab"],
    ),
    (
        "json_file pieces join in the log string",
        JSON_FILE,
        [
            b'{"log":"ab","stream":"stdout","time":"t1"}',
            b'{"log":"cd\\n","stream":"stdout","time":"t2"}',
        ],
        [b'{"log":"abcd\\n","stream":"stdout","time":"t1"}'],
    ),
    ("none passes an input whole", {"kind": "none"}, [b"a=1\r"], [b"a=1\r"]),
    ("none trims the CR", {"kind": "none", "trim_cr": True}, [b"a=1\r"], [b"a=1"]),
    (
        "json_array splits elements",
        {"kind": "json_array"},
        [b'[1,{"a":2},"x"]'],
        [b"1", b'{"a":2}', b'"x"'],
    ),
    (
        "json_array takes a lone object",
        {"kind": "json_array"},
        [b'{"a":1}'],
        [b'{"a":1}'],
    ),
    (
        "json_pointer finds the records",
        {"kind": "json_pointer", "pointer": "/data/items"},
        [b'{"data":{"items":[{"a":1},{"a":2}]}}'],
        [b'{"a":1}', b'{"a":2}'],
    ),
    (
        "json_pointer with require_array frames an array as it does without",
        {"kind": "json_pointer", "pointer": "/items", "require_array": True},
        [b'{"items":[{"a":1},{"a":2}]}', b'{"items":[]}'],
        [b'{"a":1}', b'{"a":2}'],
    ),
    (
        "stream msgpack with limits frames a value inside them",
        {"kind": "stream", "split": "msgpack", "max_depth": 2, "max_values": 3},
        [b"\x92\x01", b"\x02\xc0\x91\x01"],
        [b"\x92\x01\x02", b"\xc0", b"\x91\x01"],
    ),
    (
        "multi_line joins a stack trace",
        {"kind": "multi_line"},
        [b"ERROR boom", b"\tat a.B.c(B.java:1)", b"INFO next"],
        [b"ERROR boom\n\tat a.B.c(B.java:1)", b"INFO next"],
    ),
    (
        "multi_line starts at a pattern",
        {"kind": "multi_line", "start": r"\d{4}-", "continuation": []},
        [b"2026-01-01 a", b"b", b"2026-01-02 c"],
        [b"2026-01-01 a\nb", b"2026-01-02 c"],
    ),
    (
        "stream joins a cut line",
        {"kind": "stream"},
        [b"ab", b"c\nd", b"e\n"],
        [b"abc", b"de"],
    ),
    (
        "stream over octet counting",
        {"kind": "stream", "split": "octet_counted"},
        [b"15 <13>hello w", b"orld"],
        [b"<13>hello world"],
    ),
]


@pytest.mark.parametrize(
    ("name", "config", "inputs", "records"), ROWS, ids=[r[0] for r in ROWS]
)
def test_a_plan_makes_the_records_rust_makes(
    name: str, config: dict[str, object], inputs: list[bytes], records: list[bytes]
) -> None:
    assert run(config, inputs) == records


def test_a_plan_takes_the_corpus_cri_lines() -> None:
    lines = [
        r for f in committed_files(["cri"]) for r in f.records() if b" stdout F " in r
    ]
    assert len(lines) > 1
    # A whole F line goes on as it came, and each is framed alone.
    assert run(CRI, [line + b"\n" for line in lines]) == lines


def test_a_multi_line_record_waits_for_its_timeout() -> None:
    plan = FramingPlan({"kind": "multi_line", "timeout_ms": 1000})
    state = FrameState()
    assert plan.frame(b"ERROR boom", state, now=10.0) == []
    assert plan.flush(state, now=10.5) == []
    assert bodies(plan.flush(state, now=11.0)) == [b"ERROR boom"]
    assert plan.flush(state, now=12.0) == []


def test_a_plan_without_a_state_frames_the_input_alone() -> None:
    plan = FramingPlan({"kind": "stream"})
    assert bodies(plan.frame(b"a\nb")) == [b"a"]
    assert bodies(plan.frame(b"c\n")) == [b"c"]


def test_otlp_json_records_carry_their_resource_and_scope() -> None:
    doc = {
        "resourceLogs": [
            {
                "resource": {"attributes": []},
                "scopeLogs": [
                    {
                        "scope": {"name": "s"},
                        "logRecords": [
                            {"body": {"stringValue": "a"}},
                            {"body": {"stringValue": "b"}},
                        ],
                    }
                ],
            }
        ]
    }
    plan = FramingPlan({"kind": "otlp_json"})
    made = plan.frame(json.dumps(doc).encode())
    assert [json.loads(f.bytes)["body"]["stringValue"] for f in made] == ["a", "b"]
    assert {"resource", "scope"} <= set(made[0].context)
    assert all(isinstance(v, bytes) for v in made[0].context.values())
    auto = FramingPlan({"kind": "auto"})
    assert bodies(auto.frame(b"plain")) == [b"plain"]
    assert len(auto.frame(json.dumps(doc).encode())) == 2


def test_a_frame_pickles_with_its_context() -> None:
    frame = Frame(b"x", {"resource": b"r"})
    copy = pickle.loads(pickle.dumps(frame))  # noqa: S301
    assert (copy.bytes, copy.context) == (b"x", {"resource": b"r"})
    assert "Frame(b'x'" in repr(frame)


FAILURES = [
    (
        "json_array malformed",
        {"kind": "json_array"},
        b"[1,",
        "malformed",
        {"offset": 0},
    ),
    (
        "json_array too many",
        {"kind": "json_array"},
        b"[1,2,3]",
        "too_many",
        {"limit": 2},
    ),
    (
        "stream oversize",
        {"kind": "stream", "max_bytes": 4},
        b"abcdefgh\nok\n",
        "too_long",
        {"length": 9, "limit": 4},
    ),
    (
        "json_pointer with require_array and nothing at the pointer",
        {"kind": "json_pointer", "pointer": "/items", "require_array": True},
        b'{"x":1}',
        "malformed",
        {},
    ),
    (
        "json_pointer with require_array and a string at the pointer",
        {"kind": "json_pointer", "pointer": "/items", "require_array": True},
        b'{"items":"k"}',
        "malformed",
        {},
    ),
    (
        "w3c without fields",
        {"kind": "w3c"},
        b"2024-01-15 09:00:01 1.2.3.4",
        "malformed",
        {},
    ),
]


@pytest.mark.parametrize(
    ("name", "config", "data", "kind", "attrs"), FAILURES, ids=[f[0] for f in FAILURES]
)
def test_a_framer_failure_carries_the_frames_made(
    name: str, config: dict[str, object], data: bytes, kind: str, attrs: dict[str, int]
) -> None:
    plan = FramingPlan(config, max_records=2)
    with pytest.raises(FrameError) as caught:
        plan.frame(data)
    error = caught.value
    assert error.kind == kind
    for key, value in attrs.items():
        assert getattr(error, key) == value
    assert isinstance(error, ValueError)
    copy = pickle.loads(pickle.dumps(error))  # noqa: S301
    assert (copy.kind, str(copy), bodies(copy.frames)) == (
        kind,
        str(error),
        bodies(error.frames),
    )


def test_a_stream_plan_keeps_the_records_around_a_bad_one() -> None:
    plan = FramingPlan({"kind": "stream", "max_bytes": 4})
    with pytest.raises(FrameError) as caught:
        plan.frame(b"ab\nabcdefgh\ncd\n")
    assert bodies(caught.value.frames) == [b"ab", b"cd"]


def test_a_stream_ended_inside_a_frame_is_truncated() -> None:
    plan = FramingPlan({"kind": "stream", "split": "octet_counted"})
    state = FrameState()
    assert plan.frame(b"15 <13>hello", state) == []
    with pytest.raises(FrameError) as caught:
        plan.finish(state)
    assert caught.value.kind == "truncated"
    assert bodies(plan.finish(state)) == []


INVALID = [
    {"kind": "nope"},
    {"kind": "stream", "bogus": 1},
    {"kind": "stream", "max_bytes": 0},
    {"kind": "stream", "split": "octet_counted", "encoding": "utf16le"},
    {"kind": "stream", "split": "msgpack", "max_depth": 0},
    {"kind": "stream", "split": "msgpack", "max_values": 0},
    {"kind": "json_pointer", "pointer": "/a", "require_array": "yes"},
    {"kind": "multi_line", "max_lines": 0},
    {"kind": "multi_line", "start": "("},
    {"kind": "json_pointer", "pointer": "data"},
    {"kind": "container", "format": "syslog"},
    {},
    5,
]


@pytest.mark.parametrize("config", INVALID, ids=repr)
def test_a_bad_config_raises_value_error(config: object) -> None:
    with pytest.raises(ValueError):  # noqa: PT011
        FramingPlan(config)  # type: ignore[arg-type]


def test_a_plan_reports_its_config_and_bounds() -> None:
    plan = FramingPlan(
        {"kind": "multi_line", "start": "x"}, max_records=7, max_groups=9
    )
    assert plan.config["kind"] == "multi_line"
    assert plan.config["start"] == "x"
    assert (plan.max_records, plan.max_groups) == (7, 9)
    assert FramingPlan({"kind": "none"}).max_records == 1_000_000
    assert FramingPlan(plan.config).config == plan.config
    for bad in ({"max_records": 0}, {"max_groups": 0}):
        with pytest.raises(ValueError, match="at least 1"):
            FramingPlan({"kind": "none"}, **bad)


def test_a_bad_clock_or_input_raises() -> None:
    plan = FramingPlan({"kind": "none"})
    with pytest.raises(ValueError, match="now"):
        plan.frame(b"a", now=-1.0)
    with pytest.raises(ValueError, match="now"):
        plan.frame(b"a", now=float("nan"))
    with pytest.raises(TypeError):
        plan.frame(5)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("name", "config", "inputs", "records"), ROWS, ids=[r[0] for r in ROWS]
)
def test_frame_bytes_gives_the_bytes_frame_gives(
    name: str, config: dict[str, object], inputs: list[bytes], records: list[bytes]
) -> None:
    plan = FramingPlan(config)
    state = FrameState()
    out: list[bytes] = []
    for chunk in inputs:
        out += plan.frame_bytes(chunk, state)
    assert out + bodies(plan.finish(state)) == records


def test_frame_bytes_raises_with_bytes_frames() -> None:
    plan = FramingPlan({"kind": "stream", "max_bytes": 4})
    with pytest.raises(FrameError) as caught:
        plan.frame_bytes(b"ab\nabcdefgh\ncd\n")
    assert caught.value.frames == [b"ab", b"cd"]
