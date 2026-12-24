#  Project:   grippo
#  File:      grippo-py/tests/test_classify.py
#  Purpose:   CEL classified from Python as scalo-rs classifies it from Rust
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`Program.compile` options and `names` give the tiers scalo-rs's classifier gives.

`fixtures/cel_classifier_parity.json` is scalo-rs's `tests/fixtures/cel_classifier_parity.json`
(Apache-2.0), the corpus its Rust classifier and dfe-engine's Python one both pass.
"""

import json
import math
from pathlib import Path

import pytest
from grippo import Program, ProgramSet, Refusal, ValueProgram, names

FIXTURE = Path(__file__).parent / "fixtures" / "cel_classifier_parity.json"
VALUE_RECORD = b'{"risk": 95, "bytes_in": 10, "bytes_out": 20, "tags": ["hot", "cold"]}'
CASES = json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]

# Calls that put an expression in Tier 3, as scalo-rs's classifier lists them.
RESTRICTED = frozenset(
    {
        "matches",
        "map",
        "filter",
        "exists",
        "all",
        "exists_one",
        "existsOne",
        "timestamp",
        "duration",
    }
)


def classify(expression: str) -> tuple[int, list[str]]:
    """Return the tier and the sorted field paths, as scalo-rs's `classify` does."""
    text = expression.strip()
    try:
        Program.compile(
            text, root_presence=True, missing_parent_false=True, allow_regex=False
        )
    except Refusal:
        found = names(text)
        restricted = any(call.name in RESTRICTED for call in found.calls)
        return (3 if restricted else 2), sorted(found.fields)
    return 1, []


@pytest.mark.parametrize("case", CASES, ids=[c["expression"] for c in CASES])
def test_a_filter_classifies_as_scalo_rs_classifies_it(case: dict) -> None:
    tier, fields = classify(case["expression"])
    assert tier == case["tier"]
    if "fields" in case:
        assert fields == sorted(case["fields"])


def test_a_set_of_the_corpus_refuses_what_classifies_past_tier_1() -> None:
    texts = [case["expression"] for case in CASES]
    found = ProgramSet.compile(texts, root_presence=True, missing_parent_false=True)
    refused = found.refused()
    assert [at for at, _ in refused] == [
        at for at, case in enumerate(CASES) if case["tier"] != 1
    ]
    for at, refusal in refused:
        with pytest.raises(Refusal) as caught:
            Program.compile(texts[at], root_presence=True, missing_parent_false=True)
        alone = caught.value
        assert (refusal.why, refusal.span, refusal.error_class) == (
            alone.why,
            alone.span,
            alone.error_class,
        )


@pytest.mark.parametrize(
    ("text", "record", "want"),
    [
        ("has(_table)", b'{"_table":1}', True),
        ("has(_table)", b'{"x":1}', False),
        ("has( _internal )", b'{"_internal":1}', True),
        ("!has(_internal)", b'{"_internal":1}', False),
        ("!has(_internal)", b'{"x":1}', True),
        ("! has(  _table  )", b'{"x":1}', True),
    ],
)
def test_has_on_a_bare_name_lowers_only_with_root_presence(
    text: str, record: bytes, want: bool
) -> None:
    with pytest.raises(Refusal):
        Program.compile(text)
    got = Program.compile(text, root_presence=True).eval(record)
    assert got.error is None
    assert bool(got) is want


@pytest.mark.parametrize(
    ("text", "record", "want"),
    [
        ('tags.exists(t, t == "hot")', b'{"tags":["hot","cold"]}', True),
        ('tags.exists(t, t == "hot")', b'{"tags":[]}', False),
        ("a < b", b'{"a":1,"b":2}', True),
        ("a < b", b'{"b":2}', "missing_root"),
        ("a.x == b", b'{"a":{},"b":1}', "missing_field"),
        ("bytes_in + bytes_out > 100", b'{"bytes_in":60,"bytes_out":50}', True),
        ("bytes_in + 1 > 0", b'{"bytes_in":"60"}', "type_mismatch"),
        ("1 / (a - a) == 0", b'{"a":1}', "out_of_range"),
        ('size("é") == 1 && name.size() == 1', '{"name":"é"}', True),
        ('semver(v).isLessThan(semver("8.15.0"))', b'{"v":"8.9.0"}', True),
        ('semver(v).isLessThan(semver("8.15.0"))', b'{"v":"8.9"}', "function"),
        ('semver(v).isLessThan(semver("8.15.0"))', b'{"v":null}', "type_mismatch"),
    ],
)
def test_fallback_runs_a_refused_filter_on_cel(
    text: str, record: bytes | str, want: bool | str
) -> None:
    with pytest.raises(Refusal):
        Program.compile(text)
    program = Program.compile(text, fallback=True)
    assert program.engine == "cel"
    got = program.eval(record)
    assert (got.error or bool(got)) == want
    assert program.explain() == f"cel({text})"


@pytest.mark.parametrize(
    ("text", "record", "want"),
    [
        (
            'has(_table) && tags.exists(t, t == "hot")',
            b'{"_table":1,"tags":["hot"]}',
            True,
        ),
        (
            '!has(_internal) && tags.exists(t, t == "hot")',
            b'{"_internal":1,"tags":["hot"]}',
            False,
        ),
        ('has(metadata.source) || tags.exists(t, t == "hot")', b'{"tags":[]}', False),
        (
            "has(metadata.source) || size(tags) + 1 > 1",
            b'{"metadata":{"source":"x"}}',
            True,
        ),
        (
            "ok == 1 || tags.exists(t, t == bad)",
            b'{"ok":1,"tags":["x"],"bad":tru}',
            True,
        ),
    ],
)
def test_fallback_reads_fields_as_the_lowering_does(
    text: str, record: bytes, want: bool
) -> None:
    scalo = {"root_presence": True, "missing_parent_false": True}
    with pytest.raises(Refusal):
        Program.compile(text, **scalo)
    program = Program.compile(text, fallback=True, **scalo)
    assert program.engine == "cel"
    got = program.eval(record)
    assert got.error is None
    assert bool(got) is want


def test_fallback_leaves_a_lowered_filter_lowered() -> None:
    program = Program.compile('host == "h1"', fallback=True)
    assert program.engine == "lowered"
    assert program.eval(b'{"host":"h1"}')


@pytest.mark.parametrize(
    ("text", "why", "error_class"),
    [
        ("tags.exists(t, t ==", "Syntax error: ", "malformed"),
        (
            'tags.exists(t, t.matches("x"))',
            "matches(), which runs only with Options::allow_regex",
            "refused",
        ),
        ("(" * 100 + "a == 1" + ")" * 100, "nesting deeper than cel compiles", "limit"),
    ],
    ids=["unclosed", "regex", "nested"],
)
def test_fallback_refuses_what_cel_cant_run(
    text: str, why: str, error_class: str
) -> None:
    for compile_with in (Program.compile, ValueProgram.compile):
        with pytest.raises(Refusal) as caught:
            compile_with(text, fallback=True)
        assert caught.value.why.startswith(why)
        assert caught.value.error_class == error_class


@pytest.mark.parametrize(
    ("text", "fallback", "engine", "want"),
    [
        ('risk > 80 ? "high" : "low"', False, "lowered", "high"),
        ("bytes_in + bytes_out", False, "lowered", 30),
        ("tags", False, "lowered", ["hot", "cold"]),
        ("risk > 90", False, "lowered", True),
        ("bytes_in * 2", True, "cel", 20),
        ("double(bytes_in) / 4.0", True, "cel", 2.5),
        ('tags.map(t, t + "!")', True, "cel", ["hot!", "cold!"]),
        ('{"n": bytes_in, "m": null}', True, "cel", {"n": 10, "m": None}),
        ("uint(bytes_in)", True, "cel", 10),
        ('semver("v1.2", true).minor()', True, "cel", 2),
        ('tags.exists(t, t == "hot") ? "hot" : "cold"', True, "cel", "hot"),
    ],
)
def test_a_value_program_gives_the_value(
    text: str, fallback: bool, engine: str, want: object
) -> None:
    if fallback:
        with pytest.raises(Refusal):
            ValueProgram.compile(text)
    program = ValueProgram.compile(text, fallback=fallback)
    assert isinstance(program, ValueProgram)
    assert program.engine == engine
    assert program.eval(VALUE_RECORD) == want


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("missing + 1", "missing_root"),
        ('bytes_in + "x"', "type_mismatch"),
        ("1 / (bytes_in - bytes_in)", "out_of_range"),
        ("tags[5]", "out_of_range"),
        ("b'x'", "type_mismatch"),
        ('[double("NaN")]', "out_of_range"),
        ('{1: "a", "1": "b"}', "duplicate_key"),
        ('{true: 1, "true": 2}', "duplicate_key"),
        ('{1: "a", 1u: "b"}', "duplicate_key"),
    ],
)
def test_a_value_error_raises_its_name(text: str, error: str) -> None:
    program = ValueProgram.compile(text, fallback=True)
    assert isinstance(program, ValueProgram)
    with pytest.raises(ValueError, match=f"^{error}$"):
        program.eval(VALUE_RECORD)


def test_a_value_keeps_its_number_kind() -> None:
    record = b'{"big": 18446744073709551615, "neg": -1, "half": 0.5}'
    for text, want in [("big", 2**64 - 1), ("neg", -1), ("half", 0.5)]:
        program = ValueProgram.compile(text)
        assert isinstance(program, ValueProgram)
        got = program.eval(record)
        assert got == want
        assert type(got) is type(want)
    for text in ['double("NaN")', 'double("inf")', 'double("-inf")']:
        program = ValueProgram.compile(text, fallback=True)
        assert isinstance(program, ValueProgram)
        got = program.eval(record)
        assert isinstance(got, float)
        assert math.isnan(got) or math.isinf(got)


def test_a_duplicate_key_keeps_its_first_value_on_both_engines() -> None:
    record = b'{"m": {"k": 1, "k": 2, "n": {"j": "a", "j": "b"}}}'
    lowered = ValueProgram.compile("m")
    on_cel = ValueProgram.compile("[m][0]", fallback=True)
    assert isinstance(lowered, ValueProgram)
    assert isinstance(on_cel, ValueProgram)
    assert (lowered.engine, on_cel.engine) == ("lowered", "cel")
    want = {"k": 1, "n": {"j": "a"}}
    assert lowered.eval(record) == want
    assert on_cel.eval(record) == want


def test_a_value_program_refuses_what_neither_engine_runs() -> None:
    with pytest.raises(Refusal, match="^Syntax error: .* at 10..10$"):
        ValueProgram.compile("bytes_in *", fallback=True)
    with pytest.raises(TypeError):
        ValueProgram.compile("bytes_in", fallback=True).eval(10)


@pytest.mark.parametrize(
    ("text", "fields", "calls"),
    [
        ('tags.exists(t, t == "hot")', ["tags"], [("exists", True)]),
        ("items.all(i, i.size > 0)", ["items"], [("all", True)]),
        (
            'tags.filter(t, t.startsWith("p")).map(u, u + x)',
            ["tags", "x"],
            [("filter", True), ("startsWith", True), ("map", True)],
        ),
        ("a.b.c == d && size(e) > 1", ["a.b.c", "d", "e"], [("size", False)]),
        (
            'msg.contains("x") && msg.size() > 0',
            ["msg"],
            [("contains", True), ("size", True)],
        ),
        ('tags["k"] == "v"', ["tags.k"], []),
        ("t == 1 && xs.exists(t, t > 1)", ["t", "xs"], [("exists", True)]),
        ('"a.b" == c // d', ["c"], []),
        ("", [], []),
    ],
)
def test_names_reads_fields_and_calls_without_loop_variables(
    text: str, fields: list[str], calls: list[tuple[str, bool]]
) -> None:
    found = names(text)
    assert found.fields == fields
    assert [(c.name, c.method) for c in found.calls] == calls


def test_a_call_is_named_by_the_function_it_resolves_to() -> None:
    found = names("optional.of(x).hasValue() && .a == 1 && y.of(2)")
    assert found.fields == ["x", "a", "y"]
    calls = [(c.name, c.function, c.method) for c in found.calls]
    assert calls == [
        ("of", "optional.of", False),
        ("hasValue", "hasValue", True),
        ("of", "of", True),
    ]


def test_a_call_span_is_in_str_indices() -> None:
    text = '"hé" == h && size(x) > 0'
    (call,) = names(text).calls
    start, end = call.span
    assert text[start:end] == "size"


@pytest.mark.parametrize(
    "text",
    [
        'x.matches\x0b("a")',
        'x.matches\xa0("a")',
        'hé == "é" || x.matches("a")',
        'x == "open',
    ],
)
def test_names_raises_on_text_neither_engine_compiles(text: str) -> None:
    with pytest.raises(Refusal) as caught:
        names(text)
    assert caught.value.error_class == "malformed"
    start, end = caught.value.span
    assert 0 <= start <= end <= len(text)


def test_a_refusal_span_is_in_str_indices_after_non_ascii_text() -> None:
    # "é" is two bytes, so a byte span would land one character late.
    with pytest.raises(Refusal) as caught:
        names('"é" == "é" || x.matches\x0b("a")')
    assert caught.value.span[0] == 23
    # Grammar, token and macro errors past the same character, and a
    # character inside a has() the fallback rewrites under root_presence.
    for text, presence, why, at in [
        ('"é" == x && severity == && y', False, "Syntax error: ", "&"),
        ('"é" == x && has(y)', False, "invalid argument to has() macro", "y"),
        ('"é" == x && a.?b == 1', False, "unsupported syntax '.?'", "."),
        ('"é" == x && while == 1', False, "reserved identifier: while", "w"),
        ('"é" == x && y == 99999999999999999999', False, "invalid int literal", "9"),
        ("has(// é\nx) && == y", True, "Syntax error: ", "="),
        # A macro's error and a token's together: the span is the first one's.
        (
            '"é" == x && has(y) && while == 1',
            False,
            "invalid argument to has() macro",
            "y",
        ),
        (
            '"é" == x && while == 1 && has(y)',
            False,
            "reserved identifier: while",
            "w",
        ),
    ]:
        refusals = []
        for compile_with in (Program.compile, ValueProgram.compile):
            with pytest.raises(Refusal) as caught:
                compile_with(text, fallback=True, root_presence=presence)
            refusals.append(caught.value)
        refused = ProgramSet.compile(
            [text], fallback=True, root_presence=presence
        ).refused()
        refusals.append(refused[0][1])
        for refusal in refusals:
            assert refusal.why.startswith(why)
            start, end = refusal.span
            assert text[start:end] == at


@pytest.mark.parametrize("compile_with", [Program.compile, ValueProgram.compile])
def test_a_malformed_refusal_carries_cels_parse_error(compile_with) -> None:
    with pytest.raises(Refusal) as caught:
        compile_with("severity == && x", fallback=True, root_presence=True)
    assert "Syntax error" in caught.value.why
    assert caught.value.span == (12, 13)
    assert caught.value.error_class == "malformed"


@pytest.mark.parametrize(
    ("text", "want"),
    [
        ('timestamp("2026-03-04T05:06:07Z").getFullYear()', 2026),
        ('timestamp("2026-03-04T05:06:07Z").getMonth()', 2),
        ('duration("90m").getHours()', 1),
        ('duration("1h") > duration("30m")', True),
        ("{'a': 1}.all(k, v, v > 0)", True),
        ("tags.exists(i, v, i == 1 && v == 'cold')", True),
        ("type(1) == int", True),
        ("type(duration('1s')) == google.protobuf.Duration", True),
        ("type(risk) in [int, uint]", True),
        ("type(tags) == list && type(risk) != string", True),
        # A type name is cel's type only where a type() is compared with it.
        ('type == "login" && type(1) == int', True),
        ('type != "login" || type(type) == string', True),
    ],
)
def test_the_fallback_runs_scalo_pys_forms(text: str, want: object) -> None:
    record = b'{"risk": 95, "tags": ["hot", "cold"], "type": "login"}'
    program = ValueProgram.compile(text, fallback=True, root_presence=True)
    assert isinstance(program, ValueProgram)
    assert program.eval(record) == want


@pytest.mark.parametrize(
    ("text", "fields"),
    [
        ("x.all(k, v, v > 0)", ["x"]),
        ("m.exists(k, v, k == y)", ["m", "y"]),
        ("type(1) == int", []),
        ("type(timestamp(t)) == google.protobuf.Timestamp", ["t"]),
        ("type(1) != google.protobuf.`Duration`", ["google.protobuf.Duration"]),
        ("type(1) != google.`protobuf`.Duration", ["google.protobuf.Duration"]),
        ("type(1) != google.protobuf.// c\n`Duration`", ["google.protobuf.Duration"]),
        ("type(1) != google.// c\n`protobuf`.Duration", ["google.protobuf.Duration"]),
        ('type == "login" && type(1) == int', ["type"]),
        ("type(a) in [string, map] && b", ["a", "b"]),
        (
            'timestamp(ts).getFullYear() > 2020 && duration(d) > duration("1s")',
            ["ts", "d"],
        ),
    ],
)
def test_names_leaves_out_bound_variables_and_type_names(
    text: str, fields: list[str]
) -> None:
    assert names(text).fields == fields


@pytest.mark.parametrize("case", CASES, ids=[c["expression"] for c in CASES])
def test_a_program_reads_the_fields_the_classifier_lists(case: dict) -> None:
    text = case["expression"].strip()
    program = Program.compile(
        text,
        root_presence=True,
        missing_parent_false=True,
        allow_regex=True,
        fallback=True,
    )
    reads = [".".join(path) for path in program.reads()]
    if "fields" in case:
        assert reads == case["fields"]
    else:
        assert reads == list(dict.fromkeys(names(text).fields))
