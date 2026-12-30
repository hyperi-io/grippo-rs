#  Project:   grippo
#  File:      grippo-py/tests/test_paths.py
#  Purpose:   read_path reads real JSON records' field paths as scalo-rs does
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`read_path` against a plain dict walk, over the JSON logs of the real corpus.

Real data:

- `fixtures/rules_corpus.json` is scalo-py's `tests/fixtures/rules_corpus.json`
  at 4aa7fecf (Apache-2.0), the corpus scalo-rs and scalo-py both pass. Each
  rule set's field paths are read from each record, and the number-text rules
  keep the outcomes the corpus expects.
- The number tables are scalo-py's `tests/unit/test_rules/test_rules.py`
  (Apache-2.0): what each JSON number reads as, and which literals equal it.
- The committed JSON and NDJSON sources of the corpus manifest give
  every object key path of a sample of their records, to read against the dict
  `json.loads` builds from the same text.

The hand-written rows add the markers, the escapes and the refusals.
"""

import copy
import json
import pickle
import re
import threading
from collections import deque
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from _corpus import committed_files
from grippo import (
    COMPOSITE,
    MISSING,
    NULL,
    Found,
    Marker,
    NumberText,
    PathSet,
    _detached_calls,
    normalised_number,
    parse_path,
    present_text,
    read_path,
)

MAX_DEPTH = 64


class Raw(str):
    """A JSON number as the text wrote it, which `json.loads` would round."""

    __slots__ = ()


# The numbers stay as written: 1.50, 1e2 and -0 are what the corpus tests.
CORPUS = json.loads(
    (Path(__file__).parent / "fixtures" / "rules_corpus.json").read_text("utf-8"),
    parse_float=Raw,
    parse_int=Raw,
)


def reject_repeats(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build an object, refusing a repeated key: a dict keeps the last."""
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError("a repeated key")
    return dict(pairs)


def dump_raw(value: Any) -> str:
    """Return the JSON text of `value`, each `Raw` number as written."""
    match value:
        case Raw():
            return str.__str__(value)
        case dict():
            body = ",".join(f"{json.dumps(k)}:{dump_raw(v)}" for k, v in value.items())
            return "{" + body + "}"
        case list():
            return "[" + ",".join(dump_raw(item) for item in value) + "]"
        case _:
            return json.dumps(value, ensure_ascii=False)


def expected(record: Any, keys: Sequence[str]) -> Any:
    """Walk `record` by plain dict lookups: a marker, the text, or a `Raw` number."""
    node = record
    for key in keys:
        if not isinstance(node, dict) or key not in node:
            return MISSING
        node = node[key]
    if node is None:
        return NULL
    if isinstance(node, dict | list):
        return COMPOSITE
    if isinstance(node, bool):
        return "true" if node else "false"
    return node


def same_number(found: str, written: str) -> bool:
    """Whether `found` spells the number `written`, a 64-bit whole number as is."""
    whole = re.fullmatch(r"-?\d+", written) and written != "-0"
    if whole and -(2**63) <= int(written) <= 2**64 - 1:
        return found == written
    return float(found) == float(written)


def check(found: Any, want: Any, where: str) -> None:
    """Assert `read_path` found what the dict walk `want`."""
    if isinstance(want, Marker):
        assert found is want, where
    elif isinstance(want, Raw):
        assert isinstance(found, NumberText), where
        assert same_number(found, want), (where, found, want)
    else:
        assert type(found) is str, where
        assert found == want, where


def nesting(value: Any) -> int:
    """Return how many objects and arrays deep `value` goes."""
    if isinstance(value, dict):
        return 1 + max(map(nesting, value.values()), default=0)
    if isinstance(value, list):
        return 1 + max(map(nesting, value), default=0)
    return 0


def key_paths(record: Any, limit: int, max_depth: int = 8) -> list[tuple[str, ...]]:
    """Return up to `limit` object key paths of `record`, shallowest first."""
    found: list[tuple[str, ...]] = []
    todo: deque[tuple[tuple[str, ...], Any]] = deque([((), record)])
    while todo and len(found) < limit:
        path, node = todo.popleft()
        if isinstance(node, dict):
            for key, value in node.items():
                found.append((*path, key))
                if len(path) + 1 < max_depth:
                    todo.append(((*path, key), value))
    return found[:limit]


def config_paths(config: dict[str, Any]) -> set[str]:
    """Return every field path a rule set names, in targets, rows and `has()`."""
    paths = set(config.get("targets", []))

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in {"field", "from"} and isinstance(value, str):
                    paths.add(value)
                else:
                    walk(value)
                if key == "when" and isinstance(value, str):
                    paths.update(re.findall(r"has\(([\w.]+)\)", value))
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(config["rules"])
    return paths


def equals(literal: str, found: Any) -> bool:
    """Whether an `equals` row on `literal` holds for `found`, as scalo-py reads it."""
    if not isinstance(found, str):
        return False
    return found == (
        normalised_number(literal) if isinstance(found, NumberText) else literal
    )


EVALUATE = CORPUS["evaluate"]


@pytest.mark.parametrize("case", EVALUATE, ids=[c["name"][:48] for c in EVALUATE])
def test_every_corpus_path_reads_what_a_dict_walk_reads(case: dict[str, Any]) -> None:
    paths = sorted(config_paths(case["config"]))
    assert paths
    reads = 0
    for record_case in case["cases"]:
        record = record_case["record"]
        written = dump_raw(record)
        for path in paths:
            keys = parse_path(path)
            assert keys is not None
            check(
                read_path(written, keys), expected(record, keys), f"{path} in {written}"
            )
            reads += 1
    assert reads == len(paths) * len(case["cases"])


def test_the_number_text_rules_keep_the_outcomes_the_corpus_expects() -> None:
    (case,) = (c for c in EVALUATE if c["name"].startswith("number text"))
    rules = case["config"]["rules"]
    assert {row["match"]["op"] for row in rules} == {"equals"}
    kinds: set[type] = set()
    for record_case in case["cases"]:
        found = read_path(dump_raw(record_case["record"]), ["f"])
        hit = next((row for row in rules if equals(row["match"]["value"], found)), None)
        outcome = record_case["expect"].get("out")
        assert (hit["id"] if hit else None) == (outcome["rule"] if outcome else None), (
            found
        )
        kinds.add(type(found))
    assert kinds == {NumberText, str, Marker}


@pytest.mark.parametrize(
    ("json_value", "text"),
    [
        ("42", "42"),
        ("-3", "-3"),
        ("1.5", "1.5"),
        ("1.50", "1.5"),
        ("1e2", "100.0"),
        ("-2.5E-3", "-0.0025"),
        ("-0.0", "-0.0"),
        ("-0", "-0.0"),
        ("1e-5", "0.00001"),
        ("1e-7", "1e-7"),
        ("1e15", "1000000000000000.0"),
        ("1e16", "1e+16"),
        ("18446744073709551615", "18446744073709551615"),
        ("18446744073709551616", "1.8446744073709552e+19"),
        ("-9223372036854775809", "-9.223372036854776e+18"),
        ("1e400", "1e400"),
    ],
)
def test_a_number_reads_as_scalo_rs_prints_it(json_value: str, text: str) -> None:
    found = read_path(f'{{"v": {json_value}}}', ["v"])
    assert isinstance(found, NumberText)
    assert found == text
    assert normalised_number(json_value) == text


@pytest.mark.parametrize("json_value", ["true", "false"])
def test_a_bool_reads_as_its_word_and_no_number(json_value: str) -> None:
    found = read_path(f'{{"v": {json_value}}}', ["v"])
    assert found == json_value
    assert type(found) is str


@pytest.mark.parametrize(
    ("literal", "json_value", "holds"),
    [
        ("1.50", "1.5", True),
        ("1.5", "1.50", True),
        ("1e2", "100", False),
        ("1e2", "100.0", True),
        ("100", "100", True),
        ("-0", "-0.0", True),
        ("1.50", '"1.50"', True),
        ("1.5", '"1.50"', False),
        ("abc", "1", False),
    ],
)
def test_equals_compares_a_number_as_scalo_py_does(
    literal: str, json_value: str, holds: bool
) -> None:
    assert equals(literal, read_path(f'{{"h": {json_value}}}', ["h"])) is holds


@pytest.mark.parametrize(
    "text", ["1.50", "1e2", "-0", "0", "-7", "1e400", "1e-6", "1234567890123456789"]
)
def test_normalised_number_is_the_text_a_record_reads(text: str) -> None:
    assert read_path(f'{{"v": {text}}}', ["v"]) == normalised_number(text)


@pytest.mark.parametrize(
    "text", ["abc", "", "+1", "007", "1.", " 1", "NaN", "1e", "true"]
)
def test_text_that_is_no_json_number_comes_back_unchanged(text: str) -> None:
    assert normalised_number(text) == text


RECORD = (
    '{"s":"text","e":"","n":null,"i":42,"f":1.50,"t":true,"o":{"k":"v","n":{"d":1}},'
    '"a":[1,{"x":2}],"a.b":"dotted","caf\\u00e9":1,"q\\"uote":"\\u00e9\\n",'
    '"":"empty key"}'
)


@pytest.mark.parametrize(
    ("keys", "want"),
    [
        (["s"], "text"),
        (["e"], ""),
        (["n"], NULL),
        (["i"], NumberText("42")),
        (["f"], NumberText("1.5")),
        (["t"], "true"),
        (["o"], COMPOSITE),
        (["a"], COMPOSITE),
        (["o", "k"], "v"),
        (["o", "n", "d"], NumberText("1")),
        (["o", "zz"], MISSING),
        (["zz"], MISSING),
        (["s", "x"], MISSING),
        (["n", "x"], MISSING),
        (["i", "x"], MISSING),
        (["a", "0"], MISSING),
        (["a", "x"], MISSING),
        (["a.b"], "dotted"),
        (["a", "b"], MISSING),
        (["café"], NumberText("1")),
        (['q"uote'], "é\n"),
        ([""], "empty key"),
    ],
)
def test_each_kind_of_field_reads_as_its_text_or_marker(
    keys: list[str], want: object
) -> None:
    found = read_path(RECORD, keys)
    assert found == want
    assert type(found) is type(want)
    assert read_path(RECORD.encode(), keys) == want


@pytest.mark.parametrize("record", ["[1]", '"s"', "7", "null", "", "{", "{}", "[]"])
def test_a_record_that_is_no_object_has_no_fields(record: str) -> None:
    assert read_path(record, ["a"]) is MISSING


@pytest.mark.parametrize(
    ("record", "keys", "repeated"),
    [
        ('{"d":1,"d":2}', ["d"], "d"),
        ('{"a":{"d":1,"d":2}}', ["a", "d"], "a.d"),
        ('{"a":{"b":1},"a":{"b":2}}', ["a", "b"], "a"),
        ('{"a":{"b":1},"a":{"c":3}}', ["a", "b"], "a"),
        ('{"a":{"b":1},"a":{"c":3}}', ["a", "c"], "a"),
        ('{"a":1,"a":{"b":2}}', ["a", "b"], "a"),
        ('{"a":{"b":2},"a":1}', ["a", "b"], "a"),
        # Keys compare decoded, and a repeat of the last key on the path counts.
        ('{"a":1,"\\u0061":2}', ["a"], "a"),
        ('{"a":{"b":1,"b":2,"c":3}}', ["a", "b"], "a.b"),
        ('{"x":{"y":{"z":1,"z":2}}}', ["x", "y", "z"], "x.y.z"),
        # The key's text in a value, an escape elsewhere and a key needing an escape
        # each send the level to the index, which still finds the repeat.
        ('{"a":"a","a":2}', ["a"], "a"),
        ('{"a":1,"b":"x\\ny","a":2}', ["a"], "a"),
        ('{"a\\"b":1,"a\\"b":2}', ['a"b'], 'a"b'),
    ],
)
def test_a_key_on_the_path_an_object_repeats_is_refused(
    record: str, keys: list[str], repeated: str
) -> None:
    for text in (record, record.encode()):
        with pytest.raises(ValueError, match=f"the key {re.escape(repeated)} repeats"):
            read_path(text, keys)


@pytest.mark.parametrize("size", [62, 63])
def test_a_repeated_key_is_named_however_long_its_path(size: int) -> None:
    parent = "p" * size
    record = f'{{"{parent}":{{"d":1,"d":2}}}}'
    reader = PathSet([f"{parent}.d"])
    for read in (
        lambda: read_path(record, [parent, "d"]),
        lambda: reader.read(record),
        lambda: reader.read_some(record, [0]),
    ):
        with pytest.raises(ValueError, match="repeats in its object") as refused:
            read()
        shown = str(refused.value)
        if size <= 62:
            assert f"the key {parent}.d repeats" in shown
        else:
            assert "the key d on the path ppp" in shown and "... repeats" in shown


@pytest.mark.parametrize(
    ("record", "keys", "want"),
    [
        ('{"d":1}', ["d"], "1"),
        ('{"a":{"b":1}}', ["a", "b"], "1"),
        # A repeat off the path, beside it or below it, isn't read.
        ('{"a":1,"x":2,"x":3}', ["a"], "1"),
        ('{"a":{"b":1,"y":1,"y":2}}', ["a", "b"], "1"),
        ('{"a":{"b":1},"c":{"b":2},"c":{"b":3}}', ["a", "b"], "1"),
        ('{"a":{"b":1,"c":{"d":1,"d":2}}}', ["a", "b"], "1"),
        # One key in two objects is no repeat.
        ('{"a":{"a":1},"b":{"a":2}}', ["a", "a"], "1"),
        # The key's text twice, in a key and a value or in two levels, is no repeat.
        ('{"a":"a","b":1}', ["a"], "a"),
        ('{"k":{"k":1}}', ["k", "k"], "1"),
        # An escape elsewhere in the level, and a key that needs one.
        ('{"a":1,"b":"x\\ny"}', ["a"], "1"),
        ('{"a\\"b":1,"c":2}', ['a"b'], "1"),
        ('{"x":1,"x":2}', ["d"], MISSING),
        ('{"a":1,"a":2}', ["b", "c"], MISSING),
        ('{"a":"s"}', ["a", "b", "c"], MISSING),
    ],
)
def test_a_repeat_off_the_path_is_not_read(
    record: str, keys: list[str], want: Found
) -> None:
    assert read_path(record, keys) == want


def test_a_repeated_key_names_its_path_and_never_a_value() -> None:
    with pytest.raises(ValueError, match=r"a\.d") as refused:
        read_path('{"a":{"d":"SECRET-1","d":"SECRET-2"}}', ["a", "d"])
    assert "SECRET" not in str(refused.value)


@pytest.mark.parametrize(
    "record", ['{"a":', b'{"a":"\xff"}', '{"a":"\\ud800"}', '{"a":nul}']
)
def test_a_record_broken_where_the_path_reads_is_refused(record: str | bytes) -> None:
    with pytest.raises(ValueError, match="malformed"):
        read_path(record, ["a"])


def test_an_argument_grippo_cant_take_is_a_type_or_value_error() -> None:
    with pytest.raises(TypeError, match="not one str"):
        read_path('{"a":1}', "a")
    with pytest.raises(TypeError):
        read_path('{"a":1}', [1])
    with pytest.raises(TypeError):
        read_path('{"a":1}', None)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="bytes or str"):
        read_path({"a": 1}, ["a"])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at least one segment"):
        read_path('{"a":1}', [])


def nested(depth: int) -> str:
    """Return a record `depth` objects deep, its innermost value 1."""
    return '{"a":' * depth + "1" + "}" * depth


def test_a_record_past_64_levels_is_refused_and_one_at_64_is_read() -> None:
    assert read_path(nested(MAX_DEPTH), ["a"]) is COMPOSITE
    with pytest.raises(ValueError, match="deeper than 64"):
        read_path(nested(MAX_DEPTH + 1), ["a"])


def test_a_hostile_record_is_refused_on_a_two_mebibyte_stack() -> None:
    outcome: list[object] = []

    def read() -> None:
        try:
            read_path(nested(100_000), ["a"])
        except ValueError as refusal:
            outcome.append(refusal)

    previous = threading.stack_size(2 * 1024 * 1024)
    try:
        worker = threading.Thread(target=read)
        worker.start()
        worker.join()
    finally:
        threading.stack_size(previous)
    assert len(outcome) == 1


def test_a_long_record_is_read_with_the_gil_released() -> None:
    record = '{"pad":"' + "x" * 8192 + '","a":"found"}'
    before = _detached_calls()
    assert read_path(record, ["a"]) == "found"
    assert _detached_calls() == before + 1
    before = _detached_calls()
    assert read_path('{"a":1}', ["a"]) == "1"
    assert _detached_calls() == before


@pytest.mark.parametrize(
    ("text", "keys"),
    [
        ("a", ("a",)),
        ("a.b.c", ("a", "b", "c")),
        ("a[0]", ("a[0]",)),
        ("tags.event.org_id", ("tags", "event", "org_id")),
        ("", None),
        ("a..b", None),
        (".a", None),
        ("a.", None),
        (".", None),
    ],
)
def test_a_dotted_path_splits_on_dots_alone(
    text: str, keys: tuple[str, ...] | None
) -> None:
    assert parse_path(text) == keys


@pytest.mark.parametrize(
    ("found", "text"),
    [
        ("x", "x"),
        (NumberText("1.5"), "1.5"),
        ("", None),
        (NULL, None),
        (MISSING, None),
        (COMPOSITE, None),
    ],
)
def test_present_text_is_the_text_when_there_is_some(
    found: Any, text: str | None
) -> None:
    assert present_text(found) == text


def test_the_markers_print_their_names() -> None:
    assert [repr(m) for m in (MISSING, NULL, COMPOSITE)] == [
        "MISSING",
        "NULL",
        "COMPOSITE",
    ]
    assert len({id(MISSING), id(NULL), id(COMPOSITE)}) == 3
    assert read_path('{"a":null}', ["a"]) is NULL


@pytest.mark.parametrize("marker", [MISSING, NULL, COMPOSITE])
@pytest.mark.parametrize(
    "through",
    [
        lambda m: pickle.loads(pickle.dumps(m)),  # noqa: S301
        lambda m: pickle.loads(pickle.dumps(m, protocol=0)),  # noqa: S301
        copy.copy,
        copy.deepcopy,
        lambda m: copy.deepcopy([m])[0],
    ],
    ids=["pickle", "pickle-0", "copy", "deepcopy", "deepcopy-nested"],
)
def test_a_marker_comes_back_as_itself(marker: Any, through: Any) -> None:
    """A caller that caches or ships a result still tests it with `is MISSING`."""
    assert through(marker) is marker


def test_real_json_logs_read_as_a_dict_walk_reads_them() -> None:
    reads = 0
    sources: set[str] = set()
    for corpus_file in committed_files(["json", "ndjson"]):
        records = corpus_file.records()
        for index in range(0, len(records), max(1, len(records) // 25)):
            try:
                text = records[index].decode("utf-8")
                record = json.loads(
                    text,
                    parse_float=Raw,
                    parse_int=Raw,
                    object_pairs_hook=reject_repeats,
                )
            except ValueError:
                continue
            if nesting(record) > MAX_DEPTH:
                with pytest.raises(ValueError, match="deeper than 64"):
                    read_path(text, ["x"])
                continue
            paths = key_paths(record, 40)
            paths += [(*path, "\u0000absent") for path in paths[:5]] + [
                ("\u0000absent",)
            ]
            for path in paths:
                check(
                    read_path(text, path),
                    expected(record, path),
                    f"{corpus_file.key} {path}",
                )
                reads += 1
            sources.add(corpus_file.key.split("/")[0])
    assert reads > 2000
    assert len(sources) >= 6
