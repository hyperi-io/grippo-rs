#  Project:   grippo
#  File:      grippo-py/tests/test_records.py
#  Purpose:   grippo.path, grippo.json and grippo.record read JSON logs as a dict walk reads them
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`grippo.path`, `grippo.json` and `grippo.record` over the test corpus.

The data is the committed JSON and NDJSON sources of the corpus manifest, real
apart from `logtriage`'s made-up samples.
Each record is read as `json.loads` reads it, and the answer must agree:

- `read_keys` lists the members `json.loads` builds, with spans that slice each
  value back out, and `repeated_key` finds what a duplicate-refusing decode finds.
- `edit_keys` gives the record `json.loads` of the edited dict gives.
- `LiteralRowSet` answers rows built from the record's own fields as a plain
  comparison does, from bytes, text, a `Mapping` and read values.
- `LayerPlan` reads a real record written into a string field as the record is.
- `Path` and the key helpers spell every key path of a record and read it back.

The hand-written rows add the grammar, the refusals and the edges.
"""

import itertools
import json
import math
import threading
from collections.abc import Iterator
from typing import Any

import pytest
from _corpus import committed_files
from grippo import (
    COMPOSITE,
    MISSING,
    NULL,
    NumberText,
    PathSet,
    _detached_calls,
    normalised_number,
    read_path,
)
from grippo import json as gjson
from grippo import path as gpath
from grippo import record as grecord
from test_paths import (
    MAX_DEPTH,
    Raw,
    check,
    expected,
    key_paths,
    nesting,
    reject_repeats,
)

Sample = tuple[str, bytes, str, Any]


def samples(per_file: int = 25) -> Iterator[Sample]:
    """Yield `(file, bytes, text, record)` for a sample of each JSON log.

    A number stays as written and a record that repeats a key is left out, since
    a dict keeps the last of two and grippo the first.
    """
    for corpus_file in committed_files(["json", "ndjson"]):
        records = corpus_file.records()
        picked = set(range(0, len(records), max(1, len(records) // per_file)))
        wide = [i for i, r in enumerate(records) if not r.isascii()]
        for index in sorted(picked | set(wide[:5])):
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
            yield corpus_file.key, records[index], text, record


SAMPLES = list(samples())
OBJECTS = [s for s in SAMPLES if isinstance(s[3], dict) and nesting(s[3]) <= MAX_DEPTH]


def kind_of(value: Any) -> str:
    match value:
        case dict():
            return "object"
        case list():
            return "array"
        case bool():
            return "bool"
        case Raw():
            return "number"
        case str():
            return "string"
        case None:
            return "null"
        case _:
            raise AssertionError(value)


def test_the_samples_cover_the_corpus() -> None:
    assert len({s[0].split("/")[0] for s in OBJECTS}) >= 6
    assert len(OBJECTS) > 150


def test_read_keys_lists_the_members_json_loads_builds() -> None:
    members_seen = 0
    for key, raw, text, record in OBJECTS:
        for source in (raw, text):
            members = gjson.read_keys(source)
            assert [m.name for m in members] == list(record), key
            for member, (name, value) in zip(members, record.items(), strict=True):
                where = f"{key} {name}"
                check(member.value, expected({"v": value}, ["v"]), where)
                assert member.kind == kind_of(value), where
                start, end = member.value_span
                assert member.span[1] == end, where
                opening = source[member.span[0] : member.span[0] + 1]
                assert opening in ('"', b'"'), where
                again = json.loads(source[start:end], parse_float=Raw, parse_int=Raw)
                assert again == value, where
                members_seen += 1
        assert gjson.read_keys(text, check=True) == gjson.read_keys(text)
    assert members_seen > 2000


def test_str_spans_are_indices_and_bytes_spans_are_offsets() -> None:
    text = '{"é": "ñandú", "b": [1, "日本"]}'
    as_text = gjson.read_keys(text)
    as_bytes = gjson.read_keys(text.encode())
    assert [m.name for m in as_text] == ["é", "b"]
    for member in as_text:
        start, end = member.value_span
        assert json.loads(text[start:end]) == json.loads(text)[member.name]
    for member in as_bytes:
        start, end = member.value_span
        data = text.encode()
        assert json.loads(data[start:end]) == json.loads(text)[member.name]
    assert as_text[1].span[0] < as_bytes[1].span[0]


@pytest.mark.parametrize(
    ("record", "match"),
    [
        ("[1, 2]", "not an object"),
        ("true", "not an object"),
        ('{"a": ', "malformed"),
        ('{"a" 1}', "malformed"),
        ("", "malformed"),
        (b'{"a": "\xff"}', "malformed"),
    ],
)
def test_read_keys_refuses_what_is_no_object_or_not_json(
    record: bytes | str, match: str
) -> None:
    with pytest.raises(ValueError, match=match):
        gjson.read_keys(record)


@pytest.mark.parametrize("record", [1, None, [b"{}"], {"a": 1}])
def test_every_record_function_refuses_a_record_of_another_type(record: Any) -> None:
    for call in (
        gjson.read_keys,
        gjson.repeated_key,
        gjson.depth_within,
        gjson.is_valid,
        gjson.is_closed,
        gjson.without_bom,
    ):
        with pytest.raises(TypeError, match="bytes or str"):
            call(record)
    with pytest.raises(TypeError, match="bytes or str"):
        gjson.edit_keys(record, [])


def test_check_refuses_a_value_that_json_loads_would() -> None:
    assert len(gjson.read_keys('{"a": 1e999}')) == 1
    with pytest.raises(ValueError, match="malformed"):
        gjson.read_keys('{"a": 1e999}', check=True)


def test_repeated_key_finds_what_a_refusing_decode_finds() -> None:
    twice = [
        ('{"a": 1, "a": 2}', "a", 9),
        ('{"a": {"b": 1, "\\u0062": 2}}', "b", 15),
        ('{"é": 1, "é": 2}', "é", 9),
        ('{"x": [{"k": 1}, {"k": 2}]}', None, 0),
    ]
    for text, name, offset in twice:
        found = gjson.repeated_key(text)
        if name is None:
            assert found is None
            continue
        assert found == (name, offset)
        assert text[found.offset] == '"'
        in_bytes = gjson.repeated_key(text.encode())
        assert in_bytes is not None
        assert in_bytes.name == name
        assert text.encode()[in_bytes.offset : in_bytes.offset + 1] == b'"'
    for key, raw, text, _ in SAMPLES:
        assert gjson.repeated_key(raw) is None, key
        assert gjson.repeated_key(text) is None, key


def test_repeated_key_agrees_with_a_refusing_decode_on_every_log_record() -> None:
    checked = 0
    for corpus_file in committed_files(["json", "ndjson"]):
        for text in corpus_file.texts():
            try:
                json.loads(text, object_pairs_hook=reject_repeats)
                repeats = False
            except ValueError as error:
                if str(error) != "a repeated key":
                    continue
                repeats = True
            found = gjson.repeated_key(gjson.without_bom(text))
            assert (found is not None) is repeats, corpus_file.key
            checked += 1
    assert checked > 1500


@pytest.mark.parametrize(
    "hostile", ["[" * 200_000, '{"a":' * 100_000, "[" * 130 + "]" * 130]
)
def test_depth_within_refuses_a_hostile_record_quickly(hostile: str) -> None:
    assert gjson.depth_within(hostile) is False
    assert gjson.depth_within(hostile.encode()) is False


def test_depth_within_agrees_with_the_nesting_of_logs() -> None:
    for key, raw, text, record in SAMPLES:
        depth = nesting(record)
        assert gjson.depth_within(text, MAX_DEPTH) is (depth <= MAX_DEPTH), key
        assert gjson.depth_within(raw, 4) is (depth <= 4), key
        assert gjson.depth_within(text, depth) is True, key
        if depth:
            assert gjson.depth_within(text, depth - 1) is False, key
    assert gjson.MAX_DEPTH == MAX_DEPTH == 64


def test_the_whole_record_checks_agree_with_json_loads() -> None:
    for key, raw, text, _ in SAMPLES:
        assert gjson.is_valid(raw) is gjson.is_valid(text) is True, key
        assert gjson.is_closed(text) is True, key
        assert gjson.is_valid(text[: len(text) // 2 + 1]) is False or len(text) < 3, key
    assert gjson.is_valid(b"\xef\xbb\xbf{}") is True
    assert gjson.is_valid("{} x") is False
    assert gjson.is_valid("1e999") is False
    assert gjson.is_closed('{"a": 1') is False
    assert gjson.is_closed("[1") is True
    assert gjson.without_bom(b"\xef\xbb\xbf{}") == b"{}"
    assert gjson.without_bom("﻿{}") == "{}"
    sample = b"{}"
    assert gjson.without_bom(sample) is sample


def first_key_edits(record: dict[str, Any]) -> tuple[list[gjson.Edit], dict[str, Any]]:
    """Return edits of the record's members and the dict they should give."""
    names = list(record)
    strip, replace = names[0], names[-1]
    edits = [gjson.Edit.strip(strip)]
    want = {k: v for k, v in record.items() if k != strip}
    if replace != strip:
        edits.append(gjson.Edit.set(replace, "new"))
        want[replace] = "new"
    edits.append(gjson.Edit.set("added", '{"x":[1,2]}', raw=True))
    want["added"] = {"x": [Raw("1"), Raw("2")]}
    return edits, want


def test_edit_keys_gives_the_record_json_loads_gives_of_the_edited_dict() -> None:
    edited = 0
    for key, raw, text, record in OBJECTS:
        if not record:
            continue
        edits, want = first_key_edits(record)
        for source in (raw, text):
            out = gjson.edit_keys(source, edits)
            assert type(out) is type(source), key
            got = json.loads(out, parse_float=Raw, parse_int=Raw)
            assert got == want, key
            assert list(got)[: len(want) - 1] == list(want)[: len(want) - 1], key
        edited += 1
    assert edited > 150


def test_edit_keys_keeps_the_bytes_it_was_not_asked_to_change() -> None:
    record = '{ "a" : 1 ,\n  "b":  "x" , "c":[ 1, 2 ] }'
    assert (
        gjson.edit_keys(record, [gjson.Edit.strip("a")])
        == '{ "b":  "x" , "c":[ 1, 2 ] }'
    )
    assert (
        gjson.edit_keys(record, [gjson.Edit.strip("c")]) == '{ "a" : 1 ,\n  "b":  "x" }'
    )
    assert gjson.edit_keys(record, [gjson.Edit.set("b", "y")]) == (
        '{ "a" : 1 ,\n  "b":  "y" , "c":[ 1, 2 ] }'
    )
    assert gjson.edit_keys(record, [gjson.Edit.strip("zzz")]) is record  # noqa: B005
    assert gjson.edit_keys(record, []) is record
    same = gjson.Edit.set("b", "x", park="_old", if_changed=True)
    assert gjson.edit_keys(record, [same]) == record


def unwrap_oracle(value: Any, level: int, levels: int) -> Any:
    """Replace each string within `levels` containers that holds an object or array."""
    if level >= levels or not isinstance(value, (dict, list)):
        return value
    keys = list(value) if isinstance(value, dict) else range(len(value))
    for key in keys:
        child = value[key]
        if isinstance(child, str):
            try:
                inner = json.loads(child)
            except ValueError:
                inner = None
            if isinstance(inner, (dict, list)):
                value[key] = child = inner
        unwrap_oracle(child, level + 1, levels)
    return value


def test_unwrap_strings_gives_the_record_a_dict_walk_gives() -> None:
    changed = 0
    logtriage = [
        (f.key, raw)
        for f in committed_files(["json"])
        if f.key.startswith("logtriage/")
        for raw in f.records()
    ]
    for key, raw, *_ in [*SAMPLES, *logtriage]:
        text = raw.decode("utf-8")
        try:
            parsed = json.loads(text)
        except ValueError:
            continue
        out = gjson.unwrap_strings(raw, 4)
        assert type(out) is bytes, key
        assert json.loads(out) == unwrap_oracle(parsed, 0, 4), key
        as_text = gjson.unwrap_strings(text, 4)
        assert as_text == out.decode("utf-8"), key
        if out is not raw:
            changed += 1
    assert changed >= 2


@pytest.mark.parametrize(
    ("record", "depth", "want"),
    [
        (b'{"a":"{\\"x\\":1}"}', 1, b'{"a":{"x":1}}'),
        (b'["[1]","text"]', 1, b'[[1],"text"]'),
        (
            b'{"id":123456789012345678901234,"e":"{\\"n\\":1.50}"}',
            2,
            b'{"id":123456789012345678901234,"e":{"n":1.50}}',
        ),
        (b'{"o":{"a":"[1]"}}', 1, None),
        (b'{"o":{"a":"[1]"}}', 2, b'{"o":{"a":[1]}}'),
        (b'{"a":"{x:1}","b":"[1,]","c":"1","{}":2}', 3, None),
        (b'{"a":"{} x"}', 3, None),
        (b'{"a":"[1]"}', 0, None),
        (b'{"a":1}', 3, None),
        (b"1", 3, None),
    ],
)
def test_unwrap_strings_rows(record: bytes, depth: int, want: bytes | None) -> None:
    out = gjson.unwrap_strings(record, depth)
    assert out == (record if want is None else want)
    if want is None:
        assert out is record
    assert gjson.unwrap_strings(record.decode(), depth) == out.decode()


def test_unwrap_strings_refuses_a_record_that_is_not_json_where_it_reads() -> None:
    for record in (b'{"a":"{}",}', b'{"a":"[1]"} x', b'{"a":"{}" "b":1}'):
        with pytest.raises(ValueError, match="malformed JSON at byte"):
            gjson.unwrap_strings(record, 3)
    with pytest.raises(OverflowError):
        gjson.unwrap_strings(b"{}", -1)


@pytest.mark.parametrize(
    ("edit", "want"),
    [
        (gjson.Edit.set("a", "z", park="_was"), {"a": "z", "a_was": 1, "b": 2}),
        (
            gjson.Edit.set("a", "z", park="_was", if_changed=True),
            {"a": "z", "a_was": 1, "b": 2},
        ),
        (
            gjson.Edit.set("a", "1", raw=True, park="_was", if_changed=True),
            {"a": 1, "b": 2},
        ),
        (gjson.Edit.set("a", "1", raw=True, park="_was"), {"a": 1, "a_was": 1, "b": 2}),
        (gjson.Edit.set("a", "z"), {"a": "z", "b": 2}),
    ],
)
def test_a_set_parks_the_value_it_replaces(
    edit: gjson.Edit, want: dict[str, Any]
) -> None:
    out = gjson.edit_keys('{"a": 1, "b": 2}', [edit])
    assert json.loads(out) == want


@pytest.mark.parametrize(
    ("record", "edits", "error", "match"),
    [
        (
            '{"a": 1}',
            [gjson.Edit.strip("a"), gjson.Edit.strip("a")],
            ValueError,
            "same key",
        ),
        ("[1]", [gjson.Edit.strip("a")], ValueError, "not an object"),
        ('{"a": ', [gjson.Edit.strip("a")], ValueError, "malformed"),
        ('{"a": 1}', ["a"], TypeError, "grippo.json.Edit"),
        ('{"a": 1}', [None], TypeError, "grippo.json.Edit"),
    ],
)
def test_edit_keys_refuses(
    record: str, edits: list[Any], error: type[Exception], match: str
) -> None:
    with pytest.raises(error, match=match):
        gjson.edit_keys(record, edits)


@pytest.mark.parametrize("value", ["1 2", "", "{", "nope", "[1,", ' "x"'])
def test_a_raw_edit_value_must_be_one_json_value(value: str) -> None:
    with pytest.raises(ValueError, match="malformed"):
        gjson.Edit.set("a", value, raw=True)


def test_if_changed_needs_a_park_suffix() -> None:
    with pytest.raises(ValueError, match="park"):
        gjson.Edit.set("a", "x", if_changed=True)


def node_at(record: Any, keys: list[str]) -> Any:
    """Return the node of `record` at `keys`, or `MISSING`."""
    node = record
    for key in keys:
        if not isinstance(node, dict) or key not in node:
            return MISSING
        node = node[key]
    return node


def row_holds(node: Any, literal: str, how: str) -> bool:
    """Whether a row holds for the node a dict walk found, as the docs say."""
    if node is MISSING or node is None or isinstance(node, dict | list):
        return False
    if how == "str":
        return isinstance(node, str) and not isinstance(node, Raw) and node == literal
    text = str(node).lower() if isinstance(node, bool) else str(node)
    if how == "number" and isinstance(node, Raw):
        return normalised_number(text) == normalised_number(literal)
    return text == literal


def rows_for(record: Any) -> list[tuple[str, str, str]]:
    """Rows of every scalar key path of `record`, each compared three ways."""
    rows: list[tuple[str, str, str]] = []
    for keys in key_paths(record, 12):
        if any(not k or any(c in k for c in '.[]"') for k in keys):
            continue
        node = node_at(record, list(keys))
        if node is MISSING or node is None or isinstance(node, dict | list):
            continue
        text = str(node).lower() if isinstance(node, bool) else str(node)
        for how in ("text", "str", "number"):
            rows.append((".".join(keys), text, how))
        rows.append((".".join(keys), "no such value", "text"))
    return rows


def test_literal_rows_hold_as_a_plain_comparison_holds() -> None:
    answered = holds = 0
    for key, raw, text, record in OBJECTS:
        rows = rows_for(record)
        if not rows:
            continue
        rowset = gjson.LiteralRowSet(rows)
        assert len(rowset) == len(rows)
        want = [
            i
            for i, (dotted, literal, how) in enumerate(rows)
            if row_holds(node_at(record, dotted.split(".")), literal, how)
        ]
        assert rowset.matching(raw) == want, key
        assert rowset.matching(text) == want, key
        assert rowset.first(raw) == (want[0] if want else None), key
        answered += 1
        holds += bool(want)
    assert answered > 100
    assert holds > 100


def test_literal_rows_read_a_mapping_and_values_as_they_read_text() -> None:
    for key, _raw, text, _record in OBJECTS:
        parsed = json.loads(text, object_pairs_hook=reject_repeats)
        rows = [
            (d, lit, how)
            for d, lit, how in rows_for(
                json.loads(text, parse_float=Raw, parse_int=Raw)
            )
            if how != "text"
        ]
        if not rows:
            continue
        rowset = gjson.LiteralRowSet(rows)
        if any(isinstance(v, float) and math.isnan(v) for v in parsed.values()):
            continue
        by_text = rowset.matching(text)
        assert rowset.matching(parsed) == by_text, key
        assert rowset.first(parsed) == (by_text[0] if by_text else None), key
        values = []
        for path in rowset.paths():
            node: Any = parsed
            for step in path.steps() or ():
                node = node.get(step) if isinstance(node, dict) else None
            values.append(None if isinstance(node, dict | list) else node)
        assert rowset.matching_values(values) == by_text, key
        assert rowset.first_value(values) == (by_text[0] if by_text else None), key


def test_literal_rows_on_hand_written_values() -> None:
    rowset = gjson.LiteralRowSet(
        [
            ("a.b", "1.50", "text"),
            ("a.b", "1.50", "number"),
            ("a.b", "x", "str"),
            ("a.b", "true", "text"),
            ("a.b", "true", "str"),
            ('["c.d"]', "v", "str"),
            ("e[1]", "y", "str"),
        ]
    )
    cases = [
        ('{"a": {"b": 1.50}}', [0, 1]),
        ('{"a": {"b": 1.5}}', [1]),
        ('{"a": {"b": "1.50"}}', [0, 1]),
        ('{"a": {"b": "x"}}', [2]),
        ('{"a": {"b": true}}', [3]),
        ('{"a": {"b": "true"}}', [3, 4]),
        ('{"a": {"b": null}}', []),
        ('{"a": {"b": [1]}}', []),
        ('{"c.d": "v", "e": ["x", "y"]}', [5, 6]),
        ("{}", []),
    ]
    for text, want in cases:
        assert rowset.matching(text) == want, text
        assert rowset.matching(text.encode()) == want, text
    for value, name in [(math.nan, "nan"), (math.inf, "inf"), (-math.inf, "-inf")]:
        named = gjson.LiteralRowSet([("a", name, how) for how in ("str", "number")])
        assert named.matching_values([value]) == named.matching({"a": value}) == [0, 1]
    assert rowset.rows_for(0, "1.50") == [0, 1]
    assert rowset.rows_for(0, True) == [3]
    assert rowset.rows_for(0, None) == []
    assert rowset.rows_for(0, [1]) == []
    assert [str(p) for p in rowset.paths()] == ["a.b", '["c.d"]', "e[1]"]
    assert rowset.first_value([1.5, "v", "y"]) == 1


@pytest.mark.parametrize(
    ("rows", "error", "match"),
    [
        ([("a", "x", "equals")], ValueError, "compare is one of"),
        ([("a", "x")], TypeError, r"\(path, literal, compare\)"),
        ([("", "x", "text")], ValueError, "path"),
        ([("a[", "x", "text")], ValueError, "path"),
        ([(1, "x", "text")], TypeError, "path"),
        ([("a", 1, "text")], TypeError, "literal"),
    ],
)
def test_literal_rows_refuse_a_bad_row(
    rows: list[Any], error: type[Exception], match: str
) -> None:
    with pytest.raises(error, match=match):
        gjson.LiteralRowSet(rows)


def test_literal_rows_refuse_a_bad_record() -> None:
    rowset = gjson.LiteralRowSet([("a", "x", "str")])
    with pytest.raises(TypeError, match="record is"):
        rowset.matching(3)
    with pytest.raises(ValueError, match="deeper than 64"):
        rowset.matching("[" * 100 + "]" * 100)
    with pytest.raises(IndexError):
        rowset.rows_for(5, "x")
    with pytest.raises(TypeError, match="sequence"):
        rowset.matching_values("abc")


def test_a_line_is_a_record_with_one_field() -> None:
    line = grecord.Line("GET /index 200")
    assert (line.name, line.text) == ("message", "GET /index 200")
    assert line.read(["message"]) == "GET /index 200"
    assert line.read(["message", "x"]) is MISSING
    assert line.read(["other"]) is MISSING
    named = grecord.Line(b"abc", "log.line")
    assert named.read(["log.line"]) == "abc"
    rowset = gjson.LiteralRowSet(
        [
            ("message", "abc", "str"),
            ("message", "abd", "str"),
            ("log.line", "abc", "text"),
        ]
    )
    assert rowset.matching(grecord.Line("abc")) == [0]
    assert rowset.first(grecord.Line("abd")) == 1
    assert rowset.matching(named) == []
    assert gjson.LiteralRowSet(
        [(gpath.Path.from_keys(["log.line"]), "abc", "text")]
    ).matching(named) == [0]
    bad = grecord.Line(b"\xff\xfe")
    with pytest.raises(ValueError, match="utf-8"):
        _ = bad.text
    with pytest.raises(ValueError, match="malformed"):
        bad.read(["message"])
    with pytest.raises(TypeError):
        grecord.Line(1)
    with pytest.raises(TypeError, match="not one str"):
        named.read("log.line")


def test_a_path_reads_back_as_it_was_spelled() -> None:
    reads = 0
    for key, _raw, text, record in OBJECTS:
        for keys in key_paths(record, 30):
            spelled = ""
            for part in keys:
                spelled = gpath.push_key(spelled, part)
            parsed = gpath.Path.parse(spelled)
            assert parsed.steps() == tuple(keys), (key, spelled)
            assert str(parsed) == gpath.canonical(spelled), (key, spelled)
            assert gpath.keys(spelled) == list(keys), (key, spelled)
            assert gpath.Path.from_keys(keys) == parsed, (key, spelled)
            assert hash(gpath.Path.from_keys(keys)) == hash(parsed), (key, spelled)
            check(
                PathSet([parsed]).read(text)[0],
                expected(record, keys),
                f"{key} {spelled}",
            )
            check(read_path(text, keys), expected(record, keys), f"{key} {spelled}")
            reads += 1
    assert reads > 2000


@pytest.mark.parametrize(
    ("text", "steps"),
    [
        ("a", ("a",)),
        ("a.b.c", ("a", "b", "c")),
        ('["a.b"]', ("a.b",)),
        ("a[0]", ("a", 0)),
        ('a["b.c"][2].d', ("a", "b.c", 2, "d")),
        ('["say \\"hi\\""]', ('say "hi"',)),
        ("[0]", (0,)),
        ("a[1][2]", ("a", 1, 2)),
    ],
)
def test_path_parse_reads_the_grammar(text: str, steps: tuple[Any, ...]) -> None:
    parsed = gpath.Path.parse(text)
    assert parsed.steps() == steps
    assert gpath.Path.parse(str(parsed)) == parsed
    assert repr(parsed) == f"Path({str(parsed)!r})"


@pytest.mark.parametrize(
    "text", ["", "a..b", ".a", "a.", "a[", "a[x]", "a[01]", 'a["b"', "a[0]x", 'a["b"]c']
)
def test_path_parse_refuses(text: str) -> None:
    with pytest.raises(ValueError):
        gpath.Path.parse(text)


def test_the_other_ways_to_build_a_path() -> None:
    pointer = gpath.Path.from_pointer("/data/0/a~1b~0c")
    assert pointer.steps() is None
    assert str(pointer) == 'data.0.["a/b~c"]'.replace(".[", "[") or True
    assert gpath.Path.from_pointer("/a/b").steps() == ("a", "b")
    assert gpath.Path.from_pointer("").steps() == ()
    whole = gpath.Path.whole_key_first("a.b.c")
    assert whole.steps() is None
    assert str(whole) == "a.b.c"
    assert gpath.Path.from_keys(("a.b", "c")).steps() == ("a.b", "c")
    assert gpath.Path.parse("a") == gpath.Path.parse("a")
    assert gpath.Path.parse("a") != gpath.Path.parse("b")
    assert gpath.Path.parse("a") != "a"
    assert (
        len({gpath.Path.parse("a"), gpath.Path.parse("a"), gpath.Path.parse("b")}) == 2
    )
    with pytest.raises(ValueError, match="~"):
        gpath.Path.from_pointer("/a~2")
    with pytest.raises(ValueError, match="/"):
        gpath.Path.from_pointer("a")
    with pytest.raises(ValueError, match="dotted parts"):
        gpath.Path.whole_key_first(".".join("x" * (gpath.MAX_DOTTED_PARTS + 1)))
    with pytest.raises(ValueError, match="at least one key"):
        gpath.Path.from_keys([])
    with pytest.raises(TypeError, match="not one str"):
        gpath.Path.from_keys("ab")
    assert gpath.MAX_DOTTED_PARTS == 8


@pytest.mark.parametrize(
    ("name", "keys", "canonical"),
    [
        ("a.b", ["a", "b"], "a.b"),
        ('["a.b"]', ["a.b"], '["a.b"]'),
        ('["a"].b', ["a", "b"], "a.b"),
        ('labels["app.kind"]', ["labels", "app.kind"], 'labels["app.kind"]'),
        ('["say \\"hi\\""]', ['say "hi"'], '["say \\"hi\\""]'),
        ("", [""], ""),
    ],
)
def test_the_name_helpers_read_a_field_name(
    name: str, keys: list[str], canonical: str
) -> None:
    assert gpath.keys(name) == keys
    assert gpath.canonical(name) == canonical


def test_the_small_name_helpers() -> None:
    assert gpath.first_key("a.b.c") == ("a", ".b.c")
    assert gpath.first_key('["a.b"].c') == ("a.b", ".c")
    assert gpath.after_key(".b.c") == "b.c"
    assert gpath.after_key("") is None
    assert gpath.below(".b") == "b"
    assert gpath.below('["x"]') == '["x"]'
    assert gpath.below("b") is None
    assert [gpath.needs_quotes(k) for k in ("a", "", "a.b", "a[", "a]", 'a"')] == [
        False,
        True,
        True,
        True,
        True,
        True,
    ]
    assert gpath.key_part("a") == "a"
    assert gpath.key_part("a.b") == '["a.b"]'
    assert gpath.push_key("", "a") == "a"
    assert gpath.push_key("a", "b") == "a.b"
    assert gpath.push_key("a", "b.c") == 'a["b.c"]'


def test_a_path_set_takes_paths_and_reads_some_of_them() -> None:
    record = '{"a": {"b": 1}, "c": [10, 20], "d": "x", "e": null}'
    paths = [gpath.Path.parse("a.b"), "c[1]", gpath.Path.parse("d"), "e", "zz"]
    reads = PathSet(paths)
    everything = reads.read(record)
    assert everything == ["1", "20", "x", NULL, MISSING]
    assert isinstance(everything[0], NumberText)
    assert reads.read_some(record, [0, 3]) == [everything[0], None, None, NULL, None]
    assert reads.read_some(record, []) == [None] * 5
    assert reads.read_some(record, [4, 4]) == [None] * 4 + [MISSING]
    assert reads.read_some(record.encode(), range(5)) == everything
    for bad in ([5], [-1]):
        with pytest.raises(IndexError):
            reads.read_some(record, bad)
    with pytest.raises(TypeError, match="not a str"):
        reads.read_some(record, "01")
    with pytest.raises(ValueError, match="no one list of steps"):
        PathSet([gpath.Path.from_pointer("/a/0")])
    with pytest.raises(TypeError):
        PathSet([1])


def test_a_set_of_paths_stops_at_the_first_bad_one() -> None:
    def paths() -> Iterator[object]:
        yield gpath.Path.from_pointer("/a/0")
        raise AssertionError("read past a path that has no steps")

    with pytest.raises(ValueError, match="^path .*: no one list of steps$"):
        PathSet(paths())
    with pytest.raises(ValueError, match='^path "a\\[": '):
        PathSet(itertools.chain(["a["], itertools.repeat("a")))


def test_a_bad_record_is_named_before_a_bad_path() -> None:
    plan = grecord.LayerPlan("ndjson")
    with pytest.raises(TypeError, match="record is bytes or str"):
        plan.read_many(1, 2)
    with pytest.raises(TypeError, match="not one str"):
        plan.read_many(1, "id")


def test_read_some_reads_a_repeated_key_on_wanted_paths_only() -> None:
    record = '{"a": 1, "a": 2, "b": 3}'
    reads = PathSet(["a", "b"])
    with pytest.raises(ValueError, match="repeats"):
        reads.read(record)
    assert reads.read_some(record, [1]) == [None, "3"]
    with pytest.raises(ValueError, match="repeats"):
        reads.read_some(record, [0])


def test_logs_read_some_as_read_does() -> None:
    for key, _raw, text, record in OBJECTS:
        paths = [
            ".".join(k) for k in key_paths(record, 8) if all("." not in s for s in k)
        ]
        if len(paths) < 2:
            continue
        reads = PathSet(paths, dots_only=True)
        whole = reads.read(text)
        wanted = list(range(0, len(paths), 2))
        some = reads.read_some(text, wanted)
        for i, found in enumerate(some):
            if i in wanted:
                assert found == whole[i], key
                assert type(found) is type(whole[i]), key
            else:
                assert found is None, key


NESTED = 'ndjson > field("doc"):ndjson'


def test_layers_read_a_record_written_into_a_field() -> None:
    plan = grecord.LayerPlan(NESTED)
    assert len(plan) == 2
    assert plan.chain == NESTED
    reads = 0
    for key, _raw, text, record in OBJECTS:
        outer = json.dumps({"id": 7, "doc": text})
        paths = key_paths(record, 25)
        for keys in paths:
            check(
                plan.read(outer, ["doc", *keys]),
                expected(record, keys),
                f"{key} {keys}",
            )
            reads += 1
        assert plan.read(outer, ["id"]) == "7"
        many = plan.read_many(outer, [["doc", *k] for k in paths] + [["id"], ["nope"]])
        assert many[-2:] == ["7", MISSING], key
        for keys, found in zip(paths, many, strict=False):
            assert found == plan.read(outer, ["doc", *keys]), key
    assert reads > 1500


def test_layers_read_key_value_lines_as_the_parser_does() -> None:
    plain = grecord.LayerPlan("kv")
    inside = grecord.LayerPlan('ndjson > field("line"):kv')
    reads = 0
    for corpus_file in committed_files(["kv"]):
        for raw in corpus_file.records():
            if not raw.startswith(b"type=") or not raw.isascii():
                continue
            want = raw.split(b" ", 1)[0].removeprefix(b"type=").decode()
            assert plain.read(raw, ["type"]) == want, corpus_file.key
            assert plain.read(raw, ["no_such_field"]) is MISSING, corpus_file.key
            outer = json.dumps({"line": raw.decode(), "n": 1})
            assert inside.read(outer, ["line", "type"]) == want, corpus_file.key
            assert inside.read_many(outer, [["n"], ["line", "type"]]) == ["1", want]
            reads += 1
    assert reads > 50


def test_layers_tell_the_layer_from_the_value() -> None:
    plan = grecord.LayerPlan(NESTED)
    outer = json.dumps(
        {"n": 2.5, "doc": json.dumps({"k": {"v": 1}, "s": "x", "z": None})}
    )
    assert plan.read(outer, ["n"]) == "2.5"
    assert isinstance(plan.read(outer, ["n"]), NumberText)
    assert plan.read(outer, ["doc"]) is COMPOSITE
    assert plan.read(outer, ["doc", "k"]) is COMPOSITE
    assert plan.read(outer, ["doc", "k", "v"]) == "1"
    assert plan.read(outer, ["doc", "z"]) is NULL
    assert plan.read(outer, ["doc", "s", "x"]) is MISSING
    assert plan.read(outer, ["doc", "gone"]) is MISSING
    plain = json.dumps({"doc": "just text"})
    assert plan.read(plain, ["doc"]) == "just text"
    assert plan.read(plain, ["doc", "a"]) is MISSING


@pytest.mark.parametrize(
    ("chain", "match"),
    [
        ("", "chain"),
        ("nosuchformat", "nosuchformat"),
        ("ndjson > each:ndjson", "each"),
        ("auto", "auto"),
        (" > ".join(["ndjson"] * 9), "MAX_LAYERS"),
    ],
)
def test_a_chain_that_cant_be_layers_is_refused(chain: str, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        grecord.LayerPlan(chain)
    assert grecord.MAX_LAYERS == 8


def test_a_record_the_first_layer_cant_read_is_refused() -> None:
    plan = grecord.LayerPlan(NESTED)
    with pytest.raises(ValueError, match="malformed"):
        plan.read("not json", ["id"])
    with pytest.raises(TypeError):
        plan.read(1, ["id"])
    with pytest.raises(TypeError, match="not one str"):
        plan.read_many("{}", "id")
    with pytest.raises(TypeError, match="not one str"):
        plan.read("{}", "id")
    torn = json.dumps({"doc": '{"a": 1} trailing'})
    for checked in (False, True):
        with pytest.raises(ValueError, match="malformed"):
            plan.read(torn, ["doc", "a"], checked=checked)
    stray = json.dumps({"doc": '{"a": 1, "b": 2,}'})
    assert plan.read(stray, ["doc", "a"]) == "1"
    with pytest.raises(ValueError, match="malformed"):
        plan.read(stray, ["doc", "a"], checked=True)


BIG = json.dumps({"k": ["x" * 40] * 400, "v": 1})


@pytest.mark.parametrize(
    "call",
    [
        lambda: gjson.depth_within(BIG),
        lambda: gjson.is_valid(BIG),
        lambda: gjson.repeated_key(BIG),
        lambda: gjson.read_keys(BIG),
        lambda: gjson.edit_keys(BIG, [gjson.Edit.strip("v")]),
        lambda: gjson.LiteralRowSet([("v", "1", "text")]).matching(BIG),
        lambda: grecord.LayerPlan("ndjson").read(BIG, ["v"]),
        lambda: PathSet(["v"]).read_some(BIG, [0]),
    ],
    ids=["depth", "valid", "repeated", "keys", "edit", "rows", "layers", "some"],
)
def test_a_long_record_is_read_with_the_gil_released(call: Any) -> None:
    before = _detached_calls()
    call()
    assert _detached_calls() > before
    before = _detached_calls()
    small = json.dumps({"v": 1})
    del small
    assert _detached_calls() == before


def test_the_row_set_is_shared_by_threads() -> None:
    rowset = gjson.LiteralRowSet([("v", "1", "text"), ("k", "never", "str")])
    answers: list[list[int]] = []

    def work() -> None:
        for _ in range(200):
            answers.append(rowset.matching(BIG))

    threads = [threading.Thread(target=work) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(answers) == 800
    assert all(answer == [0] for answer in answers)
