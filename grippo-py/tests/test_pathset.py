#  Project:   grippo
#  File:      grippo-py/tests/test_pathset.py
#  Purpose:   PathSet reads many paths from one record as read_path reads one, from JSON or a Mapping
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`PathSet` against `read_path`, over the real corpus, and against a parsed record.

Real data, the same as `test_paths.py` reads:

- `fixtures/rules_corpus.json`, scalo-py's rule corpus: every field path its rule
  sets name is read from each record by `PathSet.read` and `read_path`, which
  must agree, and by `read_mapping` over `json.loads` of the record.
- The committed JSON and NDJSON sources of the corpus manifest: every
  object key path of a sample of their records, spelled in the path grammar.
- The committed CEL conformance lines give the programs the `Mapping` input of
  `Program` and `ProgramSet` is run against, over those records.

The hand-written rows add the grammar, the array steps, each kind of `Mapping`
and leaf, and every refusal.
"""

import datetime
import enum
import json
import math
import sys
import threading
import types
from collections import ChainMap, UserDict, defaultdict
from collections.abc import Iterator, Mapping
from decimal import Decimal
from typing import Any

import pytest
from _corpus import committed_files
from grippo import (
    COMPOSITE,
    MISSING,
    NULL,
    NumberText,
    PathSet,
    Program,
    ProgramSet,
    Refusal,
    ValueProgram,
    _detached_calls,
    parse_path,
    read_path,
)
from grippo.json import LiteralRowSet
from test_paths import (
    CORPUS,
    MAX_DEPTH,
    config_paths,
    dump_raw,
    key_paths,
    nested,
    nesting,
    reject_repeats,
)

EVALUATE = CORPUS["evaluate"]


def spell(keys: tuple[str, ...]) -> str:
    """Return `keys` in the path grammar: a key with a dot, bracket or quote quoted."""
    text = ""
    for key in keys:
        if key == "" or any(c in key for c in '.[]"'):
            text += f"[{json.dumps(key)}]"
        else:
            text += f".{key}" if text else key
    return text


def same(got: object, want: object, where: object = "") -> None:
    """Assert `got` is `want` in value and type, a number by what it spells."""
    assert type(got) is type(want), where
    if isinstance(want, NumberText):
        assert str(got) == str(want) or float(str(got)) == float(str(want)), (
            where,
            got,
            want,
        )
    else:
        assert got == want, where


def has_nonfinite(value: Any) -> bool:
    """Whether `value` holds a float that is no number."""
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, dict):
        return any(has_nonfinite(v) for v in value.values())
    if isinstance(value, list):
        return any(has_nonfinite(v) for v in value)
    return False


def agrees(paths: PathSet, text: str, where: object) -> None:
    """Assert `read` gives what `read_path` does per path, and `read_mapping` the same."""
    reads = paths.read(text)
    assert paths.read(text.encode()) == reads, where
    for i, found in enumerate(reads):
        keys = paths.steps(i)
        if all(isinstance(key, str) for key in keys):
            same(found, read_path(text, [str(key) for key in keys]), (where, keys))
    record = json.loads(text, object_pairs_hook=reject_repeats)
    if has_nonfinite(record) or not isinstance(record, dict):
        return
    for i, (got, want) in enumerate(
        zip(paths.read_mapping(record), reads, strict=True)
    ):
        same(got, want, (where, paths.steps(i)))


@pytest.mark.parametrize("case", EVALUATE, ids=[c["name"][:48] for c in EVALUATE])
def test_every_corpus_path_reads_as_read_path_reads_it(case: dict[str, Any]) -> None:
    paths = sorted(config_paths(case["config"]))
    assert paths
    keys = [parse_path(path) for path in paths]
    assert None not in keys
    plain = [p for p in paths if not any(c in p for c in '[]"')]
    dotted = PathSet(paths, dots_only=True)
    grammar = PathSet(plain)
    reads = 0
    for record_case in case["cases"]:
        record = record_case["record"]
        written = dump_raw(record)
        want = [read_path(written, k) for k in keys if k is not None]
        got = dotted.read(written)
        assert len(got) == len(want)
        for found, expected, path in zip(got, want, paths, strict=True):
            same(found, expected, (path, written))
        assert grammar.read(written) == [
            read_path(written, parse_path(p) or []) for p in plain
        ]
        agrees(dotted, written, case["name"])
        reads += len(paths)
    assert reads == len(paths) * len(case["cases"])


def test_real_json_logs_read_as_read_path_reads_them() -> None:
    reads = 0
    sources: set[str] = set()
    for corpus_file in committed_files(["json", "ndjson"]):
        records = corpus_file.records()
        for index in range(0, len(records), max(1, len(records) // 25)):
            try:
                text = records[index].decode("utf-8")
                record = json.loads(text, object_pairs_hook=reject_repeats)
            except ValueError:
                continue
            keys = key_paths(record, 40)
            keys += [(*path, "\u0000absent") for path in keys[:5]] + [("\u0000absent",)]
            paths = PathSet([spell(k) for k in keys])
            if nesting(record) > MAX_DEPTH:
                with pytest.raises(ValueError, match="deeper than 64"):
                    paths.read(text)
                continue
            agrees(paths, text, corpus_file.key)
            for i, k in enumerate(keys):
                assert paths.steps(i) == k
            reads += len(keys)
            sources.add(corpus_file.key.split("/")[0])
    assert reads > 2000
    assert len(sources) >= 6


@pytest.mark.parametrize(
    ("path", "dots_only", "steps"),
    [
        ("a", False, ("a",)),
        ("a.b", False, ("a", "b")),
        ("a.b", True, ("a", "b")),
        ('a["b.c"]', False, ("a", "b.c")),
        ('a["b.c"]', True, ('a["b', 'c"]')),
        ("c[0].d", False, ("c", 0, "d")),
        ("c[0].d", True, ("c[0]", "d")),
        ("[0].a", False, (0, "a")),
        ("a[0][12]", False, ("a", 0, 12)),
        ('a[""]', False, ("a", "")),
        ('["a"]["b"]', False, ("a", "b")),
        ('a["q\\"uote"]', False, ("a", 'q"uote')),
        ('a["\\u00e9"]', False, ("a", "é")),
        ("café.é", False, ("café", "é")),
        ("a b", False, ("a b",)),
        ("a-b.c_d", True, ("a-b", "c_d")),
    ],
)
def test_a_path_is_parsed_once_into_typed_steps(
    path: str, dots_only: bool, steps: tuple[str | int, ...]
) -> None:
    paths = PathSet([path], dots_only=dots_only)
    assert paths.steps(0) == steps
    assert [type(s) for s in paths.steps(0)] == [type(s) for s in steps]
    assert len(paths) == 1


@pytest.mark.parametrize("path", ["a", "a.b", "a.b.c", "a-b", "x.y_z", "é.ü"])
def test_dots_only_is_parse_path(path: str) -> None:
    assert PathSet([path], dots_only=True).steps(0) == parse_path(path)


@pytest.mark.parametrize("path", ["", "a..b", ".a", "a.", "."])
@pytest.mark.parametrize("dots_only", [True, False])
def test_a_path_with_an_empty_segment_is_refused(path: str, dots_only: bool) -> None:
    assert parse_path(path) is None
    with pytest.raises(ValueError, match="path"):
        PathSet([path], dots_only=dots_only)


@pytest.mark.parametrize(
    "path", ["a[", "a[]", "a[01]", "a[1", "a[x]", 'a["b"', 'a["b"]c', "a[-1]"]
)
def test_a_path_the_grammar_cant_read_is_refused(path: str) -> None:
    with pytest.raises(ValueError, match="path"):
        PathSet([path])
    assert PathSet([path], dots_only=True).steps(0) == (path,)


def test_the_order_and_the_repeats_of_the_paths_are_kept() -> None:
    paths = PathSet(["b", "a", "b", "a.x"])
    assert len(paths) == 4
    got = paths.read('{"a":{"x":1},"b":"y"}')
    assert got == ["y", COMPOSITE, "y", "1"]
    assert [paths.steps(i) for i in range(4)] == [("b",), ("a",), ("b",), ("a", "x")]
    assert paths.read_mapping({"a": {"x": 1}, "b": "y"}) == got


def test_an_empty_set_reads_nothing() -> None:
    paths = PathSet([])
    assert (len(paths), paths.read("{}"), paths.read_mapping({})) == (0, [], [])
    assert repr(paths) == "PathSet(0 paths)"


@pytest.mark.parametrize("i", [1, 5, -1])
def test_a_step_list_out_of_range_is_an_index_error(i: int) -> None:
    with pytest.raises(IndexError):
        PathSet(["a"]).steps(i)


@pytest.mark.parametrize(
    "paths", ["a", b"a", None, 1, [1], [None], ["a", 1], ["a", b"b"], [["a"]]]
)
def test_paths_that_are_no_sequence_of_str_are_a_type_error(paths: Any) -> None:
    with pytest.raises(TypeError):
        PathSet(paths)


def test_a_set_takes_any_iterable_of_str() -> None:
    assert len(PathSet(iter(["a", "b"]))) == 2
    assert len(PathSet(("a",))) == 1
    assert len(PathSet({"a": 1})) == 1


RECORD = (
    '{"s":"text","e":"","n":null,"i":42,"f":1.50,"t":true,"o":{"k":"v","n":{"d":1}},'
    '"a":[1,{"x":2}],"c":[{"d":1},{"d":2}],"m":[[1,2],[3]],"a.b":"dotted",'
    '"caf\\u00e9":1,"q\\"uote":"\\u00e9\\n","":"empty key"}'
)


@pytest.mark.parametrize(
    ("path", "want"),
    [
        ("s", "text"),
        ("e", ""),
        ("n", NULL),
        ("i", NumberText("42")),
        ("f", NumberText("1.5")),
        ("t", "true"),
        ("o", COMPOSITE),
        ("a", COMPOSITE),
        ("o.k", "v"),
        ("o.n.d", NumberText("1")),
        ("o.zz", MISSING),
        ("zz", MISSING),
        ("s.x", MISSING),
        ("n.x", MISSING),
        ("a.0", MISSING),
        ("a[0]", NumberText("1")),
        ("a[1]", COMPOSITE),
        ("a[1].x", NumberText("2")),
        ("a[2]", MISSING),
        ("a[0].x", MISSING),
        ("c[0].d", NumberText("1")),
        ("c[1].d", NumberText("2")),
        ("c[2].d", MISSING),
        ("c.d", MISSING),
        ("m[1][0]", NumberText("3")),
        ("m[0][1]", NumberText("2")),
        ("m[0][2]", MISSING),
        ("s[0]", MISSING),
        ("o[0]", MISSING),
        ('["a.b"]', "dotted"),
        ("a.b", MISSING),
        ("café", NumberText("1")),
        ('["q\\"uote"]', "é\n"),
        ('[""]', "empty key"),
    ],
)
def test_each_kind_of_field_reads_as_read_path_reads_it(
    path: str, want: object
) -> None:
    paths = PathSet([path])
    (found,) = paths.read(RECORD)
    same(found, want, path)
    assert paths.read(RECORD.encode()) == [found]
    (from_mapping,) = paths.read_mapping(json.loads(RECORD))
    same(from_mapping, want, path)
    if all(isinstance(s, str) for s in paths.steps(0)):
        same(found, read_path(RECORD, [str(s) for s in paths.steps(0)]), path)


@pytest.mark.parametrize(
    ("record", "path", "want"),
    [
        ('[{"a":1},{"a":2}]', "[0].a", NumberText("1")),
        ('[{"a":1},{"a":2}]', "[1].a", NumberText("2")),
        ('[{"a":1}]', "[1]", MISSING),
        ('[{"a":1}]', "a", MISSING),
        ('"s"', "a", MISSING),
        ("7", "[0]", MISSING),
        ("null", "a", MISSING),
        ("{}", "a", MISSING),
        ("[]", "[0]", MISSING),
    ],
)
def test_a_record_that_is_no_object_reads_by_what_it_is(
    record: str, path: str, want: object
) -> None:
    (found,) = PathSet([path]).read(record)
    same(found, want, record)


@pytest.mark.parametrize(
    ("record", "path", "repeated"),
    [
        ('{"d":1,"d":2}', "d", "d"),
        ('{"a":{"d":1,"d":2}}', "a.d", "a.d"),
        ('{"a":{"b":1},"a":{"b":2}}', "a.b", "a"),
        ('{"a":{"b":1},"a":{"c":3}}', "a.c", "a"),
        ('{"a":1,"a":{"b":2}}', "a.b", "a"),
        ('{"a":1,"\\u0061":2}', "a", "a"),
        ('{"a":{"b":1,"b":2,"c":3}}', "a.b", "a.b"),
        ('{"x":{"y":{"z":1,"z":2}}}', "x.y.z", "x.y.z"),
        ('{"a":"a","a":2}', "a", "a"),
        ('{"a\\"b":1,"a\\"b":2}', '["a\\"b"]', '["a\\"b"]'),
        ('{"a":[{"b":1,"b":2}]}', "a[0].b", "a[0].b"),
        ('{"a":[{"b":1}],"a":[{"b":2}]}', "a[0].b", "a"),
        ('[{"b":1,"b":2}]', "[0].b", "[0].b"),
        ('{"a":[[{"b":1,"b":2}]]}', "a[0][0].b", "a[0][0].b"),
    ],
)
def test_a_key_on_a_path_an_object_repeats_is_refused(
    record: str, path: str, repeated: str
) -> None:
    for text in (record, record.encode()):
        with pytest.raises(ValueError, match="repeats") as refused:
            PathSet(["zz", path]).read(text)
        assert f"the key {repeated} repeats" in str(refused.value)


@pytest.mark.parametrize(
    ("record", "path", "want"),
    [
        ('{"a":1,"x":2,"x":3}', "a", "1"),
        ('{"a":{"b":1,"y":1,"y":2}}', "a.b", "1"),
        ('{"a":{"b":1},"c":{"b":2},"c":{"b":3}}', "a.b", "1"),
        ('{"a":{"a":1},"b":{"a":2}}', "a.a", "1"),
        ('{"a":"a","b":1}', "a", "a"),
        ('{"k":{"k":1}}', "k.k", "1"),
        ('{"a":1,"b":"x\\ny"}', "a", "1"),
        ('{"x":1,"x":2}', "d", MISSING),
        ('{"a":"s"}', "a.b.c", MISSING),
        ('{"a":[{"b":1},{"b":1,"b":2}]}', "a[0].b", "1"),
    ],
)
def test_a_repeat_off_the_paths_is_not_read(record: str, path: str, want: Any) -> None:
    assert PathSet([path]).read(record) == [want]


def test_paths_sharing_an_object_find_a_repeat_in_it() -> None:
    paths = PathSet(["a.b", "a.c", "a.d.e", "f[0].g"])
    assert paths.read('{"a":{"b":"x\\ny","c":2,"d":{"e":3}},"f":[{"g":4}]}') == [
        "x\ny",
        "2",
        "3",
        "4",
    ]
    for record, repeated in [
        ('{"a":{"b":1,"c":2,"c":3,"d":{"e":3}},"f":[{"g":4}]}', "a.c"),
        ('{"a":{"b":1,"c":2,"d":{"e":3,"e":4}},"f":[{"g":4}]}', "a.d.e"),
        ('{"a":{"b":1,"c":2,"d":{"e":3}},"f":[{"g":4,"g":5}]}', r"f\[0\].g"),
        ('{"a":{"b":1,"b":2,"c":2,"c":3}}', "a.b"),
        ('{"a":{"b":1,"c":2,"d":{"e":3}},"f":[{"g":4}],"a":{}}', "a"),
    ]:
        with pytest.raises(ValueError, match=f"the key {repeated} repeats"):
            paths.read(record)


def test_a_repeated_key_names_its_path_and_never_a_value() -> None:
    paths = PathSet(["a.d", "b"])
    with pytest.raises(ValueError, match=r"a\.d") as refused:
        paths.read('{"a":{"d":"SECRET-1","d":"SECRET-2"}}')
    assert "SECRET" not in str(refused.value)


@pytest.mark.parametrize(
    "record", ['{"a":', b'{"a":"\xff"}', '{"a":"\\ud800"}', '{"a":nul}']
)
def test_a_record_broken_where_a_path_reads_is_refused(record: str | bytes) -> None:
    with pytest.raises(ValueError, match="malformed"):
        PathSet(["a"]).read(record)


def test_a_record_past_64_levels_is_refused_and_one_at_64_is_read() -> None:
    paths = PathSet(["a"])
    assert paths.read(nested(MAX_DEPTH)) == [COMPOSITE]
    with pytest.raises(ValueError, match="deeper than 64"):
        paths.read(nested(MAX_DEPTH + 1))


def test_a_hostile_record_is_refused_on_a_two_mebibyte_stack() -> None:
    outcome: list[object] = []

    def read() -> None:
        try:
            PathSet(["a"]).read(nested(100_000))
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
    record = '{"pad":"' + "x" * 8192 + '","a":"found","b":{"c":1}}'
    paths = PathSet(["a", "b.c"])
    before = _detached_calls()
    assert paths.read(record) == ["found", "1"]
    assert _detached_calls() == before + 1
    before = _detached_calls()
    assert paths.read('{"a":1}') == ["1", MISSING]
    assert _detached_calls() == before


def test_a_record_that_is_no_json_text_is_a_type_error() -> None:
    paths = PathSet(["a"])
    for record in ({"a": 1}, None, 1, ["a"], bytearray(b"{}")):
        with pytest.raises(TypeError, match="bytes or str"):
            paths.read(record)  # type: ignore[arg-type]


def test_a_path_set_is_shared_across_threads() -> None:
    paths = PathSet(["a.b", "c[0]"])
    failures: list[object] = []

    def work(n: int) -> None:
        for _ in range(200):
            text = f'{{"a":{{"b":{n}}},"c":[{n}]}}'
            if paths.read(text) != [str(n), str(n)]:
                failures.append(n)

    workers = [threading.Thread(target=work, args=(n,)) for n in range(6)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    assert failures == []


class Missing(dict[str, Any]):
    """A dict whose `__missing__` would insert or raise, if a read called it."""

    def __missing__(self, key: str) -> Any:
        raise AssertionError(f"__missing__ called for {key!r}")


class Broken(Mapping[str, Any]):
    """A mapping whose lookup fails with an error that is no `KeyError`."""

    def __getitem__(self, key: str) -> Any:
        raise RuntimeError("lookup failed")

    def __iter__(self) -> Iterator[str]:
        return iter(())

    def __len__(self) -> int:
        return 0


class Absent(Mapping[str, Any]):
    """A mapping that has nothing, and says so as `Mapping` does."""

    def __getitem__(self, key: str) -> Any:
        raise KeyError(key)

    def __iter__(self) -> Iterator[str]:
        return iter(())

    def __len__(self) -> int:
        return 0


DATA = {"a": {"b": 1, "l": [10, {"x": "y"}], "t": (7, 8)}, "c": "s", "n": None}
PATHS = PathSet(["a.b", "a.l[0]", "a.l[1].x", "a.t[1]", "c", "n", "a.zz", "zz"])
WANT = [
    NumberText("1"),
    NumberText("10"),
    "y",
    NumberText("8"),
    "s",
    NULL,
    MISSING,
    MISSING,
]


@pytest.mark.parametrize(
    "make",
    [
        dict,
        types.MappingProxyType,
        lambda d: ChainMap(d, {"other": 1}),
        lambda d: ChainMap({}, d),
        UserDict,
        lambda d: defaultdict(list, d),
        Missing,
    ],
    ids=[
        "dict",
        "proxy",
        "chain-first",
        "chain-second",
        "userdict",
        "defaultdict",
        "missing",
    ],
)
def test_every_kind_of_mapping_reads_alike(make: Any) -> None:
    got = PATHS.read_mapping(make(DATA))
    assert [type(g) for g in got] == [type(w) for w in WANT]
    assert got == WANT


def test_a_nested_mapping_may_be_of_any_kind() -> None:
    record = ChainMap(
        {"a": types.MappingProxyType({"b": UserDict({"c": defaultdict(int, d=5)})})}
    )
    assert PathSet(["a.b.c.d", "a.b.c.e"]).read_mapping(record) == [
        NumberText("5"),
        MISSING,
    ]


def test_a_chain_map_never_runs_a_layers_missing_hook() -> None:
    first: defaultdict[str, list[int]] = defaultdict(list)
    record = ChainMap(first, {"a": 1, "b": {"c": 2}}, {"a": 9, "d": 3})
    got = PathSet(["a", "b.c", "d", "zz"]).read_mapping(record)
    assert got == [NumberText("1"), NumberText("2"), NumberText("3"), MISSING]
    assert not first
    program = Program.compile("a == 1 && b.c == 2 && d == 3")
    assert program.matches(record) is True
    assert ProgramSet.compile(["a == 1", "d == 4"]).matching(record) == [0]
    assert not first
    nested = {"x": ChainMap(first, {"y": {"z": "found"}})}
    assert PathSet(["x.y.z"]).read_mapping(nested) == ["found"]
    assert not first


def test_a_chain_map_that_holds_itself_is_refused_not_followed() -> None:
    chain: ChainMap[str, Any] = ChainMap({})
    chain.maps.append(chain)
    with pytest.raises(ValueError, match="deeper than 64"):
        PathSet(["a"]).read_mapping(chain)
    with pytest.raises(ValueError, match="deeper than 64"):
        Program.compile("has(a)", root_presence=True).eval(chain)


class GetOnly(Mapping[str, Any]):
    """A mapping whose `get` is safe and whose `__getitem__` is not."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.data = data
        self.gets: list[str] = []

    def get(self, key: str, default: Any = None) -> Any:
        self.gets.append(key)
        return self.data.get(key, default)

    def __getitem__(self, key: str) -> Any:
        raise AssertionError(f"indexed {key!r}")

    def __iter__(self) -> Iterator[str]:
        return iter(self.data)

    def __len__(self) -> int:
        return len(self.data)


def test_a_mapping_is_looked_up_with_its_own_get() -> None:
    inner = GetOnly({"b": 1})
    record = GetOnly({"a": inner})
    assert PathSet(["a.b", "a.zz", "zz"]).read_mapping(record) == [
        NumberText("1"),
        MISSING,
        MISSING,
    ]
    assert record.gets == ["a", "a", "zz"]
    assert inner.gets == ["b", "zz"]


def test_a_program_reads_a_mapping_with_its_own_get_too() -> None:
    inner = GetOnly({"c": 2})
    record = GetOnly({"a": 1, "b": inner})
    assert Program.compile("a == 1 && b.c == 2").matches(record) is True
    assert ProgramSet.compile(["a == 1", "b.c == 3"]).matching(record) == [0]
    assert ValueProgram.compile("b.c + 1").eval(record) == 3
    # Each looks up the fields it reads, once, and no others.
    assert record.gets == ["a", "b"] * 2 + ["b"]
    assert inner.gets == ["c"] * 3
    record.gets.clear()
    assert Program.compile("a == 2 && b.c == 2").matches(record) is False
    assert record.gets == ["a"]


@pytest.mark.parametrize("make", [dict, UserDict, types.MappingProxyType, ChainMap])
def test_a_key_with_a_lone_surrogate_is_read_from_every_kind_of_mapping(
    make: Any,
) -> None:
    record = make({"\ud800": "x", "b": make({"\udfffk": "y"})})
    assert LiteralRowSet([("\ufffd", "x", "str")]).matching(record) == [0]
    program = Program.compile('b["\ufffdk"] == "y"')
    assert program.matches(record) is True
    whole = ValueProgram.compile("b")
    assert whole.eval(record) == {"\ufffdk": "y"}


def test_a_read_inserts_nothing_and_never_calls_missing() -> None:
    inner: defaultdict[str, list[int]] = defaultdict(list)
    record = defaultdict(dict, a=inner)
    got = PathSet(["x.y", "a.k", "a.k.z", "q"]).read_mapping(record)
    assert got == [MISSING] * 4
    assert set(record) == {"a"}
    assert not inner


@pytest.mark.parametrize(
    "record",
    [
        {"a": "s"},
        {"a": 1},
        {"a": None},
        {"a": [1]},
        {"a": (1,)},
        {"a": True},
        {"a": Absent()},
        {},
        Absent(),
    ],
)
def test_a_parent_that_has_no_such_key_reads_as_missing(
    record: Mapping[str, Any],
) -> None:
    assert PathSet(["a.b", "a.b.c", "b"]).read_mapping(record) == [MISSING] * 3


@pytest.mark.parametrize(
    "record",
    [{"a": "xyz"}, {"a": {"0": 1}}, {"a": 5}, {"a": None}, {"a": []}, {"a": ()}],
)
def test_an_index_into_a_value_that_is_no_list_or_is_short_reads_as_missing(
    record: dict[str, Any],
) -> None:
    assert PathSet(["a[0]", "a[3]", "a[0].b"]).read_mapping(record) == [MISSING] * 3


def test_a_lookup_that_fails_raises_what_it_raised() -> None:
    with pytest.raises(RuntimeError, match="lookup failed"):
        PathSet(["a"]).read_mapping(Broken())
    with pytest.raises(RuntimeError, match="lookup failed"):
        PathSet(["a.b"]).read_mapping({"a": Broken()})


class Indexable:
    """A class that can be subscripted and is no `Mapping`."""

    def __getitem__(self, key: object) -> object:
        raise AssertionError(f"looked up {key!r}")


@pytest.mark.parametrize(
    "record", [[1], "{}", b"{}", None, 1, [("a", 1)], {1, 2}, Indexable()]
)
def test_a_record_that_is_no_mapping_is_a_type_error(record: Any) -> None:
    with pytest.raises(TypeError, match="Mapping"):
        PathSet(["a"]).read_mapping(record)
    if not isinstance(record, str | bytes):
        with pytest.raises(TypeError, match="Mapping"):
            Program.compile("a == 1").eval(record)


def test_a_value_that_is_subscripted_and_no_mapping_is_no_parent() -> None:
    paths = PathSet(["a.b", "a[0]"])
    assert paths.read_mapping({"a": Indexable()}) == [MISSING, MISSING]
    assert PathSet(["a"]).read_mapping({"a": Indexable()}) == [COMPOSITE]


class Flag(enum.IntEnum):
    """An int that is not an `int` exactly."""

    ON = 3


@pytest.mark.parametrize(
    ("value", "want"),
    [
        ("text", "text"),
        ("", ""),
        ("é€\U0001f600", "é€\U0001f600"),
        ("\ud800", "\ufffd"),
        (True, "true"),
        (False, "false"),
        (0, NumberText("0")),
        (-7, NumberText("-7")),
        (2**63 - 1, NumberText("9223372036854775807")),
        (2**63, NumberText("9223372036854775808")),
        (2**64 - 1, NumberText("18446744073709551615")),
        (2**64, NumberText("1.8446744073709552e+19")),
        (2**70, NumberText("1.1805916207174113e+21")),
        (-(2**63), NumberText("-9223372036854775808")),
        (-(2**63) - 1, NumberText("-9.223372036854776e+18")),
        (10**30, NumberText("1e+30")),
        (Flag.ON, NumberText("3")),
        (1.5, NumberText("1.5")),
        (100.0, NumberText("100.0")),
        (-0.0, NumberText("-0.0")),
        (1e15, NumberText("1000000000000000.0")),
        (1e16, NumberText("1e+16")),
        (1e-7, NumberText("1e-7")),
        (float("inf"), NumberText("inf")),
        (-float("inf"), NumberText("-inf")),
        (float("nan"), NumberText("nan")),
        (None, NULL),
        ([], COMPOSITE),
        ([1, [2]], COMPOSITE),
        ((), COMPOSITE),
        ((1,), COMPOSITE),
        ({}, COMPOSITE),
        ({"k": 1}, COMPOSITE),
        (types.MappingProxyType({}), COMPOSITE),
        (Decimal("1.5"), COMPOSITE),
        (b"x", COMPOSITE),
        (bytearray(b"x"), COMPOSITE),
        ({1}, COMPOSITE),
        (range(2), COMPOSITE),
        (1j, COMPOSITE),
        (datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC), COMPOSITE),
        (object(), COMPOSITE),
    ],
)
def test_a_leaf_reads_by_its_python_type_bool_before_int(
    value: object, want: object
) -> None:
    (got,) = PathSet(["v"]).read_mapping({"v": value})
    same(got, want, value)


@pytest.mark.parametrize(
    "value",
    [1.5, 1e16, 1e-7, -0.0, 0.1, 123456789.125, 2**53 + 0.0, 1e100, 1e300, 5e-324],
)
def test_a_float_reads_as_the_json_text_of_it_does(value: float) -> None:
    text = json.dumps({"v": value})
    paths = PathSet(["v"])
    assert paths.read_mapping({"v": value}) == paths.read(text)


@pytest.mark.parametrize(
    "value",
    [
        2**70,
        -(2**70),
        2**64,
        -(2**63) - 1,
        2**1100,
        2**63,
        2**64 - 1,
        -(2**63),
        10**30,
    ],
)
def test_an_int_reads_as_the_json_number_of_its_digits_does(value: int) -> None:
    text = json.dumps({"v": value})
    paths = PathSet(["v"])
    (got,) = paths.read_mapping({"v": value})
    assert type(got) is NumberText
    assert got == read_path(text, ["v"])
    assert [got] == paths.read(text)


@pytest.mark.parametrize(
    ("value", "text"),
    [(float("inf"), "inf"), (-float("inf"), "-inf"), (math.nan, "nan")],
)
def test_a_float_that_is_no_number_reads_as_its_name(value: float, text: str) -> None:
    paths = PathSet(["v"])
    assert paths.read_mapping({"v": value}) == [NumberText(text)]
    assert type(paths.read_mapping({"v": value})[0]) is NumberText
    assert paths.read_mapping({"other": value}) == [MISSING]
    # JSON has no spelling for it: `json.dumps` writes one grippo reads as malformed.
    with pytest.raises(ValueError, match="malformed"):
        read_path(json.dumps({"v": value}), ["v"])


@pytest.mark.parametrize(
    "value",
    [
        b"x",
        bytearray(b"x"),
        {1},
        frozenset(),
        object(),
        Decimal(1),
        1j,
        range(2),
        datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC),
    ],
)
def test_a_value_of_another_type_is_composite_and_fails_no_other_path(
    value: object,
) -> None:
    paths = PathSet(["v", "w", "v.x"])
    assert paths.read_mapping({"v": value, "w": 1}) == [
        COMPOSITE,
        NumberText("1"),
        MISSING,
    ]


def test_an_int_past_the_digit_limit_is_a_value_error() -> None:
    limit = sys.get_int_max_str_digits()
    if limit == 0:
        pytest.skip("this interpreter converts an int of any size")
    big = 10 ** (limit + 1)
    with pytest.raises(ValueError, match="digits"):
        PathSet(["v"]).read_mapping({"v": big})
    assert PathSet(["w"]).read_mapping({"v": big, "w": 1}) == [NumberText("1")]


def test_json_text_keeps_what_a_decoded_record_loses() -> None:
    paths = PathSet(["v"])
    assert paths.read('{"v":-0}') == [NumberText("-0.0")]
    assert paths.read_mapping(json.loads('{"v":-0}')) == [NumberText("0")]
    assert paths.read('{"v":1e400}') == [NumberText("1e400")]
    assert paths.read_mapping(json.loads('{"v":1e400}')) == [NumberText("inf")]


@pytest.mark.parametrize(
    "record",
    [
        {"a": 1, "b": {"c": [1, 2.5, "x", None, True]}},
        {"a": "é", "k.k": {"é": 1}},
        {},
    ],
)
def test_a_mapping_reads_as_its_json_text_reads(record: dict[str, Any]) -> None:
    paths = PathSet(["a", "b", "b.c[1]", "b.c[4]", "k.k", '["k.k"].é', "zz"])
    assert paths.read_mapping(record) == paths.read(json.dumps(record))


PROGRAMS = [
    "a.b == 1",
    "has(a.b)",
    'a.s == "x"',
    'a.s.startsWith("x")',
    "a.l.exists(v, v == 2)",
    "size(a.l) == 3",
    "a.f > 1.0 && a.t",
    "a.n == null",
    "!has(a.zz)",
    "a.big > 9223372036854775807",
]
RECORDS = [
    {"a": {"b": 1, "s": "x", "l": [1, 2, 3], "f": 2.5, "t": True, "n": None}},
    {"a": {"b": 2, "s": "y", "l": [], "f": 0.5, "t": False, "n": 1}},
    {"a": {"b": "1", "s": 5, "l": "abc", "f": "x", "t": None, "n": None}},
    {"a": {"big": 2**63, "b": 2**64}},
    {"a": {"big": 2**70, "b": -(2**63) - 1, "f": 2**1100}},
    {"a": {"b": -0.0, "s": "é€", "l": [[1], {"k": 1}], "n": None}},
    {"a": None},
    {"b": 1},
    {},
]


def lowers(text: str) -> bool:
    """Whether grippo lowers `text` itself, with no fallback."""
    try:
        Program.compile(text)
    except Refusal:
        return False
    return True


CASES = [
    (text, fallback)
    for text in PROGRAMS
    for fallback in (False, True)
    if fallback or lowers(text)
]


@pytest.mark.parametrize(("text", "fallback"), CASES)
def test_a_program_takes_a_mapping_as_it_takes_its_json(
    text: str, fallback: bool
) -> None:
    program = Program.compile(text, fallback=fallback)
    for record in RECORDS:
        written = json.dumps(record)
        assert program.eval(record) == program.eval(written), (text, record)
        assert program.matches(record) is program.matches(written), (text, record)


def test_a_program_set_takes_a_mapping_as_it_takes_its_json() -> None:
    programs = ProgramSet.compile(PROGRAMS, fallback=True)
    seen = set()
    for record in RECORDS:
        got = programs.matching(record)
        assert got == programs.matching(json.dumps(record)), record
        assert got == programs.matching(json.dumps(record).encode()), record
        seen.update(got)
    assert len(seen) >= 6


def test_a_value_program_takes_a_mapping_as_it_takes_its_json() -> None:
    for text in ("a.b", "a.s", "a.l", "a.b + 1", 'a.b == 1 ? "y" : "n"', "a"):
        program = ValueProgram.compile(text, fallback=True)
        for record in RECORDS:
            written = json.dumps(record)
            try:
                want: object = program.eval(written)
            except ValueError as error:
                with pytest.raises(ValueError, match=str(error)):
                    program.eval(record)
            else:
                assert program.eval(record) == want, (text, record)


def test_real_json_logs_run_a_program_set_alike_as_a_mapping_and_as_text() -> None:
    runs = hits = 0
    for corpus_file in committed_files(["json", "ndjson"]):
        records = corpus_file.records()
        for index in range(0, len(records), max(1, len(records) // 10)):
            try:
                text = records[index].decode("utf-8")
                record = json.loads(text, object_pairs_hook=reject_repeats)
            except ValueError:
                continue
            if not isinstance(record, dict) or nesting(record) > MAX_DEPTH:
                continue
            if has_nonfinite(record):
                continue
            keys = [k for k in key_paths(record, 6) if all("." not in s for s in k)]
            texts = []
            for key in keys:
                dotted = ".".join(f"`{s}`" if not s.isidentifier() else s for s in key)
                texts += [f"has({dotted})", f'{dotted} == "x"', f"{dotted} == 1"]
            if not texts:
                continue
            programs = ProgramSet.compile(texts, fallback=True, root_presence=True)
            got = programs.matching(record)
            assert got == programs.matching(text), (corpus_file.key, texts)
            runs += 1
            hits += bool(got)
    assert runs > 50
    assert hits > 10


@pytest.mark.parametrize(
    ("record", "error", "match"),
    [
        ([1], TypeError, "bytes or str, or a Mapping"),
        (None, TypeError, "bytes or str, or a Mapping"),
        (1, TypeError, "bytes or str, or a Mapping"),
    ],
)
def test_a_record_a_program_cant_take_is_refused_by_type_or_value(
    record: Any, error: type[Exception], match: str
) -> None:
    program = Program.compile("has(a)", root_presence=True)
    with pytest.raises(error, match=match):
        program.eval(record)
    with pytest.raises(error, match=match):
        ProgramSet.compile(["has(a)"], root_presence=True).matching(record)


@pytest.mark.parametrize(
    ("value", "text"),
    [(float("inf"), "inf"), (-float("inf"), "-inf"), (math.nan, "nan")],
)
def test_a_float_that_is_no_number_is_its_name_to_a_program(
    value: float, text: str
) -> None:
    for record in ({"a": value, "b": 1}, {"b": 1, "a": value}):
        written = json.dumps({"a": text, "b": 1})
        for source in ("has(a)", "b == 1", f'a == "{text}"', "a > 1.0"):
            program = Program.compile(source, root_presence=True)
            assert program.eval(record) == program.eval(written), source
        assert Program.compile("b == 1").matches(record) is True
        assert Program.compile("has(a)", root_presence=True).matches(record) is True
        assert Program.compile(f'a == "{text}"').matches(record) is True
        assert Program.compile("a > 1.0").matches(record) is False
        programs = ProgramSet.compile(
            ["has(a)", "b == 1", "a > 1.0"], root_presence=True
        )
        assert programs.matching(record) == [0, 1]
        assert ValueProgram.compile("b").eval(record) == 1
        assert ValueProgram.compile("a").eval(record) == text


@pytest.mark.parametrize(
    "value",
    [b"x", Decimal("1.5"), {1}, object(), datetime.datetime(2026, 1, 1)],
)
def test_a_value_of_another_type_is_an_object_with_no_members_to_a_program(
    value: object,
) -> None:
    record = {"a": value, "b": 1}
    written = '{"a":{},"b":1}'
    for text in ("has(a)", "b == 1", "a == 1", 'a == "x"', "has(a.k)", "size(a) == 0"):
        program = Program.compile(text, root_presence=True, fallback=True)
        assert program.eval(record) == program.eval(written), text
    assert ProgramSet.compile(
        ["has(a)", "b == 1", "a == 1"], root_presence=True
    ).matching(record) == [0, 1]
    assert ValueProgram.compile("a", fallback=True).eval(record) == {}


def test_an_int_past_the_digit_limit_is_a_value_error_to_a_program() -> None:
    limit = sys.get_int_max_str_digits()
    if limit == 0:
        pytest.skip("this interpreter converts an int of any size")
    record = {"a": 10 ** (limit + 1), "b": 1}
    with pytest.raises(ValueError, match="digits"):
        Program.compile("a == 1 || b == 1").eval(record)
    with pytest.raises(ValueError, match="digits"):
        ProgramSet.compile(["b == 1", "a == 1"]).matching(record)


def deep(levels: int) -> dict[str, Any]:
    """Return a mapping `levels` containers deep."""
    record: dict[str, Any] = {"a": 1}
    for _ in range(levels - 1):
        record = {"a": record}
    return record


def test_a_mapping_past_64_levels_is_refused_as_json_is() -> None:
    # A program that reads the whole value meets the limit, one that finds it does not.
    whole = ValueProgram.compile("a")
    found = Program.compile("has(a.a)")
    assert nesting(whole.eval(deep(MAX_DEPTH))) == MAX_DEPTH - 1
    cycle: dict[str, Any] = {}
    cycle["a"] = cycle
    for record in (deep(MAX_DEPTH + 1), cycle):
        with pytest.raises(ValueError, match="deeper than 64"):
            whole.eval(record)
        assert found.matches(record) is True


class Refuses(Mapping[str, Any]):
    """A mapping whose every lookup raises."""

    def get(self, key: str, default: Any = None) -> Any:
        raise LookupError(key)

    def __getitem__(self, key: str) -> Any:
        raise LookupError(key)

    def __iter__(self) -> Iterator[str]:
        return iter("ab")

    def __len__(self) -> int:
        return 2


@pytest.mark.parametrize(
    ("bad", "error"),
    [
        ({2: "x"}, TypeError),
        ({"k": [{2: "x"}]}, TypeError),
        (deep(MAX_DEPTH + 1), ValueError),
        (Refuses(), LookupError),
    ],
)
def test_only_a_program_that_reads_a_bad_value_raises_for_it(
    bad: Any, error: type[Exception]
) -> None:
    record = {"a": bad, "b": 1}
    assert Program.compile("b == 1").matches(record) is True
    assert Program.compile("a == 1").eval(record).error is None
    assert ProgramSet.compile(["b == 1", "a == 1"]).matching(record) == [0]
    assert ValueProgram.compile("b").eval(record) == 1
    with pytest.raises(error):
        ValueProgram.compile("a").eval(record)
    with pytest.raises(error):
        Program.compile("size(a) == 0 || b == 1").eval(record)
    # cel is given the whole record as JSON.
    with pytest.raises(error):
        Program.compile("[1].exists(t, t == b)", fallback=True).eval(record)


def test_a_root_key_that_is_no_str_is_never_found() -> None:
    record = {1: "x", "a": 1}
    assert Program.compile("a == 1").matches(record) is True
    assert Program.compile("has(a) && !has(`1`)", root_presence=True).matches(record)


def test_a_lookup_that_raises_is_raised_whatever_the_filter_gives() -> None:
    record = {"a": Refuses(), "b": 1}
    for text in ("b == 2 || a.x == 1", "a.x == 1 || b == 1", "!(a.x == 1)"):
        with pytest.raises(LookupError, match="x"):
            Program.compile(text).eval(record)
        with pytest.raises(LookupError, match="x"):
            ProgramSet.compile([text, "b == 1"]).outcomes(record)
        with pytest.raises(LookupError, match="x"):
            ProgramSet.compile([text, "b == 1"]).matching(record)


class Asked(Mapping[str, Any]):
    """A mapping that gives each of `answers` in turn, `KeyError` for an exception raised."""

    def __init__(self, *answers: Any) -> None:
        self.answers = answers
        self.asked: list[str] = []

    def get(self, key: str, default: Any = None) -> Any:
        self.asked.append(key)
        answer = self.answers[(len(self.asked) - 1) % len(self.answers)]
        if answer is KeyError:
            raise KeyError(key)
        return default if answer is MISSING else answer

    def __getitem__(self, key: str) -> Any:
        raise AssertionError(key)

    def __iter__(self) -> Iterator[str]:
        return iter("bc")

    def __len__(self) -> int:
        return 2


@pytest.mark.parametrize("answers", [(1, MISSING), (MISSING, 1)])
def test_a_field_is_looked_up_once_a_record(answers: tuple[Any, Any]) -> None:
    present = answers[0] is not MISSING
    count = 10_000
    many = ProgramSet.compile(["has(a.b)"] * count + ["a.b == 1"])
    a = Asked(*answers)
    got: list[Any] = []
    # The work a filter adds must not deepen the stack.
    size = threading.stack_size(256 * 1024)
    try:
        thread = threading.Thread(target=lambda: got.extend(many.outcomes({"a": a})))
        thread.start()
    finally:
        threading.stack_size(size)
    thread.join()
    assert [bool(each) for each in got] == [present] * (count + 1)
    assert a.asked == ["b"]
    for text in ("has(a.b) && !has(a.b)", "!has(a.b) && has(a.b)"):
        assert Program.compile(text).matches({"a": Asked(*answers)}) is False


def test_a_set_of_many_fields_finds_each() -> None:
    # A set holds 64 paths, and a `has()` two keys down takes only its parent's.
    parents = ("r.a", "r.a.k0", "r.b")
    texts = [f"has({parent}.k{i})" for parent in parents for i in range(200)]
    held = {f"k{i}": i for i in range(0, 200, 2)}
    record = {"r": {"a": held | {"k0": {"k3": 1}}, "b": {"k5": 1}}}
    want = [*range(0, 200, 2), 203, 405]
    assert ProgramSet.compile(texts).matching(record) == want
    assert ProgramSet.compile(texts).matching(json.dumps(record)) == want


def test_no_more_of_a_mapping_runs_once_it_has_raised() -> None:
    text = "a.b == 1 || has(a.c) || size(a) == 2"
    for call in (Program.compile(text).eval, ProgramSet.compile([text] * 2).outcomes):
        a = Asked(KeyError, 1)
        with pytest.raises(KeyError, match="b"):
            call({"a": a})
        assert a.asked == ["b"]


def test_whole_record_checks_a_mapping_whole() -> None:
    record = {"a": {"b": 10**400}, "c": 1}
    for text in ("has(a.b)", "c == 1"):
        assert Program.compile(text).matches(record) is True
        program = Program.compile(text, whole_record=True)
        assert program.eval(record).error == "malformed"
        held = ProgramSet.compile([text], whole_record=True)
        assert held.outcomes(record) == [program.eval(record)]
    with pytest.raises(ValueError, match="malformed"):
        ValueProgram.compile("c", whole_record=True).eval(record)


def test_an_int_answers_by_its_own_value() -> None:
    class Short(int):
        def __format__(self, spec: str) -> str:
            return "7"

    class Code(int, enum.Enum):
        LARGE = 2**70

    for given in (2**70, Short(2**70), Code.LARGE):
        assert Program.compile("a == 7").matches({"a": given}) is False
        assert Program.compile("a > 7").matches({"a": given}) is True


def test_a_set_with_fallback_reads_a_mapping_whole_only_for_cel() -> None:
    record = {"a": 1, "b": {2: "x"}}
    assert ProgramSet.compile(["a == 1"], fallback=True).matching(record) == [0]
    texts = ["a == 1", "[1].exists(t, t == a)"]
    with pytest.raises(TypeError, match="keys are str"):
        ProgramSet.compile(texts, fallback=True).matching(record)


def test_a_dict_that_changes_size_as_it_is_read_raises_as_python_does() -> None:
    a = dict.fromkeys(map(str, range(200)), 1)
    fixed = set(a)
    done = threading.Event()

    def change() -> None:
        while not done.is_set():
            a["new"] = 1
            a.pop("new", None)

    thread = threading.Thread(target=change)
    thread.start()
    whole = ValueProgram.compile("a")
    raised: set[str] = set()
    try:
        for _ in range(5_000):
            try:
                assert whole.eval({"a": a}).keys() - {"new"} == fixed
            except RuntimeError as error:
                raised.add(str(error))
    finally:
        done.set()
        thread.join()
    # A free-threaded Python has a second message for the same change.
    assert raised <= {
        "dictionary changed size during iteration",
        "dictionary keys changed during iteration",
    }
