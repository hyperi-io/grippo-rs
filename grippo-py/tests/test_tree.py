#  Project:   grippo
#  File:      grippo-py/tests/test_tree.py
#  Purpose:   grippo.expr.parse and check against real CEL, the conformance lines included
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The syntax tree of a CEL text, and what `check` finds in one.

Real data: the committed CEL conformance lines of the corpus manifest
give every node kind, and each is read twice, by `parse` and by `check`, which
must agree on which texts cel takes and how many nodes the tree has.

The hand-written rows add each kind's fields, the spans after multibyte text,
the backtick roots, the paths and what each refuses.
"""

import pickle
import threading
from collections.abc import Iterator

import pytest
from _corpus import committed_files
from grippo import PathSet, Program, Refusal, expr
from grippo.expr import Diag, Node, Stats, check, parse

KINDS = {
    "binary",
    "call",
    "comprehension",
    "has",
    "ident",
    "index",
    "list",
    "literal",
    "map",
    "select",
    "struct",
    "ternary",
    "unary",
}


def render(text: str, node: Node) -> str:
    """Return `node` as a line: its kind and data, its span's text, its children."""
    match node.kind:
        case "literal":
            head = f"literal {node.literal_type} {node.value!r}"
        case "call":
            head = f"call {node.name}{' method' if node.method else ''}"
        case "unary" | "binary":
            head = f"{node.kind} {node.op}"
        case "ident" | "select" | "struct" | "comprehension":
            head = f"{node.kind} {node.name}"
        case _:
            head = node.kind
    start, end = node.span
    line = f"{head} `{text[start:end]}`"
    if not node.children:
        return line
    return f"{line} ({', '.join(render(text, child) for child in node.children)})"


@pytest.mark.parametrize(
    ("text", "tree"),
    [
        ("a", "ident a `a`"),
        ("1", "literal int 1 `1`"),
        ("-1", "literal int -1 `-1`"),
        ("a - -1", "binary - `a - -1` (ident a `a`, literal int -1 `-1`)"),
        ("-0", "literal int 0 `-0`"),
        ("a - 0", "binary - `a - 0` (ident a `a`, literal int 0 `0`)"),
        ("a - -0", "binary - `a - -0` (ident a `a`, literal int 0 `-0`)"),
        ("2u", "literal uint 2 `2u`"),
        ("1.5", "literal double 1.5 `1.5`"),
        ("-1.5", "literal double -1.5 `-1.5`"),
        ('"x"', "literal string 'x' `\"x\"`"),
        ('b"ab"', "literal bytes b'ab' `b\"ab\"`"),
        ("true", "literal bool True `true`"),
        ("null", "literal null None `null`"),
        ("a.b", "select b `a.b` (ident a `a`)"),
        ("a.`b-c`", "select b-c `a.`b-c`` (ident a `a`)"),
        ("a[0]", "index `a[0]` (ident a `a`, literal int 0 `0`)"),
        (
            "a.f(1, b)",
            "call f method `a.f(1, b)` (ident a `a`, literal int 1 `1`, ident b `b`)",
        ),
        ("size(a)", "call size `size(a)` (ident a `a`)"),
        (".size(a)", "call .size `.size(a)` (ident a `a`)"),
        ("[]", "list `[]`"),
        ("[1, 2]", "list `[1, 2]` (literal int 1 `1`, literal int 2 `2`)"),
        (
            '{"k": 1, "j": a}',
            (
                'map `{"k": 1, "j": a}` (literal string \'k\' `"k"`, literal int 1 `1`, '
                "literal string 'j' `\"j\"`, ident a `a`)"
            ),
        ),
        (
            "pkg.Msg{name: a, other: 1}",
            (
                "struct pkg.Msg `pkg.Msg{name: a, other: 1}` (literal string 'name' "
                "`name`, ident a `a`, literal string 'other' `other`, literal int 1 `1`)"
            ),
        ),
        ("!a", "unary ! `!a` (ident a `a`)"),
        ("-a", "unary - `-a` (ident a `a`)"),
        ("!!a", "ident a `a`"),
        ("!(a)", "unary ! `!(a)` (ident a `a`)"),
        (
            "a == 1 && b",
            (
                "binary && `a == 1 && b` (binary == `a == 1` (ident a `a`, "
                "literal int 1 `1`), ident b `b`)"
            ),
        ),
        (
            "a ? b : c",
            "ternary `a ? b : c` (ident a `a`, ident b `b`, ident c `c`)",
        ),
        (
            "a in [1]",
            "binary in `a in [1]` (ident a `a`, list `[1]` (literal int 1 `1`))",
        ),
        (
            "(a + b) * c",
            (
                "binary * `(a + b) * c` (binary + `a + b` (ident a `a`, ident b `b`), "
                "ident c `c`)"
            ),
        ),
        ("has(a.b)", "has `has(a.b)` (select b `a.b` (ident a `a`))"),
    ],
)
def test_every_kind_reads_as_the_text_places_it(text: str, tree: str) -> None:
    assert render(text, parse(text)) == tree


def test_a_loop_macro_is_one_comprehension_over_cels_own_pieces() -> None:
    text = "xs.all(x, x > 0)"
    node = parse(text)
    assert (node.kind, node.name, node.span) == ("comprehension", "x", (0, 16))
    rng, init, cond, step, result = node.children
    assert render(text, rng) == "ident xs `xs`"
    # The pieces cel adds name idents no text can spell, and span the whole call.
    assert {init.span, cond.span, step.span, result.span} == {(0, 16)}
    assert result.name == "@result"
    assert result.path_segments is None
    body = next(n for n in node.walk() if n.op == ">")
    assert render(text, body) == "binary > `x > 0` (ident x `x`, literal int 0 `0`)"


def test_a_namespaced_call_is_a_method_on_the_namespace() -> None:
    text = "optional.of(1)"
    node = parse(text)
    assert (node.kind, node.name, node.method) == ("call", "of", True)
    assert node.children[0].path_segments == ("optional",)


def test_a_node_reports_its_data_by_kind_and_none_elsewhere() -> None:
    literal = parse("1u")
    assert (literal.kind, literal.value, literal.literal_type) == ("literal", 1, "uint")
    assert (literal.op, literal.name, literal.method) == (None, None, False)
    ternary = parse("a ? b : c")
    assert (ternary.op, ternary.name, ternary.value, ternary.literal_type) == (
        "?:",
        None,
        None,
        None,
    )
    assert parse("a").value is None
    assert parse("null").value is None
    assert parse("null").literal_type == "null"
    assert parse("false").value is False
    assert parse("b'\\xff'").value == b"\xff"
    assert parse("'\\u00e9'").value == "é"


@pytest.mark.parametrize(
    ("text", "op"),
    [
        ("!a", "!"),
        ("-a", "-"),
        ("a || b", "||"),
        ("a && b", "&&"),
        ("a == b", "=="),
        ("a != b", "!="),
        ("a < b", "<"),
        ("a <= b", "<="),
        ("a > b", ">"),
        ("a >= b", ">="),
        ("a + b", "+"),
        ("a - b", "-"),
        ("a * b", "*"),
        ("a / b", "/"),
        ("a % b", "%"),
        ("a in b", "in"),
        ("a ? b : c", "?:"),
    ],
)
def test_every_operator_has_the_text_cel_writes(text: str, op: str) -> None:
    node = parse(text)
    assert node.op == op
    assert text[node.span[0] : node.span[1]] == text


@pytest.mark.parametrize(
    ("text", "segments", "path"),
    [
        ("a", ("a",), "a"),
        ("a.b.c", ("a", "b", "c"), "a.b.c"),
        (".a.b", ("a", "b"), "a.b"),
        ("a.`b.c`", ("a", "b.c"), 'a["b.c"]'),
        ("`a b`.c", ("a b", "c"), "a b.c"),
        ("`.a`.b", (".a", "b"), '[".a"].b'),
        ("a[0]", None, None),
        ('a["b"]', None, None),
        ("f(a)", None, None),
        ("f(a).b", None, None),
        ("a + b", None, None),
        ("1", None, None),
    ],
)
def test_paths_are_the_ident_and_select_chains(
    text: str, segments: tuple[str, ...] | None, path: str | None
) -> None:
    node = parse(text)
    assert (node.path_segments, node.path) == (segments, path)
    if path is not None:
        assert PathSet([path]).steps(0) == segments


def test_a_backtick_root_is_restored_wherever_it_stands() -> None:
    text = "`a b`.c == 1 && has(`d e`.f) && size(`g h`) > 0"
    names = {n.name for n in parse(text).walk() if n.kind == "ident"}
    assert names == {"a b", "d e", "g h"}
    for node in parse(text).walk():
        if node.kind == "ident":
            start, end = node.span
            assert text[start:end] == f"`{node.name}`"


def test_a_loop_variable_reads_as_a_path_and_the_accumulator_does_not() -> None:
    node = parse("xs.exists(x, x.k == 1)")
    paths = {n.path for n in node.walk()}
    assert {"x", "x.k", "xs"} <= paths
    assert not any(n.name == "@result" and n.path for n in node.walk())


def test_a_span_is_a_str_index_after_multibyte_text() -> None:
    text = '"é" == a.b && "ü€\U0001f600" != `c d`'
    assert len(text.encode()) > len(text)
    seen = {}
    for node in parse(text).walk():
        start, end = node.span
        if node.kind in {"ident", "select", "literal"}:
            seen[text[start:end]] = node.kind
    assert seen == {
        '"é"': "literal",
        "a": "ident",
        "a.b": "select",
        '"ü€\U0001f600"': "literal",
        "`c d`": "ident",
    }


def test_walk_visits_each_node_before_its_children() -> None:
    node = parse("a ? f(b, c) : [d]")
    order = [n.kind for n in node.walk()]
    assert order == [
        "ternary",
        "ident",
        "call",
        "ident",
        "ident",
        "list",
        "ident",
    ]
    assert next(iter(node.walk())) is node
    assert isinstance(node.walk(), Iterator)


def test_a_node_is_frozen_and_prints_its_place() -> None:
    node = parse("a.b == 1")
    with pytest.raises(AttributeError):
        node.kind = "x"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        node.extra = 1  # type: ignore[attr-defined]
    assert repr(node) == "Node(kind='binary', op='==', span=(0, 8))"
    assert isinstance(node.children, tuple)
    assert node.children[0] is node.children[0]


def test_options_decide_what_is_refused_as_compile_decides_it() -> None:
    with pytest.raises(Refusal, match="matches") as refused:
        parse('a.matches("x")')
    assert refused.value.error_class == "refused"
    assert parse('a.matches("x")', allow_regex=True).name == "matches"
    assert parse("a.b == 1", dotted_root_keys=True).op == "=="


@pytest.mark.parametrize("text", ["a +", "", "(", "`a", "a b", "1 = 2", "é +"])
def test_text_cel_cant_parse_is_refused_as_malformed(text: str) -> None:
    with pytest.raises(Refusal) as refused:
        parse(text)
    assert refused.value.error_class == "malformed"
    start, end = refused.value.span
    assert 0 <= start <= end <= len(text)


def test_text_outside_the_lowered_subset_still_has_a_tree() -> None:
    with pytest.raises(Refusal):
        Program.compile("a < b")
    assert parse("a < b").op == "<"


def test_a_deep_text_is_read_or_refused_on_a_small_stack() -> None:
    outcome: list[str] = []

    def read() -> None:
        try:
            parse("+".join(["1"] * 20_000))
            outcome.append("read")
        except Refusal as refusal:
            outcome.append(refusal.error_class)

    previous = threading.stack_size(2 * 1024 * 1024)
    try:
        worker = threading.Thread(target=read)
        worker.start()
        worker.join()
    finally:
        threading.stack_size(previous)
    assert len(outcome) == 1


@pytest.mark.parametrize("terms", [500, 1_000, 1_500])
def test_a_tree_near_the_depth_limit_is_read_or_refused_on_a_small_stack(
    terms: int,
) -> None:
    outcome: list[object] = []

    def read() -> None:
        try:
            tree = parse("+".join(["1"] * terms))
        except Refusal as refusal:
            outcome.append(refusal.error_class)
        else:
            outcome.append(count(tree))

    previous = threading.stack_size(2 * 1024 * 1024)
    try:
        worker = threading.Thread(target=read)
        worker.start()
        worker.join()
    finally:
        threading.stack_size(previous)
    (result,) = outcome
    assert result in {2 * terms - 1, "limit"}, result


@pytest.mark.parametrize(
    ("text", "nodes", "depth", "lowered"),
    [
        ("has(a.b)", 2, 0, True),
        ("a == 1", 3, 0, True),
        ('{"k": 1}', 4, 0, False),
        ("xs.all(x, x > 0)", None, 1, False),
        ("xs.all(x, x.all(y, y > 0))", None, 2, False),
    ],
)
def test_check_weighs_the_tree_cel_takes(
    text: str, nodes: int | None, depth: int, lowered: bool
) -> None:
    stats = check(text, fallback=True)
    assert isinstance(stats, Stats)
    assert stats.max_comprehension_depth == depth
    tree = parse(text)
    has = sum(1 for n in tree.walk() if n.kind == "has")
    assert stats.nodes == count(tree) - has + entries(tree)
    if nodes is not None:
        assert stats.nodes == nodes
    if lowered:
        assert check(text) == check(text, whole_record=True) == stats
    else:
        with pytest.raises(Refusal):
            check(text)


def test_check_lists_every_error_cel_made_in_str_indices() -> None:
    with pytest.raises(Refusal) as refused:
        check("a ==\n  )")
    diag = refused.value.diags[0]
    assert isinstance(diag, Diag)
    assert (diag.line, diag.col) == (2, 3)
    assert diag.span is not None
    assert "a ==\n  )"[diag.span[0] : diag.span[1]] == ")"
    assert refused.value.error_class == "malformed"

    text = '"é" == )'
    with pytest.raises(Refusal) as multibyte:
        check(text)
    diag = multibyte.value.diags[0]
    assert (diag.line, diag.col, diag.span) == (1, 8, (7, 8))
    assert text[7:8] == ")"
    assert len(text.encode()) > len(text)


def test_check_says_why_compile_refuses_a_text_that_parses() -> None:
    with pytest.raises(Refusal) as refused:
        check("a < b")
    (diag,) = refused.value.diags
    assert diag.msg == refused.value.why
    assert refused.value.error_class == "refused"
    assert check("a < b", fallback=True).nodes == 3
    with pytest.raises(Refusal, match="matches"):
        check('a.matches("x")')
    assert check('a.matches("x")', allow_regex=True).nodes == 3


def test_check_refuses_a_text_past_100000_characters_with_one_diag() -> None:
    with pytest.raises(Refusal) as refused:
        check("a" * 100_001)
    assert refused.value.error_class == "limit"
    assert len(refused.value.diags) == 1


def test_a_refusal_keeps_its_diags_through_pickle() -> None:
    with pytest.raises(Refusal) as refused:
        check('"é" == )')
    copy = pickle.loads(pickle.dumps(refused.value))
    assert copy.diags == refused.value.diags
    assert type(copy.diags[0]) is Diag
    assert str(copy) == str(refused.value)


def test_a_refusal_from_compile_has_no_diags() -> None:
    with pytest.raises(Refusal) as refused:
        Program.compile("a < b")
    assert refused.value.diags == []


def test_the_module_lists_what_it_exports() -> None:
    assert sorted(expr.__all__) == ["Diag", "Node", "Stats", "check", "parse"]
    assert expr.Node.__module__ == "grippo.expr"
    assert expr.Stats.__module__ == "grippo.expr"
    assert (Diag._fields, Stats._fields) == (
        ("span", "line", "col", "msg"),
        ("nodes", "max_comprehension_depth"),
    )


def check_spans(text: str, node: Node, parent: tuple[int, int] | None = None) -> None:
    """Assert every span of `node` is in `text`, holds its children and reads as its kind."""
    start, end = node.span
    assert 0 <= start <= end <= len(text), (text, node)
    for child in node.children:
        assert start <= child.span[0], (text, child.kind, child.span, node.span)
        assert child.span[1] <= end, (text, child.kind, child.span, node.span)
        check_spans(text, child, node.span)
    piece = text[start:end]
    # A node cel made for a macro's expansion spans the whole call.
    if node.span == parent:
        return
    if node.kind == "ident" and not node.name.startswith("@"):
        assert piece == node.name or piece.startswith("`"), (text, piece, node.name)
    elif node.kind in {"list", "index", "map"}:
        assert piece.endswith(("]", "}")), (text, piece)
    elif node.kind in {"call", "has", "comprehension"}:
        assert piece.endswith(")"), (text, piece)


def count(node: Node) -> int:
    """Return how many nodes `node` holds, itself included."""
    return sum(1 for _ in node.walk())


def entries(node: Node) -> int:
    """Return how many entries the maps in `node` hold."""
    return sum(len(n.children) // 2 for n in node.walk() if n.kind == "map")


@pytest.mark.parametrize("allow_regex", [True, False])
def test_the_conformance_lines_read_as_check_reads_them(allow_regex: bool) -> None:
    kinds: set[str] = set()
    lines = read = non_ascii = 0
    for corpus_file in committed_files(["cel"]):
        for text in corpus_file.texts():
            lines += 1
            non_ascii += not text.isascii()
            parsed = checked = None
            try:
                parsed = parse(text, allow_regex=allow_regex)
            except Refusal:
                pass
            try:
                checked = check(text, allow_regex=allow_regex, fallback=True)
            except Refusal:
                pass
            assert (parsed is None) == (checked is None), (corpus_file.key, text)
            if parsed is None or checked is None:
                continue
            read += 1
            check_spans(text, parsed)
            kinds |= {n.kind for n in parsed.walk()}
            has = sum(1 for n in parsed.walk() if n.kind == "has")
            assert checked.nodes == count(parsed) - has + entries(parsed), text
    assert lines > 2_000, lines
    assert read > 1_000, read
    assert non_ascii > 0
    assert KINDS - {"struct"} <= kinds, KINDS - kinds
