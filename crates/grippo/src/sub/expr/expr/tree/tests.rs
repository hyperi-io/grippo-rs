// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/tree/tests.rs
// Purpose:   Tests for the CEL syntax tree view against real expressions and the conformance lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `parse` of real CEL: every kind, its spans, its names and paths, what it
//! refuses, and the conformance lines.

use std::collections::BTreeSet;
use std::ops::Range;

use super::{Literal, Node, NodeKind, Operator, parse};
use crate::sub::core::ErrorClass;
use crate::sub::expr::expr::{Fallback, Options, check};
use crate::sub::expr::shared_tests::corpus::for_each_record;

/// The options scalo-rs compiles filters with.
fn scalo() -> Options {
    Options::default()
        .with_allow_regex(true)
        .with_missing_parent_false(true)
        .with_fallback(Fallback::Cel)
}

fn value(literal: &Literal) -> String {
    match literal {
        Literal::Null => "null".to_owned(),
        Literal::Bool(b) => b.to_string(),
        Literal::Int(n) => n.to_string(),
        Literal::Uint(n) => format!("{n}u"),
        Literal::Double(d) => format!("{d:?}"),
        Literal::String(s) => format!("{s:?}"),
        Literal::Bytes(b) => format!("{b:?}"),
    }
}

/// `node` as one line: its kind and data, the text of its span in backticks,
/// then its children in parentheses.
fn render(text: &str, node: &Node) -> String {
    let head = match &node.kind {
        NodeKind::Ident { name, .. } => format!("ident {name}"),
        NodeKind::Select { field } => format!("select {field}"),
        NodeKind::Index => "index".to_owned(),
        NodeKind::Call { function, method } => {
            format!("call {function}{}", if *method { " method" } else { "" })
        }
        NodeKind::Literal(l) => format!("literal {} {}", l.type_name(), value(l)),
        NodeKind::List => "list".to_owned(),
        NodeKind::Map => "map".to_owned(),
        NodeKind::Struct { type_name } => format!("struct {type_name}"),
        NodeKind::Unary(op) => format!("unary {}", op.as_str()),
        NodeKind::Binary(op) => format!("binary {}", op.as_str()),
        NodeKind::Ternary => "ternary".to_owned(),
        NodeKind::Comprehension { var, var2 } => var2.as_ref().map_or_else(
            || format!("comprehension {var}"),
            |second| format!("comprehension {var} {second}"),
        ),
        NodeKind::Has => "has".to_owned(),
    };
    let slice = &text[node.span.clone()];
    if node.children.is_empty() {
        return format!("{head} `{slice}`");
    }
    let children: Vec<String> = node.children.iter().map(|c| render(text, c)).collect();
    format!("{head} `{slice}` ({})", children.join(", "))
}

fn tree(text: &str) -> Node {
    parse(text, &Options::default()).unwrap_or_else(|e| panic!("{text}: {e:?}"))
}

fn rendered(text: &str) -> String {
    render(text, &tree(text))
}

#[test]
fn every_kind_reads_as_the_text_places_it() {
    let table: &[(&str, &str)] = &[
        ("a", "ident a `a`"),
        ("1", "literal int 1 `1`"),
        ("-1", "literal int -1 `-1`"),
        (
            "a - -1",
            "binary - `a - -1` (ident a `a`, literal int -1 `-1`)",
        ),
        ("a - 1", "binary - `a - 1` (ident a `a`, literal int 1 `1`)"),
        ("-0", "literal int 0 `-0`"),
        ("a - 0", "binary - `a - 0` (ident a `a`, literal int 0 `0`)"),
        (
            "a - -0",
            "binary - `a - -0` (ident a `a`, literal int 0 `-0`)",
        ),
        (
            "(a) - 0",
            "binary - `(a) - 0` (ident a `a`, literal int 0 `0`)",
        ),
        ("2u", "literal uint 2u `2u`"),
        ("1.5", "literal double 1.5 `1.5`"),
        ("-1.5", "literal double -1.5 `-1.5`"),
        (r#""x""#, r#"literal string "x" `"x"`"#),
        (r#"b"ab""#, r#"literal bytes [97, 98] `b"ab"`"#),
        ("true", "literal bool true `true`"),
        ("null", "literal null null `null`"),
        ("a.b", "select b `a.b` (ident a `a`)"),
        ("a.b.c", "select c `a.b.c` (select b `a.b` (ident a `a`))"),
        ("a.`b-c`", "select b-c `a.`b-c`` (ident a `a`)"),
        ("a[0]", "index `a[0]` (ident a `a`, literal int 0 `0`)"),
        (
            r#"a["k"][1]"#,
            r#"index `a["k"][1]` (index `a["k"]` (ident a `a`, literal string "k" `"k"`), literal int 1 `1`)"#,
        ),
        (
            "a.f(1, b)",
            "call f method `a.f(1, b)` (ident a `a`, literal int 1 `1`, ident b `b`)",
        ),
        ("size(a)", "call size `size(a)` (ident a `a`)"),
        ("size()", "call size `size()`"),
        (".size(a)", "call .size `.size(a)` (ident a `a`)"),
        ("[]", "list `[]`"),
        (
            "[1, 2]",
            "list `[1, 2]` (literal int 1 `1`, literal int 2 `2`)",
        ),
        ("{}", "map `{}`"),
        (
            r#"{"k": 1, "j": a}"#,
            r#"map `{"k": 1, "j": a}` (literal string "k" `"k"`, literal int 1 `1`, literal string "j" `"j"`, ident a `a`)"#,
        ),
        ("!a", "unary ! `!a` (ident a `a`)"),
        ("-a", "unary - `-a` (ident a `a`)"),
        ("!!a", "ident a `a`"),
        ("!!!a", "unary ! `!!!a` (ident a `a`)"),
        ("!(a)", "unary ! `!(a)` (ident a `a`)"),
        (
            "a == 1 && b",
            "binary && `a == 1 && b` (binary == `a == 1` (ident a `a`, literal int 1 `1`), ident b `b`)",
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
            "binary * `(a + b) * c` (binary + `a + b` (ident a `a`, ident b `b`), ident c `c`)",
        ),
        (
            "a * (b + c)",
            "binary * `a * (b + c)` (ident a `a`, binary + `b + c` (ident b `b`, ident c `c`))",
        ),
        ("((a)).b", "select b `((a)).b` (ident a `a`)"),
        ("(!!a).b", "select b `(!!a).b` (ident a `a`)"),
        ("(--a).b", "select b `(--a).b` (ident a `a`)"),
        ("!!(--(a)).b", "select b `(--(a)).b` (ident a `a`)"),
        ("!!a.b", "select b `a.b` (ident a `a`)"),
        ("(!!a).f()", "call f method `(!!a).f()` (ident a `a`)"),
        (
            "!!a == b",
            "binary == `!!a == b` (ident a `a`, ident b `b`)",
        ),
        ("c - --a", "binary - `c - --a` (ident c `c`, ident a `a`)"),
        (
            "c - --a * b",
            "binary - `c - --a * b` (ident c `c`, binary * `--a * b` (ident a `a`, ident b `b`))",
        ),
        (
            "`x`in[1]",
            "binary in ``x`in[1]` (ident x ``x``, list `[1]` (literal int 1 `1`))",
        ),
        (
            "f((a), (b))",
            "call f `f((a), (b))` (ident a `a`, ident b `b`)",
        ),
        (
            "x in (y)",
            "binary in `x in (y)` (ident x `x`, ident y `y`)",
        ),
        ("has(a.b)", "has `has(a.b)` (select b `a.b` (ident a `a`))"),
        (
            "has(a.b.c)",
            "has `has(a.b.c)` (select c `a.b.c` (select b `a.b` (ident a `a`)))",
        ),
        (".a.b", "select b `.a.b` (ident .a `.a`)"),
    ];
    for (text, want) in table {
        assert_eq!(rendered(text), *want, "{text}");
    }
}

#[test]
fn a_loop_macro_is_one_comprehension_over_cels_own_pieces() {
    let all = "xs.all(x, x > 0)";
    let want = format!(
        "comprehension x `{all}` (ident xs `xs`, literal bool true `{all}`, \
         call @not_strictly_false `{all}` (ident @result `{all}`), \
         binary && `{all}` (ident @result `{all}`, binary > `x > 0` (ident x `x`, literal int 0 `0`)), \
         ident @result `{all}`)"
    );
    assert_eq!(rendered(all), want);

    let table: &[(&str, &str)] = &[
        ("xs.exists(x, x)", "comprehension x"),
        ("xs.exists_one(x, x)", "comprehension x"),
        ("xs.map(x, x + 1)", "comprehension x"),
        ("xs.map(x, x > 1, x + 1)", "comprehension x"),
        ("xs.filter(x, x > 1)", "comprehension x"),
        ("m.all(k, v, v > k)", "comprehension k v"),
        ("!xs.all(x, x)", "unary !"),
    ];
    for (text, head) in table {
        let got = rendered(text);
        assert!(got.starts_with(head), "{text}: {got}");
    }
    let text = "xs.all(x, ys.exists(y, x == y))";
    let spans: Vec<&str> = tree(text)
        .walk()
        .filter(|n| matches!(n.kind, NodeKind::Comprehension { .. }))
        .map(|n| &text[n.span.clone()])
        .collect();
    assert_eq!(spans, [text, "ys.exists(y, x == y)"]);
}

#[test]
fn a_two_variable_loop_names_both_variables() {
    let node = tree("m.all(k, v, v > k)");
    assert_eq!(
        node.kind,
        NodeKind::Comprehension {
            var: "k".to_owned(),
            var2: Some("v".to_owned()),
        }
    );
    assert_eq!(node.kind.name(), Some("k"));
}

#[test]
fn a_struct_literal_is_a_map_with_its_field_names_as_strings() {
    let text = "pkg.Msg{name: a, other: 1}";
    assert_eq!(
        rendered(text),
        "struct pkg.Msg `pkg.Msg{name: a, other: 1}` (literal string \"name\" `name`, \
         ident a `a`, literal string \"other\" `other`, literal int 1 `1`)"
    );
}

#[test]
fn a_namespaced_call_is_a_method_on_the_namespace() {
    assert_eq!(
        rendered("optional.of(1)"),
        "call of method `optional.of(1)` (ident optional `optional`, literal int 1 `1`)"
    );
}

#[test]
fn paths_are_the_ident_and_select_chains() {
    let table: &[(&str, Option<(&[&str], &str)>)] = &[
        ("a", Some((&["a"], "a"))),
        ("a.b.c", Some((&["a", "b", "c"], "a.b.c"))),
        ("a.`b.c`", Some((&["a", "b.c"], r#"a["b.c"]"#))),
        ("a.`b c`", Some((&["a", "b c"], "a.b c"))),
        ("a.`b/c-d`", Some((&["a", "b/c-d"], "a.b/c-d"))),
        (".a.b", Some((&["a", "b"], "a.b"))),
        ("`a b`.c", Some((&["a b", "c"], "a b.c"))),
        ("`a.b`.c", Some((&["a.b", "c"], r#"["a.b"].c"#))),
        ("`.a`.b", Some((&[".a", "b"], r#"[".a"].b"#))),
        ("a[0]", None),
        ("a[\"b\"]", None),
        ("f(a).b", None),
        ("a.f()", None),
        ("a + b", None),
        ("has(a.b)", None),
        ("[a]", None),
    ];
    for (text, want) in table {
        let node = tree(text);
        let want_keys = want.map(|(keys, _)| keys.to_vec());
        assert_eq!(node.path_segments(), want_keys, "{text}");
        assert_eq!(node.path(), want.map(|(_, path)| path.to_owned()), "{text}");
    }
    let has = tree("has(a.b)");
    assert_eq!(has.children[0].path_segments(), Some(vec!["a", "b"]));
}

#[test]
fn a_loop_variable_still_reads_as_a_path_and_the_accumulator_does_not() {
    let node = tree("xs.all(x, x.y > 0)");
    let paths: Vec<Vec<&str>> = node.walk().filter_map(Node::path_segments).collect();
    assert_eq!(paths, [vec!["xs"], vec!["x", "y"], vec!["x"]]);
}

#[test]
fn spans_are_byte_offsets_after_a_multibyte_character() {
    let text = r#""é" == a.b && "ü€" != `c d`"#;
    assert_eq!(
        rendered(text),
        r#"binary && `"é" == a.b && "ü€" != `c d`` (binary == `"é" == a.b` (literal string "é" `"é"`, select b `a.b` (ident a `a`)), binary != `"ü€" != `c d`` (literal string "ü€" `"ü€"`, ident c d ``c d``))"#
    );
}

#[test]
fn root_presence_reads_a_bare_has_as_has_over_the_ident() {
    let options = Options::default().with_root_presence(true);
    let table = [
        ("has(a)", "has `has(a)` (ident a `a`)"),
        ("has( `a b` )", "has `has( `a b` )` (ident a b ``a b``)"),
        (
            "has(a) && has(b.c)",
            "binary && `has(a) && has(b.c)` (has `has(a)` (ident a `a`), has `has(b.c)` (select c `b.c` (ident b `b`)))",
        ),
    ];
    for (text, want) in table {
        let node = parse(text, &options).expect("parses");
        assert_eq!(render(text, &node), want, "{text}");
    }
    assert!(parse("has(a)", &Options::default()).is_err());
}

#[test]
fn a_quoted_root_is_restored_wherever_it_stands() {
    let node = tree("`a b` == 1 || f(`c d`)");
    let names: Vec<&str> = node
        .walk()
        .filter_map(|n| match &n.kind {
            NodeKind::Ident { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(names, ["a b", "c d"]);
}

#[test]
fn a_node_reports_its_kind_operator_and_name() {
    let table: &[(&str, &str, Option<Operator>, Option<&str>)] = &[
        ("a", "ident", None, Some("a")),
        ("a.b", "select", None, Some("b")),
        ("a[0]", "index", None, None),
        ("f(a)", "call", None, Some("f")),
        ("1", "literal", None, None),
        ("[1]", "list", None, None),
        ("{1: 2}", "map", None, None),
        ("!a", "unary", Some(Operator::Not), None),
        ("-a", "unary", Some(Operator::Neg), None),
        ("a - b", "binary", Some(Operator::Sub), None),
        ("a ? b : c", "ternary", Some(Operator::Conditional), None),
        ("xs.all(x, x)", "comprehension", None, Some("x")),
        ("has(a.b)", "has", None, None),
        ("T{a: 1}", "struct", None, Some("T")),
    ];
    for (text, kind, operator, name) in table {
        let node = tree(text);
        assert_eq!(node.kind.as_str(), *kind, "{text}");
        assert_eq!(node.kind.operator(), *operator, "{text}");
        assert_eq!(node.kind.name(), *name, "{text}");
    }
}

#[test]
fn every_operator_has_the_text_cel_writes() {
    let table = [
        ("a || b", Operator::Or, "||"),
        ("a && b", Operator::And, "&&"),
        ("a == b", Operator::Eq, "=="),
        ("a != b", Operator::Ne, "!="),
        ("a < b", Operator::Lt, "<"),
        ("a <= b", Operator::Le, "<="),
        ("a > b", Operator::Gt, ">"),
        ("a >= b", Operator::Ge, ">="),
        ("a + b", Operator::Add, "+"),
        ("a - b", Operator::Sub, "-"),
        ("a * b", Operator::Mul, "*"),
        ("a / b", Operator::Div, "/"),
        ("a % b", Operator::Rem, "%"),
        ("a in b", Operator::In, "in"),
    ];
    for (text, op, written) in table {
        assert_eq!(tree(text).kind, NodeKind::Binary(op), "{text}");
        assert_eq!(op.as_str(), written);
        assert!(text.contains(&format!(" {written} ")), "{text}");
    }
    assert_eq!(Operator::Not.as_str(), "!");
    assert_eq!(Operator::Neg.as_str(), "-");
    assert_eq!(Operator::Conditional.as_str(), "?:");
}

#[test]
fn walk_visits_each_node_before_its_children() {
    let kinds: Vec<&str> = tree("a.b == f(c, 1)")
        .walk()
        .map(|n| n.kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        ["binary", "select", "ident", "call", "ident", "literal"]
    );
}

#[test]
fn text_cel_refuses_is_refused_as_compile_refuses_it() {
    let deep = format!("{}1{}", "(".repeat(200), ")".repeat(200));
    let table: &[(&str, ErrorClass)] = &[
        ("a +", ErrorClass::Malformed),
        ("", ErrorClass::Malformed),
        ("\"open", ErrorClass::Malformed),
        ("a == 0X1F", ErrorClass::Malformed),
        ("matches(a, \"x\")", ErrorClass::Refused),
        ("a.matches(\"x\")", ErrorClass::Refused),
        (&deep, ErrorClass::Limit),
    ];
    for (text, class) in table {
        let refusal = parse(text, &Options::default()).expect_err(text);
        assert_eq!(refusal.class(), *class, "{text}: {refusal:?}");
        assert!(refusal.span().end <= text.len(), "{text}");
    }
    let regex = Options::default().with_allow_regex(true);
    assert!(parse("a.matches(\"x\")", &regex).is_ok());
}

#[test]
fn text_outside_the_lowered_subset_still_has_a_tree() {
    for text in [
        "xs.all(x, x > 0)",
        "a.b.size() > 1",
        "[1, 2].exists(x, x == a)",
    ] {
        for fallback in [Fallback::Refuse, Fallback::Cel] {
            let options = Options::default().with_fallback(fallback);
            assert!(parse(text, &options).is_ok(), "{text}");
        }
    }
}

#[test]
fn a_long_chain_is_read_or_refused_on_a_small_stack() {
    let n = 2_000;
    let texts = [
        format!("a{}", ".b".repeat(n)),
        format!("a{}", ".b".repeat(90)),
        format!("a{}", ".f()".repeat(n)),
        format!("a{}", "[0]".repeat(n)),
        format!("{}a", "!".repeat(n + 1)),
        format!("a{}", " || a".repeat(n)),
        format!("a{}", " + a".repeat(90)),
        format!("{}a{}", "f(".repeat(90), ")".repeat(90)),
    ];
    for text in texts {
        let head = text[..12].to_owned();
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || {
                let _ = parse(&text, &scalo());
            })
            .expect("spawns")
            .join()
            .unwrap_or_else(|_| panic!("{head}: parse panicked"));
    }
}

/// How many nodes of `node` are a `has`, and how many entries its maps hold.
fn has_and_entries(node: &Node) -> (usize, usize) {
    node.walk().fold((0, 0), |(has, entries), n| match n.kind {
        NodeKind::Has => (has + 1, entries),
        NodeKind::Map => (has, entries + n.children.len() / 2),
        _ => (has, entries),
    })
}

fn within(inner: &Range<usize>, outer: &Range<usize>) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

/// Every span of `node` is on character edges, holds its children, and reads
/// as its kind does.
fn check_spans(text: &str, node: &Node, parent: Option<&Range<usize>>) {
    let span = &node.span;
    assert!(
        span.start <= span.end
            && span.end <= text.len()
            && text.is_char_boundary(span.start)
            && text.is_char_boundary(span.end),
        "{text}: {span:?} of {:?}",
        node.kind
    );
    for child in &node.children {
        assert!(
            within(&child.span, span),
            "{text}: {:?} {:?} is outside {:?} {span:?}",
            child.kind,
            child.span,
            node.kind
        );
        check_spans(text, child, Some(span));
    }
    let slice = &text[span.clone()];
    // A node cel made for a macro's expansion spans the whole call.
    if parent == Some(span) {
        return;
    }
    match &node.kind {
        NodeKind::Ident { name, .. } if !name.starts_with('@') && !slice.starts_with('`') => {
            assert_eq!(slice, name, "{text}");
        }
        NodeKind::List | NodeKind::Index | NodeKind::Map => {
            assert!(slice.ends_with([']', '}']), "{text}: {slice}");
        }
        NodeKind::Call { .. } | NodeKind::Has | NodeKind::Comprehension { .. } => {
            assert!(slice.ends_with(')'), "{text}: {slice}");
        }
        _ => {}
    }
}

#[test]
fn the_conformance_lines_read_as_check_reads_them() {
    let sets = [
        scalo(),
        scalo().with_root_presence(true),
        Options::default(),
    ];
    let mut kinds: BTreeSet<&'static str> = BTreeSet::new();
    let (mut lines, mut read) = (0_usize, 0_usize);
    for_each_record("cel", |r| {
        let Ok(text) = std::str::from_utf8(r.bytes) else {
            return;
        };
        lines += 1;
        for options in &sets {
            let with_cel = options.clone().with_fallback(Fallback::Cel);
            let checked = check(text, &with_cel);
            let got = parse(text, options);
            assert_eq!(got.is_ok(), checked.is_ok(), "{}: {text}", r.at());
            let (Ok(node), Ok(stats)) = (got, checked) else {
                continue;
            };
            read += 1;
            check_spans(text, &node, None);
            kinds.extend(node.walk().map(|n| n.kind.as_str()));
            let (has, entries) = has_and_entries(&node);
            assert_eq!(
                stats.nodes,
                node.walk().count() - has + entries,
                "{}: {text}",
                r.at()
            );
        }
    });
    assert!(lines > 2_000 && read > 5_000, "{lines} lines, {read} read");
    for kind in [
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
        "ternary",
        "unary",
    ] {
        assert!(kinds.contains(kind), "no {kind} in {kinds:?}");
    }
}
