// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/check/tests.rs
// Purpose:   Tests for check against the CEL conformance lines and cel's own count
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `check` against the CEL conformance lines, cel 0.16.1's own count, and the
//! pinned answers for the texts scalo-rs reports.

use std::ops::Range;

use cel_oracle::common::ast::{EntryExpr, Expr, IdedEntryExpr};

use super::{Stats, check, diag, stats};
use crate::sub::expr::expr::fallback::{self, Route, Unread};
use crate::sub::expr::expr::parse::TOO_CHAINED;
use crate::sub::expr::expr::{Fallback, Options, Program};
use crate::sub::expr::shared_tests::corpus::for_each_record;

/// The options scalo-rs compiles filters with, and `Fallback::Cel` as it falls
/// back to cel on a refusal.
fn scalo() -> Options {
    Options::default()
        .with_allow_regex(true)
        .with_missing_parent_false(true)
        .with_fallback(Fallback::Cel)
}

/// Every set of options a row is held to.
fn option_sets() -> [(&'static str, Options); 3] {
    [
        ("default", Options::default()),
        ("scalo", scalo()),
        ("scalo with root_presence", scalo().with_root_presence(true)),
    ]
}

/// The macros the fallback's environment expands that cel 0.16.1's parser
/// leaves as plain calls where they take more arguments than cel's own do.
const EXTENSION_MACROS: &[&str] = &[
    "all",
    "exists",
    "exists_one",
    "existsOne",
    "optMap",
    "optFlatMap",
    "transformList",
    "transformMap",
    "transformMapEntry",
];

/// scalo-rs's budget walk (`filter/budget.rs`) over cel 0.16.1's tree, written
/// out here as that code has it, so the count `check` gives is held to cel's own
/// tree and not to a second reading of it.
#[derive(Default)]
struct Oracle {
    nodes: usize,
    deepest: u8,
    /// The tree holds one of [`EXTENSION_MACROS`] as a call, which grippo
    /// expands and cel 0.16.1 doesn't, so the counts differ.
    unexpanded: bool,
}

impl Oracle {
    fn walk(&mut self, expr: &Expr, depth: u8) {
        self.nodes += 1;
        match expr {
            Expr::Call(c) => {
                self.unexpanded |=
                    c.target.is_some() && EXTENSION_MACROS.contains(&c.func_name.as_str());
                if let Some(target) = &c.target {
                    self.walk(&target.expr, depth);
                }
                for arg in &c.args {
                    self.walk(&arg.expr, depth);
                }
            }
            Expr::Comprehension(c) => {
                let inside = depth.saturating_add(1);
                self.deepest = self.deepest.max(inside);
                for part in [
                    &c.iter_range,
                    &c.accu_init,
                    &c.loop_cond,
                    &c.loop_step,
                    &c.result,
                ] {
                    self.walk(&part.expr, inside);
                }
            }
            Expr::List(list) => {
                for element in &list.elements {
                    self.walk(&element.expr, depth);
                }
            }
            Expr::Map(map) => self.entries(&map.entries, depth),
            Expr::Struct(s) => self.entries(&s.entries, depth),
            Expr::Select(select) => self.walk(&select.operand.expr, depth),
            Expr::Ident(_) | Expr::Literal(_) | Expr::Unspecified => {}
        }
    }

    fn entries(&mut self, list: &[IdedEntryExpr], depth: u8) {
        for entry in list {
            self.nodes += 1;
            match &entry.expr {
                EntryExpr::StructField(field) => self.walk(&field.value.expr, depth),
                EntryExpr::MapEntry(pair) => {
                    self.walk(&pair.key.expr, depth);
                    self.walk(&pair.value.expr, depth);
                }
            }
        }
    }
}

/// cel 0.16.1's count of `text`, and whether it left an extension macro as a
/// call. `None` where cel 0.16.1's parser refuses the text.
fn oracle_stats(text: &str) -> Option<(Stats, bool)> {
    let program = cel_oracle::Program::compile(text).ok()?;
    let mut oracle = Oracle::default();
    oracle.walk(&program.expression().expr, 0);
    let stats = Stats {
        nodes: oracle.nodes,
        max_comprehension_depth: oracle.deepest,
    };
    Some((stats, oracle.unexpanded))
}

/// Where one `Diag` is and what it says: `msg` is the start of cel's message.
struct Spot {
    span: Option<Range<usize>>,
    line: u32,
    col: u32,
    msg: &'static str,
}

fn at(span: Range<usize>, line: u32, col: u32, msg: &'static str) -> Spot {
    Spot {
        span: Some(span),
        line,
        col,
        msg,
    }
}

/// What `check` gives for a row.
enum Want {
    /// `nodes` and `max_comprehension_depth`.
    Stats(usize, u8),
    /// Each `Diag`, in order.
    Diags(Vec<Spot>),
}

struct Row {
    name: &'static str,
    text: String,
    options: Options,
    want: Want,
}

fn row(name: &'static str, text: &str, options: Options, want: Want) -> Row {
    Row {
        name,
        text: text.to_owned(),
        options,
        want,
    }
}

const EOF: &str = "Syntax error: mismatched input '<EOF>' expecting";

/// The rows scalo-rs's contract names, and the failures beside them.
fn rows() -> Vec<Row> {
    let mut all = stats_rows();
    all.extend(error_rows());
    all
}

/// Text that compiles, and the count of cel's tree of it.
fn stats_rows() -> Vec<Row> {
    let (scalo, rp) = (scalo, || scalo().with_root_presence(true));
    let nodes = Want::Stats;
    vec![
        row("ok", "a == 1", scalo(), nodes(3, 0)),
        row(
            "ok under the defaults",
            "a == 1",
            Options::default(),
            nodes(3, 0),
        ),
        row("all", "[1,2].all(x, x > 0)", scalo(), nodes(13, 1)),
        row(
            "nested all",
            "[[1]].all(x, x.all(y, y > 0))",
            scalo(),
            nodes(21, 2),
        ),
        row("map literal", "{\"k\": 1}", scalo(), nodes(4, 0)),
        row("has", "has(obj.foo)", scalo(), nodes(2, 0)),
        row("map twice", "xs.map(x, x).map(y, y)", scalo(), nodes(17, 2)),
        row(
            "three-argument all, which cel 0.16.1 leaves a call",
            "a.all(x, y, x > y)",
            scalo(),
            nodes(11, 1),
        ),
        row(
            "an extension macro",
            "a.existsOne(x, x > 1)",
            scalo(),
            nodes(15, 1),
        ),
        row("a backtick name", "`request-id` == 1", scalo(), nodes(3, 0)),
        row("regex allowed", "matches(a, \"x\")", scalo(), nodes(3, 0)),
        row("bare has under root_presence", "has(x)", rp(), nodes(1, 0)),
        row("hex", "a == 0x1F", scalo(), nodes(3, 0)),
        row(
            "40 operators on the ANTLR route",
            &format!("a{}", " + a".repeat(40)),
            scalo(),
            nodes(81, 0),
        ),
    ]
}

/// Text that doesn't, and each error of it in place.
fn error_rows() -> Vec<Row> {
    vec![
        row(
            "a form outside the subset, with no fallback",
            "a.all(x, x > 1)",
            Options::default(),
            Want::Diags(vec![at(2..5, 1, 3, "a method outside the lowered subset")]),
        ),
        row(
            "regex not allowed",
            "matches(a, \"x\")",
            Options::default(),
            Want::Diags(vec![at(0..15, 1, 1, "matches(), which runs only with")]),
        ),
        row(
            "bare has without root_presence",
            "has(x)",
            scalo(),
            Want::Diags(vec![at(4..5, 1, 5, "invalid argument to has() macro")]),
        ),
        row(
            "error at the end",
            "a ==",
            scalo(),
            Want::Diags(vec![at(4..4, 1, 5, EOF)]),
        ),
        row(
            "unclosed call",
            "foo(",
            scalo(),
            Want::Diags(vec![at(4..4, 1, 5, EOF)]),
        ),
        row(
            "trailing operator",
            "a.b && ",
            scalo(),
            Want::Diags(vec![at(7..7, 1, 8, EOF)]),
        ),
        row(
            "unterminated string",
            "\"unterminated",
            scalo(),
            Want::Diags(vec![
                at(0..1, 1, 1, "Syntax error: token recognition error at:"),
                at(13..13, 1, 14, EOF),
            ]),
        ),
        row(
            "two errors",
            "a == && b ==",
            scalo(),
            Want::Diags(vec![
                at(5..6, 1, 6, "Syntax error: extraneous input '&&' expecting"),
                at(12..12, 1, 13, EOF),
            ]),
        ),
        row(
            "a missing bracket, as scalo-rs's budget test reads it",
            "event.mesage.contains(\"DEBUG\"",
            scalo(),
            Want::Diags(vec![at(
                29..29,
                1,
                30,
                "Syntax error: missing ')' at '<EOF>'",
            )]),
        ),
        row(
            "a multibyte character before the error counts one column",
            "\"é\" == foo(",
            scalo(),
            Want::Diags(vec![at(12..12, 1, 12, EOF)]),
        ),
        row(
            "a macro error's column is derived from its byte, in characters",
            "\"é\" == has(x)",
            scalo(),
            Want::Diags(vec![at(12..13, 1, 12, "invalid argument to has() macro")]),
        ),
        row(
            "a CRLF is one break",
            "a ==\r\nb ==",
            scalo(),
            Want::Diags(vec![at(10..10, 2, 5, EOF)]),
        ),
        row(
            "an error on the second line",
            "a == 1 &&\r\n== 2",
            scalo(),
            Want::Diags(vec![at(
                11..12,
                2,
                1,
                "Syntax error: extraneous input '=='",
            )]),
        ),
        row(
            "end of input after a final line break",
            "a ==\n",
            scalo(),
            Want::Diags(vec![at(5..5, 2, 1, EOF)]),
        ),
        row(
            "nested past the bracket limit",
            &format!("{}a{}", "(".repeat(100), ")".repeat(100)),
            scalo(),
            Want::Diags(vec![at(0..201, 1, 1, "nesting deeper than cel compiles")]),
        ),
        row(
            "operators past cel's recursion limit",
            &format!("a{}", " + a".repeat(100)),
            scalo(),
            Want::Diags(vec![at(0..1, 1, 1, "Recursion limit of 96 exceeded")]),
        ),
        row(
            "operators past the chain bound",
            &format!("a{}", " + a".repeat(251)),
            scalo(),
            Want::Diags(vec![at(0..1005, 1, 1, TOO_CHAINED)]),
        ),
    ]
}

#[test]
fn check_gives_the_pinned_answer_for_each_row() {
    for row in rows() {
        let Row {
            name,
            text,
            options,
            want,
        } = row;
        let got = check(&text, &options);
        match (want, got) {
            (Want::Stats(nodes, depth), Ok(stats)) => {
                assert_eq!(
                    (stats.nodes, stats.max_comprehension_depth),
                    (nodes, depth),
                    "{name}: {text}"
                );
            }
            (Want::Diags(spots), Err(diags)) => {
                assert_eq!(diags.len(), spots.len(), "{name}: {text}: {diags:?}");
                for (diag, spot) in diags.iter().zip(&spots) {
                    assert_eq!(diag.span, spot.span, "{name}: {text}: {diag:?}");
                    assert_eq!(
                        (diag.line, diag.col),
                        (spot.line, spot.col),
                        "{name}: {diag:?}"
                    );
                    assert!(diag.msg.starts_with(spot.msg), "{name}: {diag:?}");
                }
            }
            (_, got) => panic!("{name}: {text}: {got:?}"),
        }
    }
}

/// scalo-rs's budget test reads cel's `'<EOF>'` out of the message, so a
/// `Diag` keeps cel's words as they come.
#[test]
fn a_message_is_cels_whole() {
    let diags = check("a ==", &scalo()).unwrap_err();
    assert_eq!(
        diags[0].msg,
        "Syntax error: mismatched input '<EOF>' expecting {'[', '{', '(', '.', '-', '!', \
         'true', 'false', 'null', NUM_FLOAT, NUM_INT, NUM_UINT, STRING, BYTES, IDENTIFIER}"
    );
}

/// A `ParseError` as cel builds one.
fn parse_error(
    pos: (isize, isize),
    msg: &str,
    expr_id: u64,
    cause: Option<&str>,
) -> cel::ParseError {
    cel::ParseError {
        source: cause.map(Box::<dyn std::error::Error + Send + Sync>::from),
        pos,
        msg: msg.to_owned(),
        expr_id,
        source_info: None,
    }
}

/// How a position cel reports becomes a span, a line and a column, whatever
/// unit cel counted its column in.
#[test]
fn a_position_becomes_a_span_a_line_and_a_character_column() {
    let macro_msg = "invalid argument to has() macro";
    let token_msg = "Syntax error: mismatched input";
    // A token error's `expr_id` is non-zero. A macro error has none and no prefix.
    let table = [
        (
            "no position",
            "a ==",
            parse_error((0, 0), "UNKNOWN", 0, Some("boom")),
            None,
            0,
            0,
            "boom",
        ),
        (
            "no line",
            "a ==",
            parse_error((0, 3), token_msg, 0, None),
            None,
            0,
            0,
            token_msg,
        ),
        (
            "no column",
            "a ==",
            parse_error((1, 0), token_msg, 0, None),
            None,
            0,
            0,
            token_msg,
        ),
        (
            "a negative position",
            "a ==",
            parse_error((-1, -1), token_msg, 0, None),
            None,
            0,
            0,
            token_msg,
        ),
        (
            "past the end of the text",
            "ab",
            parse_error((1, 9), token_msg, 0, None),
            Some(2..2),
            1,
            3,
            token_msg,
        ),
        (
            "a later line",
            "ab\ncd",
            parse_error((2, 2), token_msg, 0, None),
            Some(4..5),
            2,
            2,
            token_msg,
        ),
        (
            "after a CRLF",
            "ab\r\ncd",
            parse_error((2, 1), token_msg, 0, None),
            Some(4..5),
            2,
            1,
            token_msg,
        ),
        (
            "a token error counts characters",
            "\"é\" == x",
            parse_error((1, 8), "Syntax error: x", 7, None),
            Some(8..9),
            1,
            8,
            "Syntax error: x",
        ),
        (
            "a macro error counts bytes",
            "\"é\" == x",
            parse_error((1, 9), macro_msg, 0, None),
            Some(8..9),
            1,
            8,
            macro_msg,
        ),
    ];
    for (name, text, error, span, line, col, msg) in table {
        let unread = Unread::Errors {
            source: text.to_owned(),
            errors: cel::ParseErrors {
                errors: vec![error],
            },
        };
        let faults = unread.faults(text);
        assert_eq!(faults.len(), 1, "{name}");
        let got = diag(text, faults.into_iter().next().expect("one fault"));
        assert_eq!(
            (got.span, got.line, got.col, got.msg.as_str()),
            (span, line, col, msg),
            "{name}"
        );
    }
}

/// The count of each row cel 0.16.1 reads as grippo does is cel 0.16.1's, run
/// through scalo-rs's walk, beside the numbers the rows pin.
#[test]
fn the_pinned_counts_are_cel_0_16_1s() {
    let mut held = 0;
    for row in rows() {
        let Want::Stats(nodes, depth) = row.want else {
            continue;
        };
        // Text only the fallback's parser reads has no count of cel's to hold.
        let Some((theirs, unexpanded)) = oracle_stats(&row.text) else {
            continue;
        };
        if unexpanded {
            continue;
        }
        assert_eq!(
            (theirs.nodes, theirs.max_comprehension_depth),
            (nodes, depth),
            "{}: {}",
            row.name,
            row.text
        );
        held += 1;
    }
    assert!(held >= 8, "{held} rows held to cel 0.16.1");
}

/// Texts of every kind the lowering and cel might read differently, each
/// checked under every set of options.
const DIFFERENTIAL: &[&str] = &[
    "",
    "   ",
    "// c",
    ")",
    "a b",
    "a == 1 // trailing",
    "a ==",
    "a == 1",
    "has(x)",
    "has(x.y)",
    "!has(a.b)",
    "a == 0x1F",
    "a == rb\"x\"",
    "a == 1\0",
    "`request-id` == 1",
    "a.`b-c` == 1",
    "a[0] == 1",
    "a[\"b.c\"] == 1",
    "a ? b : c",
    "a in [1, 2]",
    "size(a) > 1",
    "int(a) == 1",
    "a.startsWith(\"x\")",
    "a.matches(\"x\")",
    "a.all(x, y, x > y)",
    "a.existsOne(x, x > 1)",
    "timestamp(a) > timestamp(\"2020-01-01T00:00:00Z\")",
    "a == 9223372036854775808",
    "a == 18446744073709551616",
    "\"\\u00e9\" == a",
    "a == 'x' && b == \"y\" || !(c == 1)",
];

/// Literals cel's grammar refuses: a hex literal written `0X`, where CEL.g4
/// has only `0x`, and a double past `f64`'s range.
const REFUSED_LITERALS: &[(&str, &str)] = &[
    (
        "a == 0X1F",
        "Syntax error: extraneous input 'X1F' expecting",
    ),
    ("a == 1e999", "invalid double literal"),
];

#[test]
fn check_and_compile_with_refuse_the_literals_cel_refuses() {
    for &(text, msg) in REFUSED_LITERALS {
        for (name, options) in option_sets() {
            assert!(
                Program::compile_with(text, &options).is_err(),
                "{name}: {text}"
            );
            let diags = check(text, &options).unwrap_err();
            assert_eq!(diags.len(), 1, "{name}: {text}: {diags:?}");
            assert!(diags[0].msg.starts_with(msg), "{name}: {text}: {diags:?}");
        }
    }
}

#[test]
fn check_agrees_with_compile_with_on_each_kind_of_text() {
    let deep_brackets = format!("{}a{}", "(".repeat(100), ")".repeat(100));
    let deep_ternary = format!("{}a", "a ? a : ".repeat(100));
    let long_sum = format!("a{}", " + a".repeat(100));
    let generated = [deep_brackets, deep_ternary, long_sum];
    for text in DIFFERENTIAL
        .iter()
        .copied()
        .chain(generated.iter().map(String::as_str))
    {
        for (name, options) in option_sets() {
            let got = check(text, &options);
            let want = Program::compile_with(text, &options).is_ok();
            assert_eq!(got.is_ok(), want, "{name}: {text:?}: {got:?}");
            if let Err(diags) = got {
                assert!(!diags.is_empty(), "{name}: {text:?} gave no Diag");
            }
        }
    }
}

#[test]
fn check_agrees_with_compile_with_on_the_cel_conformance_lines() {
    let sets = [Options::default(), scalo()];
    let mut lines = 0_usize;
    let mut accepted = [0_usize; 2];
    for_each_record("cel", |r| {
        let Ok(text) = std::str::from_utf8(r.bytes) else {
            return;
        };
        lines += 1;
        for (set, options) in sets.iter().enumerate() {
            let got = check(text, options);
            let want = Program::compile_with(text, options).is_ok();
            assert_eq!(got.is_ok(), want, "{}: {text}", r.at());
            match got {
                Ok(_) => accepted[set] += 1,
                Err(diags) => assert!(!diags.is_empty(), "{}: {text}", r.at()),
            }
        }
    });
    assert!(lines > 2_000, "{lines} cel conformance lines");
    assert!(
        accepted[0] > 0 && accepted[1] > accepted[0],
        "{accepted:?} accepted"
    );
}

/// Every conformance line both read has cel 0.16.1's count, except where
/// grippo's environment expands a macro that cel 0.16.1 leaves as a call: the
/// two-variable comprehensions and the extension macros. Grippo's tree is then
/// larger and one comprehension deeper or more.
#[test]
fn stats_match_cel_0_16_1_on_the_cel_conformance_lines() {
    let options = scalo();
    let (mut same, mut expanded) = (0_usize, 0_usize);
    let mut wrong: Vec<String> = Vec::new();
    for_each_record("cel", |r| {
        let Ok(text) = std::str::from_utf8(r.bytes) else {
            return;
        };
        let (Ok(ours), Some((theirs, unexpanded))) = (check(text, &options), oracle_stats(text))
        else {
            return;
        };
        if ours == theirs {
            same += 1;
        } else if unexpanded
            && ours.nodes > theirs.nodes
            && ours.max_comprehension_depth > theirs.max_comprehension_depth
        {
            expanded += 1;
        } else {
            wrong.push(format!("{}: {text}: ours {ours:?}, cel {theirs:?}", r.at()));
        }
    });
    assert!(wrong.is_empty(), "{} differ: {wrong:#?}", wrong.len());
    assert!(
        same > 2_000 && expanded > 50,
        "{same} the same, {expanded} expanded"
    );
}

/// Which parser a text goes to, and whether the other one gives the same
/// answer where the text goes to the Pratt parser. `via` is the route in a
/// build with `expr-cel-pratt`, and the route without it.
struct Routed {
    text: String,
    with_pratt: Route,
    without: Route,
}

fn routed(text: &str, with_pratt: Route, without: Route) -> Routed {
    Routed {
        text: text.to_owned(),
        with_pratt,
        without,
    }
}

#[test]
fn each_parser_gives_one_answer_and_the_route_is_the_one_asserted() {
    let long_sum = format!("a{}", " + a".repeat(40));
    let table = [
        routed("a == 1", Route::Pratt, Route::Pratt),
        routed("a.all(x, x > 0)", Route::Pratt, Route::Pratt),
        routed("a.existsOne(x, x > 1)", Route::Pratt, Route::Antlr),
        routed("a.all(x, y, x > y)", Route::Pratt, Route::Antlr),
        routed("a.`b-c` == 1", Route::Pratt, Route::Antlr),
        routed(&long_sum, Route::Antlr, Route::Antlr),
        routed("a == 0X1F", Route::Antlr, Route::Antlr),
        routed("\"unterminated", Route::Antlr, Route::Antlr),
    ];
    for Routed {
        text,
        with_pratt,
        without,
    } in table
    {
        let want = if cfg!(feature = "expr-cel-pratt") {
            with_pratt
        } else {
            without
        };
        let (route, used) = fallback::tree_route(&text, false, stats);
        assert_eq!(route, Some(want), "{text}");
        let antlr =
            fallback::with_tree_on(Route::Antlr, &text, false, stats).expect("ANTLR answers");
        assert_eq!(used.is_ok(), antlr.is_ok(), "{text}");
        if let (Ok(used), Ok(antlr)) = (&used, &antlr) {
            assert_eq!(used, antlr, "{text}");
        }
        if let Some(pratt) = fallback::with_tree_on(Route::Pratt, &text, false, stats)
            && want == Route::Pratt
        {
            assert_eq!(pratt.is_ok(), used.is_ok(), "{text}");
        }
    }
}

#[test]
fn both_parsers_agree_on_every_cel_conformance_line() {
    let mut ran = [0_usize; 2];
    for_each_record("cel", |r| {
        let Ok(text) = std::str::from_utf8(r.bytes) else {
            return;
        };
        let (route, used) = fallback::tree_route(text, false, stats);
        let Some(route) = route else {
            return;
        };
        ran[usize::from(route == Route::Antlr)] += 1;
        let antlr =
            fallback::with_tree_on(Route::Antlr, text, false, stats).expect("ANTLR answers");
        assert_eq!(used.is_ok(), antlr.is_ok(), "{}: {text}", r.at());
        if let (Ok(used), Ok(antlr)) = (&used, &antlr) {
            assert_eq!(used, antlr, "{}: {text}", r.at());
        }
    });
    assert!(
        ran[0] > 1_000 && ran[1] > 10,
        "Pratt {} and ANTLR {} lines",
        ran[0],
        ran[1]
    );
}

/// A tree as deep as its text is long never reaches the walk on a small stack.
#[test]
fn a_long_chain_is_counted_or_refused_on_a_small_stack() {
    let n = 2_000;
    let texts = [
        format!("a{}", ".b".repeat(n)),
        format!("a{}", ".f()".repeat(n)),
        format!("a{}", "[0]".repeat(n)),
        format!("{}a", "!".repeat(n)),
        format!("a{}", " || a".repeat(n)),
    ];
    for text in texts {
        let head = text[..12].to_owned();
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || {
                let _ = check(&text, &scalo());
            })
            .expect("spawns")
            .join()
            .unwrap_or_else(|_| panic!("{head}: check panicked"));
    }
}
