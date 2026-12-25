// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/tests.rs
// Purpose:   Tests for compiling and evaluating CEL filter expressions
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::borrow::Cow;

use crate::sub::core::ErrorClass;
use crate::sub::expr::record::Reads;

use super::lex::{self, Tok};
use super::parse::{Ast, Cmp, Func, Lit, Method, Path, parse};

fn path(p: &str) -> Path {
    let segs: Vec<String> = p.split('.').map(str::to_owned).collect();
    let named = segs.len();
    Path(segs, named)
}

/// The tokens of valid `text`.
fn kinds(text: &str) -> Vec<Tok<'_>> {
    lex::tokens(text)
        .expect(text)
        .into_iter()
        .map(|t| t.tok)
        .collect()
}

fn eq(p: &str, v: &str) -> Ast {
    Ast::Cmp(path(p), Cmp::Eq, Lit::Str(v.to_owned()))
}

#[test]
fn the_subset_parses_to_its_tree() {
    let cases: Vec<(&str, Ast)> = vec![
        ("has(r._table)", Ast::Has(path("r._table"), 0..3)),
        ("has(_table)", Ast::Has(path("_table"), 0..3)),
        (
            "!has(_table)",
            Ast::Not(Box::new(Ast::Has(path("_table"), 1..4))),
        ),
        ("!has(a.b)", Ast::Not(Box::new(Ast::Has(path("a.b"), 1..4)))),
        (r#"status == "poison""#, eq("status", "poison")),
        (r#""poison" == status"#, eq("status", "poison")),
        (
            "3 < severity",
            Ast::Cmp(path("severity"), Cmp::Gt, Lit::Int(3)),
        ),
        (
            "event.system.event_id == 5158",
            Ast::Cmp(path("event.system.event_id"), Cmp::Eq, Lit::Int(5158)),
        ),
        (
            "x >= -1.5e2",
            Ast::Cmp(path("x"), Cmp::Ge, Lit::Double(-150.0)),
        ),
        ("x != 7u", Ast::Cmp(path("x"), Cmp::Ne, Lit::Uint(7))),
        ("x == null", Ast::Cmp(path("x"), Cmp::Eq, Lit::Null)),
        ("x == true", Ast::Cmp(path("x"), Cmp::Eq, Lit::Bool(true))),
        ("true", Ast::Const(true)),
        (
            "size(a) > 3",
            Ast::Call(Func::Size, path("a"), Cmp::Gt, Lit::Int(3)),
        ),
        (
            "a.b.size() == 0u",
            Ast::Call(Func::SizeMethod, path("a.b"), Cmp::Eq, Lit::Uint(0)),
        ),
        (
            "2 == x.size()",
            Ast::Call(Func::SizeMethod, path("x"), Cmp::Eq, Lit::Int(2)),
        ),
        (
            "3 <= int(a)",
            Ast::Call(Func::Int, path("a"), Cmp::Ge, Lit::Int(3)),
        ),
        ("size == 1", Ast::Cmp(path("size"), Cmp::Eq, Lit::Int(1))),
        (
            r#"event.network.direction == "outbound" && event.dns.type == "query""#,
            Ast::And(vec![
                eq("event.network.direction", "outbound"),
                eq("event.dns.type", "query"),
            ]),
        ),
        (
            r#"event.dns.type == "query" || event.dns.type == "answer""#,
            Ast::Or(vec![
                eq("event.dns.type", "query"),
                eq("event.dns.type", "answer"),
            ]),
        ),
        (
            r#"!(a == "x" && b == "y") || c == "z""#,
            Ast::Or(vec![
                Ast::Not(Box::new(Ast::And(vec![eq("a", "x"), eq("b", "y")]))),
                eq("c", "z"),
            ]),
        ),
        (
            r#"host.matches("^prod-.*$")"#,
            Ast::Method(path("host"), Method::Matches, "^prod-.*$".to_owned(), 5..12),
        ),
        (
            r#"a["b-c"].contains('x')"#,
            Ast::Method(
                Path(vec!["a".to_owned(), "b-c".to_owned()], 1),
                Method::Contains,
                "x".to_owned(),
                9..17,
            ),
        ),
        (
            r#"t in ["query", "answer",]"#,
            Ast::In(
                path("t"),
                vec![Lit::Str("query".to_owned()), Lit::Str("answer".to_owned())],
            ),
        ),
        (
            "a.`b-c` == 'x' // trailing comment",
            Ast::Cmp(
                Path(vec!["a".to_owned(), "b-c".to_owned()], 2),
                Cmp::Eq,
                Lit::Str("x".to_owned()),
            ),
        ),
        (
            r#"m.startsWith(r"\d")"#,
            Ast::Method(path("m"), Method::StartsWith, r"\d".to_owned(), 2..12),
        ),
        (
            r#"m.endsWith("a\x41é\101\n")"#,
            Ast::Method(path("m"), Method::EndsWith, "aA\u{e9}A\n".to_owned(), 2..10),
        ),
        (
            "m == '''two\nlines'''",
            Ast::Cmp(path("m"), Cmp::Eq, Lit::Str("two\nlines".to_owned())),
        ),
    ];
    for (text, want) in cases {
        assert_eq!(parse(&lex::lex(text)).as_ref(), Ok(&want), "{text}");
    }
}

#[test]
fn forms_outside_the_subset_are_refused_where_they_start() {
    let cases: &[(&str, &str)] = &[
        ("size(a) + 1 > 3", "size"),
        ("a.size() + 1 > 3", "a"),
        ("size('x') == 1", "'x'"),
        ("size(a, b) == 1", ","),
        ("a.size(1) == 1", "size"),
        ("int(a) == b", "b"),
        ("int(a) in [1]", "int"),
        ("uint(a) > 1", "uint"),
        ("a + 1 == 3", "+"),
        ("a == b", "b"),
        ("a ? b : c", "?"),
        ("a.exists(x, x == 1)", "exists"),
        ("a == b'x'", "b'x'"),
        ("a", "a"),
        ("(a == 'x'", ""),
        (r#""x".contains(a)"#, "\"x\""),
        ("a.contains(b)", "b"),
        ("a == 'x' b", "b"),
        ("in == 'x'", "in"),
        ("has(a[\"b\"])", "has"),
    ];
    for &(text, at) in cases {
        let refusal = parse(&lex::lex(text)).expect_err(text);
        assert_eq!(&text[refusal.span()], at, "{text}: {refusal}");
    }
}

#[test]
fn text_cel_rejects_is_a_lexing_refusal() {
    for text in [
        "a == 'open",
        "a == 'line\nbreak'",
        r"a == '\q'",
        r"a == b'\q'",
        r"a == b'\u0041'",
        "a == `",
        "a == 99999999999999999999",
        // A character cel's grammar has no token for.
        "a\x0b==1",
        "a\u{a0}== 1",
        "a\0== 1",
        "a = 1",
        "a == 1 # note",
        "a & b",
        "h\u{e9} == 1",
    ] {
        assert!(lex::tokens(text).is_err(), "{text:?}");
        let refusal = parse(&lex::lex(text)).expect_err(text);
        assert_eq!(refusal.class(), ErrorClass::Malformed, "{text:?}");
    }
    // A bad escape's span ends after the escaped character, whatever its width.
    for (text, escape) in [(r"a == '\q'", r"\q"), ("a == 'x\\\u{e9}'", "\\\u{e9}")] {
        let refusal = parse(&lex::lex(text)).expect_err(text);
        assert_eq!(text.get(refusal.span()), Some(escape), "{text}: {refusal}");
    }
    // cel's own reading: a form feed is whitespace, `rb` is a name and not a
    // prefix, and an unclosed `"""` is an empty literal.
    assert_eq!(
        kinds("a\x0c==\x0c1"),
        [Tok::Ident("a"), Tok::EqEq, Tok::Int(1)]
    );
    assert_eq!(
        kinds("a * b / c % d {}"),
        [
            Tok::Ident("a"),
            Tok::Mul,
            Tok::Ident("b"),
            Tok::Mul,
            Tok::Ident("c"),
            Tok::Mul,
            Tok::Ident("d"),
            Tok::LBrace,
            Tok::RBrace
        ]
    );
    assert_eq!(
        kinds(r#"rb"x""#),
        [Tok::Ident("rb"), Tok::Str(Cow::Borrowed("x"))]
    );
    assert_eq!(kinds(r#"br"x""#), [Tok::Bytes]);
    assert_eq!(
        kinds(r#""""a""#),
        [Tok::Str(Cow::Borrowed("")), Tok::Str(Cow::Borrowed("a"))]
    );
    let toks: Vec<Tok<'_>> = lex::tokens("1 0x1F 2u 0x2u .5 1e3 1.5")
        .expect("numbers")
        .into_iter()
        .map(|t| t.tok)
        .collect();
    assert_eq!(
        toks,
        [
            Tok::Int(1),
            Tok::Int(31),
            Tok::Uint(2),
            Tok::Uint(2),
            Tok::Double(0.5),
            Tok::Double(1000.0),
            Tok::Double(1.5)
        ]
    );
}

/// Every escape, a line break in a triple-quoted literal, and a raw or bytes
/// prefix read to the value cel's parser gives, or fail where it fails.
#[cfg(feature = "expr-cel")]
#[test]
fn string_literals_read_as_cel_reads_them() {
    use cel::common::ast::{Expr, LiteralValue};

    let cel = |text: &str| match super::fallback::parse(text).ok()?.expr {
        Expr::Literal(LiteralValue::String(s)) => Some(Some(s.inner().to_owned())),
        Expr::Literal(LiteralValue::Bytes(_)) => Some(None),
        _ => None,
    };
    let ours = |text: &str| match lex::tokens(text).ok()?.as_slice() {
        [t] => match &t.tok {
            Tok::Str(s) => Some(Some(s.to_string())),
            Tok::Bytes => Some(None),
            _ => None,
        },
        _ => None,
    };
    let tails = [
        "", "0", "00", "8", "7", "77", "0041", "d800", "ffff", "00000041", "0000d800", "00110000",
        "0010ffff", "+1", "+041", "+0000041",
    ];
    let mut texts = Vec::new();
    for c in (b' '..=b'~').map(char::from) {
        for tail in tails {
            for prefix in ["", "r", "b", "br"] {
                texts.push(format!("{prefix}\"\\{c}{tail}\""));
            }
        }
    }
    for body in [
        "a\r\nb",
        "a\rb",
        "a\nb",
        "a\r\r\nb",
        "\r",
        "\u{e9}\r\n\u{1f600}",
        "a\r\n\\tb",
        "a\\\nb",
    ] {
        for prefix in ["", "r", "R", "b", "rb"] {
            texts.push(format!("{prefix}\"{body}\""));
            texts.push(format!("{prefix}\"\"\"{body}\"\"\""));
            texts.push(format!("{prefix}'''{body}'''"));
        }
    }
    texts.retain(|text| ours(text) != cel(text));
    assert!(texts.is_empty(), "{texts:#?}");
}

#[test]
fn a_set_lists_each_path_its_filters_read_once() {
    use super::{Options, ProgramSet};
    let read = |texts: &[&str], options: &Options| -> Vec<String> {
        let set = ProgramSet::compile(texts, options).expect("compiles");
        set.reads().map(|path| path.join("/")).collect()
    };
    let mut options = Options::default();
    let texts = [
        r#"user.name == "ann" && status > 1"#,
        "status > 2 && has(b.c)",
        // Refused for its last call, after two paths are read.
        "refused == 1 && later == 2 && a.map(x, x) == [1]",
        "user.id == 5",
    ];
    let lowered = ["user/name", "status", "b/c", "user/id"];
    assert_eq!(read(&texts, &options), lowered);
    options.dotted_root_keys = true;
    assert_eq!(read(&["a.b == 1"], &options), ["a.b", "a/b"]);
    assert_eq!(read(&[], &options), [""; 0]);
    #[cfg(feature = "expr-cel")]
    {
        options.dotted_root_keys = false;
        options.fallback = super::Fallback::Cel;
        let all = [
            "user/name",
            "status",
            "b/c",
            "refused",
            "later",
            "a",
            "user/id",
        ];
        assert_eq!(read(&texts, &options), all);
    }
}

#[test]
fn an_absent_parent_reads_as_false_only_when_asked() {
    use super::{EvalError, Options, Outcome, Program};
    let lenient = Options {
        missing_parent_false: true,
        ..Options::default()
    };
    let cases: &[(&str, &[u8], Outcome, Outcome)] = &[
        (
            "has(event.message)",
            br#"{"x":1}"#,
            Outcome::Error(EvalError::MissingRoot),
            Outcome::False,
        ),
        (
            "!has(event.message)",
            br#"{"x":1}"#,
            Outcome::Error(EvalError::MissingRoot),
            Outcome::True,
        ),
        (
            "has(a.b.c)",
            br#"{"a":{}}"#,
            Outcome::Error(EvalError::MissingField),
            Outcome::False,
        ),
        (
            "has(a.b)",
            br#"{"a":{"b":1}}"#,
            Outcome::True,
            Outcome::True,
        ),
        ("has(a.b)", br#"{"a":{}}"#, Outcome::False, Outcome::False),
        (
            "has(a.b)",
            br#"{"a":"#,
            Outcome::Error(EvalError::Malformed),
            Outcome::Error(EvalError::Malformed),
        ),
        (
            "has(a.b)",
            br#"{"a":"s","c":1}"#,
            Outcome::Error(EvalError::TypeMismatch),
            Outcome::Error(EvalError::TypeMismatch),
        ),
        (
            "has(a.b)",
            br#"{"a":[{"b":1}]}"#,
            Outcome::Error(EvalError::TypeMismatch),
            Outcome::Error(EvalError::TypeMismatch),
        ),
        (
            "has(a.b)",
            br#"{"c":1,"a":{"c":2},"d":3}"#,
            Outcome::False,
            Outcome::False,
        ),
        // `has(a.b)` reads `a.b` as `a.b == 1` does, up to `b`'s value.
        (
            "has(a.b)",
            br#"{"a":{"b":1,"c":x}}"#,
            Outcome::True,
            Outcome::True,
        ),
        (
            "a.b == 1",
            br#"{"a":{"b":1,"c":x}}"#,
            Outcome::True,
            Outcome::True,
        ),
        (
            "has(a.b)",
            br#"{"a":1,"a":{"b":1}}"#,
            Outcome::Error(EvalError::TypeMismatch),
            Outcome::Error(EvalError::TypeMismatch),
        ),
    ];
    for &(text, record, strict, loose) in cases {
        let p = Program::compile(text).expect(text);
        assert_eq!(p.eval(record), strict, "{text} on {record:?}");
        let p = Program::compile_with(text, &lenient).expect(text);
        assert_eq!(p.eval(record), loose, "{text} on {record:?}, lenient");
    }
}

#[test]
fn raw_json_spellings_read_as_their_values() {
    use super::{EvalError, Outcome};
    raw_json_cases(&[
        (r#"f == "aa""#, br#"{"f":"aa"}"#, Outcome::True),
        (r#"f == "aa""#, br#"{"f":"\u0061a"}"#, Outcome::True),
        (r#"f == "x""#, br#"{"\u0066":"x"}"#, Outcome::True),
        (r#"a.b == "x""#, br#"{"a":{"\u0062":"x"}}"#, Outcome::True),
        (r#"f == "a\"b""#, br#"{"f":"a\"b"}"#, Outcome::True),
        (
            r#"f.startsWith("a")"#,
            br#"{ "f" : "abc" , "g" : 1 }"#,
            Outcome::True,
        ),
        ("has(a.b)", br#"{"a" : { "b" : null } }"#, Outcome::True),
        ("has(_table)", br#"{"_table":null}"#, Outcome::True),
        ("has(_table)", br#"{"_tables":1}"#, Outcome::False),
        ("!has(_table)", br#"{"a":1}"#, Outcome::True),
        (
            "has(_table) && t == 1",
            br#"{"_table":"x","t":1}"#,
            Outcome::True,
        ),
        ("has(_table)", b"[1]", Outcome::False),
        (
            "has(_table)",
            br#"{"_table":}"#,
            Outcome::Error(EvalError::Malformed),
        ),
        ("f == 1", b"[1]", Outcome::Error(EvalError::MissingRoot)),
        ("f == 1", b"", Outcome::Error(EvalError::MissingRoot)),
        ("f == 1", br#"{"f":}"#, Outcome::Error(EvalError::Malformed)),
        (
            "a.b == 1",
            br#"{"a":{"c":1}}"#,
            Outcome::Error(EvalError::MissingField),
        ),
        (
            r#"a.startsWith("x")"#,
            br#"{"a":1}"#,
            Outcome::Error(EvalError::TypeMismatch),
        ),
        ("f == 1 || g == 2", br#"{"g":2}"#, Outcome::True),
        ("f == 1 && g == 2", br#"{"g":3}"#, Outcome::False),
    ]);
}

/// The one-pass read: the first of two equal keys, keys at the end, the root
/// key prefilter, and faults before, inside and after what's read.
#[test]
fn raw_json_faults_read_the_same_either_way() {
    use super::{EvalError, Outcome};
    raw_json_cases(&[
        (r#"f == "a""#, br#"{"f":"a","f":"b"}"#, Outcome::True),
        (
            r#"a.b == "x""#,
            br#"{"a":{"b":"x","b":"y"},"a":{"b":"z"}}"#,
            Outcome::True,
        ),
        (
            r#"h == "1" && e.t == "q" && e.n > 3"#,
            br#"{"x":"y","z":[1,{"h":"0"}],"w":{"h":2},"h":"1","e":{"n":4,"t":"q"}}"#,
            Outcome::True,
        ),
        (
            r#"has(e.t) && e.t.endsWith("q")"#,
            br#"{"x":1,"e":{"t":"q"}}"#,
            Outcome::True,
        ),
        // A record cut short is a fault wherever the value read sits.
        (
            r#"f == "x""#,
            br#"{"f":"x","g":"#,
            Outcome::Error(EvalError::Malformed),
        ),
        (
            r#"f == "x""#,
            br#"{"g":,"f":"x"}"#,
            Outcome::Error(EvalError::Malformed),
        ),
        (
            r#"f == "x""#,
            br#"{"f":"x\q"}"#,
            Outcome::Error(EvalError::Malformed),
        ),
        (
            "f == 1",
            br#"{"f":tru}"#,
            Outcome::Error(EvalError::Malformed),
        ),
        (
            "f == 1",
            br#"{"f":1,"g":1"#,
            Outcome::Error(EvalError::Malformed),
        ),
        // A number with nothing after it may be cut short, so one path and
        // two read it alike.
        (
            "f == 1",
            br#"{"g":1,"f":1"#,
            Outcome::Error(EvalError::Malformed),
        ),
        (
            "f == 1 && g == 1",
            br#"{"g":1,"f":1"#,
            Outcome::Error(EvalError::Malformed),
        ),
        // A root key whose quoted spelling is nowhere in a record with no
        // `\u` is missing, with no read and whatever else the record holds,
        // unless the record is cut short.
        ("f == 1", br#"{"g":1"#, Outcome::Error(EvalError::Malformed)),
        (
            "f == 1",
            br#"{"g":"f","h":1}"#,
            Outcome::Error(EvalError::MissingRoot),
        ),
        (
            "f == 1",
            br#"{"g":"\u0041","h":1}"#,
            Outcome::Error(EvalError::MissingRoot),
        ),
        (
            "f == 1",
            br#"{"g":"\u0041","h":"#,
            Outcome::Error(EvalError::Malformed),
        ),
        (
            "f == 1",
            b"{\"g\":\"\xff\",\"f\":1}",
            Outcome::Error(EvalError::Malformed),
        ),
        ("f == 1", b"{\"f\":1,\"g\":\"\xff\"}", Outcome::True),
        (
            "f == 1",
            b"{\"\xff\":1}",
            Outcome::Error(EvalError::MissingRoot),
        ),
        (
            "f == 1",
            b"{\"f\":\"\xff\"}",
            Outcome::Error(EvalError::Malformed),
        ),
        (
            "has(_table)",
            b"{\"g\":\"\xff\",\"_table\":1}",
            Outcome::Error(EvalError::Malformed),
        ),
        ("has(_table) || f == 1", br#"{"g":1,"f":1}"#, Outcome::True),
        (
            "f == 1",
            br#"{"g":1}"#,
            Outcome::Error(EvalError::MissingRoot),
        ),
        ("f == 1", b"x", Outcome::Error(EvalError::MissingRoot)),
        ("f == 1", b"  ", Outcome::Error(EvalError::MissingRoot)),
        (
            "a.b.c == 1",
            br#"{"a":{"b":"s"}}"#,
            Outcome::Error(EvalError::MissingField),
        ),
        (
            "a.b == 1",
            br#"{"a":[{"b":1}]}"#,
            Outcome::Error(EvalError::MissingField),
        ),
        (
            "a.b.c == 1 || a.b == null",
            br#"{"a":{"b":null}}"#,
            Outcome::True,
        ),
        (
            "e.n == 9007199254740993",
            br#"{"e":{"n":9007199254740993}}"#,
            Outcome::True,
        ),
        ("e.n == 1.5", br#"{"e":{"n":15e-1}}"#, Outcome::True),
    ]);
}

/// One root key: the scan of root members, and where it hands over to a
/// lookup.
#[test]
fn a_lone_root_key_is_read_by_its_root_members() {
    use super::{EvalError, Outcome};
    // A key past the scan's first 256 bytes goes to the lookup.
    let late = format!(r#"{{"a":"{}","b":1,"s":"p"}}"#, "x".repeat(300));
    raw_json_cases(&[
        (r#"s == "p""#, late.as_bytes(), Outcome::True),
        (r#"s == "p""#, br#"{"a":"s","s":"p"}"#, Outcome::True),
        (
            r#"s == "p""#,
            br#"{"a":"x \"s\" y","s":"p"}"#,
            Outcome::True,
        ),
        (r#"s == "p""#, br#"{"a":{"s":"x"},"s":"p"}"#, Outcome::True),
        (r#"s == "a""#, br#"{"s":"a","s":"b"}"#, Outcome::True),
        (
            r#"s == "p""#,
            br#" { "a" : 1.5e3 , "b" : true , "s" : "p" } "#,
            Outcome::True,
        ),
        (
            "s == 1",
            "{\"a\":\"\u{e9}\",\"s\":1}".as_bytes(),
            Outcome::True,
        ),
        (
            "s == 1",
            br#"{"a":"\q","s":1}"#,
            Outcome::Error(EvalError::Malformed),
        ),
        (
            "s == 1",
            br#"{"a":"\"s\"","b":1}"#,
            Outcome::Error(EvalError::MissingRoot),
        ),
        (
            "s == 1",
            br#"{"a":"\u0041"}"#,
            Outcome::Error(EvalError::MissingRoot),
        ),
        (
            "s == 1",
            br#"{"a":1 "s":1}"#,
            Outcome::Error(EvalError::Malformed),
        ),
        (
            "s == 1",
            br#"{"a":01,"s":1}"#,
            Outcome::Error(EvalError::Malformed),
        ),
        // Handed to the lookup, which stops at the number, and `x` isn't what
        // ends one.
        (
            "s == 1",
            br#"{"s":1x}"#,
            Outcome::Error(EvalError::Malformed),
        ),
        ("s == 1", br#"{"s":"#, Outcome::Error(EvalError::Malformed)),
        ("has(s)", br#"{"a":[1],"s":{"b":2}}"#, Outcome::True),
        ("has(s)", br#"{"s" :null}"#, Outcome::True),
        (
            "has(s)",
            br#"{"s":nul}"#,
            Outcome::Error(EvalError::Malformed),
        ),
        (
            "has(s)",
            b"{\"s\":\"\xff\"}",
            Outcome::Error(EvalError::Malformed),
        ),
        (
            "has(s)",
            b"{\"s\":\"a\x01\"}",
            Outcome::Error(EvalError::Malformed),
        ),
        // Past 32 bytes a string is searched for its closing quote.
        (
            r#"s == "p""#,
            br#"{"a":"0123456789012345678901234567890123456789 \"s\" \n","s":"p"}"#,
            Outcome::True,
        ),
        (
            r#"s == "p""#,
            br#"{"a":"0123456789012345678901234567890123456789 \"s\" \q","s":"p"}"#,
            Outcome::Error(EvalError::Malformed),
        ),
        (
            r#"s.endsWith("9\"")"#,
            br#"{"s":"0123456789012345678901234567890123456789\""}"#,
            Outcome::True,
        ),
        (
            "has(s)",
            b"{\"s\":\"0123456789012345678901234567890123456789\x01\"}",
            Outcome::Error(EvalError::Malformed),
        ),
    ]);
}

/// Each case through `eval` and through `eval_record` on a `record::Json`,
/// and the whole table as one set both ways, whose `outcomes` on each record
/// are what every text gives alone.
fn raw_json_cases(cases: &[(&str, &[u8], super::Outcome)]) {
    use super::{Options, Program, ProgramSet};
    use crate::sub::expr::record::Json;
    let presence = Options {
        root_presence: true,
        ..Options::default()
    };
    let mut alone = Vec::new();
    for (text, json, want) in cases {
        let p = Program::compile_with(text, &presence).expect(text);
        let on = String::from_utf8_lossy(json);
        assert_eq!(p.eval(json), *want, "{text} on {on}");
        assert_eq!(
            p.eval_record(Json::new(json)),
            *want,
            "{text} lazily on {on}"
        );
        #[cfg(feature = "expr-cel")]
        {
            let cel = Program::compile_cel(text, &presence).expect(text);
            assert_eq!(cel.eval(json), *want, "{text} on cel's fallback on {on}");
            assert_eq!(
                cel.eval_record(Json::new(json)),
                *want,
                "{text} lazily on cel's fallback on {on}"
            );
        }
        alone.push(p);
    }
    let texts: Vec<&str> = cases.iter().map(|&(t, _, _)| t).collect();
    let set = ProgramSet::compile(&texts, &presence).expect("the set compiles");
    let (mut one_pass, mut lazy) = (Vec::new(), Vec::new());
    let (mut outcomes, mut outcomes_lazy) = (Vec::new(), Vec::new());
    for (at, (_, json, want)) in cases.iter().enumerate() {
        let on = String::from_utf8_lossy(json);
        set.matching(json, &mut one_pass);
        set.matching_record(Json::new(json), &mut lazy);
        assert_eq!(one_pass, lazy, "{on}");
        set.outcomes(json, &mut outcomes);
        set.outcomes_record(Json::new(json), &mut outcomes_lazy);
        assert_eq!(outcomes, outcomes_lazy, "{on}");
        let each: Vec<_> = alone.iter().map(|p: &Program| Some(p.eval(json))).collect();
        assert_eq!(outcomes, each, "{on}");
        assert_eq!(outcomes[at], Some(*want), "{} on {on}", texts[at]);
    }
}

/// A set fails only for the text that needs a field path past the
/// `MAX_SET_FIELDS` it holds and is refused for nothing else. Behind filters
/// that fill them, any other text lowers or is listed as it would be in an
/// empty set, whichever operand reads the new path.
#[test]
fn a_full_set_fails_only_for_a_new_field_path() {
    use super::{Fallback, MAX_SET_FIELDS, Options, Program, ProgramSet};
    let full: Vec<String> = (0..MAX_SET_FIELDS)
        .map(|i| format!(r#"f{i} == "v""#))
        .collect();
    let deep = format!("f0{} == 1", ".y".repeat(MAX_SET_FIELDS + 5));
    let wide: Vec<String> = (0..=MAX_SET_FIELDS).map(|i| format!("w{i} == 1")).collect();
    let wide = wide.join(" && ");
    // Each row: the text, and the class it's listed under, `None` when it lowers.
    let rows = [
        (r#"f0 == "w" || f1 == "v""#, None),
        ("f0 < f1", Some(ErrorClass::Refused)),
        ("f0 ==", Some(ErrorClass::Malformed)),
        (r#"f0 == "\q""#, Some(ErrorClass::Malformed)),
        (deep.as_str(), Some(ErrorClass::Limit)),
        (wide.as_str(), Some(ErrorClass::Limit)),
        (r#"g == 1 && msg.matches("err")"#, Some(ErrorClass::Refused)),
        (r#"msg.matches("err") && g == 1"#, Some(ErrorClass::Refused)),
    ];
    let members: Vec<String> = (0..MAX_SET_FIELDS)
        .map(|i| format!(r#""f{i}":"v""#))
        .collect();
    let record = format!("{{{}}}", members.join(","));
    let options = Options::default();
    for (text, listed) in rows {
        for lead in [&[][..], &full[..]] {
            let at = lead.len();
            let texts: Vec<&str> = lead.iter().map(String::as_str).chain([text]).collect();
            let set = ProgramSet::compile(&texts, &options).expect(text);
            let refused: Vec<(usize, ErrorClass)> =
                set.refused().iter().map(|(i, r)| (*i, r.class())).collect();
            assert_eq!(
                refused,
                listed.map(|c| (at, c)).into_iter().collect::<Vec<_>>()
            );
            let mut out = Vec::new();
            set.matching(record.as_bytes(), &mut out);
            let alone = Program::compile(text).is_ok_and(|p| p.matches(record.as_bytes()));
            let want: Vec<usize> = (0..at).chain(alone.then_some(at)).collect();
            assert_eq!(out, want, "{text} behind {at}");
        }
    }
    let new_field = ["g == 1".to_owned()];
    let malformed = ["f0 ==".to_owned()];
    let after = ["g == 1".to_owned(), "f0 == 1".to_owned()];
    let past = [
        ([&full[..], &new_field[..]].concat(), 64),
        ([&malformed[..], &full[..], &new_field[..]].concat(), 65),
        ([&full[..], &after[..]].concat(), 64),
    ];
    let cel = Options {
        fallback: Fallback::Cel,
        ..Options::default()
    };
    for (texts, index) in past {
        for options in [&options, &cel] {
            let error = ProgramSet::compile(&texts, options).expect_err("past the limit");
            assert_eq!(error.index, index);
            assert_eq!(
                error.refusal.why(),
                "more field paths than one program holds"
            );
            assert_eq!(error.refusal.span(), 0..texts[index].len());
            assert_eq!(error.refusal.class(), ErrorClass::Limit);
            assert_eq!(error.to_string(), error.refusal.to_string());
        }
    }
}

#[test]
fn lowering_refuses_what_it_cant_run() {
    use super::{MAX_FIELDS, Program};
    let wide = (0..=MAX_FIELDS)
        .map(|i| format!("f{i} == 1"))
        .collect::<Vec<_>>()
        .join(" && ");
    // A path past MAX_FIELDS steps is refused before it recurses a step at a time.
    let long = format!("a{} == 1", ".b".repeat(30_000));
    let long_has = format!("has(a{})", ".b".repeat(30_000));
    for text in [
        r#"host.matches("^prod-")"#,
        "a < true",
        "a >= null",
        "size(a) < true",
        "int(a) >= null",
        "has(_table)",
        "!has(a.b) || has(c)",
        wide.as_str(),
        long.as_str(),
        long_has.as_str(),
    ] {
        assert!(Program::compile(text).is_err(), "{text}");
    }
    // Past MAX_FIELDS is a limit, and cel, which has none, runs the text.
    for text in [&wide, &long] {
        let refusal = Program::compile(text).expect_err("past MAX_FIELDS");
        assert_eq!(refusal.class(), ErrorClass::Limit);
    }
    #[cfg(feature = "expr-cel")]
    {
        let cel = super::Options::default().with_fallback(super::Fallback::Cel);
        assert!(Program::compile_with(&wide, &cel).is_ok(), "{wide}");
    }
    #[cfg(not(feature = "expr-cel"))]
    {
        use super::{Fallback, Options, ProgramSet, ValueProgram};

        let options = Options {
            fallback: Fallback::Cel,
            ..Options::default()
        };
        let why = "Fallback::Cel, which runs only with the expr-cel feature";
        let refused = Program::compile_with("a == b", &options).expect_err("needs cel");
        assert_eq!(refused.why(), why);
        let refused = ValueProgram::compile_with("a * b", &options).expect_err("needs cel");
        assert_eq!(refused.why(), why);
        let set = ProgramSet::compile(&["a == b"], &options).expect("compiles");
        assert_eq!(set.refused()[0].1.why(), why);
        assert!(Program::compile_with(r#"a == "x""#, &options).is_ok());
    }
    for text in ["has(_table)", "! has(  _table  )", "!has(a.b) || has(c)"] {
        let refusal = Program::compile(text).expect_err(text);
        // With cel's parser built, its error is the refusal, as on the fallback.
        #[cfg(feature = "expr-cel")]
        {
            use super::{Fallback, Options};

            let cel = Options::default().with_fallback(Fallback::Cel);
            assert_eq!(
                refusal.class(),
                crate::sub::core::ErrorClass::Malformed,
                "{text}"
            );
            assert_eq!(Program::compile_with(text, &cel).expect_err(text), refusal);
        }
        #[cfg(not(feature = "expr-cel"))]
        assert_eq!(&text[refusal.span()], "has", "{text}: {refusal:?}");
    }
    let p = Program::compile(r#"!(a.b == "x" && c.contains("yz")) || d.startsWith("q")"#)
        .expect("compiles");
    assert_eq!(
        p.to_string(),
        r#"or(not(and(Eq(a.b, Str("x")), memmem(c, "yz"))), prefix(d, "q"))"#
    );
    let p = Program::compile("size(a.x) > 3 || 1 == int(b)").expect("compiles");
    assert_eq!(
        p.to_string(),
        "or(Gt(size(a.x), Int(3)), Eq(int(b), Int(1)))"
    );
    let v = super::ValueProgram::compile(r#"a.b > 80 ? c + "_x" : a.b == 1"#).expect("compiles");
    assert_eq!(
        v.to_string(),
        r#"cond(Gt(a.b, Int(80)), add(c, Str("_x")), Eq(a.b, Int(1)))"#
    );
}

/// A filter refuses a raw object whose last byte but white space isn't `}`,
/// after the byte order mark the byte entry points skip. Two objects in a row,
/// a stray comma and any other fault past the next `,`, `}` or `]` are errors
/// under `Options::whole_record` only, and a read up to the value otherwise.
/// A value with any other byte after it is an error either way.
#[test]
fn a_record_a_parser_rejects_is_an_error_not_a_pass() {
    use super::{EvalError, Options, Outcome, Program, ProgramSet, ValueProgram};

    let text = r#"a == "x""#;
    let ends = Program::compile(text).expect(text);
    let whole =
        Program::compile_with(text, &Options::default().with_whole_record(true)).expect(text);
    let torn = Outcome::Error(EvalError::Malformed);
    let (yes, missing) = (Outcome::True, Outcome::Error(EvalError::MissingRoot));
    // The record, what a read to the closing brace gives, and what a whole check gives.
    let rows: &[(&[u8], Outcome, Outcome)] = &[
        (br#"{"a":"x"}"#, yes, yes),
        (b" {\"a\":\"x\"}\r\n", yes, yes),
        (b"\xEF\xBB\xBF{\"a\":\"x\"}", yes, yes),
        (b"\xEF\xBB\xBF\xEF\xBB\xBF{\"a\":\"x\"}", missing, torn),
        (br#"{"a":"x",}"#, yes, torn),
        (br#"{"a":"x" "b":1}"#, torn, torn),
        (br#"{"a":"x""#, torn, torn),
        (br#"{"a":"x","#, torn, torn),
        (br#"{"a":"x"} trailing"#, torn, torn),
        (br#"{"a":"x"}{"a":"x"}"#, yes, torn),
        (b"\0{\"a\":\"x\"}", missing, torn),
        (b"{\"a\":\"x\",\"b\":\"\xff\"}", yes, torn),
    ];
    for (record, by_ends, by_whole) in rows {
        let shown = String::from_utf8_lossy(record);
        assert_eq!(&ends.eval(record), by_ends, "{shown}");
        assert_eq!(&whole.eval(record), by_whole, "whole {shown}");
        assert_eq!(ends.matches(record), *by_ends == yes, "{shown}");
    }

    let set = ProgramSet::compile(&[text, r#"a != "y""#], &Options::default()).expect("set");
    let mut out = Vec::new();
    set.matching(br#"{"a":"x"}"#, &mut out);
    assert_eq!(out, [0, 1]);
    set.matching(br#"{"a":"x""#, &mut out);
    assert!(out.is_empty(), "{out:?}");

    let value = ValueProgram::compile("a").expect("a");
    assert_eq!(
        value.eval(br#"{"a":"x"}"#),
        Ok(crate::sub::core::Value::Str("x".into()))
    );
    assert_eq!(value.eval(br#"{"a":"x""#), Err(EvalError::Malformed));
}

/// A transport's filters, one of them cel's, lowered with the options a
/// transport filter takes: `outcomes` gives each its position's outcome as it
/// gives alone, an error kind included, and `None` for the one refused. A field
/// that's missing is an error under `==` and `!=`, not false.
#[test]
fn a_sets_outcomes_are_each_filters_outcome_alone() {
    use super::{EvalError, Options, Outcome, Program, ProgramSet};

    let options = Options::default()
        .with_root_presence(true)
        .with_missing_parent_false(true);
    let texts = [
        r#"status == "drop_me""#,
        r#"tags == owner && source != "internal""#,
        r#"level == "debug""#,
        "severity > 3",
        r#"user.name != "svc""#,
    ];
    let set = ProgramSet::compile(&texts, &options).expect("the set compiles");
    assert_eq!(set.refused().len(), 1);
    assert_eq!(set.refused()[0].0, 1);
    let (yes, no) = (Some(Outcome::True), Some(Outcome::False));
    let error = |kind| Some(Outcome::Error(kind));
    let (missing, torn) = (error(EvalError::MissingRoot), error(EvalError::Malformed));
    let rows: [(&[u8], [Option<Outcome>; 5]); 6] = [
        (
            br#"{"status":"drop_me","severity":9}"#,
            [yes, None, missing, yes, missing],
        ),
        (
            br#"{"level":"debug","severity":"x"}"#,
            [missing, None, yes, error(EvalError::TypeMismatch), missing],
        ),
        (
            br#"{"severity":1,"user":{"name":"svc"}}"#,
            [missing, None, missing, no, no],
        ),
        (
            br#"{"user":"flat"}"#,
            [
                missing,
                None,
                missing,
                missing,
                error(EvalError::MissingField),
            ],
        ),
        (b"{}", [missing, None, missing, missing, missing]),
        (br#"{"status":"drop_me""#, [torn, None, torn, torn, torn]),
    ];
    let mut out = Vec::new();
    for (json, want) in rows {
        let on = String::from_utf8_lossy(json);
        set.outcomes(json, &mut out);
        assert_eq!(out, want, "{on}");
        let alone: Vec<Option<Outcome>> = texts
            .iter()
            .map(|t| {
                Program::compile_with(t, &options)
                    .ok()
                    .map(|p| p.eval(json))
            })
            .collect();
        assert_eq!(out, alone, "alone on {on}");
    }
}

/// Each filter of `set` on `json` as `each` gives it alone: its outcomes, and the
/// ones true as `matching`, `matching_in` and `first` list them.
fn holds_each_alone(
    set: &super::ProgramSet,
    reads: &Reads,
    json: &[u8],
    each: &[Option<super::Outcome>],
) {
    let on = String::from_utf8_lossy(json);
    let mut outcomes = Vec::new();
    set.outcomes(json, &mut outcomes);
    assert_eq!(outcomes, each, "{on}");
    let is_true = |i: &usize| each[*i] == Some(super::Outcome::True);
    let want: Vec<usize> = (0..each.len()).filter(is_true).collect();
    let mut out = Vec::new();
    set.matching(json, &mut out);
    assert_eq!(out, want, "matching on {on}");
    assert_eq!(set.first(json), want.first().copied(), "first on {on}");
    let mut frame = vec![None; reads.len()];
    let mut stage = reads.stage(crate::sub::expr::record::Json::new(json), &mut frame);
    set.matching_in(&mut stage, &mut out);
    assert_eq!(out, want, "matching_in on {on}");
}

/// A set gives a record that is closed with a fault inside it each filter's
/// outcome alone, though the set reads its paths together and a text reads its
/// own. The first case is one a byte change found: behind 64 `has()` probes
/// with `dotted_root_keys`, `b.x` read in a set was `Malformed` and read alone
/// was false.
#[test]
fn a_set_gives_a_record_with_a_fault_inside_each_outcome_alone() {
    use super::{EvalError, Options, Outcome, Program, ProgramSet};

    let probes: Vec<String> = (0..64).map(|i| format!("has(p{i})")).collect();
    let rows = [
        r#"b == "q""#,
        r#"b.x == "q""#,
        r#"b.x == """#,
        r#"b.x == "" || c == 1"#,
    ];
    let both = Options::default()
        .with_root_presence(true)
        .with_dotted_root_keys(true);
    let present = Options::default().with_root_presence(true);
    let records: [&[u8]; 3] = [
        br#"{"a":{},"z":"y"}"#,
        br#"{"b":{"x":"","y":""}}"#,
        br#"{"d":["1",2],"b":{"y":{"x":"q"},"x":""},"c":"q","e":-1.5}"#,
    ];
    let faulty: &[u8] = br#"{"b":{"x":"",#y":""}}"#;
    // The rows after the probes, on the minimal case.
    let want = [
        Some(Outcome::Error(EvalError::Malformed)),
        Some(Outcome::False),
        Some(Outcome::True),
        Some(Outcome::True),
    ];
    let texts: Vec<&str> = probes.iter().map(String::as_str).chain(rows).collect();
    let set = ProgramSet::compile(&texts, &both).expect("the set compiles");
    let mut out = Vec::new();
    set.outcomes(faulty, &mut out);
    assert_eq!(out[64..], want, "{}", String::from_utf8_lossy(faulty));

    // Every record one byte changed from `records`, under the mixes of options
    // a `has()` probe is read with, with and without the probes.
    // Two rows on two fields are read with no frame.
    let plain = [r#"b.x == """#, r#"c == "q""#];
    // Past the probes it's read step by step, which never sees a fault further on.
    let deep = [r#"b.x.y == "q""#];
    // `has()` reads a malformed field again on its own.
    let again = [r#"c < "" || !has(b.x)"#, r#"b.x == "q""#];
    // A change of `y` isn't UTF-8, and the 65th path leaves the set no plan.
    let below = [r#"a.c == "z""#, "!has(a.b)"];
    // `matches` stops at the first field that settles one of these.
    let stops = [
        r#"b.x == "" && c == "q""#,
        r#"b.x == "" && c == "q" && e < 0 && (has(b.y) || e == 1)"#,
        r#"b.x == "q" || c == "q" || e > 0"#,
        r#"c != "q" || has(b.y) || b.x != """#,
    ];
    for (options, lead, rows) in [
        (&Options::default(), 0, &rows[..]),
        (&Options::default(), 0, &plain),
        (&Options::default(), 0, &again),
        (&Options::default(), 0, &stops),
        (&both, 0, &stops),
        (&present, 0, &rows),
        (&present, 64, &rows),
        (&both, 0, &rows),
        (&both, 64, &rows),
        (&both, 64, &deep),
        (&both, 64, &below),
    ] {
        let texts: Vec<&str> = probes[..lead]
            .iter()
            .map(String::as_str)
            .chain(rows.iter().copied())
            .collect();
        let mut builder = Reads::builder();
        let set = ProgramSet::compile_in(&texts, options, &mut builder).expect("the set compiles");
        let reads = builder.build();
        let alone: Vec<Program> = texts
            .iter()
            .map(|t| Program::compile_with(t, options).expect(t))
            .collect();
        for record in records {
            for at in 0..record.len() {
                for change in [0x01_u8, 0x20, 0x7f, 0xff] {
                    let mut json = record.to_vec();
                    json[at] ^= change;
                    let each: Vec<Option<Outcome>> =
                        alone.iter().map(|p| Some(p.eval(&json))).collect();
                    holds_each_alone(&set, &reads, &json, &each);
                    for (p, outcome) in alone.iter().zip(&each) {
                        let on = String::from_utf8_lossy(&json);
                        assert_eq!(
                            p.matches(&json),
                            *outcome == Some(Outcome::True),
                            "{p} on {on}"
                        );
                    }
                }
            }
        }
    }
}

/// Records read through layers give a set each filter's outcome alone, though
/// they read a path at a time. A layer that isn't UTF-8 may not.
#[cfg(feature = "parse")]
#[test]
fn a_set_gives_a_layered_record_each_outcome_alone() {
    use super::{Options, Outcome, Program, ProgramSet};
    use crate::parse::Parsers;
    use crate::record::{LayerCache, LayerPlan};

    let chain = r#"ndjson > field("doc"):ndjson"#;
    let layers = LayerPlan::from_chain(chain, &Parsers::new()).unwrap();
    let texts = [
        r#"doc.b == "q""#,
        "doc.b.x == ''",
        r#"doc.b.x == "q" || doc.c == "q""#,
        "has(doc.b.y)",
    ];
    let alone: Vec<Program> = texts.iter().map(|t| Program::compile(t).unwrap()).collect();
    let mut builder = Reads::builder();
    let options = Options::default();
    let set = ProgramSet::compile_in(&texts, &options, &mut builder).unwrap();
    let reads = builder.build();
    let whole: &[u8] = br#"{"doc":"{\"b\":{\"x\":\"\",\"y\":\"\"},\"c\":\"q\"}"}"#;
    let faulty: &[u8] = br#"{"doc":"{\"b\":{\"x\":\"\",#y\":\"\"}}"}"#;
    let mut records = vec![faulty.to_vec()];
    for at in 0..whole.len() {
        for change in [0x01_u8, 0x20, 0x7f, 0xff] {
            let mut record = whole.to_vec();
            record[at] ^= change;
            records.push(record);
        }
    }
    let (mut outcomes, mut out, mut opened) = (Vec::new(), Vec::new(), 0);
    for record in &records {
        let cache = LayerCache::new();
        let Ok(layered) = layers.open(record, &cache) else {
            continue;
        };
        opened += 1;
        let on = String::from_utf8_lossy(record);
        let each: Vec<Option<Outcome>> =
            alone.iter().map(|p| Some(p.eval_record(layered))).collect();
        set.outcomes_record(layered, &mut outcomes);
        assert_eq!(outcomes, each, "{on}");
        let want: Vec<usize> = (0..each.len())
            .filter(|&i| each[i] == Some(Outcome::True))
            .collect();
        set.matching_record(layered, &mut out);
        assert_eq!(out, want, "matching on {on}");
        let first = set.first_record(layered);
        assert_eq!(first, want.first().copied(), "first on {on}");
        let mut frame = vec![None; reads.len()];
        set.matching_in(&mut reads.stage(layered, &mut frame), &mut out);
        assert_eq!(out, want, "matching_in on {on}");
    }
    assert!(opened > 100, "{opened}");
}

/// A value that fails to read runs alone only the filters that used it, one
/// read for the rows of an index, each program built when first needed.
#[cfg(feature = "expr-cel")]
#[test]
fn a_bad_value_runs_alone_only_the_filters_that_used_it() {
    use super::{Fallback, Options, Outcome, Program, ProgramSet};

    let mut texts = vec![
        "n == 5".to_owned(),
        r#"status == "x""#.to_owned(),
        r#"status == "y""#.to_owned(),
        "1 + n == 6".to_owned(),
    ];
    texts.extend((0..50).map(|i| format!("n > {i}")));
    let options = Options::default().with_fallback(Fallback::Cel);
    let set = ProgramSet::compile(&texts, &options).unwrap();
    let record: &[u8] = br#"{"n":5,"status":#}"#;
    assert_eq!(set.first(record), Some(0));
    assert_eq!(set.built(), [0_usize; 0]);
    let each: Vec<Option<Outcome>> = texts
        .iter()
        .map(|t| Some(Program::compile_with(t, &options).unwrap().eval(record)))
        .collect();
    let mut outcomes = Vec::new();
    set.outcomes(record, &mut outcomes);
    assert_eq!(outcomes, each);
    let want: Vec<usize> = (0..each.len())
        .filter(|&i| each[i] == Some(Outcome::True))
        .collect();
    let mut out = Vec::new();
    set.matching(record, &mut out);
    assert_eq!(out, want);
    assert_eq!(set.built(), [1]);

    // The first true filter is found past one the bad value fails.
    let set = ProgramSet::compile(&[r#"status == "x""#, "n > 0"], &options).unwrap();
    assert_eq!(set.first(record), Some(1));
}

/// `matches` reads every term of a filter with more of them than it keeps bits
/// for, and more `has()` probes than the plan reads at once.
#[test]
fn matches_holds_where_eval_is_true_past_64_terms() {
    use super::{Options, Outcome, Program};

    let present = Options::default().with_root_presence(true);
    let record = |without: usize| {
        let keys = (0..70).filter(|&i| i != without);
        let members: Vec<String> = keys.map(|i| format!(r#""p{i}":1"#)).collect();
        format!("{{{}}}", members.join(","))
    };
    for (op, whole, one_short) in [(" && ", true, false), (" || ", true, true)] {
        let terms: Vec<String> = (0..70).map(|i| format!("has(p{i})")).collect();
        let p = Program::compile_with(&terms.join(op), &present).expect("lowers");
        for (without, want) in (0..70).map(|i| (i, one_short)).chain([(70, whole)]) {
            let json = record(without);
            assert_eq!(p.matches(json.as_bytes()), want, "{op} without {without}");
            assert_eq!(p.eval(json.as_bytes()) == Outcome::True, want);
        }
        assert!(!p.matches(b"{}"), "{op}");
    }
}

/// A set takes in a filter past `MAX_FIELDS` paths, which `Program::compile_with`
/// refuses, and gives its outcome alone as it does one at `MAX_FIELDS`. Both
/// hold on a record with a fault inside and under a plan with no probe left.
#[test]
fn a_set_runs_a_filter_past_the_public_cap_alone() {
    use super::{EvalError, MAX_FIELDS, MAX_SET_FIELDS, Options, Outcome, Program, ProgramSet};

    // `b.x` leads, so a record where it isn't "q" is false there and read alone
    // never gets to the fields after it.
    let text = |slots: usize| {
        let fields: Vec<String> = (0..slots - 2).map(|i| format!(r#"f{i} == "q""#)).collect();
        format!(r#"b.x == "q" && {}"#, fields.join(" && "))
    };
    let record = |x: &str, quote: &str| {
        let fields: Vec<String> = (0..MAX_FIELDS).map(|i| format!(r#""f{i}":"q""#)).collect();
        format!(r#"{{"b":{{"x":"{x}",{quote}y":""}},{}}}"#, fields.join(","))
    };
    let options = Options::default()
        .with_root_presence(true)
        .with_dotted_root_keys(true);
    let (small, past) = (text(MAX_FIELDS), text(MAX_FIELDS + 1));
    // Reads all of `b`, so a fault inside it is a fault in the shared read.
    let whole_b = r#"b == "q""#;
    let public = Program::compile_with(&small, &options).expect("a filter at MAX_FIELDS");
    assert!(Program::compile_with(&past, &options).is_err());

    let malformed = Outcome::Error(EvalError::Malformed);
    let rows = [
        ("q", "\"", [Outcome::True; 2]),
        ("", "\"", [Outcome::False; 2]),
        ("", "#", [Outcome::False; 2]),
        ("q", "#", [malformed; 2]),
    ];
    let pads: Vec<String> = (0..MAX_SET_FIELDS).map(|i| format!("has(p{i})")).collect();
    // Without the pads a record's fault sends the set to each filter alone,
    // and with them `b.x` has no probe, so any record that isn't whole does.
    for lead in [0, MAX_SET_FIELDS] {
        let texts: Vec<&str> = pads[..lead]
            .iter()
            .map(String::as_str)
            .chain([small.as_str(), past.as_str(), whole_b])
            .collect();
        let mut builder = Reads::builder();
        let set = ProgramSet::compile_in(&texts, &options, &mut builder).expect("the set compiles");
        let reads = builder.build();
        assert_eq!(set.refused().len(), 0);
        let alone: Vec<Program> = texts
            .iter()
            .map(|t| Program::compile_capped(t, &options, MAX_SET_FIELDS).expect(t))
            .collect();
        let mut out = Vec::new();
        for (x, quote, want) in rows {
            let json = record(x, quote);
            set.outcomes(json.as_bytes(), &mut out);
            assert_eq!(
                out[lead..lead + 2],
                want.map(Some),
                "{lead} probes on {json}"
            );
        }
        // Every record one byte changed from a whole one.
        for x in ["q", ""] {
            let whole = record(x, "\"").into_bytes();
            for at in 0..whole.len() {
                for change in [0x01_u8, 0x20, 0x7f, 0xff] {
                    let mut json = whole.clone();
                    json[at] ^= change;
                    let each: Vec<Option<Outcome>> =
                        alone.iter().map(|p| Some(p.eval(&json))).collect();
                    holds_each_alone(&set, &reads, &json, &each);
                    assert_eq!(each[lead], Some(public.eval(&json)), "{lead} probes");
                }
            }
        }
    }
}

/// cel builds a `matches()` pattern with the regex crate, which refuses one
/// whose compiled size passes its limit. A pattern grippo accepted and cel
/// refused would run here and fail there.
#[test]
fn matches_refuses_a_pattern_cels_regex_finds_too_large() {
    let options = super::Options::default().with_allow_regex(true);
    let patterns = [
        r"(?:\pL{100}){100}",
        r"\pL{50000}",
        r"(?:\w{500}){500}",
        r"[a-z]{100000}",
        r"(?:a{1000}){1000}",
        r"[a-c]{20}",
    ];
    let mut too_large = 0;
    for pattern in patterns {
        let text = format!(r#"msg.matches("{}")"#, pattern.replace('\\', r"\\"));
        let ours = super::Program::compile_with(&text, &options);
        if regex::Regex::new(pattern).is_err() {
            too_large += 1;
            assert!(ours.is_err(), "{pattern} compiled here and not in cel");
        } else {
            assert!(ours.is_ok(), "{pattern} is refused here and built in cel");
        }
    }
    assert!(too_large > 0, "no pattern passed the regex size limit");
}

/// Past 64 probes of root keys holding a dot, cel's reads still give each
/// root key its own value: a slot's guards hold one bit a probe.
#[cfg(feature = "expr-cel")]
#[test]
fn fallback_past_64_dotted_probes() {
    use super::{Engine, Fallback, Options, Outcome, Program};
    let text = (0..65)
        .map(|i| format!("a{i}.b == 1"))
        .collect::<Vec<_>>()
        .join(" || ");
    let options = Options::default()
        .with_fallback(Fallback::Cel)
        .with_dotted_root_keys(true);
    let program = Program::compile_with(&text, &options).expect("cel compiles it");
    assert_eq!(program.engine(), Engine::Cel);
    for record in [
        br#"{"a64.b":1,"a0":{"b":5}}"#.as_slice(),
        br#"{"a63.b":1,"a0":{"b":5}}"#,
        br#"{"a0":{"b":1}}"#,
    ] {
        assert_eq!(program.eval(record), Outcome::True, "{record:?}");
    }
}
