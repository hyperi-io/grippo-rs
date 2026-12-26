// Project:   grippo
// File:      crates/grippo/src/sub/expr/classify.rs
// Purpose:   The error class of each evaluation error and refusal
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#[cfg(test)]
mod tests {
    use crate::sub::core::{Classify, ErrorClass};

    use crate::sub::expr::expr::{EvalError, Fallback, Options, Program, ProgramSet, ValueProgram};

    #[test]
    fn each_eval_error_has_its_class() {
        let rows = [
            (EvalError::MissingRoot, ErrorClass::Missing),
            (EvalError::MissingField, ErrorClass::Missing),
            (EvalError::TypeMismatch, ErrorClass::Type),
            (EvalError::Malformed, ErrorClass::Malformed),
            (EvalError::Overflow, ErrorClass::Range),
            (EvalError::Conversion, ErrorClass::Malformed),
            (EvalError::OutOfRange, ErrorClass::Range),
            (EvalError::Undeclared, ErrorClass::Refused),
            (EvalError::Function, ErrorClass::Malformed),
            (EvalError::DuplicateKey, ErrorClass::Refused),
            (EvalError::Other, ErrorClass::External),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error:?}");
        }
    }

    /// Every evaluation error reads as text and is a `std::error::Error`.
    #[test]
    fn each_eval_error_displays() {
        let rows = [
            (EvalError::MissingRoot, "a root field is absent"),
            (
                EvalError::MissingField,
                "a key is absent, or a step reads into a non-object",
            ),
            (
                EvalError::TypeMismatch,
                "an operator or method met a value of a type it doesn't take",
            ),
            (
                EvalError::Malformed,
                "the record is malformed where a field was read",
            ),
            (EvalError::Overflow, "a result is past its type's range"),
            (
                EvalError::Conversion,
                "a conversion met a string that isn't its number",
            ),
            (
                EvalError::OutOfRange,
                "a division by zero, an index past a list's end or a double with no JSON number",
            ),
            (
                EvalError::Undeclared,
                "a function or variable cel's environment doesn't declare",
            ),
            (EvalError::Function, "a function failed"),
            (
                EvalError::DuplicateKey,
                "a map holds two keys that are one key",
            ),
            (
                EvalError::Other,
                "cel raised an error grippo reads no further",
            ),
        ];
        for (error, text) in rows {
            assert_eq!(error.to_string(), text, "{error:?}");
            let boxed: Box<dyn std::error::Error> = Box::new(error);
            assert_eq!(boxed.to_string(), text, "{error:?}");
        }
    }

    /// Text that isn't an expression is malformed, and a form outside the
    /// subset is refused.
    #[test]
    fn a_refusal_carries_its_class() {
        let malformed = Program::compile("a == \"").expect_err("unclosed string");
        assert_eq!(malformed.class(), ErrorClass::Malformed);
        let refused = Program::compile("a + b == c").expect_err("arithmetic");
        assert_eq!(refused.class(), ErrorClass::Refused);
    }

    /// A syntax error is malformed and a nesting limit is a limit, whether
    /// the cel fallback is on or not, and whichever entry point compiles it.
    #[test]
    fn a_refusal_has_one_class_with_or_without_the_fallback() {
        // cel's parser needs more than a test thread's stack near its nesting limit.
        std::thread::Builder::new()
            .stack_size(256 << 20)
            .spawn(one_class_either_way)
            .unwrap()
            .join()
            .unwrap();
    }

    fn one_class_either_way() {
        let deep = format!("{}a == 1{}", "(".repeat(120), ")".repeat(120));
        let long_sum = format!("a{}", " + a".repeat(120));
        let rows = [
            ("(true", ErrorClass::Malformed),
            ("", ErrorClass::Malformed),
            ("   ", ErrorClass::Malformed),
            ("a ==", ErrorClass::Malformed),
            ("a == 1 &&", ErrorClass::Malformed),
            ("!", ErrorClass::Malformed),
            ("a.b.", ErrorClass::Malformed),
            ("a in [1,", ErrorClass::Malformed),
            ("has(a.b", ErrorClass::Malformed),
            ("a.startsWith(", ErrorClass::Malformed),
            ("size(", ErrorClass::Malformed),
            ("a[\"b\"", ErrorClass::Malformed),
            ("a[\"b\"] == 1 && c[", ErrorClass::Malformed),
            ("has(a[\"b\"", ErrorClass::Malformed),
            ("a[0", ErrorClass::Malformed),
            (deep.as_str(), ErrorClass::Limit),
        ];
        let refuse = Options::default();
        let cel = Options {
            fallback: Fallback::Cel,
            ..Options::default()
        };
        for options in [&refuse, &cel] {
            for (text, class) in &rows {
                let got = Program::compile_with(text, options).expect_err(text);
                assert_eq!(got.class(), *class, "{text:?} {:?}", options.fallback);
                let set = ProgramSet::compile(&[text], options).expect("one text");
                assert_eq!(set.refused()[0].1.class(), *class, "set {text:?}");
            }
            for (text, class) in [
                ("(1", ErrorClass::Malformed),
                ("a ==", ErrorClass::Malformed),
                ("a == 1 ? b : c ==", ErrorClass::Malformed),
                ("a == 1 ? 1", ErrorClass::Malformed),
                ("a +", ErrorClass::Malformed),
                ("a[\"b\"", ErrorClass::Malformed),
                ("a == 1 ? b[\"c\"", ErrorClass::Malformed),
                (long_sum.as_str(), ErrorClass::Limit),
            ] {
                let got = ValueProgram::compile_with(text, options).expect_err(text);
                assert_eq!(got.class(), class, "value {text:?} {:?}", options.fallback);
                // cel's parser may class the refusal over the lowering's own.
                if class == ErrorClass::Malformed {
                    assert_eq!(got.kind, class, "lowering of value {text:?}");
                }
            }
            // A syntax error past where the lowering stops reading is cel's
            // to class.
            #[cfg(feature = "expr-cel")]
            for text in [
                "(true true)",
                "a == 1 b == 2",
                "a in [1 2]",
                "a ? 1 2",
                r#"true "Syntax error: OtherError(""#,
                r#"true "Recursion limit of 96 exceeded 0X""#,
            ] {
                let got = Program::compile_with(text, options).expect_err(text);
                assert_eq!(
                    got.class(),
                    ErrorClass::Malformed,
                    "{text:?} {:?}",
                    options.fallback
                );
                let set = ProgramSet::compile(&[text], options).expect("one text");
                assert_eq!(
                    set.refused()[0].1.class(),
                    ErrorClass::Malformed,
                    "set {text:?}"
                );
                let got = ValueProgram::compile_with(text, options).expect_err(text);
                assert_eq!(got.class(), ErrorClass::Malformed, "value {text:?}");
            }
        }
        // Whichever engine refuses it, a call that needs a regex is named by its span.
        for text in [
            r#"true && a.matches("x")"#,
            r#"true && matches(a, "x")"#,
            r#"true && a.b.matches("x") ? 1 : 2"#,
            r#"a == "matches" && b.matches("x")"#,
        ] {
            // Without `expr-cel` the fallback's refusal is of the whole text.
            let engines = 1 + usize::from(cfg!(feature = "expr-cel"));
            for options in &[&refuse, &cel][..engines] {
                let got = ValueProgram::compile_with(text, options).expect_err(text);
                assert_eq!(got.class(), ErrorClass::Refused, "{text}");
                let call = text.rfind("matches(").unwrap();
                assert_eq!(
                    got.span(),
                    call..call + "matches".len(),
                    "{text} {:?}",
                    options.fallback
                );
            }
        }
        for text in ["a + b == c", "a == b", "a.size() == 1 ? 1 : 2", "a[0] == 1"] {
            let got = Program::compile_with(text, &refuse).expect_err(text);
            assert_eq!(got.class(), ErrorClass::Refused, "{text:?}");
        }
        // A literal matches() pattern the lowering can't build is refused,
        // so cel runs it under the fallback.
        let regex = Options::default().with_allow_regex(true);
        for text in [r#"a.matches("(")"#, r#"a.matches("\\w{5000}")"#] {
            let got = Program::compile_with(text, &regex).expect_err(text);
            assert_eq!(got.class(), ErrorClass::Refused, "{text}");
            let set = ProgramSet::compile(&[text], &regex).expect("one text");
            assert_eq!(
                set.refused()[0].1.class(),
                ErrorClass::Refused,
                "set {text}"
            );
            let value = format!("{text} ? 1 : 2");
            let got = ValueProgram::compile_with(&value, &regex).expect_err(text);
            assert_eq!(got.class(), ErrorClass::Refused, "value {text}");
        }
    }

    /// Every CEL conformance line cel's parser rejects, and each line with its
    /// first `&&`, `||`, `==` or `,` dropped, has one class with or without the
    /// fallback, from every entry point.
    #[cfg(feature = "expr-cel")]
    #[test]
    fn a_conformance_syntax_error_has_one_class() {
        // cel's parser needs more than a test thread's stack on the nested conformance lines.
        std::thread::Builder::new()
            .stack_size(256 << 20)
            .spawn(conformance_syntax_errors)
            .unwrap()
            .join()
            .unwrap();
    }

    #[cfg(feature = "expr-cel")]
    fn conformance_syntax_errors() {
        let refuse = Options::default().with_allow_regex(true);
        let cel = Options::default()
            .with_allow_regex(true)
            .with_fallback(Fallback::Cel);
        let mut wrong = Vec::new();
        let mut rejected = 0;
        crate::sub::expr::shared_tests::corpus::for_each_record("cel", |r| {
            let Ok(line) = std::str::from_utf8(r.bytes) else {
                return;
            };
            let first = [" && ", " || ", " == ", ", "]
                .iter()
                .filter_map(|op| line.find(op).map(|at| (at, op.len())))
                .min();
            let cut = first.map(|(at, len)| format!("{} {}", &line[..at], &line[at + len..]));
            for text in std::iter::once(line.to_owned()).chain(cut) {
                if crate::sub::expr::expr::cel_parse(&text).is_ok() {
                    continue;
                }
                rejected += 1;
                let set = |options: &Options| {
                    let set = ProgramSet::compile(&[text.as_str()], options).expect("one text");
                    set.refused().first().map(|(_, r)| r.class())
                };
                let classes = [
                    Program::compile_with(&text, &refuse)
                        .err()
                        .map(|r| r.class()),
                    Program::compile_with(&text, &cel).err().map(|r| r.class()),
                    set(&refuse),
                    set(&cel),
                    ValueProgram::compile_with(&text, &refuse)
                        .err()
                        .map(|r| r.class()),
                    ValueProgram::compile_with(&text, &cel)
                        .err()
                        .map(|r| r.class()),
                ];
                let first = classes[0];
                if !matches!(first, Some(ErrorClass::Malformed | ErrorClass::Limit))
                    || classes.iter().any(|c| *c != first)
                {
                    wrong.push(format!("{}:{} {text:?}: {classes:?}", r.file, r.line));
                }
            }
        });
        assert!(wrong.is_empty(), "{wrong:#?}");
        assert!(rejected >= 50, "{rejected}");
    }

    /// A refusal is final, Malformed or Limit, only for text cel rejects too,
    /// so nothing cel compiles is kept from the fallback.
    #[cfg(feature = "expr-cel")]
    #[test]
    fn a_final_refusal_is_text_cel_rejects() {
        // cel's parser needs more than a test thread's stack near its nesting limit.
        std::thread::Builder::new()
            .stack_size(256 << 20)
            .spawn(final_only_where_cel_rejects)
            .unwrap()
            .join()
            .unwrap();
    }

    #[cfg(feature = "expr-cel")]
    fn final_only_where_cel_rejects() {
        let deep = format!("{}a == 1{}", "(".repeat(120), ")".repeat(120));
        let long_sum = format!("a{}", " + a".repeat(120));
        let filters = [
            // The lexer.
            r#"a == "abc"#,
            "a == \"a\nb\"",
            r#"a == "\z""#,
            r#"a == "\u00""#,
            r#"a == "\ud800""#,
            r#"a == "abc\"#,
            "a.` == 1",
            "a.`b c` == 1",
            "a == 9223372036854775807",
            "a == 9223372036854775808",
            "a == -9223372036854775808",
            "a == - 9223372036854775808",
            "a == -9223372036854775809",
            "a == -0",
            "a == 0x7fffffffffffffff",
            "a == 0x8000000000000000",
            "a == -0x8000000000000000",
            "a == -0x8000000000000001",
            "a == 0x",
            "a == 18446744073709551615u",
            "a == 18446744073709551616u",
            "a == 0xffffffffffffffffu",
            "a == 0x10000000000000000u",
            "a == -1u",
            "a == 1e999",
            "a == 1.5e",
            // Text that ends where a token is needed.
            "",
            "(true",
            "a ==",
            "a == 1 &&",
            "!",
            "a.b.",
            "a in [1,",
            "has(a.b",
            "a.startsWith(",
            "size(",
            r#"a["b""#,
            "a[0",
            r#"a["b"] == 1 && c["#,
            // matches() with a pattern the lowering can't build.
            r#"a.matches("(")"#,
            r#"a.matches("\\w{5000}")"#,
            // Nesting.
            deep.as_str(),
        ];
        let values = [
            "(1",
            "a == 1 ? 1",
            "a +",
            r#"a["b""#,
            long_sum.as_str(),
            "-9223372036854775808",
        ];
        let refuse = Options::default().with_allow_regex(true);
        let cel = Options::default()
            .with_allow_regex(true)
            .with_fallback(Fallback::Cel);
        let mut wrong = Vec::new();
        for text in filters {
            let compiles = crate::sub::expr::expr::cel_parse(text).is_ok();
            let lowered = Program::compile_with(text, &refuse);
            if let Err(r) = &lowered
                && r.class() != ErrorClass::Refused
                && compiles
            {
                wrong.push(format!("{text:?}: {:?}, cel compiles it", r.class()));
            }
            if compiles && Program::compile_with(text, &cel).is_err() {
                wrong.push(format!("{text:?}: no program with the fallback"));
            }
            let set = ProgramSet::compile(&[text], &cel).expect("one text");
            if compiles && !set.refused().is_empty() {
                wrong.push(format!("{text:?}: the set refuses it with the fallback"));
            }
        }
        for text in values {
            let compiles = crate::sub::expr::expr::cel_parse(text).is_ok();
            if let Err(r) = ValueProgram::compile_with(text, &refuse)
                && r.class() != ErrorClass::Refused
                && compiles
            {
                wrong.push(format!("value {text:?}: {:?}, cel compiles it", r.class()));
            }
            if compiles && ValueProgram::compile_with(text, &cel).is_err() {
                wrong.push(format!("value {text:?}: no program with the fallback"));
            }
        }
        wrong.extend(each_engine_takes_what_cel_takes(&refuse, &cel));
        assert!(wrong.is_empty(), "{wrong:#?}");
        // A branch cel never takes doesn't build its pattern.
        for (text, want) in [
            (r#"true || a.matches("(")"#, true),
            (r#"false && a.matches("(")"#, false),
        ] {
            let p = Program::compile_with(text, &cel).expect(text);
            assert_eq!(p.matches(b"{}"), want, "{text}");
        }
        let value = ValueProgram::compile_with(r#"true ? 1 : a.matches("\\w{5000}")"#, &cel)
            .expect("the ternary");
        assert_eq!(value.eval(b"{}"), Ok(crate::sub::expr::expr::Value::Int(1)));
        // The lowering reads the boundaries cel reads.
        for (text, record) in [
            ("a == -9223372036854775808", r#"{"a":-9223372036854775808}"#),
            ("a == -0", r#"{"a":0}"#),
            ("a == 0x7fffffffffffffff", r#"{"a":9223372036854775807}"#),
            (
                "a == 18446744073709551615u",
                r#"{"a":18446744073709551615}"#,
            ),
            ("a == 0xffffffffffffffffu", r#"{"a":18446744073709551615}"#),
        ] {
            let p = Program::compile(text).expect(text);
            assert!(p.matches(record.as_bytes()), "{text}");
            let set = ProgramSet::compile(&[text], &Options::default()).expect(text);
            assert!(set.refused().is_empty(), "set {text}");
        }
        let min = ValueProgram::compile("-9223372036854775808").expect("i64::MIN");
        assert_eq!(
            min.eval(b"{}"),
            Ok(crate::sub::expr::expr::Value::Int(i64::MIN))
        );
    }

    /// Each engine takes exactly the text cel takes around whitespace, which
    /// is cel's five bytes, and what cel rejects is a Malformed refusal with
    /// the fallback. A backtick-quoted name, a field wherever a plain name is
    /// one, has its own table in `quoted_and_type_names_read_fields_on_both_engines`.
    #[cfg(feature = "expr-cel")]
    fn each_engine_takes_what_cel_takes(refuse: &Options, cel: &Options) -> Vec<String> {
        let spaces: Vec<String> = (0_u8..=0x20)
            .chain([0x7f])
            .map(char::from)
            .chain(['\u{85}', '\u{a0}', '\u{2028}', '\u{3000}', '\u{feff}'])
            .flat_map(|c| [format!("a{c}== 1"), format!("a =={c}1")])
            .collect();
        let mut wrong = Vec::new();
        for text in &spaces {
            let (lowered, fallback) = (refuse, cel);
            let compiles = crate::sub::expr::expr::cel_parse(text).is_ok();
            if Program::compile_with(text, lowered).is_ok() && !compiles {
                wrong.push(format!("{text:?}: lowers, but cel rejects it"));
            }
            match Program::compile_with(text, fallback) {
                Ok(_) if !compiles => {
                    wrong.push(format!("{text:?}: runs with the fallback, cel rejects it"));
                }
                Err(r) if compiles => {
                    wrong.push(format!("{text:?}: {:?}, cel compiles it", r.class()));
                }
                Err(r) if r.class() != ErrorClass::Malformed => {
                    wrong.push(format!("{text:?}: {:?} where cel rejects it", r.class()));
                }
                _ => {}
            }
        }
        wrong
    }

    /// For each construct, the deepest text cel 0.16.1 accepts compiles with
    /// the fallback, and one level deeper is a Limit refusal, as cel rejects it.
    #[cfg(feature = "expr-cel")]
    #[test]
    fn the_nesting_limit_is_cels_for_each_construct() {
        // cel's parser needs more than a test thread's stack near its nesting limit.
        std::thread::Builder::new()
            .stack_size(256 << 20)
            .spawn(nesting_as_cel_counts_it)
            .unwrap()
            .join()
            .unwrap();
    }

    #[cfg(feature = "expr-cel")]
    #[allow(clippy::too_many_lines, reason = "one boundary pair a construct")]
    fn nesting_as_cel_counts_it() {
        let dots = |n: usize| format!("a{}", ".b".repeat(n));
        let brackets = |n: usize| format!("a{}", r#"["b"]"#.repeat(n));
        let parens = |n: usize, inner: &str| format!("{}{inner}{}", "(".repeat(n), ")".repeat(n));
        let ternaries = |n: usize| format!("{}0", "a == 1 ? 1 : ".repeat(n));
        let sum = |n: usize| format!("a{}", " + a".repeat(n));
        // (construct, value expression, text at cel's limit, one level deeper)
        let pairs: Vec<(&str, bool, String, String)> = vec![
            ("select, value", true, dots(96), dots(97)),
            (
                "select, filter",
                false,
                format!("{} == 1", dots(95)),
                format!("{} == 1", dots(96)),
            ),
            ("index, value", true, brackets(96), brackets(97)),
            (
                "index, filter",
                false,
                format!("{} == 1", brackets(95)),
                format!("{} == 1", brackets(96)),
            ),
            (
                "global size()",
                false,
                format!("size({}) == 1", dots(95)),
                format!("size({}) == 1", dots(96)),
            ),
            (
                "global size(), value",
                true,
                format!("size({}) == 1", dots(95)),
                format!("size({}) == 1", dots(96)),
            ),
            (
                "receiver size()",
                false,
                format!("{}.size() == 1", dots(94)),
                format!("{}.size() == 1", dots(95)),
            ),
            (
                "global int()",
                false,
                format!("int({}) == 1", dots(95)),
                format!("int({}) == 1", dots(96)),
            ),
            (
                "has()",
                false,
                format!("has({})", dots(96)),
                format!("has({})", dots(97)),
            ),
            (
                "method",
                false,
                format!("{}.startsWith(\"x\")", dots(95)),
                format!("{}.startsWith(\"x\")", dots(96)),
            ),
            (
                "global matches()",
                false,
                format!("matches({}, \"x\")", dots(96)),
                format!("matches({}, \"x\")", dots(97)),
            ),
            (
                "in",
                false,
                format!("{} in [1]", dots(95)),
                format!("{} in [1]", dots(96)),
            ),
            ("ternary", true, ternaries(95), ternaries(96)),
            ("plus", true, sum(96), sum(97)),
            ("parens", false, parens(95, "a == 1"), parens(96, "a == 1")),
            (
                "parens, global call",
                false,
                parens(94, "size(a) == 1"),
                parens(95, "size(a) == 1"),
            ),
            (
                "parens, index",
                false,
                parens(94, r#"a["b"] == 1"#),
                parens(95, r#"a["b"] == 1"#),
            ),
            (
                "parens, method",
                false,
                parens(94, r#"a.startsWith("x")"#),
                parens(95, r#"a.startsWith("x")"#),
            ),
            (
                "parens, in",
                false,
                parens(94, "a in [1]"),
                parens(95, "a in [1]"),
            ),
            (
                "parens, global matches()",
                false,
                parens(94, r#"matches(a, "x")"#),
                parens(95, r#"matches(a, "x")"#),
            ),
            (
                "parens, global matches() of an index",
                false,
                parens(93, r#"matches(a["b"], "x")"#),
                parens(94, r#"matches(a["b"], "x")"#),
            ),
            (
                "parens, has() of an index",
                false,
                parens(93, r#"has(a["b"].c)"#),
                parens(94, r#"has(a["b"].c)"#),
            ),
            ("parens, value", true, parens(95, "a"), parens(96, "a")),
            (
                "not and parens",
                false,
                format!("{}a == 1{}", "!(".repeat(95), ")".repeat(95)),
                format!("{}a == 1{}", "!(".repeat(96), ")".repeat(96)),
            ),
        ];
        let refuse = Options::default().with_allow_regex(true);
        let cel = refuse.clone().with_fallback(Fallback::Cel);
        let mut wrong = Vec::new();
        for (name, value, ok, deeper) in &pairs {
            if cel::Program::compile(ok).is_err() {
                wrong.push(format!("{name}: cel rejects the limit text"));
            }
            if cel::Program::compile(deeper).is_ok() {
                wrong.push(format!("{name}: cel accepts the deeper text"));
            }
            let compiled = if *value {
                ValueProgram::compile_with(ok, &cel).map(|_| ())
            } else {
                Program::compile_with(ok, &cel).map(|_| ())
            };
            if let Err(r) = compiled {
                wrong.push(format!(
                    "{name}: the limit text doesn't compile: {:?}",
                    r.class()
                ));
            }
            for options in [&refuse, &cel] {
                let got = if *value {
                    ValueProgram::compile_with(deeper, options).map(|_| ())
                } else {
                    Program::compile_with(deeper, options).map(|_| ())
                };
                match got {
                    Err(r) if r.class() == ErrorClass::Limit => {}
                    other => wrong.push(format!(
                        "{name}: the deeper text is {:?} with {:?}",
                        other.map_err(|r| r.class()),
                        options.fallback
                    )),
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        // `||` and `&&` chains, `!` runs and ternary conditions add no level.
        let ors = format!("a == 1{}", " || a == 1".repeat(500));
        let nots = format!("{}has(a.b)", "!".repeat(500));
        for text in [ors.as_str(), nots.as_str()] {
            assert!(cel::Program::compile(text).is_ok());
            assert!(Program::compile_with(text, &refuse).is_ok());
        }
    }

    #[cfg(feature = "expr-cel")]
    type Form = fn(usize) -> String;

    /// Forms the lowering refuses, nested in brackets: each runs on cel.
    #[cfg(feature = "expr-cel")]
    const BRACKETED: [(&str, Form); 7] = [
        ("list", |n| {
            format!("size({}1{}) == 1", "[".repeat(n), "]".repeat(n))
        }),
        ("empty list", |n| {
            format!("size({}{}) == 1", "[".repeat(n), "]".repeat(n))
        }),
        ("map", |n| {
            format!("size({}1{}) == 1", r#"{"k": "#.repeat(n), "}".repeat(n))
        }),
        ("call", |n| {
            format!("{}1{} == 1", "f(".repeat(n), ")".repeat(n))
        }),
        ("empty call", |n| {
            format!("{}{} == 1", "f(".repeat(n), ")".repeat(n))
        }),
        ("macro", |n| {
            format!("{}true{}", "[1].exists(x, ".repeat(n), ")".repeat(n))
        }),
        ("index", |n| {
            format!("a{}0{} == 1", "[a".repeat(n), "]".repeat(n))
        }),
    ];

    /// Bracketed text past cel's nesting limit is a Limit refusal before
    /// cel's parser runs, on a 1 MiB thread, and text cel compiles compiles.
    #[cfg(feature = "expr-cel")]
    #[test]
    fn deep_refused_text_is_refused_before_cel() {
        // cel's parser needs more than an unoptimised thread's 2 MiB at its limit.
        std::thread::Builder::new()
            .stack_size(256 << 20)
            .spawn(at_cels_limit)
            .unwrap()
            .join()
            .unwrap();
        std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(past_cels_limit)
            .unwrap()
            .join()
            .unwrap();
    }

    #[cfg(feature = "expr-cel")]
    fn fallback() -> Options {
        Options {
            fallback: Fallback::Cel,
            ..Options::default()
        }
    }

    /// Near cel's limit, grippo compiles what cel compiles, and gives Limit
    /// for the rest.
    #[cfg(feature = "expr-cel")]
    fn at_cels_limit() {
        let mut wrong = Vec::new();
        for (name, form) in BRACKETED {
            let mut took = Vec::new();
            for n in 90..=100 {
                let text = form(n);
                let compiles = crate::sub::expr::expr::cel_parse(&text).is_ok();
                took.push(compiles);
                match (Program::compile_with(&text, &fallback()), compiles) {
                    (Ok(_), true) => {}
                    (Err(r), false) if r.class() == ErrorClass::Limit => {}
                    (got, _) => wrong.push(format!(
                        "{name} {n} deep: cel compiles it {compiles}, grippo {:?}",
                        got.map(|_| ()).map_err(|r| r.class())
                    )),
                }
            }
            if !(took.contains(&true) && took.contains(&false)) {
                wrong.push(format!("{name}: cel's limit is outside 90 to 100"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Past cel's limit, a Limit refusal comes before cel's parser runs, with
    /// the fallback or without.
    #[cfg(feature = "expr-cel")]
    fn past_cels_limit() {
        let mut wrong = Vec::new();
        for (name, form) in BRACKETED {
            for n in [97, 98, 1_000, 100_000] {
                for options in [fallback(), Options::default()] {
                    match Program::compile_with(&form(n), &options) {
                        Err(r) if r.class() == ErrorClass::Limit => {}
                        got => wrong.push(format!(
                            "{name} {n} deep, {:?}: {:?}",
                            options.fallback,
                            got.map(|_| ()).map_err(|r| r.class())
                        )),
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
