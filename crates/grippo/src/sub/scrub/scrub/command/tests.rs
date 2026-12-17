// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/command/tests.rs
// Purpose:   Tests for masking passwords in command lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::ops::{Range, RangeInclusive};

use super::super::config::CommandSpec;
use super::super::rule::compile;
use super::super::tests::{opt_in_rule, scrubs_in_linear_time};
use super::super::{
    BUNDLED, FindKind, GITLEAKS, HashKey, Redaction, RuleConfig, RuleSpec, ScrubRules, Scrubber,
};
use super::{CommandRule, CommandScan, LineHead};
use crate::sub::strmatch::strmatch::dense::Deferred;

/// The two `net` commands that take a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Net {
    Use,
    User,
}

impl Net {
    fn id(self) -> &'static str {
        match self {
            Self::Use => "windows-net-use-password",
            Self::User => "windows-net-user-password",
        }
    }

    fn spec(self) -> CommandSpec {
        let programs = vec!["net".to_owned(), "net1".to_owned()];
        match self {
            Self::Use => CommandSpec {
                programs,
                subcommand: "use".to_owned(),
                after_unc: true,
                after_switch: vec!["user".to_owned(), "u".to_owned()],
                ..CommandSpec::default()
            },
            Self::User => CommandSpec {
                programs,
                subcommand: "user".to_owned(),
                argument: Some(2),
                ..CommandSpec::default()
            },
        }
    }

    /// The built-in opt-in rule.
    fn rule(self) -> RuleSpec {
        RuleSpec::opt_in(self.id()).unwrap()
    }

    /// A scrubber with this rule alone.
    fn alone(self) -> Scrubber {
        let mut config = RuleConfig::default();
        config.rules.push(self.rule());
        Scrubber::new(&config).unwrap()
    }

    /// The bundled rules and this one.
    fn bundled(self) -> Scrubber {
        let mut config = RuleConfig::from_toml(GITLEAKS).unwrap();
        config.rules.push(self.rule());
        Scrubber::new(&config).unwrap()
    }
}

/// The secrets `s` finds in `text`.
fn finds(s: &Scrubber, text: &str) -> Vec<Range<usize>> {
    let mut scratch = s.scratch();
    s.find_with(text.as_bytes(), &mut scratch)
        .into_iter()
        .map(|f| f.secret)
        .collect()
}

/// `text` as `s` scrubs it.
fn scrubbed(s: &Scrubber, text: &str) -> String {
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
    out.map_or_else(|| text.to_owned(), |v| String::from_utf8(v).unwrap())
}

/// Whether `text`, where it is JSON, still parses once `s` scrubs it.
fn stays_json(s: &Scrubber, text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(text).is_err()
        || serde_json::from_str::<serde_json::Value>(&scrubbed(s, text)).is_ok()
}

/// `text` with each secret `s` finds written as `[M]`, and how many it found.
fn masked(s: &Scrubber, text: &str) -> (String, usize) {
    let found = finds(s, text);
    let mut out = text.to_owned();
    for at in found.iter().rev() {
        out.replace_range(at.clone(), "[M]");
    }
    (out, found.len())
}

/// Each row's secret is gone with one find, or with none there is no find.
/// Every row that fails is shown.
fn check(net: Net, rows: &[(&str, Option<&str>)]) {
    let s = net.alone();
    let wrong: Vec<String> = rows
        .iter()
        .filter_map(|&(text, secret)| {
            let (out, count) = masked(&s, text);
            let right = secret.map_or(count == 0, |secret| !out.contains(secret) && count == 1);
            (!right).then(|| format!("{text}: {out} ({count})"))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The rows of main's regex rule and beta's two rules: what is no password,
/// and the forms each password takes.
#[test]
fn net_use_masks_the_password_after_its_share_or_user() {
    check(Net::Use, MAIN_USE);
    check(Net::Use, BETA_USE);
    let s = Net::Use.alone();
    for &(text, secret, kept) in MAIN_ENDS {
        let (out, count) = masked(&s, text);
        assert!(
            !out.contains(secret) && count == 1 && out.ends_with(kept),
            "{text}: {out}"
        );
    }
    // Carets before the password read as escapes, however many.
    let text = format!(r"net use x: \\srv\share {}p4ss", "^".repeat(4000));
    assert_eq!(masked(&s, &text).0, r"net use x: \\srv\share [M]");
}

#[test]
fn net_user_masks_the_password_after_the_name() {
    check(Net::User, BETA_USER);
    let s = Net::User.alone();
    // An escaped line break or quote ends the password, so what follows stays.
    for (text, kept) in [
        (r#"{"c":"net user carol p4ss\nnext"}"#, r#"\nnext"}"#),
        (r#"{"c":"cmd /c \"net user carol p4ss\""}"#, r#"\""}"#),
        (r#"{"c":"net user carol pa\\\nnext"}"#, r#"\nnext"}"#),
    ] {
        let (out, _) = masked(&s, text);
        assert!(
            !out.contains("p4ss") && !out.contains("pa\\") && out.ends_with(kept),
            "{text}: {out}"
        );
    }
    // A `{` opening no JSON string leaves the line text, so a quote ends no JSON string.
    let (out, _) = masked(&s, r#"{tag} net user alice "s1":s2"#);
    assert_eq!(out, "{tag} net user alice [M]");
    let (out, count) = masked(&s, "net user bob first;net user carol 1234");
    assert_eq!(
        (out.as_str(), count),
        ("net user bob [M]net user carol [M]", 2)
    );
    // A bracketed password is no token a scrub wrote.
    check(
        Net::User,
        &[
            ("net user alice [ADMIN_SECRET]", Some("[ADMIN_SECRET]")),
            ("net user alice [a_b]", Some("[a_b]")),
            ("net user alice [X_REDACTED1]", Some("[X_REDACTED1]")),
        ],
    );
    check(
        Net::Use,
        &[(r"net use x: \\s\s [dead_beef]", Some("[dead_beef]"))],
    );
    // With no string open, a `"` then a blank opens a run the C runtime reads on.
    check(
        Net::User,
        &[
            (r#"net user bob pa" zz"#, Some("zz")),
            (r#"net user bob pa" zz" x"#, Some("zz")),
        ],
    );
    check(Net::Use, &[(r#"net use x: \\h\x pa" zz"#, Some("zz"))]);
    assert_eq!(
        masked(&s, r#"msg="net user bob pa" zz=1"#),
        (r#"msg="net user bob [M]" zz=1"#.to_owned(), 1)
    );
    // With no `"` before the command on its line, a `"` closes no string around it.
    let s = Net::Use.alone();
    for (text, want) in [
        (r#"net use x: \\h\x pa",zz"#, r"net use x: \\h\x [M]"),
        (r#"net use x: \\h\x pa"}zz"#, r"net use x: \\h\x [M]"),
        (
            r#"msg="net use x: \\h\x pa", k=1"#,
            r#"msg="net use x: \\h\x [M]", k=1"#,
        ),
    ] {
        assert_eq!(masked(&s, text), (want.to_owned(), 1), "{text}");
    }
}

/// `text` as the body of a JSON string.
fn json(text: &str) -> String {
    serde_json::json!({ "c": text }).to_string()
}

/// A caret or a backtick before a line break carries the command on, a line
/// break anywhere else ends it, and a run left open stops where the next
/// command starts: raw and inside a JSON string.
#[test]
fn a_command_ends_where_the_shell_ends_it_unless_that_leaks() {
    for &(net, text, secret, kept, count) in RULED {
        let s = net.alone();
        let escaped = |t: &str| {
            let quoted = serde_json::to_string(t).unwrap();
            quoted[1..quoted.len() - 1].to_owned()
        };
        let json_kept = kept.map(|k| format!("{}\"}}", escaped(k)));
        for (text, secret, kept) in [
            (text.to_owned(), secret.to_owned(), kept.map(str::to_owned)),
            (json(text), escaped(secret), json_kept),
        ] {
            let (out, found) = masked(&s, &text);
            let ends = kept.as_deref().is_none_or(|k| out.ends_with(k));
            assert!(
                !out.contains(&secret) && found == count && ends,
                "{text}: {out} {found}"
            );
        }
    }
}

/// The design review's cases and main's newest rows, each with what the rule
/// leaves: a password ends at `&` or `|`, a share or user name runs on.
#[test]
fn net_use_reads_the_review_cases() {
    let s = Net::Use.alone();
    for &(text, want) in REVIEW {
        assert_eq!(masked(&s, text).0, want, "{text}");
    }
    // Inside a JSON string a blank between the program and the subcommand may
    // be spelt as its escape. Outside one that is no command.
    for (text, want) in [
        (
            r#"{"c":"net\tuse x: \\\\srv\\s p4ss"}"#,
            r#"{"c":"net\tuse x: \\\\srv\\s [M]"}"#,
        ),
        (
            r#"{"c":"net\u0020use x: \\\\srv\\s p4ss"}"#,
            r#"{"c":"net\u0020use x: \\\\srv\\s [M]"}"#,
        ),
        (r"net\tuse x: \\srv\s p4ss", r"net\tuse x: \\srv\s p4ss"),
    ] {
        assert_eq!(masked(&s, text).0, want, "{text}");
    }
}

/// Once the work bound is spent a command masks from its first word to the end
/// of the text, or of the JSON string it is in, and one with no word masks nothing.
#[test]
fn a_spent_bound_masks_to_the_end_of_the_text() {
    for (net, text, want) in [
        (Net::Use, "net use", None),
        (Net::Use, "net use\nnext", None),
        (Net::Use, "net use x: \\\\s\\s p4ss\nnext", Some(8..26)),
        // Inside a JSON string the mask stops at the string's close.
        (
            Net::Use,
            r#"{"c":"net use x: \\\\s\\s p4ss","k":1}"#,
            Some(14..30),
        ),
        (
            Net::Use,
            r#"Dec 13 host: {"c":"net use x: \\\\s\\s p4ss","k":1}"#,
            Some(27..43),
        ),
        // A `{` opening no JSON string leaves the line text.
        (
            Net::User,
            r#"{tag} net user "alice", Secret123"#,
            Some(15..33),
        ),
        (
            Net::Use,
            "{ net use \"share\"\nnet user bob Secret123",
            Some(10..40),
        ),
    ] {
        let rule = CommandRule::new(&net.spec(), &[]).unwrap();
        let mut starts = Vec::new();
        rule.starts(text.as_bytes(), None, &mut starts);
        let mut scan = CommandScan::new(text.len());
        scan.room = 0;
        let found = rule
            .next(text.as_bytes(), 0, &starts, &mut scan)
            .map(|(_, secret)| secret);
        assert_eq!(found, want, "{text:?}");
    }
}

/// Rows where an earlier reading kept bytes 0.4.7 and main mask, each read
/// to the floor and, where it is JSON, still JSON once scrubbed.
#[test]
fn net_use_reads_on_past_a_prompt_and_a_quoted_switch() {
    let s = Net::Use.alone();
    for text in [
        // A `*` or `""` after the share, then the switch and its password.
        r"net use \\srv\share * /user:bob p4ss",
        r#"net use \\srv\share "" /user:bob p4ss"#,
        // A closed quote holding a blank in a switch may have been meant open.
        r#"net use /comment:"a \\srv\share "p4ss""#,
        r#"net use x: /comment:"a b" \\srv\share "p4ss""#,
        // A decoded `\"` is a quote in the password, never the string's close.
        r#"{"c":"net use x: \\\\srv\\share p4ss\\\""}"#,
    ] {
        let lost = below_the_floor(&s, text, 0..text.len());
        assert!(lost.is_empty(), "{text}: {lost:?} {}", masked(&s, text).0);
        assert!(stays_json(&s, text), "{text}: {}", scrubbed(&s, text));
    }
    check(
        Net::User,
        &[(r#"net user /comment:"a carol "p4ss""#, Some("p4ss"))],
    );
    // On a line Plain reads, a JSON string's close before `,`, `}`, `]` or
    // `:` ends a password, so a prefixed record or a pretty-printed member
    // keeps its next key.
    for (text, want) in [
        (
            r#"Dec 13 host app: {"c":"net use x: \\\\srv\\share \"p4ss","k":"hello"}"#,
            r#"Dec 13 host app: {"c":"net use x: \\\\srv\\share [M]","k":"hello"}"#,
        ),
        (
            r#"  "cmd": "net use x: \\\\srv\\share \"p4ss","#,
            r#"  "cmd": "net use x: \\\\srv\\share [M]","#,
        ),
    ] {
        assert_eq!(masked(&s, text).0, want, "{text}");
    }
}

/// Main's regex leaks these, and the reader masks the last occurrence of each
/// listed password.
#[test]
fn net_use_masks_what_mains_regex_leaks() {
    let s = Net::Use.alone();
    let user = Net::User.alone();
    let mut leaks = Vec::new();
    let use_table = [
        // A password that is a `net` word, then `use`, isn't the next command.
        (r"net use x: \\srv\share net use", &["net"][..]),
        (
            r#"net use \\srv\share /user:"bob p4ss;net" user x"#,
            &["p4ss;net", "user"],
        ),
        (r#"net use /user:bob \\srv\share \"p4ss","k""#, &["p4ss"]),
        (r#"net use /user:bob \\s "pa ss""#, &["pa ss"]),
        // A quoted password may open on JSON punctuation no JSON close is followed by.
        (r#"net use \\srv\share ",&x""#, &[",&x"]),
        (r#"net use \\srv\share ",\x""#, &[r",\x"]),
        (r#"net use \\srv\share /user:"bob * " ",&""#, &[r#"",&""#]),
        (r#"net use \\srv\share /user:"bob * " ",\n""#, &[r#"",\n""#]),
        (
            r#"net use \\srv\share /user:"bob * " ",&net""#,
            &[r#"",&net""#],
        ),
        (r#"net use x: \\srv\share ",\"x""#, &[r#"",\"x""#]),
        // JSON behind a prefix reads as JSON, its escaped quotes included.
        (
            r#"Dec 13 host: {"c":"net use x: \\\\srv\\s \"p4ss\\\" more\""}"#,
            &["p4ss", "more"],
        ),
        (
            r#"Dec 13 host: {"c":"net use /user:\"bob\\\" smith\" \\\\srv\\s p4ss"}"#,
            &["p4ss"],
        ),
        (r#"[true, "net\tuse x: \\\\srv\\s p4ss"]"#, &["p4ss"]),
        (
            r#"[null, "net use x: \\\\srv\\s \"p4ss\\", "k"]"#,
            &["p4ss"],
        ),
        // A `*` or `""` after a share reads on to the password, with no switch.
        (r#"net use \\srv\share "" p4ss"#, &["p4ss"]),
        (r"net use \\srv\share * p4ss", &["p4ss"]),
        // A WebDAV target is a share, after the switch too.
        (
            r#"net use /user:bob https://d.example/id "p4ss!2020""#,
            &["p4ss!2020"],
        ),
        ("net use \\\\srv\\share p4\u{a0}ss", &["p4\u{a0}ss"]),
        (r"net use /user:bob \\10.0.0.5 p4ss", &["p4ss"]),
        (r#"net use \\srv\share "pa net"x"#, &[r#"pa net"x"#]),
        // A password run into the next command ends where that command starts.
        (
            r"net use \\s\a p4ss5net use \\s\b s3cret",
            &["p4ss", "s3cret"],
        ),
        (
            r"net use \\s\a p4ssinternet use \\s\b s3cret",
            &["p4ss", "s3cret"],
        ),
        (
            r"net use \\s\a p4ss\\tnet use \\s\b s3cret",
            &["p4ss", "s3cret"],
        ),
        (
            r#"{"c":"net use \\\\s\\a p4ss\\\\tnet use \\\\s\\b s3cret"}"#,
            &["p4ss", "s3cret"],
        ),
        // A bracket, digit or `{"` in a prefix doesn't stop the line reading as text.
        (
            r#"[2026-12-13] cmd="net use x: \\srv\share p4ss""#,
            &["p4ss"],
        ),
        (
            r#"2026-12-13 msg="template {"x"}" net use x: \\srv\share p4ss"#,
            &["p4ss"],
        ),
        (
            r#"Dec 13 host: msg="foo {" net use x: \\srv\share p4ss"#,
            &["p4ss"],
        ),
        // A WebDAV share left open masks as a UNC share does.
        (r#"net use x: "https://host/my share p4ss"#, &["p4ss"]),
        (
            r#"net use /user:bob "https://host/my share p4ss"#,
            &["p4ss"],
        ),
        // A WebDAV share escaped in a JSON string is a share.
        (r#"{"c":"net use x: https:\/\/host\/dav p4ss"}"#, &["p4ss"]),
        (
            r#"{"c":"net use x: \u0022https://host/dav\u0022 p4ss"}"#,
            &["p4ss"],
        ),
        (
            r#"{"c":"net use /user:bob https:\/\/host\/dav p4ss"}"#,
            &["p4ss"],
        ),
        // A second drive-shaped word is the password.
        (r"net use /user:bob x: pass:", &["pass:"]),
        // A `"` mid-word opens a quoted run, as the C runtime reads it.
        (
            r#"net use \\srv\share p4ss"one two""#,
            &[r#"p4ss"one two""#],
        ),
    ];
    // A line past ASCII reads its starts from the program scan.
    let past_ascii = [("\u{e9} net use \\\\srv\\share p4ss", &["p4ss"][..])];
    // A program holding its keyword past its first byte reads from the keyword's hits.
    let dotnet = {
        let mut config = RuleConfig::default();
        config.rules.push(RuleSpec {
            id: "dotnet".to_owned(),
            keywords: vec!["net".to_owned()],
            command: Some(CommandSpec {
                programs: vec!["dotnet".to_owned()],
                subcommand: "use".to_owned(),
                after_unc: true,
                ..CommandSpec::default()
            }),
            ..RuleSpec::default()
        });
        Scrubber::new(&config).unwrap()
    };
    let dotnet_rows = [
        (r"dotnet use \\srv\share p4ss", &["p4ss"][..]),
        (r"net use x; DotNet use \\srv\share p4ss", &["p4ss"]),
    ];
    let account_rows = [
        (r#"[2026-12-13] cmd="net user bob "p4 ss"""#, &["p4 ss"][..]),
        (r#"net user bob p4ss"one two""#, &[r#"p4ss"one two""#]),
    ];
    let rows = (use_table.iter().chain(&past_ascii).map(|r| (&s, r)))
        .chain(account_rows.iter().map(|r| (&user, r)))
        .chain(dotnet_rows.iter().map(|r| (&dotnet, r)));
    for (s, (text, passwords)) in rows {
        let is = rule_masks(s, text);
        for pw in *passwords {
            let at = text.rfind(pw).unwrap();
            if !is[at..at + pw.len()].iter().all(|&m| m) {
                leaks.push(format!("{text}: {pw}: {}", masked(s, text).0));
            }
        }
    }
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
    // A name holding a command rule's keyword twice reads at the first.
    assert_eq!(s.keyword_at("net_log_net_x", &mut s.scratch()), Some(0));
    // A digit before `>` is a redirect, not a password.
    assert_eq!(masked(&s, r"net use \\srv\share 2>nul").1, 0);
    // A JSON close then blanks before `,` ends the command, so the next member stays.
    let text = r#"{"c": "net use \\\\srv\\share " , "k": "hello"}"#;
    assert!(
        masked(&s, text).0.ends_with(r#" , "k": "hello"}"#),
        "{}",
        masked(&s, text).0
    );
    assert!(stays_json(&s, text));
    // A `{"` in plain text that holds no command masks no more than text does.
    assert_eq!(
        masked(&s, r#"cmd {"a"} & net use \\srv\s p4ss & echo done"#).0,
        r#"cmd {"a"} & net use \\srv\s [M] & echo done"#
    );
    assert!(stays_json(
        &s,
        r#"[null, "net use x: \\\\srv\\s \"p4ss\\", "k"]"#
    ));
    let text = r#"Dec 13 host: {"c":"net user \"bob\\\" smith\" p4ss"}"#;
    assert!(
        !masked(&user, text).0.contains("p4ss"),
        "{}",
        masked(&user, text).0
    );
}

/// A `*` or `""` after a share that follows the user reads on to the password.
#[test]
fn a_prompt_after_the_user_and_share_reads_on() {
    let s = Net::Use.alone();
    for text in [
        r"net use /user:bob \\srv\share * p4ss",
        r#"net use /user:bob \\srv\share "" p4ss"#,
    ] {
        for text in [text.to_owned(), json(text)] {
            assert!(!masked(&s, &text).0.contains("p4ss"), "{text}");
        }
    }
}

/// A command whose `n` an escape before it took still starts inside a JSON string.
#[test]
fn a_command_after_an_escape_in_a_json_string_masks() {
    let s = Net::Use.alone();
    let text = r#"{"c":"C:\net\tuse x: \\\\srv\\s p4ss"}"#;
    assert!(!masked(&s, text).0.contains("p4ss"), "{text}");
}

/// A pretty-printed member reads as the JSON string it is, escapes and all,
/// and so does a string away from the line's start whose quote follows
/// `{`, `[`, `,` or `:` and whose close ends a value.
#[test]
fn a_pretty_printed_member_reads_as_json() {
    let mut leaks = Vec::new();
    for (net, text, secret) in [
        (
            Net::Use,
            r#"  "cmd": "net\u0020use \\\\host\\share p4ss","#,
            "p4ss",
        ),
        (Net::User, r#"  "cmd": "net user bob\tp4ss","#, "p4ss"),
        (
            Net::User,
            r#"Dec 13 host app: "cmd": "net user bob\tp4ss","#,
            "p4ss",
        ),
        (Net::User, r#"cmd: "net user bob\tp4ss""#, "p4ss"),
        (
            Net::User,
            r#"Dec 13 host: [1, "net user bob\tp4ss"]"#,
            "p4ss",
        ),
        (
            Net::Use,
            r#"Dec 13 host app: "cmd": "net use x: \\\\srv\\s\tp4ss","#,
            "p4ss",
        ),
    ] {
        let out = masked(&net.alone(), text).0;
        if out.contains(secret) {
            leaks.push(out);
        }
    }
    // A switch's `:"` opens no member, so the line reads as it does in a JSON string.
    let s = Net::Use.alone();
    for line in [
        r#"net use /user:"bob p4ss;x;x\tnet use /user:'bob Z: \\srv\share /savecred 1234""#,
        "net use x: \\\\srv\\share 'pa \"ss'\nnext /user:\"bob&net use x: '\\\\srv\\my share' /user:CORP\\tom /delete \\\"\\\\\"",
    ] {
        let text = serde_json::json!({ "c": line }).to_string();
        let moved =
            |at: usize| r#"{"c":""#.len() + serde_json::to_string(&line[..at]).unwrap().len() - 2;
        let want: Vec<Range<usize>> = finds(&s, line)
            .into_iter()
            .map(|r| moved(r.start)..moved(r.end))
            .collect();
        if finds(&s, &text) != want {
            leaks.push(text);
        }
    }
    assert!(leaks.is_empty(), "{leaks:#?}");
}

/// A log line opening on a bracket that no JSON value follows reads as text.
#[test]
fn a_bracketed_log_line_reads_as_text() {
    let s = Net::Use.alone();
    let text = r#"[INFO] "net use x: \\srv\s p4ss""#;
    assert!(!masked(&s, text).0.contains("p4ss"), "{text}");
}

/// A pretty-printed member keeps its string's closing quote, so the record stays JSON.
#[test]
fn a_pretty_printed_member_stays_json() {
    let s = Net::Use.alone();
    for member in [
        r#""cmd": "net use x: \\\\srv\\s \"p4ss""#,
        r#""cmd": "net use x: \\\\srv\\s \"p4ss\\""#,
        r#""cmd": "net use x: \\\\srv\\s 'p4ss""#,
        r#""cmd": "net use x: \\\\srv\\s \"p4ss" ,"k": 1"#,
    ] {
        let text = format!("{{\n  {member}\n}}");
        assert!(!masked(&s, &text).0.contains("p4ss"), "{text}");
        assert!(stays_json(&s, &text), "{text}: {}", scrubbed(&s, &text));
    }
    // A list opening on a number holds the string too.
    let text = r#"[1, "net use x: \\\\s\\s \"p4ss", "kept"]"#;
    let out = masked(&s, text).0;
    assert!(
        !out.contains("p4ss") && out.ends_with(r#", "kept"]"#),
        "{out}"
    );
    assert!(stays_json(&s, text), "{text}: {}", scrubbed(&s, text));
    // A `",` closes the string only where a JSON value follows it.
    let out = masked(&s, r#"[1] "net use x: \\h\x \"pa",zz"#).0;
    assert!(!out.contains("zz"), "{out}");
    let out = masked(&s, r#"[1] "net use x: \\h\x \"pa",1"#).0;
    assert!(!out.contains("pa") && out.ends_with(r#"",1"#), "{out}");
}

/// Past the work bound, every later command in its own JSON string still masks.
#[test]
fn a_spent_bound_masks_every_later_string() {
    let s = Net::Use.alone();
    let text = format!(
        r#"{{"a":"{}","d":"net use \\\\s\\s p4ss"}}"#,
        "net use z ".repeat(35)
    );
    assert!(!masked(&s, &text).0.contains("p4ss"), "{text}");
    assert!(stays_json(&s, &text), "{text}: {}", scrubbed(&s, &text));
}

/// Plain reads an even run of backslashes before a quote as the run, so the
/// quote after it closes the string and the run masks whole.
#[test]
fn an_even_backslash_run_before_a_close_masks_whole() {
    let s = Net::Use.alone();
    let text = r#"cmd: "net use x: \\\\srv\\s p4ss\\", "k""#;
    assert_eq!(
        masked(&s, text).0,
        r#"cmd: "net use x: \\\\srv\\s [M]", "k""#
    );
    // A JSON string's close straight after the share ends the command.
    assert_eq!(masked(&s, r#""net use x: \\\\srv\\s ", "k""#).1, 0);
    // In text a `\"` run takes the quote after an even run, as main's rule reads it.
    let out = masked(&s, r#"net use * \\srv\s \"\\"; x"#).0;
    assert!(out.starts_with(r"net use * \\srv\s [M]"), "{out}");
}

/// `windows-net-use-password` as 0.4.7 shipped it, the floor the rule must
/// never fall below.
const NET_USE_0_4_7: &str =
    include_str!("../../../../../../../tests/fixtures/scrub/net_use_regex_0_4_7.txt");

/// The regex main's `windows-net-use-password` rule reads with: the reference
/// the rule masks at least as much as.
const NET_USE_MAIN: &str =
    include_str!("../../../../../../../tests/fixtures/scrub/net_use_regex_main.txt");

/// The bytes of `text` `regex` masks: each match's first non-empty group, else
/// the match, as the scrubber picks the secret.
fn regex_masks(regex: &Deferred, text: &str) -> Vec<bool> {
    let mut masked = vec![false; text.len()];
    for caps in regex.lazy().captures_iter(text.as_bytes()) {
        let secret = caps.iter().skip(1).flatten().find(|span| !span.is_empty());
        let whole = caps.get_match().map(|m| m.span());
        for at in secret.or(whole).map_or(0..0, |span| span.range()) {
            masked[at] = true;
        }
    }
    masked
}

/// Why byte `i` of a JSON text that a password starts in at `from` is one 0.4.7
/// masks and the rule rightly keeps, or `None`.
fn kept_in_json(text: &str, from: usize, i: usize) -> Option<&'static str> {
    let bytes = text.as_bytes();
    let mut j = from;
    while j <= i {
        match (bytes[j], bytes.get(j + 1)) {
            (b'\\', Some(b'n' | b'r')) => return Some("at or past an escaped line break"),
            (b'\\', Some(b'"')) if j == i => return Some("the backslash of a closing \\\""),
            (b'\\', _) => j += 2,
            (b'"', _) if j == i => return Some("the quote that closes the JSON string"),
            _ => j += 1,
        }
    }
    None
}

/// The bytes of `text` the rule masks.
fn rule_masks(s: &Scrubber, text: &str) -> Vec<bool> {
    let mut masked = vec![false; text.len()];
    for at in finds(s, text).into_iter().flatten() {
        masked[at] = true;
    }
    masked
}

/// The bytes of `password` in `text` 0.4.7's or main's rule masks and this
/// one doesn't, but those [`kept_in_json`] names.
fn below_the_floor(s: &Scrubber, text: &str, password: Range<usize>) -> Vec<usize> {
    assert!(stays_json(s, text), "{text}: {}", scrubbed(s, text));
    let (old, main) = (
        regex_masks(&compile(NET_USE_0_4_7).unwrap(), text),
        regex_masks(&compile(NET_USE_MAIN).unwrap(), text),
    );
    let was: Vec<bool> = old.iter().zip(&main).map(|(a, b)| *a || *b).collect();
    let is = rule_masks(s, text);
    password
        .clone()
        .filter(|&i| was[i] && !is[i] && kept_in_json(text, password.start, i).is_none())
        .collect()
}

/// Main's rows where a quote around the user name, or one a password opens
/// and never closes, hid a password, and its rows with a break character in a
/// value: every byte 0.4.7 masks the rule masks.
#[test]
fn net_use_masks_what_0_4_7_masks_in_mains_rows() {
    let s = Net::Use.alone();
    for (text, password) in QUOTED_USER {
        let lost = below_the_floor(&s, text, password.clone());
        assert!(lost.is_empty(), "{text}: {lost:?}");
    }
    // After `&` cmd runs `xnet` with its own arguments, so `p4ss` isn't net's.
    let other = r"net use \\srv\s & xnet use /user:bob p4ss";
    for &text in MAIN_BREAKS.iter().filter(|&&t| t != other) {
        let lost = below_the_floor(&s, text, 0..text.len());
        assert!(lost.is_empty(), "{text}: {lost:?}");
    }
    for text in [other, r"xnet use /user:bob p4ss"] {
        assert_eq!(masked(&s, text).1, 0, "{text}");
    }
    // A password ends before the quote that closes its JSON string, so the
    // output still parses.
    for (text, why) in [
        (
            r#"{"c":"net use x: \\\\srv\\share \"p4ss\\"}"#,
            "the quote that closes the JSON string",
        ),
        (
            r#"{"c":"net use x: \\\\srv\\share \"p4ss","k":"hello"}"#,
            "the quote that closes the JSON string",
        ),
        (
            r#"{"c":"net use \\\\srv\\a&b p4ss\""}"#,
            "the backslash of a closing \\\"",
        ),
        (
            r#"{"c":"net use x: \\\\srv\\a&b 12ab\nnext ok"}"#,
            "at or past an escaped line break",
        ),
    ] {
        let (out, count) = masked(&s, text);
        assert!(
            count == 1 && !out.contains("p4ss") && !out.contains("12ab"),
            "{text}: {out}"
        );
        assert!(stays_json(&s, text), "{text}: {}", scrubbed(&s, text));
        let (was, is) = (
            regex_masks(&compile(NET_USE_0_4_7).unwrap(), text),
            rule_masks(&s, text),
        );
        let start = finds(&s, text)[0].start;
        assert!(
            (0..text.len())
                .filter(|&i| was[i] && !is[i])
                .all(|i| kept_in_json(text, start, i) == Some(why)),
            "{text}: {why}"
        );
    }
    // A password in `\"...\"` ends at its `\"`, and a bare user name ends at
    // the string's close, so neither reads into the next key.
    for (text, at) in [
        (
            r#"{"c":"net use x: \\\\srv\\s \"p4ss\" /persistent:no"}"#,
            2,
        ),
        (r#"{"c":"net use \\\\srv\\ipc$ \"\" /user:\"\""}"#, 2),
        (
            r#"{"c":"net use x: \\\\srv\\share \"p4ss\\\"","k":"hello"}"#,
            14,
        ),
    ] {
        assert!(!rule_masks(&s, text)[text.len() - at], "{text}");
    }
    let text = r#"{"c":"net use \\\\srv\\s /user:bob", "k": "hello"}"#;
    assert!(!rule_masks(&s, text).contains(&true), "{text}");
    // The C runtime reads `"p4ss",` as one argument, `p4ss,`, so the `,` masks with it.
    for (text, want) in [
        (
            r#"{"m":"value=\"00035net use y: https://d.docs.live.net/E260BEAE58AE0245 /user:bob@outlook.com \"p4ss!2020\", 0, 5\"\r\n","v":"1"}"#,
            r#"{"m":"value=\"00035net use y: https://d.docs.live.net/E260BEAE58AE0245 /user:bob@outlook.com [M] 0, 5\"\r\n","v":"1"}"#,
        ),
        (
            r#"value="00035net use y: https://d.docs.live.net/E260BEAE58AE0245 /user:bob@outlook.com "p4ss!2020", 0, 5""#,
            r#"value="00035net use y: https://d.docs.live.net/E260BEAE58AE0245 /user:bob@outlook.com [M] 0, 5""#,
        ),
        (
            r#"net use z: \\srv\c /user:bob "p4ss","k""#,
            r#"net use z: \\srv\c /user:bob [M]""#,
        ),
    ] {
        assert_eq!(masked(&s, text).0, want, "{text}");
        // As written, and as a JSON field's value holds it.
        for text in [text.to_owned(), json(text)] {
            assert!(stays_json(&s, &text), "{text}: {}", scrubbed(&s, &text));
        }
    }
}

/// One generated `net use` command and where its password sits: a drive,
/// share, user and switch around one password, in the orders `net use` takes
/// them, with what may follow the password straight after it.
fn net_use_command(next: &mut impl FnMut(usize) -> usize) -> (String, std::ops::Range<usize>) {
    const DEVICES: [&str; 3] = ["x:", "*", "Z:"];
    const SHARES: [&str; 12] = [
        r"\\srv\share",
        "\\\\srv\\share\\",
        r"\\srv\a;b",
        r#""\\srv\my share""#,
        r"'\\srv\my share'",
        r"\\srv\ipc$",
        r"\\10.0.0.5\c$",
        r"\\srv\a&b",
        r"\\srv\share;",
        r#""\\srv\a&""#,
        r"\\srv\share\n",
        r#""\\srv\a\n""#,
    ];
    // `/user:"bob` and `/user:'bob` never close their quote.
    const USERS: [&str; 17] = [
        "/user:bob",
        r"/user:CORP\tom",
        r#"/user:"corp\bob smith""#,
        r"/user:'corp\bob smith'",
        r#"/user:bob"s"#,
        "/user:bob\\",
        r#"/user:"bob\"s""#,
        "/u:bob",
        r"/USER:corp\nancy",
        "/user:bob@corp.local",
        r#"/user:"bob"#,
        "/user:'bob",
        "/user:bob&1",
        "/user:bob;",
        r"/user:bob\n",
        r#"/user:"bob\n""#,
        r#"/user:bob"""#,
    ];
    const PASSWORDS: [&str; 26] = [
        "p4ss",
        r#""pa ss""#,
        "'pa ss'",
        "'pa'ss",
        r#"\"p4ss""#,
        "p;ss",
        r"abc\net123",
        "1234",
        "*s3cret",
        "S3cret",
        r"\newSecret",
        r#"'pa "ss'"#,
        "P@ss&w0rd",
        "pa`ss",
        "'it''s ok'",
        r#""pa""ss""#,
        "12ab",
        "pass'",
        "'pa';ss",
        r"'pa'\ss",
        r"\\sec\ret",
        "x:",
        r#"\"\\""#,
        "pa'ss'",
        "'p4",
        r#"p4"ss"#,
    ];
    const RIGHT_AFTER: [&str; 11] = [
        "", "", "", ">nul", ";x", "\"", "\nnext", "\\x", ";", r"\n", "&",
    ];
    // A literal `\N`, `\R` or `\t` a script left before `net`.
    const BEFORE: [&str; 6] = ["", "", "", r"\N", r"\R", r"x\t"];
    const SWITCHES: [&str; 3] = ["/persistent:no", "/savecred", "/delete"];
    let password = [
        PASSWORDS[next(PASSWORDS.len())],
        RIGHT_AFTER[next(RIGHT_AFTER.len())],
    ]
    .concat();
    let mut head = Vec::new();
    if next(10) < 4 {
        head.push(DEVICES[next(DEVICES.len())]);
    }
    if next(10) < 9 {
        head.push(SHARES[next(SHARES.len())]);
    }
    // The password is the one `None`.
    let mut tail = vec![None];
    if next(10) < 7 {
        let user = USERS[next(USERS.len())];
        if next(10) < 3 {
            head.insert(0, user);
        } else {
            tail.push(Some(user));
        }
    }
    if next(10) < 3 {
        tail.push(Some(SWITCHES[next(SWITCHES.len())]));
    }
    for i in (1..tail.len()).rev() {
        tail.swap(i, next(i + 1));
    }
    let mut line = [BEFORE[next(BEFORE.len())], "net use"].concat();
    let mut at = 0..0;
    for part in head.into_iter().map(Some).chain(tail) {
        line.push(' ');
        let start = line.len();
        line.push_str(part.unwrap_or(&password));
        if part.is_none() {
            at = start..line.len();
        }
    }
    (line, at)
}

/// One generated line from `state`: a `net use` command, sometimes a second
/// one joined on, sometimes a tail, and where each password sits.
fn net_use_line(state: &mut u64) -> (String, Vec<std::ops::Range<usize>>) {
    const JOINS: [&str; 5] = [";", "&", " & ", "; ", "\n"];
    const TAILS: [&str; 8] = [
        ";echo hi", "&echo hi", " 2>nul", " >nul", "&& dir", " # note", "\nnext", " ok",
    ];
    let mut next = |n: usize| {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        usize::try_from(*state % u64::try_from(n).unwrap_or(1)).unwrap_or(0)
    };
    let (mut line, at) = net_use_command(&mut next);
    let mut passwords = vec![at];
    if next(10) < 3 {
        line.push_str(JOINS[next(JOINS.len())]);
        let (second, at) = net_use_command(&mut next);
        passwords.push(at.start + line.len()..at.end + line.len());
        line.push_str(&second);
    }
    if next(10) < 3 {
        line.push_str(TAILS[next(TAILS.len())]);
    }
    (line, passwords)
}

/// What a password byte main masks and the rule doesn't is, when it isn't a leak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kept {
    /// Past a line break: the next line's command.
    LineBreak,
    /// Past an `&` or `|` outside a double-quoted run, where cmd starts the next command.
    NextCommand,
    /// Past a `<` or `>`, a redirect.
    Redirect,
    /// A `"` or `'` at the password's edge, the quoting around it.
    Quote,
    /// No share and no user switch stand before it in its command, so net
    /// reads it as the device.
    Device,
    /// A plain `\\host\share` straight after the user switch, with the word
    /// after it masked: net reads the UNC as the share and that word as the
    /// password.
    Share,
}

/// Whether `name` is ASCII letters, digits, `.`, `-` and `_`.
fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Whether `password` is a plain `\\host\share` after a user switch with no
/// share before it, and a word after it in its command is masked in its place.
fn read_as_share(
    line: &str,
    starts: &[(usize, usize)],
    password: &Range<usize>,
    is: &[bool],
) -> bool {
    let command = starts
        .iter()
        .rev()
        .find(|(p, _)| *p <= password.start)
        .map_or(0, |&(_, q)| q);
    let next = starts
        .iter()
        .find(|(p, _)| *p > password.start)
        .map_or(line.len(), |&(p, _)| p);
    let head = line[command..password.start].to_ascii_lowercase();
    let plain = line[password.clone()]
        .strip_prefix(r"\\")
        .and_then(|unc| unc.split_once('\\'))
        .is_some_and(|(host, share)| {
            is_name(host) && is_name(share.strip_suffix('$').unwrap_or(share))
        });
    (head.contains("/user:") || head.contains("/u:"))
        && !head.contains(r"\\")
        && plain
        && is[password.end..next.max(password.end)].iter().any(|&m| m)
}

/// Why each of `bytes` of `password` in `line` isn't a leak, or `None` when one is.
fn kept(
    line: &str,
    starts: &[(usize, usize)],
    password: &Range<usize>,
    bytes: &[usize],
    is: &[bool],
) -> Option<Kept> {
    let before = |i: usize, set: &[u8]| {
        line.as_bytes()[password.start..=i]
            .iter()
            .any(|b| set.contains(b))
    };
    let edge = |i: usize| i == password.start || i + 1 == password.end;
    let quote = |i: usize| matches!(line.as_bytes()[i], b'"' | b'\'') && edge(i);
    let command = starts
        .iter()
        .rev()
        .find(|(p, _)| *p <= password.start)
        .map_or(0, |&(_, q)| q);
    // A separator in the password outside a double-quoted run, read from the
    // command's start with backslash-escaped quotes skipped, so cmd reads it.
    let bare = |i: usize, set: &[u8]| {
        let (mut open, mut run) = (false, 0);
        line.as_bytes()[command..=i]
            .iter()
            .enumerate()
            .any(|(j, &b)| {
                open ^= b == b'"' && run % 2 == 0;
                run = if b == b'\\' { run + 1 } else { 0 };
                command + j >= password.start && !open && set.contains(&b)
            })
    };
    let head = line[command..password.start].to_ascii_lowercase();
    let device = !head.contains(r"\\")
        && !head.contains("/user:")
        && !head.contains("/u:")
        && !head.contains(['"', '\'']);
    if bytes.iter().all(|&i| before(i, b"\n")) {
        Some(Kept::LineBreak)
    } else if bytes.iter().all(|&i| bare(i, b"\n&|")) {
        Some(Kept::NextCommand)
    } else if bytes.iter().all(|&i| before(i, b"<>")) {
        Some(Kept::Redirect)
    } else if bytes.iter().all(|&i| quote(i)) {
        Some(Kept::Quote)
    } else if read_as_share(line, starts, password, is) {
        Some(Kept::Share)
    } else if device {
        Some(Kept::Device)
    } else {
        None
    }
}

/// `count` generated lines a seed, raw and inside a JSON string. On the raw
/// line every password byte main's rule masks the rule masks, but those
/// [`Kept`] names, and every byte 0.4.7's rule masks short of a line break or
/// a UNC the rule reads as the share ([`Kept::Share`]).
/// The JSON line's finds are the raw line's moved through the escaping.
fn assert_net_use_never_leaks_where_main_masks(seeds: RangeInclusive<u64>, count: usize) {
    let (main, floor) = (
        compile(NET_USE_MAIN).unwrap(),
        compile(NET_USE_0_4_7).unwrap(),
    );
    let s = Net::Use.alone();
    let rule = CommandRule::new(&Net::Use.spec(), &[]).unwrap();
    let mut points = Vec::new();
    let (mut passwords, mut leaks, mut kept_by, mut json_kept) = (
        0,
        Vec::new(),
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
    );
    for seed in seeds {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64.wrapping_mul(seed);
        for _ in 0..count {
            let (line, at) = net_use_line(&mut state);
            let (was, floor_was, is) = (
                regex_masks(&main, &line),
                regex_masks(&floor, &line),
                rule_masks(&s, &line),
            );
            rule.starts(line.as_bytes(), None, &mut points);
            let starts: Vec<(usize, usize)> = points
                .iter()
                .filter_map(|&p| rule.command_at(line.as_bytes(), p, false).map(|q| (p, q)))
                .collect();
            for password in at.iter().cloned() {
                passwords += 1;
                let lost: Vec<usize> = password.clone().filter(|&i| was[i] && !is[i]).collect();
                if !lost.is_empty() {
                    match kept(&line, &starts, &password, &lost, &is) {
                        Some(why) => *kept_by.entry(why).or_insert(0_usize) += 1,
                        None => leaks.push(format!("main: {line:?}")),
                    }
                }
                let below: Vec<usize> = password
                    .clone()
                    .filter(|&i| floor_was[i] && !is[i])
                    .collect();
                if !read_as_share(&line, &starts, &password, &is)
                    && !below
                        .iter()
                        .all(|&i| line.as_bytes()[password.start..i].contains(&b'\n'))
                {
                    leaks.push(format!("0.4.7: {line:?}"));
                }
            }
            let shared: Vec<bool> = at
                .iter()
                .map(|p| read_as_share(&line, &starts, p, &is))
                .collect();
            let text = serde_json::json!({ "c": line, "k": "hello" }).to_string();
            let moved = |at: usize| {
                r#"{"c":""#.len() + serde_json::to_string(&line[..at]).unwrap().len() - 2
            };
            // A literal `\N` JSON-encoded is `\\N`, which no log holds.
            if ![r"\N", r"\R", r"x\t"].iter().any(|p| line.contains(p)) {
                let (floor_was, is) = (regex_masks(&floor, &text), rule_masks(&s, &text));
                for (password, _) in at.iter().zip(&shared).filter(|(_, shared)| !**shared) {
                    let start = moved(password.start);
                    for i in start..moved(password.end) {
                        if floor_was[i] && !is[i] {
                            match kept_in_json(&text, start, i) {
                                Some(why) => *json_kept.entry(why).or_insert(0_usize) += 1,
                                None => leaks.push(format!("0.4.7 in JSON: {text}")),
                            }
                        }
                    }
                }
            }
            if !stays_json(&s, &text) {
                leaks.push(format!("not JSON once scrubbed: {text}"));
            }
            let want: Vec<Range<usize>> = finds(&s, &line)
                .into_iter()
                .map(|r| moved(r.start)..moved(r.end))
                .collect();
            if finds(&s, &text) != want {
                leaks.push(format!("json: {text}"));
            }
            // A pretty-printed member and a bracketed log prefix mask at least as much.
            let member = format!("{{\n  \"c\": {}\n}}", serde_json::to_string(&line).unwrap());
            let logged = format!("[INFO] {line}");
            for (other, by, from) in [(&member, 4, &text), (&logged, 7, &line)] {
                let (was, is) = (rule_masks(&s, from), rule_masks(&s, other));
                if (0..was.len()).any(|i| was[i] && !is[i + by]) {
                    leaks.push(format!("masks less: {other}"));
                }
            }
            if !stays_json(&s, &member) {
                leaks.push(format!("not JSON once scrubbed: {member}"));
            }
        }
    }
    println!("{passwords} passwords, main's mask past the rule's: {kept_by:?}");
    println!("JSON bytes 0.4.7 masks past the rule's: {json_kept:?}");
    assert!(
        leaks.is_empty(),
        "{} leaks:\n{}",
        leaks.len(),
        leaks[..leaks.len().min(10)].join("\n")
    );
}

#[test]
fn net_use_never_leaks_where_main_masks() {
    assert_net_use_never_leaks_where_main_masks(1..=1, 8_000);
}

#[test]
#[ignore = "slow: 16 seeds of 40,000 generated lines"]
fn net_use_never_leaks_where_main_masks_at_length() {
    assert_net_use_never_leaks_where_main_masks(1..=16, 40_000);
}

/// The APT29 day 2 records, as JSON and as raw text: the password after
/// `/user:` is masked in every `net use` line, and their Mimikatz lines, where
/// a switch follows the user, hold none.
#[test]
fn net_use_masks_the_apt29_records() {
    use crate::sub::scrub::shared_tests::corpus::{MANIFEST, lines, load};
    let s = Net::Use.bundled();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    // Built here so no credential literal sits in source.
    let password = format!("V@m0s0rc0!{}", 2020);
    let source = MANIFEST.iter().find(|s| s.id == "otrf-apt29").unwrap();
    let Some(bytes) = load(source, &source.files[0]) else {
        println!("otrf-apt29 not in the cache: run scripts/corpus_fetch.py");
        return;
    };
    let (mut net_use, mut cut) = (0, 0);
    for (n, line) in lines(&bytes) {
        let text = String::from_utf8_lossy(line);
        let is_net_use = text.contains(" use y: ");
        net_use += usize::from(is_net_use);
        cut += usize::from(text.contains("00035net use y: "));
        for json in [true, false] {
            report.clear();
            let out = if json {
                s.scrub_json_with(line, &mut scratch, &mut report)
            } else {
                s.scrub_text_with(line, &mut scratch, &mut report)
            };
            let out = String::from_utf8_lossy(out.as_deref().unwrap_or(line)).into_owned();
            let found = report.count(Net::Use.id(), FindKind::Redacted);
            if is_net_use {
                assert!(!out.contains(&password) && found > 0, "{n}: {out}");
            } else {
                assert_eq!(found, 0, "{n}: {text}");
            }
        }
    }
    assert_eq!((net_use, cut), (9, 4));
}

/// The `attack_data` T1078 Sysmon events, run through net1, net.exe and
/// PowerShell: the password is masked in the three that set it, and the three
/// that only enable the account hold none.
#[test]
fn net_user_masks_the_t1078_events() {
    use crate::sub::scrub::shared_tests::corpus::{file_bytes, lines};
    let s = Net::User.bundled();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let password = format!("P@ssw0{}", "rd");
    let bytes = file_bytes(
        "attack-data",
        "datasets/attack_techniques/T1078/defaultaccount/windows-sysmon.log",
    );
    let (mut masked, mut enabled) = (0, 0);
    for (n, line) in lines(&bytes) {
        let text = String::from_utf8_lossy(line);
        report.clear();
        let out = s.scrub_text_with(line, &mut scratch, &mut report);
        let out = String::from_utf8_lossy(out.as_deref().unwrap_or(line)).into_owned();
        let found = report.count(Net::User.id(), FindKind::Redacted);
        if text.contains(&format!("user DefaultAccount {password}")) {
            assert!(!out.contains(&password) && found > 0, "{n}: {out}");
            masked += 1;
        } else {
            assert_eq!(found, 0, "{n}: {text}");
            enabled += usize::from(text.contains("user DefaultAccount /active:yes"));
        }
    }
    assert_eq!((masked, enabled), (3, 3));
}

/// Whether the line holding `at` opens on a `"` or has a `{` or `[` before `at` with a `"` or `\"`
/// after it, past blanks and inside the text up to `at`.
fn json_by_definition(text: &[u8], at: usize) -> bool {
    let blank = |b: &u8| matches!(b, b' ' | b'\t' | b'\r');
    let from = text[..at]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |p| p + 1);
    if text[from..].iter().find(|b| !blank(b)) == Some(&b'"') {
        return true;
    }
    (from..at).any(|open| {
        let rest = &text[open + 1..at];
        let after = &rest[rest.iter().take_while(|b| blank(b)).count()..];
        matches!(text[open], b'{' | b'[')
            && (after.starts_with(b"\"") || after.starts_with(b"\\\""))
    })
}

/// A read on a line answers as a read of the line from its first byte does, at every position and
/// after any reads before it, in any order.
#[test]
fn a_read_answers_as_one_from_the_line_start_does() {
    for text in [
        r#"{"a": 1} mysql -pa"#,
        r#"x {  "k": mysql -pa"#,
        r#"[ \"x\" ] y { z"#,
        r#"  "lead" tail"#,
        "plain {tag} text [ 1 ]",
        "a {\n\"b\" c { \"d\"",
        "{ [ { \\\"q",
        "{\"k\": x mysql -pa",
        "x {   \"k\" y [\"z\"",
        "{ \t\r\"k\"\n{\"j\"",
    ] {
        let text = text.as_bytes();
        for first in 0..=text.len() {
            for second in 0..=text.len() {
                let mut head = LineHead::default();
                head.json(text, first);
                assert_eq!(
                    head.json(text, second),
                    json_by_definition(text, second),
                    "{text:?} read to {first}, then {second}"
                );
            }
        }
        for from in 0..=text.len() {
            let mut head = LineHead::default();
            for at in (0..=from).rev() {
                assert_eq!(
                    head.json(text, at),
                    json_by_definition(text, at),
                    "{text:?} read to {from}, then {at}"
                );
            }
        }
    }
}

/// Hostile commands scrub in linear time, each with a short twin showing what
/// is masked. Past its bound the rule masks to the end of the text.
#[test]
fn hostile_commands_scrub_in_linear_time() {
    let s = Net::Use.alone();
    let carets = |n: usize| format!(r"net use x: \\s\s {}p4ss", "^".repeat(n));
    let open = |n: usize| format!("net use \"{}", "a ".repeat(n));
    let switches = |n: usize| "net use /a ".repeat(n);
    let separators = |n: usize| format!(r"net use x: \\s\s {}", ";".repeat(n));
    let quotes = |n: usize| "net use 'a ".repeat(n);
    let bare = |n: usize| "net use z ".repeat(n);
    // Many secrets on one line, with and without a `{` before them.
    let secrets = |n: usize| format!("host: {}", r"net use \\s\s p4ss;".repeat(n));
    let braced = |n: usize| format!("{{ {}", r"net use \\s\s p4ss;".repeat(n));
    let secret = |text: &str| {
        finds(&s, text)
            .into_iter()
            .map(|r| text[r].to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(secret(&carets(4)), ["^^^^p4ss"]);
    assert_eq!(secret(&open(3)), ["a a "]);
    assert_eq!(secret(&switches(3)), Vec::<String>::new());
    assert_eq!(secret(&separators(4)), [";;;;"]);
    assert_eq!(secret(&quotes(3)), Vec::<String>::new());
    assert_eq!(secret(&bare(3)), Vec::<String>::new());
    let long = bare(1_000);
    let found = finds(&s, &long);
    assert!(
        found.len() == 1 && found[0].end == long.len() && found[0].start < 100,
        "{found:?}"
    );
    // The flag rules of mysql and sqlcmd, on one line and in the members of a JSON one.
    let clients = Scrubber::new(&client_config()).unwrap();
    let mysql = |n: usize| format!("host: {}", "mysql -pa ".repeat(n));
    let glued = |n: usize| format!("host: {}", "sqlcmd -Pa ".repeat(n));
    let next = |n: usize| format!("host: {}", "sqlcmd -P a ".repeat(n));
    let members = |n: usize| format!("{{{}}}", vec![r#""c": "mysql -pa""#; n].join(", "));
    // Commands after a JSON value, then escaped quotes and no `"` to close a string.
    let escaped = |n: usize| {
        format!(
            r#"{{"k": 1}} {}{}"#,
            "mysql -pa ".repeat(2 * n),
            r#"\""#.repeat(2 * n)
        )
    };
    // A quoted command inside another's arguments starts a read behind the
    // first's cursor. Eight times the units show a rewind that scans the line.
    let behind = |n: usize| "mysql \"mysql -px\" -pa ".repeat(8 * n);
    let behind_sql = |n: usize| "sqlcmd \"sqlcmd -Px\" -Pa ".repeat(8 * n);
    for make in [
        &mysql as &dyn Fn(usize) -> String,
        &glued,
        &next,
        &members,
        &escaped,
        &behind,
        &behind_sql,
    ] {
        let found = finds(&clients, &make(3));
        assert!(found.len() >= 3, "{found:?}");
    }
    for make in [
        &carets as &dyn Fn(usize) -> String,
        &open,
        &switches,
        &separators,
        &quotes,
        &bare,
        &secrets,
        &braced,
    ] {
        scrubs_in_linear_time(&s, make);
    }
    for make in [
        &mysql as &dyn Fn(usize) -> String,
        &glued,
        &next,
        &members,
        &escaped,
        &behind,
        &behind_sql,
    ] {
        scrubs_in_linear_time(&clients, make);
    }
}

/// A spec that can't run is rejected with why.
#[test]
fn a_command_spec_that_cannot_run_is_rejected() {
    let words = |w: &[&str]| w.iter().map(|&s| s.to_owned()).collect::<Vec<_>>();
    let base = Net::User.spec();
    for (spec, keywords, why) in [
        (
            CommandSpec {
                programs: words(&["n-t"]),
                ..base.clone()
            },
            &[][..],
            "isn't ASCII",
        ),
        (
            CommandSpec {
                subcommand: String::new(),
                ..base.clone()
            },
            &[],
            "isn't ASCII",
        ),
        (
            CommandSpec {
                programs: Vec::new(),
                ..base.clone()
            },
            &[],
            "no program",
        ),
        (base.clone(), &["runas"], "none of the rule's keywords"),
        (
            CommandSpec {
                argument: Some(0),
                ..base.clone()
            },
            &[],
            "counts from 1",
        ),
        (
            CommandSpec {
                after_switch: words(&["user"]),
                ..base.clone()
            },
            &[],
            "needs afterUnc",
        ),
        (
            CommandSpec {
                argument: None,
                ..base.clone()
            },
            &[],
            "one of argument and afterUnc",
        ),
        (
            CommandSpec {
                after_unc: true,
                ..base.clone()
            },
            &[],
            "one of argument and afterUnc",
        ),
        (
            CommandSpec {
                next: words(&["-P"]),
                ..base.clone()
            },
            &[],
            "one of argument, afterUnc and flags",
        ),
        (
            CommandSpec {
                argument: None,
                glued: words(&["p"]),
                ..base
            },
            &[],
            "isn't a flag",
        ),
    ] {
        let keywords = words(keywords);
        let err = CommandRule::new(&spec, &keywords).unwrap_err();
        assert!(err.contains(why), "{spec:?}: {err}");
    }
    // Through the scrubber a bad command, or a regex beside one, is a
    // malformed command rule.
    for toml in [
        "[[rules]]\nid = \"c\"\nregex = 'x'\n[rules.command]\nprograms = [\"net\"]\nsubcommand = \"user\"\nargument = 2\n",
        "[[rules]]\nid = \"c\"\n[rules.command]\nprograms = [\"net\"]\nsubcommand = \"user\"\n",
    ] {
        let config = RuleConfig::from_toml(toml).unwrap();
        let err = Scrubber::new(&config).unwrap_err().to_string();
        assert!(err.contains("the command rule is malformed"), "{err}");
    }
    // An empty keyword gates nothing, so it can't stand in for the program.
    let toml = "[[rules]]\nid = \"c\"\nkeywords = [\"\", \"runas\"]\n[rules.command]\nprograms = [\"net\"]\nsubcommand = \"user\"\nargument = 2\n";
    let config = RuleConfig::from_toml(toml).unwrap();
    let err = Scrubber::new(&config).unwrap_err().to_string();
    assert!(err.contains("none of the rule's keywords"), "{err}");
    // A key the table doesn't have is refused as the config is read.
    let toml = "[[rules]]\nid = \"c\"\n[rules.command]\nprogram = [\"net\"]\n";
    assert!(RuleConfig::from_toml(toml).is_err());
}

/// The built-in opt-in rules are the TOML docs/scrub.md gives, read as the
/// specs these tests run, and a `[rules.command]` table round-trips through
/// JSON.
#[test]
fn a_command_rule_reads_back_as_written() {
    assert_eq!(RuleSpec::opt_in("generic-api-key"), None);
    for net in [Net::Use, Net::User] {
        let rule = net.rule();
        assert_eq!(rule, opt_in_rule(net.id()));
        assert_eq!(rule.command, Some(net.spec()), "{}", net.id());
        assert_eq!(rule.regex, None);
        let mut config = RuleConfig::default();
        config.rules.push(rule);
        let json = serde_json::to_value(&config).unwrap();
        let command = &json["rules"][0]["command"];
        assert!(command.get("afterUnc").is_some(), "{json}");
        assert_eq!(serde_json::from_value::<RuleConfig>(json).unwrap(), config);
    }
    let regex_only = serde_json::to_value(RuleSpec::default()).unwrap();
    assert!(regex_only.get("command").is_none(), "{regex_only}");
    #[cfg(feature = "schemars")]
    {
        let schema = serde_json::to_string(&schemars::schema_for!(RuleConfig)).unwrap();
        for key in ["afterUnc", "afterSwitch", "subcommand", "programs"] {
            assert!(schema.contains(key), "{key}");
        }
    }
}

/// Main's rows: what is no password, and the forms each password takes.
const MAIN_USE: &[(&str, Option<&str>)] = &[
    (r"net use \\srv\share /user:CORP\bob /persistent:no", None),
    (r"net use x: \\srv\share /user:bob *", None),
    (r"net use x: \\srv\share * /user:bob", None),
    (r#"net use \\srv\ipc$ "" /user:"""#, None),
    (r"net use x: \\srv\share && dir x:", None),
    (r"net use x: \\srv\share 2>nul", None),
    (r#"net use x: "\\srv\my share" s3cret"#, Some("s3cret")),
    (
        r#"{"c":"net use x: \"\\\\srv\\my share\" s3cret"}"#,
        Some("s3cret"),
    ),
    (r"net use x: \\srv\share 1234 /user:bob", Some("1234")),
    (r"net use x: \\srv\share /user:bob p4ss", Some("p4ss")),
    // The password before the user, as `net help use` lists it, or alone.
    (r"net use x: \\srv\share s3cret /user:bob", Some("s3cret")),
    (r"net use x: \\srv\share p4ss", Some("p4ss")),
    (r"net use \\srv\ipc$ /u:CORP\bob p4ss", Some("p4ss")),
    (
        r"net use x: \\srv\share /user:bob \newSecret",
        Some(r"\newSecret"),
    ),
    (
        r#"NET.EXE use x: \\srv\s /user:bob "two words""#,
        Some("two words"),
    ),
    (r"runas /user:bob cmd", None),
    // A digit before a longer word that starts with `net` isn't the command.
    (r"1netstat use x: \\srv\share /user:bob p4ss", None),
    // It over-matches a name that ends in a digit and `net`.
    (r"v2net use x: \\srv\share /user:bob p4ss", Some("p4ss")),
    // A password may start with a backslash, upper case after it too.
    (
        r"net use x: \\srv\share /user:bob \Secret123",
        Some(r"\Secret123"),
    ),
    (
        r"net use x: \\srv\share /user:bob \Tango1",
        Some(r"\Tango1"),
    ),
    (
        r#"{"c":"net use x: \\\\srv\\s /user:bob \\\\Secret1"}"#,
        Some("Secret1"),
    ),
    // A command with no password doesn't reach into the next line.
    ("net use x: /user:bob\necho hello", None),
    (r"net use /user:corp\bob \\srv\share S3cret", Some("S3cret")),
    (
        r#"{"c":"net use /user:corp\\bob \\\\srv\\share S3cret"}"#,
        Some("S3cret"),
    ),
    (
        r#"net use \\srv\share /user:"corp\bob smith" S3cret"#,
        Some("S3cret"),
    ),
    (
        r#"{"c":"net use \\\\srv\\share /user:\"corp\\bob smith\" S3cret"}"#,
        Some("S3cret"),
    ),
    (r"net use \\srv\share 'pa ss'", Some("ss'")),
    (r"net use x: \\srv\share 'it''s ok'", Some("s ok")),
    (r"net use x: \\srv\share *s3cret", Some("s3cret")),
    (
        r"net use \\srv\share /user:'corp\bob smith' S3cret",
        Some("S3cret"),
    ),
    (r"net use x: '\\srv\my share' s3cret", Some("s3cret")),
    (r"net use /user:bob x: \\srv\share S3cret", Some("S3cret")),
    (
        r"net use x: \\srv\share /user:CORP\tom S3cret",
        Some("S3cret"),
    ),
    (r#"net use \\srv\share /user:"bob p4ss"#, Some("p4ss")),
    // A bare password runs on through `\n` and `;`.
    (
        r"net use x: \\srv\share /user:bob abc\net123",
        Some("net123"),
    ),
    (r"net use x: \\srv\share p;ss", Some(";ss")),
    (r"net use x: \\srv\share 'pa';ss", Some(";ss")),
    (r"net use x: \\srv\share 'pa'\ss", Some("ss")),
    // A share after a leading `/user:` masks with the password, and a
    // `\\` password after a share is no share.
    (r"net use /user:bob \\sec\ret;echo hi", Some("ret")),
    (
        r#"{"c":"net use /user:bob \\newSecret\nnext echo"}"#,
        Some("newSecret"),
    ),
    (
        r"net use x: \\srv\share /user:bob \\pass\word # note",
        Some("word"),
    ),
    (r#"{"c":"net use \\\\srv\\ipc$ \"\" /user:\"\""}"#, None),
    // A password behind `\"`, a quote inside a single-quoted word, and a
    // share holding `;` or ending in `\`.
    (r#"net use x: \\srv\share \"p4ss""#, Some("p4ss")),
    (
        r#"{"c":"net use x: \\\\srv\\share \"p4ss\\"}"#,
        Some("p4ss"),
    ),
    (r"net use x: \\srv\share 'pa'word", Some("word")),
    (r"net use \\srv\a;b p4ss", Some("p4ss")),
    ("net use \\\\srv\\share\\ p4ss", Some("p4ss")),
    (r#"net use \\srv\share /user:bob"s p4ss"#, Some("p4ss")),
    (r"net use /user:bob * \\srv\a;b S3cret", Some("S3cret")),
    // A `*` prompt, and a single quote that never closes in its string.
    (r#"{"c":"cmd /c \"net use x: \\\\srv\\share *\""}"#, None),
    (r#"{"c":"net use x: \\\\srv\\share *\nnext"}"#, None),
    (r"net use x: \\srv\share *;echo hello", None),
    (
        r#"{"c":"net use x: '\\\\srv\\s", "msg":"it's secret"}"#,
        None,
    ),
];

/// Main's rows where the password ends: the secret, and what the line ends with.
const MAIN_ENDS: &[(&str, &str, &str)] = &[
    (
        r"net use x: \\srv\share /user:bob p@ss&echo done",
        "p@ss",
        "&echo done",
    ),
    (r"net use x: \\srv\share p@ss>nul", "p@ss", ">nul"),
    (r"net use x: \\srv\share 1234>out.txt", "1234", ">out.txt"),
    // A single-quoted password doesn't run into the next JSON field.
    (
        r#"{"c":"net use \\\\srv\\s 'p@ss\nnext","msg":"don't"}"#,
        "p@ss",
        r#""msg":"don't"}"#,
    ),
    (
        r#"{"c":"net use x: \\\\srv\\s 1234\nnext"}"#,
        "1234",
        r#"\nnext"}"#,
    ),
    (
        r#"{"c":"cmd /c \"net use x: \\\\srv\\s 1234\""}"#,
        "1234",
        r#"\""}"#,
    ),
];

const BETA_USE: &[(&str, Option<&str>)] = &[
    (r"net use \\srv\share /user:CORP\bob /persistent:no", None),
    (r"net use x: \\srv\share /user:bob *", None),
    (r"net use x: \\srv\share * /user:bob", None),
    (r#"net use \\srv\ipc$ "" /user:"""#, None),
    (r"net use x: \\srv\share && dir x:", None),
    (r"net use x: \\srv\share 2>nul", None),
    (r#"net use x: "\\srv\my share" s3cret"#, Some("s3cret")),
    (
        r#"{"c":"net use x: \"\\\\srv\\my share\" s3cret"}"#,
        Some("s3cret"),
    ),
    (r"net use x: \\srv\share 1234 /user:bob", Some("1234")),
    (r"net use x: \\srv\share /user:bob p4ss", Some("p4ss")),
    (r"net use x: \\srv\share s3cret /user:bob", Some("s3cret")),
    (r"net use x: \\srv\share p4ss", Some("p4ss")),
    (r"net use \\srv\ipc$ /u:CORP\bob p4ss", Some("p4ss")),
    (
        r"net use x: \\srv\share /user:bob \newSecret",
        Some(r"\newSecret"),
    ),
    (
        r#"NET.EXE use x: \\srv\s /user:bob "two words""#,
        Some("two words"),
    ),
    ("runas /user:bob cmd", None),
    (r"1netstat use x: \\srv\share /user:bob p4ss", None),
    (r"v2net use x: \\srv\share /user:bob p4ss", Some("p4ss")),
    (
        r"net use x: \\srv\share /user:bob \Secret123",
        Some(r"\Secret123"),
    ),
    (
        r"net use x: \\srv\share /user:bob \Tango1",
        Some(r"\Tango1"),
    ),
    (
        r#"{"c":"net use x: \\\\srv\\s /user:bob \\\\Secret1"}"#,
        Some("Secret1"),
    ),
    ("net use x: /user:bob\necho hello", None),
    (
        r#"{"ScriptBlockText":"cd c:\\\r\nnet use y: \\\\srv\\share /user:corp\\bob V@m0s\r\nnext line here"}"#,
        Some("V@m0s"),
    ),
    (
        r#"{"ScriptBlockText":"x = 00035net use y: \\\\srv\\share /user:corp\\bob V@m0s"}"#,
        Some("V@m0s"),
    ),
    (r"net use x: \\srv\reports p4ss", Some("p4ss")),
    (r"net use x: \\srv\share >nul", None),
    ("net use /user:bob x: p4ss", Some("p4ss")),
    (r"net use x: \\srv\share /persistent:no p4ss", Some("p4ss")),
    (r#"net use x: \\srv\share /user:"" p4ss"#, Some("p4ss")),
    (r"net use x: \\srv\share p^&ss", Some("ss")),
    (r#"net use x: "\\srv\my share p4ss"#, Some("p4ss")),
    (
        r"net use x: \\srv\share /comment:'two words p4ss",
        Some("p4ss"),
    ),
    (
        r#"{"ScriptBlockText":"net use y: \\\\srv\\share\r\nWrite-Host done"}"#,
        None,
    ),
    (
        r#"Dec 13 host app: {"c":"net use y: \\\\srv\\share p4ss","k":"v"}"#,
        Some("p4ss"),
    ),
];

const BETA_USER: &[(&str, Option<&str>)] = &[
    ("net user bob *", None),
    ("net user bob", None),
    ("net user /domain", None),
    ("net user bob /domain", None),
    ("net user bob && dir", None),
    ("net user bob 2>nul", None),
    ("net localgroup administrators bob /add", None),
    ("netstat user bob p4ss", None),
    (r"net use x: \\srv\share p4ss", None),
    ("net user\necho hello world", None),
    ("net user /add carol t0pS3cr3t!", Some("t0pS3cr3t!")),
    ("net user carol t0pS3cr3t! /add", Some("t0pS3cr3t!")),
    (r#"net user /add carol "two words""#, Some("two words")),
    (
        r#"{"c":"net user /add carol \"two words\""}"#,
        Some("two words"),
    ),
    ("net user carol 1234 /add", Some("1234")),
    ("net user carol 1234>out.txt", Some("1234")),
    (r#"{"c":"net user carol 1234\nnext"}"#, Some("1234")),
    ("net user carol 1>nul", None),
    (r#"net user "Carol Ng" p4ss /domain"#, Some("p4ss")),
    (r#"{"c":"cmd /c \"net user carol 1234\""}"#, Some("1234")),
    (r#"{"c":"net user bob\nnet user carol p4ss"}"#, Some("p4ss")),
    (r"net user carol pa\ss", Some(r"pa\ss")),
    (r"net user carol 12\x34", Some(r"12\x34")),
    ("net user carol *s3cret", Some("s3cret")),
    ("net user carol 123*s3cret", Some("123*s3cret")),
    ("net user carol 'two words'", Some("two words")),
    ("net user 'Carol Ng' p4ss", Some("p4ss")),
    ("net user carol 'it''s here'", Some("s here")),
    (r#"{"c":"net user 'Carol Ng' p4ss"}"#, Some("p4ss")),
    ("# net user since the password may show", Some("the")),
    (
        r#""powershell.exe"  /c net user DefaultAccount /active:yes"#,
        None,
    ),
    (
        r"C:\Windows\system32\net1 user DefaultAccount /active:yes",
        None,
    ),
    (
        r#""C:\Windows\system32\net.exe" user DefaultAccount /active:yes"#,
        None,
    ),
    (
        r"C:\Windows\system32\net1 user DefaultAccount P@ssw0rd",
        Some("P@ssw0rd"),
    ),
    (
        r#""C:\Windows\system32\net.exe" user DefaultAccount P@ssw0rd"#,
        Some("P@ssw0rd"),
    ),
    (r#"net user /add toby "pamBeesly<3""#, Some("pamBeesly")),
    (
        r#"{"c":"net user /add toby \"pamBeesly<3\""}"#,
        Some("pamBeesly"),
    ),
    ("net user bob 'unclosed", Some("unclosed")),
    ("net user bob * /add", None),
    (r#"{"c":"net user bob pa\\ss"}"#, Some(r"pa\\ss")),
    (r"net user carol pa\nts", Some("ts")),
    ("net user carol p;ss", Some("ss")),
    (
        r#"{"ScriptBlockText":"net user bob\r\nWrite-Host hello"}"#,
        None,
    ),
];

const RULED: &[(Net, &str, &str, Option<&str>, usize)] = &[
    (
        Net::Use,
        "net use x: \\\\srv\\share ^\np4ss",
        "p4ss",
        None,
        1,
    ),
    (
        Net::Use,
        "net use x: \\\\srv\\share /user:bob ^\r\n  p4ss",
        "p4ss",
        None,
        1,
    ),
    (
        Net::Use,
        "net use x: \\\\srv\\share /user:bob `\n  p4ss",
        "p4ss",
        None,
        1,
    ),
    (
        Net::Use,
        "net use x: \\\\srv\\share /user:bob `\r\n  p4ss",
        "p4ss",
        None,
        1,
    ),
    (
        Net::Use,
        "net use x: \\\\srv\\share \"pa ss^\nnet use y: \\\\srv\\b x",
        "pa ss",
        None,
        2,
    ),
    (
        Net::Use,
        "net use x: \\\\srv\\share /user:bob p4ss\nnext line",
        "p4ss",
        Some("\nnext line"),
        1,
    ),
    (
        Net::Use,
        r#"net use \\srv\share /user:"bob\"s" p4ss"#,
        "p4ss",
        None,
        1,
    ),
    (
        Net::Use,
        r#"net use /user:"bob\"s" \\srv\share p4ss"#,
        "p4ss",
        None,
        1,
    ),
    (
        Net::Use,
        r#"net use /user:"bob p;ss" # note"#,
        "p;ss",
        None,
        1,
    ),
    (
        Net::Use,
        r"net use /user:'bob '\\srv\my share' p4ss",
        "p4ss",
        None,
        1,
    ),
    (
        Net::Use,
        r"net use \\srv\share 'p4&net use y: \\srv\b s3cret",
        "s3cret",
        None,
        2,
    ),
    (Net::Use, "net use /user:bob@corp.local x:", "x:", None, 1),
    (
        Net::Use,
        r#"net use \\srv\share "pa ss"" /delete"#,
        "pa ss",
        None,
        1,
    ),
    (Net::User, "net user carol ^\np4ss", "p4ss", None, 1),
    (Net::User, "net user carol `\np4ss", "p4ss", None, 1),
    (
        Net::User,
        "net user carol \"p4 ss^\nnext line\"",
        "p4 ss",
        Some("\nnext line\""),
        1,
    ),
    (
        Net::User,
        "net user carol p4ss\nnet user bob x",
        "p4ss",
        None,
        2,
    ),
];

/// Main's rows where a quote around the user name, or one a password opens
/// and never closes, hid a password 0.4.7 masked, and where the password sits.
const QUOTED_USER: &[(&str, Range<usize>)] = &[
    (
        "net use \"\\\\srv\\my share\" 'p4;x; net use \\\\srv\\share /user:'bob 'p4\" /savecred",
        63..67,
    ),
    (
        "net use \"\\\\srv\\my share\" /user:\"bob pa'ss'\" 2>nul",
        36..43,
    ),
    (
        "net use '\\\\srv\\my share' /user:\"bob 1234\" # note",
        36..41,
    ),
    ("net use /user:\"bob p;ss\" # note", 19..24),
    (
        "net use /user:'corp\\bob smith' Z: '\\\\srv\\my share' pa`ss\\x; net use x: '\\\\srv\\my share' /user:'bob pass' 2>nul",
        99..104,
    ),
    (
        "net use /user:bob\\ \"\\\\srv\\my share\" 'p4\\x & net use Z: '\\\\srv\\my share' /user:bob 'pa \"ss'\\x",
        82..92,
    ),
    (
        "net use Z: '\\\\srv\\my share' /user:\"bob 'p4\" 2>nul",
        39..43,
    ),
    (
        "net use Z: \\\\srv\\a;b /user:bob pass'&net use * \\\\srv\\share\\ /user:\"bob 'it''s ok'\" ok",
        71..82,
    ),
    (
        "net use \\\\srv\\ipc$ /user:CORP\\tom 'it''s ok'\nnext /savecred & net use \\\\srv\\share\\ /savecred /user:\"bob p;ss\" # note",
        104..109,
    ),
    (
        "net use \\\\srv\\share /USER:corp\\nancy 'p4\\x&net use x: '\\\\srv\\my share' /savecred /user:\"bob p;ss",
        92..96,
    ),
    (
        "net use \\\\srv\\share\\ /user:\"bob \\\\sec\\ret;net use /u:bob \\\\srv\\share\\ 'pa'\\ss\" ok",
        32..41,
    ),
    ("net use \\\\srv\\share\\ /user:'bob pass' ok", 32..37),
    (
        "net use x: '\\\\srv\\my share' 'p4 & net use x: \\\\10.0.0.5\\c$ /savecred /user:'bob 'it''s ok'>nul",
        80..94,
    ),
    (
        "net use x: '\\\\srv\\my share' 'pa \"ss'\nnext /user:'corp\\bob smith'\nnet use * \\\\srv\\share /user:\"bob abc\\net123\" # note",
        98..109,
    ),
    (
        "net use x: \\\\srv\\ipc$ /user:\"bob 'it''s ok'\" # note",
        33..44,
    ),
    (
        "{\"c\":\"net use /user:'corp\\\\bob smith' Z: '\\\\\\\\srv\\\\my share' pa`ss\\\\x; net use x: '\\\\\\\\srv\\\\my share' /user:'bob pass' 2>nul\",\"k\":\"hello\"}",
        113..118,
    ),
    (
        "{\"c\":\"net use /user:\\\"bob p;ss\\\" # note\",\"k\":\"hello\"}",
        26..32,
    ),
    (
        "{\"c\":\"net use /user:\\\"bob\\\\\\\"s\\\" * \\\\\\\\srv\\\\share 'p4\\nnext&net use /user:'bob \\\"pa\\\"\\\"ss\\\"\\\\x /savecred\",\"k\":\"hello\"}",
        79..94,
    ),
    (
        "{\"c\":\"net use /user:bob@corp.local Z: \\\\\\\\10.0.0.5\\\\c$ 'p4;x\\nnet use '\\\\\\\\srv\\\\my share' /user:'bob pa'ss'\\\\x\",\"k\":\"hello\"}",
        101..110,
    ),
    (
        "{\"c\":\"net use /user:bob\\\\ \\\"\\\\\\\\srv\\\\my share\\\" 'p4\\\\x & net use Z: '\\\\\\\\srv\\\\my share' /user:bob 'pa \\\"ss'\\\\x\",\"k\":\"hello\"}",
        98..110,
    ),
    (
        "{\"c\":\"net use Z: '\\\\\\\\srv\\\\my share' /user:\\\"bob 'p4\\\" 2>nul\",\"k\":\"hello\"}",
        49..54,
    ),
    (
        "{\"c\":\"net use Z: \\\\\\\\srv\\\\a;b /user:bob pass'&net use * \\\\\\\\srv\\\\share\\\\ /user:\\\"bob 'it''s ok'\\\" ok\",\"k\":\"hello\"}",
        85..97,
    ),
    (
        "{\"c\":\"net use \\\"\\\\\\\\srv\\\\my share\\\" 'p4;x; net use \\\\\\\\srv\\\\share /user:'bob 'p4\\\" /savecred\",\"k\":\"hello\"}",
        77..82,
    ),
    (
        "{\"c\":\"net use \\\"\\\\\\\\srv\\\\my share\\\" /user:\\\"bob pa'ss'\\\" 2>nul\",\"k\":\"hello\"}",
        48..56,
    ),
    (
        "{\"c\":\"net use \\\\\\\\10.0.0.5\\\\c$ 'p4\\nnext; net use '\\\\\\\\srv\\\\my share' /u:bob 'pa'\\\\ss&echo hi\",\"k\":\"hello\"}",
        77..85,
    ),
    (
        "{\"c\":\"net use \\\\\\\\srv\\\\ipc$ /user:CORP\\\\tom 'it''s ok'\\nnext /savecred & net use \\\\\\\\srv\\\\share\\\\ /savecred /user:\\\"bob p;ss\\\" # note\",\"k\":\"hello\"}",
        120..126,
    ),
    (
        "{\"c\":\"net use \\\\\\\\srv\\\\share /USER:corp\\\\nancy 'p4\\\\x&net use x: '\\\\\\\\srv\\\\my share' /savecred /user:\\\"bob p;ss\",\"k\":\"hello\"}",
        107..111,
    ),
    (
        "{\"c\":\"net use \\\\\\\\srv\\\\share\\\\ /user:'bob pass' ok\",\"k\":\"hello\"}",
        42..47,
    ),
    (
        "{\"c\":\"net use \\\\\\\\srv\\\\share\\\\ /user:\\\"bob \\\\\\\\sec\\\\ret;net use /u:bob \\\\\\\\srv\\\\share\\\\ 'pa'\\\\ss\\\" ok\",\"k\":\"hello\"}",
        43..55,
    ),
    (
        "{\"c\":\"net use x: '\\\\\\\\srv\\\\my share' 'p4 & net use x: \\\\\\\\10.0.0.5\\\\c$ /savecred /user:'bob 'it''s ok'>nul\",\"k\":\"hello\"}",
        92..106,
    ),
    (
        "{\"c\":\"net use x: \\\\\\\\srv\\\\ipc$ /user:\\\"bob 'it''s ok'\\\" # note\",\"k\":\"hello\"}",
        43..55,
    ),
    (
        r#"net use "\\srv\my share" 'p4;x /user:bob\;net use '\\srv\my share' /user:bob \newSecret;echo hi"#,
        77..87,
    ),
];

/// Main's rows with a value ending in a break character or a run of them, a
/// share or user name holding one, a capital escape before `net`, or a
/// password beside a JSON string's close.
const MAIN_BREAKS: &[&str] = &[
    r"\Nnet use x: \\srv\share p4ss",
    r"\Rnet use x: \\srv\share p4ss",
    r"net use \\srv\a&b p4ss",
    r"net use \\srv\share; p4ss",
    r"net use \\srv\share\n p4ss",
    r#"net use "\\srv\a&" p4ss"#,
    r#"net use "\\srv\a;net" p4ss"#,
    r#"net use "\\srv\a\n" p4ss"#,
    r"net use x: /user:bob&1 p4ss",
    r"net use x: /user:bob; p4ss",
    r"net use x: /user:bob\n p4ss",
    r#"net use x: /user:"bob\n" p4ss"#,
    r#"net use x: /user:bob"" p4ss"#,
    r"net use x: \\srv\share p4ss;",
    r"net use x: \\srv\share ;",
    r"net use x: \\srv\share p4ss\net",
    r"net use x: \\srv\share p4ss\n /savecred",
    r"net use x: \\srv\share 1234;",
    r"net use \\srv\share P@ss&w0rd&& dir",
    r"net use /user:'bob p;ss&;net use x: \\srv\share p4ss",
    r#"{"c":"net use x: \\\\srv\\share \"p4ss\\\"","k":"hello"}"#,
    // A second command's quoted user, reached from the first command.
    r#"\Rnet use "\\srv\my share" /savecred 'p4;; \Nnet use /user:"bob * "\\srv\a\n" 'pa'ss"#,
    r#"net use \\srv\a&b /user:bob"" /delete pass'&&x\tnet use /user:"bob * \\srv\share; \"\\">nul"#,
    r"net use \\srv\internet /user:bob p4ss",
    r"net use \\srv\s & xnet use /user:bob p4ss",
    // Runs of breaks, and a user name opening on an escape or a `""`.
    r"net use \\srv\a&&b p4ss",
    r"net use \\srv\a;;b p4ss",
    r"net use x: \\srv\share pa;;ss",
    r"net use x: \\srv\share pa\n;ss",
    r"net use x: \\srv\share pa;\nss",
    r"net use x: \\srv\share pa\n\nss",
    r#"net use \\srv\share /user:"\bob p4ss"#,
    r#"net use \\srv\share /user:"bob""s p4ss"#,
    // An unclosed `'` user, and a JSON string's close after it or a password.
    r#"net use \\srv\share /user:'bob "pa ss";"#,
    r#"net use * \\srv\share /user:'bob \"p4ss"\n; dir"#,
    r#"{"c":"net use \\\\srv\\a&b p4ss\""}"#,
    r#"{"c":"net use \\\\srv\\share /user:'bob p4ss","k":"hello"}"#,
    r#"{"c":"net use \\\\srv\\share /user:'bob \"pa ss\";","k":"hello"}"#,
    // The otrf-apt29 shape: a `\"` close before `,` is no JSON string's close.
    r#"{"m":"value=\"00035net use y: https://d.docs.live.net/E260BEAE58AE0245 /user:bob@outlook.com \"p4ss!2020\", 0, 5\"\r\n","v":"1"}"#,
    // The same text decoded, as a JSON field's value is scrubbed.
    r#"value="00035net use y: https://d.docs.live.net/E260BEAE58AE0245 /user:bob@outlook.com "p4ss!2020", 0, 5""#,
    r#"net use z: \\srv\c /user:bob "p4ss","k""#,
];

const REVIEW: &[(&str, &str)] = &[
    (
        r#"{"c":"net use \\\\srv\\s /user:'bob p4ss","k":"hello"}"#,
        r#"{"c":"net use \\\\srv\\s /user:'bob [M]","k":"hello"}"#,
    ),
    (
        r#"{"c":"net use x: \\\\srv\\share \"p4ss\\\"","k":"hello"}"#,
        r#"{"c":"net use x: \\\\srv\\share [M]","k":"hello"}"#,
    ),
    (
        r#"{"c":"net use x: \\\\srv\\share \"p4ss\\"}"#,
        r#"{"c":"net use x: \\\\srv\\share [M]"}"#,
    ),
    (
        r#"{"c":"net use x: \\\\srv\\share \"p4ss","k":"hello"}"#,
        r#"{"c":"net use x: \\\\srv\\share [M]","k":"hello"}"#,
    ),
    (
        r#"{"c":"net use \\\\srv\\s /user:\"bob smith\"","k":"hello"}"#,
        r#"{"c":"net use \\\\srv\\s /user:\"bob [M]","k":"hello"}"#,
    ),
    (
        r#"{"c":"net use x: \\\\srv\\share /user:bob" , "k": "hello"}"#,
        r#"{"c":"net use x: \\\\srv\\share /user:bob" , "k": "hello"}"#,
    ),
    (
        r"\Nnet use x: \\srv\share p4ss",
        r"\Nnet use x: \\srv\share [M]",
    ),
    (
        r"\Rnet use x: \\srv\share p4ss",
        r"\Rnet use x: \\srv\share [M]",
    ),
    (
        r"internet use x: \\srv\share p4ss",
        r"internet use x: \\srv\share [M]",
    ),
    (
        r"dotnet use x: \\srv\share p4ss",
        r"dotnet use x: \\srv\share [M]",
    ),
    (r"net use \\srv\a&b p4ss", r"net use \\srv\a&b [M]"),
    (r"net use \\srv\share; p4ss", r"net use \\srv\share; [M]"),
    (r"net use \\srv\share\n p4ss", r"net use \\srv\share\n [M]"),
    (r#"net use "\\srv\a&" p4ss"#, r#"net use "\\srv\a&" [M]"#),
    (
        r#"net use "\\srv\a;net" p4ss"#,
        r#"net use "\\srv\a;net" [M]"#,
    ),
    (r#"net use "\\srv\a\n" p4ss"#, r#"net use "\\srv\a\n" [M]"#),
    ("net use x: /user:bob&1 p4ss", "net use x: /user:bob&1 [M]"),
    ("net use x: /user:bob; p4ss", "net use x: /user:bob; [M]"),
    (
        r"net use x: /user:bob\n p4ss",
        r"net use x: /user:bob\n [M]",
    ),
    (
        r#"net use x: /user:"bob\n" p4ss"#,
        r#"net use x: /user:"bob\n" [M]"#,
    ),
    (
        r#"net use x: /user:"bob":1 p4ss"#,
        r#"net use x: /user:"bob":1 [M]"#,
    ),
    (
        r#"net use x: /user:bob"" p4ss"#,
        r#"net use x: /user:bob"" [M]"#,
    ),
    (
        r"net use x: \\srv\share p4ss;",
        r"net use x: \\srv\share [M]",
    ),
    (r"net use x: \\srv\share ;", r"net use x: \\srv\share [M]"),
    (
        r"net use x: \\srv\share p4ss;net",
        r"net use x: \\srv\share [M]",
    ),
    (
        r"net use x: \\srv\share p4ss\net",
        r"net use x: \\srv\share [M]",
    ),
    (
        r"net use x: \\srv\share p4ss\net.1",
        r"net use x: \\srv\share [M]",
    ),
    (
        r"net use x: \\srv\share p4ss\n /savecred",
        r"net use x: \\srv\share [M] /savecred",
    ),
    (
        r"net use x: \\srv\share 1234;",
        r"net use x: \\srv\share [M]",
    ),
    (
        r"net use /user:bob \\srv\share *",
        "net use /user:bob [M] *",
    ),
    (
        r"net use /user:bob \\srv\share 2>nul",
        "net use /user:bob [M] 2>nul",
    ),
    (
        r#"net use x: \\srv\share "p4ss\"#,
        r"net use x: \\srv\share [M]",
    ),
    (
        r#"net use "\\srv\my share" 'p4;x /user:bob\;net use '\\srv\my share' /user:bob \newSecret;echo hi"#,
        r#"net use "\\srv\my share" [M]net use '\\srv\my share' /user:bob [M] hi"#,
    ),
    (
        r#"net use x: \\srv\s "p4ss" /persistent:no"#,
        r"net use x: \\srv\s [M] /persistent:no",
    ),
    (r"net use \\srv\s /user:bob", r"net use \\srv\s /user:bob"),
    (
        r"net use x: \\srv\share /user:bob p@ss&echo done",
        r"net use x: \\srv\share /user:bob [M]&echo done",
    ),
    (
        r"net use x: \\srv\share p@ss|more",
        r"net use x: \\srv\share [M]|more",
    ),
    (
        r"net use x: \\srv\share P@ss&w0rd>nul",
        r"net use x: \\srv\share [M]&w0rd>nul",
    ),
    (
        r"net use x: \\srv\share p4ss&net use y: \\srv\b s3cret",
        r"net use x: \\srv\share [M]&net use y: \\srv\b [M]",
    ),
    (
        "net use x: /user:bob&echo hi",
        "net use x: /user:bob&echo [M]",
    ),
    // The password is the argument after the share, whichever comes first.
    (
        r"net use \\srv\share S3cret /user:corp\bob",
        r"net use \\srv\share [M] /user:corp\bob",
    ),
    (
        r"net use Z: \\srv\share /user:corp\bob S3cret /persistent:no",
        r"net use Z: \\srv\share /user:corp\bob [M] /persistent:no",
    ),
    (
        r"net use /user:corp\bob \\srv\share S3cret",
        r"net use /user:corp\bob \\srv\share [M]",
    ),
    (
        r"net use /user:corp\bob Z: \\srv\share S3cret",
        r"net use /user:corp\bob Z: \\srv\share [M]",
    ),
    (
        r"net use Z: /user:corp\bob \\srv\share S3cret",
        r"net use Z: /user:corp\bob \\srv\share [M]",
    ),
    // A quoted user name is one value, so its blank splits no password off it.
    (
        r#"net use /user:"corp\bob smith" \\srv\share S3cret"#,
        r#"net use /user:"corp\bob smith" \\srv\share [M]"#,
    ),
    (
        r#"{"c":"net use /user:\"corp\\bob smith\" \\\\srv\\share S3cret"}"#,
        r#"{"c":"net use /user:\"corp\\bob smith\" \\\\srv\\share [M]"}"#,
    ),
    (
        r"net use /user:bob \\srv\ipc$ S3cret",
        r"net use /user:bob \\srv\ipc$ [M]",
    ),
    // A UNC after the switch that is no plain `\\host\share` may be the
    // password, so it masks with the next word.
    (
        r"net use /user:bob \\P@ss\w0rd! extra",
        r"net use /user:bob [M]",
    ),
    (r"net use /user:bob \\a\b%c extra", r"net use /user:bob [M]"),
    (
        r#"{"c":"net use /user:bob \\\\P@ss\\w0rd! extra"}"#,
        r#"{"c":"net use /user:bob [M]"}"#,
    ),
    (
        r"net use /user:bob \\sec\ret;echo hi",
        r"net use /user:bob [M]",
    ),
    (
        r"net use /user:bob \\sec\ret\necho hi",
        r"net use /user:bob [M]",
    ),
    (
        r"net use /user:bob \\srv\share\ extra",
        r"net use /user:bob [M]",
    ),
];

/// A pretty-printed member masks every command its compact record masks, a
/// later one after an unclosed quote included.
#[test]
fn a_pretty_printed_member_masks_each_command() {
    let s = Net::Use.alone();
    for line in [
        "net use /user:\"bob Z: \\\\srv\\share /persistent:no pa'ss'>nul\n\\Nnet use /user:\"bob\\n\" Z: \\\\srv\\a;b 1234\\n",
        "\\Nnet use \"\\\\srv\\my share\" /user:\"bob /delete 'it''s ok';&\\Nnet use * '\\\\srv\\my share' /delete /user:bob\\ \"pa\"\"ss\"",
    ] {
        let j = serde_json::to_string(line).unwrap();
        let compact = rule_masks(&s, &format!("{{\"c\":{j}}}"));
        let member = rule_masks(&s, &format!("{{\n  \"c\": {j}\n}}"));
        assert!(
            (0..compact.len()).all(|i| !compact[i] || member[i + 4]),
            "{line}"
        );
    }
}

/// The two bundled rules that name a password by its flag, mysql's and sqlcmd's.
fn client_config() -> RuleConfig {
    let mut config = RuleConfig::default();
    let bundled = RuleConfig::from_toml(BUNDLED).unwrap();
    config.rules.extend(
        bundled
            .rules
            .into_iter()
            .filter(|r| r.command.as_ref().is_some_and(|c| !c.glued.is_empty())),
    );
    assert_eq!(config.rules.len(), 2);
    config
}

/// A flag names the password a database client takes: mysql's `-p` and
/// `--password=` with it glued on, sqlcmd's `-P` glued or before it. mysql's
/// bare `-p` prompts, its `-P` is a port, and sqlcmd's `-p` prints statistics.
#[test]
fn a_flag_names_the_password_a_client_takes() {
    let config = client_config();
    let s = Scrubber::new(&config).unwrap();
    let key = HashKey::new(b"command-tokens-16".to_vec()).unwrap();
    let hashed = ScrubRules::new(&config)
        .and_then(|rules| rules.policy().redaction(Redaction::Hash(key)).build())
        .unwrap();
    // Every row whose finds go wrong, so one run shows them all.
    let mut wrong = Vec::new();
    let mut row = |text: &str, want: &[&str]| {
        let got: Vec<&str> = finds(&s, text).into_iter().map(|r| &text[r]).collect();
        if got != want {
            wrong.push(format!("{text}: {got:?}"));
        }
        // A scrubbed line scrubs to itself, its tokens masked or hashed.
        for s in [&s, &hashed] {
            let once = scrubbed(s, text);
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let twice = s.scrub_text_with(once.as_bytes(), &mut scratch, &mut report);
            assert_eq!(twice, None, "{once}");
        }
    };
    // Scrubbed tokens before a password leave the bound to read it.
    row(
        &format!(
            "mysql {}-phunter2xyz db",
            "-p[GRIPPO_MYSQL_PASSWORD_FLAG_REDACTED] ".repeat(40)
        ),
        &["hunter2xyz"],
    );
    for (text, want) in [
        ("mysql -P 3306 -u root -phunter2xyz db", &["hunter2xyz"][..]),
        ("mysql -u root -p db", &[]),
        ("mysql -u root db", &[]),
        (
            "/usr/bin/mysqldump --user=root --password=hunter2xyz db",
            &["hunter2xyz"],
        ),
        ("mariadb -h db -p'hunter 2xyz' db", &["'hunter 2xyz'"]),
        ("MYSQL.EXE -u root \"-phunter2xyz\"", &["hunter2xyz"]),
        ("mysql -u root '-phunter2xyz' db", &["hunter2xyz"]),
        ("mysql '-phunter 2xyz' db", &["hunter 2xyz"]),
        ("mysql \"-phunter 2xyz\" db", &["hunter 2xyz"]),
        ("mysql \"-phunter 2xyz", &["hunter 2xyz"]),
        ("mysql -p'hunter 2xyz", &["'hunter 2xyz"]),
        ("mysql -p\"hunter 2xyz", &["\"hunter 2xyz"]),
        ("mysql -u root -p[MY_PASS] db", &["[MY_PASS]"]),
        ("mysql --password=\"hunter2xyz\" db", &["\"hunter2xyz\""]),
        ("sqlcmd -S h -U sa -P [a_b]", &["[a_b]"]),
        ("sqlcmd -S h -U sa -P \"\" -P hunter2xyz", &["hunter2xyz"]),
        ("sqlcmd -S h -U sa -P * -P hunter2xyz", &["hunter2xyz"]),
        ("mysqladmin -phunter2xyz", &[]),
        ("sqlcmd -S host -U sa -P hunter2xyz", &["hunter2xyz"]),
        ("sqlcmd -S host -U sa -Phunter2xyz -p", &["hunter2xyz"]),
        (
            "bcp db.dbo.t out t.dat -S host -U sa -P \"hunter2xyz\"",
            &["\"hunter2xyz\""],
        ),
        ("sqlcmd -S host -U sa -P \"\"", &[]),
        (
            "mysql -poldsecret -pnewsecret db",
            &["oldsecret", "newsecret"],
        ),
        (
            "mysql --password=oldsecret -pnewsecret",
            &["oldsecret", "newsecret"],
        ),
        (
            "sqlcmd -S h -P a1secret -P b2secret",
            &["a1secret", "b2secret"],
        ),
        (
            "sqlcmd -S h -Pa1secret -P b2secret",
            &["a1secret", "b2secret"],
        ),
        (
            "sqlcmd -S h -P a1secret -Pb2secret",
            &["a1secret", "b2secret"],
        ),
        ("mysql -p\"\" -phunter2xyz db", &["hunter2xyz"]),
        ("mysql -p'' -phunter2xyz db", &["hunter2xyz"]),
        ("mysql --password=\"\" -phunter2xyz db", &["hunter2xyz"]),
        ("sqlcmd -S h -U sa -P\"\" -P hunter2xyz", &["hunter2xyz"]),
        ("mysql -p\"\" db", &[]),
        (
            r#"{"cmd":"mysql -poldsecret -pnewsecret db","n":1}"#,
            &["oldsecret", "newsecret"],
        ),
        ("sqlcmd -S host -p -U sa", &[]),
        ("psql -p 5432 -U bob", &[]),
        (
            r#"{"cmd":"mysql -u root -phunter2xyz db","n":1}"#,
            &["hunter2xyz"],
        ),
        // A string after `:` that ends a member reads as JSON, its `\t` a blank.
        (
            r#"Dec 13 host app: "cmd": "mysql -u root\t-phunter2xyz","#,
            &["hunter2xyz"],
        ),
        // The string's close ends a quote the password left open.
        (r#"x: "mysql -p'hunter2xyz", "k": 1"#, &["'hunter2xyz"]),
        // Inside `"`, `''` is the password itself.
        ("mysql -u root \"-p''\" db", &["''"]),
        // A token keeps the `\"` a field mask wrote after it.
        (
            r#"msg="mysql --password=\"[CREDENTIAL_FIELD_REDACTED]\" db""#,
            &[],
        ),
        // With no string open, a `"` then a blank opens a run the C runtime
        // reads on, so the password goes on to its close or the line's end.
        ("mysql -u root -phunter\" 2xyz\" db", &["hunter\" 2xyz\""]),
        ("mysql -phunter\" 2xyz", &["hunter\" 2xyz"]),
        (
            "mysql -phunter\" 2xyz\" -pnew2secret db",
            &["hunter\" 2xyz\"", "new2secret"],
        ),
        (
            r#"{"cmd":"mysql -phunter\" 2xyz\" db"}"#,
            &[r#"hunter\" 2xyz\""#],
        ),
        // A string open before the command closes at the quote.
        (r#"cmd="mysql -phunter2xyz" other=1"#, &["hunter2xyz"]),
    ] {
        row(text, want);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A flag command is read once, however many passwords it names, so the
/// bound spends the command's length.
#[test]
fn a_flag_command_is_read_once() {
    let config = RuleConfig::from_toml(BUNDLED).unwrap();
    let spec = config
        .rules
        .iter()
        .find(|r| r.id == "grippo-mysql-password-flag")
        .and_then(|r| r.command.clone())
        .unwrap();
    let rule = CommandRule::new(&spec, &[]).unwrap();
    let token = "-p[GRIPPO_MYSQL_PASSWORD_FLAG_REDACTED] ".repeat(40);
    for (text, want) in [
        ("mysql -psecret1 db".to_owned(), &["secret1"][..]),
        (
            "mysql -poldsecret -pnewsecret db".to_owned(),
            &["oldsecret", "newsecret"],
        ),
        (format!("mysql {token}-phunter2xyz db"), &["hunter2xyz"]),
    ] {
        let mut starts = Vec::new();
        rule.starts(text.as_bytes(), None, &mut starts);
        let mut scan = CommandScan::new(text.len());
        let full = scan.room;
        let (mut from, mut got) = (0, Vec::new());
        while let Some((_, secret)) = rule.next(text.as_bytes(), from, &starts, &mut scan) {
            got.push(&text[secret.clone()]);
            from = secret.end;
        }
        assert_eq!(got, want, "{text}");
        assert_eq!(full - scan.room, text.len() - "mysql ".len(), "{text}");
    }
}
