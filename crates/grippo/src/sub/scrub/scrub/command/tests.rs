// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/command/tests.rs
// Purpose:   Tests for masking passwords in command lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::ops::Range;

use super::super::config::CommandSpec;
use super::super::tests::{opt_in_rule, scrubs_in_linear_time};
use super::super::{
    BUNDLED, FindKind, GITLEAKS, HashKey, Redaction, RuleConfig, RuleSpec, ScrubRules, Scrubber,
};
use super::CommandRule;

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

/// `text` with each secret `s` finds written as `[M]`.
fn masked(s: &Scrubber, text: &str) -> String {
    let mut out = text.to_owned();
    for at in finds(s, text).into_iter().rev() {
        out.replace_range(at, "[M]");
    }
    out
}

/// Each text of `rows` masks to the text beside it. Every row that fails is shown.
fn check(s: &Scrubber, rows: &[(&str, &str)]) {
    let token = ::regex::Regex::new(r"\[[A-Z_]+_REDACTED\]").unwrap();
    let mut wrong = Vec::new();
    for &(text, want) in rows {
        let once = scrubbed(s, text);
        let shown = token.replace_all(&once, "[M]").into_owned();
        for (way, got) in [("finds", masked(s, text)), ("scrubs", shown)] {
            if got != want {
                wrong.push(format!("{text}\n  {way}  {got}\n  want {want}"));
            }
        }
        if scrubbed(s, &once) != once {
            wrong.push(format!("{once}\n  scrubbed twice"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The password follows the share or the user's switch, and masks to the
/// command's end where a quote leaves its own end unclear.
#[test]
fn net_use_masks_the_password_after_its_share_or_user() {
    check(
        &Net::Use.alone(),
        &[
            // No password, or one typed at a prompt.
            (
                r"net use \\srv\share /user:CORP\bob /persistent:no",
                r"net use \\srv\share /user:CORP\bob /persistent:no",
            ),
            (
                r"net use x: \\srv\share * /user:bob",
                r"net use x: \\srv\share * /user:bob",
            ),
            (
                r#"net use \\srv\ipc$ "" /user:"""#,
                r#"net use \\srv\ipc$ "" /user:"""#,
            ),
            (
                r"net use x: \\srv\share *;echo hello",
                r"net use x: \\srv\share *;echo hello",
            ),
            (
                r"net use x: \\srv\share && dir x:",
                r"net use x: \\srv\share && dir x:",
            ),
            (
                r"net use x: \\srv\share 2>nul",
                r"net use x: \\srv\share 2>nul",
            ),
            (
                "net use x: /user:bob\necho hello",
                "net use x: /user:bob\necho hello",
            ),
            (r"runas /user:bob cmd", r"runas /user:bob cmd"),
            (
                r"1netstat use x: \\srv\share /user:bob p4ss",
                r"1netstat use x: \\srv\share /user:bob p4ss",
            ),
            // After the share, before or after the switch.
            (
                r"net use x: \\srv\share p4ss",
                r"net use x: \\srv\share [M]",
            ),
            (
                r"net use x: \\srv\share p4ss /user:bob",
                r"net use x: \\srv\share [M] /user:bob",
            ),
            (
                r"NET.EXE use x: \\srv\share /user:bob p4ss & echo done",
                r"NET.EXE use x: \\srv\share /user:bob [M] & echo done",
            ),
            (
                r"net use \\srv\ipc$ /u:CORP\bob \p4ss",
                r"net use \\srv\ipc$ /u:CORP\bob [M]",
            ),
            (
                r"net use /user:bob \\srv\share * p4ss",
                r"net use /user:bob \\srv\share * [M]",
            ),
            (
                r"net use x: https://host/dav p4ss",
                r"net use x: https://host/dav [M]",
            ),
            // After the switch with no share, past the drive.
            (r"net use /user:bob x: pass:", r"net use /user:bob x: [M]"),
            // Quoted, with its close clear.
            (
                r#"net use x: "\\srv\my share" /user:"corp\bob smith" "p4 ss" /savecred"#,
                r#"net use x: "\\srv\my share" /user:"corp\bob smith" [M] /savecred"#,
            ),
            // Unclear, so the rest of the command masks.
            (
                r#"net use \\srv\share /user:"bob p4ss /savecred"#,
                r#"net use \\srv\share /user:"bob [M]"#,
            ),
            (
                r#"net use \\srv\share "p4"ss" x"#,
                r"net use \\srv\share [M]",
            ),
            (
                r"net use x: \\srv\share 'it''s ok' /user:bob",
                r"net use x: \\srv\share [M]",
            ),
            (r"net use \\srv\share *", r"net use \\srv\share *"),
            ("net use", "net use"),
            // Ended by a redirect or the next command outside its quotes.
            (
                r"net use x: \\srv\share p@ss&echo done",
                r"net use x: \\srv\share [M]&echo done",
            ),
            (
                r"net use x: \\srv\share p@ss>nul",
                r"net use x: \\srv\share [M]>nul",
            ),
            (
                r#"net use x: \\srv\share "p@ss&a|b<c>d"|more"#,
                r"net use x: \\srv\share [M]|more",
            ),
            // In a string, which ends the command.
            (
                r#"msg="net use x: \\srv\share p4ss", k=1"#,
                r#"msg="net use x: \\srv\share [M]", k=1"#,
            ),
            (
                r#"{"c":"net use x: \\\\srv\\share \"p4 ss\"","k":"hello"}"#,
                r#"{"c":"net use x: \\\\srv\\share [M]","k":"hello"}"#,
            ),
            (
                r#"{"c":"net use x: \\\\srv\\share p4ss\nnext","k":"hello"}"#,
                r#"{"c":"net use x: \\\\srv\\share [M]\nnext","k":"hello"}"#,
            ),
            // One command after another.
            (
                r"net use \\s\a p4ss5net use \\s\b s3cret",
                r"net use \\s\a [M]net use \\s\b [M]",
            ),
            (
                "net use \\\\s\\a p4ss\nnet use \\\\s\\b s3cret",
                "net use \\\\s\\a [M]\nnet use \\\\s\\b [M]",
            ),
            // Carried on to the next line by a caret or a backtick.
            (
                "net use x: \\\\srv\\share ^\r\n    p4ss",
                "net use x: \\\\srv\\share ^\r\n    [M]",
            ),
            (
                "net use x: \\\\srv\\share `\n /user:bob `\n p4ss\necho hello",
                "net use x: \\\\srv\\share `\n /user:bob `\n [M]\necho hello",
            ),
            (
                "net use x: \\\\srv\\share ^\n",
                "net use x: \\\\srv\\share ^\n",
            ),
            (
                "net use x: \\\\srv\\share^\r\necho hello",
                "net use x: \\\\srv\\share^\r\necho hello",
            ),
            // A bracketed password is no token a scrub wrote.
            (r"net use x: \\s\s [dead_beef]", r"net use x: \\s\s [M]"),
        ],
    );
}

/// A quote written inside the string a command is in, bare or doubled as a CSV cell doubles it,
/// is an argument's, and the string's own close still ends the command.
#[test]
fn a_command_in_a_string_reads_on_past_its_own_quotes() {
    check(
        &Net::User.alone(),
        &[
            (
                r#"c="net user "bob" p4ss" k=1"#,
                r#"c="net user "bob" [M]" k=1"#,
            ),
            (
                r#"c="net user "Carol Ng" "p4 ss" /add" k=1"#,
                r#"c="net user "Carol Ng" [M] /add" k=1"#,
            ),
            (
                r#"c="net user "bob"" k=1 x=2"#,
                r#"c="net user "bob"" k=1 x=2"#,
            ),
            (r#"c="net user bob" k=1 x=2"#, r#"c="net user bob" k=1 x=2"#),
            (r#"["net user bob ","p4ss"]"#, r#"["net user bob ","p4ss"]"#),
            (
                r#"<x c="net user bob p4ss"/>"#,
                r#"<x c="net user bob [M]"/>"#,
            ),
            (
                r#"1,"net user ""bob"" S3cret",x"#,
                r#"1,"net user ""bob"" [M]",x"#,
            ),
            (
                r#"1,"""C:\net.exe"" user ""Carol Ng"" ""S3 cret"" /add",x y"#,
                r#"1,"""C:\net.exe"" user ""Carol Ng"" [M] /add",x y"#,
            ),
            (
                r#"1,"net user ""bob""",hello"#,
                r#"1,"net user ""bob""",hello"#,
            ),
        ],
    );
    check(
        &Net::Use.alone(),
        &[
            (
                r#"c="net use x: "\\srv\my share" p4ss" k=1"#,
                r#"c="net use x: "\\srv\my share" [M]" k=1"#,
            ),
            (
                r#"c="net use \\srv\ipc$ "" /user:"bob" p4ss" k=1"#,
                r#"c="net use \\srv\ipc$ "" /user:"bob" [M]" k=1"#,
            ),
            // The close of a string opened as XML writes one, and of one never opened.
            (
                r"<Data>cmd /c &quot;net use x: \\srv\share&quot; p4ss&quot;</Data>",
                r"<Data>cmd /c &quot;net use x: \\srv\share&quot; [M]</Data>",
            ),
            (
                r#"net use x: \\srv\share" p4ss""#,
                r#"net use x: \\srv\share" [M]"#,
            ),
        ],
    );
    check_clients(&[
        (
            r#"c="mysql -u "root" -phunter2xyz db" k=1"#,
            &["hunter2xyz"],
        ),
        (r#"c="mysql "-phunter 2xyz" db" k=1"#, &["hunter 2xyz"]),
        (r#"1,"mysql ""-phunter 2xyz"" db",x"#, &["hunter 2xyz"]),
    ]);
}

/// Written in XML, a reference quotes as its character does, and is data inside a bare password.
#[test]
fn net_use_reads_a_reference_as_its_character() {
    check(
        &Net::Use.alone(),
        &[
            (
                r"net use x: \\srv\share /user:&quot;corp\bob&quot; p4ss",
                r"net use x: \\srv\share /user:&quot;corp\bob&quot; [M]",
            ),
            (
                r"&quot;C:\Windows\net.exe&quot; use &quot;\\srv\my share&quot; /user:&#34;corp\bob smith&#34; &quot;p4 ss&quot; /savecred",
                r"&quot;C:\Windows\net.exe&quot; use &quot;\\srv\my share&quot; /user:&#34;corp\bob smith&#34; [M] /savecred",
            ),
            (
                r"net use x: \\srv\share /user:R&amp;D\Jos&#233; p4ss>nul",
                r"net use x: \\srv\share /user:R&amp;D\Jos&#233; [M]>nul",
            ),
            (
                r"net use x: \\srv\share /user:&#x22;bob&#x22; p4ss&amp;&amp;echo done",
                r"net use x: \\srv\share /user:&#x22;bob&#x22; [M] done",
            ),
            (
                r"net use x: \\srv\share /user:&apos;bob&apos; p4ss &lt;in.txt",
                r"net use x: \\srv\share /user:&apos;bob&apos; [M] &lt;in.txt",
            ),
            (
                r"net use x: \\srv\share &quot;&quot; /user:bob p4ss",
                r"net use x: \\srv\share &quot;&quot; /user:bob [M]",
            ),
            (
                r"net use x: \\srv\share &amp;&amp; echo done",
                r"net use x: \\srv\share &amp;&amp; echo done",
            ),
            (
                r"net use x: \\srv\share 2&gt;&amp;1",
                r"net use x: \\srv\share 2&gt;&amp;1",
            ),
            (
                r"<Data>cmd /c &quot;net use x: \\srv\share&quot;</Data><Data>bob</Data>",
                r"<Data>cmd /c &quot;net use x: \\srv\share&quot;</Data><Data>bob</Data>",
            ),
            // One that never closes leaves the end unclear.
            (
                r"net use x: \\srv\share&quot; p4ss",
                r"net use x: \\srv\share&quot; [M]",
            ),
        ],
    );
}

/// The password is the second argument.
#[test]
fn net_user_masks_the_password_after_the_name() {
    check(
        &Net::User.alone(),
        &[
            ("net user bob", "net user bob"),
            ("net user bob * /add", "net user bob * /add"),
            ("net user bob && dir", "net user bob && dir"),
            ("net user bob 2>nul", "net user bob 2>nul"),
            ("net user\necho hello world", "net user\necho hello world"),
            ("netstat user bob p4ss", "netstat user bob p4ss"),
            (
                "net localgroup administrators bob /add",
                "net localgroup administrators bob /add",
            ),
            (
                r#""C:\Windows\system32\net.exe" user bob /active:yes"#,
                r#""C:\Windows\system32\net.exe" user bob /active:yes"#,
            ),
            (
                r#""C:\Windows\system32\net.exe" user bob P@ssw0rd /add"#,
                r#""C:\Windows\system32\net.exe" user bob [M] /add"#,
            ),
            (
                r"C:\Windows\system32\net1 user bob P@ssw0rd",
                r"C:\Windows\system32\net1 user bob [M]",
            ),
            (
                r#"net user /add "Carol Ng" "two words""#,
                r#"net user /add "Carol Ng" [M]"#,
            ),
            (
                r#"{"c":"cmd /c \"net user bob 1234\""}"#,
                r#"{"c":"cmd /c \"net user bob [M]\""}"#,
            ),
            (
                r#"{"c":"net user bob\r\nnet user carol p4ss"}"#,
                r#"{"c":"net user bob\r\nnet user carol [M]"}"#,
            ),
            ("net user bob ^\n p4ss /add", "net user bob ^\n [M] /add"),
            ("net user bob ^\n\necho", "net user bob ^\n\necho"),
            ("net user bob 'un closed", "net user bob [M]"),
            (
                r#"[2026-12-13] cmd="net user bob "p4 ss"""#,
                r#"[2026-12-13] cmd="net user bob [M]""#,
            ),
            ("net user bob 12345>nul", "net user bob [M]>nul"),
            ("net user bob 5>nul", "net user bob 5>nul"),
            ("net user bob S3cret&dir", "net user bob [M]&dir"),
            ("net user bob S3cret|more", "net user bob [M]|more"),
            ("net user bob S3cret<in.txt", "net user bob [M]<in.txt"),
            ("net user bob S3^&cret^^&dir", "net user bob [M]&dir"),
            (
                "cmd /c net user bob S3cret /add & plink.exe -ssh bob@host",
                "cmd /c net user bob [M] /add & plink.exe -ssh bob@host",
            ),
            (r#"net user bob "S3&cr|et>x<y"&dir"#, "net user bob [M]&dir"),
            (
                r#"{"c":"net user bob \"S3&cret\"&dir"}"#,
                r#"{"c":"net user bob [M]&dir"}"#,
            ),
            (
                "<Data>net user bob x&#65;hunter2&#x5a;&amp;&lt;4 /add</Data>",
                "<Data>net user bob [M] /add</Data>",
            ),
            ("net user bob S3`&cret`|``&dir", "net user bob [M]&dir"),
            ("net user bob S3^`&cret&dir", "net user bob [M]&dir"),
            (
                "net user bob &quot;S3&amp;cr|et&quot;&dir",
                "net user bob [M]&dir",
            ),
            ("net user bob&amp; S3cret", "net user bob&amp; [M]"),
            (
                "net user bob &amp; dir hello",
                "net user bob &amp; dir hello",
            ),
            ("net user bob 5&gt;nul", "net user bob 5&gt;nul"),
            (
                "<Data>&quot;net.exe&quot; user &quot;Carol Ng&quot; S3cret</Data>",
                "<Data>&quot;net.exe&quot; user &quot;Carol Ng&quot; [M]</Data>",
            ),
            (
                "net user bob first;net user carol 1234",
                "net user bob [M]net user carol [M]",
            ),
        ],
    );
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

/// Hostile commands scrub in linear time.
#[test]
fn hostile_commands_scrub_in_linear_time() {
    let units = [
        r"net use \\s\s p4ss;",
        "net use /a ",
        "net use \"a ",
        "net use 'a ",
        r#"net use \"a "#,
        r#"net use "a\" "#,
        "net use z ",
        "net use z ^\n",
        "net use \\",
        r#""net use "a "#,
        "net use &quot;a ",
        "net use &amp;",
    ];
    let s = Net::Use.alone();
    for unit in units {
        scrubs_in_linear_time(&s, |n: usize| format!("host: {}", unit.repeat(n)));
        scrubs_in_linear_time(&s, |n: usize| format!(r"net use \\s\s {}", unit.repeat(n)));
    }
    let clients = Scrubber::new(&client_config()).unwrap();
    for unit in [
        "mysql -pa ",
        "-pa ",
        "-p[A_REDACTED] ",
        "sqlcmd -P a ",
        // Eight times the units show a rewind that scans the line.
        &r#"mysql "mysql -px" -pa "#.repeat(8),
        r#""a mysql" "b mysql x" "#,
        r#""a mysql b" -pa "#,
        r#"mysql -p\"a "#,
        r#""mysql "-pa"#,
        "mysql &quot;a",
        "-pa&gt;",
        r#"mysql -p""a"" "#,
        r#"\"mysql -p\"\"a\"\" "#,
        r#"sh -c "mysql -p"a" db" "#,
        "'a'b ",
        "'x ",
        "-pa&'",
        r#"-pa&"mysql "#,
        r#"\"a \\"b "#,
        &"'mysql ".repeat(8),
        "'a ",
        "&quot;a ",
        r#"\\\\\\\\\\\\\\\\" "#,
    ] {
        scrubs_in_linear_time(&clients, |n: usize| format!("mysql {}", unit.repeat(n)));
        // The next command is far away.
        scrubs_in_linear_time(&clients, |n: usize| {
            format!("mysql {}mysql x", unit.repeat(n))
        });
        scrubs_in_linear_time(&clients, |n: usize| {
            format!("mysql {}{}", " ".repeat(n), unit.repeat(n))
        });
    }
    // One long run of backslashes, and quotes behind one more each time.
    for (rule, head) in [(&clients, "mysql -p"), (&s, "net use ")] {
        scrubs_in_linear_time(rule, |n: usize| format!("{head}{}", r"\".repeat(n * 16)));
        scrubs_in_linear_time(rule, |n: usize| {
            let mut text = head.to_owned();
            for run in (1..).take_while(|run| run * run < n * 32) {
                text.push_str(&r"\".repeat(run));
                text.push_str("\"a ");
            }
            text
        });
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

/// The client rules find each row's passwords, and a scrubbed line scrubs to itself, its tokens
/// masked or hashed. Every row whose finds go wrong is shown.
fn check_clients(rows: &[(&str, &[&str])]) {
    let config = client_config();
    let s = Scrubber::new(&config).unwrap();
    let key = HashKey::new(b"command-tokens-16".to_vec()).unwrap();
    let hashed = ScrubRules::new(&config)
        .and_then(|rules| rules.policy().redaction(Redaction::Hash(key)).build())
        .unwrap();
    let mut wrong = Vec::new();
    for &(text, want) in rows {
        let got: Vec<&str> = finds(&s, text).into_iter().map(|r| &text[r]).collect();
        if got != want {
            wrong.push(format!("{text}: {got:?}"));
        }
        for s in [&s, &hashed] {
            let once = scrubbed(s, text);
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let twice = s.scrub_text_with(once.as_bytes(), &mut scratch, &mut report);
            assert_eq!(twice, None, "{once}");
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A flag names the password a database client takes: mysql's `-p` and
/// `--password=` with it glued on, sqlcmd's `-P` glued or before it. mysql's
/// bare `-p` prompts, its `-P` is a port, and sqlcmd's `-p` prints statistics.
#[test]
fn a_flag_names_the_password_a_client_takes() {
    // Scrubbed tokens before a password leave the bound to read it.
    let long = "-p[GRIPPO_MYSQL_PASSWORD_FLAG_REDACTED] ".repeat(40);
    check_clients(&[
        (&format!("mysql {long}-phunter2xyz db"), &["hunter2xyz"]),
        ("mysql -P 3306 -u root -phunter2xyz db", &["hunter2xyz"]),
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
        ("mysql -p'hunter</2xyz' db", &["'hunter</2xyz'"]),
        ("<Cmd>mysql -phunter2xyz</Cmd>", &["hunter2xyz"]),
        ("mysql -p\"hunter 2xyz", &["\"hunter 2xyz"]),
        ("mysql 'db -phunter2xyz;", &["hunter2xyz"]),
        ("mysql -u root -p[MY_PASS] db", &["[MY_PASS]"]),
        ("mysql --password=\"hunter2xyz\" db", &["\"hunter2xyz\""]),
        ("sqlcmd -S h -U sa -P [a_b]", &["[a_b]"]),
        ("sqlcmd -S h -U sa -P \"\" -P hunter2xyz", &["hunter2xyz"]),
        ("sqlcmd -S h -U sa -P * -P hunter2xyz", &["hunter2xyz"]),
        ("mysqladmin -phunter2xyz", &[]),
        ("sqlcmd -S host -U sa -P hunter2xyz", &["hunter2xyz"]),
        ("sqlcmd -P bcp -S db", &["bcp"]),
        ("sqlcmd -S host -U sa -z hunter2xyz -d db", &["hunter2xyz"]),
        ("sqlcmd -S host -U sa -Zhunter2xyz", &["hunter2xyz"]),
        (
            "sqlcmd -S host -Pa1secret -z \"b2 secret\"",
            &["a1secret", "\"b2 secret\""],
        ),
        // A `<name>` stands for an argument, and a redirect stands before one.
        (
            "sqlcmd -S localhost,<new_tcp_port> -U test -P hunter2xyz",
            &["hunter2xyz"],
        ),
        (
            "sqlcmd -S <server name> -U <login> -Phunter2xyz",
            &["hunter2xyz"],
        ),
        ("sqlcmd -S h < in.sql -P hunter2xyz", &["hunter2xyz"]),
        (
            "sqlcmd -S h >out.txt 2>&1 -P hunter2xyz | more -P x",
            &["hunter2xyz"],
        ),
        ("mysql -u <user> -phunter2xyz db", &["hunter2xyz"]),
        ("sqlcmd -S h -U sa -P <password> -d db", &[]),
        ("sqlcmd -S h > out.txt", &[]),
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
        // Quotes no flag opens leave the words after them readable.
        ("MySQL syntax to use near ''1'' OR 1=1-- -' at line 1", &[]),
        ("mysql -u \"root -phunter2xyz db", &["hunter2xyz"]),
        (
            "sh -c 'exec mysqldump -uroot -p\"$PW\"' > /all.sql",
            &["\"$PW\"'"],
        ),
        (
            r#"{"cmd":"mysql -u root -phunter2xyz db","n":1}"#,
            &["hunter2xyz"],
        ),
        // The string's close ends a quote the password left open.
        (r#"x: "mysql -p'hunter2xyz", "k": 1"#, &["'hunter2xyz"]),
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
        // A quote like the string's own, doubled or not, opens an argument.
        (r#"mysql -p""hunter2xyz"""#, &[r#"""hunter2xyz"""#]),
        (r"mysql -p''hunter2xyz''", &[r"''hunter2xyz''"]),
        (
            r#"mysql -p'"'"'hunter2xyz'"'"'"#,
            &[r#"'"'"'hunter2xyz'"'"'"#],
        ),
        (r#"mysql -p\"hunter2xyz\""#, &[r#"\"hunter2xyz\""#]),
        (
            r#"cmd /c "mysql -p""hunter2xyz"" db" and more"#,
            &[r#"""hunter2xyz"""#],
        ),
        (
            r#"powershell -c "sqlcmd -S h -P ""hunter2xyz"" -Q x""#,
            &[r#"""hunter2xyz"""#],
        ),
        (
            r#"{"m":"cmd /c \"mysql -p\"\"hunter2xyz\"\" db\" and more"}"#,
            &[r#"\"\"hunter2xyz\"\" db"#],
        ),
        (
            r#"{"m":"cmd /c \"mysql -p\"hunter2xyz\" db\" and more"}"#,
            &[r#"\"hunter2xyz\""#],
        ),
        (
            r#"{"m":"{\"k\":\"mysql -p\\\"\\\"hunter2xyz\\\"\\\" db\"}"}"#,
            &[r#"\\\"\\\"hunter2xyz\\\"\\\" db"#],
        ),
        // A string open before the command closes at the quote.
        (r#"cmd="mysql -phunter2xyz" other=1"#, &["hunter2xyz"]),
    ]);
}

/// A client's password ends as `net`'s does: outside its quotes at a redirect or the next command.
#[test]
fn a_client_password_ends_at_a_redirect_or_the_next_command() {
    check_clients(&[
        ("mysql -u root -phunter2xyz>out.sql", &["hunter2xyz"]),
        ("mysql -u root -phunter2xyz<in.sql", &["hunter2xyz"]),
        ("mysql -u root -phunter2xyz|more", &["hunter2xyz"]),
        (
            "mysql -poldsecret&&mysql --password=newsecret&dir",
            &["oldsecret", "newsecret"],
        ),
        ("mysql -phunter^&2xyz^^&dir", &["hunter^&2xyz^^"]),
        ("mysql -p\"hunter|>&<2xyz\">o.sql", &["\"hunter|>&<2xyz\""]),
        ("mysql \"-phunter|>&<2xyz\">o.sql", &["hunter|>&<2xyz"]),
        ("mysql -phunter\\&2xyz db", &["hunter\\&2xyz"]),
        ("mysql -p>out.sql", &[]),
        ("mysql -p&hunter|2xyz db", &["&hunter|2xyz"]),
        ("sqlcmd -S h -P && dir hello", &[]),
        ("sqlcmd -S h -P &amp;&amp; dir hello", &[]),
        ("sqlcmd -S h -P ;hunter2xyz", &[";hunter2xyz"]),
        ("sqlcmd -S h -P hunter2xyz>out.txt", &["hunter2xyz"]),
        ("sqlcmd -S h -P hunter2xyz&dir", &["hunter2xyz"]),
        ("sqlcmd -S h -Phunter2xyz|more", &["hunter2xyz"]),
        (
            "sqlcmd -S h -P \"hunter 2xyz\"<in.sql",
            &["\"hunter 2xyz\""],
        ),
        (
            r#"{"c":"sqlcmd -S h -P \"hunter&2xyz\">o.txt","k":"hello"}"#,
            &[r#"\"hunter&2xyz\""#],
        ),
        // Written in XML.
        ("mysql -phunter2xyz&gt;out.sql", &["hunter2xyz&gt;out.sql"]),
        (
            "mysql -phunter&#50;xyz&amp;1&dir",
            &["hunter&#50;xyz&amp;1"],
        ),
        (
            "mysql -u &quot;root&quot; -p&quot;hunter 2xyz&quot; db",
            &["&quot;hunter 2xyz&quot;"],
        ),
        ("mysql &quot;-phunter 2xyz&quot; db", &["hunter 2xyz"]),
        ("mysql -p&quot;&quot; -phunter2xyz db", &["hunter2xyz"]),
        (
            "sqlcmd -S &lt;server&gt; &gt;out.txt 2&gt;&amp;1 -P hunter2xyz<in.sql",
            &["hunter2xyz"],
        ),
        ("sqlcmd -S h -U sa -P &lt;password&gt; -d db", &[]),
    ]);
}

/// A program's name in a quoted argument doesn't end the command it's in, and a command there masks
/// its own password beside those of the one around it.
#[test]
fn a_name_in_a_quoted_argument_leaves_the_command_whole() {
    check_clients(&[
        ("mysql -u \"my mysql user\" -phunter2xyz", &["hunter2xyz"]),
        (
            "sqlcmd -S \"my sqlcmd db\" -U sa -P hunter2xyz",
            &["hunter2xyz"],
        ),
        ("mysql --host \"mysql prod\" -phunter2xyz", &["hunter2xyz"]),
        ("mysql -u 'my mysql user' -phunter2xyz", &["hunter2xyz"]),
        ("mysql -u \"a mysql\" -phunter2xyz", &["hunter2xyz"]),
        (
            "mysql -u &quot;my mysql user&quot; -phunter2xyz",
            &["hunter2xyz"],
        ),
        (
            "mysql -u &#34;my mysql user&#34; -phunter2xyz",
            &["hunter2xyz"],
        ),
        (
            r#"{"m":"mysql -u \"my mysql user\" -phunter2xyz"}"#,
            &["hunter2xyz"],
        ),
        (
            r#"1,"mysql -u ""my mysql user"" -phunter2xyz",x"#,
            &["hunter2xyz"],
        ),
        (
            r#"mysql -e "mysql -pinner1xyz -pinner2xyz" -phunter2xyz -phunter3xyz | mysql -phunter4xyz"#,
            &[
                "inner1xyz",
                "inner2xyz",
                "hunter2xyz",
                "hunter3xyz",
                "hunter4xyz",
            ],
        ),
        (
            r#"mysql -u "x mysql y" -e "mysql -phunter2xyz -phunter3xyz" db"#,
            &["hunter2xyz", "hunter3xyz"],
        ),
        (
            r#"docker run --name mysql --health-cmd "mysql -uroot -phunter2xyz" -p3306:3306 mysql:8"#,
            &["hunter2xyz", "3306:3306"],
        ),
        (
            r#"mysql -e "mysql -phunter2xyz" -psecond1 db"#,
            &["hunter2xyz", "second1"],
        ),
        (
            r#"mysql -e "mysql -e 'mysql -pa1xyz' -pb2xyz" -pc3xyz db"#,
            &["a1xyz'", "b2xyz", "c3xyz"],
        ),
        // The quotes start part-way through the word.
        ("mysql -u\"my mysql user\" -phunter2xyz", &["hunter2xyz"]),
        ("mysql -u'my mysql user' -phunter2xyz", &["hunter2xyz"]),
        (
            "mysql -u&quot;my mysql user&quot; -phunter2xyz",
            &["hunter2xyz"],
        ),
        (
            "mysql -e\"mysql -pinner1xyz\" -phunter2xyz db",
            &["inner1xyz", "hunter2xyz"],
        ),
        (
            "mysql -e'mysql -pinner1xyz; mysql -pinner2xyz' -phunter2xyz db",
            &["inner1xyz", "inner2xyz", "hunter2xyz"],
        ),
        (
            "mysql -uroot -e\"select 1; select 2\" -phunter2xyz db",
            &["hunter2xyz"],
        ),
        (
            "mysql -uroot -e'select 1; select 2' -phunter2xyz db",
            &["hunter2xyz"],
        ),
        ("mysql -p'my mysql passw0rd' db", &["'my mysql passw0rd'"]),
        (
            "mysql -p&quot;my mysql passw0rd&quot; db",
            &["&quot;my mysql passw0rd&quot;"],
        ),
        (
            "sqlcmd -P 'my sqlcmd passw0rd' -S h",
            &["'my sqlcmd passw0rd'"],
        ),
        ("sqlcmd -P 'my sqlcmd' -S h", &["'my sqlcmd'"]),
        ("mysql \"C:\\mysql\" -phunter2xyz", &["hunter2xyz"]),
        (
            r#"mysql -p"my mysql -pa1xyz" -pb2xyz"#,
            &["\"my mysql -pa1xyz\"", "b2xyz"],
        ),
    ]);
    let s = Scrubber::bundled().unwrap();
    let once = scrubbed(&s, r#"mysql -e "mysql -phunter2xyz" -p$MYSQL_PWD db"#);
    let token = "[GRIPPO_MYSQL_PASSWORD_FLAG_REDACTED]";
    assert_eq!(
        once,
        format!(r#"mysql -e "mysql -p{token}" -p$MYSQL_PWD db"#)
    );
    assert_eq!(scrubbed(&s, &once), once);
    check(
        &Net::Use.alone(),
        &[
            (
                r#"net use x: "\\srv\net use" p4ss /user:bob"#,
                r#"net use x: "\\srv\net use" [M] /user:bob"#,
            ),
            (
                r#"net use x: \\srv\share /user:"my net use bob" p4ss"#,
                r#"net use x: \\srv\share /user:"my net use bob" [M]"#,
            ),
            (
                r"net use x: \\srv\share /user:'my net use bob' p4ss",
                r"net use x: \\srv\share /user:'my net use bob' [M]",
            ),
            (
                r"net use x: \\srv\share /user:&quot;my net use bob&quot; p4ss",
                r"net use x: \\srv\share /user:&quot;my net use bob&quot; [M]",
            ),
        ],
    );
    check(
        &Net::Use.alone(),
        &[(
            r#"net use x: "\\srv\share"&net use y: \\srv\b p4ss"#,
            r#"net use x: "\\srv\share"&net use y: \\srv\b [M]"#,
        )],
    );
    check(
        &Net::User.alone(),
        &[
            (
                r#"net user "my net user bob" p4ss /add"#,
                r#"net user "my net user bob" [M] /add"#,
            ),
            (
                "net user 'my net user bob' p4ss /add",
                "net user 'my net user bob' [M] /add",
            ),
            (
                "net user &quot;my net user bob&quot; p4ss /add",
                "net user &quot;my net user bob&quot; [M] /add",
            ),
        ],
    );
}

/// A quote that closes a string around the command opens nothing and is no part of a password, and
/// one the password holds is.
#[test]
fn a_quote_is_the_passwords_or_the_string_around_the_command() {
    check_clients(&[
        ("sh -c 'mysql -phunter2xyz' ok", &["hunter2xyz'"]),
        ("mysql -phunter'2 xyz' db", &["hunter'2 xyz'"]),
        ("mysql -p' hunter2xyz' db", &["' hunter2xyz'"]),
        ("sqlcmd -P hunter'2 xyz' -d db", &["hunter'2 xyz'"]),
        (
            "sh -c 'mysql -phunter2x'; mariadb --password=' hunter3xyz' db",
            &["hunter2x'", "' hunter3xyz'"],
        ),
        (
            "sh -c 'mysql -h db -v' && mariadb -h'a|b' -e'h' -phunter2xyz",
            &["hunter2xyz"],
        ),
        (r#"mysql -e "mysql -p"hunter2xyz" db""#, &["\"hunter2xyz\""]),
        (
            r#"sqlcmd -Q "sqlcmd -P "hunter2xyz" -d db" -z newpass1"#,
            &["\"hunter2xyz\"", "newpass1"],
        ),
        ("mysql -u O'Brien -phunter2xyz -e 'x y'", &["hunter2xyz"]),
        (
            "echo 'done!' ; mysql -phunter2xyz -e 'a -paid b'",
            &["hunter2xyz"],
        ),
        ("mysql -e \"select total -paid from x\"", &[]),
        ("mysql -phunter2^& -pnewpass1", &["hunter2^&", "newpass1"]),
        (
            "sqlcmd -P hunter2\\; -z newpass1",
            &["hunter2\\;", "newpass1"],
        ),
        ("mysql -e 'mysql -pa123' ' -pbar123'", &["a123"]),
        // The close of a string the command started in opens nothing.
        (
            "sh -c &quot;mysql -h db&quot; -u 'x' && mysql -h &quot;h&quot; -phunter2xyz",
            &["hunter2xyz"],
        ),
        ("mysql \"db\nmysql x -phunter2xyz", &["hunter2xyz"]),
        (
            r#"sqlcmd -z &quot;a;hunter2xyz&quot;|mysql -p"a;hunter3xyz""#,
            &["\"a;hunter3xyz\"", "&quot;a;hunter2xyz&quot;"],
        ),
        (
            "sqlcmd -d&quot;mysql -u r -phunter2xyz&quot; -Q 'select n -zone from y'",
            &["hunter2xyz&quot;"],
        ),
        ("mysql -phunter=' 2xyz' db", &["hunter=' 2xyz'"]),
    ]);
}

/// A path ending in `\`, a quote that never closes, one a password holds and a `$(...)` hide no flag
/// after them.
#[test]
fn an_unclear_quote_hides_no_flag() {
    check_clients(&[
        (
            "sqlcmd -i \"C:\\sql\\\" -U sa -P \"hunter2xyz\"",
            &["\"hunter2xyz\""],
        ),
        (
            "bcp -S \"\\\\srv\\s\\\" -Phunter2xyz -d \"x y\"",
            &["hunter2xyz"],
        ),
        ("sqlcmd -i 'C:\\sql\\' -P 'hunter2xyz'", &["'hunter2xyz'"]),
        (
            "mysql -h \"db -u root -phunter2xyz -e \"show tables\"",
            &["hunter2xyz"],
        ),
        ("mysql -u'db -p'hunter2xyz' db", &["'hunter2xyz'"]),
        ("mysql -e \"mysql -phunter2\"xyz\" db", &["hunter2\"xyz\""]),
        ("mysql -phunter' 2xyz' db", &["hunter' 2xyz'"]),
        (
            "mysql -phunter&quot; 2xyz&quot; db",
            &["hunter&quot; 2xyz&quot;"],
        ),
        ("mysql -u root -phunter';2xyz", &["hunter';2xyz"]),
        (
            "mysql -h $(hostname|cut -d. -f1) -phunter2xyz",
            &["hunter2xyz"],
        ),
        (
            "mysql -h $(cat /x; id) -phunter2xyz; psql -p5432",
            &["hunter2xyz"],
        ),
        ("sh -c \"bcp -d\"db -Phunter2xyz\"", &["hunter2xyz\""]),
        ("sh -c 'bcp -d'db -Phunter2xyz'", &["hunter2xyz'"]),
        ("sh -c 'bcp -d 'a && b' -Phunter2xyz'", &["hunter2xyz'"]),
        ("mysql -h db \\\n  -phunter2xyz db", &["hunter2xyz"]),
    ]);
    // A JSON string's `\t` or `\n` is a blank in its line, as `scrub_text` reads it.
    let s = Scrubber::new(&client_config()).unwrap();
    for text in [
        r#"{"cmd":"mysql\t-phunter2xyz"}"#,
        r#"{"cmd":"mysql -u root\t-phunter2xyz"}"#,
        r#"{"cmd":"mysql -u root \\\n -phunter2xyz"}"#,
    ] {
        let once = scrubbed(&s, text);
        assert!(!once.contains("hunter2xyz"), "{once}");
        assert_eq!(scrubbed(&s, &once), once);
    }
    let once = scrubbed(
        &s,
        "{\"c\":\u{a0}\"mysql -h db \\n -phunter2xyz\"} token=\"abcdefgh12345678\"x",
    );
    assert!(!once.contains("hunter2xyz"), "{once}");
    let text = r#"{"c":"net use /user:bob \\newSecret\nnext echo"}"#;
    let want = r#"{"c":"net use /user:bob \\newSecret\n[WINDOWS_NET_USE_PASSWORD_REDACTED] echo"}"#;
    assert_eq!(scrubbed(&Net::Use.alone(), text), want);
}

/// A password may start with a `*`, and after a share may look like a drive.
#[test]
fn a_star_or_a_drive_may_open_a_password() {
    check(
        &Net::User.alone(),
        &[("net user carol *s3cret", "net user carol [M]")],
    );
    check(
        &Net::Use.alone(),
        &[(r"net use \\srv\share x:", r"net use \\srv\share [M]")],
    );
}

/// 2,000 made commands scrub to the text beside them, which shows no password 0.5.10 masked, and that
/// scrubs to itself.
#[test]
fn a_made_command_scrubs_to_its_row() {
    let token = ::regex::Regex::new(r"\[[A-Z_]+_REDACTED\]").unwrap();
    let s = Scrubber::bundled().unwrap();
    let rows = include_str!("../../../../../../../tests/fixtures/scrub/made_commands.jsonl");
    let mut wrong = Vec::new();
    for row in rows.lines() {
        let row: serde_json::Value = serde_json::from_str(row).unwrap();
        let once = scrubbed(&s, row["text"].as_str().unwrap());
        if token.replace_all(&once, "[M]") != row["want"].as_str().unwrap()
            || scrubbed(&s, &once) != once
        {
            wrong.push(format!("{row}\n  {once}"));
        }
    }
    assert_eq!(rows.lines().count(), 2_000);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A `;`, `&` or `|` joined to a password ends its command, so the next command's words stay.
#[test]
fn a_separator_joined_to_a_password_ends_its_command() {
    check_clients(&[
        (
            "sqlcmd -S h -P hunter2xyz; grep -P pattern1",
            &["hunter2xyz"],
        ),
        (
            "sqlcmd -S h -P hunter2xyz|grep -P pattern1",
            &["hunter2xyz"],
        ),
        ("mysql -phunter2xyz&psql -p54321", &["hunter2xyz"]),
        ("mysql -phunter2xyz; psql -p54321", &["hunter2xyz"]),
        ("mysql -phunter2xyz&& psql -p54321", &["hunter2xyz"]),
        ("mysql -p\"hunter2xyz\"; psql -p54321", &["\"hunter2xyz\""]),
        ("mysql \"-phunter2xyz\"; psql -p54321", &["hunter2xyz"]),
        (
            r#"{"m":"mysql -phunter2xyz&psql -p54321"}"#,
            &["hunter2xyz"],
        ),
        (
            r#"mysql -e "mysql -phunter2xyz"|psql -p5432"#,
            &["hunter2xyz"],
        ),
        (r#"mysql -h "db"|psql -p5432"#, &[]),
        // The `&` of a redirect ends nothing.
        (
            "sqlcmd -S h -P oldpass1&>out.log -z newpass1",
            &["oldpass1", "newpass1"],
        ),
        (
            "mysql -phunter2xyz&>out.sql -pnewpass1",
            &["hunter2xyz", "newpass1"],
        ),
        ("mysql db &>out.sql -phunter2xyz", &["hunter2xyz"]),
        ("mysql -h &quot;db&quot;|psql -p5432", &[]),
        // In the password, or escaped, it ends nothing.
        (
            "mysql -phunter;2xyz -pnewpass1",
            &["hunter;2xyz", "newpass1"],
        ),
        (
            "mysql -phunter^&2xyz -pnewpass1",
            &["hunter^&2xyz", "newpass1"],
        ),
        (
            "sqlcmd -P \"hunter;\" -z \"new|pass1\"",
            &["\"hunter;\"", "\"new|pass1\""],
        ),
        (
            "sqlcmd -P &quot;hunter2&quot; -z newpass1",
            &["&quot;hunter2&quot;", "newpass1"],
        ),
        (
            "mysql -phunter2xyz>out.sql -pnewpass1",
            &["hunter2xyz", "newpass1"],
        ),
    ]);
}
