// Project:   grippo
// File:      crates/grippo/src/sub/text/windows/tests.rs
// Purpose:   Tests for splitting Windows command lines into arguments
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::borrow::Cow;
use std::iter::repeat_n;

use proptest::prelude::*;

use super::{Arg, ArgvRule, Crt, Normalized, PairCloses, argv, argv_as, normalized, normalized_as};
use crate::sub::text::shared_tests::corpus::for_each_record_of;

/// The value of every argument of `line`.
fn values(line: &str) -> Vec<String> {
    normalized(line).map(|a| a.value.into_owned()).collect()
}

/// The values after the program name, which is how Microsoft's table lists them.
fn after_program(args: &str) -> Vec<String> {
    let mut all = values(&format!("prog {args}"));
    assert_eq!(all.remove(0), "prog");
    all
}

/// The span texts of every argument of `line`.
fn raw(line: &str) -> Vec<&str> {
    argv(line).map(|s| &line[s]).collect()
}

/// `arg` quoted so the C runtime reads it back whole.
fn quote(arg: &str) -> String {
    let wrap = arg.is_empty() || arg.contains([' ', '\t']);
    let mut out = String::new();
    if wrap {
        out.push('"');
    }
    let mut slashes = 0;
    for c in arg.chars() {
        if c == '\\' {
            slashes += 1;
        } else {
            if c == '"' {
                out.extend(repeat_n('\\', slashes + 1));
            }
            slashes = 0;
        }
        out.push(c);
    }
    if wrap {
        out.extend(repeat_n('\\', slashes));
        out.push('"');
    }
    out
}

/// The program name quoted as the first argument is: whole in quotes, no escapes.
fn quote_program(program: &str) -> String {
    if program.is_empty() || program.contains([' ', '\t']) {
        format!("\"{program}\"")
    } else {
        program.to_owned()
    }
}

fn join(args: &[String]) -> String {
    let (program, rest) = args.split_first().expect("a program name");
    let mut line = quote_program(program);
    for arg in rest {
        line.push(' ');
        line.push_str(&quote(arg));
    }
    line
}

/// The C runtime's rules as one pass over characters, with no scan and decode split.
fn reference(line: &str) -> Vec<String> {
    let mut chars = line.chars().peekable();
    let mut program = String::new();
    let mut in_quotes = false;
    while let Some(&c) = chars.peek() {
        match c {
            '"' => in_quotes = !in_quotes,
            ' ' | '\t' if !in_quotes => break,
            _ => program.push(c),
        }
        chars.next();
    }
    let mut args = vec![program];
    loop {
        while matches!(chars.peek(), Some(' ' | '\t')) {
            chars.next();
        }
        if chars.peek().is_none() {
            return args;
        }
        let mut arg = String::new();
        let mut in_quotes = false;
        loop {
            match chars.next() {
                None | Some(' ' | '\t') if !in_quotes => break,
                None => break,
                Some('\\') => {
                    let mut slashes = 1;
                    while chars.next_if_eq(&'\\').is_some() {
                        slashes += 1;
                    }
                    if chars.next_if_eq(&'"').is_some() {
                        arg.extend(repeat_n('\\', slashes / 2));
                        if slashes % 2 == 1 || (in_quotes && chars.next_if_eq(&'"').is_some()) {
                            arg.push('"');
                        } else {
                            in_quotes = !in_quotes;
                        }
                    } else {
                        arg.extend(repeat_n('\\', slashes));
                    }
                }
                Some('"') => {
                    if in_quotes && chars.next_if_eq(&'"').is_some() {
                        arg.push('"');
                    } else {
                        in_quotes = !in_quotes;
                    }
                }
                Some(c) => arg.push(c),
            }
        }
        args.push(arg);
    }
}

/// What holds for any line: the spans are in order on char boundaries with only
/// spaces and tabs between them, the values are those of an independent read, and
/// quoting the values back reads the same.
fn check_line(line: &str) {
    let spans: Vec<_> = argv(line).collect();
    let mut end = 0;
    for (i, span) in spans.iter().enumerate() {
        assert!(
            end <= span.start && span.end <= line.len(),
            "{line:?}: {spans:?}"
        );
        let text = line
            .get(span.clone())
            .unwrap_or_else(|| panic!("{line:?}: {span:?}"));
        assert!(
            line[end..span.start]
                .bytes()
                .all(|b| b == b' ' || b == b'\t'),
            "{line:?}: text between spans in {spans:?}"
        );
        assert!(
            !text.starts_with([' ', '\t']) || text.is_empty(),
            "{line:?}: span {i} starts with white space"
        );
        end = span.end;
    }
    assert_eq!(spans.first().map(|s| s.start), Some(0), "{line:?}");
    assert!(
        line[end..].bytes().all(|b| b == b' ' || b == b'\t'),
        "{line:?}"
    );

    let args: Vec<_> = normalized(line).collect();
    assert_eq!(
        args.iter().map(|a| a.span.clone()).collect::<Vec<_>>(),
        spans,
        "{line:?}"
    );
    for arg in &args {
        if let Cow::Borrowed(v) = arg.value {
            assert_eq!(v, &line[arg.span.clone()], "{line:?}");
        }
    }
    let got: Vec<String> = args.into_iter().map(|a| a.value.into_owned()).collect();
    assert_eq!(got, reference(line), "{line:?}");
    assert_eq!(
        values(&join(&got)),
        got,
        "{line:?} quoted back as {:?}",
        join(&got)
    );
}

#[test]
fn microsoft_table() {
    // The rows of "Parsing C command-line arguments", argv[1] onward.
    let rows: [(&str, &[&str]); 6] = [
        (r#""a b c" d e"#, &["a b c", "d", "e"]),
        (r#""ab\"c" "\\" d"#, &["ab\"c", "\\", "d"]),
        (r#"a\\\b d"e f"g h"#, &["a\\\\\\b", "de fg", "h"]),
        (r#"a\\\"b c d"#, &["a\\\"b", "c", "d"]),
        (r#"a\\\\"b c" d e"#, &["a\\\\b c", "d", "e"]),
        (r#"a"b"" c d"#, &["ab\" c d"]),
    ];
    for (input, want) in rows {
        assert_eq!(after_program(input), want, "{input}");
    }
}

#[test]
fn program_name_has_its_own_rule() {
    let rows: [(&str, &[&str]); 11] = [
        (
            r#""C:\Program Files\a.exe" x"#,
            &[r"C:\Program Files\a.exe", "x"],
        ),
        (
            r"C:\Program Files\a.exe x",
            &[r"C:\Program", r"Files\a.exe", "x"],
        ),
        // A backslash before the closing quote escapes nothing in the program name.
        (r#""C:\dir\" x"#, &[r"C:\dir\", "x"]),
        (r#""C:\a b"\c.exe x"#, &[r"C:\a b\c.exe", "x"]),
        (r#"a"b c"d e"#, &["ab cd", "e"]),
        (r#"prog\"x y"#, &[r"prog\x y"]),
        // The same text is an escaped quote as an argument.
        (r#"prog a\"x y"#, &["prog", "a\"x", "y"]),
        (r#""""#, &[""]),
        (r#""" x"#, &["", "x"]),
        (" x", &["", "x"]),
        ("", &[""]),
    ];
    for (line, want) in rows {
        assert_eq!(values(line), want, "{line:?}");
    }
    let bounds = |line: &str| argv(line).map(|s| (s.start, s.end)).collect::<Vec<_>>();
    assert_eq!(bounds("   "), [(0, 0)]);
    assert_eq!(bounds(" x"), [(0, 0), (1, 2)]);
    assert_eq!(bounds(""), [(0, 0)]);
}

#[test]
fn spans_are_the_text_as_written() {
    let line = "prog  \"a b\"  c\\\"d \t\"e f\"g \"open one";
    assert_eq!(
        raw(line),
        ["prog", "\"a b\"", "c\\\"d", "\"e f\"g", "\"open one"]
    );
    assert_eq!(values(line), ["prog", "a b", "c\"d", "e fg", "open one"]);
    let mut args = argv(line);
    assert_eq!(args.by_ref().count(), 5);
    assert_eq!(args.next(), None);
    assert_eq!(args.next(), None);
}

#[test]
fn quote_rules() {
    let rows: [(&str, &[&str]); 12] = [
        // 2n backslashes then a quote: n backslashes, and the quote toggles.
        (r#"p a\\"b c" d"#, &["p", r"a\b c", "d"]),
        // 2n + 1: n backslashes and a literal quote.
        (r#"p a\\\"b"#, &["p", r#"a\"b"#]),
        (r"p \", &["p", r"\"]),
        (r"p \\ \\\", &["p", r"\\", r"\\\"]),
        (r#"p "\\\\""#, &["p", r"\\"]),
        // A pair of quotes inside a quoted run is one quote and stays in the run.
        (r#"p "a""b c""#, &["p", "a\"b c"]),
        (r#"p """"#, &["p", "\""]),
        // Outside a run it is an empty run, an argument by itself when alone.
        (r#"p a""b"#, &["p", "ab"]),
        (r#"p "" x"#, &["p", "", "x"]),
        // An open run takes the rest of the line, trailing space included.
        (r#"p "a b  "#, &["p", "a b  "]),
        (r"p ", &["p"]),
        ("p\ta\t\tb\t", &["p", "a", "b"]),
    ];
    for (line, want) in rows {
        assert_eq!(values(line), want, "{line:?}");
    }
}

#[test]
fn only_space_and_tab_separate() {
    // Not separators: line breaks, a no-break space and an ideographic space.
    let line = "p a\nb c\u{a0}d e\u{3000}f";
    assert_eq!(values(line), ["p", "a\nb", "c\u{a0}d", "e\u{3000}f"]);
}

/// A rule that masks the value after a credential flag, or after its `:` or `=`.
fn mask(line: &str, flag: &str) -> String {
    let args: Vec<_> = normalized(line).collect();
    let mut out = line.to_owned();
    for (i, arg) in args.iter().enumerate().rev() {
        let value = arg.value.to_ascii_lowercase();
        let joined = value
            .strip_prefix(flag)
            .is_some_and(|rest| rest.starts_with([':', '=']));
        if joined {
            out.replace_range(arg.span.clone(), "*");
        } else if value == flag
            && let Some(next) = args.get(i + 1)
        {
            out.replace_range(next.span.clone(), "*");
        }
    }
    out
}

#[test]
fn quote_insertion_cannot_dodge_a_mask() {
    let lines = [
        "db.exe -password hunter2",
        "db.exe -Password hunter2",
        "db.exe -PASSWORD hunter2",
        "db.exe -Pass\"word\" hunter2",
        "db.exe \"-Password\" hunter2",
        "db.exe -Pa\"\"ssword hunter2",
        "db.exe -P\"a\"s\"s\"w\"o\"r\"d\" hunter2",
        "db.exe \"-Pass\"word hunter2",
        "db.exe -Password\thunter2",
        "db.exe -Pass\"word\":hunter2",
        "db.exe \"-Password=hunter2\"",
        "db.exe -Pass\"word\"=\"hunter2\"",
    ];
    for line in lines {
        let masked = mask(line, "-password");
        assert!(!masked.contains("hunter2"), "{line:?} left {masked:?}");
    }
    // Where a mask reads the raw text, quote insertion gets through.
    assert!(!"db.exe -Pass\"word\" hunter2".contains("-Password"));
}

#[test]
fn what_is_not_the_c_runtime_stays_as_written() {
    // A backslash-quote is a literal quote, so the program doesn't see -Password.
    assert_eq!(values(r#"p -Pass\"word"#), ["p", "-Pass\"word"]);
    // cmd.exe's escapes are not read: the program receives the carets.
    assert_eq!(values("p -p^a^s^s x"), ["p", "-p^a^s^s", "x"]);
    // Curly quotes are not quotes to the C runtime, only to PowerShell.
    assert_eq!(
        values("p -Password \u{201c}hunter 2\u{201d}"),
        ["p", "-Password", "\u{201c}hunter", "2\u{201d}"]
    );
    // So a mask on a PowerShell line leaves the second word of a curly-quoted
    // value, and needs the PowerShell reading.
    assert_eq!(
        mask("p -Password \u{201c}hunter 2\u{201d}", "-password"),
        "p -Password * 2\u{201d}"
    );
    // An unbalanced quote makes the rest of the line one argument.
    assert_eq!(values("p -P\"assword hunter2"), ["p", "-Password hunter2"]);
}

#[test]
fn unicode_stays_whole() {
    let line = "\u{e9}.exe \"d\u{e9} \u{1f600}\" \u{201c}x";
    assert_eq!(
        raw(line),
        ["\u{e9}.exe", "\"d\u{e9} \u{1f600}\"", "\u{201c}x"]
    );
    assert_eq!(
        values(line),
        ["\u{e9}.exe", "d\u{e9} \u{1f600}", "\u{201c}x"]
    );
}

/// Each line of the corpus command lines below with the values it reads as.
const REAL: [(&str, &[&str]); 6] = [
    (
        r#""C:\Windows\system32\chcp.com" 65001"#,
        &[r"C:\Windows\system32\chcp.com", "65001"],
    ),
    (
        r#""C:\Windows\System32\rundll32.exe" C:\windows\System32\comsvcs.dll MiniDump 840 C:\Users\ADMINI~1\AppData\Local\Temp\lsass-comsvcs.dmp full"#,
        &[
            r"C:\Windows\System32\rundll32.exe",
            r"C:\windows\System32\comsvcs.dll",
            "MiniDump",
            "840",
            r"C:\Users\ADMINI~1\AppData\Local\Temp\lsass-comsvcs.dmp",
            "full",
        ],
    ),
    (
        r#"C:\Windows\system32\cmd.exe /c "C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" _internal pre-flight-checks --answer-yes --no-prompt 2>&1"#,
        &[
            r"C:\Windows\system32\cmd.exe",
            "/c",
            r"C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe",
            "_internal",
            "pre-flight-checks",
            "--answer-yes",
            "--no-prompt",
            "2>&1",
        ],
    ),
    // cmd.exe strips the outer quotes of its /c tail itself. Read as C runtime
    // arguments the same text splits inside the path, so a mask on a cmd line
    // reads the tail again for the program it starts.
    (
        r#"C:\Windows\system32\cmd.exe /c ""C:\Program Files\SplunkUniversalForwarder\etc\system\bin\powershell.cmd" --scheme""#,
        &[
            r"C:\Windows\system32\cmd.exe",
            "/c",
            r"C:\Program",
            r"Files\SplunkUniversalForwarder\etc\system\bin\powershell.cmd --scheme",
        ],
    ),
    (
        r"PowerShell  -NoProfile -NonInteractive -ExecutionPolicy Unrestricted -EncodedCommand dwBoAG8AYQBtAGkA",
        &[
            "PowerShell",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Unrestricted",
            "-EncodedCommand",
            "dwBoAG8AYQBtAGkA",
        ],
    ),
    (
        r#"C:\Windows\system32\cmd.exe /c "C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" _RAW_envvars"#,
        &[
            r"C:\Windows\system32\cmd.exe",
            "/c",
            r"C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe",
            "_RAW_envvars",
        ],
    ),
];

/// The text of an XML element or attribute body with its five entities read.
fn unescape(xml: &str) -> String {
    xml.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The command lines in a Sysmon event, a Security 4688 event or one line of a
/// 4688's text form.
fn command_lines(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for tag in ["Name='CommandLine'>", "Name=\"CommandLine\">"] {
        let mut rest = text;
        while let Some(at) = rest.find(tag) {
            rest = &rest[at + tag.len()..];
            let end = rest.find("</Data>").unwrap_or(rest.len());
            found.push(unescape(&rest[..end]));
        }
    }
    if let Some(line) = text.strip_prefix("\tProcess Command Line:\t") {
        found.push(line.trim_end_matches(['\r', '\n']).to_owned());
    }
    found.retain(|l| !l.is_empty());
    found
}

/// Every command line in the `xml-lines` corpus records.
pub(super) fn corpus_command_lines() -> Vec<String> {
    let mut lines = Vec::new();
    for_each_record_of(&["xml-lines"], |r| {
        lines.extend(command_lines(&String::from_utf8_lossy(r.bytes)));
    });
    lines
}

#[test]
fn real_sysmon_and_4688_command_lines() {
    let lines = corpus_command_lines();
    assert!(lines.len() >= 100, "{} command lines", lines.len());
    for line in &lines {
        check_line(line);
    }
    for (line, want) in REAL {
        assert!(lines.iter().any(|l| l == line), "not in the corpus: {line}");
        assert_eq!(values(line), want, "{line}");
    }
}

/// The command lines of each image's `security_4688.xml` in the `windows-lab`
/// corpus source.
fn lab_lines() -> Vec<(String, Vec<String>)> {
    crate::sub::text::shared_tests::windows_text::lab("security_4688.xml")
        .into_iter()
        .map(|(image, bytes)| {
            let xml = String::from_utf8_lossy(&bytes);
            (image, command_lines(xml.trim_start_matches('\u{feff}')))
        })
        .collect()
}

#[test]
fn lab_vm_4688_command_lines() {
    let lab = lab_lines();
    let rows: [(&str, &[&str]); 3] = [
        (
            r#""C:\WINDOWS\system32\cmd.exe" /c echo "C:\Program Files\App\app.exe" --user "DOMAIN\svc backup" "#,
            &[
                r"C:\WINDOWS\system32\cmd.exe",
                "/c",
                "echo",
                r"C:\Program Files\App\app.exe",
                "--user",
                r"DOMAIN\svc backup",
            ],
        ),
        (
            r#""C:\WINDOWS\system32\cmd.exe" /c echo -Pass"word" Hunter2Example! -p^a^s^s x "#,
            &[
                r"C:\WINDOWS\system32\cmd.exe",
                "/c",
                "echo",
                "-Password",
                "Hunter2Example!",
                "-p^a^s^s",
                "x",
            ],
        ),
        (
            r#""C:\WINDOWS\system32\cmd.exe" /c echo "quoted arg" plain\path "trailing\\" a\\\"b "#,
            &[
                r"C:\WINDOWS\system32\cmd.exe",
                "/c",
                "echo",
                "quoted arg",
                "plain\\path",
                "trailing\\",
                "a\\\"b",
            ],
        ),
    ];
    for (image, lines) in &lab {
        assert!(!lines.is_empty(), "{image}: no command lines");
        for line in lines {
            check_line(line);
        }
        for (line, want) in rows {
            assert!(
                lines.iter().any(|l| l == line),
                "{image}: Windows did not log {line}"
            );
            assert_eq!(values(line), want, "{image}: {line}");
        }
    }
}

/// Go's `os.commandLineToArgv`, `readNextArg` ported a byte at a time, as a
/// second reading of [`PairCloses`] past the program name, which Go reads as
/// any other argument.
fn go_argv(cmd: &str) -> Vec<String> {
    let cmd = cmd.as_bytes();
    let mut args = Vec::new();
    let mut i = 0;
    while i < cmd.len() {
        if matches!(cmd[i], b' ' | b'\t') {
            i += 1;
            continue;
        }
        let (mut b, mut in_quote, mut slashes) = (Vec::new(), false, 0);
        while i < cmd.len() {
            let c = cmd[i];
            match c {
                b' ' | b'\t' if !in_quote => break,
                b'"' => {
                    b.extend(repeat_n(b'\\', slashes / 2));
                    if slashes % 2 == 0 {
                        if in_quote && cmd.get(i + 1) == Some(&b'"') {
                            b.push(c);
                            i += 1;
                        }
                        in_quote = !in_quote;
                    } else {
                        b.push(c);
                    }
                    slashes = 0;
                    i += 1;
                    continue;
                }
                b'\\' => {
                    slashes += 1;
                    i += 1;
                    continue;
                }
                _ => {}
            }
            b.extend(repeat_n(b'\\', slashes));
            slashes = 0;
            b.push(c);
            i += 1;
        }
        b.extend(repeat_n(b'\\', slashes));
        args.push(String::from_utf8(b).unwrap());
        i += 1;
    }
    args
}

fn values_as<R: ArgvRule>(line: &str) -> Vec<String>
where
    for<'a> Normalized<'a, R>: Iterator<Item = Arg<'a>>,
{
    normalized_as::<R>(line)
        .map(|a| a.value.into_owned())
        .collect()
}

/// The command lines of Go's `TestCmdArgs` (`os/os_windows_test.go`), which
/// it holds to `CommandLineToArgvW`, behind the three program names it uses.
#[test]
fn go_cmd_args_table_reads_as_go_does() {
    let cmds = [
        "",
        " a b c",
        " \"",
        " \"\"",
        " \"\"\"",
        " \"\" a",
        " \"123\"",
        r#" \"123\""#,
        r#" \"123 456\""#,
        r#" \\""#,
        r#" \\\""#,
        r#" \\\\\""#,
        r#" \\\"x"#,
        r#" """"\""\\\""#,
        " abc",
        r#" \\\\\""x"""y z"#,
        "\tb\t\"x\ty\"",
        " \"\u{411}\u{440}\u{430}\u{434}\" d e",
        r#" "abc" d e"#,
        r#" a\\b d"e f"g h"#,
        r#" a\\\"b c d"#,
        r#" a\\\\"b c" d e"#,
        " CallMeIshmael",
        r#" "Call Me Ishmael""#,
        r#" Cal"l Me I"shmael"#,
        r#" CallMe\"Ishmael"#,
        r#" "CallMe\"Ishmael""#,
        r#" "Call Me Ishmael\\""#,
        r#" "CallMe\\\"Ishmael""#,
        r" a\\\b",
        r#" "a\\\b""#,
        r#" "\"Call Me Ishmael\"""#,
        r#" "C:\TEST A\\""#,
        r#" "\"C:\TEST A\\\"""#,
        r#" "a b c"  d  e"#,
        r#" "ab\"c"  "\\"  d"#,
        r#" a\\\b d"e f"g h"#,
        r#" a\\\"b c d"#,
        r#" a\\\\"b c" d e"#,
        r#" "a b c"""#,
        r#" """CallMeIshmael"""  b  c"#,
        r#" """Call Me Ishmael""""#,
        r#" """"Call Me Ishmael"" b c"#,
    ];
    // Go's three program names, which its parser and the C runtime's
    // program-name rule split alike.
    let programs = [
        "test",
        "\"cmd line\"",
        r"C:\Users\go\AppData\Local\Temp\TestCmdArgs1\001\main.exe",
    ];
    let mut differ = 0;
    for program in programs {
        for cmd in cmds {
            let line = format!("{program}{cmd}");
            let pair = values_as::<PairCloses>(&line);
            assert_eq!(pair, go_argv(&line), "{line:?}");
            assert_eq!(argv_as::<PairCloses>(&line).count(), pair.len(), "{line:?}");
            differ += usize::from(pair != values(&line));
        }
    }
    assert!(differ > 0, "no row reads apart from the C runtime");
}

/// Both rules read the program name by the C runtime's own rule, where Go
/// reads it as any other argument: a credential after a quote that the
/// program name opens stays inside the name.
#[test]
fn both_rules_keep_the_program_name_rule() {
    let has_flag = |args: &[String]| args.iter().any(|a| a.eq_ignore_ascii_case("-password"));
    let rows: [(&str, &[&str], bool); 6] = [
        (
            r#"a\"b c -Password secret"#,
            &[r"a\b c -Password secret"],
            false,
        ),
        (
            r#""a b" -Password secret"#,
            &["a b", "-Password", "secret"],
            true,
        ),
        (r#"C:\dir\"x y" -p"#, &[r"C:\dir\x y", "-p"], false),
        (r#"pro""g -Password s"#, &["prog", "-Password", "s"], true),
        ("  prog -Password s", &["", "prog", "-Password", "s"], true),
        ("", &[""], false),
    ];
    for (line, want, flag) in rows {
        let crt = values_as::<Crt>(line);
        let pair = values_as::<PairCloses>(line);
        assert_eq!(crt, want, "{line:?}");
        assert_eq!(pair, want, "{line:?}");
        assert_eq!(has_flag(&pair), flag, "{line:?}");
        assert_eq!(argv_as::<PairCloses>(line).count(), want.len(), "{line:?}");
    }
    // Go's parser reads the first row's backslash as an escape and the
    // credential as its own argument, which no C runtime program sees.
    assert!(has_flag(&go_argv(r#"a\"b c -Password secret"#)));
}

#[test]
fn a_doubled_quote_closes_the_run_by_the_older_rule() {
    let rows: [(&str, &[&str], &[&str]); 5] = [
        (r#""a""b c" d"#, &["a\"b", "c d"], &["a\"b c", "d"]),
        (
            r#""""Call Me Ishmael""""#,
            &["\"Call", "Me", "Ishmael\""],
            &["\"Call Me Ishmael\""],
        ),
        (
            r#"""""Call Me Ishmael"" b c"#,
            &["\"Call Me Ishmael\"", "b", "c"],
            &["\"Call", "Me", "Ishmael", "b", "c"],
        ),
        (r#""a b c"""#, &["a b c\""], &["a b c\""]),
        (r#"a""b"#, &["ab"], &["ab"]),
    ];
    for (args, pair, crt) in rows {
        let line = format!("prog {args}");
        assert_eq!(values_as::<PairCloses>(&line).split_off(1), pair, "{line}");
        assert_eq!(values_as::<Crt>(&line).split_off(1), crt, "{line}");
        assert_eq!(values(&line).split_off(1), crt, "{line}");
        assert_eq!(after_program(args), crt, "{line}");
        let spans: Vec<_> = argv_as::<PairCloses>(&line).collect();
        let from_spans: Vec<_> = normalized_as::<PairCloses>(&line).map(|a| a.span).collect();
        assert_eq!(spans, from_spans, "{line}");
    }
}

/// The arguments after the program name, by [`PairCloses`] and by Go's parser
/// on the rest of the line.
fn after_program_both(line: &str) -> (Vec<String>, Vec<String>) {
    let mut pair = values_as::<PairCloses>(line);
    let end = argv_as::<PairCloses>(line).next().map_or(0, |s| s.end);
    pair.remove(0);
    (pair, go_argv(&line[end..]))
}

/// Real command lines read as Go reads them, and how many the rule changes.
#[test]
fn real_command_lines_by_the_older_rule() {
    let mut lines = corpus_command_lines();
    lines.extend(lab_lines().into_iter().flat_map(|(_, l)| l));
    assert!(lines.len() >= 100, "{} command lines", lines.len());
    let mut differ = 0;
    for line in &lines {
        let (pair, go) = after_program_both(line);
        assert_eq!(pair, go, "{line}");
        differ += usize::from(values_as::<PairCloses>(line) != values(line));
    }
    println!("{differ} of {} command lines read apart", lines.len());
}

fn argument() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 \t\"\\\\.:=\u{e9}\u{201c}]{0,12}"
}

proptest! {
    #[test]
    fn quoted_argv_splits_back(
        program in "[a-zA-Z0-9 \t\\\\.:\u{e9}]{0,12}",
        rest in proptest::collection::vec(argument(), 0..6),
    ) {
        let mut args = vec![program];
        args.extend(rest);
        let line = join(&args);
        prop_assert_eq!(values(&line), args, "{}", line);
    }

    #[test]
    fn any_line_reads_consistently(line in "[ \t\"\\\\a-c=\u{e9}\u{201c}\u{1f600}]{0,40}") {
        check_line(&line);
    }

    #[test]
    fn any_line_reads_as_go_does(line in "[ \t\"\\\\a\u{e9}]{0,40}") {
        let (pair, go) = after_program_both(&line);
        prop_assert_eq!(pair, go, "{:?}", line);
        prop_assert_eq!(
            argv_as::<PairCloses>(&line).count(),
            values_as::<PairCloses>(&line).len(),
            "{:?}",
            line
        );
    }
}
