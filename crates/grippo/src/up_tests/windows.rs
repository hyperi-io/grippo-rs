// Project:   grippo
// File:      crates/grippo/src/up_tests/windows.rs
// Purpose:   A Windows command line through scrub and a cel filter
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#[cfg(feature = "expr")]
use crate::windows::normalized;

/// The value of every argument of `line`.
#[cfg(feature = "expr")]
fn values(line: &str) -> Vec<String> {
    normalized(line).map(|a| a.value.into_owned()).collect()
}

#[cfg(feature = "scrub")]
mod scrubbed {
    use crate::scrub::Scrubber;
    use crate::windows::normalized;

    /// `line` with each argument scrubbed as the value of the flag before it,
    /// as `docs/windows.md` shows.
    fn scrub_line(scrubber: &Scrubber, line: &str) -> String {
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        let args: Vec<_> = normalized(line).collect();
        let mut out = line.to_owned();
        for i in (1..args.len()).rev() {
            let value = args[i].value.as_bytes();
            let flag = (i > 1).then(|| &*args[i - 1].value);
            let edit = scrubber.scrub_argument_with(flag, value, &mut scratch, &mut report);
            if let Some(edit) = edit {
                out.replace_range(args[i].span.clone(), &String::from_utf8_lossy(&edit));
            }
        }
        out
    }

    #[test]
    fn credential_flags_mask_through_quoting() {
        let scrubber = Scrubber::gitleaks().unwrap();
        let masked = "db.exe -Password [CREDENTIAL_FIELD_REDACTED]";
        for line in [
            "db.exe -Password hunter2",
            "db.exe -Pass\"word\" hunter2",
            "db.exe /Pa\"\"ssword \"hunter2\"",
            "db.exe \"-Password\"\thunter2",
        ] {
            let got = scrub_line(&scrubber, line);
            assert!(
                got.ends_with("[CREDENTIAL_FIELD_REDACTED]"),
                "{line:?} gave {got:?}"
            );
            assert!(!got.contains("hunter2"), "{line:?} gave {got:?}");
        }
        assert_eq!(scrub_line(&scrubber, "db.exe -Password hunter2"), masked);
        for line in [
            "db.exe --pass\"word\"=hunter2",
            "db.exe \"--password:hunter2\"",
        ] {
            let got = scrub_line(&scrubber, line);
            assert!(!got.contains("hunter2"), "{line:?} gave {got:?}");
        }
        assert_eq!(
            scrub_line(&scrubber, "db.exe -Port 5432"),
            "db.exe -Port 5432"
        );
    }

    /// `text`, PowerShell command text, with each word scrubbed as
    /// [`scrub_line`] scrubs an argument, and the whole text through the text
    /// layer after, for an assignment such as `$env:PGPASSWORD = 'x'`.
    fn scrub_powershell(scrubber: &Scrubber, text: &str) -> String {
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        let words: Vec<_> = crate::windows::powershell::normalized(text).collect();
        let mut out = text.to_owned();
        for i in (0..words.len()).rev() {
            let value = words[i].value.as_bytes();
            let flag = i.checked_sub(1).map(|j| &*words[j].value);
            let edit = scrubber.scrub_argument_with(flag, value, &mut scratch, &mut report);
            if let Some(edit) = edit {
                out.replace_range(words[i].span.clone(), &String::from_utf8_lossy(&edit));
            }
        }
        let whole = scrubber.scrub_text_with(out.as_bytes(), &mut scratch, &mut report);
        whole.map_or(out, |w| String::from_utf8_lossy(&w).into_owned())
    }

    /// The credential forms a command line or PowerShell text spells past a
    /// plain `-Password x`: a full-width flag Windows maps to ASCII for an
    /// ANSI program, a parameter's unique prefix, an assignment, a
    /// `ConvertTo-SecureString` plain text, a pair quoted before its flag,
    /// low-9 and backtick quoting.
    #[test]
    fn every_credential_form_of_a_command_line_masks() {
        let scrubber = Scrubber::gitleaks().unwrap();
        let leaks = |got: &str| got.contains("hunter") || got.contains(" 2");
        let mut leaked = Vec::new();
        for line in [
            "db.exe \u{ff0d}\u{ff0d}\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44} hunter2",
            "db.exe \"--password=hunter 2\"",
        ] {
            let got = scrub_line(&scrubber, line);
            if leaks(&got) {
                leaked.push(got);
            }
        }
        for text in [
            "Connect-Db -Passw hunter2",
            "Connect-Db -Pass`word hunter2",
            "Connect-Db -Password \u{201e}hunter 2\u{201c}",
            "$env:PGPASSWORD = 'hunter2'",
            "$cred.Password = 'hunter2'",
            "ConvertTo-SecureString -AsPlainText -Force -String 'hunter2'",
            "ConvertTo-SecureString 'hunter2' -AsPlainText -Force",
        ] {
            let got = scrub_powershell(&scrubber, text);
            if leaks(&got) {
                leaked.push(got);
            }
        }
        assert!(leaked.is_empty(), "{leaked:#?}");
        let kept = "Get-Item -PassThru -Path C:\\x";
        assert_eq!(scrub_powershell(&scrubber, kept), kept);
    }

    /// Each Sysmon `CommandLine` of an `attack_data` file, unescaped.
    fn command_lines(path: &str) -> Vec<String> {
        const OPEN: &str = "<Data Name='CommandLine'>";
        let bytes = crate::shared_tests::corpus::file_bytes("attack-data", path);
        let text = String::from_utf8_lossy(&bytes);
        text.split(OPEN)
            .skip(1)
            .filter_map(|rest| rest.split_once("</Data>"))
            .map(|(line, _)| {
                line.replace("&quot;", "\"")
                    .replace("&apos;", "'")
                    .replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&amp;", "&")
            })
            .collect()
    }

    /// A credential flag's value is masked, and the argument after a pair
    /// holding its own value, as `/password:x` does, is kept: Atomic Red Team
    /// runs from `attack_data`.
    #[test]
    fn a_pair_holding_its_value_names_nothing_after_it() {
        let scrubber = Scrubber::gitleaks().unwrap();
        let wmic = "datasets/attack_techniques/T1057/process_commandline_discovery/wmic-cmdline-sysmon.log";
        let soaphound = "datasets/attack_techniques/T1059.001/soaphound/sysmon_soaphound.log";
        let mut seen = 0;
        for (path, secret, kept, email) in [
            // The file holds the no-break space as UTF-8 read as code page 437.
            (
                wmic,
                "administrator\u{252c}\u{e1}process",
                " list brief",
                None,
            ),
            (
                soaphound,
                "P@ssword1",
                " --domain ATTACKRANGE.LOCAL --dc",
                Some("administrator@attackrange.local"),
            ),
        ] {
            for line in command_lines(path).iter().filter(|l| l.contains(secret)) {
                // The whole line is compared, so a mask that stops inside the secret fails.
                let mut want = line.replace(secret, "[CREDENTIAL_FIELD_REDACTED]");
                if let Some(email) = email {
                    want = want.replace(email, "[EMAIL_REDACTED]");
                }
                assert!(want.contains(kept), "{line:?}");
                assert_eq!(scrub_line(&scrubber, line), want, "{line:?}");
                seen += 1;
            }
        }
        assert_eq!(seen, 2, "each attack_data file holds one credential line");
        assert_eq!(
            scrub_line(
                &scrubber,
                "wmic /password:hunter2 /node:\"10.0.0.1\" os get"
            ),
            "wmic /password:[CREDENTIAL_FIELD_REDACTED] /node:\"10.0.0.1\" os get"
        );
    }

    /// sc.exe sets a service's password as `password= <value>`, a blank after
    /// the `=`. No public corpus we searched holds one (OTRF Security-Datasets,
    /// EVTX-ATTACK-SAMPLES, hayabusa-sample-evtx), so these rows are
    /// hand-written to the syntax `sc.exe config /?` prints.
    #[test]
    fn a_credential_name_ending_in_a_separator_names_the_next_argument() {
        let scrubber = Scrubber::gitleaks().unwrap();
        let mask = "[CREDENTIAL_FIELD_REDACTED]";
        for (line, want) in [
            (
                "sc.exe config svc obj= .\\bob password= Tr0ub4dor3",
                format!("sc.exe config svc obj= .\\bob password= {mask}"),
            ),
            (
                "sc config svc obj= .\\bob PASSWORD= \"Hunter 2\" start= auto",
                format!("sc config svc obj= .\\bob PASSWORD= {mask} start= auto"),
            ),
            (
                "sc.exe create svc binPath= C:\\svc.exe password: Tr0ub4dor3",
                format!("sc.exe create svc binPath= C:\\svc.exe password: {mask}"),
            ),
            (
                "tool.exe /password: Tr0ub4dor3 /quiet",
                format!("tool.exe /password: {mask} /quiet"),
            ),
        ] {
            assert_eq!(scrub_line(&scrubber, line), want, "{line:?}");
        }
        for kept in [
            "sc.exe config svc obj= .\\bob password=",
            "sc.exe config svc type= own start= auto",
            "sc.exe config svc obj= LocalSystem",
        ] {
            assert_eq!(scrub_line(&scrubber, kept), kept);
        }
        // A token spelled as a switch ending in a separator still masks.
        let token = format!("ghp_{}", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY2zA4");
        for line in [
            format!("tool.exe --{token}= x"),
            format!("tool.exe {token}_password= x"),
        ] {
            let got = scrub_line(&scrubber, &line);
            assert!(!got.contains(&token), "{line:?} gave {got:?}");
        }
    }

    #[test]
    fn the_raw_line_alone_is_dodged() {
        let scrubber = Scrubber::gitleaks().unwrap();
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        let line = "db.exe -Pass\"word\"=hunter2";
        let out = scrubber.scrub_text_with(line.as_bytes(), &mut scratch, &mut report);
        assert_eq!(out, None, "the text layer reads the key as written");
        assert!(!scrub_line(&scrubber, line).contains("hunter2"));
    }
}

#[cfg(feature = "expr")]
#[test]
fn a_cel_filter_matches_the_normalized_line() {
    use crate::expr::Program;
    use crate::record::Line;

    let program = Program::compile(r#"message.contains("-Password ")"#).unwrap();
    let line = r#"db.exe -Pass"word" hunter2"#;
    let joined = values(line).join(" ");
    assert!(!program.matches_record(Line::new(line.as_bytes())));
    assert!(program.matches_record(Line::new(joined.as_bytes())));
}
