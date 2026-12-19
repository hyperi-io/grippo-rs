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
        let scrubber = Scrubber::bundled().unwrap();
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

    /// PowerShell's own `ConvertTo-Json` output starts with a byte order mark.
    /// A secret added to it is masked and the rest of the record is read, not masked.
    #[test]
    fn a_json_record_with_a_byte_order_mark_scrubs_as_the_same_record_without_one() {
        const BOM: &[u8] = b"\xEF\xBB\xBF";
        let scrubber = Scrubber::bundled().unwrap();
        for (image, bytes) in crate::shared_tests::windows_text::lab("ps_process.json") {
            let body = bytes
                .strip_prefix(BOM)
                .unwrap_or_else(|| panic!("{image}: no BOM"));
            let at = body.iter().position(|&b| b == b'{').unwrap() + 1;
            let mut record = body[..at].to_vec();
            record.extend_from_slice(br#""password":"hunter2hunter2","#);
            record.extend_from_slice(&body[at..]);
            let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
            let plain = scrubber
                .scrub_json_with(&record, &mut scratch, &mut report)
                .expect("the secret is masked");
            let marked = [BOM, &record].concat();
            let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
            let got = scrubber
                .scrub_json_with(&marked, &mut scratch, &mut report)
                .expect("the secret is masked");
            assert_eq!(got, [BOM, &plain].concat(), "{image}");
            assert!(
                !String::from_utf8_lossy(&got).contains("hunter2"),
                "{image}"
            );
            assert!(
                got.windows(6).any(|w| w == b"\"Name\""),
                "{image}: keys masked"
            );
        }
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
        let scrubber = Scrubber::bundled().unwrap();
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
        let scrubber = Scrubber::bundled().unwrap();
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
        let scrubber = Scrubber::bundled().unwrap();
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

    /// A credential in typographic quotes, as a word processor writes them,
    /// masks whole on the argument, text and record paths, though the C
    /// runtime splits it at the space. No public corpus we searched holds one
    /// (OTRF Security-Datasets, EVTX-ATTACK-SAMPLES, hayabusa-sample-evtx), so
    /// these rows are hand-written.
    #[test]
    fn a_typographic_quoted_credential_masks_whole_on_every_path() {
        let scrubber = Scrubber::bundled().unwrap();
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        let mut text = |line: &str| {
            let out = scrubber.scrub_text_with(line.as_bytes(), &mut scratch, &mut report);
            out.map_or_else(
                || line.to_owned(),
                |o| String::from_utf8_lossy(&o).into_owned(),
            )
        };
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        let mut record = |line: &str| {
            let json = format!(
                "{{\"CommandLine\":{}}}",
                serde_json::to_string(line).unwrap()
            );
            let out = scrubber.scrub_json_with(json.as_bytes(), &mut scratch, &mut report);
            let out = out.map_or(json, |o| String::from_utf8_lossy(&o).into_owned());
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            v["CommandLine"].as_str().unwrap().to_owned()
        };
        for (open, close) in [
            ("\u{201c}", "\u{201d}"),
            ("\u{2018}", "\u{2019}"),
            ("\u{201e}", "\u{201c}"),
        ] {
            let line = format!("tool.exe -Password {open}hunter 2{close} -x");
            for got in [scrub_line(&scrubber, &line), text(&line), record(&line)] {
                assert!(
                    !got.contains("hunter") && !got.contains(" 2"),
                    "{line:?} gave {got:?}"
                );
                assert!(got.ends_with("] -x"), "{line:?} gave {got:?}");
            }
        }
        // PowerShell closes a string on any quote of its set, as the text
        // and record paths read it.
        for (open, close) in [
            ("\u{201c}", "\""),
            ("\u{201d}", "\u{201d}"),
            ("\u{2018}", "'"),
        ] {
            let line = format!("tool.exe -Password {open}hunter 2{close} -x");
            for got in [text(&line), record(&line)] {
                assert!(
                    !got.contains("hunter") && !got.contains(" 2") && got.ends_with("] -x"),
                    "{line:?} gave {got:?}"
                );
            }
        }
        // A backtick escapes a closer inside PowerShell's double quotes, and
        // two closers in a row are one literal quote.
        for line in [
            "tool.exe -Password \u{201c}hunter `\u{201d} 2\u{201d} -x",
            "tool.exe -Password \u{201c}hunter \u{201c}\u{201d} 2\u{201d} -x",
        ] {
            for got in [text(line), record(line)] {
                assert!(
                    !got.contains("hunter") && !got.contains(" 2") && got.ends_with("] -x"),
                    "{line:?} gave {got:?}"
                );
            }
        }
        // A PowerShell string spans lines, so its value masks through the closer.
        let line = "tool.exe -Password \u{201c}hunter\nsecret\u{201d} -x";
        for got in [text(line), record(line)] {
            let leaked = got.contains("hunter") || got.contains("secret");
            assert!(!leaked && got.ends_with("] -x"), "{line:?} gave {got:?}");
        }
        // An unclosed typographic quote reaches the end of the text: an
        // accepted over-mask. An unclosed ASCII quote keeps its old reach.
        let line = "tool.exe -Password \u{201c}hunter\nsecret -x";
        for got in [text(line), record(line)] {
            let leaked = got.contains("hunter") || got.contains("secret") || got.contains("-x");
            assert!(!leaked && got.ends_with(']'), "{line:?} gave {got:?}");
        }
        let ascii = "tool.exe -Password \"hunter\nsecret -x";
        for got in [text(ascii), record(ascii)] {
            assert_eq!(
                got, "tool.exe -Password [CREDENTIAL_FIELD_REDACTED]\nsecret -x",
                "{ascii:?}"
            );
        }
        // A record's argument list is walked whole, so a value split into any
        // number of items masks through its closer, and an unclosed one
        // masks its first item only.
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        for (argv, kept) in [
            (
                r#"["tool.exe","-Password","“alpha","beta","gamma”","-x"]"#,
                "-x",
            ),
            (r#"["tool.exe","-Password","“alpha","beta"]"#, "beta"),
            (
                r#"["tool.exe","-Password","“alpha","“”","gamma”","-x"]"#,
                "-x",
            ),
            (
                r#"["tool.exe","-Password","“alpha","`”beta","gamma”","-x"]"#,
                "-x",
            ),
        ] {
            let json = format!("{{\"argv\":{argv}}}");
            let out = scrubber.scrub_json_with(json.as_bytes(), &mut scratch, &mut report);
            let out = out.map_or(json, |o| String::from_utf8_lossy(&o).into_owned());
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            let items: Vec<&str> = v["argv"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|i| i.as_str())
                .collect();
            let leaked = ["alpha", "gamma"]
                .iter()
                .any(|w| items.iter().any(|i| i.contains(w)));
            let beta_kept = items.contains(&"beta");
            assert!(
                !leaked && items.last() == Some(&kept) && beta_kept == (kept == "beta"),
                "{out}"
            );
        }
        // A credential flag inside another flag's quoted value keeps its name.
        let json = r#"{"argv":["tool.exe","-Name","“foo","-Password","secret”"]}"#;
        let out = scrubber.scrub_json_with(json.as_bytes(), &mut scratch, &mut report);
        let out = out.map_or_else(
            || json.to_owned(),
            |o| String::from_utf8_lossy(&o).into_owned(),
        );
        assert!(!out.contains("secret"), "{out}");
        // A caller's own split closes on any quote of PowerShell's set.
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        for (open, value) in [
            ("\u{201c}hunter", "2\""),
            ("\u{201d}hunter", "2\u{201d}"),
            ("\u{201c}hunter", "2\u{201d}x"),
        ] {
            let got = scrubber.scrub_argument_with(
                Some(open),
                value.as_bytes(),
                &mut scratch,
                &mut report,
            );
            assert!(got.is_some(), "{open:?} {value:?}");
        }
        // The argument path can't see the flag two back, so the second half
        // of any split typographic quote masks: an over-mask, never a leak.
        assert_eq!(
            scrub_line(&scrubber, "tool.exe -Name \u{201c}foo bar\u{201d} -x"),
            "tool.exe -Name \u{201c}foo [CREDENTIAL_FIELD_REDACTED] -x"
        );
        let ascii = "tool.exe -Name \"foo bar\" -x";
        for got in [scrub_line(&scrubber, ascii), text(ascii), record(ascii)] {
            assert_eq!(got, ascii);
        }
    }

    /// PowerShell reads an en dash, em dash or horizontal bar before a
    /// parameter as `-`, so the text and record paths mask after one, and a
    /// dash in prose opens no flag.
    #[test]
    fn a_powershell_dash_opens_a_flag_on_the_text_and_record_paths() {
        let scrubber = Scrubber::bundled().unwrap();
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        let mut text = |line: &str| {
            let out = scrubber.scrub_text_with(line.as_bytes(), &mut scratch, &mut report);
            out.map_or_else(
                || line.to_owned(),
                |o| String::from_utf8_lossy(&o).into_owned(),
            )
        };
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        let mut record = |line: &str| {
            let json = format!(
                "{{\"CommandLine\":{}}}",
                serde_json::to_string(line).unwrap()
            );
            let out = scrubber.scrub_json_with(json.as_bytes(), &mut scratch, &mut report);
            let out = out.map_or(json, |o| String::from_utf8_lossy(&o).into_owned());
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            v["CommandLine"].as_str().unwrap().to_owned()
        };
        for dash in ["\u{2013}", "\u{2014}", "\u{2015}"] {
            let line = format!("tool.exe {dash}Password hunter2 -x");
            let want = format!("tool.exe {dash}Password [CREDENTIAL_FIELD_REDACTED] -x");
            assert_eq!(text(&line), want);
            assert_eq!(record(&line), want);
        }
        // A PowerShell dash after a flag opens the next flag, not the value.
        for line in [
            "tool.exe --password \u{2013}Password hunter2",
            "tool.exe \u{2013}Token \u{2014}Password hunter2",
            "tool.exe --token\u{a0}\u{2013}Password hunter2",
            "tool.exe --token\u{a0}-Password hunter2",
        ] {
            for got in [text(line), record(line)] {
                assert!(!got.contains("hunter2"), "{line:?} gave {got:?}");
            }
        }
        // A dash before a digit opens no flag, so it is the value.
        for line in [
            "tool.exe --password \u{2013}4821 -x",
            "tool.exe --password -4821 -x",
        ] {
            for got in [text(line), record(line)] {
                assert!(!got.contains("4821"), "{line:?} gave {got:?}");
            }
        }
        // A lone `-`, as in reading the password from stdin, masks: an
        // accepted over-mask.
        let stdin = "tool.exe --password - -x";
        let masked = "tool.exe --password [CREDENTIAL_FIELD_REDACTED] -x";
        assert_eq!(text(stdin), masked);
        assert_eq!(record(stdin), masked);
        for prose in [
            "costs rose \u{2013} password resets doubled",
            "2010\u{2013}2015 password policy",
            "the \u{2014}Name field hunter2",
            "tool.exe \u{2012}Password hunter2",
        ] {
            assert_eq!(text(prose), prose);
            assert_eq!(record(prose), prose);
        }
    }

    /// A word ending in `pass` or `pw` after a letter names the argument after
    /// it, as `dbpass` does, but an English word such as `Bypass` names
    /// nothing. No public corpus we searched holds one before a credential,
    /// so these rows are hand-written.
    #[test]
    fn a_word_ending_in_pass_or_pw_names_the_next_argument() {
        let scrubber = Scrubber::bundled().unwrap();
        let mask = "[CREDENTIAL_FIELD_REDACTED]";
        for word in [
            "dbpass",
            "adminpass",
            "rootpw",
            "DBPASS",
            "vpn_pw",
            "--dbpass",
            "-rootpw",
        ] {
            let line = format!("tool.exe {word} Tr0ub4dor3 -x");
            let want = format!("tool.exe {word} {mask} -x");
            assert_eq!(scrub_line(&scrubber, &line), want, "{line:?}");
        }
        // A dash-led one masks on the text path too, in a field and in 4688's message.
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        for word in ["--dbpass", "-rootpw", "--adminpass", "--db_pw"] {
            let line = format!("tool.exe {word} Tr0ub4dor3 -x");
            let message = format!("Process Command Line:\t{line}\r\n");
            let field = format!(r#"{{"CommandLine":"{line}"}}"#);
            for text in [line.as_str(), message.as_str()] {
                let out = scrubber.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
                let out = String::from_utf8_lossy(out.as_deref().unwrap_or_default()).into_owned();
                assert!(
                    !out.contains("Tr0ub4dor3") && out.contains(word),
                    "{text:?} -> {out:?}"
                );
            }
            let out = scrubber.scrub_json_with(field.as_bytes(), &mut scratch, &mut report);
            let out = String::from_utf8_lossy(out.as_deref().unwrap_or_default()).into_owned();
            assert!(
                !out.contains("Tr0ub4dor3") && out.contains(word),
                "{field:?} -> {out:?}"
            );
        }
        for kept in [
            "powershell.exe -ExecutionPolicy Bypass C:\\x.ps1",
            "nav.exe compass north",
            "app.exe surpass limit",
            "sudo multipass launch",
            "keepass vault.kdbx",
        ] {
            assert_eq!(scrub_line(&scrubber, kept), kept);
        }
        // A credential flag that is a whole string of a JSON list names the next
        // string on the text path too; no credential flag leaves a list as it was.
        for (text, gone) in [
            (
                r#"{"argv":["mysql","--password","hunter2Zx9q"]}"#,
                "hunter2Zx9q",
            ),
            (
                r#"{"argv":["tool", "--dbpass" , "Tr0ub4dor3"]}"#,
                "Tr0ub4dor3",
            ),
            ("[\"--password\",\r\n  \"hunter2Zx9q\"\r\n]", "hunter2Zx9q"),
        ] {
            let out = scrubber.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
            let out = String::from_utf8_lossy(out.as_deref().unwrap_or_default()).into_owned();
            assert!(
                !out.contains(gone) && out.contains("--"),
                "{text:?} -> {out:?}"
            );
        }
        for kept in [
            r#"{"argv":["ls","--color","auto"]}"#,
            r#"{"argv":["mysql","--password","--verbose"]}"#,
            r#"["a","b","c"]"#,
            r#"{"status":"--password","message":"ok"}"#,
        ] {
            let out = scrubber.scrub_text_with(kept.as_bytes(), &mut scratch, &mut report);
            assert_eq!(out, None, "{kept}");
        }
        // sshpass names no argument, so its `-p` switch survives in a list.
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        let json = r#"{"argv":["sshpass","-p","x","ssh","host"]}"#;
        let out = scrubber.scrub_json_with(json.as_bytes(), &mut scratch, &mut report);
        let out = out.map_or_else(
            || json.to_owned(),
            |o| String::from_utf8_lossy(&o).into_owned(),
        );
        assert!(out.contains(r#""sshpass","-p""#), "{out}");
    }

    /// PowerShell reads a parameter's unique prefix as the parameter, so
    /// `-Passw` is `-Password`, and `-Pass` is too on a cmdlet with no
    /// `-PassThru`. The first and last lines are a consumer's probe of a 4688
    /// event, its message and its `CommandLine` field. No public corpus we
    /// searched holds a shortened `-Password` or a `-PassThru` (`attack_data`,
    /// OTRF Security-Datasets), so the other rows are hand-written.
    #[test]
    fn a_parameter_prefix_names_the_next_argument_on_the_text_path() {
        let scrubber = Scrubber::bundled().unwrap();
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        let mut text = |line: &str| {
            let out = scrubber.scrub_text_with(line.as_bytes(), &mut scratch, &mut report);
            out.map_or_else(
                || line.to_owned(),
                |o| String::from_utf8_lossy(&o).into_owned(),
            )
        };
        let mask = "[CREDENTIAL_FIELD_REDACTED]";
        let probe = "Process Information:\r\n\tLine:\ttool.exe -Passw hunter2 -x\r\n\r\nNext: x";
        assert_eq!(text(probe), probe.replace("hunter2", mask));
        for flag in ["-Passw", "-Pass", "-Passwo", "-passwor", "-Password"] {
            let line = format!("tool.exe {flag} hunter2 -x");
            assert_eq!(text(&line), format!("tool.exe {flag} {mask} -x"));
        }
        // Free text has no command around a flag, so only `-Password`'s prefixes count.
        for kept in [
            "Get-Item -PassThru -Path C:\\x",
            "tool.exe -Pa hunter2 -x",
            "openssl s_client -connect host:443",
            "npm publish --access public",
            "spark-submit --master yarn app.py",
            "curl --head https://example.com/",
            "Notes: -priv access granted",
        ] {
            assert_eq!(text(kept), kept);
        }
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        let field = r#"{"CommandLine":"tool.exe -Passw hunter2 -x"}"#;
        let out = scrubber.scrub_json_with(field.as_bytes(), &mut scratch, &mut report);
        let out = String::from_utf8_lossy(out.as_deref().unwrap_or_default()).into_owned();
        assert_eq!(out, field.replace("hunter2", mask));
    }

    #[test]
    fn the_raw_line_alone_is_dodged() {
        let scrubber = Scrubber::bundled().unwrap();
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
