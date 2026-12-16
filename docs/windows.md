# Windows command lines

A Windows command line is one string, and each program splits it for itself. grippo reads it the way the Microsoft C runtime does, and PowerShell command text the way PowerShell does. Each argument comes back as a span of the line and as the value the program receives, so a mask can't be dodged by quoting.

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::windows` | `windows` | `crates/grippo/src/sub/text/windows/mod.rs` | `argv(line)`, `normalized(line)` |
| `grippo::windows::powershell` | `windows` | `crates/grippo/src/sub/text/windows/powershell.rs` | `args(text)`, `normalized(text)` |

The feature has no dependencies and builds on every target.

```rust
use grippo::windows::normalized;

let mut line = String::from(r#""C:\Tools\db.exe" -Pass"word" "hunter 2" --verbose"#);
let args: Vec<_> = normalized(&line).collect();
let secret = args
    .windows(2)
    .find(|pair| pair[0].value.eq_ignore_ascii_case("-password"))
    .map(|pair| pair[1].span.clone());
line.replace_range(secret.unwrap(), "[REDACTED]");
assert_eq!(line, r#""C:\Tools\db.exe" -Pass"word" [REDACTED] --verbose"#);
```

## The C runtime reading

`argv(line)` gives each argument's byte range, the program name first. `normalized(line)` gives each as an `Arg { span, value }`. The rules are the ones in Microsoft's [Parsing C command-line arguments](https://learn.microsoft.com/en-us/cpp/c-language/parsing-c-command-line-arguments), which is what a program built on the C runtime sees in `argv`:

- Spaces and tabs separate arguments. Nothing else does, line breaks and no-break spaces included.
- A `"` opens or closes a quoted run, which can hold spaces. The quote itself isn't in the value.
- 2n backslashes before a `"` give n backslashes and the quote toggles. 2n + 1 give n backslashes and a literal `"`. Backslashes anywhere else are literal.
- A pair of quotes inside a quoted run is one literal quote, and the run stays open.
- A run still open at the end of the line takes the rest of it.
- The program name is read first and by a simpler rule: a `"` toggles, a backslash is never an escape, and the name ends at the first space or tab outside quotes. The span is empty when the line is empty or starts with white space, as the runtime reads it.

Microsoft's table is a test, with a program name in front of each input:

| Command-line input | argv[1] | argv[2] | argv[3] |
| --- | --- | --- | --- |
| `"a b c" d e` | `a b c` | `d` | `e` |
| `"ab\"c" "\\" d` | `ab"c` | `\` | `d` |
| `a\\\b d"e f"g h` | `a\\\b` | `de fg` | `h` |
| `a\\\"b c d` | `a\"b` | `c` | `d` |
| `a\\\\"b c" d e` | `a\\b c` | `d` | `e` |
| `a"b"" c d` | `ab" c d` | | |

The `value` borrows the line when the argument has no `"`, so a line of plain arguments allocates nothing. Case isn't folded: a rule that wants `-PASSWORD` too folds it.

Read as raw text, `-Pass"word"` isn't `-Password`. The program receives `-Password`, so the normalised value is the one to match.

| Written | Value |
| --- | --- |
| `-Pass"word"` | `-Password` |
| `"-Password"` | `-Password` |
| `-Pa""ssword` | `-Password` |
| `-P"a"s"s"w"o"r"d"` | `-Password` |
| `-Pass\"word` | `-Pass"word`, a flag with a quote in it |
| `-Pass"word hunter2` | `-Password hunter2`, one argument |
| `-p^a^s^s` | `-p^a^s^s`, the carets stay |

cmd.exe reads its own line, as its [documentation](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd) says: `^` escapes, `&` and `|` separate commands, `%var%` expands, and a `/c` tail has its first and last quote stripped. A Sysmon line such as `cmd.exe /c ""C:\Program Files\Acme Agent\bin\powershell.cmd" --scheme"` splits inside the path under the C runtime reading. A mask on a cmd line reads the tail again, as the line of the program cmd starts.

`crates/grippo/src/sub/text/windows/tests.rs` holds Microsoft's table, every command line in the attack_data Sysmon and Security logs, the quote-insertion cases above and a property test that quotes a generated argv as Windows expects and splits it back. A second reading of the rules, written as one pass over characters, must agree with the scanner on any generated line. Real Windows 11 and Server 2025 4688 events carrying these quoting cases are read from `tests/corpus/windows-lab/<image>/security_4688.xml`.

## The rule before 2008

`argv_as::<PairCloses>(line)` and `normalized_as::<PairCloses>(line)` read a pair of quotes inside a quoted run as one literal quote that closes the run. That's the rule before Visual C++ 2008, the one Go's `os` package (`os/exec_windows.go`, `readNextArg`) reads. `"a""b c" d` reads as `a"b` and `c d` under it, and as `a"b c` and `d` by default. The program name keeps the C runtime's own rule under both, as Microsoft's page gives it: Go reads it as any other argument, so `a\"b c -Password secret` is one program name to the C runtime and three arguments to Go. The rule is a type, `Crt` or `PairCloses`, so `argv` and `normalized` carry no check for it.

Use it when the program that read the line was built on the older runtime. The tests hold the arguments after the program name to a port of Go's `readNextArg`, on Go's `TestCmdArgs` lines, real command lines and generated ones.

## Masking credentials in a command line

The process image picks the reading: `NewProcessName` in a 4688 event, `Image` in Sysmon.

- Every image: `argv` or `normalized` splits the line.
- powershell.exe and pwsh.exe: split the line the same way for the host's own switches, then read the command text after `-Command` (or the whole tail when no switch names it) with [`powershell::normalized`](#powershell). A string given to `-Command` is PowerShell code, and everything after the switch belongs to it, as Microsoft's [about_PowerShell_exe](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe) says. `-EncodedCommand` holds base64 of UTF-16LE text, to be decoded before it is read.

With scrub, `scrub_argument_with` reads the flag before an argument as a field name and the argument as its value, so scrub's own credential terms decide which flags count:

<!-- doctest: ignored, continues the first example: `line` is its command line -->
```rust,ignore
let scrubber = Scrubber::bundled()?;
let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
let args: Vec<_> = normalized(&line).collect();
for i in (1..args.len()).rev() {
    let flag = (i > 1).then(|| &*args[i - 1].value);
    let value = args[i].value.as_bytes();
    if let Some(edit) = scrubber.scrub_argument_with(flag, value, &mut scratch, &mut report) {
        line.replace_range(args[i].span.clone(), &String::from_utf8_lossy(&edit));
    }
}
```

- `-Pass"word" hunter2` becomes `-Pass"word" [CREDENTIAL_FIELD_REDACTED]`. Splicing from the last argument back keeps the earlier spans valid.
- A flag is one with `-`, `/`, a PowerShell dash, or the full-width `－` and `／` Windows maps to ASCII for an ANSI program, so `－－ｐａｓｓｗｏｒｄ hunter2` masks.
- A flag of 4 letters or more that starts a credential term counts, as PowerShell takes `-Passw` for `-Password`. `-PassThru` starts none.
- A credential name with a dash before it, or as one word, counts too, so the argument after `--db password` or `password` masks. So does one ending in `=` or `:`, so sc.exe's `password= hunter2` masks `hunter2` and leaves `password=` as it is.
- `--pass"word"=hunter2` and `"--password=hunter 2"` are read as one pair, their whole value one value. A pair holds its own value, so it names nothing: in `/password:hunter2 /node:"10.0.0.1"` the `/node` argument is kept.
- A credential in typographic quotes, as a word processor writes `“hunter 2”`, is one word to PowerShell and two arguments to the C runtime. A PowerShell image reads it through `powershell::normalized`, so it masks whole. For a C runtime program, an argument that closes a typographic quote the argument before it opened and left open is masked too, whatever flag came first, so `-Name “foo bar”` loses `bar”`. That over-mask is the price of never leaving half a password. On the text and record paths a typographic quote spans lines, as a PowerShell string does, and one that never closes masks to the end of the text. The loop above sees one argument back, so a value split into three arguments or more, as `“alpha beta gamma”` is, masks only its first. A record's argument list is walked whole, so there every item through the closer masks.
- Any other argument goes to the text layer, which masks the plain text given to `ConvertTo-SecureString`: the value of `-String`, every argument bound by position after any switches, and the value of a parameter it can't bind to one name. Only a plain variable such as `$pw` or `$env:PW` is left, and an expression such as `$("a"+"b")` is masked whole. A backtick escapes a bare argument's next character and continues the command past a line break.

For PowerShell, run the same over `powershell::normalized` words, then the whole text through `scrub_text_with` for an assignment such as `$env:PGPASSWORD = 'x'` or `$cred.Password = 'x'`.

A CEL filter can't call the splitter. Put the normalised line in a field, `values.join(" ")`, and filter on that: `message.contains("-Password ")` matches `-Pass"word" x` once the field holds `-Password x`, and misses it on the raw line.

## PowerShell

PowerShell isn't the C runtime. `powershell::args(text)` gives the spans of the words of a command text, and `powershell::normalized(text)` the values PowerShell reads from them. The characters are the sets in PowerShell's [`CharTraits.cs`](https://github.com/PowerShell/PowerShell/blob/master/src/System.Management.Automation/engine/parser/CharTraits.cs), and [about_Quoting_Rules](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_quoting_rules) says smart quotes are ordinary quotes.

| | C runtime | PowerShell |
| --- | --- | --- |
| Parameter dash | `-` | `-`, U+2013, U+2014, U+2015 |
| Single-quote strings | none | `'`, U+2018, U+2019, U+201A, U+201B |
| Double-quote strings | `"` | `"`, U+201C, U+201D, U+201E |
| Escape in a bare word | none | `` ` `` |
| White space | space, tab | space, tab, VT, FF, NEL, NBSP and the Unicode separators, and a line break ends a word |

- A string closes on any quote of its own set, so U+201C can open one and `"` close it. A doubled quote is one quote.
- A leading dash character reads as `-`, so an en dash before `Password` still names the parameter. A dash inside a word or a string stays.
- `-Password “hunter 2”` is the words `-Password` and `“hunter 2”`, where the C runtime reads three arguments, `-Password`, `“hunter` and `2”`. Scrub masks both halves on either reading, as [Masking credentials](#masking-credentials-in-a-command-line) says.
- `` -Pass`word `` reads as `-Password`. A tick before `a`, `b`, `e`, `f`, `n`, `r`, `t`, `v` or `0` makes a control character, as in PowerShell.

This reads words and not the language. `;`, `|`, `&`, `,` and brackets stay inside a word, so a mask that takes a whole word hides more than the secret and never less. Variables, sub-expressions, here-strings and `` `u{...} `` escapes aren't read. `crates/grippo/src/sub/text/windows/powershell/tests.rs` holds each row of the table above and the PowerShell command lines of the attack_data logs, which hold no curly quote or en dash.
