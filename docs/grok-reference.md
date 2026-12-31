# Grok reference

The pattern library, fields of your own, how addresses and numbers match, and the dialects. To build a parser, start with [grok](grok.md).

## The pattern library

The library is built into the `grok` feature. Most of it is derived from the upstream grok pattern library, with corrections. The `formats` set is grippo's own, each definition written from its format's documentation. A name with a native scanner, such as `IPV4` or `NUMBER`, takes the definition grok patterns have long used (see [where the definitions differ](field.md#where-the-definitions-differ) and [provenance](provenance.md)).

`Library::add` and `add_file` add or replace definitions. `add_json` reads a JSON object of `"NAME": "definition"` pairs.

Where a format's documentation and an older definition of the same name disagree, the documentation wins. `SYSLOG5424SD` reads the structured data RFC 5424 describes and is wider in two places: a name can be longer than 32 characters or hold any character but white space, `=`, `"` and `]`, and a value can hold a `]` with no backslash. `SYSLOG5424PRI` and `PROG` keep the upstream library's wider reading. `SYSLOG5424PRI` takes any whole number and `PROG` takes a tag that runs through a `:`. Define the name yourself for a narrower one.

`GrokBuilder::aliases(library)` gives a parser definitions of its own. A name in its patterns, or in another alias, finds the alias before the library. A library definition's own references still find the library, so an alias `PORT` changes `%{PORT}` in a pattern and leaves `%{HOSTPORT}` as it was. An alias that reaches itself fails the build with `GrokBuildError::Expand`, holding `GrokError::Cycle`.

A name nothing defines fails the build with `GrokBuildError::Expand`, holding `GrokError::Unknown`. `GrokBuilder::unknown(".+?")` expands it to that definition instead, for an engine that reads unknown names that way.

### Your own fields

A `Field` is a regex and a scan, a function from a line and a place in it to where the text ends. `Library::add_field` puts one of yours under a new name, and `Library::replace_field` puts it in place of a definition. It runs the way grippo's own do.

```rust
use grippo::field::{Field, Scan, field};
use grippo::grok::{Grok, Library};
use grippo::parse::{Fields, Parsed, Parser};

/// grippo's IPV4, kept to 10.0.0.0/8.
static OFFICE: Field = Field::new(
    "IPV4",
    r"(?<![0-9])10(?:\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]{1,2})){3}(?![0-9])",
    |line, at| match field("IPV4") {
        Some(stock) if line[at..].starts_with(b"10.") => (stock.scan)(line, at),
        _ => Scan::NoMatch,
    },
);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut library = Library::default();
    library.replace_field(&OFFICE)?;
    let grok = Grok::builder("office")
        .library(library)
        .pattern("^%{IPV4:client} %{WORD:verb}$")
        .build()?;
    assert!(grok.custom_parts()[0].replaced);
    let mut out = Fields::new();
    assert_eq!(grok.parse(b"10.1.2.3 login", &mut out)?, Parsed::Done);
    assert_eq!(grok.parse(b"8.8.8.8 login", &mut out)?, Parsed::NoMatch);
    Ok(())
}
```

- The scan must give exactly the end the regex gives, or the answer depends on which engine reads the line. Return `Scan::Defer` where only the regex can say, such as for a `\b` before a byte that isn't ASCII. An end that isn't past the start, or that no text can have, is read as that.
- The regex is in the Rust dialect. It may hold the lookarounds `grippo::field::Edge` lists, such as `(?<![0-9])`, and a pattern that uses any other needs `backtracking_pattern`.
- A field gives the end of its text and no value, and a check no regex can make, such as a check digit, isn't a field. Do either after the parse, or in a filter with [a CEL function of your own](cel-fallback.md#your-own-functions). The `extend` example in `crates/grippo/examples` does both.
- `Grok::custom_parts()` lists the fields of yours a parser uses and whether each replaced a stock one. Only parsers built with that `Library` have them.
- Replacing `IPV4` changes `%{IPV4}` and every definition that names it. It leaves `%{IP}`, which has its own copy, as it was.
- A `Library::add` of the same name later takes the field's place.
- A scan is trusted code. grippo can't stop one that loops or crashes.

If other projects would use your field too, [adding a primitive](adding-a-primitive.md) says whether it belongs in grippo.

Either your scan runs or the regex answers for the whole pattern. The regex answers where:

- your field can hold a character the next step can start with
- your regex can match no text, has a named group, or checks what's beside it with anything but `\b` and those lookarounds
- the pattern reads your regex differently, as one under Oniguruma or `(?i)` can
- your field replaces `NUMBER` or `BASE10NUM` under `atomic_number(true)`.

A field of yours costs 6 instructions a line more than the same stock one, for the check on its end. A stock pattern such as `^%{COMMONAPACHELOG}$` has generated code, and with a field replaced it runs on steps, so it costs 2.4 times as much. [The release data](data/release-speed.tsv) has the `instr_extend` rows.

### Check your own field

`check::field` holds your field to its regex the way grippo's own are held to theirs. It's behind the `check` feature, which `cargo add --dev grippo --features check` turns on for your tests alone. Call it from a `#[test]`:

```rust
use grippo::check;
use grippo::field::{Field, Scan};

static TICKET: Field = Field::new("TICKET", "#[0-9]", |line, at| match &line[at..] {
    [b'#', b'0'..=b'9', ..] => Scan::Match(at + 2),
    _ => Scan::NoMatch,
});

fn main() {
    check::field(&TICKET, &["closes #7", "no ticket"]).require();
}
```

- It asks your scan at every place in your lines, then in texts it makes from the matches: cut short, with each byte changed, with bytes that aren't UTF-8 and repeated to 8 KB. Then it runs parsers with the field against ones with the regex alone.
- `require()` fails the test on a broken rule. The report gives the line, the place in it, what the regex says and what your scan said.
- Its notes never fail a test. They say how fast your scan was beside its regex, whether any parser tried ran it, where the regex gave up so nothing was compared, and whether its work grows with the length squared. That last one is elapsed time on repeats of your own matches, so read the notes with `cargo test -- --nocapture`.
- The texts come from your matches, so give it one line for each form your field has.

### IP addresses

`IPV4` and the IPv4 half of `IP` and `IPORHOST` take each octet 0 to 255, leading zeros allowed, as the upstream library does. So `999.1.1.1` doesn't match as an address. The check is in the definition, so a later alternative still gets its turn and `IPORHOST` takes `999.1.1.1` as a host name. `IPV4` rejects only a digit on either side, as upstream does. `10.0.0.1host` and `abc10.0.0.1` give `10.0.0.1`, and `1.2.3.4567` gives no match.

`IPV6` ends its zone (the `%name` after an address) at the first character RFC 6874 leaves reserved. So `fe80::1%eth0 up` ends before the space. `GrokBuilder::wide_ipv6_zone(true)` reads the zone as a `%` and every character to the end of the line, as the upstream library does. It covers `IPV6` and the IPv6 half of `IP` and `IPORHOST`, and it runs on native steps. What follows the zone can still take the end of the line back, so `^%{IPV6:a} up$` on `fe80::1%eth0 up` gives `fe80::1%eth0`. With `validate(true)` as well, the address is read whole as below and its zone still runs to the end of the line.

`GrokBuilder::validate(true)` reads `IPV6` and the IPv6 half of `IP` and `IPORHOST` as one whole address. The default regex is the upstream alternation, which cuts `2001:db8::1x` to `2001:db8::1`, `from 12345::1` to `2345::1` and `::ffff:1.2.3.4` to `::ffff:1`. With validate on:

- Each form of address takes its longest match, and no word character may sit beside it. So those three give no match, no match and `::ffff:1.2.3.4`.
- An address that a `:` or `.` beside it would extend is rejected. `1::2::3`, nine groups and `2001:db8::1.5` give no match. A `:` that extends nothing and a sentence's closing `.` are fine, so `2001:db8::1.` matches.
- A zone ends the address, so what follows it isn't tested. `^%{IPV6:a}:%{INT:p}$` on `fe80::1%eth0:80` gives `fe80::1%eth0`.
- A rejected address leaves the next branch its turn at the same start, because the check is in the definition. `IPORHOST` on `1::2::3 web-01` gives the host name `1`, and `from 1::2::3 to 2001:db8::7` finds the second address. That holds inside `URIHOST`'s brackets and on the backtracking [tier](strmatch.md#tiers) too.

Neither option touches an `IP`, `IPV6` or `IPORHOST` you defined yourself, however you added it. An empty library gains none of the three.

### Numbers

`NUMBER` and `BASE10NUM` give digits back to what follows, so `^%{NUMBER:a}%{INT:b}$` takes `1234` and `5` from `12345`. `GrokBuilder::atomic_number(true)` reads both as atomic groups, as the upstream library does. A number then keeps its longest match, so `^%{NUMBER:a}%{INT:b}$` would match nothing on `12345`. A pattern builds when its steps show that what follows can't start with a character a number holds, as after a space, a word or the end of the line. It builds too when what follows can't start on a shorter end, as `%{SPACE}%{WORD}` can't after a digit, or would match from the longest end as well, as `.*` does at the end of a whole line.

Any other fails with `GrokBuildError::Atomic`. Add it with `backtracking_pattern` instead, and the atomic group runs as written, so that pattern matches nothing on `12345`.

With or without the option, a number never starts just after a digit, `.`, `+` or `-`, as upstream. `%{NUMBER:n}` on `+-1e3` gives `3`, and `%{WORD:w}-%{NUMBER:n}` doesn't match `build-42`.

### Versions

`SEMVER` takes a version as [Semantic Versioning 2.0](https://semver.org) writes one, such as `8.15.0` or `1.2.3-rc.1+build`. It's in the library under the `semver` feature, which reads it with the `semver` crate, and in every Python wheel.

A leading `v` is never part of the value, so write `v?` in front:

```text
^%{WORD:app}/v?%{SEMVER:version} %{GREEDYDATA:rest}$
```

On `agent/v8.15.0 started` that gives `version` as `8.15.0`.

- It takes no part of a longer version or file name. `10.0.0.1`, `1.2`, `3.15.0rc1`, `1.8.0_292`, `1.2.3.RELEASE` and `app-1.2.3.jar` give no match. Two dots end a version as one ends a sentence, so `1.2.3..1.3.0` gives `1.2.3`. After a `-` a file extension is part of the pre-release: `app-1.2.3-SNAPSHOT.jar` gives `1.2.3-SNAPSHOT.jar`.
- A version can follow a `-`, as in `log4j2-1.2.3`, so `10.0.0.1-4.5.6` gives `4.5.6`. It can't follow a `~` or `+` behind a letter or digit, or a `_` behind a digit. So `1.6.8-0ubuntu1~22.10.1` gives no match, and npm's `~1.2.3` gives `1.2.3`.
- A `_` ends a version unless a digit follows it, so `app_1.2.3_amd64.deb` gives `1.2.3`.
- What follows a `-` is a pre-release, as the specification has it. So `5.15.0-91-generic` and `1.2.3-4ubuntu1` match whole.
- Three numbers with dots are a version, and so is the date `24.12.2026`.
- The three numbers have at most 19 digits and no leading zero, and the pre-release and the build at most 8 parts each.
- `field("SEMVER")` finds it, though `field::FIELDS` leaves it out so that the list is the same in every build. It has no [score](adding-a-primitive.md) or false-positive figure.
- It's for patterns built at run time. `grok!` doesn't know the name, so use `Grok::builder`.

To compare versions, use [the CEL functions](cel-fallback.md#versions).

### Lookarounds and the backtrack budget

The IPv4 and number checks are lookarounds, which the linear engine can't run. Each field's `regex` keeps them as written, and `expand` returns the regex with them. The regex tier keeps the linear engine's match where it passes them. Where the match fails one, fancy-regex reads the record from that match's start with the lookarounds as written, so the next branch there still gets its turn.

Each pattern gets at most one fancy-regex search a record. The fancy-regex searches a record runs, on this tier and the backtracking one, share 1,000,000 backtracks, which is fancy-regex's default for one search. The budget is split evenly among the patterns that can run a search, and a search past its share returns `ParseError::Limit`. The budget counts backtracks and not every step, so a search's time also grows with the line. A list doesn't search for a pattern that can start nowhere in the line, so that pattern spends none. Where the regex runs out and the steps can settle the line, their answer stands, so whether a line is an error never depends on the lines before it.

## Dialects

Three dialects read a pattern:

- `Dialect::Rust` reads it as written. It is the default, and what every library definition builds in.
- `Dialect::Oniguruma` reads it as Oniguruma's Ruby syntax does, as joni and Onigmo run it (Elasticsearch, Logstash, Fluent Bit):
  - `^` and `$` match at lines, and a final `$` allows one line terminator, except under [`Span::Whole`](grok.md#whole-lines).
  - `(?m)` lets `.` cross a newline.
  - `\<` and `\>` are the brackets, `\h` is a hex digit and `\R` is one line break.
  - `\d`, `\w` and `\s` are ASCII, unless `ascii_classes(false)` is set.
  - `\b` and the POSIX brackets such as `[[:alpha:]]` are Unicode.
  - `x*+`, `x++` and `x?+` are possessive, and `x{1,2}+` repeats the counted `x`.
- `Dialect::Pcre` reads it as a PCRE engine does:
  - `\<` and `\>` are the brackets.
  - A `[` inside a class is the bracket unless it opens `[:name:]`.
  - A branch-reset group `(?|...)` reads as `(?:...)`.
  - Definitions stay in Rust's syntax, one written inside the pattern included, so `a++` there is a repeat of a repeat.

`Dialect` is the crate-wide `grippo::Dialect`, and `grippo::grok::Dialect` names the same type. grok reads the Rust, Oniguruma and PCRE dialects. `Dialect::Java`, `Dialect::JavaScript` and `Dialect::Python` fail the build with `GrokBuildError::Expand`, holding `GrokError::Dialect`, because grok's native steps don't read their meanings. `strmatch` reads [Java, PCRE2, JavaScript and Python](dialects.md#java-regexes). Its `Dialect::Pcre` is PCRE2 as pcre2test reads it, strict where grok's reading is lenient.

In both the Oniguruma and PCRE dialects a `{` that opens no interval is the brace, and `{,n}` is `{0,n}`. Oniguruma names a group `(?'name'...)` or `(?<NAME:field:type>...)`. A name may hold dots: `(?<user.name>...)` writes the field `user.name`, and `\k<user.name>` reads it back where the pattern backtracks. Oniguruma takes any group with the name, so a backreference to a name two groups before it have fails the build with `GrokBuildError::Expand`, holding `GrokError::Backreference`.

`INT`, `NUMBER`, `PORT` and the other numeric stock patterns read `[0-9]` in every dialect, so a captured number is ASCII digits. Under `:int`, `number_from_hint` reads one as `i64`, then as `u64`, and gives `None` past that, so the caller keeps the text. `UNIXPATH` takes a Unicode letter, mark or digit in every dialect. Under Oniguruma a pattern with `\d`, `\w`, `\s` or a POSIX bracket, written or inside a definition such as `%{WORD}` or `%{NOTSPACE}`, runs its native steps on an ASCII line only. A line with a byte past ASCII takes the regex, which reads the classes as Oniguruma does. `[[:alpha:]]` in the Rust dialect stays ASCII, as Rust's syntax has it.

`GrokBuilder::ascii_classes(false)` reads them as Oniguruma's default syntax does, which VRL's `parse_groks` and the `grok` crate run: `\w` takes U+00E9, which Ruby syntax leaves out. Its `\w` is then the set C Oniguruma has. Rust's lacks U+00B2, U+00B3, U+00B9 and U+00BC to U+00BE, which `\w` takes outside a class only, and has U+200C and U+200D, which neither takes. `\d` and `\s` are Rust's own sets, which match C Oniguruma's.

The later of `dialect` and `ascii_classes` sets the reading, and the setter does nothing under another dialect. The option costs nothing on a line the native steps take. `\b` is Rust's on the 8 code points where `\w` differs, so it differs from both engines there.

Oniguruma's `\R` is `\r\n`, else one of LF, VT, FF, CR, NEL (U+0085), LS (U+2028) or PS (U+2029), so `%{DATA:msg}\R` reads Windows text as it reads LF text. `GREEDYDATA` takes the `\r`, as the upstream library's does. `\R` runs on the regex, not the native steps, and a class like `[\R]` doesn't build. Oniguruma holds the pair whole once matched, and the regex can give back the `\n`, so `\R\n` finds `\r\n` under the regex engine and not under Oniguruma.

A PCRE or Oniguruma possessive repeat of one class, such as `[^"]*+`, builds where it equals the greedy repeat. Elsewhere the build fails with `GrokBuildError::Possessive`, because the greedy repeat would match lines the other engine doesn't. Add such a pattern with `backtracking_pattern` to run it as written. `expand` keeps a possessive repeat as written. Two PCRE readings aren't applied: `$` doesn't match before a final newline, and `\d`, `\w` and `\s` stay Unicode.

With `backtracking`, `GrokBuilder::backtracking_pattern` adds a pattern that runs on fancy-regex when the linear engine rejects it: lookaround, a backreference, an atomic group. Each such pattern opts in by itself, because a backtracking search has no worst-case bound. One that opts in but needs none stays on the linear engine. The parser reports `Tier::Backtracking`, under the [backtrack budget](#lookarounds-and-the-backtrack-budget). A backtracking pattern isn't searched once an earlier-listed pattern has matched at the start of the line.

## Limits on lowering

These bound a pattern and its steps:

- A pattern expands to at most 1 MiB (`GrokError::TooLarge`), and definitions nest 64 deep (`GrokError::TooDeep`). Both are `ErrorClass::Limit` errors, held in `GrokBuildError::Expand`.
- A list builds one combined regex, and a pattern's own regex on the first record that needs it, so memory grows with the list's length.
- A pattern of more than 8,192 references, or groups and definitions nested past 250, stays on the regex.
- A repeated group holds at most 128 passes open on the steps, shared with any group nested in it, and leaves a longer record to the regex. The exception is a greedy group where nothing after it can start where a pass starts and each pass has one end. Its passes then run in turn with no limit, as RFC 5424's structured data does.

A field that is one class repeated (`%{DATA}`, `%{NOTSPACE}`, `%{GREEDYDATA}`) tries its ends in the regex's order, and a choice tries its branches in order. Any other field settles its end per record.

Where a field's characters leave one place the rest of the pattern can start, its scanner settles it, and where they leave none the record misses. Otherwise the steps try the end the scanner gives, which is the one the regex tries first. Where the rest then misses, or in a repeated group whose passes run in turn, the field regex's DFA looks for the ends it can reach. One end alone that lets the rest start is the regex's end too, and with more than one the line goes to the regex. The first record that needs a costly DFA builds it, and others take the regex until it's ready.

`GrokBuilder::shadow(n)` takes a `NonZeroU32` and runs every `n`th line on the regex beside the steps. It counts a disagreement. When the steps take more than twice the regex's time it runs the regex first, and it switches back when they don't. See [the counters](benchmarks.md#metrics).

## Long lists

Unanchored patterns with long date or address fields can need more DFA states than the cache holds, and building them again costs more than reading the line. A list of up to 64 patterns that sees this drops the combined DFA and searches with each pattern's own regex ([the figures](benchmarks.md#lists-against-the-same-patterns-apart)).

## Invalid UTF-8

`lossy_utf8(true)` reads each invalid UTF-8 sequence of a line as one U+FFFD, as VRL's lossy decode does, so `.` and `GREEDYDATA` match it and a capture that holds one holds the U+FFFD. The default leaves a line with an invalid byte as bytes, where no `.` takes the byte. A valid line costs one UTF-8 check and is read as it is. A repaired line copies its fields out, since they lie in the repaired copy.
