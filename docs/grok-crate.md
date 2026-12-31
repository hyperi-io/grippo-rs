# Moving from the grok crate

`grippo::grok_crate` has the [`grok`](https://docs.rs/grok) crate's API, its 320 default patterns and its answers. Change the dependency and the import, and the rest of your code stays as it is. A pattern grippo can't show to read the same [fails to compile](#limits).

```sh
cargo add grippo --features grok
cargo remove grok
```

```rust
// use grok::Grok;
use grippo::grok_crate::Grok;

fn main() -> Result<(), grippo::grok_crate::Error> {
    let grok = Grok::with_default_patterns();
    let pattern = grok.compile("%{IPV4:client} %{WORD:verb}", true)?;
    let matches = pattern.match_against("10.0.0.7 GET").unwrap();
    assert_eq!(matches.get("client"), Some("10.0.0.7"));
    assert_eq!(matches.get("verb"), Some("GET"));
    Ok(())
}
```

Code that writes `grok::` in full takes `use grippo::grok_crate as grok;`.

## What you gain

These are instructions a line on real logs, with `with_alias_only` on. `crates/grippo/benches/grok_drop_in.rs` holds the lines and runs both.

| Pattern | In front of the line | `grok` | `grippo::grok_crate` |
| --- | --- | ---: | ---: |
| `%{SYSLOGLINE}` | nothing | 11,354 | 10,510 |
| `%{SYSLOGLINE}` | a stray `"` | 11,888 | 12,106 |
| `%{SYSLOGLINE}` | a priority such as `<34>` | 15,114 | 18,841 |
| `%{SYSLOGLINE}` | a syslog header | 12,086 | 10,136 |
| `%{SYSLOGLINE}` | a container's timestamp | 12,613 | 11,538 |
| `%{COMBINEDAPACHELOG}` | nothing | 20,341 | 12,099 |
| `%{COMBINEDAPACHELOG}` | a stray `"` | 21,888 | 13,536 |
| `%{COMBINEDAPACHELOG}` | a priority such as `<34>` | 29,501 | 16,314 |
| `%{COMBINEDAPACHELOG}` | a syslog header | 114,112 | 62,604 |
| `%{COMBINEDAPACHELOG}` | a container's timestamp | 156,703 | 63,550 |
| `%{CISCOFW106023}` | nothing | 16,053 | 10,198 |
| `%{CISCOFW106023}` | a stray `"` | 16,100 | 10,234 |
| `%{CISCOFW106023}` | a priority such as `<34>` | 16,148 | 10,387 |
| `%{CISCOFW106023}` | a syslog header | 20,961 | 18,552 |
| `%{CISCOFW106023}` | a container's timestamp | 18,856 | 15,372 |
| `%{COMBINEDAPACHELOG}`, no match | nothing | 387,529 | 1,006 |
| `^%{SYSLOGLINE}$` | nothing | 11,371 | 10,581 |
| `^%{COMBINEDAPACHELOG}$` | nothing | 20,360 | 12,226 |

Two rows are slower: `%{SYSLOGLINE}` behind a stray quote, by 2%, and behind a priority, by 25%. grippo's own [grok](grok.md) takes 3,709 on the first row and 6,979 on the sixth, as its patterns are written for its scanners.

A short pattern can be slower than on the `grok` crate. These are instructions a line on a web server's access log, with grippo's own grok beside the two:

| Pattern | `grok` | `grippo::grok_crate` | `grippo::grok` |
| --- | ---: | ---: | ---: |
| `%{COMMONAPACHELOG}` | 12,388 | 11,019 | 6,258 |
| `%{WORD:w}` | 2,092 | 1,182 | 868 |
| `%{IPORHOST:h}` | 4,195 | 2,302 | 1,262 |
| `%{NUMBER:n}` | 2,668 | 1,829 | 1,933 |
| `%{HTTPDATE:when}` | 3,896 | 10,282 | 2,754 |
| `" %{INT:status} %{INT:bytes}` | 2,973 | 5,914 | 2,243 |
| `%{QS:q}` | 6,223 | 27,079 | 2,520 |
| `%{MONTH:m}` | 9,907 | 27,801 | 1,778 |
| `%{TIMESTAMP_ISO8601:t}`, no match | 16,330 | 24,227 | 1,448 |
| `%{UUID:u}`, no match | 4,426 | 19,228 | 1,308 |

The last six are slower with the import changed, by 1.5 to 4.4 times. Their matches start partway along the line, or nowhere, and `grippo::grok_crate` tries the pattern at each character that can start one. Move such a pattern to [`grippo::grok`](grok.md), which is faster than the `grok` crate on every row.

Your build also stops compiling Oniguruma, a C library.

## What costs more

- Of the 320 default patterns, 12 run on a backtracking engine, for a lookaround grippo has no check for: `BASE16NUM`, `BASE16FLOAT`, `SFW2`, `SHOREWALL`, `SYSLOGPAMSESSION`, the two `MONGO_` query patterns and the five `IPTABLES` ones. Their speed isn't measured against the grok crate.
- `CISCO_TAGGED_SYSLOG`, `EMAILADDRESS`, `EMAILLOCALPART`, `MONGO_WORDDASH` and `RUUID` run on the regex crate.
- A lookahead that reads on to the end of the line, such as `(?!.*x)`, is run at every place a match can start. Its time grows with the square of the line's length, as it does in the grok crate.

`Pattern::tier()`, which the grok crate doesn't have, names the engine a pattern starts on. A line grippo's native steps can't settle still goes to the regex under `Tier::Field`, so time your own lines.

## Limits

A pattern gives the grok crate's answer, or `compile` returns an error that names what grippo can't show to be the same. No default pattern is refused. These are, though the grok crate takes them:

- Groups and options: any option but `i` and `m`, such as `(?x)`, the empty `(?-)`, a comment `(?#..)`, a condition `(?(<name>)..)`, an absent group `(?~..)` and a verb such as `(*FAIL)`.
- An option partway along a branch with a `|` after it, as in `^(?i)error|warning`. Oniguruma puts both words behind the `^`. Write `^(?i:error|warning)`.
- Escapes: `\X`, `\K`, `\N`, `\O`, `\G`, `\Q..\E`, `\g<name>`, `\uHHHH`, `\y`, `\Y`, control and octal ones, `\x4` with one digit, `\x80` and up, and any `\p` but a general category in braces by its short name, such as `\p{Lu}`. The `C` categories are refused too.
- Backreferences: by number, with a level, under `(?i)`, and to a name that two groups have.
- Names: a group name with a character past ASCII or a `%{`.
- Classes: a `%{NAME}` in one or behind a `\`, a `-` beside a set, `[:` that opens no POSIX bracket, and `[^..]` inside `[^..]`.
- Under `(?i)`: a character past ASCII, `[^..]` or `&&` inside a class, a class such as `[\w-]` with no `*` or `+` after it, `[:^ascii:]`, `[:^lower:]` or `[:^upper:]` in any class, a class but `[^..]` with `[:alpha:]`, `[:alnum:]`, `[:lower:]`, `[:upper:]`, `[:^xdigit:]` or `\H`, any `\p` or `\x`, a run such as `sss` or `ffi{1}`, and a pair such as `ss` in a lookbehind or parted by a `(?:`, a group's end or a count of one, as in `s(?:s)`.
- Repeats: more than one of anything that can match no text, such as `(?<x>a*)+` or `%{DATA:x}{2}`, an optional check such as `(?:\b)?`, and a count of 0, past 100,000 or from more to fewer.
- A leading `.*` behind a check, as in `\b.*x`, or in a `(?>..)`.
- Lookbehinds: one of no fixed length such as `(?<=a+)`, and one that holds a capture, another lookaround or `\z`.
- Size: groups or definitions nested more than about 60 deep, over 1 MiB of text once expanded, and a large count of a class with thousands of characters, such as `\w{1,1000}`.

Some differences only a line can show, so they aren't refused:

- `\b` and `\B` differ beside eight characters: `\u{b2}`, `\u{b3}`, `\u{b9}`, `\u{bc}` to `\u{be}`, `\u{200c}` and `\u{200d}`. `WORD`, `HOSTNAME`, `POSINT`, `NONNEGINT`, `BASE16FLOAT`, `MONTH` and `MONGO_WORDDASH` have a `\b`, and so does a pattern that uses one.
- `IPV6` takes only the digits 0 to 9 in an address that ends in an IPv4 one.
- A line that takes over 10,000,000 backtracks is no match, and so is one where `Tier::Backtracking` has 1,000,000 of them open, as `(?<x>a+)(?!b)` has on a million `a`s. Oniguruma allows 10,000,000 from each place a match can start and any number open.

In the API:

- grippo needs Rust 1.100, where the grok crate builds from 1.77.
- The answers are the ones the grok crate gives on Oniguruma, its default. Its `pcre2`, `fancy-regex` and `regex` features have no match here.
- A function in another crate that takes a `grok::Grok` or a `grok::Pattern` still needs one.
- The `parser` module, which the grok crate marks unstable, isn't there.
- The `Debug` text of a `Pattern` and the engine's part of a `RegexCompilationFailed` message are grippo's.
- An error's text is otherwise the grok crate's, so it holds a long name whole.

`crates/grippo/tests/grok_crate_drop_in.rs` runs every default pattern on both crates over about 20 lines of each real log, less those over 2,048 bytes or with one of the eight characters above. It also makes up patterns from Oniguruma's grammar, 20,000 on every run and 1,600,000 in the full tier, and fails on one that isn't the same or refused. `grok_crate_ported.rs` beside it holds the grok crate's own tests.

See [grok](grok.md) for grippo's own API, which gives typed values, takes bytes and reads a list of patterns at once.
