# Compose

Build a parser from optimised tuned typed primitives, with no pattern text. It's the route to take for a new format. Regex and grok are the porting shortcut for patterns you already have.

| Module | Features | Source | Reports |
| --- | --- | --- | --- |
| `grippo::compose` | `compose` | `crates/grippo/src/sub/grok/compose.rs` | `Tier::Field`, or `Regex` where the parts can't run as native steps |

```rust
use grippo::compose::{Chars, field, literal, run};
use grippo::parse::{Fields, Hint, Parser};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let line = b"Dec 16 01:02:03 web01 sshd[812]: accepted publickey";
    let parser = field("SYSLOGTIMESTAMP").named("timestamp")
        .then(literal(" "))
        .then(field("IPORHOST").named("host"))
        .then(literal(" "))
        .then(run(Chars::but(":[ ")).named("program"))
        .then(literal("[").then(field("NONNEGINT").named("pid").typed(Hint::Int)).then(literal("]")).optional())
        .then(literal(": "))
        .then(field("GREEDYDATA").named("message"))
        .build("compose:syslog")?;
    let mut out = Fields::new();
    parser.parse(line, &mut out)?;
    Ok(())
}
```

| Part | Matches | Grok it mirrors |
| --- | --- | --- |
| `literal("GET ")` | Those bytes | `"GET "` |
| `field("IPV4")` | A field scanner from `grippo::field::FIELDS` | `%{IPV4}` |
| `run(chars)` | The longest run of `chars`, one or more, that lets the next part match | `[...]+` |
| `until(" ")` | The shortest run of anything but a newline, then the literal | `"%{DATA} "` |
| `until_next()` | The shortest run of anything but a newline that lets the next part match | `%{DATA}` |
| `one_of(["GET", "POST"])` | The first literal that matches, in the order given | `(?:GET\|POST)` |
| `start()`, `end()` | The start or end of the input | `^`, `$` |

`Chars::of("-_")`, `Chars::range('a', 'z')` and `Chars::but("\"")` make the sets a run takes, and `.or(&other)` joins two. `Chars::but` takes newlines unless you list one.

Parts join three ways:

- `a.then(b)` is `a` then `b`.
- `a.or(b)` is `a`, or else `b` where `a` doesn't match. The first that matches wins, as in grok.
- `a.optional()` is `a` where it matches, else nothing.

And four methods change a part:

- `.named("client")` writes what the part matched as a field. `a.b` writes a nested name.
- `.typed(Hint::Int)` hints the value: `Text`, `Int`, `Float` or `Bool`, as grok's `:int`, `:float` and `:boolean` do.
- `.at_least(n)` and `.at_most(n)` set a run's counts. `run(c).at_least(0)` is `[...]*`, and `.at_most(1)` on top is `[...]?`.

`until(lit)` covers most runs that end at a literal. Use `until_next()` where the literal follows a choice: `request.or(until_next().named("raw")).then(literal("\""))`.

A part with no `start()` matches anywhere in the line, and the earliest match wins, as an unanchored grok pattern does. Put `start()` first when the record starts there: a miss then fails at the first part.

## How it runs

`build` writes the parts as the grok pattern they mean and builds it as a `Grok`. So a composed parser gets everything grok has: the native steps over the field scanners, the regex behind them for a line the steps can't settle, `tier()`, `cost()`, `explain()` and the `grippo_parse_tier_total` counters. `build` sets no `GrokBuilder` option, so a composed parser runs with no `shadow` sampling.

Composed and grok forms give the same fields. The tests hold a hand-composed combined access log and syslog line to `%{COMBINEDAPACHELOG}` and `%{SYSLOGLINE}` on fixed lines and on 1,024 edited lines each, invalid UTF-8 included, and each part to the grok it mirrors. The syslog line is also held to the regex over every syslog line of the corpus.

A run gives back what the next part needs, as the regex does. With the stock `PROG` (colon allowed), `host a:b: msg` reads as program `a:b` and message `msg`: the run takes `a:b:`, stops at the space, and steps back to the last `:` the rest can follow.

They cost the same, or less. The cost model prices both from their steps: equal for the access log, and 5 ns less a hit for the syslog line, where the composed form joins `>` and the space after it into one literal. `crates/grippo/benches/compose.rs` runs both on the grok bench's lines (`cargo bench --bench compose --features compose`).

When the parts can't make a parser, `build` returns a `ComposeError`:

| Variant | Cause |
| --- | --- |
| `UnknownField` | `field` named no scanner |
| `Name` | An empty field name, or one holding `:`, `{`, `}`, `=`, `%` or a control character |
| `Shape` | A hint with no name, a hint other than the four, an empty set, a run of at most 0 or with its counts crossed, `until("")`, `one_of` with no literals, a name on an anchor, a part that matches nothing, or `at_least` or `at_most` on a part that isn't a run |
| `Build` | The pattern didn't build as grok, such as a count too large for the regex |

A part that builds but can't run as native steps reports `Tier::Regex`, and `explain()` says why. A long counted run first in an unanchored part is one: put `start()` before it.

## For AI agents

- New format: compose it. Existing grok or regex: build it with `grok` and keep it.
- Build once at startup and share the parser. `build` takes `&self`, so one part builds many.
- Check `tier()` is `Field` after a change, and read `explain()` when it isn't.
- Prefer a field scanner to a run where one fits: `field("NOTSPACE")` over `run(Chars::but(" "))` keeps the scanner's exact definition.
- A stock format (`syslog`, `cef`, access logs) costs less than either. Compose the lines no stock parser reads.
