# Strmatch

You write a regex, and strmatch runs it on the cheapest engine that gives the same answer. A test for one byte, one literal or a fixed list of literals finds its match without the regex engine. On those tiers a regex runs on a hit only when you ask for its groups. It is the Strmatch box in [grippo architecture](architecture.md).

| Module | Features | Source | Bench |
| --- | --- | --- | --- |
| `grippo::strmatch` | `strmatch` (default), `glob` for globs | `crates/grippo/src/sub/strmatch/strmatch/`, `crates/grippo/src/sub/signature/signature/` | `crates/grippo/benches/strmatch.rs` |

```rust
use grippo::strmatch::{Tier, OnBelowMin, StrMatcher};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Byte tier -- anchored single byte, dispatches to hay.first() == Some(b)
    let m = StrMatcher::new(r"^/")?;
    assert_eq!(m.tier(), Tier::Byte);
    assert!(m.is_match(b"/api/v1/orders"));

    // LiteralSet tier -- alternation, dispatches to AhoCorasick
    let m = StrMatcher::new(r"AKIA|ghp_|sk_live_")?;
    assert_eq!(m.tier(), Tier::LiteralSet);
    assert!(m.is_match(b"github token: ghp_abcdef"));

    // Regex tier -- would fall through to the regex engine, so refuse the build
    let err = StrMatcher::builder()
        .min_tier(Tier::LiteralSet)
        .on_below_min(OnBelowMin::Reject)
        .build(r"\w+@\w+")
        .unwrap_err();
    assert!(err.to_string().contains("tier"));
    Ok(())
}
```

## Tiers

strmatch uses four of the crate's seven [`Tier`](../crates/grippo/src/sub/core/tier.rs) variants, a fifth, `Backtracking`, with the `backtracking` feature, and `Fixed` for the glob `*`. `Tier::class()` groups all seven by worst case, and `rank()` orders them for a `min_tier` gate. Cheapest first they are `Fixed`, `Byte`, `Literal`, `LiteralSet`, `Field`, `Regex` and `Backtracking`.

| Tier | Engine | Budget (ns) | What lands here |
| --- | --- | --- | --- |
| `Byte` | `memchr`, `memchr2`, `memchr3`, a one-byte `starts_with`, `ends_with` or `==`, a class test on each leading byte, and one backward scan for a chain of ASCII class runs that ends the haystack | 30 | `x`, `[xy]`, `[xyz]`, `^/`, one byte before `$`, `^[0-7]`, `^[A-Z]{2}-`, `[^ ]+$`, `\w+=\S+$` |
| `Literal` | `memmem::Finder`, a multi-byte `starts_with`, `ends_with` or `==` | 200 | `AKIA`, `^https:`, `error$`, `^GET /` |
| `LiteralSet` | Two or more literals in one linear scan. Up to 64 exact literals of 2 bytes or more, or up to 8 folded literals of 3 bytes or more, search on Teddy, as the regex crate does. Iterating a set whose Teddy holds more than 16 patterns, a folded literal counting once for each case of its first 3 or 4 bytes, over dense matches switches to a walk of aho-corasick's DFA and back ([benchmarks.md](benchmarks.md#a-dense-literal-set)). One folded literal with a rare byte searches for that byte's two cases. Larger sets start on aho-corasick's noncontiguous NFA, its quickest build, and switch to the automaton aho-corasick would pick once the bytes searched repay its build ([performance.md](performance.md#building-on-demand)). A set anchored at the end runs on the `Regex` engine, which beat a reverse scan there | 500 | `AKIA\|ghp_\|sk_live_`, anchored alternation, literal sets the extractor finds |
| `Regex` | `regex_automata::meta::Regex`, with its prefilters. It starts on its lazy DFA and rebuilds with meta's dense DFA once the bytes searched repay the build ([performance.md](performance.md#building-on-demand)) | none | word boundaries, multi-line anchors, variable-length quantifiers, large classes |
| `Backtracking` | fancy-regex, opt-in | none | lookaround and backreferences, which the other engines reject |

The budgets are indicative ns a call on a haystack of about 200 bytes, from `crates/grippo/benches/strmatch.rs`. [benchmarks.md](benchmarks.md) has the bench figures, and `StrMatcher::cost()` returns the table row for a matcher's engine.

A pattern with lookaround or a backreference, such as `(?<!\d)\d{4}(?!\d)`, fails by default with `BuildError::Syntax` and a hint that names the feature. With the `backtracking` feature and `backtracking(true)` on the builder, it runs on fancy-regex at `Tier::Backtracking`, below `Regex` for a `min_tier` gate. Only a pattern regex-syntax rejects goes there. It logs and counts like a regex fall-through.

A search that passes fancy-regex's backtracking limit counts as no match: `is_match` is false, a replace borrows the input and a split gives it back as one piece. The `try_` calls, `try_is_match`, `try_find`, `try_find_iter`, `try_captures`, `try_replacen`, `try_splitn`, `try_is_match_str`, `try_find_str`, `try_find_iter_str` and `try_replacen_str`, return `Err(BacktrackLimitError)` there instead, so a filter can tell a miss from a search that didn't finish. fancy-regex reads bytes as UTF-8, so its `.` and classes skip invalid bytes.

The limit counts backtracks, not steps, and each backtrack into a backreference compares it again. `^(a+)+\1$` on a line of `a`s ending in `b` takes 1.9M instructions at 4,096 bytes and 31M at 32,768, about the square of the length, well inside the limit.

### Classification

`classify` parses the pattern with regex-syntax and walks the parsed tree, so no regex ever reads another regex. Three questions settle the tier.

```mermaid
---
config:
  theme: base
  look: neo
  fontFamily: Inter, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif
  flowchart:
    curve: linear
    nodeSpacing: 40
    rankSpacing: 64
    padding: 18
    wrappingWidth: 280
    htmlLabels: true
  elk:
    preset: modelOrder
  themeVariables:
    fontSize: 15px
    lineColor: "#64748B"
    primaryTextColor: "#0F172A"
    nodeBorder: "#334155"
    clusterBorder: "#0072B2"
    edgeLabelBackground: "#FFFFFF"
  themeCSS: >-
    p{margin:0}
    .node[data-look] rect,.node[data-look] path,.node[data-look] polygon,.node[data-look] .outer-path{filter:drop-shadow(0 1px 2px rgba(15,23,42,.10)) drop-shadow(0 6px 14px rgba(15,23,42,.10))}
    .node rect{rx:10px;ry:10px}
    .cluster rect{rx:16px;ry:16px}
    .node .label div{min-width:150px}
    .node.decision .label div{min-width:0}
    .cluster[data-look] rect{filter:none}
    .nodeLabel{line-height:1.35}
    .nodeLabel b{font-weight:600;font-size:15px;letter-spacing:-0.01em}
    .nodeLabel span{font-size:12.5px;font-weight:400;color:#334155}
    .cluster-label span.nodeLabel{display:inline-block;background:#FFFFFF;color:#0B2A3F;border:1.5px solid #0072B2;border-radius:999px;padding:2px 12px;font-size:11.5px;font-weight:700;letter-spacing:.09em;text-transform:uppercase}
    .flowchart-link{stroke-width:1.75px}
    .labelBkg{background:transparent!important}
    span.edgeLabel{display:inline-block;background:#FFFFFF!important;color:#1E293B;border:1px solid #94A3B8;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:500}
    span.edgeLabel p{background:transparent!important}
    .label-icon{width:20px;height:20px;vertical-align:-4px;margin-right:6px}
    .icon-shape path[stroke-width="0"][fill="none"]{fill:#FFFFFF;stroke:#FFFFFF;stroke-width:12px;stroke-linejoin:round}
    .icon-shape p{background:transparent!important;color:#0F172A}
    .ingest .label-icon{color:#0E8A7D}
    .xform .label-icon{color:#7B4FB0}
    .load .label-icon{color:#0072B2}
    .bus .label-icon{color:#A8517F}
    .store .label-icon{color:#00785A}
    .ui .label-icon{color:#D9480F}
    .ext .label-icon{color:#64748B}
---
flowchart LR
  accTitle: L4 Detail -- Strmatch classification
  accDescr: A pattern with a feature that blocks reduction runs on the regex engine. One that is a single byte, a small byte set or one literal runs as a byte or literal operation. One that is a set of exact literals runs on one literal-set automaton. Anything else runs on the regex engine.
  blocked{"<b>Blocking feature?</b>"}
  single{"<b>One byte or literal?</b>"}
  exact{"<b>Exact literal set?</b>"}
  early(["<b>Regex</b>"])
  fast(["<b>Byte or Literal</b>"])
  set(["<b>LiteralSet</b>"])
  late(["<b>Regex</b>"])
  blocked -->|"no"| single
  blocked -.->|"yes"| early
  single -->|"no"| exact
  single -->|"yes"| fast
  exact -->|"yes"| set
  exact -.->|"no"| late
  class blocked,single,exact decision
  class early,fast,set,late part
  classDef ingest fill:#FFFFFF,stroke:#0E8A7D,stroke-width:3px,color:#0F172A
  classDef xform fill:#FFFFFF,stroke:#7B4FB0,stroke-width:3px,color:#0F172A
  classDef load fill:#FFFFFF,stroke:#0072B2,stroke-width:3px,color:#0F172A
  classDef bus fill:#FFFFFF,stroke:#A8517F,stroke-width:3px,color:#0F172A
  classDef store fill:#FFFFFF,stroke:#00785A,stroke-width:3px,color:#0F172A
  classDef ui fill:#FFFFFF,stroke:#D9480F,stroke-width:3px,color:#0F172A
  classDef ext fill:#F4F6F8,stroke:#94A3B8,stroke-width:1.5px,stroke-dasharray:5 4,color:#0F172A
  classDef decision fill:#FFFFFF,stroke:#9A6700,stroke-width:3px,color:#0F172A
  classDef error fill:#FFFFFF,stroke:#C2410C,stroke-width:3px,color:#0F172A
  classDef control fill:#FFFFFF,stroke:#334155,stroke-width:3px,color:#0F172A
  classDef part fill:#FFFFFF,stroke:#94A3B8,stroke-width:1.5px,color:#0F172A
```

*Figure 1. L4 Detail -- Strmatch classification.* Up: [L3 Components -- grippo](architecture.md).

| Question | Yes means | `reason()` |
| --- | --- | --- |
| Blocking feature? | A word boundary, a multi-line anchor, a quantifier of variable length, or a class too large to list as bytes | `word-boundary`, `multiline-anchor`, `unbounded-quantifier`, `unicode-class` |
| One byte or one literal? | A byte, a set of up to three bytes, or one literal, anchored or not | `byte:...` on the byte tier, `literal:...` on the literal tier |
| Exact literal set? | An alternation of exact literals, or a pattern regex-syntax's literal extractor reduces to one, such as `^/api/(orders\|users\|carts)$` | `literal-only:...` |

A pattern that answers no to all three runs on the regex engine with the reason `complex-shape`. Each matcher has a `reason()`, and on the regex tier a `hint()` that says what to change.

### Quality gates and fall-through

`StrMatcherBuilder::min_tier` sets the slowest tier a pattern may land on, for a hot-path config where the regex engine isn't acceptable. `on_below_min` says what happens to a pattern below it:

- `OnBelowMin::Allow`, the default, builds.
- `Warn` builds and always logs.
- `Reject` fails with `BuildError::TierTooLow { pattern, wanted, got, reason, hint }`, so a bad pattern stops at config load.

The gate runs once, when the matcher builds, and never per call.

```mermaid
---
config:
  theme: base
  look: neo
  fontFamily: Inter, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif
  flowchart:
    curve: linear
    nodeSpacing: 40
    rankSpacing: 64
    padding: 18
    wrappingWidth: 280
    htmlLabels: true
  elk:
    preset: modelOrder
  themeVariables:
    fontSize: 15px
    lineColor: "#64748B"
    primaryTextColor: "#0F172A"
    nodeBorder: "#334155"
    clusterBorder: "#0072B2"
    edgeLabelBackground: "#FFFFFF"
  themeCSS: >-
    p{margin:0}
    .node[data-look] rect,.node[data-look] path,.node[data-look] polygon,.node[data-look] .outer-path{filter:drop-shadow(0 1px 2px rgba(15,23,42,.10)) drop-shadow(0 6px 14px rgba(15,23,42,.10))}
    .node rect{rx:10px;ry:10px}
    .cluster rect{rx:16px;ry:16px}
    .node .label div{min-width:150px}
    .node.decision .label div{min-width:0}
    .cluster[data-look] rect{filter:none}
    .nodeLabel{line-height:1.35}
    .nodeLabel b{font-weight:600;font-size:15px;letter-spacing:-0.01em}
    .nodeLabel span{font-size:12.5px;font-weight:400;color:#334155}
    .cluster-label span.nodeLabel{display:inline-block;background:#FFFFFF;color:#0B2A3F;border:1.5px solid #0072B2;border-radius:999px;padding:2px 12px;font-size:11.5px;font-weight:700;letter-spacing:.09em;text-transform:uppercase}
    .flowchart-link{stroke-width:1.75px}
    .labelBkg{background:transparent!important}
    span.edgeLabel{display:inline-block;background:#FFFFFF!important;color:#1E293B;border:1px solid #94A3B8;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:500}
    span.edgeLabel p{background:transparent!important}
    .label-icon{width:20px;height:20px;vertical-align:-4px;margin-right:6px}
    .icon-shape path[stroke-width="0"][fill="none"]{fill:#FFFFFF;stroke:#FFFFFF;stroke-width:12px;stroke-linejoin:round}
    .icon-shape p{background:transparent!important;color:#0F172A}
    .ingest .label-icon{color:#0E8A7D}
    .xform .label-icon{color:#7B4FB0}
    .load .label-icon{color:#0072B2}
    .bus .label-icon{color:#A8517F}
    .store .label-icon{color:#00785A}
    .ui .label-icon{color:#D9480F}
    .ext .label-icon{color:#64748B}
---
flowchart LR
  accTitle: L4 Detail -- Strmatch tier gate
  accDescr: A matcher's tier is checked against the builder's min_tier. At or above it, the matcher builds. Below it, on_below_min decides. Allow builds, Warn builds and logs, and Reject fails the build with TierTooLow.
  tier(["<b>Tier classified</b>"])
  below{"<b>Below min_tier?</b>"}
  built(["<b>Built</b>"])
  policy{"<b>on_below_min?</b>"}
  allow(["<b>Built</b>"])
  warn(["<b>Built and logged</b>"])
  reject(["<b>TierTooLow</b>"])
  tier --> below
  below -->|"no"| built
  below -->|"yes"| policy
  policy -->|"Allow"| allow
  policy -->|"Warn"| warn
  policy -->|"Reject"| reject
  class below,policy decision
  class reject error
  class tier,built,allow,warn part
  classDef ingest fill:#FFFFFF,stroke:#0E8A7D,stroke-width:3px,color:#0F172A
  classDef xform fill:#FFFFFF,stroke:#7B4FB0,stroke-width:3px,color:#0F172A
  classDef load fill:#FFFFFF,stroke:#0072B2,stroke-width:3px,color:#0F172A
  classDef bus fill:#FFFFFF,stroke:#A8517F,stroke-width:3px,color:#0F172A
  classDef store fill:#FFFFFF,stroke:#00785A,stroke-width:3px,color:#0F172A
  classDef ui fill:#FFFFFF,stroke:#D9480F,stroke-width:3px,color:#0F172A
  classDef ext fill:#F4F6F8,stroke:#94A3B8,stroke-width:1.5px,stroke-dasharray:5 4,color:#0F172A
  classDef decision fill:#FFFFFF,stroke:#9A6700,stroke-width:3px,color:#0F172A
  classDef error fill:#FFFFFF,stroke:#C2410C,stroke-width:3px,color:#0F172A
  classDef control fill:#FFFFFF,stroke:#334155,stroke-width:3px,color:#0F172A
  classDef part fill:#FFFFFF,stroke:#94A3B8,stroke-width:1.5px,color:#0F172A
```

*Figure 2. L4 Detail -- Strmatch tier gate. `Warn` logs only with the `tracing` feature.* Up: [L3 Components -- grippo](architecture.md).

A pattern that falls through to `Regex` logs one WARN per distinct pattern per process, for the first 10 patterns. After that it logs at DEBUG, with one INFO summary. The log lines need the `tracing` feature and use target `grippo::strmatch`. With the `metrics` feature, `grippo_strmatch_regex_fallback_total` counts every fall-through whatever the log level.

## Sets and case folding

`StrMatcherSet` compiles many patterns at once, and each keeps its tier. Unanchored `Byte`, `Literal` and `LiteralSet` patterns fold into one shared leftmost-longest automaton, so one scan covers them all. Anchored and `Regex` patterns stay separate.

```rust
use grippo::strmatch::{StrMatcherSet, Tier};

let set = StrMatcherSet::new([
    r"^/api/",  // Literal (multi-byte starts_with)
    r"^/v2/",   // Literal (multi-byte starts_with)
    r"foo|bar", // LiteralSet (AC alternation)
    r"\bfoo\b", // Regex (word boundary)
])
.unwrap();
let counts = set.tier_counts();
assert_eq!(counts[Tier::Literal], 2);
assert_eq!(counts[Tier::LiteralSet], 1);
assert_eq!(counts[Tier::Regex], 1);
assert_eq!(counts.total(), 4);
```

`find` returns the leftmost match across the set, with ties going to input order. `find_iter` collects every non-overlapping match.

`ascii_case_insensitive(true)` passes the flag to the automaton. `memchr` and `memmem` can't fold case, so a single literal goes to a one-element automaton. An inline `(?i-u)` on a literal takes the same automaton, and so does `(?i)` unless a letter folds past ASCII (`s` to U+017F, `k` to the Kelvin sign), which keeps the pattern on the regex tier. The regex tier and the capture engine run on a copy of the pattern with each ASCII letter folded, so every tier folds ASCII and nothing else: the Kelvin sign is never `k`. The fold is applied before a class is negated, as `(?i)` applies it, so `[^a]` matches neither `a` nor `A`. The backtracking tier folds Unicode.

## Captures, replace and split

The cheapest engine still decides whether there's a match. On a literal tier, a pattern with groups also builds a regex engine, and that runs only on a hit, anchored at the start the literal engine found.

```rust
use grippo::strmatch::{ReplaceSyntax, StrMatcher};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let m = StrMatcher::new(r"(\d+)-(\d+)")?;
    let caps = m.captures(b"10-20").unwrap();
    assert_eq!(caps.get(2).map(|g| (g.start, g.end)), Some((3, 5)));

    let swap = m.replacement("$2-$1", ReplaceSyntax::Rust);
    assert_eq!(m.replace_all(b"10-20", &swap).as_ref(), b"20-10");

    let gaps = StrMatcher::new(r"\s+")?;
    let pieces: Vec<&[u8]> = gaps.splitn(b"a  b c", 2).collect();
    assert_eq!(pieces, [&b"a"[..], b"b c"]);
    Ok(())
}
```

- `captures_into` writes into room from `create_captures`, so a search allocates nothing. `captures` and `captures_iter` allocate for you. Groups resolve by index or name, `group_names` and `group_index` list them.
- `Captures::expand(hay, &replacement, &mut dst)` appends a replacement with the groups of one match filled in, for a table that builds output fields from groups rather than rewriting the haystack. Read the replacement once with the matcher's `replacement`, then expand it per match. A group that took no part, or that `hay` doesn't reach, writes nothing.
- `replacement(text, syntax)` reads a replacement once against the matcher's groups. `replace`, `replacen(hay, limit, ..)` and `replace_all` borrow the haystack when nothing matches, and a replacement with no group past `$0` never runs the capture engine. A `limit` of 0 replaces every match, as in the regex crate. A count of 0 meaning "replace none" is the caller's to skip. `replace_str`, `replacen_str` and `replace_all_str` take a `&str` and give a `Cow<str>`: each piece is cut from the text at a character boundary and the replacement's text is checked once when it's read, so the result needs no `from_utf8`. On `connection 12345` that's 111 ns against 135 for `replace_all` then `from_utf8`. An empty match inside a character is skipped, as the regex crate's `str` replace does.
- `split` and `splitn(hay, limit)` follow the regex crate: `limit` 0 gives no pieces, and the last piece holds the rest unsplit. `java_empty_matches` changes which matches they split at, not this.
- The ops that take bytes read the haystack as bytes, as the regex crate's `bytes` API does: `a*` over a two-byte character gives an empty match between its two bytes. For a `&str`, `is_match_str`, `find_str`, `find_iter_str`, `captures_str`, `captures_into_str`, `captures_iter_str`, `split_str` and `splitn_str` skip every match that doesn't start and end on a character boundary, as the regex crate's `str` API does for an empty one, and `split_str` and `splitn_str` give `&str` pieces. A longer match that splits a character, which only a pattern written as bytes such as `(?-u:\xC3)` can give, is skipped too. A group's span can split a character only in such a pattern.

The tests in `crates/grippo/src/sub/strmatch/strmatch/tests.rs` hold every result to the regex crate's on generated patterns and haystacks, empty matches included, and to fancy-regex's on the backtracking tier.

## Java regexes

Patterns and replacements written for Java's regex need readings the regex crate doesn't give. `StrMatcherBuilder::dialect(Dialect::Java)` turns on `ascii_classes`, `java_line_end`, `java_dot` and `java_empty_matches` together and reads Java's own syntax. Replacements are read with `ReplaceSyntax::Java`.

```rust
use grippo::Dialect;
use grippo::strmatch::StrMatcher;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let m = StrMatcher::builder().dialect(Dialect::Java).build(r"\p{Alpha}+\h*\Z")?;
    assert_eq!(m.dialect(), Dialect::Java);
    Ok(())
}
```

The dialect reads a pattern through an allowlist of Java's grammar, rewriting it to the regex crate's syntax once at build time. Anything outside the list fails with `BuildError::Dialect`, its hint naming the construct, so a Java pattern is read as Java reads it or refused, never read another way.

| Java | Read as |
| --- | --- |
| `\Q...\E`, or to the end | each character as itself, in a class or out, and a quantifier after `\E` repeats the last one |
| `\h` `\H` `\v` `\V` | Java's horizontal and vertical whitespace sets, as a class that `&&` takes whole |
| `\R` | `\r\n`, else one character of `\v`, tried in that order |
| `\Z`, `$` | before a final line terminator, or at the end. `\z` is the end |
| `\b` `\B` | ASCII word boundaries, as Java 19 and later read them |
| `\d` `\w` `\s` and their negations | ASCII sets |
| `\t \n \r \f \a \e`, `\xhh`, `\x{h...h}`, `\uhhhh` and a surrogate pair of them, `\0n` to `\0377`, `\cX`, `\` before punctuation | the one character each names |
| `\p{Alpha}` and the other bare POSIX names | ASCII, as Java reads them |
| `\p{Lu}`, `\pL`, `\p{IsLu}`, `\p{gc=Lu}`, `\p{IsLatin}`, `\p{sc=Latin}` | Unicode general categories, and 35 scripts by name |
| `\p{javaLowerCase}` `\p{javaUpperCase}` | Unicode `Lowercase` and `Uppercase` |
| classes, ranges, nested union `[a[b]]`, intersection `[a-z&&[^aeiou]]` | as Java reads them |
| `(?<name>...)` | a group named by an ASCII letter then letters and digits |
| `(?s)`, `(?-s)`, `(?s:...)` | the dot matching every character |
| a leading `(?i)` on its own | ASCII case folding for that pattern alone, in a set too |
| possessive `*+ ++ ?+ {n,m}+`, atomic `(?>...)`, lookaround, `\1`, `\k<name>` | the backtracking tier with `backtracking(true)` |

It refuses, by name:

- the flags `(?U)`, `(?d)`, `(?m)`, `(?x)`, `(?c)` and `(?u)`, `(?iu)`, and an `i` anywhere but a leading `(?i)`.
- a property under `(?i)`, an `\p{Is...}` POSIX name, binary properties, blocks `\p{In...}`, other `java` names and `\p{Cs}`.
- `\G`, `\X`, `\N{...}`, `\b{g}`, `\u{...}`, a lone surrogate, and an escape letter Java has no meaning for.
- the regex crate's `--` and `~~` in a class, a `-` after a range or a class, `\v` or `\h` as a range end, a class nested in a negated class, `&&` with nothing on one side or in a negated class, and `\R`, `\Z`, `\b` or a backreference in a class.
- a quantifier with nothing to repeat, one after another, and a `{` that isn't an interval.
It also refuses:

- groups and classes nested more than 128 deep.
- a repeated `\R`, alone or in a group, as Java repeats it without giving back the `\n` of a `\r\n`.
- `(?P<...>`, a group name used twice, and one that isn't a Java name.
- a construct needing the backtracking tier without `backtracking(true)`, and with a `(?i)`, as that tier folds case by Unicode.

`StrMatcher::dialect` says which dialect read a pattern. A setter called after `dialect()` changes that setting alone, and the matcher then reads it the Rust way. Empty matches fall between characters alone, as in Java, never inside a UTF-8 sequence.

| Option | Reads |
| --- | --- |
| `ReplaceSyntax::Rust` | `$N`, `$name`, `${N}`, `${name}` and `$$`. A name runs as far as letters, digits and `_` go, so `$1_x` is the group named `1_x` |
| `ReplaceSyntax::Java` | `$N` takes another digit only while the number still names a group, so `$1_x` is group 1 then `_x`, and `$10` over three groups is group 1 then `0`. `${name}` is a named group, and `\` writes the next character as text. A missing group writes nothing, and anything else Java throws on is kept as written. `try_replacement` fails on each of those instead, with a `ReplaceError`: a `$` at the end or before neither a digit nor `{`, `$N` past the last group, `${1}`, `${name}` with no such group, and a `\` at the end |
| `ReplaceSyntax::JavaScript`, `Python`, `Sed` | see [Replacement syntaxes](#replacement-syntaxes) |
| `ReplaceSyntax::Literal` | the text as given |
| `StrMatcherBuilder::ascii_classes(true)` | `\d`, `\w` and `\s`, and their negations, as `[0-9]`, `[0-9A-Za-z_]` and `[\t\n\x0B\x0C\r ]`, inside a class or out. `\b` stays Unicode. A pattern that turns on verbose mode fails with `BuildError::Dialect` |
| `StrMatcherBuilder::java_line_end(true)` | `$` as the end, or just before a line terminator that ends the haystack (`\n`, `\r\n`, `\r`, U+0085, U+2028, U+2029), never between `\r` and `\n`. `\d+$` finds `12` in `12\n`. `\z` stays the end |
| `StrMatcherBuilder::java_dot(true)` | `.` as any character but a line terminator, so `a.b` misses `a\rb` and `.*$` stops at `ab` in `ab\r`. Under the s flag, `(?s)` or `(?s:...)`, `.` matches anything as before. A byte-level `.` under `(?-u)` leaves out `\n` and `\r` |
| `StrMatcherBuilder::crlf(true)` | not Java's: `\r\n`, `\n` and a lone `\r` end a line, as `(?R)` reads them. `.` leaves out `\r` and `\n`, and `(?m)^` and `(?m)$` hold at each end, never inside a `\r\n`, so a CRLF file reads as its LF twin. `$` without `(?m)` stays the end |
| `StrMatcherBuilder::java_empty_matches(true)` | iteration as `Matcher.find` runs it: a match may be empty where the last one ended, and the search after an empty match resumes one character on. Replacing `.*` with `X` gives `XX\nX` for `ab\n`, `\s*` gives `XaXX1X` for `a 1`. A pattern that can't match empty iterates as before |

An ASCII class is small enough for the literal tiers, so `\d` alone runs on the literal-set automaton.

`java_line_end` leaves a pattern with no `$` as it was. One with a `$` keeps its tier and runs unchanged on a haystack that ends in no terminator. On one that does, a literal such as `\.log$` is tested at both places `$` holds, and any other pattern runs a regex with `$` rewritten to an optional terminator then the end. The terminator sits in a hidden group, so the match and its groups end where Java's `$` stood, at the cost of a capture search.

The rewrite holds while nothing after a `$` reads the haystack. `a$\n`, `\d+$\s*` and `a$\b` fail with `BuildError::Dialect`, or run on the backtracking tier with `backtracking(true)`, which reads `$` with a lookahead, as in `(..)(?!$)`. That tier builds the pattern twice and runs the lookahead form only on a haystack that ends in a terminator, so `(..)(?!$)` costs the same as the plain pattern on a line without one. A multi-line `$` always fails: Java's also holds before `\r`, U+0085, U+2028 and U+2029.

`java_dot` rewrites each `.` in the parsed pattern once at build time, and a `.` sends a pattern to the regex tier with or without it. The regex tiers read the flags it sits under from the parser, and the backtracking tier from the pattern's text, which fails with `BuildError::Dialect` in verbose mode. `java_empty_matches` runs each search from where Java's would start, and covers `find_iter`, `captures_iter`, the replaces and the splits. A `StrMatcherSet` keeps a pattern that can match empty out of its shared automaton.

With all four options set, Java still differs in two places:

- `split` gives the pieces between the matches. Java's `split` also drops the leading empty piece an empty match at the start makes, and with no limit the trailing empty pieces.
- Java counts UTF-16 units, so after an empty match before a character outside the BMP it may search between the character's two halves. Here the search steps over the whole character.

The table tests read Java's answers from the `Pattern` and `Matcher` docs. `java.util.regex` itself checks the dialect: `scripts/dialect_oracle.py java corpus` runs it in a pinned Temurin 25 image over Java regexes from Apache-2.0 projects, each named by its source line, and writes `tests/fixtures/dialect/java.jsonl`. Eight more rows of ours check flag groups inside groups on the backtracking tier, and `\R` giving back its `\n`. A test holds the dialect to every match on every haystack. With the backtracking tier built, it reads 153 of the 159 patterns with Java's matches on 20 haystacks, and refuses 6 by name: a scoped `(?i)`, two `(?i)` patterns with possessive repeats, `\G`, `(?U)` and a repeated `\R`. Without it, the 10 patterns that need backtracking are refused too. `scripts/dialect_oracle.py java random` writes the same for seeded random patterns, which the test reads from `GRIPPO_DIALECT_JAVA_FIXTURE`. It fails on a file of fewer than 500 patterns, or one where the dialect reads under a fifth of what Java reads (a twentieth without the backtracking tier).

The `dialect-oracle` workflow runs both on every push to main, and on a pull request that touches the dialect code, the script or the fixtures. It fails when the JDK no longer gives the committed answers, or answers 2,000 random patterns differently. The run number seeds them.

## PCRE2 regexes

`StrMatcherBuilder::dialect(Dialect::Pcre)` reads a pattern as PCRE2 reads it in UTF mode without UCP, with the default newline (LF) and `\R` as every Unicode line break. It is the same variant grok reads as a lenient PCRE, and here it is strict: a construct outside the allowlist fails with `BuildError::Dialect`, its hint naming it. A modifier such as `/i` goes in as a leading `(?i)`.

| PCRE2 | Read as |
| --- | --- |
| `\d` `\w` `\s` `\h` `\v` and their negations, `\b` `\B`, POSIX `[[:alpha:]]` | ASCII sets, with `\h` and `\v` as PCRE2's own lists. `\s` includes U+000B |
| `\p{Lu}`, `\pL`, `\p{L&}`, `\p{Any}`, `\p{Greek}` | general categories and 35 scripts. A bare script name is PCRE2's script extension, as in version 10.40 and later |
| `\a \e \f \n \r \t`, `\0nn`, `\xhh`, `\x{h...h}`, `\o{...}`, `\cX`, `\Q...\E`, `\N` | the character or characters each names |
| `$`, `\Z` | the end, or before a final `\n`. `\z` is the end, `\A` the start |
| `^` and `$` under `(?m)` | the start and after each `\n` but a final one, and the end and before each `\n` |
| `.` | any character but `\n` |
| `(?i)`, `(?s)`, `(?m)`, `(?x)`, `(?i:...)`, `(?-i)` | flags, scoped to the group. The x flag skips white space and `#` comments here |
| `{` that opens no interval | the brace |
| a `^` under `(?m)` that may end a match, as in `\n^`, `\R`, possessive repeats, atomic groups, lookaround, `\1`, `\k<name>`, `\g{n}` | the backtracking tier with `backtracking(true)` |
| a repeat of `.`, `\R`, `\S`, `\h` or `\v` before what PCRE2 takes as sharing no character with it, when they do share one: `.+\R`, `\R?\s`, `\S+\h`, `\h?\S` | possessive on the backtracking tier, as PCRE2 makes it, so `\h?\S` skips U+00A0 as PCRE2's does |

A class is built as a set of characters and written out whole, so `(?i)` folds its literals and ranges and leaves `\w` and `\p{Lu}` alone, as PCRE2 does. A `\p{Lu}`, `\p{Ll}` or `\p{Lt}` under `(?i)` is `\p{L&}`.

It refuses, by name:

- `\G`, `\K`, `\X`, `\C`, `\N{...}`, `(*VERB)`, recursion and subroutine calls, conditionals, branch reset `(?|`, the flags `(?J)`, `(?U)`, `(?n)` and `(?xx)`, and `\u`, `\L` and friends that PCRE2 rejects.
- `{,m}` and `{ n }`, which PCRE2 reads as an interval only from version 10.43, and a `\x` with no digits.
- a class range whose end is `\d` or `[:alpha:]`, a `-` after a class, a range backwards, and `[[.a.]]`.
- `\1` to `\9` before their group closes, and two or more digits, which PCRE2 reads as a backreference or an octal character by how many groups follow.
- a backreference under `(?i)`, which the backtracking tier compares as written.
- one of those repeats before a lookbehind's end or a possessive group, or ending a group PCRE2 copies for a count such as `{2}` or `{1,3}`, where PCRE2 reads each copy apart. A repeat before such a group reads as PCRE2's does.
- a pattern that can match empty, with a lazy repeat or an empty branch before another branch. PCRE2 retries at the same place for a longer match after an empty one, and the search here moves on a character.

An empty match may follow a match and the search after an empty match resumes one character on, as `Dialect::Java` iterates. `(?m)^` skips the end of a haystack that ends in a newline, as PCRE2's does.

`scripts/dialect_oracle.py pcre2 corpus` runs pcre2test 10.49 over 404 patterns from public MIT and BSD code that calls a PCRE2 engine, each named by source line and commit, on 27 haystacks. With the backtracking tier built, 399 read with pcre2test's matches and 5 refuse by name: `\G`, a backreference under `(?i)`, two recursions and a lazy repeat that can match empty. Without it, 304 read and the 100 that need backtracking refuse as well. `scripts/dialect_oracle.py pcre2 random` writes the same for seeded random patterns, which the test reads from `GRIPPO_DIALECT_PCRE2_FIXTURE`.

## JavaScript regexes

`StrMatcherBuilder::dialect(Dialect::JavaScript)` reads a `/source/flags` literal, or a bare source with no flags when the text doesn't start with `/`. A text that starts with `/` is a literal, so write `\/` first for a source that begins with a slash. The flags `d` and `g` change nothing a search for every match sees and are read. `i`, `m`, `s` and `u` are read as below. `y` and `v` fail by name.

| JavaScript | Read as |
| --- | --- |
| `\d` `\w`, `\s` | ASCII digits and word characters, and JavaScript's own white space, which includes U+FEFF and leaves out U+0085 |
| `.` | any character but `\n`, `\r`, U+2028 and U+2029, or any character under `s` |
| `$`, `^` | the end and the start. Under `m` they also hold at `\r`, U+2028 and U+2029, on the backtracking tier |
| `i` without `u` | `Canonicalize` as JavaScript runs it: a character folds with those that share its upper case, and `k` doesn't match the Kelvin sign |
| `i` with `u` | Unicode simple case folding |
| `\u{...}`, `\p{Lu}`, `\p{Script=Greek}`, `\p{ASCII}` | with `u` only, as general categories (short and long names), 35 scripts, and a few binary properties |
| `[^]`, `[]` | any character, and none |
| lookaround, `\1`, `\k<name>`, `m` | the backtracking tier with `backtracking(true)` |

A search resumes where the last match ended, as `lastIndex` leaves it, so an empty match may sit right after a match and at the end of the haystack. After an empty match it moves on one character.

Without `u`, JavaScript reads a character outside the BMP as two units, and strmatch reads it as one, as `u` does. `/^.$/` matches such a character here and not in JavaScript, and `/^..$/` the reverse. The two agree on a haystack with none, and no flag changes that here. The comparison with node leaves a haystack that has one out for a pattern with no `u`.

It refuses, by name: the legacy octal and identity escapes of the web-compatibility rules, `\k` with no named group, an interval with its bounds backwards or past 1000, a lone `{` under `u`, a group repeated more than once that can match empty (JavaScript rejects an iteration that matches nothing and backtracks into a longer one, which the regex engines don't), a quantifier after an anchor or lookaround, a class range ending in `\d`, a `-` after a class, the modifiers `(?i:...)` and a group name used twice. A backreference is read only when its group has always taken part by then, since JavaScript matches the empty string for one that hasn't and the backtracking tier fails. One inside a lookbehind, one under `i`, and a capture group inside a lookbehind are refused. `\b` under both `i` and `u` is refused, as JavaScript then counts U+017F and U+212A as word characters. `\u` surrogate escapes, and a character outside the BMP before a quantifier or in a class without `u`, are refused as well.

`scripts/dialect_oracle.py js corpus` runs node 24.22.3 over 350 regex literals from public MIT code, each named by source line and commit, on 27 haystacks. With the backtracking tier built, 342 read with node's matches and 8 refuse by name. Without it, 327 read. `scripts/dialect_oracle.py js random` writes the same for random patterns and flags, which the test reads from `GRIPPO_DIALECT_JS_FIXTURE`.

## Python regexes

`StrMatcherBuilder::dialect(Dialect::Python)` reads a pattern as CPython 3.14's `re` reads a str pattern. Flags go in as leading groups, so `re.I | re.A` is `(?ai)`. A construct outside the list below fails with `BuildError::Dialect`, its hint naming it.

| Python | Read as |
| --- | --- |
| `\w`, `\d`, `\s` | Unicode: `\w` is what `str.isalnum` accepts and `_` (so U+01C5, U+2460 and U+00B2 count, combining marks do not), `\d` is Nd, `\s` includes U+001C to U+001F, U+0085 and U+00A0. The tables are written by `scripts/python_tables.py` from the running CPython and checked in CI |
| `(?a)` | ASCII `\w \d \s \b` and ASCII-only case folding |
| `(?i)` | CPython's folding, written out per character, including `i` matching U+0131 and U+0130, `s` matching U+017F and `k` matching the Kelvin sign |
| `(?P<name>...)`, `(?P=name)`, `(?#...)`, `\1` | named and numbered groups, backreferences and comments |
| `\A`, `\Z`, `\z` | the start, and the end. `\z` is read as the end as 3.14 does |
| `$` | the end, or before a final `\n`. Under `m` it also holds before every `\n` |
| `(?aiLmsux)` at the start, `(?i:...)`, `(?-i:...)` | flags for the whole pattern, and scoped to a group for `i m s x` |
| `{,n}` | zero to n |
| `\x41`, `\u00e9`, `\U0001f600`, `\101`, `\0` | the character each names |
| `(?>...)`, `a++`, lookaround, `\1`, a Unicode `\b` or `\B` | the backtracking tier with `backtracking(true)`. A lookbehind must be one width, as CPython requires |

A search that finds an empty match looks for a non-empty one at the same place before moving on, as `finditer` and `sub` do since 3.7.

It refuses, by name:

- what CPython rejects: a flag group in the middle of the pattern or one that turns a flag off with no colon, `a` and `u` together, a lookbehind of more than one width, a backreference in a lookbehind or to a group that isn't closed, a name used twice, a repeat of a repeat, `\8` and `\9` in a class, an octal past `\377` and a range backwards.
- what CPython reads and this doesn't: conditionals `(?(1)a|b)`, `\N{name}`, `a` or `u` inside a scoped group, a backreference under `i` (CPython compares by case folding, the backtracking tier as written) and a capture group in a lookbehind.
- a pattern that can match empty, with a lazy repeat or an empty branch before another branch, for the empty-match retry above.

`scripts/dialect_oracle.py python corpus` runs CPython 3.14.10 over 430 patterns from public MIT and BSD code, each named by source line and commit, on 29 haystacks. With the backtracking tier built, 425 read with CPython's matches and 5 refuse by name: two conditionals, two lazy repeats that can match empty and a backreference under `i`. Without it, 362 read. `scripts/dialect_oracle.py python-multiline corpus` runs CPython over the multi-line `$` patterns of that corpus and our own, on real syslog lines joined by LF and by CRLF. `scripts/dialect_oracle.py python random` writes the same for seeded random patterns, which the test reads from `GRIPPO_DIALECT_PYTHON_FIXTURE`.

## Replacement syntaxes

`ReplaceSyntax::JavaScript`, `Python` and `Sed` read a replacement the way `String.prototype.replace`, `re.sub` and GNU sed's `s` do. They need no dialect on the pattern: the matcher reads a template against its own groups.

| Syntax | Reads |
| --- | --- |
| `JavaScript` | `$&` the match, `` $` `` and `$'` the haystack before and after it, `$$` a dollar, `$1` to `$99` (two digits when they name a group, else one), `$<name>` for a pattern with named groups. Every other `$` is text, and a template never fails |
| `Python` | `\1` to `\99`, `\g<1>`, `\g<name>`, `\g<0>`, the escapes `\a \b \f \n \r \t \v \\`, `\0` with up to two octal digits and `\ddd` as an octal character. `\` before a character that isn't an ASCII letter stays as written, and `$` is text |
| `Sed` | `&` and `\0` the match, `\1` to `\9`, `\&` an ampersand, `\n \t \a \f \v \r`, `\cX`, `\dNNN`, `\oNNN`, `\xHH`, and `\` before any other character writes it. A character from `\d`, `\o` or `\x` is never a reference |

`try_replacement` fails where the engine does: a Python group number or name the pattern lacks, a malformed `\g<...>`, a bad escape such as `\q` or `\u`, an octal escape past `\377`, and a trailing `\`. For sed it fails on a group past the last, a trailing `\`, and the case conversions `\L \U \l \u \E`, which aren't read. `replacement` falls back to the text as written where `try_replacement` would fail.

`scripts/dialect_oracle.py replace-js`, `replace-python` and `replace-sed` run node, CPython 3.14.10 and GNU sed 4.9 over templates from the public code each row of `tests/fixtures/dialect/replace_*.jsonl` names, and over our own rows for each syntax. A sed pattern is read by sed as an extended expression, so only rows whose pattern both sed and the regex crate read are kept. The `random` mode writes seeded templates, read from `GRIPPO_DIALECT_REPLACE_JS_FIXTURE`, `_PYTHON_FIXTURE` and `_SED_FIXTURE`.

The `dialect-oracle` workflow runs each engine on every push to main, on a pull request that touches a reader, the script or the fixtures, and every night. It builds pcre2test from the 10.49 release tarball by its digest, pins node and CPython, and fails when an engine no longer gives the committed answers or answers 2,000 random patterns differently.

## Globs and compile-time checks

With the `glob` feature, `GlobMatcher` matches a glob against the whole haystack. `X`, `*X`, `X*`, `*X*`, `X*Y` and `*` run as byte operations. Any other glob runs on its regex translation through `StrMatcher`, with the same warning and counter.

The builder reads globs the way glob 0.3 does when asked. `literal_leading_dot(true)` keeps `*`, `?` and `[...]` off a `.` that starts a path component, and needs `literal_separator`. `backslash_literal(true)` reads `\` as a character, and `either_separator(true)` makes `/` and `\` one separator, as glob 0.3 reads a Windows path. `case_insensitive` folds ASCII letters only. Braces and `**.log`, which glob 0.3 rejects or reads literally, are read as alternatives and `*`. The tests hold every option to glob 0.3.4 itself.

For a pattern fixed in your code, the `grippo-macros` crate checks it when your crate compiles:

```rust
let tokens = grippo_macros::pattern!("AKIA|ghp_|sk_live_");
assert!(tokens.is_match(b"key ghp_abc"));

let logs = grippo_macros::glob!("*.log");
assert!(logs.is_match(b"app.log"));

let words = grippo_macros::pattern!(regex_ok, r"\bfoo\b");
assert!(words.is_match(b"a foo b"));
```

A pattern that doesn't parse is a compile error. One that falls through to `Regex` raises a deprecation warning at the call site, with the reason and a hint, so a `-D warnings` build fails until you rewrite it or accept it with `regex_ok`. Each call site keeps its matcher in a static and returns `&'static`. Keep `grippo` and `grippo-macros` on the same version.

## Signatures

A `Signature` is the cheapest test that says "definitely not this one". It fires on a span when every rule holds:

- the span starts with one of its `anchored` literals, when it has any
- every `all_of` literal appears somewhere
- one `any_of` literal appears where `verify` accepts it. With no `any_of` literals, `verify` is called at position 0. `verify` runs at most 8 times a span (`MAX_VERIFY`), and a signature with more hits fires without asking again. `verify_cap(Some(n))` sets another cap, and `verify_cap(None)` asks at every hit
- with `within(n)` set, an `all_of` or `any_of` literal has to lie in the first `n` bytes, for a marker that sits in a header
- with `ascii_case_insensitive(true)`, every literal, anchored ones included, matches with ASCII case folded and other bytes as given, so the Kelvin sign is never `k`. `verify` sees the span as given

## Signature sets

A `SignatureSet` tests a span's start against the anchored literals first, then runs every other literal in one overlapping aho-corasick pass. That pass runs only for the signatures still possible, and reads no further than they need: a span that starts none of them, in a set with no unbounded literal, costs the same at 64 bytes and at 1 KB ([benchmarks.md](benchmarks.md#detecting-a-format)). With 8 literals or fewer still possible, it searches for each on its own, at less cost than the automaton. Folded signatures' literals go into a second automaton that folds ASCII case, so no lower-cased copy is needed.

A literal shared by many signatures is found once. Its signatures are counted at its first hit, and a later hit visits just the `any_of` uses with a `verify`. On a 2,696-signature set from a user-agent rule table the pass went from about 23 us a string to 6 us (30 Nov 2026, one core, release build without PGO, host not recorded, indicative). Counting once cut the uses walked by 7%, and the rest is per-use work. Nested literals are both reported:

```rust
use grippo::strmatch::{Signature, SignatureSet};

let short = Signature::builder().any_of(["key"]).build().unwrap();
let long = Signature::builder().any_of(["apikey"]).build().unwrap();
let set = SignatureSet::new([&short, &long]).unwrap();
let mut hits = Vec::new();
set.for_each_match(b"my apikey=1", &mut set.scratch(), |m| hits.push(m.index));
assert_eq!(hits, [0, 1]);
```

`best` picks Specific over Generic, then the higher priority, then the earlier index. A reused `SignatureScratch` means a scan allocates nothing. `is_literal_free` flags a signature with no literal: it passes alone and never fires in a set.

A signature reports its first firing hit. With `every_hit(true)` a set reports each `any_of` hit that fires it, in span and offset order, for a caller that reads on from every hit, such as a header after each `CEF:`. A set with such a signature always runs the automaton.

```rust
use grippo::strmatch::{Signature, SignatureSet};

let opener = Signature::builder().any_of(["CEF:"]).every_hit(true).build().unwrap();
let set = SignatureSet::new([&opener]).unwrap();
let mut at = Vec::new();
set.for_each_match(b"CEF:0|a CEF:0|b", &mut set.scratch(), |m| at.push(m.at));
assert_eq!(at, [0, 8]);
```

`for_each_match_spans` and `best_spans` read a record's spans together, such as a body and its header fields. A signature reads every span, or those its anchor starts. `all_of` literals pool across them, while an `any_of` hit, `within` and the `verify` cap stay per span. `SignatureMatch::span` names the hit's span:

```rust
use grippo::strmatch::{Signature, SignatureSet};

let key_set = Signature::builder().all_of(["IN=", " SRC="]).build().unwrap();
let tag = Signature::builder().any_of(["Tag:"]).build().unwrap();
let set = SignatureSet::new([&key_set, &tag]).unwrap();
let spans: [&[u8]; 2] = [b"IN=eth0 OUT=", b" host Tag: SRC=1"];
let mut hits = Vec::new();
set.for_each_match_spans(&spans, &mut set.scratch(), |m| hits.push((m.index, m.span)));
assert_eq!(hits, [(0, 0), (1, 1)]);
```

## API

| Item | Purpose |
| --- | --- |
| `StrMatcher::new(pattern)`, `StrMatcher::builder()` | compile with defaults, or with `min_tier`, `on_below_min`, case folding, `ascii_classes`, `java_line_end`, `java_dot`, `java_empty_matches` and `backtracking` |
| `StrMatcher::is_match`, `find`, `find_iter` | match, first match, every non-overlapping match |
| `StrMatcher::captures`, `captures_into`, `captures_iter`, `create_captures`, `group_len`, `group_names`, `group_index` | capture groups of one match or every match |
| `StrMatcher::replacement`, `try_replacement`, `replace`, `replacen`, `replace_all`, `split`, `splitn` | replace and split. `try_replacement` returns a `ReplaceError` where Java, Python or sed refuses the replacement |
| `StrMatcher::try_is_match`, `try_find`, `try_find_iter`, `try_captures`, `try_replacen`, `try_splitn` | the same, `Err(BacktrackLimitError)` where the backtracking tier gave up. The `_str` forms are `try_is_match_str`, `try_find_str`, `try_find_iter_str` and `try_replacen_str` |
| `StrMatcher::replace_str`, `replacen_str`, `replace_all_str` | replace over a `&str`, giving `Cow<str>` with no UTF-8 pass over the result |
| `StrMatcher::is_match_str`, `find_str`, `find_iter_str`, `captures_str`, `captures_into_str`, `captures_iter_str`, `split_str`, `splitn_str` | match, find, capture and split over a `&str`, never at an offset inside a character. `split_str` gives `&str` pieces |
| `Captures::get`, `name`, `is_match`, `group_len`, `expand` | one match's groups, and a replacement filled from them |
| `ReplaceSyntax::Rust`, `Java`, `JavaScript`, `Python`, `Sed`, `Literal` | how a replacement reads `$` and `\` |
| `StrMatcher::tier`, `cost`, `pattern`, `reason`, `hint` | what it runs on, what that costs, and why |
| `StrMatcherSet::new`, `builder().build_set` | compile a set |
| `StrMatcherSet::is_match`, `find`, `find_iter`, `tier_counts`, `len`, `is_empty` | set-level dispatch |
| `GlobMatcher::new`, `builder()`, `is_match`, `tier`, `pattern`, `reason`, `hint` | globs, with `literal_separator`, `case_insensitive`, `literal_leading_dot`, `backslash_literal` and `either_separator` on the builder |
| `Tier::rank`, `class`, `index`, `ALL` | ordering, complexity class, count-array index |
| `OnBelowMin::Allow`, `Warn`, `Reject` | quality-gate policy |
| `BuildError::Empty`, `Syntax`, `Compile`, `Dialect`, `Groups`, `Automaton`, `Glob`, `GlobSyntax`, `TierTooLow` | construction errors, each with a hint |
| `Signature::builder` (`anchored`, `all_of`, `any_of`, `verify`, `verify_cap`, `every_hit`, `within`, `ascii_case_insensitive`), `may_match`, `is_literal_free`, `specificity`, `priority`, `cost` | one declarative signature |
| `SignatureSet::new`, `scratch`, `for_each_match`, `best`, `len`, `is_empty` | many signatures in one pass |
| `SignatureSet::for_each_match_spans`, `best_spans`, `SignatureMatch { index, at, span }` | several spans of one record taken together |
| `SignatureError::EmptyLiteral`, `TooManyAllOf`, `TooMany`, `Automaton` | signature build errors |

`Match { start, end }` and `SetMatch { start, end, index }` are end-exclusive byte offsets: `&hay[start..end]` is the match.
