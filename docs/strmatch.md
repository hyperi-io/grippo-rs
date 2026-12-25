# `strmatch`

You write a regex, and `strmatch` runs it on the cheapest engine that gives the same answer. A test for one byte, one literal or a fixed list of literals finds its match without the regex engine. On those [tiers](#tiers) a regex runs on a hit only when you ask for its groups. A set of literals anchored at the end is the exception, because it searches on the regex engine. A regex written for Java, PCRE2, JavaScript or Python reads as that engine reads it, with the differences [the dialects page](dialects.md) lists. It is the `strmatch` box in [grippo architecture](architecture.md).

If your code uses the regex crate, [change one import](regex.md) and it runs on the same engines.

The module, its features and where it lives:

| Module | Features | Source | Reports |
| --- | --- | --- | --- |
| `grippo::strmatch` | `strmatch` (default), `glob`, `backtracking` | `crates/grippo/src/sub/strmatch/` | `Tier::Byte` to `Tier::Backtracking` |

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
        .build(r"\berror\b")
        .unwrap_err();
    assert!(err.to_string().contains("tier"));
    Ok(())
}
```

## Tiers

A tier is the kind of engine a pattern runs on, ranked by the worst case a hostile line can force. Every pattern lands on the cheapest tier that gives the regex's answer, and `StrMatcher::tier()` says which. A matcher uses `Byte`, `Literal`, `LiteralSet` and `Regex` from the crate's `Tier`. `Backtracking` is a fifth, with the `backtracking` feature, and `Fixed` is the glob `*`. `Tier::class()` groups the tiers by worst case and `rank()` orders them for a `min_tier` gate. Cheapest first they are `Fixed`, `Byte`, `Literal`, `LiteralSet`, `Field`, `Regex` and `Backtracking`.

- `Byte` runs `memchr`, `memchr2` or `memchr3`, a one-byte `starts_with`, `ends_with` or `==`, a class test on each leading byte, or a walk along a [chain](#chains) that needs no regex engine, bar one read back from its end on text past ASCII. It takes `x`, `[xy]`, `[xyz]`, `^/`, one byte before `$`, `^[0-7]`, `^[A-Z]{2}-`, `[0-9]+`, `^([a-z]+)=([0-9]+)` and `\w+=\S+$`.
- `Literal` runs `memmem::Finder`, or a multi-byte `starts_with`, `ends_with` or `==`. It takes `AKIA`, `^https:`, `error$` and `^GET /`.
- `LiteralSet` scans two or more literals in one linear pass, on Teddy for small sets and aho-corasick for larger ones. A set anchored at the end keeps this tier but searches on the regex engine. It takes `AKIA|ghp_|sk_live_`, an anchored alternation and the literal sets the extractor finds.
- `Regex` runs `regex_automata::meta::Regex` with its prefilters. It starts on a lazy DFA and moves to meta's dense DFA once the bytes searched repay the build. Most [chains](#chains) are here too, as some text sends them to the engine. It takes word boundaries, multi-line anchors, optional and repeated groups, and runs that may give characters back.
- `Backtracking` runs fancy-regex, opt-in. It takes lookaround and backreferences, which the other engines reject.

`StrMatcher::cost()` returns the measured cost of the engine that runs the search, or `None` where the engine has no row, as for `Backtracking` and a chain on the `Byte` tier. A literal set picks its engine by size and by the bytes searched, as [building on demand](performance.md#building-on-demand) sets out. Measured figures are in [the benchmarks](benchmarks.md).

## Backtracking

A pattern with lookaround or a backreference, such as `(?<!\d)\d{4}(?!\d)`, fails by default with `BuildError::Syntax` and a hint that names the feature. With the `backtracking` feature and `backtracking(true)` on the builder, it runs on fancy-regex at `Tier::Backtracking`, below `Regex` for a `min_tier` gate. A pattern goes there when regex-syntax rejects it, or when a [dialect](dialects.md) reads a construct the linear engines can't run, or `java_line_end` reads a `$` that something follows. It logs and counts like a regex fall-through. A repeat inside a repeat, such as `(a+?)*`, or either side of another, such as `a+b??a*`, runs with fancy-regex's optimiser off, since the optimiser changes what those match.

A search that passes fancy-regex's backtracking limit counts as no match: `is_match` is false, a replace borrows the input and a split gives it back as one piece. `try_is_match`, `try_find`, `try_find_from`, `try_find_iter`, `try_captures`, `try_replacen` and `try_splitn`, and the `_str` forms `try_is_match_str`, `try_find_str`, `try_find_iter_str` and `try_replacen_str`, return `Err(BacktrackLimitError)` there instead, so a filter can tell a miss from a search that didn't finish. A byte that isn't UTF-8 matches no `.` and no class here, as on the regex crate, and hides no match after it.

The limit counts backtracks and not steps, and each backtrack into a backreference compares it again. A pattern such as `^(a+)+\1$` on a long line of `a`s ending in `b` costs far more than its length suggests and stays well inside the limit.

## Classification

`classify` parses the pattern with regex-syntax and walks the parsed tree, so no regex reads another regex. Three questions settle the tier.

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
    nodePlacementStrategy: BRANDES_KOEPF
    nodePlacementAlignment: BALANCED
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
    span.edgeLabel:empty{display:none}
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
  accDescr: With no feature that blocks reduction, a single byte, a small byte set or one literal runs as a byte or literal operation, and a set of exact literals runs on one literal-set automaton. Any other pattern is walked where it is a chain, on the Byte or the Regex tier, and runs on the regex engine where it isn't.
  blocked{"<b>Blocking feature?</b>"}
  single{"<b>One byte or literal?</b>"}
  exact{"<b>Exact literal set?</b>"}
  early(["<b>Chain or engine</b><br/><span>Byte or Regex tier</span>"])
  fast(["<b>Byte or Literal</b>"])
  set(["<b>LiteralSet</b>"])
  late(["<b>Chain or engine</b><br/><span>Byte or Regex tier</span>"])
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

- A blocking feature sends a pattern that is no chain to the regex engine: a word boundary, a multi-line anchor, a quantifier of variable length, or a class too large to list as bytes. The `reason()` is `word-boundary`, `multiline-anchor`, `unbounded-quantifier` or `unicode-class`.
- One byte or one literal, anchored or not, runs as a byte or literal test, and a set of up to three bytes counts as one byte. The `reason()` is `byte:...` on the byte tier and `literal:...` on the literal tier.
- An alternation of exact literals runs as a literal set, and so does a pattern that regex-syntax's literal extractor reduces to one, such as `^/api/(orders|users|carts)$`. The `reason()` is `literal-only:...`.

A start-anchored, fixed-length run of ASCII classes such as `^[A-Z]{2}-` is read before these questions, with the `reason()` `byte:start-classes`. A [chain](#chains) is read before a pattern goes to the regex engine, with the `reason()` `byte:chain` or `byte:end-run`. Any other pattern that answers no to all three has the reason `complex-shape`. Each matcher has a `reason()`, and on the regex tier a `hint()` that says what to change.

## Chains

A chain is a row of parts, each a literal, a class or a repeated class, where each run can end in one place. `([a-z]+)=([0-9]+)` is one, because `=` is no letter. `\w+\d` isn't, because the run may have to give a digit back. One walk from a start finds the match and its groups, so a chain needs no regex engine and no second pass for `captures`.

- A run may also hold the literal after it, where no other end would match if that one fails. `"(.*?)"` ends at the first quote and `<(.*)>` at the line's last `>`.
- `is_match` drops what can match nothing at either end, so `.*foo.*` is a search for `foo`.
- The search goes from one place the first literal stands to the next, and reads back over the run before it. A chain with no literal goes to each byte that can start it.
- A chain with only its end fixed is searched back from there. Its last run has to be unbounded and hold every byte the other parts can, as `\S+` does in `\w+=\S+$`. The `reason()` is `byte:end-run`. Where that run takes characters past ASCII, as `\S` does, one that stands in its way sends the search to the regex engine: `a=é`, but not `é a=b`.
- A forward walk reads ASCII and two-byte characters, as most European letters are. A class that holds every longer one, as `.` does, reads those too. The regex engine goes on from any other past ASCII that a run may hold. It takes over where starts keep failing too, unless a literal further on isn't in the text, which ends the search.

## When a chain needs the engine

- The first text that needs the regex engine builds it, so that search takes longer than the next. A second thread that needs it waits for the same build. A pattern too big for the engine still fails when it compiles.
- A chain is on the `Byte` tier where no text can send it to the engine. Its runs hold ASCII alone, and it starts with `^` or has one part that has to be there: a literal with at most one run before it, as in `[0-9]*:`, or an opening class that one character fills, as in `[0-9]+`. One read back from its end is on that tier too, though text past ASCII can send it. Every other chain is on the `Regex` tier, `[0-9]{4}` among them, and `reason()` is `byte:chain` on both.
- Anything else stays on the engine: a run that may give characters back, a lazy run that ends the match, an optional group or one repeated a varying number of times, an alternation, a word boundary, a pattern that can match nothing, and a pattern with no literal whose starts mostly fail, such as `([a-z])([A-Z])`.

## Quality gates and fall-through

`StrMatcherBuilder::min_tier` sets the slowest tier a pattern may land on, for a hot-path config where the regex engine isn't acceptable. `on_below_min` says what happens to a pattern below it:

- `OnBelowMin::Allow`, the default, builds.
- `Warn` builds and always logs, with the `tracing` feature.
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
    nodePlacementStrategy: BRANDES_KOEPF
    nodePlacementAlignment: BALANCED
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
    span.edgeLabel:empty{display:none}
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

A pattern that falls through to `Regex` logs one WARN per distinct pattern per process, for the first 10 patterns. After that it logs at DEBUG, with one INFO summary. The log lines need the `tracing` feature and use target `grippo::strmatch`. With the `metrics` feature, `grippo_strmatch_regex_fallback_total` counts every matcher built on the `Regex` or `Backtracking` tier, whatever the log level.

## Sets

`LiteralSet` is the literal half of a set on its own: literals found in one pass on the same tuned scan, with `ascii_case_insensitive` folding `A-Z` and `a-z` and nothing else, and a `boundary` that wants no ASCII letter or digit beside a match. A match is the leftmost and the longest at its start, and a literal that fails the boundary gives way to a shorter one at the same start. `grippo::LiteralSet::new(["db", "db-1"])` builds one, `find_iter` gives `SetMatch` offsets, and Python binds it.

A set of over 100 literals runs on a full DFA of up to 4 MiB, which more than halves a miss's instructions and takes 3 to 4 times as many to build. 1,024 words hold 0.7 MB, or 1.4 MB folded. A set that needs more than 4 MiB runs on an automaton that takes several steps a byte, and finds the same matches.

`StrMatcherSet` compiles many patterns at once, and each keeps its tier. Unanchored `Byte`, `Literal` and `LiteralSet` patterns fold into one shared leftmost-longest automaton, so one scan covers them all. Anchored and `Regex` patterns stay separate, and so does a pattern whose own literals nest, as `a|ab` does.

With two or more patterns that search by a regex or by a chain fixed at neither end, one engine reads the haystack for every pattern at once, so `is_match` costs what one regex of them all does ([the figures](benchmarks.md#a-set-with-several-regexes)). Patterns are asked one by one in a set of anchored chains such as `^\w+=`, in one too big for the engine to build, and for 131,072 searches after the engine's cache fills. `Backtracking` patterns always are.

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

`find` returns the leftmost match across the set. At one start the longer literal wins inside the shared automaton, and across the automaton and the separate patterns the lower input index wins. `find_iter` collects non-overlapping matches within one automaton, sorted by start then index, so matches from different patterns may overlap.

## Case folding

`ascii_case_insensitive(true)` folds ASCII case and nothing else on every tier but `Backtracking`, so the Kelvin sign is never `k`. The fold applies before a class is negated, as `(?i)` applies it, so `[^a]` matches neither `a` nor `A`. The backtracking tier folds Unicode.

- A literal set passes the flag to its automaton. `memchr` and `memmem` can't fold case. A single folded letter runs as a byte test, a short start-anchored folded literal as a class run, and any other single folded literal in a one-element automaton.
- An inline `(?i-u)` on a literal is read the same way. So is `(?i)`, unless a letter folds past ASCII (`s` to U+017F, `k` to the Kelvin sign), which keeps the pattern on the regex tier.
- The regex tier and the capture engine run on a copy of the pattern with each ASCII letter folded.

## Captures, replace and split

Groups, replace and split work on every tier, and the cheapest engine still decides whether there's a match. On a literal tier, a pattern with groups also needs a regex engine. It runs only on a hit, anchored at the start the literal engine found, and the first call that reads groups builds it.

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

- `captures_into` writes into room from `create_captures`, so a search allocates nothing. `captures` and `captures_iter` allocate for you. Groups resolve by index or name, and `group_names` and `group_index` list them.
- `Captures::expand(hay, &replacement, &mut dst)` appends a replacement with the groups of one match filled in. Use it for a table that builds output fields from groups rather than rewriting the haystack. Read the replacement once with the matcher's `replacement`, then expand it per match. A group that took no part, or that `hay` doesn't reach, writes nothing.
- `replacement(text, syntax)` reads a replacement once against the matcher's groups.
  - `replace`, `replacen(hay, limit, ..)` and `replace_all` borrow the haystack when nothing matches. A replacement with no group past `$0` never runs the capture engine.
  - A `limit` of 0 replaces every match, as in the regex crate. A count of 0 meaning "replace none" is the caller's to skip.
  - `replace_str`, `replacen_str` and `replace_all_str` take a `&str` and give a `Cow<str>`. An empty match inside a character is skipped, as the regex crate's `str` replace does. A longer match or group that splits a character, or a replacement that isn't UTF-8, is replaced as bytes, and a broken character in the result is written as U+FFFD.
- `split` and `splitn(hay, limit)` follow the regex crate: `limit` 0 gives no pieces, and the last piece holds the rest unsplit. `java_empty_matches` changes which matches they split at, not this.

## Bytes or whole characters

- The ops that take bytes read the haystack as bytes, as the regex crate's `bytes` API does: `a*` over a two-byte character gives an empty match between its two bytes. The `_str` forms (`is_match_str`, `find_str`, `captures_str`, `split_str` and the rest) take a `&str` and skip every match that doesn't start and end on a character boundary, as the regex crate's `str` API does for an empty one. `split_str` and `splitn_str` give `&str` pieces.
  - A longer match that splits a character is skipped too, except in the replace calls above. Only a pattern written as bytes, such as `(?-u:\xC3)`, can give one.
  - A group's span can split a character only in such a pattern.

Every result is held to the regex crate's on generated patterns and haystacks, empty matches included, and to fancy-regex's on the backtracking tier. One case differs there: `try_find_from` on text that isn't UTF-8 can give a shorter match when a failed path reads more than 256 bytes past it and stops inside a broken character.

## Globs and compile-time checks

With the `glob` feature, `GlobMatcher` matches a glob against the whole haystack. `X`, `*X`, `X*`, `*X*`, `X*Y` and `*` run as byte operations. Any other glob runs on its regex translation through `StrMatcher`, with the same warning and counter.

The builder reads globs the way the glob crate does when asked. `literal_leading_dot(true)` keeps `*`, `?` and `[...]` off a `.` that starts a path component, and needs `literal_separator`. `backslash_literal(true)` reads `\` as a character, and `either_separator(true)` makes `/` and `\` one separator, as the glob crate reads a Windows path. `ascii_case_insensitive` folds ASCII letters only. Braces and `**.log`, which the glob crate rejects or reads literally, are read as alternatives and `*`. Every option is tested against the glob crate itself.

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
- one `any_of` literal appears where `verify` accepts it. With literals in `anchored` or `all_of` but none in `any_of`, `verify` is called at position 0. A `verify` with no literal at all fails the build with `SignatureError::VerifyWithoutLiteral`, unless it is set with `checked`, which takes no literal beside it (`SignatureError::CheckedWithLiteral`). `verify` may refuse 8 hits a span (`MAX_VERIFY`), and the next one fires without asking. `verify_cap(Some(n))` sets another cap, and `verify_cap(None)` asks at every hit
- with `within(n)` set, an `all_of` or `any_of` literal has to lie in the first `n` bytes, for a marker that sits in a header
- with `ascii_case_insensitive(true)`, every literal, anchored ones included, matches with ASCII case folded and other bytes as given, so the Kelvin sign is never `k`. `verify` sees the span as given

## Signature sets

A `SignatureSet` tests a span's start against the anchored literals first, then runs every other literal in one overlapping aho-corasick pass. That pass runs only for the signatures still possible and reads no further than they need. A span that starts none of them, in a set with no unbounded literal, costs the same however long the span is (see [detecting a format](benchmarks.md#detecting-a-format)). With 8 literals or fewer still possible on one span, it searches for each on its own, at less cost than the automaton.

Folded signatures' literals go into a second automaton that folds ASCII case, so no lower-cased copy is needed. Each automaton is a full DFA of up to 4 MiB, and literals that need more go into one that takes several steps a byte and finds the same matches.

A literal shared by many signatures is found once. Its signatures are counted at its first hit, and a later hit visits just the `any_of` uses with a `verify`. Nested literals are both reported:

```rust
use grippo::strmatch::{Signature, SignatureSet};

let short = Signature::builder().any_of(["key"]).build().unwrap();
let long = Signature::builder().any_of(["apikey"]).build().unwrap();
let set = SignatureSet::new([&short, &long]).unwrap();
let mut hits = Vec::new();
set.for_each_match(b"my apikey=1", &mut set.scratch(), |m| hits.push(m.index));
assert_eq!(hits, [0, 1]);
```

`best` picks [Specific](parse.md#detection) over Generic, then the higher priority, then the earlier index. A scan with a reused `SignatureScratch` allocates only while its list of `every_hit` hits grows. `is_literal_free` flags a signature with no literal. It never fires in a set. Alone it passes every span, unless it was built with `checked`, which rules out a span its function refuses.

A signature reports its first firing hit. With `every_hit(true)` a set reports each `any_of` hit that fires it, in span and offset order, for a caller that reads on from every hit, such as a header after each `CEF:`. Its `verify` is asked at every hit it accepts, so it should read a few bytes at the hit alone. A set with such a signature always runs the automaton.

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

The public calls, by group:

| Group | Covers |
| --- | --- |
| `StrMatcher` | build, match, capture, replace and split |
| `StrMatcherSet` | many patterns in one scan |
| `GlobMatcher` | globs |
| `Signature` and `SignatureSet` | declarative literal tests |
| Errors and tiers | `Tier`, `OnBelowMin` and the build errors |

<details>
<summary>All rows</summary>

Build and match:

- `StrMatcher::new(pattern)`, `StrMatcher::builder()` - compile with defaults, or with the builder's options
- `StrMatcher::is_match`, `find`, `find_iter` - match, first match, every non-overlapping match
- `StrMatcher::find_within(hay, from, to)` - the leftmost match wholly inside `hay[from..to]`, with `^`, `$` and `\b` reading the bytes around it. A backtracking matcher finds none
- `StrMatcher::match_overhead` - the most bytes a literal search reads past a match's end, or `None` where a regex engine runs the search
- `StrMatcher::captures`, `captures_into`, `captures_iter`, `create_captures`, `group_len`, `group_names`, `group_index` - capture groups of one match or every match
- `StrMatcher::captures_at`, `try_captures_at`, `try_spans_at`, `never_empty` - groups from a start on, and whether no match is empty

Replace, split and the `try_` forms:

- `StrMatcher::replacement`, `try_replacement`, `replace`, `replacen`, `replace_all`, `split`, `splitn` - replace and split. `try_replacement` returns a `ReplaceError` where Java, Python or sed refuses the replacement
- `StrMatcher::try_is_match`, `try_find`, `try_find_from`, `try_find_iter`, `try_captures`, `try_replacen`, `try_splitn` - the same, `Err(BacktrackLimitError)` where the backtracking tier gave up
- `StrMatcher::try_is_match_str`, `try_find_str`, `try_find_iter_str`, `try_replacen_str` - the `&str` forms of the same
- `StrMatcher::replace_str`, `replacen_str`, `replace_all_str` - replace over a `&str`, giving `Cow<str>` with no UTF-8 pass over the result

The `&str` forms, captures and syntax:

- `StrMatcher::is_match_str`, `find_str`, `find_iter_str`, `captures_str`, `captures_into_str`, `captures_iter_str`, `split_str`, `splitn_str` - match, find, capture and split over a `&str`, never at an offset inside a character. `split_str` gives `&str` pieces
- `Captures::get`, `name`, `is_match`, `group_len`, `expand` - one match's groups, and a replacement filled from them
- `ReplaceSyntax::Rust`, `Java`, `JavaScript`, `Python`, `Sed`, `Literal` - how a replacement reads `$` and `\`

What a matcher runs on, and sets:

- `StrMatcher::tier`, `cost`, `pattern`, `reason`, `hint` - what it runs on, what that costs, and why
- `StrMatcherSet::new`, `builder().build_set` - compile a set
- `StrMatcherSet::is_match`, `find`, `find_iter`, `tier_counts`, `len`, `is_empty` - set-level dispatch

Globs, tiers and errors:

- `GlobMatcher::new`, `builder()`, `is_match`, `tier`, `pattern`, `reason`, `hint` - globs, with `literal_separator`, `ascii_case_insensitive`, `literal_leading_dot`, `backslash_literal` and `either_separator` on the builder
- `Tier::rank`, `class`, `index`, `ALL` - ordering, complexity class, count-array index
- `OnBelowMin::Allow`, `Warn`, `Reject` - quality-gate policy
- `BuildError::Empty`, `Syntax`, `Compile`, `Dialect`, `Groups`, `Automaton`, `Glob`, `GlobSyntax`, `TierTooLow` - construction errors, each with a hint except `Empty`

Signatures:

- `Signature::builder`, `may_match`, `is_literal_free`, `specificity`, `priority`, `cost` - one declarative signature, set up with `anchored`, `all_of`, `any_of`, `verify`, `verify_cap`, `every_hit`, `within` and `ascii_case_insensitive`
- `SignatureSet::new`, `scratch`, `for_each_match`, `best`, `len`, `is_empty` - many signatures in one pass
- `SignatureSet::for_each_match_spans`, `best_spans`, `SignatureMatch { index, at, span }` - several spans of one record taken together
- `SignatureError::EmptyLiteral`, `TooManyAllOf`, `VerifyWithoutLiteral`, `CheckedWithLiteral`, `TooMany`, `Automaton` - signature build errors

</details>

`Match { start, end }` and `SetMatch { start, end, index }` are end-exclusive byte offsets: `&hay[start..end]` is the match.

See [grok](grok.md) for patterns that name their fields.
