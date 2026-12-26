// Project:   grippo
// File:      fuzz/fuzz_targets/strmatch.rs
// Purpose:   Fuzz StrMatcher and the Regex stand-in against the regex crate
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The bytes before the first `\n` pick the parts of a pattern, and the rest is
//! the haystack: raw, or a piece of text for each byte so that parts match
//! often. Every search has to find what the regex crate finds, groups
//! included. Run `cargo +nightly fuzz run strmatch`.

#![no_main]

use grippo::regex::bytes::RegexBuilder as StandIn;
use grippo::strmatch::{Dialect, Hold, Match, StrMatcher};
use libfuzzer_sys::fuzz_target;
use regex::bytes::Regex;

/// A class, then how often it repeats.
const CLASSES: [&str; 20] = [
    ".",
    r"\S",
    r"\w",
    r"\d",
    r"\s",
    "[^=]",
    "[^\"]",
    "[a-c]",
    "[a-z>]",
    "[^,]",
    "[ =]",
    "(?s:.)",
    "(?s-u:.)",
    "(?-u:[^=])",
    r"(?-u:\w)",
    r"[\x{e9}a=]",
    "=",
    "[a-z0-9_-]",
    "(?i:k)",
    r"\W",
];
const COUNTS: [&str; 12] = [
    "*?", "*", "+?", "+", "", "?", "??", "{2}", "{1,3}", "{2,}", "{2,}?", "{0,3}?",
];
const TEXTS: [&str; 18] = [
    "",
    "",
    "=",
    "\"",
    "<",
    ">",
    "ab",
    "aa",
    ": ",
    "--",
    "\u{e9}",
    "a\u{e9}",
    "1.2",
    "x",
    "k",
    "\n",
    "\u{4e2d}",
    "a\u{2019}",
];
const PIECES: [&[u8]; 32] = [
    b"a",
    b"b",
    b"c",
    b"ab",
    b"aa",
    b"x",
    b"k",
    b"z",
    b"0",
    b"12",
    b"1.2",
    b"=",
    b"==",
    b"\"",
    b"<",
    b">",
    b": ",
    b" ",
    b"-",
    b"--",
    b",",
    b"\n",
    b"\r",
    b"\r\n",
    b"\xc3\xa9",
    b"\xc3\xbc",
    b"\xe4\xb8\xad",
    b"\xe2\x84\xaa",
    b"\xff",
    b"\xc3",
    b"\xa9",
    b"_",
];

/// What a dialect doesn't read: `\x{..}`, and the `u` flag turned off.
const REFUSED: [(Dialect, &str); 3] = [
    (Dialect::Python, r"\x{"),
    (Dialect::Python, "(?-u:"),
    (Dialect::Pcre, "(?-u:"),
];

/// The pattern `picks` stands for: a start, one to five parts and an end.
fn pattern(picks: &[u8]) -> Option<String> {
    let (&[ends, head], parts) = picks.split_first_chunk().filter(|(_, p)| p.len() > 2)?;
    let text = |b: u8| regex::escape(TEXTS[usize::from(b) % TEXTS.len()]);
    let starts = ["", "", "^", "(?s)", "(?m)", "(?m)^"];
    let mut out = String::from(starts[usize::from(ends) % starts.len()]);
    out += &text(head);
    for part in parts.as_chunks::<3>().0.iter().take(5) {
        let class = CLASSES[usize::from(part[0]) % CLASSES.len()];
        let count = COUNTS[usize::from(part[1]) % COUNTS.len()];
        let text = text(part[2]);
        out += &match part[2] >> 4 {
            0..8 => format!("({class}{count}){text}"),
            8..12 => format!("{class}{count}{text}"),
            12 => format!("({class}{count}{text})"),
            13 => format!("(?:{class}{count}|{text})"),
            14 => format!("(?:{class}{count}{text})?"),
            _ => format!("({text}){{0}}{class}{count}({text})"),
        };
    }
    out += ["", "", "", "$"][usize::from(ends) / 4 % 4];
    Some(out)
}

/// A text of the pieces `picks` stands for, a run of one at times past a vector step.
fn text(picks: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in picks {
        let count = [1, 1, 1, 1, 1, 1, 2, 40][usize::from(b >> 5)];
        out.extend(PIECES[usize::from(b & 31)].repeat(count));
    }
    out
}

type Spans = Vec<Option<(usize, usize)>>;

fn groups(caps: &regex::bytes::Captures<'_>) -> Spans {
    caps.iter()
        .map(|g| g.map(|g| (g.start(), g.end())))
        .collect()
}

fn span(m: Match) -> (usize, usize) {
    (m.start, m.end)
}

fuzz_target!(|data: &[u8]| {
    let at = data.iter().position(|&b| b == b'\n').unwrap_or(data.len());
    let (picks, rest) = (&data[..at], data.get(at + 1..).unwrap_or_default());
    let (Some(pattern), Some((&mode, rest))) = (pattern(picks), rest.split_first()) else {
        return;
    };
    let hay = &*if mode & 1 == 0 {
        text(rest)
    } else {
        rest.to_vec()
    };
    let crlf = mode & 2 != 0;
    let regex = |pattern: &str| {
        let mut builder = regex::bytes::RegexBuilder::new(pattern);
        builder
            .crlf(crlf)
            .build()
            .expect("the regex crate reads it")
    };
    let theirs: Regex = regex(&pattern);
    let ours = StrMatcher::builder().crlf(crlf).build(&pattern);
    let ours = ours.expect("grippo reads what the regex crate reads");
    let shown = || format!("{pattern:?}, crlf {crlf}, on {}", hay.escape_ascii());

    let all: Vec<Spans> = theirs.captures_iter(hay).map(|c| groups(&c)).collect();
    let whole: Vec<_> = all.iter().filter_map(|m| m[0]).collect();
    let first = whole.first().copied();
    assert_eq!(ours.is_match(hay), first.is_some(), "is_match {}", shown());
    assert_eq!(ours.find(hay).map(span), first, "find {}", shown());
    let found: Vec<_> = ours.find_iter(hay).map(span).collect();
    assert_eq!(found, whole, "find_iter {}", shown());
    let found: Vec<Spans> = ours
        .captures_iter(hay)
        .map(|c| (0..ours.group_len()).map(|i| c.get(i).map(span)).collect())
        .collect();
    assert_eq!(found, all, "captures_iter {}", shown());

    // From any place, held at it, and held to the end as well.
    let ended = regex(&format!(r"(?:{pattern})\z"));
    for from in (0..hay.len()).step_by(1 + hay.len() / 8).chain([hay.len()]) {
        let from_here = |re: &Regex, held: bool| {
            let found = re.captures_at(hay, from).map(|c| groups(&c));
            found.filter(|m| !held || m[0].is_some_and(|m| m.0 == from))
        };
        for (hold, want) in [
            (Hold::Anywhere, from_here(&theirs, false)),
            (Hold::Start, from_here(&theirs, true)),
            (Hold::Whole, from_here(&ended, true)),
        ] {
            let mut spans = vec![None; ours.group_len()];
            let found = ours.try_spans_at(hay, from, hold, &mut spans);
            let found = found.expect("no backtracking");
            let got = found.then(|| spans.into_iter().map(|g| g.map(span)).collect());
            assert_eq!(got, want, "{hold:?} from {from} {}", shown());

            let group0 = want.map(|m| m[0]);
            let mut one = [None];
            let found = ours.try_spans_at(hay, from, hold, &mut one);
            let got = found.expect("no backtracking").then(|| one[0].map(span));
            assert_eq!(got, group0, "one slot, {hold:?} from {from} {}", shown());
            let found = ours.try_spans_at(hay, from, hold, &mut []);
            assert_eq!(
                found.expect("no backtracking"),
                group0.is_some(),
                "no slot, {hold:?} from {from} {}",
                shown()
            );
        }
    }

    for hold in [Hold::Anywhere, Hold::Start, Hold::Whole] {
        let found = ours.try_spans_at(hay, hay.len() + 1, hold, &mut []);
        assert_eq!(found.ok(), Some(false), "{hold:?} past the end {}", shown());
    }

    let stand_in = StandIn::new(&pattern).crlf(crlf).build();
    let stand_in = stand_in.expect("the stand-in reads it");
    assert_eq!(stand_in.is_match(hay), first.is_some(), "{}", shown());
    let found: Vec<Spans> = stand_in
        .captures_iter(hay)
        .map(|c| c.iter().map(|g| g.map(|g| (g.start(), g.end()))).collect())
        .collect();
    assert_eq!(found, all, "the stand-in {}", shown());

    // Python and PCRE2 read `$` before a last `\n` too, and `\s` and case by their own tables.
    if !crlf
        && !pattern.starts_with("(?m)")
        && !pattern.contains(['$', 'k', 's', 'W', 'S', 'w', 'd', '\u{e9}'])
        && let Ok(text) = str::from_utf8(hay)
        && theirs.find(b"").is_none()
    {
        for dialect in [Dialect::Python, Dialect::Pcre] {
            match StrMatcher::builder().dialect(dialect).build(&pattern) {
                Ok(ours) => {
                    let found: Vec<_> = ours.find_iter_str(text).map(span).collect();
                    assert_eq!(found, whole, "{dialect:?} {}", shown());
                }
                Err(e) => assert!(
                    REFUSED
                        .iter()
                        .any(|&(d, part)| d == dialect && pattern.contains(part)),
                    "{dialect:?} refuses {}: {e}",
                    shown()
                ),
            }
        }
    }
});
