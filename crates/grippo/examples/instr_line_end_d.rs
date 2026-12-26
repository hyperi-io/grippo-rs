// Project:   grippo
// File:      crates/grippo/examples/instr_line_end_d.rs
// Purpose:   Java-dialect `$` patterns on real log haystacks in instructions, beside fancy-regex
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! d27, d37 and d47 of the d-set in the Java dialect against fancy-regex
//! spellings, every match on all 27 haystacks an iteration.

#![allow(clippy::unwrap_used, reason = "a bench panics on a broken fixture")]

#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use grippo::strmatch::{Dialect, StrMatcher};
use instr::{Arm, Iteration};

const PATS: &[u8] = include_bytes!("line-end-data/d-pats.bin");
const HAYS: &[u8] = include_bytes!("line-end-data/d-hays.bin");

fn load(b: &[u8]) -> Vec<Vec<u8>> {
    let (mut v, mut i) = (Vec::new(), 0);
    while i < b.len() {
        let n = u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize;
        v.push(b[i + 4..i + 4 + n].to_vec());
        i += 4 + n;
    }
    v
}

fn hays() -> &'static [Vec<u8>] {
    Vec::leak(load(HAYS))
}

fn pattern(i: usize) -> &'static str {
    String::leak(String::from_utf8(load(PATS)[i].clone()).unwrap())
}

fn grippo(dialect: Dialect, p: &str) -> StrMatcher {
    StrMatcher::builder().dialect(dialect).build(p).unwrap()
}

fn spans_grippo(m: &StrMatcher, h: &[u8]) -> Vec<(usize, usize)> {
    m.find_iter(h).map(|f| (f.start, f.end)).collect()
}

fn spans_fancy(re: &fancy_regex::Regex, h: &str) -> Vec<(usize, usize)> {
    re.find_iter(h)
        .map(|f| {
            let f = f.unwrap();
            (f.start(), f.end())
        })
        .collect()
}

fn ours(name: String, i: usize, dialect: Dialect) -> Arm {
    Arm::new(name, move || -> Iteration {
        let m = grippo(dialect, pattern(i));
        let h = hays();
        Box::new(move |_| {
            let mut sum = 0;
            for hay in h {
                for f in m.find_iter(std::hint::black_box(hay)) {
                    sum += 1 + f.end as u64;
                }
            }
            sum
        })
    })
}

/// fancy-regex on one spelling of the line end, held to Java's spans on every haystack
/// but those `differs` numbers. `\Z` is PCRE's line end, so that spelling holds the PCRE arm too.
fn theirs(name: String, i: usize, spelled: &'static str, differs: &'static [usize]) -> Arm {
    Arm::new(name.clone(), move || -> Iteration {
        let re = fancy_regex::Regex::new(spelled).unwrap();
        let h: Vec<&'static str> = hays()
            .iter()
            .map(|x| std::str::from_utf8(x).unwrap())
            .collect();
        let java = grippo(Dialect::Java, pattern(i));
        let differ: Vec<usize> = h
            .iter()
            .enumerate()
            .filter(|(_, x)| spans_fancy(&re, x) != spans_grippo(&java, x.as_bytes()))
            .map(|(j, _)| j)
            .collect();
        assert_eq!(differ, differs, "{name} {spelled:?}");
        if name.ends_with("-z") {
            let pcre = grippo(Dialect::Pcre, pattern(i));
            let same = |x: &&str| spans_fancy(&re, x) == spans_grippo(&pcre, x.as_bytes());
            assert_eq!(h.iter().find(|x| !same(x)), None, "d{i}-pcre");
        }
        Box::new(move |_| {
            let mut sum = 0;
            for hay in &h {
                for f in re.find_iter(std::hint::black_box(hay)) {
                    sum += 1 + f.unwrap().end() as u64;
                }
            }
            sum
        })
    })
}

fn main() -> ExitCode {
    let spellings: [(usize, [&'static str; 3]); 3] = [
        (
            27,
            [
                r"(?i)^\s*(==|!=|[<>]=?|after|since|before|until)?\s*(.+?)\s*$",
                r"(?i)^\s*(==|!=|[<>]=?|after|since|before|until)?\s*(.+?)\s*(?m:$)",
                r"(?i)^\s*(==|!=|[<>]=?|after|since|before|until)?\s*(.+?)\s*\Z",
            ],
        ),
        (
            37,
            [
                r"([^=]+)=([^;]+)(;|$)",
                r"([^=]+)=([^;]+)(;|(?m:$))",
                r"([^=]+)=([^;]+)(;|\Z)",
            ],
        ),
        (
            47,
            [
                r"^[^,]+(?:,[^,]+)*$",
                r"^[^,]+(?:,[^,]+)*(?m:$)",
                r"^[^,]+(?:,[^,]+)*\Z",
            ],
        ),
    ];
    let mut arms = Vec::new();
    for (i, spelled) in spellings {
        assert_eq!(pattern(i), spelled[0], "d{i}");
        arms.push(ours(format!("d{i}-java"), i, Dialect::Java));
        arms.push(ours(format!("d{i}-pcre"), i, Dialect::Pcre));
        for (tag, s) in ["fancy", "fancy-m", "fancy-z"].into_iter().zip(spelled) {
            let differs: &[usize] = match (i, tag) {
                (27, "fancy-m") => &[7, 10],
                (27, _) => &[10],
                _ => &[],
            };
            arms.push(theirs(format!("d{i}-{tag}"), i, s, differs));
        }
    }
    instr::run("instr_line_end_d", &arms)
}
