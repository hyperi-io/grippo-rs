// Project:   grippo
// File:      crates/grippo/examples/common/pairs.rs
// Purpose:   Arms over key=value lines: the query strings, the parser's count and the regex walk
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use grippo::parse::Parser;
use grippo_testkit::corpus;
use regex::bytes::Regex;

use crate::count::Count;
use crate::instr::{Arm, Iteration};

/// What an arm runs on each line, giving the bytes of the values it reads.
pub type Read = Box<dyn Fn(&[u8]) -> u64>;

/// The query strings, `name=value` pairs after a `?`, of the WPT URL data and
/// of the corpus's access logs.
pub fn queries() -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    let wpt = corpus::file_bytes("wpt-url", "url/resources/urltestdata.json");
    let cases: serde_json::Value = serde_json::from_slice(&wpt).unwrap();
    for case in cases.as_array().unwrap() {
        if let Some(query) = case
            .get("search")
            .and_then(|s| s.as_str())
            .and_then(|s| s.strip_prefix('?'))
            && query.contains('=')
        {
            all.push(query.as_bytes().to_vec());
        }
    }
    corpus::for_each_record("access", |r| {
        let Some(at) = r.bytes.iter().position(|&b| b == b'?') else {
            return;
        };
        let rest = &r.bytes[at + 1..];
        let end = rest.iter().position(|&b| b == b' ' || b == b'"');
        let query = &rest[..end.unwrap_or(rest.len())];
        if query.contains(&b'=') {
            all.push(query.to_vec());
        }
    });
    all
}

/// What `parser` writes from a line, counted: a line it refuses counts what it wrote first.
pub fn counted(parser: impl Parser + 'static) -> Read {
    Box::new(move |line| {
        let mut out = Count::default();
        let _ = parser.parse(line, &mut out);
        out.0
    })
}

/// The value bytes of each `key=value` pair a regex finds on a line, bare words
/// skipped and escapes left in.
pub fn by_regex() -> Read {
    let re = Regex::new(r#"([^\s=]+)=(?:"((?:[^"\\]|\\.)*)"|(\S*))"#).unwrap();
    Box::new(move |line| {
        re.captures_iter(line)
            .map(|c| c.get(2).or_else(|| c.get(3)).map_or(0, |m| m.len() as u64))
            .sum()
    })
}

/// An arm reading the lines `lines` gives, one an iteration.
pub fn arm(
    name: &'static str,
    lines: fn() -> Vec<Vec<u8>>,
    read: impl Fn() -> Read + 'static,
) -> Arm {
    Arm::new(name, move || {
        let (lines, read) = (lines(), read());
        let total: u64 = lines.iter().map(|line| read(line)).sum();
        eprintln!("{name} reads {} lines, {total} value bytes", lines.len());
        let iteration: Iteration = Box::new(move |i| read(&lines[i % lines.len()]));
        iteration
    })
}
