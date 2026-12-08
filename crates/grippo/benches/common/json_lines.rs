// Project:   grippo
// File:      crates/grippo/benches/common/json_lines.rs
// Purpose:   The generated JSON lines the lines bench and its instruction counts read
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![allow(dead_code, reason = "each target uses its own lines")]

/// A flat record of the numbers a metrics line holds: fractions, an exponent,
/// a 12-digit count and an id past `i64`.
pub fn measures(n: usize) -> String {
    format!(
        r#"{{"ts":"2026-11-28T09:30:{:02}.123Z","host":"web{}","took":{}.{:03},"ratio":0.{:02},"load":{}.5e-3,"bytes":{},"id":{},"status":{},"msg":"request served from cache"}}"#,
        n % 60,
        n % 7,
        n % 90,
        n % 1000,
        n % 100,
        1 + n % 9,
        100_000_000_000 + n,
        u64::MAX - n as u64,
        200 + n % 5
    )
}

/// A record about `bytes` long: top-level scalars only, or with nested
/// objects and an array. The message takes up the rest.
pub fn record(bytes: usize, nested: bool, n: usize) -> String {
    let head = if nested {
        format!(
            r#"{{"ts":"2026-11-28T09:30:{:02}.123Z","level":"info","http":{{"method":"GET","status":{},"headers":{{"ua":"curl/8.11","host":"api.example.com"}}}},"user":{{"id":{n},"name":"user{n}"}},"tags":["edge","prod"],"msg":""#,
            n % 60,
            200 + n % 5
        )
    } else {
        format!(
            r#"{{"ts":"2026-11-28T09:30:{:02}.123Z","level":"info","host":"web{}","n":{n},"ok":true,"msg":""#,
            n % 60,
            n % 7
        )
    };
    let words = [
        "request", "served", "cache", "upstream", "ok", "slow", "retry",
    ];
    let mut msg = String::new();
    let mut i = n;
    while head.len() + msg.len() + 2 < bytes {
        msg.push_str(words[i % words.len()]);
        msg.push(' ');
        i += 3;
    }
    msg.truncate(bytes.saturating_sub(head.len() + 2).max(1));
    format!(r#"{head}{msg}"}}"#)
}

/// The nested 256-byte records, each cut to its first 192 bytes, so none
/// parses.
pub fn cut_short() -> Vec<String> {
    (0..100)
        .map(|n| {
            let mut line = record(256, true, n);
            line.truncate(192);
            line
        })
        .collect()
}
