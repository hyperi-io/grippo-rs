// Project:   grippo
// File:      crates/grippo/examples/grok_lines.rs
// Purpose:   Run your own lines through one grok pattern: a PGO workload and a timer
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Parses every line of a file with one grok pattern, `passes` times over,
//! and prints the hit count and ns a line. Run it on lines from your own
//! sources to train a profile-guided build, or to time one.
//!
//! ```sh
//! cargo run --release --example grok_lines --features grok -- \
//!     '^%{COMBINEDAPACHELOG}$' access.log 200
//! ```

use std::process::ExitCode;
use std::time::Instant;

use grippo::grok::Grok;
use grippo::parse::{Fields, Parsed, Parser};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(pattern), Some(path)) = (args.next(), args.next()) else {
        eprintln!("usage: grok_lines PATTERN FILE [PASSES]");
        return ExitCode::FAILURE;
    };
    let passes: usize = args.next().and_then(|p| p.parse().ok()).unwrap_or(100);
    let text = match std::fs::read(&path) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("{path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let grok = match Grok::builder("grok_lines").pattern(pattern).build() {
        Ok(grok) => grok,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let lines: Vec<&[u8]> = text
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .collect();
    let mut out = Fields::new();
    let started = Instant::now();
    let mut hits = 0_usize;
    for _ in 0..passes {
        for line in &lines {
            out.clear();
            if matches!(grok.parse(line, &mut out), Ok(p) if p != Parsed::NoMatch) {
                hits += 1;
            }
        }
    }
    let parsed = (passes * lines.len()).max(1);
    #[allow(clippy::cast_precision_loss, reason = "a line count far below 2^52")]
    let ns = started.elapsed().as_nanos() as f64 / parsed as f64;
    println!(
        "{} lines, {passes} passes, {} hits a pass, {ns:.0} ns a line",
        lines.len(),
        hits / passes.max(1)
    );
    print!("{}", grok.explain());
    ExitCode::SUCCESS
}
