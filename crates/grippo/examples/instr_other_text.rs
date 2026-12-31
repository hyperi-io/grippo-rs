// Project:   grippo
// File:      crates/grippo/examples/instr_other_text.rs
// Purpose:   Calls on text their pattern or format isn't written for, in instructions
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One iteration reads one input:
//!
//! - `lookahead` and `backreference`: whether a chapter of a novel has a match, and where the
//!   first one is, for `\w+(?=:)` and `(\w)\1`. Both are in its first lines.
//! - `list-json`: a grok list of the access, syslog and `key=value ` patterns on a line of JSON.
//! - `properties-json`: a JSON file as `.properties`, which finds most of its keys more than once.
//! - `s3-json`: a JSON file as an S3 access log, which it isn't.
//! - `s3-line`: an S3 access log line, the one row whose text is what its format is written for.
//! - `kv-csv`: a line of CSV as `key=value` pairs.
//!
//! Run `instr_other_text list-json 200000` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_other_text --features
//! backtracking,grok,format-cloud,format-ini,format-kv`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]
#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "a grok pattern names its captures in braces"
)]

#[path = "common/answers.rs"]
mod answers;
#[path = "common/count.rs"]
mod count;
#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use answers::Answers;
use count::{Collect, Count};
use grippo::format::cloud::CloudLog;
use grippo::format::ini::{Ini, IniSyntax};
use grippo::format::kv::Kv;
use grippo::grok::Grok;
use grippo::parse::Parser;
use grippo::strmatch::{Dialect, StrMatcher};
use grippo_testkit::corpus;
use instr::{Arm, Iteration};

fn chapters() -> Vec<String> {
    let chapter = |n| {
        let path = format!("src/epub/text/chapter-{n}.xhtml");
        String::from_utf8(corpus::file_bytes(
            "standardebooks-pride-and-prejudice",
            &path,
        ))
        .unwrap()
    };
    (1..=3).map(chapter).collect()
}

fn files(tag: &str) -> Vec<Vec<u8>> {
    corpus::files(tag).map(|(_, _, bytes)| bytes).collect()
}

fn lines(tag: &str) -> Vec<Vec<u8>> {
    let files = files(tag);
    let lines = files.iter().flat_map(|f| corpus::lines(f));
    lines.map(|(_, line)| line.to_vec()).collect()
}

/// Searches each chapter for `pattern`, whose first matches add to `want`.
fn search(name: &str, pattern: &'static str, want: u64) -> Arm {
    let held = name.to_owned();
    Arm::new(name, move || {
        let builder = StrMatcher::builder().dialect(Dialect::Pcre);
        let matcher = builder.backtracking(true).build(pattern).unwrap();
        let (chapters, mut answers) = (chapters(), Answers::default());
        for text in &chapters {
            assert!(matcher.is_match_str(text));
            answers.add(format!("{:?}", matcher.find_str(text)).as_bytes());
        }
        answers.held(&held, want);
        let iteration: Iteration = Box::new(move |i| {
            let text = &chapters[i % chapters.len()];
            let found = matcher.find_str(text).map_or(0, |m| m.end as u64);
            found + u64::from(matcher.is_match_str(text))
        });
        iteration
    })
}

/// Reads each of `inputs`, whose fields and refusals add to `want`.
fn read<P: Parser + 'static>(
    name: &str,
    parser: fn() -> P,
    inputs: fn() -> Vec<Vec<u8>>,
    want: u64,
) -> Arm {
    let held = name.to_owned();
    Arm::new(name, move || {
        let (parser, inputs) = (parser(), inputs());
        let mut answers = Answers::default();
        for input in &inputs {
            let mut out = Collect::default();
            answers.add(format!("{:?}", parser.parse(input, &mut out)).as_bytes());
            for (key, value, _) in &out.0 {
                answers.add(key.as_bytes());
                answers.add(value);
            }
        }
        answers.held(&held, want);
        let iteration: Iteration = Box::new(move |i| {
            let mut out = Count::default();
            let read = parser.parse(&inputs[i % inputs.len()], &mut out);
            out.0 + u64::from(read.is_ok())
        });
        iteration
    })
}

fn list() -> Grok {
    let list = Grok::builder("grok:list").pattern("%{COMBINEDAPACHELOG}");
    let list = list
        .pattern("%{SYSLOGLINE}")
        .pattern("%{WORD:k}=%{DATA:v} ");
    list.build().unwrap()
}

/// Every field and refusal of each arm's inputs.
const LIST: u64 = 0x1189_7ef8_b1a6_0795;
const PROPERTIES: u64 = 0xfe23_227f_5e54_5549;
const S3: u64 = 0x6fe4_5ade_18a4_b165;
const S3_READ: u64 = 0x7259_bc9e_9e03_e187;
const KV: u64 = 0xa7a0_f495_c06a_5527;

/// The first example record on AWS's "Amazon S3 server access log format" page.
const S3_LINE: &[u8] = b"79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be amzn-s3-demo-bucket1 [06/Feb/2019:00:00:38 +0000] 192.0.2.3 79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be 3E57427F3EXAMPLE REST.GET.VERSIONING - \"GET /amzn-s3-demo-bucket1?versioning HTTP/1.1\" 200 - 113 - 7 - \"-\" \"S3Console/0.4\" - s9lzHYrFp76ZVxRcpX9+5cjAnEH2ROuNkd2BHfIa6UkFVdtjf5mKR3/eTPFvsiP/XV/VLi31234= SigV4 ECDHE-RSA-AES128-GCM-SHA256 AuthHeader amzn-s3-demo-bucket1.s3.us-west-1.amazonaws.com TLSV1.2 arn:aws:s3:us-west-1:123456789012:accesspoint/example-AP Yes us-east-1";

fn main() -> ExitCode {
    let properties = || Ini::new(IniSyntax::Properties);
    let arms = vec![
        search("lookahead", r"\w+(?=:)", 0xd4d2_b659_9bf8_b650),
        search("backreference", r"(\w)\1", 0x9ab0_393e_e226_e5b8),
        read("list-json", list, || lines("docker-json"), LIST),
        read(
            "properties-json",
            properties,
            || files("audit-json"),
            PROPERTIES,
        ),
        read("s3-json", CloudLog::aws_s3, || files("audit-json"), S3),
        read(
            "s3-line",
            CloudLog::aws_s3,
            || vec![S3_LINE.to_vec()],
            S3_READ,
        ),
        read("kv-csv", Kv::default, || lines("csv"), KV),
    ];
    instr::run("instr_other_text", &arms)
}
