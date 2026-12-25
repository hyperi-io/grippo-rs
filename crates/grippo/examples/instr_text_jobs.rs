// Project:   grippo
// File:      crates/grippo/examples/instr_text_jobs.rs
// Purpose:   White space, `${NAME}` and code names against what people write today
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! An arm is `JOB-SIZE-SIDE`, and one iteration reads one text of about `SIZE` characters:
//!
//! - `space`: the raw lines of three chapters of prose, indents and line ends in them.
//! - `clean`: the same text with nothing to change.
//! - `greek`: a pangram, every letter past ASCII.
//! - `vars`: templates and dotenv lines with a reference that has a value.
//! - `snake`: field names of audit logs in Pascal case, written in snake case.
//! - `kept`: the same names in snake case already.
//! - `camel`: the same names from snake to camel case.
//!
//! With `format-kv`, `pairs-firewall` and `pairs-logfmt` read each line of real `key=value` logs
//! into a list of keys and values.
//!
//! Run `instr_text_jobs space-100-grippo 200000` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py instr_text_jobs --instructions`.

#[path = "common/answers.rs"]
mod answers;
#[path = "common/instr.rs"]
mod instr;

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::process::ExitCode;
use std::rc::Rc;

use grippo::text;
use grippo_testkit::corpus;
use heck::{ToLowerCamelCase, ToPascalCase, ToSnakeCase};
use instr::{Arm, Iteration};
use regex::{Captures, Regex};

const SIZES: [usize; 3] = [10, 100, 1_000];

/// Texts of `size` characters cut from `whole`, one after another.
fn windows(whole: &str, size: usize) -> Vec<String> {
    let chars: Vec<char> = whole.chars().collect();
    let windows = chars.chunks_exact(size).take(256);
    windows.map(|w| w.iter().collect()).collect()
}

fn prose() -> String {
    (1..=3)
        .map(|n| format!("src/epub/text/chapter-{n}.xhtml"))
        .map(|path| corpus::file_bytes("standardebooks-pride-and-prejudice", &path))
        .map(|bytes| String::from_utf8(bytes).unwrap_or_default())
        .collect()
}

fn hand_join(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn clean(size: usize) -> Vec<String> {
    windows(&hand_join(&prose()), size)
        .into_iter()
        .filter(|w| w.trim() == w)
        .collect()
}

fn greek(size: usize) -> Vec<String> {
    let line = "Ξεσκεπάζω την ψυχοφθόρα βδελυγμία.\n  ";
    windows(&line.repeat(size), size)
}

/// Texts of `size` characters around each `$` of the templates that has a value.
fn templates(size: usize) -> Vec<String> {
    let mut out = Vec::new();
    for (_, _, bytes) in corpus::files("env-templates") {
        let text = String::from_utf8_lossy(&bytes);
        for (at, _) in text.match_indices('$') {
            let from = text.floor_char_boundary(at.saturating_sub(size / 3));
            let to = text.ceil_char_boundary((from + size).min(text.len()));
            out.push(text[from..to].to_owned());
        }
    }
    out.retain(|t| t.len() >= size && by_shellexpand(t) != *t);
    out
}

/// A value for a plain name, as an environment has one.
fn value(name: &str) -> Option<&'static str> {
    (!name.contains(':')).then_some("ap-southeast-2")
}

/// What a side is called and its reading of one text.
type Side = (&'static str, Rc<dyn for<'a> Fn(&'a str) -> Cow<'a, str>>);

/// The arms of one job at one size, each side's answers held to grippo's. The `clean` and
/// `kept` texts have nothing to change, and at least one text of any other job has.
fn sides(job: &str, inputs: &[String], sides: Vec<Side>) -> Vec<Arm> {
    let mut changed = 0;
    for text in inputs {
        let want = sides[0].1(text);
        changed += usize::from(want != text.as_str());
        for (name, read) in &sides {
            assert_eq!(read(text), want, "{job}-{name} on {text:?}");
        }
    }
    let idle = job.starts_with("clean") || job.starts_with("kept");
    assert_eq!(
        changed == 0,
        idle,
        "{job} changes {changed} of {} texts",
        inputs.len()
    );
    let arms = sides.into_iter().map(|(name, read)| {
        arm(format!("{job}-{name}"), inputs, move |t| {
            read(t).len() as u64
        })
    });
    arms.collect()
}

/// An arm that reads one of `inputs` each iteration.
fn arm(name: String, inputs: &[String], read: impl Fn(&str) -> u64 + Clone + 'static) -> Arm {
    let inputs = inputs.to_vec();
    Arm::new(name, move || {
        let (inputs, read) = (inputs.clone(), read.clone());
        let iteration: Iteration = Box::new(move |i| read(&inputs[i % inputs.len()]));
        iteration
    })
}

#[allow(
    clippy::expect_used,
    reason = "a pattern below that doesn't build stops the bench"
)]
fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("a pattern that builds")
}

fn space_arms(size: usize) -> Vec<Arm> {
    let mut arms = Vec::new();
    let texts = [
        ("space", windows(&prose(), size)),
        ("clean", clean(size)),
        ("greek", greek(size)),
    ];
    for (job, inputs) in texts {
        let runs = regex(r"\s+");
        arms.extend(sides(
            &format!("{job}-{size}"),
            &inputs,
            vec![
                ("grippo", Rc::new(text::collapse_whitespace)),
                ("join", Rc::new(|t| hand_join(t).into())),
                (
                    "push",
                    Rc::new(|t| {
                        let mut out = String::with_capacity(t.len());
                        for word in t.split_whitespace() {
                            if !out.is_empty() {
                                out.push(' ');
                            }
                            out.push_str(word);
                        }
                        out.into()
                    }),
                ),
                ("regex", Rc::new(move |t| runs.replace_all(t.trim(), " "))),
            ],
        ));
    }
    arms
}

fn by_regex<'t>(both: &Regex, text: &'t str) -> Cow<'t, str> {
    both.replace_all(text, |c: &Captures<'_>| {
        let name = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
        value(name).unwrap_or(&c[0]).to_owned()
    })
}

fn by_shellexpand(text: &str) -> Cow<'_, str> {
    shellexpand::env_with_context_no_errors(text, value)
}

fn vars_arms(size: usize) -> Vec<Arm> {
    let both = regex(r"\$(?:\{([^${}]+)\}|([A-Za-z_][A-Za-z0-9_]*))");
    // shellexpand puts a default in place of `${A:-b}` and takes `$$`, so only the texts it and
    // the regex read alike are timed.
    let mut inputs = templates(size);
    inputs.retain(|t| by_shellexpand(t) == by_regex(&both, t));
    sides(
        &format!("vars-{size}"),
        &inputs,
        vec![
            ("grippo", Rc::new(|t| text::expand_vars(t, value))),
            ("shellexpand", Rc::new(by_shellexpand)),
            ("regex", Rc::new(move |t| by_regex(&both, t))),
        ],
    )
}

/// Field names of real audit logs in Pascal case, joined up to `size` characters.
fn field_names(size: usize) -> Vec<String> {
    let mut found = BTreeSet::new();
    corpus::for_each_record("audit-json", |r| {
        let text = String::from_utf8_lossy(r.bytes);
        let fields = text.split('"').filter(|f| f.to_snake_case().contains('_'));
        let plain = fields.filter(|f| f.bytes().all(|b| b.is_ascii_alphabetic()) && f.len() < 24);
        found.extend(plain.map(ToPascalCase::to_pascal_case));
    });
    let found: Vec<String> = found.into_iter().collect();
    let long = |i: usize| {
        let mut name = String::new();
        for more in found.iter().cycle().skip(i * 7).step_by(3) {
            if !name.is_empty() && name.len() + more.len() > size {
                break;
            }
            name.push_str(more);
        }
        name
    };
    (0..256).map(long).collect()
}

fn name_arms(size: usize) -> Vec<Arm> {
    let pascal = field_names(size);
    let snake: Vec<String> = pascal.iter().map(|n| n.to_snake_case()).collect();
    let to_snake = || -> Vec<Side> {
        vec![
            ("grippo", Rc::new(text::to_snake_case)),
            ("heck", Rc::new(|t| t.to_snake_case().into())),
        ]
    };
    let to_camel: Vec<Side> = vec![
        ("grippo", Rc::new(text::to_camel_case)),
        ("heck", Rc::new(|t| t.to_lower_camel_case().into())),
    ];
    let mut arms = sides(&format!("snake-{size}"), &pascal, to_snake());
    arms.extend(sides(&format!("kept-{size}"), &snake, to_snake()));
    arms.extend(sides(&format!("camel-{size}"), &snake, to_camel));
    arms
}

/// The lines of `key=value` logs both sides read alike, whose pairs a call returns.
#[cfg(feature = "format-kv")]
fn pairs_arms() -> Vec<Arm> {
    use answers::Answers;
    use grippo::format::kv::Kv;

    type Pairs<'a> = Vec<(String, Cow<'a, str>)>;

    fn ours<'a>(kv: &Kv, line: &'a str) -> Pairs<'a> {
        kv.pairs(line).map_or_default(Iterator::collect)
    }
    fn theirs<'a>(pattern: &Regex, line: &'a str) -> Pairs<'a> {
        let one = |c: Captures<'_>| {
            let value = c.get(2).or_else(|| c.get(3)).map_or("", |m| m.as_str());
            (c[1].to_owned(), value.to_owned().into())
        };
        pattern.captures_iter(line).map(one).collect()
    }
    fn total(pairs: &Pairs<'_>) -> u64 {
        pairs.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum()
    }
    let mut arms = Vec::new();
    let mut firewall = Vec::new();
    for kind in ["benign/fortigate_normal", "malicious/fortigate_attack"] {
        let bytes = corpus::file_bytes("logtriage", &format!("samples/fortigate/{kind}.log"));
        firewall.extend(corpus::lines(&bytes).map(|(_, line)| line.to_vec()));
    }
    let mut logfmt = Vec::new();
    corpus::for_each_record("logfmt", |r| logfmt.push(r.bytes.to_vec()));
    // Both sides pick the lines, so a figure of the ones they pick says when that moves.
    for (job, lines, picked) in [
        ("firewall", firewall, 0x0454_a35f_15c2_8c0f),
        ("logfmt", logfmt, 0x66af_8050_48d9_ae47),
    ] {
        let kv = Rc::new(Kv::default());
        let pattern = regex(r#"([\w.-]+)=(?:"([^"]*)"|([^\s"]*))"#);
        let read = |line| String::from_utf8(line).ok();
        let mut inputs: Vec<String> = lines.into_iter().filter_map(read).collect();
        inputs.retain(|t| {
            let pairs = ours(&kv, t);
            !pairs.is_empty() && pairs == theirs(&pattern, t)
        });
        inputs.truncate(1_000);
        let mut answers = Answers::default();
        for line in &inputs {
            answers.add(line.as_bytes());
        }
        answers.held(job, picked);
        arms.push(arm(format!("pairs-{job}-grippo"), &inputs, move |t| {
            total(&ours(&kv, t))
        }));
        arms.push(arm(format!("pairs-{job}-regex"), &inputs, move |t| {
            total(&theirs(&pattern, t))
        }));
    }
    arms
}

fn main() -> ExitCode {
    instr::run_lazy("instr_text_jobs", |mode| {
        let wants = |job: &str| mode.is_none_or(|m| m.starts_with(job));
        let mut arms = Vec::new();
        for size in SIZES {
            if ["space", "clean", "greek"].iter().any(|job| wants(job)) {
                arms.extend(space_arms(size));
            }
            if wants("vars") {
                arms.extend(vars_arms(size));
            }
            if ["snake", "kept", "camel"].iter().any(|job| wants(job)) {
                arms.extend(name_arms(size));
            }
        }
        #[cfg(feature = "format-kv")]
        if wants("pairs") {
            arms.extend(pairs_arms());
        }
        arms
    })
}
