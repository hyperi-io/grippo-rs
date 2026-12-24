// Project:   grippo
// File:      crates/grippo/examples/instr_syslog.rs
// Purpose:   The syslog header reader in instructions or time a call: plain, RFC 5424, Cisco and Cisco-shaped lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The `syslog` and `syslog_nopri` readers over the headers a log pipeline
//! sees, one arm each:
//!
//! - `plain3164`, `rfc5424`: the two standard headers with a PRI.
//! - `cisco`: IOS, IOS XR and relay headers, which carry Cisco evidence, read
//!   with `cisco: true`.
//! - `shaped-no-evidence`: headers that open like a Cisco one with no clock
//!   marker or `%CODE:` after, so they read as plain RFC 3164. The
//!   `shaped-cisco-on` arm reads the same lines with `cisco: true`.
//! - `no-timestamp`: PRI lines with no timestamp, and a non-syslog line.
//! - `nopri-lines`, `plain-through-nopri`: the no-PRI reader over a mixed set
//!   and over the plain set.
//!
//! It builds against any tree with the syslog reader, so one file measures a
//! base against a change, and a tree that reads a line differently stops at its
//! frozen answer. Run `instr_syslog plain3164 200000` under `perf stat -e
//! instructions:u`, or `scripts/bench_optimised.py instr_syslog --instructions`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

#[path = "common/answers.rs"]
mod answers;

use answers::Answers;
use grippo::format;
use grippo::parse::{Fields, ParseConfig, ParsePlan};
use instr::{Arm, Iteration};

const PLAIN: &[&str] = &[
    "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8",
    "<13>Feb  5 17:32:18 10.0.0.99 Use the BFG!",
    "<165>Aug 24 05:34:00 CST 1987 mymachine myproc[10]: %% It's time to make the do-nuts.",
    "<38>Mar 15 08:00:01 web-01 sshd[1234]: Accepted publickey for deploy from 10.10.1.5 port 52814 ssh2",
    "<30>Nov  6 08:01:02 gw01 kernel: [BLOCK] IN=eth0 OUT= SRC=198.51.100.26 DST=10.0.0.1 PROTO=TCP",
    "<86>Jan 15 09:00:01 relay01 cron[77]: (root) CMD (run-parts /etc/cron.hourly)",
];
const RFC5424: &[&str] = &[
    "<165>1 2026-11-26T11:22:33.003Z host app 1234 ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"Application\" eventID=\"1011\"] An application event log entry",
    "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - BOM'su root' failed for lonvick on /dev/pts/8",
    "<134>1 2024-03-15T02:10:01.000Z firewall-01 kernel - - - IN=eth0 OUT= SRC=198.51.100.26 DST=10.0.0.1 PROTO=TCP DPT=22 SYN",
    "<165>1 2026-11-26T11:22:33.003Z host app - ID47 [a@1 k=\"v\"][b@2 x=\"y\"] message",
];
const CISCO: &[&str] = &[
    "<189>81: *Mar  1 00:04:11.123: %SYS-5-CONFIG_I: Configured from console by console",
    "<187>Dec 28 2008 16:49:07 router1 %LINK-3-UPDOWN: Interface down",
    "<189>router1: *Nov 14 08:30:56.699: %LINK-5-CHANGED: Interface Gi2, changed state to down",
    "<189>24: 000024: *Mar  1 00:04:11.123: %SYS-5-CONFIG_I: Configured from console",
    "<189>RP/0/0/CPU0:router:Nov 28 23:56:53.826 : config[65710]: %SYS-5-CONFIG_I : Configured from console",
    "<189>326: ROUTER-TEST TELNETD_[65778]: %IP-TELNETD-3-ERR_CONNECT : Failed to obtain a VTY",
    "<189>Mar  1 00:04:11.123 UTC: %SYS-5-CONFIG_I: Configured from console by console",
];
const SHAPED: &[&str] = &[
    "<34>su: Nov 14 08:30:56 login failed",
    "<34>326: failed sshd[123]: authentication failure",
    "<34>24: 000024: Mar  1 00:04:11 sw1 sshd[1]: accepted",
    "<34>router1: Nov 14 08:30:56 login failed for admin from 10.0.0.1",
];
const NO_TIMESTAMP: &[&str] = &[
    "<14>Application started successfully",
    "<13>disk almost full on /dev/sda1",
    "<30>service restarted after a crash",
    "<14>Application: started successfully",
];
const NOPRI: &[&str] = &[
    "Mar 15 08:00:01 web-01 sshd[1234]: Accepted publickey for deploy from 10.10.1.5",
    "Nov  6 08:01:02 gw01 kernel: [BLOCK] IN=eth0 OUT= SRC=198.51.100.26",
    "Jan 15 2024 09:00:01 fw-01 sshd[1]: a year after the day",
    "not syslog at all, just text",
    "{\"a\":1,\"b\":\"two\"}",
    "12:30:45 host app[1]: hello",
];

/// `chain` with the Cisco forms on, or without them where the reader has no
/// setting for it.
fn cisco_plan(chain: &str) -> ParsePlan {
    let formats = format::Formats::stock();
    let config: Result<ParseConfig, _> = serde_json::from_value(
        serde_json::json!({"chain": chain, "settings": {"syslog": {"cisco": true}}}),
    );
    config
        .ok()
        .and_then(|config| ParsePlan::compile(&config, &formats).ok())
        .unwrap_or_else(|| ParsePlan::from_chain(chain, &formats).unwrap())
}

/// Each arm's status, names, values and hints over its lines. The two `shaped` arms share a
/// figure, because a Cisco-shaped line with no evidence reads as plain.
const ANSWERS: [(&str, u64); 8] = [
    ("plain3164", 0x341f_ad34_c78f_3757),
    ("rfc5424", 0x663e_7d3d_63c3_6663),
    ("cisco", 0x80c7_363c_a627_d299),
    ("shaped-no-evidence", 0x8cdd_ab44_ce81_2a84),
    ("shaped-cisco-on", 0x8cdd_ab44_ce81_2a84),
    ("no-timestamp", 0x23f2_2821_6f63_2458),
    ("nopri-lines", 0xb05f_4f07_f083_2cfc),
    ("plain-through-nopri", 0x341f_ad34_c78f_3757),
];

fn held(name: &str, plan: &ParsePlan, lines: &[&str]) {
    let mut scratch = plan.scratch();
    let mut answers = Answers::default();
    for line in lines {
        let mut fields = Fields::new();
        let status = plan
            .parse_with(line.as_bytes(), &mut scratch, &mut fields)
            .status();
        answers.add(format!("{status:?}").as_bytes());
        for (field, v) in fields.iter() {
            answers.add(field.as_bytes());
            answers.add(&v.bytes);
            answers.add(format!("{:?}", v.hint).as_bytes());
        }
    }
    let want = ANSWERS.iter().find(|(arm, _)| *arm == name);
    answers.held(name, want.map_or(0, |&(_, figure)| figure));
}

fn arm(name: &'static str, chain: &'static str, lines: &'static [&'static str]) -> Arm {
    arm_with(name, lines, move || {
        ParsePlan::from_chain(chain, &format::Formats::stock()).unwrap()
    })
}

fn arm_with(
    name: &'static str,
    lines: &'static [&'static str],
    plan: impl Fn() -> ParsePlan + 'static,
) -> Arm {
    Arm::new(name, move || {
        let plan = plan();
        held(name, &plan, lines);
        let mut scratch = plan.scratch();
        let iteration: Iteration = Box::new(move |i| {
            let mut fields = Fields::new();
            plan.parse_with(lines[i % lines.len()].as_bytes(), &mut scratch, &mut fields);
            fields.len() as u64
        });
        iteration
    })
}

fn main() -> ExitCode {
    let arms = vec![
        arm("plain3164", "syslog", PLAIN),
        arm("rfc5424", "syslog", RFC5424),
        arm_with("cisco", CISCO, || cisco_plan("syslog")),
        arm("shaped-no-evidence", "syslog", SHAPED),
        arm_with("shaped-cisco-on", SHAPED, || cisco_plan("syslog")),
        arm("no-timestamp", "syslog", NO_TIMESTAMP),
        arm("nopri-lines", "syslog_nopri", NOPRI),
        arm("plain-through-nopri", "syslog_nopri", PLAIN),
    ];
    instr::run("instr_syslog", &arms)
}
