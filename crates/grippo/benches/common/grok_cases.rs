// Project:   grippo
// File:      crates/grippo/benches/common/grok_cases.rs
// Purpose:   The grok bench's patterns, each with a line it matches and one it fails late on
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Shared by `benches/grok.rs` and `examples/instr_grok_list.rs`, so the
//! Criterion rows and the instruction arms read the same lines.

/// A pattern, a line it matches, and a line that fails late.
pub struct Case {
    pub name: &'static str,
    pub pattern: &'static str,
    pub hit: &'static [u8],
    pub late_miss: &'static [u8],
}

/// A line that shares nothing with any pattern.
pub const OTHER: &[u8] =
    br#"{"ts":"2026-11-27T08:00:00Z","level":"info","msg":"cache warm","n":42}"#;

/// The patterns, each beside its two lines.
pub const CASES: &[Case] = &[
    Case {
        // The access line is after Apache's example: <https://httpd.apache.org/docs/2.4/logs.html>.
        name: "combined_apache",
        pattern: "%{COMBINEDAPACHELOG}",
        hit: br#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)""#,
        late_miss: br#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" OK 2326"#,
    },
    Case {
        name: "syslog_line",
        pattern: "%{SYSLOGLINE}",
        hit: b"Nov 27 08:00:01 host01 sshd[1234]: Accepted publickey for alice from 10.0.0.5 port 50522 ssh2",
        late_miss: b"Nov 27 08:00:01 host01",
    },
    Case {
        name: "iso_level_message",
        pattern: "^%{TIMESTAMP_ISO8601:ts} %{LOGLEVEL:level} %{GREEDYDATA:msg}",
        hit: b"2026-11-27T08:00:00.123+11:00 INFO request_id=req_abc123 user=alice action=login src=10.0.0.1",
        late_miss: b"2026-11-27T08:00:00.123+11:00 chatty request_id=req_abc123",
    },
    Case {
        name: "cisco_fw_106023",
        pattern: "%{CISCOFW106023}",
        hit: br#"Deny tcp src outside:192.0.2.10/41200 dst inside:10.1.2.3/443 by access-group "OUTSIDE_IN" [0x0, 0x0]"#,
        late_miss: b"Deny tcp src outside:192.0.2.10/41200 dst inside:10.1.2.3/443 by policy",
    },
    Case {
        name: "flow_pair",
        pattern: "%{IP:src}:%{INT:sport} -> %{IP:dst}:%{INT:dport} %{WORD:proto}",
        hit: b"conn 10.0.0.1:51234 -> 192.0.2.7:443 tcp bytes=1200",
        late_miss: b"conn 10.0.0.1:51234 -> 192.0.2.7 tcp bytes=1200",
    },
];
