// Project:   grippo
// File:      crates/grippo/src/sub/grok_patterns/mod.rs
// Purpose:   The common grok pattern definitions, as text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The common grok pattern definitions, one `NAME definition` line each,
//! in the order they load. Blank lines and `#` comments are skipped by
//! the reader.

#![forbid(unsafe_code)]

/// Each definition file's text, in load order.
pub const FILES: [&str; 22] = [
    include_str!("patterns/base"),
    include_str!("patterns/aws"),
    include_str!("patterns/bacula"),
    include_str!("patterns/bind"),
    include_str!("patterns/bro"),
    include_str!("patterns/exim"),
    include_str!("patterns/firewalls"),
    include_str!("patterns/haproxy"),
    include_str!("patterns/httpd"),
    include_str!("patterns/java"),
    include_str!("patterns/junos"),
    include_str!("patterns/linux-syslog"),
    include_str!("patterns/maven"),
    include_str!("patterns/mcollective"),
    include_str!("patterns/mcollective-patterns"),
    include_str!("patterns/mongodb"),
    include_str!("patterns/nagios"),
    include_str!("patterns/postgresql"),
    include_str!("patterns/rails"),
    include_str!("patterns/redis"),
    include_str!("patterns/ruby"),
    include_str!("patterns/squid"),
];
