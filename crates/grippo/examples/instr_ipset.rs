// Project:   grippo
// File:      crates/grippo/examples/instr_ipset.rs
// Purpose:   A network list's membership test as an IpSet, against the hand-written walk
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Sixteen addresses from Elastic's integration tests, one an iteration, each
//! read from its text and tested against three lists: `typical`
//! (`private`, `loopback` and `192.0.2.0/24`), `names` (the eight range names
//! opencanary's pipeline lists) and `long` (100 disjoint `/24` networks).
//! Each list runs these arms:
//!
//! - `set`: `IpSet` built once, then `contains`.
//! - `hand`: a hand-written matcher taken from a consumer, which matches each
//!   name by std's predicates and parses each CIDR on every call.
//! - `build`: `IpSet` built for the one address, as when each record brings
//!   its own list.
//!
//! Run `scripts/bench_optimised.py --instructions instr_ipset --features field`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;

use std::hint::black_box;
use std::net::IpAddr;
use std::process::ExitCode;

use grippo::ip::IpSet;
use instr::{Arm, Iteration};

const ADDRESSES: [&str; 16] = [
    "10.0.1.20",
    "67.43.156.15",
    "127.0.0.1",
    "169.254.180.25",
    "1.128.0.10",
    "175.16.199.1",
    "192.168.197.134",
    "89.160.20.182",
    "255.255.255.255",
    "0.0.0.0",
    "192.0.2.80",
    "203.0.113.50",
    "fe80::208:9bff:fef3:652b",
    "ff02::1:2",
    "2001:db8::1",
    "fd12:3456::1",
];

fn lists() -> Vec<(&'static str, Vec<&'static str>)> {
    let long = (0..100_u32).map(|i| {
        let net = format!("{}.{}.{}.0/24", 11 + i * 2, i * 7 % 256, i * 13 % 256);
        &*Box::leak(net.into_boxed_str())
    });
    vec![
        ("typical", vec!["private", "loopback", "192.0.2.0/24"]),
        (
            "names",
            vec![
                "loopback",
                "unicast",
                "multicast",
                "interface_local_multicast",
                "link_local_unicast",
                "link_local_multicast",
                "private",
                "unspecified",
            ],
        ),
        ("long", long.collect()),
    ]
}

const fn address(i: usize) -> &'static str {
    black_box(ADDRESSES[i % ADDRESSES.len()])
}

fn main() -> ExitCode {
    let mut arms = Vec::new();
    for (name, list) in lists() {
        let entries = list.clone();
        arms.push(Arm::new(format!("set/{name}"), move || -> Iteration {
            let set = IpSet::new(&entries).expect("builds");
            Box::new(move |i| {
                u64::from(
                    address(i)
                        .parse::<IpAddr>()
                        .is_ok_and(|ip| set.contains(ip)),
                )
            })
        }));
        let entries = list.clone();
        arms.push(Arm::new(format!("hand/{name}"), move || -> Iteration {
            let entries = entries.clone();
            Box::new(move |i| u64::from(hand::ip_in_networks(address(i), black_box(&entries))))
        }));
        arms.push(Arm::new(format!("build/{name}"), move || -> Iteration {
            let entries = list.clone();
            Box::new(move |i| {
                let set = IpSet::new(black_box(&entries)).expect("builds");
                u64::from(
                    address(i)
                        .parse::<IpAddr>()
                        .is_ok_and(|ip| set.contains(ip)),
                )
            })
        }));
    }
    instr::run("instr_ipset", &arms)
}

/// A consumer's hand-written matcher, as it stands.
/// It counts 255.255.255.255 as unicast, where Elastic's network-direction docs don't.
mod hand {
    use std::net::IpAddr;

    pub fn ip_in_networks(ip: &str, networks: &[&str]) -> bool {
        let Ok(address) = ip.parse::<IpAddr>() else {
            return false;
        };
        networks.iter().any(|network| match *network {
            "loopback" => address.is_loopback(),
            "unspecified" => address.is_unspecified(),
            "multicast" => address.is_multicast(),
            "private" => match address {
                IpAddr::V4(v4) => v4.is_private(),
                IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
            },
            "link_local_unicast" => match address {
                IpAddr::V4(v4) => v4.is_link_local(),
                IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
            },
            "link_local_multicast" => match address {
                IpAddr::V4(v4) => v4.is_multicast() && v4.octets()[..3] == [224, 0, 0],
                IpAddr::V6(v6) => v6.is_multicast() && (v6.segments()[0] & 0x000f) == 2,
            },
            "interface_local_multicast" => match address {
                IpAddr::V4(_) => false,
                IpAddr::V6(v6) => v6.is_multicast() && (v6.segments()[0] & 0x000f) == 1,
            },
            "unicast" => !address.is_multicast(),
            "global_unicast" => {
                !address.is_multicast() && !address.is_loopback() && !address.is_unspecified()
            }
            "public" => !ip_in_networks(ip, &["private", "loopback", "link_local_unicast"]),
            cidr => cidr_contains(cidr, address),
        })
    }

    fn cidr_contains(cidr: &str, address: IpAddr) -> bool {
        let Some((network, bits)) = cidr.split_once('/') else {
            return cidr.parse::<IpAddr>() == Ok(address);
        };
        let Ok(bits) = bits.parse::<u32>() else {
            return false;
        };
        match (network.parse::<IpAddr>(), address) {
            (Ok(IpAddr::V4(network)), IpAddr::V4(address)) if bits <= 32 => {
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
                u32::from(network) & mask == u32::from(address) & mask
            }
            (Ok(IpAddr::V6(network)), IpAddr::V6(address)) if bits <= 128 => {
                let mask = if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits)
                };
                u128::from(network) & mask == u128::from(address) & mask
            }
            _ => false,
        }
    }
}
