// Project:   grippo
// File:      crates/grippo/examples/instr_ipset.rs
// Purpose:   A network list's membership test as an IpSet, against the hand-written walk
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Sixteen public, private and special-purpose addresses, one an iteration, each
//! read from its text and tested against four lists: `typical`
//! (`private`, `loopback` and `192.0.2.0/24`), `names` (eight range names),
//! `long` (100 disjoint `/24` networks) and `long-half`, the same with every
//! other address in one of its networks.
//! Each list runs these arms:
//!
//! - `set`: `IpSet` built once, then `contains`.
//! - `hand`: a hand-written matcher taken from a consumer, which matches each
//!   name by std's predicates and parses each CIDR on every call.
//! - `hand-parsed`: the same matcher over a list read once, the names kept and
//!   each CIDR parsed in setup.
//! - `rules`: the list read once as a test an entry, a mask for each network.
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

/// The first of the `i`th long network's addresses, `end` its last octet.
fn long_net(i: u32, end: &str) -> &'static str {
    let net = format!("{}.{}.{}.{end}", 11 + i * 2, i * 7 % 256, i * 13 % 256);
    Box::leak(net.into_boxed_str())
}

/// The addresses a list is asked about: for `long-half`, every other one is in a network,
/// from the first to the 99th.
fn addresses(list: &str) -> [&'static str; 16] {
    let mut out = ADDRESSES;
    if list == "long-half" {
        for (at, slot) in (0..).step_by(14).zip(out.iter_mut().step_by(2)) {
            *slot = long_net(at, "77");
        }
    }
    out
}

const ADDRESSES: [&str; 16] = [
    "10.7.4.21",
    "8.8.4.4",
    "127.0.0.1",
    "169.254.169.254",
    "9.9.9.9",
    "1.1.1.1",
    "192.168.40.6",
    "208.67.222.222",
    "255.255.255.255",
    "0.0.0.0",
    "192.0.2.80",
    "203.0.113.50",
    "fe80::a00:27ff:fe4e:66a1",
    "ff02::1:2",
    "2001:db8::1",
    "fd12:3456::1",
];

fn lists() -> Vec<(&'static str, Vec<&'static str>)> {
    let long: Vec<&'static str> = (0..100).map(|i| long_net(i, "0/24")).collect();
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
        ("long", long.clone()),
        ("long-half", long),
    ]
}

/// Panics unless `set` and the hand matcher give one answer for each address, in order. They
/// differ on 255.255.255.255 against the range names, which the hand matcher counts as unicast.
fn same_answers(name: &str, set: &IpSet, entries: &[&'static str]) {
    let (rules, nets) = (hand::rules(entries), hand::parsed(entries));
    for address in addresses(name) {
        let ours = address.parse::<IpAddr>().is_ok_and(|ip| set.contains(ip));
        assert_eq!(
            ours,
            hand::ip_in_rules(address, &rules),
            "{name}: {address}"
        );
        if name == "names" && address == "255.255.255.255" {
            continue;
        }
        let theirs = hand::ip_in_networks(address, entries);
        let parsed = hand::ip_in_parsed(address, &nets);
        assert_eq!((ours, ours), (theirs, parsed), "{name}: {address}");
    }
}

fn main() -> ExitCode {
    let mut arms = Vec::new();
    for (name, list) in lists() {
        let asked = addresses(name);
        let address = move |i: usize| black_box(asked[i % asked.len()]);
        let entries = list.clone();
        arms.push(Arm::new(format!("set/{name}"), move || -> Iteration {
            let set = IpSet::new(&entries).expect("builds");
            same_answers(name, &set, &entries);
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
        let entries = list.clone();
        arms.push(Arm::new(
            format!("hand-parsed/{name}"),
            move || -> Iteration {
                let nets = hand::parsed(&entries);
                Box::new(move |i| u64::from(hand::ip_in_parsed(address(i), black_box(&nets))))
            },
        ));
        let entries = list.clone();
        arms.push(Arm::new(format!("rules/{name}"), move || -> Iteration {
            let rules = hand::rules(&entries);
            Box::new(move |i| u64::from(hand::ip_in_rules(address(i), black_box(&rules))))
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

    /// One list entry read once: a range name, or a network and its prefix length.
    pub enum Net {
        Name(&'static str),
        Cidr(IpAddr, u32),
        Never,
    }

    /// `networks` read once, as a consumer that kept its parsed list would.
    pub fn parsed(networks: &[&'static str]) -> Vec<Net> {
        networks
            .iter()
            .map(|&network| match network.split_once('/') {
                _ if !network.contains(['.', ':']) => Net::Name(network),
                Some((net, bits)) => match (net.parse(), bits.parse()) {
                    (Ok(net), Ok(bits)) => Net::Cidr(net, bits),
                    _ => Net::Never,
                },
                None => network.parse().map_or(Net::Never, |ip: IpAddr| {
                    Net::Cidr(ip, if ip.is_ipv4() { 32 } else { 128 })
                }),
            })
            .collect()
    }

    /// [`ip_in_networks`] over a list [`parsed`] read once.
    pub fn ip_in_parsed(ip: &str, networks: &[Net]) -> bool {
        let Ok(address) = ip.parse::<IpAddr>() else {
            return false;
        };
        networks.iter().any(|network| match network {
            Net::Name(name) => ip_in_networks(ip, &[name]),
            Net::Cidr(net, bits) => in_network(*net, *bits, address),
            Net::Never => false,
        })
    }

    /// A list entry as the test it stands for.
    pub enum Rule {
        Is(fn(IpAddr) -> bool),
        V4(u32, u32),
        V6(u128, u128),
    }

    /// `networks` as tests, in order.
    pub fn rules(networks: &[&str]) -> Vec<Rule> {
        networks.iter().map(|network| rule(network)).collect()
    }

    fn rule(network: &str) -> Rule {
        match network {
            "loopback" => Rule::Is(|a| a.is_loopback()),
            "unspecified" => Rule::Is(|a| a.is_unspecified()),
            "multicast" => Rule::Is(|a| a.is_multicast()),
            "private" => Rule::Is(|a| match a {
                IpAddr::V4(v4) => v4.is_private(),
                IpAddr::V6(v6) => v6.is_unique_local(),
            }),
            "link_local_unicast" => Rule::Is(|a| match a {
                IpAddr::V4(v4) => v4.is_link_local(),
                IpAddr::V6(v6) => v6.is_unicast_link_local(),
            }),
            "link_local_multicast" => Rule::Is(|a| match a {
                IpAddr::V4(v4) => v4.octets()[..3] == [224, 0, 0],
                IpAddr::V6(v6) => v6.is_multicast() && v6.segments()[0] & 0xf == 2,
            }),
            "interface_local_multicast" => Rule::Is(|a| match a {
                IpAddr::V4(_) => false,
                IpAddr::V6(v6) => v6.is_multicast() && v6.segments()[0] & 0xf == 1,
            }),
            "unicast" => Rule::Is(|a| match a {
                IpAddr::V4(v4) => !v4.is_multicast() && !v4.is_broadcast(),
                IpAddr::V6(v6) => !v6.is_multicast(),
            }),
            cidr => {
                let (net, bits) = cidr.split_once('/').unwrap();
                let bits: u32 = bits.parse().unwrap();
                match net.parse().unwrap() {
                    IpAddr::V4(net) => {
                        let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
                        Rule::V4(u32::from(net) & mask, mask)
                    }
                    IpAddr::V6(net) => {
                        let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
                        Rule::V6(u128::from(net) & mask, mask)
                    }
                }
            }
        }
    }

    /// Whether any of `rules` takes the address `ip` spells.
    pub fn ip_in_rules(ip: &str, rules: &[Rule]) -> bool {
        let Ok(address) = ip.parse::<IpAddr>() else {
            return false;
        };
        rules.iter().any(|rule| match (rule, address) {
            (Rule::Is(test), _) => test(address),
            (Rule::V4(net, mask), IpAddr::V4(v4)) => u32::from(v4) & mask == *net,
            (Rule::V6(net, mask), IpAddr::V6(v6)) => u128::from(v6) & mask == *net,
            _ => false,
        })
    }

    fn in_network(network: IpAddr, bits: u32, address: IpAddr) -> bool {
        match (network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) if bits <= 32 => {
                let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
                u32::from(network) & mask == u32::from(address) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(address)) if bits <= 128 => {
                let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
                u128::from(network) & mask == u128::from(address) & mask
            }
            _ => false,
        }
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
