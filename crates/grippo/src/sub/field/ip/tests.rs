// Project:   grippo
// File:      crates/grippo/src/sub/field/ip/tests.rs
// Purpose:   Tests of CIDR networks against CEL's conformance rows and real addresses
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;

use super::{Families, IpNetwork, IpNetworkError, IpSet, IpSetError};
use crate::sub::field::shared_tests::corpus::{MANIFEST, file_bytes, for_each_record_of};

fn net(text: &str) -> IpNetwork {
    text.parse()
        .unwrap_or_else(|e| panic!("{text:?} should build: {e}"))
}

fn ip(text: &str) -> IpAddr {
    text.parse()
        .unwrap_or_else(|e| panic!("{text:?} is an address: {e}"))
}

/// What one CEL conformance row asks.
enum Row {
    Contains(&'static str, &'static str, bool),
    ContainsNetwork(&'static str, &'static str, bool),
    Equal(&'static str, &'static str, bool),
    Masked(&'static str, &'static str),
    Addr(&'static str, &'static str),
    PrefixLen(&'static str, u8),
    Text(&'static str),
    Refused(&'static str),
}

/// Each `cidr` row of cel-conformance's `network_ext.textproto`, its
/// expression as the corpus holds it and the answer the file gives.
#[test]
fn cel_conformance_cidr_rows_agree() {
    use Row::{Addr, Contains, ContainsNetwork, Equal, Masked, PrefixLen, Refused, Text};
    let rows: &[(&str, Row)] = &[
        ("cidr('192.168.0.0/')", Refused("192.168.0.0/")),
        ("cidr('fe80::1%en0/24')", Refused("fe80::1%en0/24")),
        (
            "cidr('127.0.0.1/24') == cidr('127.0.0.1/24')",
            Equal("127.0.0.1/24", "127.0.0.1/24", true),
        ),
        (
            "cidr('192.0.0.1/32') == cidr('10.0.0.1/8')",
            Equal("192.0.0.1/32", "10.0.0.1/8", false),
        ),
        (
            "cidr('2001:db8::/32') == cidr('10.0.0.1/32')",
            Equal("2001:db8::/32", "10.0.0.1/32", false),
        ),
        (
            "cidr('192.168.0.0/24').containsIP(ip('192.168.0.1'))",
            Contains("192.168.0.0/24", "192.168.0.1", true),
        ),
        (
            "cidr('192.168.0.0/24').containsIP(ip('192.168.1.1'))",
            Contains("192.168.0.0/24", "192.168.1.1", false),
        ),
        (
            "cidr('192.168.0.0/24').containsCIDR(cidr('192.168.0.0/25'))",
            ContainsNetwork("192.168.0.0/24", "192.168.0.0/25", true),
        ),
        (
            "cidr('192.168.0.0/24').containsCIDR(cidr('192.168.0.1/32'))",
            ContainsNetwork("192.168.0.0/24", "192.168.0.1/32", true),
        ),
        (
            "cidr('192.168.0.0/24').containsCIDR(cidr('192.168.0.0/23'))",
            ContainsNetwork("192.168.0.0/24", "192.168.0.0/23", false),
        ),
        (
            "cidr('10.0.0.0/8').containsCIDR(cidr('10.0.0.0/8'))",
            ContainsNetwork("10.0.0.0/8", "10.0.0.0/8", true),
        ),
        (
            "cidr('2001:db8::/32').containsIP(ip('192.168.1.1'))",
            Contains("2001:db8::/32", "192.168.1.1", false),
        ),
        (
            "cidr('192.168.1.1/32').containsIP(ip('2001:db8::1'))",
            Contains("192.168.1.1/32", "2001:db8::1", false),
        ),
        (
            "cidr('192.168.0.0/24').ip() == ip('192.168.0.0')",
            Addr("192.168.0.0/24", "192.168.0.0"),
        ),
        (
            "cidr('192.168.0.1/24').masked() == cidr('192.168.0.0/24')",
            Masked("192.168.0.1/24", "192.168.0.0/24"),
        ),
        (
            "cidr('192.168.0.0/24').prefixLength()",
            PrefixLen("192.168.0.0/24", 24),
        ),
        ("string(cidr('2001:db8::/32'))", Text("2001:db8::/32")),
        (
            "cidr('2001:db8::/32').containsIP(ip('2001:db8::1'))",
            Contains("2001:db8::/32", "2001:db8::1", true),
        ),
        (
            "cidr('2001:db8::/32').containsCIDR(cidr('2001:db8::/33'))",
            ContainsNetwork("2001:db8::/32", "2001:db8::/33", true),
        ),
        (
            "cidr('2001:db8::/32').ip() == ip('2001:db8::')",
            Addr("2001:db8::/32", "2001:db8::"),
        ),
        (
            "cidr('2001:db8::/32').prefixLength()",
            PrefixLen("2001:db8::/32", 32),
        ),
        ("string(cidr('192.168.0.0/24'))", Text("192.168.0.0/24")),
    ];
    let file = file_bytes(
        "cel-conformance",
        "tests/simple/testdata/network_ext.textproto",
    );
    let corpus = String::from_utf8(file).unwrap();
    for (expr, row) in rows {
        assert!(
            corpus.lines().any(|l| l == *expr),
            "{expr} is not in the corpus"
        );
        match *row {
            Contains(n, a, want) => assert_eq!(net(n).contains(ip(a)), want, "{expr}"),
            ContainsNetwork(n, m, want) => {
                assert_eq!(net(n).contains_network(&net(m)), want, "{expr}");
            }
            Equal(a, b, want) => assert_eq!(net(a) == net(b), want, "{expr}"),
            Masked(a, b) => assert_eq!(net(a).masked(), net(b), "{expr}"),
            Addr(n, a) => assert_eq!(net(n).addr(), ip(a), "{expr}"),
            PrefixLen(n, len) => assert_eq!(net(n).prefix_len(), len, "{expr}"),
            Text(n) => assert_eq!(net(n).to_string(), n, "{expr}"),
            Refused(text) => assert_eq!(
                text.parse::<IpNetwork>(),
                Err(IpNetworkError::Shape),
                "{expr}"
            ),
        }
    }
}

/// CEL refuses an IPv4-mapped IPv6 network. grippo reads it as IPv6, because
/// IANA's special-purpose registry lists `::ffff:0:0/96`, and it holds no
/// IPv4 address.
#[test]
fn a_mapped_ipv6_network_is_ipv6() {
    let mapped = net("::ffff:192.168.0.1/24");
    assert_eq!(mapped.prefix_len(), 24);
    let registry = net("::ffff:0:0/96");
    assert!(registry.contains(ip("::ffff:10.1.2.3")));
    assert!(!registry.contains(ip("10.1.2.3")));
    assert!(!net("10.0.0.0/8").contains(ip("::ffff:10.1.2.3")));
}

#[test]
fn the_widest_and_narrowest_prefixes() {
    for (n, inside, outside) in [
        ("0.0.0.0/0", "255.255.255.255", Some("::")),
        ("10.1.2.3/0", "0.0.0.0", Some("::1")),
        (
            "::/0",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            Some("0.0.0.0"),
        ),
        ("10.1.2.3/32", "10.1.2.3", Some("10.1.2.2")),
        ("2001:db8::1/128", "2001:db8::1", Some("2001:db8::")),
        (
            "255.255.255.255/32",
            "255.255.255.255",
            Some("255.255.255.254"),
        ),
        (
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            None,
        ),
    ] {
        let n = net(n);
        assert!(n.contains(ip(inside)), "{n} holds {inside}");
        if let Some(outside) = outside {
            assert!(!n.contains(ip(outside)), "{n} doesn't hold {outside}");
        }
    }
    assert_eq!(net("10.1.2.3/0").masked(), net("0.0.0.0/0"));
    assert_eq!(net("2001:db8::1/128").masked(), net("2001:db8::1/128"));
    assert!(net("0.0.0.0/0").contains_network(&net("10.0.0.0/8")));
    assert!(!net("0.0.0.0/0").contains_network(&net("::/0")));
}

#[test]
fn bad_text_is_refused() {
    let prefix = |len, max| Err(IpNetworkError::Prefix { len, max });
    let shape = Err(IpNetworkError::Shape);
    for (text, want) in [
        ("10.0.0.0/33", prefix(33, 32)),
        ("10.0.0.0/255", prefix(255, 32)),
        ("10.0.0.0/256", prefix(256, 32)),
        ("::/129", prefix(129, 128)),
        ("::/999", prefix(999, 128)),
        ("10.0.0.0", shape),
        ("10.0.0.0/", shape),
        ("10.0.0.0/08", shape),
        ("10.0.0.0/00", shape),
        ("10.0.0.0/+8", shape),
        ("10.0.0.0/-8", shape),
        ("10.0.0.0/1000", shape),
        ("10.0.0.0/8 ", shape),
        (" 10.0.0.0/8", shape),
        ("10.0.0.0/8/8", shape),
        ("010.0.0.0/8", shape),
        ("10.0.0/8", shape),
        ("/8", shape),
        ("example.com/8", shape),
        ("[::1]/64", shape),
    ] {
        assert_eq!(text.parse::<IpNetwork>(), want, "{text:?}");
    }
    assert_eq!(
        IpNetwork::parse(b"10.0.0.0\xff/8"),
        Err(IpNetworkError::Shape)
    );
    assert_eq!(
        IpNetwork::new(ip("10.0.0.0"), 33),
        Err(IpNetworkError::Prefix { len: 33, max: 32 })
    );
    assert_eq!(
        IpNetwork::new(ip("::"), 128).map(|n| n.prefix_len()),
        Ok(128)
    );
}

/// Whether the first `prefix` bits of `a` and `b` agree, one bit at a time:
/// a second reading to hold the mask arithmetic to.
fn same_leading_bits(a: &[u8], b: &[u8], prefix: u8) -> bool {
    (0..usize::from(prefix)).all(|bit| {
        let byte = bit / 8;
        let mask = 0x80 >> (bit % 8);
        a[byte] & mask == b[byte] & mask
    })
}

fn octets(addr: IpAddr) -> Vec<u8> {
    match addr {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// The rows of IANA's IPv4 and IPv6 special-purpose address registries.
const SPECIAL_PURPOSE: &[&str] = &[
    "0.0.0.0/8",
    "0.0.0.0/32",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.0.0/29",
    "192.0.0.8/32",
    "192.0.0.9/32",
    "192.0.0.10/32",
    "192.0.0.170/32",
    "192.0.0.171/32",
    "192.0.2.0/24",
    "192.31.196.0/24",
    "192.52.193.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "192.175.48.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "240.0.0.0/4",
    "255.255.255.255/32",
    "::1/128",
    "::/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/23",
    "2001::/32",
    "2001:1::1/128",
    "2001:1::2/128",
    "2001:2::/48",
    "2001:3::/32",
    "2001:4:112::/48",
    "2001:10::/28",
    "2001:20::/28",
    "2001:db8::/32",
    "2002::/16",
    "2620:4f:8000::/48",
    "fc00::/7",
    "fe80::/10",
];

/// Every address in the corpus's firewall, syslog and web logs, against each
/// special-purpose row, matches the bit-by-bit reading.
#[test]
fn real_addresses_against_the_special_purpose_registry() {
    let networks: Vec<IpNetwork> = SPECIAL_PURPOSE.iter().map(|n| net(n)).collect();
    let mut tags: Vec<&str> = MANIFEST
        .iter()
        .flat_map(|s| &s.files)
        .flat_map(|f| f.tags.iter().map(String::as_str))
        .collect();
    tags.sort_unstable();
    tags.dedup();
    let is_run = |b: &u8| b.is_ascii_hexdigit() || matches!(b, b':' | b'.');
    let (mut v4, mut v6, mut inside) = (0_usize, 0_usize, 0_usize);
    for_each_record_of(&tags, |r| {
        for run in r.bytes.split(|b| !is_run(b)) {
            let Some(addr) = std::str::from_utf8(run)
                .ok()
                .and_then(|t| t.parse::<IpAddr>().ok())
            else {
                continue;
            };
            if addr.is_ipv4() {
                v4 += 1;
            } else {
                v6 += 1;
            }
            for n in &networks {
                let same_family = n.addr().is_ipv4() == addr.is_ipv4();
                let want = same_family
                    && same_leading_bits(&octets(n.addr()), &octets(addr), n.prefix_len());
                assert_eq!(n.contains(addr), want, "{n} and {addr} at {}", r.at());
                inside += usize::from(want);
            }
        }
    });
    println!("{v4} IPv4 and {v6} IPv6 addresses, {inside} in a special-purpose row");
    assert!(v4 > 1_000, "{v4} IPv4 addresses");
    assert!(v6 > 10, "{v6} IPv6 addresses");
    assert!(inside > 100, "{inside} hits");
}

fn set<S: AsRef<str>>(entries: impl IntoIterator<Item = S>) -> IpSet {
    let entries: Vec<S> = entries.into_iter().collect();
    IpSet::new(&entries).unwrap_or_else(|e| {
        let texts: Vec<&str> = entries.iter().map(AsRef::as_ref).collect();
        panic!("{texts:?} should build: {e}")
    })
}

const NAMES: [&str; 10] = [
    "loopback",
    "unspecified",
    "multicast",
    "link_local_unicast",
    "link_local_multicast",
    "interface_local_multicast",
    "private",
    "unicast",
    "global_unicast",
    "public",
];

/// Each address of the corpus and the edge rows sits in the range names
/// Elasticsearch's `NetworkDirectionUtils` put it in, and no others.
#[test]
fn range_names_agree_with_elasticsearch() {
    let sets: Vec<IpSet> = NAMES.iter().map(|name| set([name])).collect();
    let (mut rows, mut unread) = (0_usize, Vec::new());
    for line in include_str!("es-names.tsv")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let Some((text, names)) = line.split_once('\t') else {
            panic!("{line:?} has no tab");
        };
        let Ok(addr) = text.parse::<IpAddr>() else {
            unread.push(text);
            continue;
        };
        for (name, set) in NAMES.iter().zip(&sets) {
            let want = names.split(',').any(|n| n == *name);
            assert_eq!(set.contains(addr), want, "{text} in {name}");
        }
        rows += 1;
    }
    // Elasticsearch drops a zone after `%`. std's reader refuses one.
    assert_eq!(unread, ["10.0.0.1%eth0", "fe80::1%eth0"]);
    assert!(rows > 500, "{rows} addresses");
}

/// Each direction Elastic's integration tests record from a list of
/// networks agrees with the set's answers for its two addresses.
#[test]
fn directions_agree_with_elastic_integration_tests() {
    const CYBERARKPAS: &[&str] = &["loopback", "private", "unspecified"];
    const OPENCANARY: &[&str] = &[
        "loopback",
        "unicast",
        "multicast",
        "interface_local_multicast",
        "link_local_unicast",
        "link_local_multicast",
        "private",
        "unspecified",
    ];
    // snort's test config and stormshield's pipeline.
    const PRIVATE: &[&str] = &["private"];
    let rows: &[(&[&str], &str, &str, &str)] = &[
        (CYBERARKPAS, "10.0.1.10", "10.0.1.20", "internal"),
        (CYBERARKPAS, "10.0.1.20", "10.0.1.20", "internal"),
        (CYBERARKPAS, "10.0.1.20", "127.0.0.1", "internal"),
        (CYBERARKPAS, "10.0.1.20", "169.254.180.25", "outbound"),
        (CYBERARKPAS, "10.0.1.20", "67.43.156.15", "outbound"),
        (CYBERARKPAS, "10.0.2.2", "67.43.156.13", "outbound"),
        (CYBERARKPAS, "10.0.2.2", "67.43.156.15", "outbound"),
        (CYBERARKPAS, "10.2.0.6", "10.2.0.3", "internal"),
        (CYBERARKPAS, "127.0.0.1", "10.0.1.20", "internal"),
        (CYBERARKPAS, "127.0.0.1", "169.254.180.25", "outbound"),
        (CYBERARKPAS, "127.0.0.1", "67.43.156.13", "outbound"),
        (CYBERARKPAS, "127.0.0.1", "67.43.156.15", "outbound"),
        (CYBERARKPAS, "67.43.156.13", "10.0.1.20", "inbound"),
        (CYBERARKPAS, "67.43.156.13", "67.43.156.15", "external"),
        (CYBERARKPAS, "67.43.156.14", "10.0.1.20", "inbound"),
        (OPENCANARY, "1.128.0.10", "1.128.0.10", "internal"),
        (OPENCANARY, "1.128.0.10", "1.128.0.1", "internal"),
        (PRIVATE, "0.0.0.0", "255.255.255.255", "external"),
        (PRIVATE, "10.100.10.1", "10.100.10.190", "internal"),
        (PRIVATE, "10.100.10.190", "175.16.199.1", "outbound"),
        (PRIVATE, "10.100.10.75", "10.100.10.255", "internal"),
        (PRIVATE, "10.100.20.59", "10.100.10.190", "internal"),
        (PRIVATE, "10.10.10.88", "10.10.10.1", "internal"),
        (PRIVATE, "10.11.21.101", "10.11.21.11", "internal"),
        (PRIVATE, "10.150.10.44", "10.25.10.22", "internal"),
        (PRIVATE, "10.50.10.88", "175.16.199.1", "outbound"),
        (PRIVATE, "10.50.20.59", "10.50.10.190", "internal"),
        (PRIVATE, "175.16.199.1", "10.100.10.190", "inbound"),
        (PRIVATE, "175.16.199.1", "175.16.199.1", "external"),
        (PRIVATE, "175.16.199.1", "192.168.115.10", "inbound"),
        (PRIVATE, "192.168.1.1", "255.255.255.255", "outbound"),
        (PRIVATE, "192.168.15.10", "175.16.199.1", "outbound"),
        (PRIVATE, "192.168.202.110", "192.168.27.27", "internal"),
        (PRIVATE, "192.168.88.10", "175.16.199.1", "outbound"),
        (PRIVATE, "89.160.20.114", "192.168.3.35", "inbound"),
        (PRIVATE, "10.11.11.11", "10.10.10.10", "internal"),
        (PRIVATE, "192.0.2.10", "192.0.2.80", "external"),
        (PRIVATE, "192.0.2.30", "192.0.2.251", "external"),
        (PRIVATE, "192.168.0.1", "192.168.1.1", "internal"),
        (PRIVATE, "192.168.10.25", "198.51.100.20", "outbound"),
        (PRIVATE, "192.168.10.25", "198.51.100.30", "outbound"),
        (PRIVATE, "192.168.197.1", "192.168.197.134", "internal"),
        (PRIVATE, "192.168.197.134", "192.168.36.20", "internal"),
        (PRIVATE, "192.168.197.134", "192.168.36.4", "internal"),
        (PRIVATE, "192.168.197.134", "89.160.20.182", "outbound"),
        (PRIVATE, "192.168.197.2", "0.0.0.0", "outbound"),
        (PRIVATE, "192.168.236.131", "192.168.236.254", "internal"),
        (PRIVATE, "203.0.113.1", "203.0.113.50", "external"),
        (PRIVATE, "89.160.20.128", "1.128.91.48", "external"),
    ];
    for &(list, source, destination, want) in rows {
        let set = set(list);
        let got = match (set.contains(ip(source)), set.contains(ip(destination))) {
            (true, true) => "internal",
            (true, false) => "outbound",
            (false, true) => "inbound",
            (false, false) => "external",
        };
        assert_eq!(got, want, "{source} to {destination} with {list:?}");
    }
}

#[test]
fn entries_join_into_one_set() {
    assert_eq!(
        set(["10.0.0.0/8", "10.1.0.0/16", "11.0.0.0/8", "10.2.3.4"])
            .ranges
            .len(),
        1
    );
    assert_eq!(set(["private", "private"]), set(["private"]));
    assert_eq!(set(["unicast"]), set(["global_unicast"]));
    assert_eq!(set(["10.1.2.3/8"]), set(["10.0.0.0/8"]));
    for (entries, inside, outside) in [
        (
            &["10.0.0.0/8"][..],
            &["10.0.0.0", "10.255.255.255", "::ffff:10.1.2.3"][..],
            &["9.255.255.255", "11.0.0.0", "::10.1.2.3"][..],
        ),
        (&["::ffff:10.1.2.3"], &["10.1.2.3"], &["10.1.2.4"]),
        (
            &["0.0.0.0/0"],
            &["0.0.0.0", "255.255.255.255", "::ffff:1.2.3.4"],
            &["::", "::1", "2001:db8::1", "::fffe:ffff:ffff"],
        ),
        (
            &["::/0"],
            &["::", "1.2.3.4", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
            &[],
        ),
        (
            &["fc00::/7"],
            &["fc00::1", "fdff::1"],
            &["fe00::", "fbff::1"],
        ),
        (
            &["fe80::/10", "2001:db8::1"],
            &["fe80::1", "2001:db8::1"],
            &["2001:db8::2", "fec0::"],
        ),
        (&[], &[], &["10.0.0.1", "::"]),
    ] {
        let set = set(entries);
        for addr in inside {
            assert!(set.contains(ip(addr)), "{entries:?} holds {addr}");
        }
        for addr in outside {
            assert!(!set.contains(ip(addr)), "{entries:?} doesn't hold {addr}");
        }
    }
}

#[test]
fn bad_entries_are_refused_by_place() {
    let entry = |index, cause| Err(IpSetError::Entry { index, cause });
    let shape = IpNetworkError::Shape;
    for (entries, want) in [
        (
            &["private", "10.0.0.0/33"][..],
            entry(1, IpNetworkError::Prefix { len: 33, max: 32 }),
        ),
        (
            &["::/129"],
            entry(0, IpNetworkError::Prefix { len: 129, max: 128 }),
        ),
        (&["Private"], entry(0, shape)),
        (&["privat"], entry(0, shape)),
        (&[""], entry(0, shape)),
        (&["10.0.0.0/08"], entry(0, shape)),
        (&["10.0.0.0/8/"], entry(0, shape)),
        (&["fe80::1%eth0"], entry(0, shape)),
        (
            &["::ffff:10.0.0.0/104"],
            Err(IpSetError::MappedPrefix { index: 0 }),
        ),
        (
            &["loopback", "::ffff:a00:0/104"],
            Err(IpSetError::MappedPrefix { index: 1 }),
        ),
    ] {
        assert_eq!(IpSet::new(entries), want, "{entries:?}");
    }
}

/// Whether any of `nets` holds `addr`, an IPv4 address and its IPv4-mapped
/// IPv6 form read as one: a second reading to hold the ranges to.
fn any_holds(nets: &[IpNetwork], addr: IpAddr) -> bool {
    let v6 = match addr {
        IpAddr::V4(a) => a.to_ipv6_mapped(),
        IpAddr::V6(a) => a,
    };
    nets.iter().any(|n| match n.addr() {
        IpAddr::V4(_) => v6.to_ipv4_mapped().is_some_and(|a| n.contains(a.into())),
        IpAddr::V6(_) => n.contains(v6.into()),
    })
}

proptest! {
    #[test]
    fn a_set_holds_what_its_networks_hold(
        nets in prop::collection::vec((any::<bool>(), any::<u128>(), 0_u8..=128), 0..12),
        probes in prop::collection::vec(
            (any::<prop::sample::Index>(), any::<u128>(), 0_u32..=128),
            1..32,
        ),
    ) {
        let nets: Vec<IpNetwork> = nets
            .into_iter()
            .filter_map(|(v4, bits, prefix)| {
                let addr: IpAddr = if v4 {
                    Ipv4Addr::from_bits(u32::try_from(bits >> 96).unwrap_or_default()).into()
                } else {
                    Ipv6Addr::from_bits(bits).into()
                };
                IpNetwork::new(addr, if v4 { prefix % 33 } else { prefix }).ok()
            })
            .filter(|n| !matches!(n.addr(), IpAddr::V6(a) if a.to_ipv4_mapped().is_some()))
            .collect();
        let set = set(nets.iter().map(ToString::to_string));
        for (pick, noise, keep) in probes {
            // An address that shares the first `keep` bits of a network's.
            let near = nets.get(pick.index(nets.len().max(1))).map(IpNetwork::addr);
            let addr: IpAddr = match near {
                Some(IpAddr::V4(a)) => {
                    let noise = u32::try_from(noise >> 96).unwrap_or_default();
                    let bits = a.to_bits() ^ noise.checked_shr(keep).unwrap_or(0);
                    let a = Ipv4Addr::from_bits(bits);
                    if keep % 2 == 0 { a.into() } else { a.to_ipv6_mapped().into() }
                }
                Some(IpAddr::V6(a)) => {
                    Ipv6Addr::from_bits(a.to_bits() ^ noise.checked_shr(keep).unwrap_or(0)).into()
                }
                None => Ipv6Addr::from_bits(noise).into(),
            };
            prop_assert_eq!(set.contains(addr), any_holds(&nets, addr), "{} in {:?}", addr, nets);
        }
    }
}

fn apart<S: AsRef<str>>(entries: impl IntoIterator<Item = S>) -> IpSet {
    let entries: Vec<S> = entries.into_iter().collect();
    IpSet::with_families(&entries, Families::Apart).unwrap_or_else(|e| {
        let texts: Vec<&str> = entries.iter().map(AsRef::as_ref).collect();
        panic!("{texts:?} should build apart: {e}")
    })
}

/// The entries, an address, and whether the set holds it with the families
/// mapped, as Elasticsearch reads them, and apart, as a trie of IPv4 networks
/// beside a trie of IPv6 networks holds it: an address is looked up among the
/// entries of its own family, an IPv4-mapped IPv6 address among the IPv6 ones.
#[test]
fn the_families_read_ipv4_and_ipv6_as_one_space_or_two() {
    type Row = (&'static [&'static str], &'static str, bool, bool);
    let rows: &[Row] = &[
        (&["0.0.0.0/0"], "0.0.0.0", true, true),
        (&["0.0.0.0/0"], "255.255.255.255", true, true),
        (&["0.0.0.0/0"], "::ffff:10.1.2.3", true, false),
        (&["0.0.0.0/0"], "::", false, false),
        (&["0.0.0.0/0"], "2001:db8::1", false, false),
        (&["::/0"], "10.1.2.3", true, false),
        (&["::/0"], "0.0.0.0", true, false),
        (&["::/0"], "::ffff:10.1.2.3", true, true),
        (&["::/0"], "::", true, true),
        (
            &["::/0"],
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            true,
            true,
        ),
        (&["::/0", "0.0.0.0/0"], "10.1.2.3", true, true),
        (&["::/0", "0.0.0.0/0"], "::ffff:10.1.2.3", true, true),
        (&["10.0.0.0/8"], "10.9.9.9", true, true),
        (&["10.0.0.0/8"], "::ffff:10.9.9.9", true, false),
        (&["10.0.0.0/8"], "11.0.0.0", false, false),
        (&["10.1.2.3"], "10.1.2.3", true, true),
        (&["10.1.2.3"], "::ffff:10.1.2.3", true, false),
        (&["::ffff:10.1.2.3"], "10.1.2.3", true, false),
        (&["::ffff:10.1.2.3"], "::ffff:10.1.2.3", true, true),
        (&["::ffff:10.1.2.3"], "10.1.2.4", false, false),
        (&["2001:db8::/32"], "2001:db8::1", true, true),
        (&["2001:db8::/32"], "10.1.2.3", false, false),
        (&["10.0.0.0/8", "fd00::/8"], "::ffff:10.1.1.1", true, false),
        (&["10.0.0.0/8", "fd00::/8"], "fd00::1", true, true),
        (&[], "10.0.0.1", false, false),
        (&[], "::", false, false),
        (&["private"], "10.1.2.3", true, true),
        (&["private"], "::ffff:10.1.2.3", true, false),
        (&["private"], "::ffff:192.168.1.1", true, false),
        (&["private"], "fd00::1", true, true),
        (&["private"], "fc00::1", false, false),
        (&["private"], "11.0.0.1", false, false),
        (&["loopback"], "127.0.0.1", true, true),
        (&["loopback"], "::ffff:127.0.0.1", true, false),
        (&["loopback"], "::1", true, true),
        (&["unspecified"], "0.0.0.0", true, true),
        (&["unspecified"], "::ffff:0.0.0.0", true, false),
        (&["unspecified"], "::", true, true),
        (&["multicast"], "224.0.0.1", true, true),
        (&["multicast"], "::ffff:224.0.0.1", true, false),
        (&["multicast"], "ff02::1", true, true),
        (&["link_local_unicast"], "169.254.1.1", true, true),
        (&["link_local_unicast"], "::ffff:169.254.1.1", true, false),
        (&["link_local_unicast"], "fe80::1", true, true),
        (&["link_local_multicast"], "224.0.0.251", true, true),
        (&["link_local_multicast"], "::ffff:224.0.0.251", true, false),
        (&["link_local_multicast"], "ff02::fb", true, true),
        (&["link_local_multicast"], "ff05::fb", false, false),
        (&["interface_local_multicast"], "ff01::1", true, true),
        (&["interface_local_multicast"], "224.0.0.1", false, false),
        (&["unicast"], "10.1.2.3", true, true),
        (&["unicast"], "255.255.255.254", true, true),
        (&["unicast"], "255.255.255.255", false, false),
        (&["unicast"], "::ffff:255.255.255.255", false, true),
        (&["unicast"], "224.0.0.1", false, false),
        (&["unicast"], "::ffff:224.0.0.1", false, true),
        (&["unicast"], "0.0.0.0", false, false),
        (&["unicast"], "::ffff:0.0.0.0", false, true),
        (&["unicast"], "127.0.0.1", false, false),
        (&["unicast"], "::ffff:127.0.0.1", false, true),
        (&["unicast"], "::1", false, false),
        (&["unicast"], "::", false, false),
        (&["unicast"], "fe80::1", false, false),
        (&["unicast"], "2001:db8::1", true, true),
        (&["global_unicast"], "::ffff:127.0.0.1", false, true),
        (&["public"], "8.8.8.8", true, true),
        (&["public"], "::ffff:8.8.8.8", true, true),
        (&["public"], "239.1.1.1", true, true),
        (&["public"], "224.0.0.1", false, false),
        (&["public"], "10.1.2.3", false, false),
        (&["public"], "::ffff:10.1.2.3", false, true),
        (&["public"], "fd00::1", false, false),
        (&["public"], "fc00::1", true, true),
        (&["public"], "169.254.1.1", false, false),
        (&["public"], "255.255.255.255", false, false),
        (&["public"], "::ffff:255.255.255.255", false, true),
        (&["public"], "2001:db8::1", true, true),
    ];
    for &(entries, addr, mapped, apart_want) in rows {
        let (mapped_set, apart_set) = (set(entries), apart(entries));
        assert_eq!(
            mapped_set.contains(ip(addr)),
            mapped,
            "{entries:?} mapped, {addr}"
        );
        assert_eq!(
            apart_set.contains(ip(addr)),
            apart_want,
            "{entries:?} apart, {addr}"
        );
    }
    assert_eq!(Families::default(), Families::Mapped);
    let entries = ["private", "10.1.0.0/16", "::1"];
    assert_eq!(
        IpSet::new(entries),
        IpSet::with_families(entries, Families::Mapped)
    );
}

/// A prefix length on an IPv4-mapped address is refused where the families
/// are mapped, and is an IPv6 network where they are apart.
#[test]
fn a_mapped_network_is_ipv6_where_the_families_are_apart() {
    let rows: &[(&[&str], &str, bool)] = &[
        (&["::ffff:10.0.0.0/104"], "::ffff:10.1.2.3", true),
        (&["::ffff:10.0.0.0/104"], "::ffff:10.255.255.255", true),
        (&["::ffff:10.0.0.0/104"], "::ffff:9.255.255.255", false),
        (&["::ffff:10.0.0.0/104"], "::ffff:11.0.0.0", false),
        (&["::ffff:10.0.0.0/104"], "10.1.2.3", false),
        (&["::ffff:10.0.0.0/104"], "::10.1.2.3", false),
        (&["::ffff:0:0/96"], "::ffff:10.1.2.3", true),
        (&["::ffff:0:0/96"], "10.1.2.3", false),
        (&["::ffff:0:0/96"], "::fffe:ffff:ffff", false),
        (&["loopback", "::ffff:a00:0/104"], "::ffff:10.1.2.3", true),
        (&["loopback", "::ffff:a00:0/104"], "127.0.0.1", true),
    ];
    for &(entries, addr, want) in rows {
        assert_eq!(
            apart(entries).contains(ip(addr)),
            want,
            "{entries:?}, {addr}"
        );
    }
    for (entries, index) in [
        (&["::ffff:10.0.0.0/104"][..], 0),
        (&["::ffff:0:0/96"], 0),
        (&["loopback", "::ffff:a00:0/104"], 1),
        (&["10.0.0.0/8", "::ffff:0:0/96"], 1),
    ] {
        assert_eq!(
            IpSet::new(entries),
            Err(IpSetError::MappedPrefix { index }),
            "{entries:?}"
        );
    }
}

/// Each family joins its own ranges: the end of IPv4 and the start of IPv6 are
/// two tables and never one range.
#[test]
fn an_apart_set_keeps_a_table_for_each_family() {
    let both = apart(["10.0.0.0/8", "11.0.0.0/8", "0.0.0.0/0", "::/1", "8000::/1"]);
    assert_eq!(both.v4.as_deref().map(<[_]>::len), Some(1));
    assert_eq!(both.ranges.len(), 1);
    assert_eq!(set(["0.0.0.0/0"]).v4, None);
    let edge = apart(["255.255.255.255", "::"]);
    assert_eq!(edge.v4.as_deref().map(<[_]>::len), Some(1));
    assert_eq!(edge.ranges.len(), 1);
    assert!(edge.contains(ip("255.255.255.255")) && edge.contains(ip("::")));
    assert!(!edge.contains(ip("0.0.0.0")) && !edge.contains(ip("::1")));
}

/// An entry that fails does so alike with the families mapped and apart.
#[test]
fn bad_entries_are_refused_by_place_in_both_readings() {
    let entry = |index, cause| Err(IpSetError::Entry { index, cause });
    let shape = IpNetworkError::Shape;
    for (entries, want) in [
        (
            &["private", "10.0.0.0/33"][..],
            entry(1, IpNetworkError::Prefix { len: 33, max: 32 }),
        ),
        (
            &["::/129"],
            entry(0, IpNetworkError::Prefix { len: 129, max: 128 }),
        ),
        (
            &["::ffff:0:0/129"],
            entry(0, IpNetworkError::Prefix { len: 129, max: 128 }),
        ),
        (&["Private"], entry(0, shape)),
        (&[""], entry(0, shape)),
        (&["10.0.0.0/08"], entry(0, shape)),
        (&["10.0.0.0/8/"], entry(0, shape)),
        (&["fe80::1%eth0"], entry(0, shape)),
        (&["::/0", "10.0.0"], entry(1, shape)),
    ] {
        assert_eq!(IpSet::new(entries), want, "{entries:?} mapped");
        assert_eq!(
            IpSet::with_families(entries, Families::Apart),
            want,
            "{entries:?} apart"
        );
    }
}

proptest! {
    /// Apart, a set holds an address when a network of the same family does,
    /// which is what `IpNetwork::contains` reads. IPv4-mapped IPv6 networks are
    /// in the list, and the probes cross from one family to the other.
    #[test]
    fn an_apart_set_holds_what_each_family_alone_holds(
        nets in prop::collection::vec((0_u8..3, any::<u128>(), 0_u8..=128), 0..12),
        probes in prop::collection::vec(
            (any::<prop::sample::Index>(), any::<u128>(), 0_u32..=128),
            1..32,
        ),
    ) {
        let v4_of = |bits: u128| Ipv4Addr::from_bits(u32::try_from(bits >> 96).unwrap_or_default());
        let nets: Vec<IpNetwork> = nets
            .into_iter()
            .filter_map(|(kind, bits, prefix)| match kind {
                0 => IpNetwork::new(v4_of(bits).into(), prefix % 33).ok(),
                1 => IpNetwork::new(Ipv6Addr::from_bits(bits).into(), prefix).ok(),
                _ => IpNetwork::new(v4_of(bits).to_ipv6_mapped().into(), 96 + prefix % 33).ok(),
            })
            .collect();
        let set = apart(nets.iter().map(ToString::to_string));
        for (pick, noise, keep) in probes {
            let near = nets.get(pick.index(nets.len().max(1))).map(IpNetwork::addr);
            let addr: IpAddr = match near {
                Some(IpAddr::V4(a)) => {
                    let noise = u32::try_from(noise >> 96).unwrap_or_default();
                    let a = Ipv4Addr::from_bits(a.to_bits() ^ noise.checked_shr(keep).unwrap_or(0));
                    if keep % 2 == 0 { a.into() } else { a.to_ipv6_mapped().into() }
                }
                Some(IpAddr::V6(a)) => {
                    let a = Ipv6Addr::from_bits(a.to_bits() ^ noise.checked_shr(keep).unwrap_or(0));
                    match a.to_ipv4_mapped() {
                        Some(v4) if keep % 2 == 0 => v4.into(),
                        _ => a.into(),
                    }
                }
                None => Ipv6Addr::from_bits(noise).into(),
            };
            let want = nets.iter().any(|n| n.contains(addr));
            prop_assert_eq!(set.contains(addr), want, "{} in {:?}", addr, nets);
        }
    }
}
