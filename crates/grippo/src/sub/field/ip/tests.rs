// Project:   grippo
// File:      crates/grippo/src/sub/field/ip/tests.rs
// Purpose:   Tests of CIDR networks against CEL's conformance rows and real addresses
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::net::IpAddr;

use super::{IpNetwork, IpNetworkError};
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
