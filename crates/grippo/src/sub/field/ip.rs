// Project:   grippo
// File:      crates/grippo/src/sub/field/ip.rs
// Purpose:   IP networks in CIDR notation, sets of them, and whether one holds an address
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! An IP network written `10.0.0.0/8` or `fe80::/10`, a set of networks and
//! named ranges, and whether either holds an address. What to do with the
//! answer stays with the caller.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

use thiserror::Error;

/// An IPv4 or IPv6 network: an address and a prefix length.
///
/// The address keeps its host bits as written, so `192.168.0.1/24` and
/// `192.168.0.0/24` are two values that hold the same addresses.
/// [`IpNetwork::masked`] clears them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpNetwork {
    addr: IpAddr,
    prefix: u8,
}

/// Why a network didn't build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum IpNetworkError {
    /// Not an address, a `/` and a prefix length: no `/`, an address std's
    /// `IpAddr` doesn't read (a zone such as `%en0` included), or a length
    /// that isn't 1 to 3 digits with no leading zero.
    #[error("not a network in CIDR notation")]
    Shape,
    /// A prefix length past the family's width, 32 for IPv4, 128 for IPv6.
    #[error("prefix length {len} is past {max}")]
    Prefix {
        /// The length given.
        len: u16,
        /// The family's width.
        max: u8,
    },
}

impl IpNetwork {
    /// The network of `addr` and its first `prefix` bits.
    ///
    /// # Errors
    ///
    /// [`IpNetworkError::Prefix`] when `prefix` is past the family's width.
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, IpNetworkError> {
        let max = width(addr);
        if prefix > max {
            return Err(IpNetworkError::Prefix {
                len: u16::from(prefix),
                max,
            });
        }
        Ok(Self { addr, prefix })
    }

    /// Read `text` as an address, a `/` and a prefix length.
    ///
    /// An IPv4-mapped IPv6 address, such as IANA's `::ffff:0:0/96`, is an
    /// IPv6 network. CEL's `cidr()` refuses it.
    ///
    /// # Errors
    ///
    /// [`IpNetworkError::Shape`] for text that isn't one, and
    /// [`IpNetworkError::Prefix`] for a length past the family's width.
    pub fn parse(text: &[u8]) -> Result<Self, IpNetworkError> {
        let slash = memchr::memrchr(b'/', text).ok_or(IpNetworkError::Shape)?;
        let (addr, digits) = (&text[..slash], &text[slash + 1..]);
        let plain = (1..=3).contains(&digits.len())
            && digits.iter().all(u8::is_ascii_digit)
            && (digits.len() == 1 || digits[0] != b'0');
        if !plain {
            return Err(IpNetworkError::Shape);
        }
        let len = digits
            .iter()
            .fold(0_u16, |n, &d| n * 10 + u16::from(d - b'0'));
        let addr: IpAddr = std::str::from_utf8(addr)
            .ok()
            .and_then(|a| a.parse().ok())
            .ok_or(IpNetworkError::Shape)?;
        let max = width(addr);
        match u8::try_from(len) {
            Ok(prefix) if prefix <= max => Ok(Self { addr, prefix }),
            _ => Err(IpNetworkError::Prefix { len, max }),
        }
    }

    /// The address as written, host bits and all.
    #[must_use]
    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The prefix length.
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix
    }

    /// The network with its host bits cleared: `192.168.0.1/24` gives
    /// `192.168.0.0/24`.
    #[must_use]
    pub fn masked(&self) -> Self {
        let addr = match self.addr {
            IpAddr::V4(a) => IpAddr::V4((a.to_bits() & mask_v4(self.prefix)).into()),
            IpAddr::V6(a) => IpAddr::V6((a.to_bits() & mask_v6(self.prefix)).into()),
        };
        Self {
            addr,
            prefix: self.prefix,
        }
    }

    /// Whether `ip` is in the network. An address of the other family never
    /// is, an IPv4-mapped IPv6 address against an IPv4 network included.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(a)) => {
                (net.to_bits() ^ a.to_bits()) & mask_v4(self.prefix) == 0
            }
            (IpAddr::V6(net), IpAddr::V6(a)) => {
                (net.to_bits() ^ a.to_bits()) & mask_v6(self.prefix) == 0
            }
            _ => false,
        }
    }

    /// Whether every address of `other` is in this network.
    #[must_use]
    pub fn contains_network(&self, other: &Self) -> bool {
        other.prefix >= self.prefix && self.contains(other.addr)
    }

    /// The first and last address, as [`IpSet`] keys them.
    fn range(&self) -> (u128, u128) {
        match self.addr {
            IpAddr::V4(a) => {
                let (bits, mask) = (a.to_bits(), mask_v4(self.prefix));
                (
                    MAPPED | u128::from(bits & mask),
                    MAPPED | u128::from(bits | !mask),
                )
            }
            IpAddr::V6(a) => {
                let (bits, mask) = (a.to_bits(), mask_v6(self.prefix));
                (bits & mask, bits | !mask)
            }
        }
    }
}

/// The addresses a list of networks, addresses and range names holds,
/// compiled once so [`IpSet::contains`] is one binary search.
///
/// The list reads as Elasticsearch's `network_direction` processor reads
/// `internal_networks`: an address is in the set when any entry holds it.
/// An IPv4 address and its IPv4-mapped IPv6 form are one address, so
/// `10.0.0.1` and `::ffff:10.0.0.1` answer alike.
///
/// | Name | Holds |
/// |---|---|
/// | `loopback` | `127.0.0.0/8`, `::1` |
/// | `unspecified` | `0.0.0.0`, `::` |
/// | `multicast` | `224.0.0.0/4`, `ff00::/8` |
/// | `link_local_unicast` | `169.254.0.0/16`, `fe80::/10` |
/// | `link_local_multicast` | `224.0.0.0/24`, `ffX2::/16` for any flags nibble X |
/// | `interface_local_multicast` | `ffX1::/16` for any flags nibble X |
/// | `private` | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fd00::/8` |
/// | `unicast`, `global_unicast` | all but `255.255.255.255`, `unspecified`, `loopback`, `multicast` and `link_local_unicast` |
/// | `public` | all but `255.255.255.255`, `private`, `loopback`, `unspecified` and the three link and interface-local names |
///
/// `private` holds `fd00::/8`, not RFC 4193's `fc00::/7`, which is an entry
/// of its own.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IpSet {
    /// Sorted inclusive ranges that neither overlap nor touch.
    ranges: Box<[(u128, u128)]>,
}

/// Why a set didn't build, naming the entry by its place in the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum IpSetError {
    /// Not a range name, an address or a network in CIDR notation.
    #[error("entry {index} is not a range name, an address or a network: {cause}")]
    Entry {
        /// Where the entry is in the list, from 0.
        index: usize,
        /// Why it didn't read as a network.
        cause: IpNetworkError,
    },
    /// A prefix length on an IPv4-mapped IPv6 address, such as
    /// `::ffff:10.0.0.0/104`. Elasticsearch refuses it because the length
    /// could be meant for either family.
    #[error("entry {index} puts a prefix length on an IPv4-mapped IPv6 address")]
    MappedPrefix {
        /// Where the entry is in the list, from 0.
        index: usize,
    },
}

impl IpSet {
    /// The set `entries` hold: each a range name from the table, an address,
    /// or a network in CIDR notation with its host bits ignored.
    ///
    /// # Errors
    ///
    /// [`IpSetError`] for the first entry that is none of those.
    pub fn new<I, S>(entries: I) -> Result<Self, IpSetError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut ranges = Vec::new();
        for (index, entry) in entries.into_iter().enumerate() {
            let entry = entry.as_ref();
            if !named(entry, &mut ranges) {
                ranges.push(entry_range(entry, index)?);
            }
        }
        merge(&mut ranges);
        Ok(Self {
            ranges: ranges.into_boxed_slice(),
        })
    }

    /// Whether any entry holds `ip`.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let at = key(ip);
        let after = self.ranges.partition_point(|&(first, _)| first <= at);
        after > 0 && at <= self.ranges[after - 1].1
    }
}

/// Where IPv4 sits in IPv6: `::ffff:0.0.0.0/96`.
const MAPPED: u128 = 0xffff << 32;

/// `ip` as one number over both families.
fn key(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => MAPPED | u128::from(a.to_bits()),
        IpAddr::V6(a) => a.to_bits(),
    }
}

fn entry_range(entry: &str, index: usize) -> Result<(u128, u128), IpSetError> {
    let bad = |cause| IpSetError::Entry { index, cause };
    if !entry.contains('/') {
        let addr: IpAddr = entry.parse().map_err(|_| bad(IpNetworkError::Shape))?;
        return Ok((key(addr), key(addr)));
    }
    let net = IpNetwork::parse(entry.as_bytes()).map_err(bad)?;
    if let IpAddr::V6(a) = net.addr
        && a.to_ipv4_mapped().is_some()
    {
        return Err(IpSetError::MappedPrefix { index });
    }
    Ok(net.range())
}

/// Push the ranges `name` holds onto `out`, or say it isn't a range name.
fn named(name: &str, out: &mut Vec<(u128, u128)>) -> bool {
    let v4 = |a: [u8; 4], prefix: u8| {
        IpNetwork {
            addr: a.into(),
            prefix,
        }
        .range()
    };
    let v6 = |a: u128, prefix: u8| {
        IpNetwork {
            addr: Ipv6Addr::from_bits(a).into(),
            prefix,
        }
        .range()
    };
    // ffX1::/16 or ffX2::/16, for each of the 16 flags nibbles X.
    let scoped =
        |scope: u128| (0..16).map(move |flags| v6((0xff00 | flags << 4 | scope) << 112, 16));
    match name {
        "loopback" => out.extend([v4([127, 0, 0, 0], 8), v6(1, 128)]),
        "unspecified" => out.extend([v4([0; 4], 32), v6(0, 128)]),
        "multicast" => out.extend([v4([224, 0, 0, 0], 4), v6(0xff << 120, 8)]),
        "link_local_unicast" => out.extend([v4([169, 254, 0, 0], 16), v6(0xfe80 << 112, 10)]),
        "link_local_multicast" => {
            out.push(v4([224, 0, 0, 0], 24));
            out.extend(scoped(2));
        }
        "interface_local_multicast" => out.extend(scoped(1)),
        "private" => out.extend([
            v4([10, 0, 0, 0], 8),
            v4([172, 16, 0, 0], 12),
            v4([192, 168, 0, 0], 16),
            v6(0xfd << 120, 8),
        ]),
        "unicast" | "global_unicast" => out.extend(outside(&[
            "unspecified",
            "loopback",
            "multicast",
            "link_local_unicast",
        ])),
        "public" => out.extend(outside(&[
            "private",
            "loopback",
            "unspecified",
            "link_local_unicast",
            "link_local_multicast",
            "interface_local_multicast",
        ])),
        _ => return false,
    }
    true
}

/// Every address but `255.255.255.255` and those the range `names` hold.
fn outside(names: &[&str]) -> Vec<(u128, u128)> {
    let broadcast = key(IpAddr::from([255; 4]));
    let mut held = vec![(broadcast, broadcast)];
    for name in names {
        named(name, &mut held);
    }
    merge(&mut held);
    let mut gaps = Vec::with_capacity(held.len() + 1);
    let mut next = Some(0_u128);
    for (first, last) in held {
        if let Some(n) = next
            && first > n
        {
            gaps.push((n, first - 1));
        }
        next = last.checked_add(1);
    }
    gaps.extend(next.map(|n| (n, u128::MAX)));
    gaps
}

/// Sort `ranges` and join each pair that overlaps or touches.
fn merge(ranges: &mut Vec<(u128, u128)>) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, kept| {
        let joins = next.0 <= kept.1.saturating_add(1);
        if joins {
            kept.1 = kept.1.max(next.1);
        }
        joins
    });
}

impl FromStr for IpNetwork {
    type Err = IpNetworkError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text.as_bytes())
    }
}

impl fmt::Display for IpNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

const fn width(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn mask_v4(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
}

fn mask_v6(prefix: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0)
}

#[cfg(test)]
mod tests;
