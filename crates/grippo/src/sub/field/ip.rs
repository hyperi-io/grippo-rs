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
use std::net::{IpAddr, Ipv4Addr};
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
}

/// How an [`IpSet`] reads an IPv4 address against its IPv6 entries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Families {
    /// An IPv4 address and its IPv4-mapped IPv6 form are one address, as
    /// Elasticsearch reads them: `10.0.0.1` and `::ffff:10.0.0.1` answer
    /// alike, and `::/0` holds every IPv4 address. An entry such as
    /// `::ffff:10.0.0.0/104` is refused, because its length could be meant
    /// for either family.
    #[default]
    Mapped,
    /// IPv4 and IPv6 are two address spaces, as two separate lists of
    /// networks keep them: an IPv4 address is held by IPv4 entries only, and
    /// an IPv6 address, an IPv4-mapped one included, by IPv6 entries only.
    /// `::/0` holds no IPv4 address, and `::ffff:10.0.0.0/104` is an IPv6
    /// network like any other.
    Apart,
}

/// The addresses a list of networks, addresses and range names holds,
/// compiled once so [`IpSet::contains`] is one binary search.
///
/// [`IpSet::new`] reads the list as Elasticsearch's `network_direction`
/// processor reads `internal_networks`: an address is in the set when any
/// entry holds it, and an IPv4 address and its IPv4-mapped IPv6 form are one
/// address. [`IpSet::with_families`] with [`Families::Apart`] keeps the two
/// families apart.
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
///
/// Under [`Families::Mapped`] each IPv4 block also holds its addresses'
/// IPv4-mapped IPv6 forms. Under [`Families::Apart`] a name holds each
/// family's own blocks and nothing crosses: `private` holds `10.0.0.1` and
/// `fd00::1`, and not `::ffff:10.0.0.1`. `public` and `unicast` leave out
/// `255.255.255.255` of IPv4 only, so `::ffff:255.255.255.255`, an IPv6
/// address there, is in both.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IpSet {
    /// Sorted inclusive ranges that neither overlap nor touch. Where the
    /// families are mapped these hold every address, IPv4 as `::ffff:0:0/96`.
    /// Where they are apart, IPv6 addresses only.
    ranges: Box<[(u128, u128)]>,
    /// Where the families are apart, the same over IPv4 addresses as numbers.
    /// Not there where they are mapped.
    v4: Option<Box<[(u32, u32)]>>,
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
    /// `::ffff:10.0.0.0/104`, where the families are
    /// [`Mapped`](Families::Mapped). Elasticsearch refuses it because the
    /// length could be meant for either family.
    #[error("entry {index} puts a prefix length on an IPv4-mapped IPv6 address")]
    MappedPrefix {
        /// Where the entry is in the list, from 0.
        index: usize,
    },
}

impl IpSet {
    /// The set `entries` hold with the families [`Mapped`](Families::Mapped):
    /// each entry a range name from the table, an address, or a network in
    /// CIDR notation with its host bits ignored.
    ///
    /// # Errors
    ///
    /// [`IpSetError`] for the first entry that is none of those.
    pub fn new<I, S>(entries: I) -> Result<Self, IpSetError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::with_families(entries, Families::Mapped)
    }

    /// The set `entries` hold, read as `families` say. The entries are those
    /// of [`IpSet::new`].
    ///
    /// # Errors
    ///
    /// [`IpSetError`] for the first entry that is none of those, and under
    /// [`Families::Mapped`] [`IpSetError::MappedPrefix`] for a prefix length on
    /// an IPv4-mapped IPv6 address.
    pub fn with_families<I, S>(entries: I, families: Families) -> Result<Self, IpSetError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut held = Held::new(families);
        for (index, entry) in entries.into_iter().enumerate() {
            let entry = entry.as_ref();
            if !named(entry, &mut held) {
                held.add(entry_network(entry, index, families)?);
            }
        }
        Ok(held.into_set())
    }

    /// Whether any entry holds `ip`.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        if let (IpAddr::V4(a), Some(v4)) = (ip, &self.v4) {
            return holds_v4(v4, a.to_bits());
        }
        holds(&self.ranges, key(ip))
    }
}

/// Where IPv4 sits in IPv6: `::ffff:0.0.0.0/96`.
const MAPPED: u128 = 0xffff << 32;

/// `ip` as one number over both families, IPv4 where it sits in IPv6.
fn key(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => MAPPED | u128::from(a.to_bits()),
        IpAddr::V6(a) => a.to_bits(),
    }
}

/// Whether `at` is in one of the sorted `ranges`.
fn holds<T: Ord + Copy>(ranges: &[(T, T)], at: T) -> bool {
    let after = ranges.partition_point(|&(first, _)| first <= at);
    after > 0 && at <= ranges[after - 1].1
}

/// [`holds`] over IPv4 numbers, kept out of line so `contains` inlines one search.
#[inline(never)]
fn holds_v4(ranges: &[(u32, u32)], at: u32) -> bool {
    holds(ranges, at)
}

/// The ranges an entry list holds. Mapped, all of them are in `v6` with IPv4
/// where it sits in IPv6. Apart, each family has the numbers of its own.
struct Held {
    families: Families,
    /// IPv4 addresses from 0 to 2^32 - 1.
    v4: Vec<(u128, u128)>,
    /// IPv6 addresses.
    v6: Vec<(u128, u128)>,
}

impl Held {
    const fn new(families: Families) -> Self {
        Self {
            families,
            v4: Vec::new(),
            v6: Vec::new(),
        }
    }

    /// Add the IPv4 network of `addr` and its first `prefix` bits.
    fn add_v4(&mut self, addr: Ipv4Addr, prefix: u8) {
        let (bits, mask) = (addr.to_bits(), mask_v4(prefix));
        let (first, last) = (u128::from(bits & mask), u128::from(bits | !mask));
        match self.families {
            Families::Mapped => self.v6.push((MAPPED | first, MAPPED | last)),
            Families::Apart => self.v4.push((first, last)),
        }
    }

    /// Add the IPv6 network of `bits` and its first `prefix` bits.
    fn add_v6(&mut self, bits: u128, prefix: u8) {
        let mask = mask_v6(prefix);
        self.v6.push((bits & mask, bits | !mask));
    }

    fn add(&mut self, net: IpNetwork) {
        match net.addr {
            IpAddr::V4(a) => self.add_v4(a, net.prefix),
            IpAddr::V6(a) => self.add_v6(a.to_bits(), net.prefix),
        }
    }

    /// Add `ffX1::/16` for `scope` 1 or `ffX2::/16` for 2, for each of the 16
    /// flags nibbles X.
    fn add_scoped(&mut self, scope: u128) {
        for flags in 0..16 {
            self.add_v6((0xff00 | flags << 4 | scope) << 112, 16);
        }
    }

    /// Add every range of `other`.
    fn absorb(&mut self, other: Self) {
        self.v4.extend(other.v4);
        self.v6.extend(other.v6);
    }

    fn into_set(mut self) -> IpSet {
        match self.families {
            Families::Mapped => {
                merge(&mut self.v6);
                IpSet {
                    ranges: self.v6.into_boxed_slice(),
                    v4: None,
                }
            }
            Families::Apart => {
                merge(&mut self.v4);
                merge(&mut self.v6);
                // An IPv4 number is at most u32::MAX, so nothing saturates.
                let narrow = |n: u128| u32::try_from(n).unwrap_or(u32::MAX);
                IpSet {
                    ranges: self.v6.into_boxed_slice(),
                    v4: Some(
                        self.v4
                            .iter()
                            .map(|&(a, b)| (narrow(a), narrow(b)))
                            .collect(),
                    ),
                }
            }
        }
    }
}

fn entry_network(entry: &str, index: usize, families: Families) -> Result<IpNetwork, IpSetError> {
    let bad = |cause| IpSetError::Entry { index, cause };
    if !entry.contains('/') {
        let addr: IpAddr = entry.parse().map_err(|_| bad(IpNetworkError::Shape))?;
        return Ok(IpNetwork {
            addr,
            prefix: width(addr),
        });
    }
    let net = IpNetwork::parse(entry.as_bytes()).map_err(bad)?;
    if families == Families::Mapped
        && let IpAddr::V6(a) = net.addr
        && a.to_ipv4_mapped().is_some()
    {
        return Err(IpSetError::MappedPrefix { index });
    }
    Ok(net)
}

/// Add the networks `name` holds to `held`, or say it isn't a range name.
fn named(name: &str, held: &mut Held) -> bool {
    let families = held.families;
    match name {
        "loopback" => {
            held.add_v4(Ipv4Addr::new(127, 0, 0, 0), 8);
            held.add_v6(1, 128);
        }
        "unspecified" => {
            held.add_v4(Ipv4Addr::UNSPECIFIED, 32);
            held.add_v6(0, 128);
        }
        "multicast" => {
            held.add_v4(Ipv4Addr::new(224, 0, 0, 0), 4);
            held.add_v6(0xff << 120, 8);
        }
        "link_local_unicast" => {
            held.add_v4(Ipv4Addr::new(169, 254, 0, 0), 16);
            held.add_v6(0xfe80 << 112, 10);
        }
        "link_local_multicast" => {
            held.add_v4(Ipv4Addr::new(224, 0, 0, 0), 24);
            held.add_scoped(2);
        }
        "interface_local_multicast" => held.add_scoped(1),
        "private" => {
            held.add_v4(Ipv4Addr::new(10, 0, 0, 0), 8);
            held.add_v4(Ipv4Addr::new(172, 16, 0, 0), 12);
            held.add_v4(Ipv4Addr::new(192, 168, 0, 0), 16);
            held.add_v6(0xfd << 120, 8);
        }
        "unicast" | "global_unicast" => held.absorb(outside(
            &["unspecified", "loopback", "multicast", "link_local_unicast"],
            families,
        )),
        "public" => held.absorb(outside(
            &[
                "private",
                "loopback",
                "unspecified",
                "link_local_unicast",
                "link_local_multicast",
                "interface_local_multicast",
            ],
            families,
        )),
        _ => return false,
    }
    true
}

/// Every address but `255.255.255.255` and those the range `names` hold.
/// Mapped, the gaps are one set over both families. Apart, each family has its
/// own, and only IPv4 leaves out the broadcast address.
fn outside(names: &[&str], families: Families) -> Held {
    let mut held = Held::new(families);
    held.add_v4(Ipv4Addr::BROADCAST, 32);
    // 255.255.255.255 is also the last IPv4 number.
    let broadcast = u128::from(u32::MAX);
    for name in names {
        named(name, &mut held);
    }
    let v6 = gaps(held.v6, u128::MAX);
    match families {
        Families::Mapped => Held {
            families,
            v4: Vec::new(),
            v6,
        },
        Families::Apart => Held {
            families,
            v4: gaps(held.v4, broadcast),
            v6,
        },
    }
}

/// The numbers from 0 to `max` that none of `held` hold.
fn gaps(mut held: Vec<(u128, u128)>, max: u128) -> Vec<(u128, u128)> {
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
    gaps.extend(next.filter(|&n| n <= max).map(|n| (n, max)));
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
