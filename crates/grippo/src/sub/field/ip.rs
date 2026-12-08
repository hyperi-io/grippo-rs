// Project:   grippo
// File:      crates/grippo/src/sub/field/ip.rs
// Purpose:   IP networks in CIDR notation, and whether one holds an address
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! An IP network written `10.0.0.0/8` or `fe80::/10`, and whether it holds an
//! address. What to do with the answer stays with the caller.

use std::fmt;
use std::net::IpAddr;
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
