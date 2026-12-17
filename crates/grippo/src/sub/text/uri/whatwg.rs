// Project:   grippo
// File:      crates/grippo/src/sub/text/uri/whatwg.rs
// Purpose:   URLs read as the WHATWG URL Standard reads them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! URLs read as the WHATWG URL Standard reads them.
//!
//! This is the reading browsers and the `url` crate share. Unlike
//! [`split`](super::split) it normalizes: scheme and host lower-cased, a
//! special scheme's empty path read as `/`, a default port dropped, and an
//! IDNA host written in its ASCII form.

use std::borrow::Cow;
use std::fmt;

/// An absolute URL parsed and normalized per the WHATWG URL Standard. Each
/// accessor is a view into its one serialized string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WhatwgUri {
    url: url::Url,
}

impl WhatwgUri {
    /// `text` parsed as an absolute URL, or `None` where the standard fails
    /// it, a relative reference included.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        url::Url::parse(text).ok().map(|url| Self { url })
    }

    /// The normalized URL, the standard's `href`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.url.as_str()
    }

    /// The scheme, lower-cased, without its `:`.
    #[must_use]
    pub fn scheme(&self) -> &str {
        self.url.scheme()
    }

    /// The username, still percent-encoded, empty where there's none.
    #[must_use]
    pub fn username(&self) -> &str {
        self.url.username()
    }

    /// The password, still percent-encoded, empty where there's none.
    #[must_use]
    pub fn password(&self) -> &str {
        self.url.password().unwrap_or("")
    }

    /// The host as serialized: a domain in ASCII, an IPv4 address in dotted
    /// decimal, an IPv6 address in brackets. `None` where the URL has none.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.url.host_str()
    }

    /// The written port, `None` where it was omitted or is the scheme's default.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.url.port()
    }

    /// The written port, else the default of a scheme the standard knows
    /// one for: http and ws 80, https and wss 443, ftp 21.
    #[must_use]
    pub fn port_or_known(&self) -> Option<u16> {
        self.url.port_or_known_default()
    }

    /// The path, still percent-encoded.
    #[must_use]
    pub fn path(&self) -> &str {
        self.url.path()
    }

    /// The text after the `?`, still percent-encoded.
    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.url.query()
    }

    /// The query read as `application/x-www-form-urlencoded` pairs, decoded,
    /// in written order with repeated names kept.
    pub fn query_pairs(&self) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
        self.url.query_pairs()
    }

    /// The text after the `#`, still percent-encoded.
    #[must_use]
    pub fn fragment(&self) -> Option<&str> {
        self.url.fragment()
    }
}

impl fmt::Display for WhatwgUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests;
