// Project:   grippo
// File:      crates/grippo/src/sub/text/uri/java.rs
// Purpose:   URI parts as java.net.URI reads them, with the java.net.URL fallback
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! URI parts as `java.net.URI` reads them, falling back to `java.net.URL`
//! where `URI` throws, and nothing where both do.
//!
//! The rules come from the JDK's `URI$Parser` and `URL` constructor: RFC
//! 2396's legal characters, a scheme name required before the first colon
//! ahead of any `/`, `?` or `#`, an authority that is server-based only
//! when its host and port both read, and a fallback that knows six
//! protocols, trims the text and decodes nothing.

use std::borrow::Cow;
use std::net::Ipv6Addr;

use super::percent::{self, Mode};
use super::{UriRef, split};

/// Which Java parser took the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reading {
    /// `java.net.URI`, hierarchical. Its getters decode the path and query once.
    Uri,
    /// `java.net.URI`, opaque: a scheme whose remainder doesn't start with
    /// `/`, such as `mailto:`. Only the scheme and fragment are set.
    Opaque,
    /// The `java.net.URL` fallback, read from the text with leading and
    /// trailing spaces and controls trimmed. It decodes nothing.
    Url,
}

/// A URI's parts as the Java reading reports them. Each part borrows the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct JavaParts<'a> {
    /// Which Java parser took the text.
    pub reading: Reading,
    /// The scheme, as written.
    pub scheme: Option<&'a str>,
    /// The user info before the `@` of a server-based authority.
    pub user_info: Option<&'a str>,
    /// The host, non-empty. Under [`Reading::Uri`] only a server-based
    /// authority has one, so a registry authority such as `m1:1,m2:2` has none.
    pub host: Option<&'a str>,
    /// The port of a server-based authority. Java's is an `int`, so a port
    /// past `i32::MAX` makes the authority registry-based, with no port.
    pub port: Option<u32>,
    /// The path as written. `Some("")` where an authority has no path, and
    /// `None` where neither is there.
    pub path: Option<&'a str>,
    /// The query as written.
    pub query: Option<&'a str>,
    /// The fragment, never decoded.
    pub fragment: Option<&'a str>,
}

impl<'a> JavaParts<'a> {
    /// The user info before its first `:`, or all of it.
    #[must_use]
    pub fn username(&self) -> Option<&'a str> {
        self.user_info
            .map(|info| info.split_once(':').map_or(info, |(name, _)| name))
    }

    /// The user info after its first `:`.
    #[must_use]
    pub fn password(&self) -> Option<&'a str> {
        self.user_info
            .and_then(|info| info.split_once(':'))
            .map(|(_, password)| password)
    }

    /// The path as `getPath` returns it: decoded once under
    /// [`Reading::Uri`], with bad UTF-8 as U+FFFD, and as written otherwise.
    #[must_use]
    pub fn decoded_path(&self) -> Option<Cow<'a, str>> {
        self.path.map(|path| self.decoded(path))
    }

    /// The query as `getQuery` returns it, decoded as [`Self::decoded_path`] is.
    #[must_use]
    pub fn decoded_query(&self) -> Option<Cow<'a, str>> {
        self.query.map(|query| self.decoded(query))
    }

    fn decoded(&self, part: &'a str) -> Cow<'a, str> {
        match self.reading {
            Reading::Uri => percent::decode(part, Mode::URI).unwrap_or(Cow::Borrowed(part)),
            Reading::Opaque | Reading::Url => Cow::Borrowed(part),
        }
    }
}

/// `text`'s parts as `java.net.URI` reads them, or as `java.net.URL` does
/// where `URI` throws, or `None` where both throw or the text is empty.
#[must_use]
pub fn parts(text: &str) -> Option<JavaParts<'_>> {
    if text.is_empty() {
        return None;
    }
    let mut uri = split(text);
    let mut server = server_authority(&uri);
    let rest = &text[uri.scheme.map_or(0, |scheme| scheme.len() + 1)..];
    let opaque = uri.scheme.is_some() && !rest.starts_with('/');
    let reading = if !uri_legal(text, rest, &uri, server) {
        // `java.net.URL` trims the characters at or below a space off both ends.
        uri = split(text.trim_matches(|c: char| c <= ' '));
        // Java reads no host, port or user info from an authority with two `@`.
        server = !uri.user_info.is_some_and(|info| info.contains('@'));
        if !url_parses(&uri, server) {
            return None;
        }
        Reading::Url
    } else if opaque {
        return Some(JavaParts {
            reading: Reading::Opaque,
            scheme: uri.scheme,
            user_info: None,
            host: None,
            port: None,
            path: None,
            query: None,
            fragment: uri.fragment,
        });
    } else {
        Reading::Uri
    };
    let path = (uri.host.is_some() || !uri.path.is_empty()).then_some(uri.path);
    Some(JavaParts {
        reading,
        scheme: uri.scheme,
        user_info: uri.user_info.filter(|_| server),
        host: uri.host.filter(|host| server && !host.is_empty()),
        port: uri
            .port
            .filter(|_| server)
            // An `int` first, as Java's `-0` is 0.
            .and_then(|port| port.parse::<i32>().ok())
            .and_then(|port| u32::try_from(port).ok()),
        path,
        query: uri.query,
        fragment: uri.fragment,
    })
}

/// Whether `java.net.URI` takes `text`, which is `rest` after its scheme and
/// `uri` split.
///
/// The first colon before any `/`, `?` or `#` needs a scheme name in front, a
/// scheme needs something after it and `//` can't end the text. A bracket is
/// legal in a server's host, an opaque part, a query and a fragment.
fn uri_legal(text: &str, rest: &str, uri: &UriRef<'_>, server: bool) -> bool {
    let stop = text.find(['/', '?', '#']).unwrap_or(text.len());
    if (uri.scheme.is_none() && text[..stop].contains(':'))
        || (uri.scheme.is_some() && (rest.is_empty() || rest.starts_with('#')))
        || rest == "//"
        || uri.fragment.is_some_and(|fragment| fragment.contains('#'))
    {
        return false;
    }
    let bracketed = |part: &str| part.contains(['[', ']']);
    if rest.starts_with('/') || uri.scheme.is_none() {
        let authority = [uri.user_info, uri.host, uri.port];
        if bracketed(uri.path) || (!server && authority.into_iter().flatten().any(bracketed)) {
            return false;
        }
    }
    // A bracketed host has been read whole, and its zone's `%` is no escape.
    let zoned = uri.host.filter(|host| host.starts_with('['));
    let (before, after) = zoned.and_then(|h| text.split_once(h)).unwrap_or((text, ""));
    legal(before) && legal(after)
}

/// Whether `part` holds no control, no space and no ASCII character RFC 2396
/// leaves out but `#`, `[` and `]`, and every `%` has two hex digits.
fn legal(part: &str) -> bool {
    let bytes = part.as_bytes();
    let escape = |at: usize| {
        let hex = bytes.get(at + 1..at + 3);
        hex.is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    };
    let ascii = bytes.iter().enumerate().all(|(at, b)| match b {
        b'%' => escape(at),
        b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}' => false,
        _ => *b > b' ' && *b != 0x7F,
    });
    ascii && (part.is_ascii() || !part.contains(|c: char| c.is_control() || is_space_char(c)))
}

/// Whether `port` is what `Integer.parseInt` reads from a URI's port: empty,
/// for no port, or digits no greater than `i32::MAX`.
fn port_fits(port: &str) -> bool {
    port.is_empty() || (port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<i32>().is_ok())
}

/// Whether `host` is a bracketed IPv6 address, alone or with a zone id of
/// characters `zone` takes after a `%`.
fn ipv6_reference(host: &str, zone: impl Fn(char) -> bool) -> bool {
    let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) else {
        return false;
    };
    let (address, id) = inner.split_once('%').unwrap_or((inner, "0"));
    !id.is_empty() && id.chars().all(zone) && address.parse::<Ipv6Addr>().is_ok()
}

/// Java's `Character.isSpaceChar`: the Unicode space separators.
const fn is_space_char(c: char) -> bool {
    matches!(
        c,
        ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// Whether `java.net.URI` reads the authority as server-based: at most one
/// `@`, no bracket in the user info, a hostname, IPv4 address or bracketed IPv6
/// host and a port of digits that fits an `i32`, all at once.
fn server_authority(uri: &UriRef<'_>) -> bool {
    let zone = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.');
    let host = |host: &str| ipv6_reference(host, zone) || ipv4_address(host) || hostname(host);
    uri.host.is_some_and(host)
        && uri.port.is_none_or(port_fits)
        && !uri
            .user_info
            .is_some_and(|info| info.contains(['@', '[', ']']))
}

/// Java's `parseIPv4Address`: four groups of one to three digits up to 255,
/// leading zeros allowed, which `Ipv4Addr`'s parse refuses.
fn ipv4_address(host: &str) -> bool {
    let mut groups = 0_usize;
    for group in host.split('.') {
        groups += 1;
        if group.is_empty() || group.len() > 3 || !group.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if group.parse::<u16>().is_ok_and(|octet| octet > 255) {
            return false;
        }
    }
    groups == 4
}

/// Java's `parseHostname`: labels of ASCII letters, digits and inner
/// dashes, one trailing dot allowed, and a qualified name's last label
/// starting with a letter.
fn hostname(host: &str) -> bool {
    let trimmed = host
        .strip_suffix('.')
        .filter(|head| !head.is_empty())
        .unwrap_or(host);
    let mut labels = 0_usize;
    let mut last_first = 0_u8;
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        let (Some(&first), Some(&end)) = (bytes.first(), bytes.last()) else {
            return false;
        };
        if !first.is_ascii_alphanumeric()
            || !end.is_ascii_alphanumeric()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
        labels += 1;
        last_first = first;
    }
    labels == 1 || last_first.is_ascii_alphabetic()
}

/// Whether the `java.net.URL` fallback parses: a protocol the JDK ships a
/// handler for and, where it reads a `server`, a host that is an IPv6 address
/// in brackets or has no colon, and a port that is empty or an `i32` from -1,
/// Java's for no port. The JDK splits at the first colon, so one left in the
/// host is in its port, which then doesn't read.
fn url_parses(uri: &UriRef<'_>, server: bool) -> bool {
    let Some(scheme) = uri.scheme else {
        return false;
    };
    let port = |port: &str| port.is_empty() || port.parse::<i32>().is_ok_and(|port| port >= -1);
    ["http", "https", "file", "ftp", "jar", "mailto"]
        .iter()
        .any(|name| scheme.eq_ignore_ascii_case(name))
        && (!server
            || (uri.port.is_none_or(port)
                && uri.host.is_none_or(|host| {
                    if host.starts_with('[') {
                        ipv6_reference(host, |_| true)
                    } else {
                        !host.contains(':')
                    }
                })))
}
