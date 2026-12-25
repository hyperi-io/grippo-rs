// Project:   grippo
// File:      crates/grippo/src/sub/text/domain/tests.rs
// Purpose:   Tests for splitting a host name at its public suffix
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use super::{Case, DomainSplit, SuffixKind, split};

/// Suffix, registrable, subdomain and kind.
type Spans<'a> = (&'a str, Option<&'a str>, Option<&'a str>, SuffixKind);

fn spans<'a>(d: &DomainSplit<'a>) -> Spans<'a> {
    (d.suffix, d.registrable, d.subdomain, d.kind)
}

/// Names from both consumers' tests, as the spans each builds its own answer from.
#[test]
fn names_split_at_their_public_suffix() {
    use SuffixKind::{Icann, Private, Unlisted};
    let cases: &[(&str, Case, Spans<'_>)] = &[
        (
            "www.example.com",
            Case::Fold,
            ("com", Some("example.com"), Some("www"), Icann),
        ),
        (
            "a.example.co.uk",
            Case::Fold,
            ("co.uk", Some("example.co.uk"), Some("a"), Icann),
        ),
        (
            "B.ROOT-SERVERS.NET",
            Case::Fold,
            ("NET", Some("ROOT-SERVERS.NET"), Some("B"), Icann),
        ),
        (
            "B.ROOT-SERVERS.NET",
            Case::AsGiven,
            ("NET", Some("ROOT-SERVERS.NET"), Some("B"), Unlisted),
        ),
        (
            "WWW.EXAMPLE.CO.UK",
            Case::AsGiven,
            ("UK", Some("CO.UK"), Some("WWW.EXAMPLE"), Unlisted),
        ),
        (
            "WWW.EXAMPLE.CO.UK",
            Case::Fold,
            ("CO.UK", Some("EXAMPLE.CO.UK"), Some("WWW"), Icann),
        ),
        (
            "9.113.0.203.in-addr.arpa",
            Case::Fold,
            (
                "in-addr.arpa",
                Some("203.in-addr.arpa"),
                Some("9.113.0"),
                Icann,
            ),
        ),
        (
            "build-cache.us-east-1.amazonaws.com",
            Case::Fold,
            (
                "us-east-1.amazonaws.com",
                Some("build-cache.us-east-1.amazonaws.com"),
                None,
                Private,
            ),
        ),
        (
            "static-s-msn-com.akamaized.net",
            Case::Fold,
            (
                "akamaized.net",
                Some("static-s-msn-com.akamaized.net"),
                None,
                Private,
            ),
        ),
        (
            "domain.tld",
            Case::Fold,
            ("tld", Some("domain.tld"), None, Unlisted),
        ),
        // No label is checked, so an underscore, an address and a space split as any name does.
        (
            "_dmarc.example.com",
            Case::Fold,
            ("com", Some("example.com"), Some("_dmarc"), Icann),
        ),
        (
            "192.0.2.1",
            Case::Fold,
            ("1", Some("2.1"), Some("192.0"), Unlisted),
        ),
        (
            "my host.com",
            Case::Fold,
            ("com", Some("my host.com"), None, Icann),
        ),
        ("localhost", Case::Fold, ("localhost", None, None, Unlisted)),
        ("co.uk", Case::Fold, ("co.uk", None, None, Icann)),
        (
            "example.com.",
            Case::Fold,
            ("com", Some("example.com"), None, Icann),
        ),
        (
            "a.example.com.example.com",
            Case::Fold,
            ("com", Some("example.com"), Some("a.example.com"), Icann),
        ),
        (
            "B\u{fc}cher.EXAMPLE.CO.UK",
            Case::Fold,
            ("CO.UK", Some("EXAMPLE.CO.UK"), Some("B\u{fc}cher"), Icann),
        ),
        (
            "\u{c4}\u{d6}.Example.COM",
            Case::Fold,
            ("COM", Some("Example.COM"), Some("\u{c4}\u{d6}"), Icann),
        ),
    ];
    for (name, case, want) in cases {
        let got = split(name, *case).unwrap_or_else(|| panic!("{name} splits"));
        assert_eq!(spans(&got), *want, "{name} {case:?}");
        assert_eq!(got.known(), want.3 != Unlisted, "{name}");
    }
}

#[test]
fn names_that_cant_split_give_none() {
    let long = "a.".repeat(127) + "com";
    for name in ["", ".", "..", ".com", long.as_str()] {
        assert_eq!(split(name, Case::Fold), None, "{name:?}");
    }
}

/// A name folds the same at 62 to 66 bytes, where the HTTP header fold's buffer
/// ends, and at the longest the splitter takes, keeping the case it was written in.
#[test]
fn a_name_folds_the_same_at_every_length_it_takes() {
    for len in [62, 63, 64, 65, 66, 253] {
        let name = format!("{}.CO.UK", "W".repeat(len - ".CO.UK".len()));
        let got = split(&name, Case::Fold).unwrap_or_else(|| panic!("{len} splits"));
        let want = ("CO.UK", Some(name.as_str()), None, SuffixKind::Icann);
        assert_eq!(spans(&got), want, "{len}");
        let as_given = split(&name, Case::AsGiven).unwrap_or_else(|| panic!("{len} splits"));
        assert_eq!(as_given.suffix, "UK", "{len}");
        assert!(!as_given.known(), "{len}");
    }
}
