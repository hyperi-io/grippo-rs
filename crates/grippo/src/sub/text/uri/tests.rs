// Project:   grippo
// File:      crates/grippo/src/sub/text/uri/tests.rs
// Purpose:   Tests for splitting URI references
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::borrow::Cow;
use std::fmt::Write as _;

use proptest::prelude::*;

use super::java::{JavaParts, Reading, parts};
use super::percent::{BadEscape, Mode, PercentError, Plus, Utf8, decode, decode_into};
use super::{UriRef, extension, split};

/// What a Java reading reports, path and query as their getters decode them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Want<'a> {
    reading: Reading,
    scheme: Option<&'a str>,
    user_info: Option<&'a str>,
    host: Option<&'a str>,
    port: Option<u32>,
    path: Option<&'a str>,
    extension: Option<&'a str>,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

const URI: Want<'static> = Want {
    reading: Reading::Uri,
    scheme: None,
    user_info: None,
    host: None,
    port: None,
    path: None,
    extension: None,
    query: None,
    fragment: None,
};

const URL: Want<'static> = Want {
    reading: Reading::Url,
    ..URI
};

const OPAQUE: Want<'static> = Want {
    reading: Reading::Opaque,
    ..URI
};

const fn path(path: &str) -> Want<'_> {
    Want {
        path: Some(path),
        ..URI
    }
}

/// A reading's spans, with the decoded path, its extension and the decoded query beside them.
type Seen<'a> = (Want<'a>, Option<String>, Option<String>, Option<String>);

fn seen<'a>(p: &JavaParts<'a>) -> Seen<'a> {
    let decoded_path = p.decoded_path().map(Cow::into_owned);
    let ext = decoded_path
        .as_deref()
        .and_then(extension)
        .map(str::to_owned);
    let query = p.decoded_query().map(Cow::into_owned);
    let shape = Want {
        reading: p.reading,
        scheme: p.scheme,
        user_info: p.user_info,
        host: p.host,
        port: p.port,
        path: None,
        extension: None,
        query: None,
        fragment: p.fragment,
    };
    (shape, decoded_path, ext, query)
}

/// `java.net.URI` takes no control, no space and none of a few ASCII characters in a path.
#[test]
fn java_parts_take_each_character_a_path_may_hold() {
    for c in '\0'..='\u{3100}' {
        let illegal = c.is_control() || c.is_whitespace() || r#""<>\^`{|}%[]"#.contains(c);
        let found = parts(&format!("/a{c}b")).is_some();
        assert_eq!(found, !illegal, "{c:?}");
    }
}

/// The consumer's URI cases, the reference engine's captured answers among
/// them, and the JDK's readings. `None` means neither Java parser takes it.
#[test]
#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn java_parts_read_as_the_jdk_does() {
    let cases: Vec<(&str, Option<Want<'_>>)> = vec![
        // Captured from the reference engine.
        ("/config/", Some(path("/config/"))),
        ("/", Some(path("/"))),
        (
            "http://10.24.7.61/samples/setup.com",
            Some(Want {
                scheme: Some("http"),
                host: Some("10.24.7.61"),
                path: Some("/samples/setup.com"),
                extension: Some("com"),
                ..URI
            }),
        ),
        (
            "/ips/sig1.pdf",
            Some(Want {
                extension: Some("pdf"),
                ..path("/ips/sig1.pdf")
            }),
        ),
        (
            "/api/v1/status/fan-log?zone=lab",
            Some(Want {
                query: Some("zone=lab"),
                ..path("/api/v1/status/fan-log")
            }),
        ),
        (
            "/api/v1/config/log.export/setting?zone=lab",
            Some(Want {
                query: Some("zone=lab"),
                ..path("/api/v1/config/log.export/setting")
            }),
        ),
        ("subdomain.domain.tld", Some(path("subdomain.domain.tld"))),
        ("url.com", Some(path("url.com"))),
        (
            "https://10.24.7.92/docs/q3/report.pdf",
            Some(Want {
                scheme: Some("https"),
                host: Some("10.24.7.92"),
                path: Some("/docs/q3/report.pdf"),
                extension: Some("pdf"),
                ..URI
            }),
        ),
        // Authority forms.
        (
            "https://bob:hunter2@example.com:8443/a?b=1#c",
            Some(Want {
                scheme: Some("https"),
                user_info: Some("bob:hunter2"),
                host: Some("example.com"),
                port: Some(8443),
                path: Some("/a"),
                query: Some("b=1"),
                fragment: Some("c"),
                ..URI
            }),
        ),
        (
            "https://u@ex.com:8443/a/b.php?q=1#f",
            Some(Want {
                scheme: Some("https"),
                user_info: Some("u"),
                host: Some("ex.com"),
                port: Some(8443),
                path: Some("/a/b.php"),
                extension: Some("php"),
                query: Some("q=1"),
                fragment: Some("f"),
                ..URI
            }),
        ),
        (
            "http://[2001:db8::1]:8080/x",
            Some(Want {
                scheme: Some("http"),
                host: Some("[2001:db8::1]"),
                port: Some(8080),
                path: Some("/x"),
                ..URI
            }),
        ),
        (
            "http://[2001:db8::1]/x",
            Some(Want {
                scheme: Some("http"),
                host: Some("[2001:db8::1]"),
                path: Some("/x"),
                ..URI
            }),
        ),
        (
            "http://[fe80::1%25eth0]/a",
            Some(Want {
                scheme: Some("http"),
                host: Some("[fe80::1%25eth0]"),
                path: Some("/a"),
                ..URI
            }),
        ),
        (
            "mongodb://db-a:27017,db-b:27018/?replicaSet=rs1",
            Some(Want {
                scheme: Some("mongodb"),
                path: Some("/"),
                query: Some("replicaSet=rs1"),
                ..URI
            }),
        ),
        (
            "http://example.com:80-/a",
            Some(Want {
                scheme: Some("http"),
                path: Some("/a"),
                ..URI
            }),
        ),
        (
            "http://my_host.example.com/a",
            Some(Want {
                scheme: Some("http"),
                path: Some("/a"),
                ..URI
            }),
        ),
        (
            "http://host-.example.com/a",
            Some(Want {
                scheme: Some("http"),
                path: Some("/a"),
                ..URI
            }),
        ),
        (
            "http://a.1/x",
            Some(Want {
                scheme: Some("http"),
                path: Some("/x"),
                ..URI
            }),
        ),
        (
            "https://www.CAF\u{e9}.com",
            Some(Want {
                scheme: Some("https"),
                path: Some(""),
                ..URI
            }),
        ),
        (
            "HTTP://EXAMPLE.COM/",
            Some(Want {
                scheme: Some("HTTP"),
                host: Some("EXAMPLE.COM"),
                path: Some("/"),
                ..URI
            }),
        ),
        (
            "https://example.com:443",
            Some(Want {
                scheme: Some("https"),
                host: Some("example.com"),
                port: Some(443),
                path: Some(""),
                ..URI
            }),
        ),
        (
            "https://203.0.113.24:9443/api/v1/jobs",
            Some(Want {
                scheme: Some("https"),
                host: Some("203.0.113.24"),
                port: Some(9443),
                path: Some("/api/v1/jobs"),
                ..URI
            }),
        ),
        (
            "http://www.example.org/download/eicar.com.txt",
            Some(Want {
                scheme: Some("http"),
                host: Some("www.example.org"),
                path: Some("/download/eicar.com.txt"),
                extension: Some("txt"),
                ..URI
            }),
        ),
        (
            "https://example.com/config/",
            Some(Want {
                scheme: Some("https"),
                host: Some("example.com"),
                path: Some("/config/"),
                ..URI
            }),
        ),
        // Decoded once on the URI reading, never on the URL reading.
        (
            "/a%20b?q=%7B1%7D",
            Some(Want {
                query: Some("q={1}"),
                ..path("/a b")
            }),
        ),
        ("/a b", None),
        (
            "http://h/p?Extra=%255b%2522x%2522%255d",
            Some(Want {
                scheme: Some("http"),
                host: Some("h"),
                path: Some("/p"),
                query: Some("Extra=%5b%22x%22%5d"),
                ..URI
            }),
        ),
        (
            "http://example.com/static/..%2F..%2F..%2Fetc/hosts",
            Some(Want {
                scheme: Some("http"),
                host: Some("example.com"),
                path: Some("/static/../../../etc/hosts"),
                ..URI
            }),
        ),
        (
            "http://h/p?q=a+b&q=c",
            Some(Want {
                scheme: Some("http"),
                host: Some("h"),
                path: Some("/p"),
                query: Some("q=a+b&q=c"),
                ..URI
            }),
        ),
        (
            "http://h/p%FF",
            Some(Want {
                scheme: Some("http"),
                host: Some("h"),
                path: Some("/p\u{fffd}"),
                ..URI
            }),
        ),
        (
            "http://example.com/a?f[0]=x%20y",
            Some(Want {
                scheme: Some("http"),
                host: Some("example.com"),
                path: Some("/a"),
                query: Some("f[0]=x y"),
                ..URI
            }),
        ),
        (
            "http://example.com/a[1]?q=x%20y",
            Some(Want {
                scheme: Some("http"),
                host: Some("example.com"),
                path: Some("/a[1]"),
                query: Some("q=x%20y"),
                ..URL
            }),
        ),
        (
            "http://h/p?bad=%ZZ",
            Some(Want {
                scheme: Some("http"),
                host: Some("h"),
                path: Some("/p"),
                query: Some("bad=%ZZ"),
                ..URL
            }),
        ),
        (
            "http://h/a b",
            Some(Want {
                scheme: Some("http"),
                host: Some("h"),
                path: Some("/a b"),
                ..URL
            }),
        ),
        (
            "http://exam[ple.com/a",
            Some(Want {
                scheme: Some("http"),
                host: Some("exam[ple.com"),
                path: Some("/a"),
                ..URL
            }),
        ),
        (
            "https:// ",
            Some(Want {
                scheme: Some("https"),
                path: Some(""),
                ..URL
            }),
        ),
        (
            "file:///a b:c",
            Some(Want {
                scheme: Some("file"),
                path: Some("/a b:c"),
                ..URL
            }),
        ),
        // A port is Java's `int`: past `i32::MAX` the authority is a registry
        // name, an empty port is none, and a bracketed host has no registry
        // reading to fall to.
        (
            "http://example.org:2147483647/a",
            Some(Want {
                scheme: Some("http"),
                host: Some("example.org"),
                port: Some(2_147_483_647),
                path: Some("/a"),
                ..URI
            }),
        ),
        (
            "http://example.org:2147483648/a",
            Some(Want {
                scheme: Some("http"),
                path: Some("/a"),
                ..URI
            }),
        ),
        (
            "http://example.org:/a",
            Some(Want {
                scheme: Some("http"),
                host: Some("example.org"),
                path: Some("/a"),
                ..URI
            }),
        ),
        (
            "http://[::1]:2147483647/a",
            Some(Want {
                scheme: Some("http"),
                host: Some("[::1]"),
                port: Some(2_147_483_647),
                path: Some("/a"),
                ..URI
            }),
        ),
        (
            "http://[::1]:/a",
            Some(Want {
                scheme: Some("http"),
                host: Some("[::1]"),
                path: Some("/a"),
                ..URI
            }),
        ),
        ("http://[::1]:2147483648/a", None),
        ("http://[::1]:80x/a", None),
        (
            "http://example.org:2147483647/a b",
            Some(Want {
                scheme: Some("http"),
                host: Some("example.org"),
                port: Some(2_147_483_647),
                path: Some("/a b"),
                ..URL
            }),
        ),
        ("http://example.org:2147483648/a b", None),
        // A fragment holds no `#`, so a second one leaves only the URL reading.
        (
            "http://example.org/p#a",
            Some(Want {
                scheme: Some("http"),
                host: Some("example.org"),
                path: Some("/p"),
                fragment: Some("a"),
                ..URI
            }),
        ),
        (
            "http://example.org/p#a#b",
            Some(Want {
                scheme: Some("http"),
                host: Some("example.org"),
                path: Some("/p"),
                fragment: Some("a#b"),
                ..URL
            }),
        ),
        (
            "http://example.org/p?q#a#b",
            Some(Want {
                scheme: Some("http"),
                host: Some("example.org"),
                path: Some("/p"),
                query: Some("q"),
                fragment: Some("a#b"),
                ..URL
            }),
        ),
        ("foo://example.org/p#a#b", None),
        ("/p#a#b", None),
        // Empty paths.
        (
            "http://example.com?q=1",
            Some(Want {
                scheme: Some("http"),
                host: Some("example.com"),
                path: Some(""),
                query: Some("q=1"),
                ..URI
            }),
        ),
        (
            "?q=1",
            Some(Want {
                query: Some("q=1"),
                ..URI
            }),
        ),
        ("/a/b:c", Some(path("/a/b:c"))),
        // Opaque.
        (
            "blob:chrome-extension://abcdef/1234-5678",
            Some(Want {
                scheme: Some("blob"),
                ..OPAQUE
            }),
        ),
        (
            "mailto:someone@example.com#top",
            Some(Want {
                scheme: Some("mailto"),
                fragment: Some("top"),
                ..OPAQUE
            }),
        ),
        // Neither reading.
        ("", None),
        ("203.0.113.24:8080/index.html", None),
        ("hxxp://c2[.]example[.]net/stage/two", None),
        ("http://[192.0.2.8:80]/cgi-bin/env.sh", None),
        ("http://web-pool.example.com:80-/ ", None),
        ("h ttp://example.com/a", None),
        ("http://h:80-/ ", None),
        // The rows docs/uri.md shows.
        (
            "mongodb://m1:27017,m2:27018/?replicaSet=rs0",
            Some(Want {
                scheme: Some("mongodb"),
                path: Some("/"),
                query: Some("replicaSet=rs0"),
                ..URI
            }),
        ),
        (
            "http://example.com/admin/..%2F..%2Ffile",
            Some(Want {
                scheme: Some("http"),
                host: Some("example.com"),
                path: Some("/admin/../../file"),
                ..URI
            }),
        ),
        (
            "blob:chrome-extension://abcdef/1234",
            Some(Want {
                scheme: Some("blob"),
                ..OPAQUE
            }),
        ),
    ];

    for (input, want) in cases {
        let got = parts(input);
        let Some(want) = want else {
            assert_eq!(got, None, "input: {input:?}");
            continue;
        };
        let got = got.unwrap_or_else(|| panic!("no parts for {input:?}"));
        let (shape, decoded_path, ext, query) = seen(&got);
        let want_shape = Want {
            path: None,
            extension: None,
            query: None,
            ..want
        };
        assert_eq!(shape, want_shape, "input: {input:?}");
        assert_eq!(decoded_path.as_deref(), want.path, "path of {input:?}");
        assert_eq!(ext.as_deref(), want.extension, "extension of {input:?}");
        assert_eq!(query.as_deref(), want.query, "query of {input:?}");
    }
}

/// Host forms `java.net.URI` reads as server-based, then forms it reads as a registry.
#[test]
fn java_hosts_that_read_as_a_server() {
    for (input, host) in [
        ("http://localhost:8080/a", "localhost"),
        ("http://example.com./a", "example.com."),
        ("http://a-b.c-d.example/a", "a-b.c-d.example"),
        ("http://010.1.1.1/a", "010.1.1.1"),
        ("http://1a.example/a", "1a.example"),
        ("http://255.255.255.255/a", "255.255.255.255"),
        ("http://256.1.1.1.x/a", "256.1.1.1.x"),
        ("http://[2001:db8::1]:80/a", "[2001:db8::1]"),
        ("http://a/b", "a"),
        ("http://9/b", "9"),
    ] {
        let got = parts(input).and_then(|p| p.host);
        assert_eq!(got, Some(host), "input: {input}");
    }
    for input in [
        "http://256.1.1.1/a",
        "http://1.2.3/a",
        "http://-a.example/a",
        "http://a..b/a",
        "http://./a",
        "http://1.2.3.4.5/a",
        "http://h:+80/a",
        "http://a@b@h:80/a",
        "http://u:p@my_host/a",
        "http://u@/a",
    ] {
        let got = parts(input).map(|p| (p.reading, p.user_info, p.host, p.port));
        let want = Some((Reading::Uri, None, None, None));
        assert_eq!(got, want, "input: {input}");
    }
}

/// The forms JDK 25 takes, and by which reader, with the user info, host, port and decoded path.
#[test]
fn java_forms_read_by_the_reader_the_jdk_uses() {
    use Reading::{Opaque, Uri, Url};
    type Row = (
        &'static str,
        Reading,
        Option<&'static str>,
        Option<&'static str>,
        Option<u32>,
        Option<&'static str>,
    );
    let rows: [Row; 29] = [
        (
            "http://[::1%eth0]/%41",
            Uri,
            None,
            Some("[::1%eth0]"),
            None,
            Some("/A"),
        ),
        (
            "http://u@[::1%e_0.]:80",
            Uri,
            Some("u"),
            Some("[::1%e_0.]"),
            Some(80),
            Some(""),
        ),
        (
            "http://[::1%25!]/%41",
            Url,
            None,
            Some("[::1%25!]"),
            None,
            Some("/%41"),
        ),
        (
            "http://[::1%eth0]/?[::1%eth0]",
            Url,
            None,
            Some("[::1%eth0]"),
            None,
            Some("/"),
        ),
        ("http://a@b@[::1]:80/x", Url, None, None, None, Some("/x")),
        ("http://a@b@h:x/a b", Url, None, None, None, Some("/a b")),
        (
            "http://u@h:80/a b",
            Url,
            Some("u"),
            Some("h"),
            Some(80),
            Some("/a b"),
        ),
        (
            "http://h:+80/a b",
            Url,
            None,
            Some("h"),
            Some(80),
            Some("/a b"),
        ),
        ("http://h:-1/a b", Url, None, Some("h"), None, Some("/a b")),
        (
            "http://h:-0/a b",
            Url,
            None,
            Some("h"),
            Some(0),
            Some("/a b"),
        ),
        (
            "http://[1]@h/x",
            Url,
            Some("[1]"),
            Some("h"),
            None,
            Some("/x"),
        ),
        ("http:", Url, None, None, None, None),
        ("https:#f", Url, None, None, None, None),
        ("https://", Url, None, None, None, Some("")),
        ("https://?q", Uri, None, None, None, Some("")),
        ("foo://#f", Uri, None, None, None, Some("")),
        ("//#f", Uri, None, None, None, Some("")),
        ("//h", Uri, None, Some("h"), None, Some("")),
        ("foo:///", Uri, None, None, None, Some("/")),
        ("foo://@/p", Uri, None, None, None, Some("/p")),
        ("foo://:80/p", Uri, None, None, None, Some("/p")),
        ("foo:?q", Opaque, None, None, None, None),
        ("urn:[x]", Opaque, None, None, None, None),
        ("mailto:u[1]@example.com", Opaque, None, None, None, None),
        ("urn:a?x[2]#z[", Opaque, None, None, None, None),
        ("?a[1]", Uri, None, None, None, None),
        ("#a[1]", Uri, None, None, None, None),
        ("a/b:c", Uri, None, None, None, Some("a/b:c")),
        ("mailto:a b", Url, None, None, None, Some("a b")),
    ];
    for (input, reading, user_info, host, port, path) in rows {
        let p = parts(input).unwrap_or_else(|| panic!("no parts for {input}"));
        let got = (p.reading, p.user_info, p.host, p.port);
        assert_eq!(got, (reading, user_info, host, port), "input: {input}");
        assert_eq!(p.decoded_path().as_deref(), path, "path of {input}");
    }
    for input in [
        "foo:",
        "foo:#f",
        "foo://",
        "//",
        ":a",
        "x://[::1%25!]/p",
        "http://[::1%]/p",
        "http://[::1]x/p",
        "http://[]/p",
        "urn:%zz",
        "/a[1]",
        "a[1]",
        "http://h:80:90/a b",
        "http://h::80/a b",
        "http://h:80:/a b",
        "http://::1/a b",
        "http://h:-2/a b",
        "http://[x]/a b",
    ] {
        assert_eq!(parts(input), None, "input: {input}");
    }
}

#[test]
fn java_user_info_splits_at_its_first_colon() {
    let cases = [
        (
            "https://bob:hunter2@example.com/",
            Some("bob"),
            Some("hunter2"),
        ),
        ("https://bob@example.com/", Some("bob"), None),
        ("https://bob:a:b@example.com/", Some("bob"), Some("a:b")),
        ("https://:pw@example.com/", Some(""), Some("pw")),
        ("https://example.com/", None, None),
    ];
    for (input, username, password) in cases {
        let p = parts(input).unwrap_or_else(|| panic!("no parts for {input}"));
        assert_eq!(
            (p.username(), p.password()),
            (username, password),
            "{input}"
        );
    }
}

#[test]
fn java_parts_borrow_when_nothing_decodes() {
    let p = parts("http://h/a/b?q=1").unwrap();
    assert!(matches!(p.decoded_path(), Some(Cow::Borrowed("/a/b"))));
    assert!(matches!(p.decoded_query(), Some(Cow::Borrowed("q=1"))));
}

fn rebuild(u: &UriRef<'_>) -> String {
    let mut out = String::new();
    if let Some(scheme) = u.scheme {
        out.push_str(scheme);
        out.push(':');
    }
    if let Some(host) = u.host {
        out.push_str("//");
        if let Some(info) = u.user_info {
            out.push_str(info);
            out.push('@');
        }
        out.push_str(host);
        if let Some(port) = u.port {
            out.push(':');
            out.push_str(port);
        }
    }
    out.push_str(u.path);
    if let Some(query) = u.query {
        out.push('?');
        out.push_str(query);
    }
    if let Some(fragment) = u.fragment {
        out.push('#');
        out.push_str(fragment);
    }
    out
}

/// Scheme, user info, host, port, path, query and fragment.
type Split = (
    Option<&'static str>,
    Option<&'static str>,
    Option<&'static str>,
    Option<&'static str>,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
);

#[test]
fn split_takes_any_reference_apart() {
    let cases: &[(&str, Split)] = &[
        (
            "https://u:p@h:8/a?q#f",
            (
                Some("https"),
                Some("u:p"),
                Some("h"),
                Some("8"),
                "/a",
                Some("q"),
                Some("f"),
            ),
        ),
        ("/a/b", (None, None, None, None, "/a/b", None, None)),
        ("", (None, None, None, None, "", None, None)),
        ("a:b", (Some("a"), None, None, None, "b", None, None)),
        ("1a:b", (None, None, None, None, "1a:b", None, None)),
        ("//h", (None, None, Some("h"), None, "", None, None)),
        ("x://", (Some("x"), None, Some(""), None, "", None, None)),
        (
            "x://a@b@c:",
            (Some("x"), Some("a@b"), Some("c"), Some(""), "", None, None),
        ),
        (
            "x://[::1]",
            (Some("x"), None, Some("[::1]"), None, "", None, None),
        ),
        (
            "x://[::1]:9/",
            (Some("x"), None, Some("[::1]"), Some("9"), "/", None, None),
        ),
        (
            "a?b#c?d",
            (None, None, None, None, "a", Some("b"), Some("c?d")),
        ),
        ("a#b?c", (None, None, None, None, "a", None, Some("b?c"))),
        ("/a:b", (None, None, None, None, "/a:b", None, None)),
        (":a", (None, None, None, None, ":a", None, None)),
    ];
    for (input, want) in cases {
        let u = split(input);
        let got = (
            u.scheme,
            u.user_info,
            u.host,
            u.port,
            u.path,
            u.query,
            u.fragment,
        );
        assert_eq!(&got, want, "input: {input:?}");
        assert_eq!(rebuild(&u), *input);
    }
}

#[test]
fn extension_is_the_last_segments_suffix() {
    for (input, want) in [
        ("/samples/setup.com", Some("com")),
        ("/a/b.tar.gz", Some("gz")),
        ("/config/", None),
        ("/a.b/c", None),
        ("/a.", None),
        ("/.profile", Some("profile")),
        ("subdomain.domain.tld", None),
        ("", None),
        ("/\u{e9}.\u{e9}", Some("\u{e9}")),
    ] {
        assert_eq!(extension(input), want, "input: {input:?}");
    }
}

const STRICT: Mode = Mode {
    plus: Plus::Space,
    bad_escape: BadEscape::Error,
    utf8: Utf8::Error,
};

/// Each mode's answer, `FORM` and `URI` as JDK 25 reads them.
#[test]
fn percent_decode_by_mode() {
    use PercentError::{BadEscape as Bad, Utf8 as NotUtf8};
    type Answer = Result<&'static str, PercentError>;
    let cases: &[(&str, Answer, Answer, Answer, Answer)] = &[
        // input, FORM, URI, LENIENT, STRICT
        ("a+b", Ok("a b"), Ok("a+b"), Ok("a+b"), Ok("a b")),
        ("a%20b", Ok("a b"), Ok("a b"), Ok("a b"), Ok("a b")),
        (
            "%C3%A9",
            Ok("\u{e9}"),
            Ok("\u{e9}"),
            Ok("\u{e9}"),
            Ok("\u{e9}"),
        ),
        (
            "%c3%a9",
            Ok("\u{e9}"),
            Ok("\u{e9}"),
            Ok("\u{e9}"),
            Ok("\u{e9}"),
        ),
        (
            "100%",
            Err(Bad { offset: 3 }),
            Err(Bad { offset: 3 }),
            Ok("100%"),
            Err(Bad { offset: 3 }),
        ),
        (
            "%zz",
            Err(Bad { offset: 0 }),
            Err(Bad { offset: 0 }),
            Ok("%zz"),
            Err(Bad { offset: 0 }),
        ),
        (
            "%4",
            Err(Bad { offset: 0 }),
            Err(Bad { offset: 0 }),
            Ok("%4"),
            Err(Bad { offset: 0 }),
        ),
        (
            "%+5",
            Err(Bad { offset: 0 }),
            Err(Bad { offset: 0 }),
            Ok("%+5"),
            Err(Bad { offset: 0 }),
        ),
        (
            "%-5",
            Err(Bad { offset: 0 }),
            Err(Bad { offset: 0 }),
            Ok("%-5"),
            Err(Bad { offset: 0 }),
        ),
        (
            "%%41",
            Err(Bad { offset: 0 }),
            Err(Bad { offset: 0 }),
            Ok("%A"),
            Err(Bad { offset: 0 }),
        ),
        (
            "%\u{e9}1",
            Err(Bad { offset: 0 }),
            Err(Bad { offset: 0 }),
            Ok("%\u{e9}1"),
            Err(Bad { offset: 0 }),
        ),
        (
            "%FF",
            Ok("\u{fffd}"),
            Ok("\u{fffd}"),
            Ok("\u{fffd}"),
            Err(NotUtf8 { valid_up_to: 0 }),
        ),
        (
            "ab%C3+%A9",
            Ok("ab\u{fffd} \u{fffd}"),
            Ok("ab\u{fffd}+\u{fffd}"),
            Ok("ab\u{fffd}+\u{fffd}"),
            Err(NotUtf8 { valid_up_to: 2 }),
        ),
        (
            "\u{e9}%41",
            Ok("\u{e9}A"),
            Ok("\u{e9}A"),
            Ok("\u{e9}A"),
            Ok("\u{e9}A"),
        ),
        ("abc", Ok("abc"), Ok("abc"), Ok("abc"), Ok("abc")),
        ("", Ok(""), Ok(""), Ok(""), Ok("")),
    ];
    for (input, form, uri, lenient, strict) in cases {
        for (mode, want) in [
            (Mode::FORM, form),
            (Mode::URI, uri),
            (Mode::LENIENT, lenient),
            (STRICT, strict),
        ] {
            let got = decode(input, mode);
            assert_eq!(
                got.as_deref().map_err(|e| *e),
                *want,
                "{input:?} under {mode:?}"
            );
        }
    }
}

#[test]
fn percent_decode_borrows_what_does_not_change() {
    for (input, mode) in [
        ("abc", Mode::FORM),
        ("a+b", Mode::URI),
        ("100%", Mode::LENIENT),
        ("%zz+", Mode::LENIENT),
        ("", STRICT),
    ] {
        assert!(
            matches!(decode(input, mode), Ok(Cow::Borrowed(_))),
            "{input:?} under {mode:?}"
        );
    }
    assert!(matches!(decode("a+b", Mode::FORM), Ok(Cow::Owned(_))));
}

/// A byte walk of the same rules, the property tests' reference.
fn reference(text: &str, mode: Mode) -> Result<String, PercentError> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'+' && mode.plus == Plus::Space {
            out.push(b' ');
            i += 1;
        } else if b == b'%' {
            let pair = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok());
            match pair.filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit())) {
                Some(h) => {
                    out.push(u8::from_str_radix(h, 16).unwrap());
                    i += 3;
                }
                None if mode.bad_escape == BadEscape::Keep => {
                    out.push(b'%');
                    i += 1;
                }
                None => return Err(PercentError::BadEscape { offset: i }),
            }
        } else {
            out.push(b);
            i += 1;
        }
    }
    match String::from_utf8(out) {
        Ok(s) => Ok(s),
        Err(e) if mode.utf8 == Utf8::Error => Err(PercentError::Utf8 {
            valid_up_to: e.utf8_error().valid_up_to(),
        }),
        Err(e) => Ok(String::from_utf8_lossy(e.as_bytes()).into_owned()),
    }
}

fn modes() -> impl Strategy<Value = Mode> {
    (any::<bool>(), any::<bool>(), any::<bool>()).prop_map(|(plus, keep, replace)| Mode {
        plus: if plus { Plus::Space } else { Plus::Literal },
        bad_escape: if keep {
            BadEscape::Keep
        } else {
            BadEscape::Error
        },
        utf8: if replace { Utf8::Replace } else { Utf8::Error },
    })
}

/// Text dense in `%`, `+`, hex digits and non-ASCII, where escapes go wrong.
fn escapish() -> impl Strategy<Value = String> {
    proptest::string::string_regex(
        "([%+]|%[0-9a-fA-F]{2}|%[0-9a-zA-Z+-]|[a-f0-9]|\u{e9}|\u{1f600}| ){0,24}",
    )
    .unwrap()
}

/// percent-encoding's lossy decode, the reading `Mode::LENIENT` matches.
fn crate_lossy(text: &str) -> String {
    percent_encoding::percent_decode_str(text)
        .decode_utf8_lossy()
        .into_owned()
}

/// `form_urlencoded`'s reading of a text with no `&` or `=`: one key, decoded.
fn crate_form(text: &str) -> String {
    form_urlencoded::parse(text.as_bytes())
        .next()
        .map_or_default(|(key, _)| key.into_owned())
}

fn any_text() -> impl Strategy<Value = String> {
    prop_oneof![escapish(), any::<String>()]
}

proptest! {
    #[test]
    fn percent_decode_matches_the_byte_walk(text in escapish(), mode in modes()) {
        let got = decode(&text, mode).map(Cow::into_owned);
        prop_assert_eq!(got, reference(&text, mode));
    }

    /// `decode_into` appends what `decode` returns, after what `out` held,
    /// and leaves `out` alone where nothing changes or it errors.
    #[test]
    fn percent_decode_into_appends_what_decode_returns(
        text in any_text(),
        mode in modes(),
    ) {
        let mut out = b"kept".to_vec();
        let wrote = decode_into(&text, mode, &mut out);
        match (decode(&text, mode), wrote) {
            (Ok(Cow::Borrowed(_)), Ok(false)) | (Err(_), Err(_)) => {
                prop_assert_eq!(out, b"kept");
            }
            (Ok(Cow::Owned(decoded)), Ok(true)) => {
                prop_assert_eq!(out, [b"kept".as_slice(), decoded.as_bytes()].concat());
            }
            (want, got) => prop_assert!(false, "{want:?} against {got:?}"),
        }
    }

    #[test]
    fn percent_decode_matches_the_byte_walk_on_any_text(text in any::<String>(), mode in modes()) {
        let got = decode(&text, mode).map(Cow::into_owned);
        prop_assert_eq!(got, reference(&text, mode));
    }

    /// Any text with some of its bytes escaped decodes back to itself.
    #[test]
    fn percent_decode_inverts_an_encode(
        text in any::<String>(),
        picks in proptest::collection::vec(any::<bool>(), 0..64),
    ) {
        let mut encoded = String::new();
        for (i, b) in text.bytes().enumerate() {
            if b == b'%' || b == b'+' || !b.is_ascii() || picks.get(i).copied().unwrap_or(false) {
                write!(encoded, "%{b:02X}").unwrap();
            } else {
                encoded.push(char::from(b));
            }
        }
        for mode in [Mode::FORM, Mode::URI, Mode::LENIENT, STRICT] {
            let decoded = decode(&encoded, mode);
            prop_assert_eq!(decoded.as_deref(), Ok(text.as_str()));
        }
    }

    /// `LENIENT` is `percent-encoding`'s lossy decode everywhere, and `URI` is
    /// wherever it has no bad escape to fail on.
    #[test]
    fn lenient_and_uri_match_percent_encoding(text in any_text()) {
        let oracle = crate_lossy(&text);
        prop_assert_eq!(decode(&text, Mode::LENIENT).map(Cow::into_owned), Ok(oracle.clone()));
        if let Ok(got) = decode(&text, Mode::URI) {
            prop_assert_eq!(got.into_owned(), oracle);
        }
    }

    /// `FORM` with bad escapes kept is `form_urlencoded` everywhere, and `FORM`
    /// is wherever it has no bad escape to fail on.
    #[test]
    fn form_matches_form_urlencoded(
        text in any_text().prop_filter("one key", |t| !t.contains(['&', '='])),
    ) {
        let oracle = crate_form(&text);
        let keep = Mode { bad_escape: BadEscape::Keep, ..Mode::FORM };
        prop_assert_eq!(decode(&text, keep).map(Cow::into_owned), Ok(oracle.clone()));
        if let Ok(got) = decode(&text, Mode::FORM) {
            prop_assert_eq!(got.into_owned(), oracle);
        }
    }

    #[test]
    fn split_rebuilds_the_text(text in any::<String>()) {
        prop_assert_eq!(rebuild(&split(&text)), text);
    }

    /// Every part borrows the text, and nothing panics.
    #[test]
    fn java_parts_borrow_the_text(
        text in proptest::string::string_regex("[a-z0-9:/?#@\\[\\]%. _+\u{e9}-]{0,32}").unwrap(),
    ) {
        let range = text.as_bytes().as_ptr_range();
        if let Some(p) = parts(&text) {
            let spans = [p.scheme, p.user_info, p.host, p.path, p.query, p.fragment];
            for part in spans.into_iter().flatten() {
                let span = part.as_bytes().as_ptr_range();
                prop_assert!(range.start <= span.start && span.end <= range.end);
            }
            let _ = (p.decoded_path(), p.decoded_query());
        }
    }
}
