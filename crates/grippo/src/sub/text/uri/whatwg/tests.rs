// Project:   grippo
// File:      crates/grippo/src/sub/text/uri/whatwg/tests.rs
// Purpose:   Tests for the WHATWG URL reading
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use super::WhatwgUri;

#[test]
fn ports_read_written_and_known() {
    // (url, port(), port_or_known())
    let cases: &[(&str, Option<u16>, Option<u16>)] = &[
        ("http://h/", None, Some(80)),
        ("http://h:80/", None, Some(80)),
        ("http://h:8080/", Some(8080), Some(8080)),
        ("https://h/", None, Some(443)),
        ("https://h:443/", None, Some(443)),
        ("https://h:80/", Some(80), Some(80)),
        ("ftp://h/", None, Some(21)),
        ("ftp://h:21/", None, Some(21)),
        ("ftp://h:2121/", Some(2121), Some(2121)),
        ("ws://h/", None, Some(80)), // nosemgrep: javascript.lang.security.detect-insecure-websocket.detect-insecure-websocket
        ("ws://h:80/", None, Some(80)), // nosemgrep: javascript.lang.security.detect-insecure-websocket.detect-insecure-websocket
        ("ws://h:81/", Some(81), Some(81)), // nosemgrep: javascript.lang.security.detect-insecure-websocket.detect-insecure-websocket
        ("wss://h/", None, Some(443)),
        ("wss://h:443/", None, Some(443)),
        ("wss://h:444/", Some(444), Some(444)),
        ("file:///etc/hosts", None, None),
        ("x-app://h/", None, None),
        ("x-app://h:80/", Some(80), Some(80)),
    ];
    for &(text, port, known) in cases {
        let uri = WhatwgUri::parse(text).unwrap();
        assert_eq!((uri.port(), uri.port_or_known()), (port, known), "{text}");
    }
}

#[test]
fn parts_read_normalized() {
    let uri = WhatwgUri::parse("HTTP://us%65r:p%40ss@Example.COM:8080?b=2&a=1+x&b=3#Frag").unwrap();
    assert_eq!(
        uri.as_str(),
        "http://us%65r:p%40ss@example.com:8080/?b=2&a=1+x&b=3#Frag"
    );
    assert_eq!(uri.to_string(), uri.as_str());
    assert_eq!(uri.scheme(), "http");
    assert_eq!((uri.username(), uri.password()), ("us%65r", "p%40ss"));
    assert_eq!(uri.host(), Some("example.com"));
    assert_eq!(uri.path(), "/");
    assert_eq!(uri.query(), Some("b=2&a=1+x&b=3"));
    let pairs: Vec<(String, String)> = uri
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let want = [("b", "2"), ("a", "1 x"), ("b", "3")].map(|(k, v)| (k.to_owned(), v.to_owned()));
    assert_eq!(pairs, want);
    assert_eq!(uri.fragment(), Some("Frag"));

    let bare = WhatwgUri::parse("mailto:Someone@Example.com").unwrap();
    assert_eq!(
        (bare.username(), bare.password(), bare.host()),
        ("", "", None)
    );
    assert_eq!(bare.path(), "Someone@Example.com");
    assert_eq!((bare.query(), bare.fragment()), (None, None));

    let hosts = [
        ("http://[::FFFF:1.2.3.4]/", "[::ffff:102:304]"),
        ("http://0x7f.1/", "127.0.0.1"),
        ("http://B\u{fc}cher.example/", "xn--bcher-kva.example"),
    ];
    for (text, host) in hosts {
        assert_eq!(WhatwgUri::parse(text).unwrap().host(), Some(host), "{text}");
    }
}

#[test]
fn relative_and_malformed_fail() {
    let cases = [
        "",
        "/path",
        "example.com",
        "http://",
        "http://a b/",
        "http://h:99999/",
        "http://[::1/",
    ];
    for text in cases {
        assert!(WhatwgUri::parse(text).is_none(), "{text:?}");
    }
}
