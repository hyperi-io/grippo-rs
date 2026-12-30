// Project:   grippo
// File:      crates/grippo/tests/grok_crate_ported.rs
// Purpose:   The grok crate's own tests and benches, run on grippo::grok_crate
// Language:  Rust
//
// License:   Apache-2.0

//! The tests, benches and README example of the `grok` crate 2.4.1 (Apache-2.0), with the import
//! changed. A bench that matches a line is a test of whether it does, and one that builds runs once.
//! `no_match_middle` matches all the same: a `WORD` takes its `111`.
//!
//! Three things differ. `test_compile_deep_patterns` reads a private field and the tests of
//! `parser` need a module grippo leaves out, so neither is here. `len` is the crate's own test
//! helper, and a trait below stands in for it.

#![allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    reason = "another project's code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test fails by panicking"
)]

use std::collections::HashMap;
use std::hint::black_box;

use grippo::grok_crate as grok;
use grok::{Grok, Matches, patterns};

/// The crate's own test helper.
trait Len {
    fn len(&self) -> usize;
}

impl Len for Matches<'_> {
    fn len(&self) -> usize {
        self.iter().count()
    }
}

/// Runs a bench body once.
struct Once;

impl Once {
    fn bench<T>(&self, body: impl Fn() -> T) {
        black_box(body());
    }
}

#[test]
fn readme() {
    use grok::Grok;

    // Instantiate Grok
    let mut grok = Grok::default();

    // Add a pattern which might be a regex or an alias
    grok.add_pattern("USERNAME", r"[a-zA-Z0-9._-]+");

    // Compile the definitions into the pattern you want
    let pattern = grok
        .compile("%{USERNAME}", false)
        .expect("Error while compiling!");

    //  Match the compiled pattern against a string
    match pattern.match_against("root") {
        Some(m) => assert_eq!(m.get("USERNAME"), Some("root")),
        None => panic!("No matches found!"),
    }
}

#[test]
fn test_simple_anonymous_pattern() {
    let mut grok = Grok::empty();
    grok.add_pattern("USERNAME", r"[a-zA-Z0-9._-]+");
    let pattern = grok
        .compile("%{USERNAME}", false)
        .expect("Error while compiling!");

    let matches = pattern.match_against("root").expect("No matches found!");
    assert_eq!("root", matches.get("USERNAME").unwrap());
    assert_eq!(1, matches.len());
    let matches = pattern
        .match_against("john doe")
        .expect("No matches found!");
    assert_eq!("john", matches.get("USERNAME").unwrap());
    assert_eq!(1, matches.len());
}

#[test]
fn test_from_iter() {
    let patterns = [("USERNAME", r"[a-zA-Z0-9._-]+")];
    let grok = Grok::from_iter(patterns);
    let pattern = grok
        .compile("%{USERNAME}", false)
        .expect("Error while compiling!");

    let matches = pattern.match_against("root").expect("No matches found!");
    assert_eq!("root", matches.get("USERNAME").unwrap());
    assert_eq!(1, matches.len());
    let matches = pattern
        .match_against("john doe")
        .expect("No matches found!");
    assert_eq!("john", matches.get("USERNAME").unwrap());
    assert_eq!(1, matches.len());
}

#[test]
fn test_from() {
    let grok = Grok::from([("USERNAME", r"[a-zA-Z0-9._-]+")]);
    let pattern = grok
        .compile("%{USERNAME}", false)
        .expect("Error while compiling!");

    let matches = pattern.match_against("root").expect("No matches found!");
    assert_eq!("root", matches.get("USERNAME").unwrap());
    assert_eq!(1, matches.len());
    let matches = pattern
        .match_against("john doe")
        .expect("No matches found!");
    assert_eq!("john", matches.get("USERNAME").unwrap());
    assert_eq!(1, matches.len());
}

#[test]
fn test_simple_named_pattern() {
    let mut grok = Grok::empty();
    grok.add_pattern("USERNAME", r"[a-zA-Z0-9._-]+");
    let pattern = grok
        .compile("%{USERNAME:usr}", false)
        .expect("Error while compiling!");

    let matches = pattern.match_against("root").expect("No matches found!");
    assert_eq!("root", matches.get("usr").unwrap());
    assert_eq!(1, matches.len());
    let matches = pattern
        .match_against("john doe")
        .expect("No matches found!");
    assert_eq!("john", matches.get("usr").unwrap());
    assert_eq!(1, matches.len());
}

#[test]
fn test_alias_anonymous_pattern() {
    let mut grok = Grok::empty();
    grok.add_pattern("USERNAME", r"[a-zA-Z0-9._-]+");
    grok.add_pattern("USER", r"%{USERNAME}");
    let pattern = grok
        .compile("%{USER}", false)
        .expect("Error while compiling!");

    let matches = pattern.match_against("root").expect("No matches found!");
    assert_eq!("root", matches.get("USER").unwrap());
    let matches = pattern
        .match_against("john doe")
        .expect("No matches found!");
    assert_eq!("john", matches.get("USER").unwrap());
}

#[test]
fn test_alias_named_pattern() {
    let mut grok = Grok::empty();
    grok.add_pattern("USERNAME", r"[a-zA-Z0-9._-]+");
    grok.add_pattern("USER", r"%{USERNAME}");
    let pattern = grok
        .compile("%{USER:usr}", false)
        .expect("Error while compiling!");

    let matches = pattern.match_against("root").expect("No matches found!");
    assert_eq!("root", matches.get("usr").unwrap());
    let matches = pattern
        .match_against("john doe")
        .expect("No matches found!");
    assert_eq!("john", matches.get("usr").unwrap());
}

#[test]
fn test_composite_or_pattern() {
    let mut grok = Grok::empty();
    grok.add_pattern("MAC", r"(?:%{CISCOMAC}|%{WINDOWSMAC}|%{COMMONMAC})");
    grok.add_pattern("CISCOMAC", r"(?:(?:[A-Fa-f0-9]{4}\.){2}[A-Fa-f0-9]{4})");
    grok.add_pattern("WINDOWSMAC", r"(?:(?:[A-Fa-f0-9]{2}-){5}[A-Fa-f0-9]{2})");
    grok.add_pattern("COMMONMAC", r"(?:(?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2})");
    let pattern = grok
        .compile("%{MAC}", false)
        .expect("Error while compiling!");

    let matches = pattern
        .match_against("5E:FF:56:A2:AF:15")
        .expect("No matches found!");
    assert_eq!("5E:FF:56:A2:AF:15", matches.get("MAC").unwrap());
    assert_eq!(2, matches.len());
    let matches = pattern
        .match_against("hello! 5E:FF:56:A2:AF:15 what?")
        .expect("No matches found!");
    assert_eq!("5E:FF:56:A2:AF:15", matches.get("MAC").unwrap());
    assert!(pattern.match_against("5E:FF").is_none());
}

#[test]
fn test_multiple_patterns() {
    let mut grok = Grok::empty();
    grok.add_pattern("YEAR", r"(\d\d){1,2}");
    grok.add_pattern("MONTH", r"\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\b");
    grok.add_pattern("DAY", r"(?:Mon(?:day)?|Tue(?:sday)?|Wed(?:nesday)?|Thu(?:rsday)?|Fri(?:day)?|Sat(?:urday)?|Sun(?:day)?)");
    let pattern = grok
        .compile("%{DAY} %{MONTH} %{YEAR}", false)
        .expect("Error while compiling!");
    assert_eq!(
        pattern.capture_names().collect::<Vec<_>>(),
        vec!["DAY", "MONTH", "YEAR"]
    );

    let matches = pattern
        .match_against("Monday March 2012")
        .expect("No matches found!");
    assert_eq!(matches.len(), 3);
    assert_eq!("Monday", matches.get("DAY").unwrap());
    assert_eq!("March", matches.get("MONTH").unwrap());
    assert_eq!("2012", matches.get("YEAR").unwrap());
    assert_eq!(None, matches.get("unknown"));
}

#[test]
fn test_with_alias_only() {
    let mut grok = Grok::empty();
    grok.add_pattern("MAC", r"(?:%{CISCOMAC}|%{WINDOWSMAC}|%{COMMONMAC})");
    grok.add_pattern("CISCOMAC", r"(?:(?:[A-Fa-f0-9]{4}\.){2}[A-Fa-f0-9]{4})");
    grok.add_pattern("WINDOWSMAC", r"(?:(?:[A-Fa-f0-9]{2}-){5}[A-Fa-f0-9]{2})");
    grok.add_pattern("COMMONMAC", r"(?:(?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2})");
    let pattern = grok
        .compile("%{MAC:macaddr}", true)
        .expect("Error while compiling!");

    let matches = pattern
        .match_against("5E:FF:56:A2:AF:15")
        .expect("No matches found!");
    assert_eq!("5E:FF:56:A2:AF:15", matches.get("macaddr").unwrap());
    assert_eq!(1, matches.len());
    let matches = pattern
        .match_against("hello! 5E:FF:56:A2:AF:15 what?")
        .expect("No matches found!");
    assert_eq!("5E:FF:56:A2:AF:15", matches.get("macaddr").unwrap());
    assert!(pattern.match_against("5E:FF").is_none());
}

#[test]
fn test_match_iterator() {
    let mut grok = Grok::empty();
    grok.add_pattern("YEAR", r"(\d\d){1,2}");
    grok.add_pattern("MONTH", r"\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\b");
    grok.add_pattern("DAY", r"(?:Mon(?:day)?|Tue(?:sday)?|Wed(?:nesday)?|Thu(?:rsday)?|Fri(?:day)?|Sat(?:urday)?|Sun(?:day)?)");
    grok.add_pattern("USERNAME", r"[a-zA-Z0-9._-]+");
    grok.add_pattern("SPACE", r"\s*");

    let pattern = grok
        .compile(
            "%{DAY:day} %{MONTH:month} %{YEAR:year}%{SPACE}%{USERNAME:user}?",
            true,
        )
        .expect("Error while compiling!");
    let matches = pattern
        .match_against("Monday March 2012 user")
        .expect("No matches found!");
    assert_eq!(matches.len(), 4);
    let mut found = 0;
    for (k, v) in matches.iter() {
        match k {
            "day" => assert_eq!("Monday", v),
            "month" => assert_eq!("March", v),
            "year" => assert_eq!("2012", v),
            "user" => assert_eq!("user", v),
            e => panic!("{:?}", e),
        }
        found += 1;
    }
    assert_eq!(4, found);
}

#[test]
fn test_matches_into_iter() {
    let mut grok = Grok::empty();
    grok.add_pattern("YEAR", r"(\d\d){1,2}");
    grok.add_pattern("MONTH", r"\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\b");
    grok.add_pattern("DAY", r"(?:Mon(?:day)?|Tue(?:sday)?|Wed(?:nesday)?|Thu(?:rsday)?|Fri(?:day)?|Sat(?:urday)?|Sun(?:day)?)");
    grok.add_pattern("USERNAME", r"[a-zA-Z0-9._-]+");
    grok.add_pattern("SPACE", r"\s*");

    let pattern = grok
        .compile(
            "%{DAY:day} %{MONTH:month} %{YEAR:year}%{SPACE}%{USERNAME:user}?",
            true,
        )
        .expect("Error while compiling!");
    let matches = pattern
        .match_against("Monday March 2012 username")
        .expect("No matches found!");
    assert_eq!(matches.len(), 4);
    let mut found = 0;
    for (k, v) in &matches {
        match k {
            "day" => assert_eq!("Monday", v),
            "month" => assert_eq!("March", v),
            "year" => assert_eq!("2012", v),
            "user" => assert_eq!("username", v),
            e => panic!("{:?}", e),
        }
        found += 1;
    }
    assert_eq!(4, found);
}

#[test]
fn test_loaded_default_patterns() {
    let grok = Grok::with_default_patterns();
    let pattern = grok
        .compile("%{DAY} %{MONTH} %{YEAR}", false)
        .expect("Error while compiling!");

    let matches = pattern
        .match_against("Monday March 2012")
        .expect("No matches found!");
    assert_eq!("Monday", matches.get("DAY").unwrap());
    assert_eq!("March", matches.get("MONTH").unwrap());
    assert_eq!("2012", matches.get("YEAR").unwrap());
    assert_eq!(None, matches.get("unknown"));
}

#[test]
fn test_compilation_of_all_default_patterns() {
    let grok = Grok::default();
    let mut num_checked = 0;
    let mut errors = vec![];
    for &(key, _) in patterns() {
        let pattern = format!("%{{{}}}", key);
        match grok.compile(&pattern, false) {
            Ok(_) => (),
            Err(e) => errors.push((key, e)),
        }
        num_checked += 1;
    }
    assert!(num_checked > 0);
    if !errors.is_empty() {
        for (key, e) in errors {
            eprintln!("Pattern {} failed to compile: {}", key, e);
        }
        panic!("Not all patterns compiled successfully");
    }
}

#[test]
fn test_adhoc_pattern() {
    let grok = Grok::default();
    let pattern = grok
        .compile(r"\[(?<threadname>[^\]]+)\]", false)
        .expect("Error while compiling!");

    let matches = pattern
        .match_against("[thread1]")
        .expect("No matches found!");
    assert_eq!("thread1", matches.get("threadname").unwrap());
    assert_eq!(matches.len(), 1);
}

#[test]
fn test_adhoc_pattern_in_iter() {
    let grok = Grok::default();
    let pattern = grok
        .compile(r"\[(?<threadname>[^\]]+)\]", false)
        .expect("Error while compiling!");

    let matches = pattern
        .match_against("[thread1]")
        .expect("No matches found!");
    let mut found = 0;
    assert_eq!(matches.len(), 1);
    for (k, v) in matches.iter() {
        assert_eq!("threadname", k);
        assert_eq!("thread1", v);
        found += 1;
    }
    assert_eq!(1, found);
}

/// If multiple captures have the same name, the last one wins.
#[test]
fn test_adhoc_pattern_conflict() {
    let grok = Grok::with_default_patterns();
    let pattern = grok
        .compile(r"(?<capture>\w+) %{GREEDYDATA:capture}", true)
        .unwrap();
    assert_eq!(vec!["capture"], Vec::from_iter(pattern.capture_names()));
    let matches = pattern.match_against("word1 word2").unwrap();
    assert_eq!("word2", matches.get("capture").unwrap());
}

#[test]
fn test_capture_repeat() {
    let grok = Grok::with_default_patterns();
    let pattern = grok.compile(r"%{INT}{1,3}", false).unwrap();
    let matches = pattern.match_against("+1+2+3").unwrap();
    assert_eq!("+3", matches.get("INT").unwrap());
}

#[test]
fn test_pattern_with_definition() {
    let grok = Grok::default();
    let pattern = grok
        .compile(r"%{NEW_PATTERN:first=\w+} %{NEW_PATTERN:second}", false)
        .unwrap();
    let matches = pattern.match_against("word1 word2").unwrap();
    assert_eq!("word1", matches.get("first").unwrap());
    assert_eq!("word2", matches.get("second").unwrap());
}

#[test]
fn test_capture_names() {
    let mut grok = Grok::empty();
    grok.add_pattern("YEAR", r"(\d\d){1,2}");
    grok.add_pattern("MONTH", r"\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\b");
    grok.add_pattern("DAY", r"(?:Mon(?:day)?|Tue(?:sday)?|Wed(?:nesday)?|Thu(?:rsday)?|Fri(?:day)?|Sat(?:urday)?|Sun(?:day)?)");
    grok.add_pattern("USERNAME", r"[a-zA-Z0-9._-]+");
    grok.add_pattern("SPACE", r"\s*");

    let pattern = grok
        .compile("%{YEAR}%{SPACE}%{USERNAME:user}?", false)
        .expect("Error while compiling!");

    let expected = vec!["SPACE", "YEAR", "user"];
    let actual = pattern.capture_names().collect::<Vec<_>>();
    assert_eq!(expected, actual);
}

#[test]
fn test_capture_names_with_type() {
    let mut grok = Grok::empty();
    grok.add_pattern("USERNAME", r"[a-zA-Z0-9._-]+");
    grok.add_pattern("USER", r"%{USERNAME::text}");
    let pattern = grok
        .compile("%{USER:usr:text}", true)
        .expect("Error while compiling!");
    eprintln!("{pattern:#?}");

    let actual = pattern.capture_names().collect::<Vec<_>>();
    assert_eq!(vec!["usr"], actual);

    assert_eq!(Some("text"), pattern.get_extract("usr"));
    assert_eq!(None, pattern.get_extract("USERNAME"));
    assert_eq!(None, pattern.get_extract("USER"));
    assert_eq!(None, pattern.get_extract("doesn't exist"));

    let pattern = grok
        .compile("%{USER:usr:text}", false)
        .expect("Error while compiling!");
    eprintln!("{pattern:#?}");
}

#[test]
fn test_capture_error() {
    let grok = Grok::with_default_patterns();
    let pattern = grok
        .compile("Path: %{PATH}$", false)
        .expect("Error while compiling!");
    let matches =
        pattern.match_against("Path: /AAAAA/BBBBB/CCCCC/DDDDDDDDDDDDDD EEEEEEEEEEEEEEEEEEEEEEEE/");

    assert!(matches.is_none());
}

#[test]
fn test_match_deep_patterns() {
    let grok = Grok::with_default_patterns();
    let pattern = grok
        .compile("%{BACULA_LOGLINE}", false)
        .expect("Error while compiling!");

    let capture_names = pattern.capture_names().collect::<Vec<_>>();
    assert_eq!(163, capture_names.len());
    eprintln!("{capture_names:?}");
    assert!(
        !capture_names.iter().any(|s| s.starts_with("name")),
        "Found a name<n> in {capture_names:?}"
    );

    // %{BACULA_TIMESTAMP:bts} %{BACULA_HOST:hostname} JobId %{INT:jobid}: (%{BACULA_LOG_BEGIN_PRUNE_FILES})

    let log_line = "03-Jan 11:22 HostName JobId 1234: Begin pruning Files.";
    let matches = pattern.match_against(log_line).unwrap();
    assert_eq!("03-Jan 11:22", matches.get("bts").unwrap());
    assert_eq!("HostName", matches.get("hostname").unwrap());
    assert_eq!("1234", matches.get("jobid").unwrap());

    assert_eq!(
        "Begin pruning Files.",
        matches.get("BACULA_LOG_BEGIN_PRUNE_FILES").unwrap()
    );
    assert_eq!(
        "03-Jan 11:22 HostName JobId 1234: Begin pruning Files.",
        matches.get("BACULA_LOGLINE").unwrap()
    );
    assert_eq!("03", matches.get("MONTHDAY").unwrap());
    assert_eq!("Jan", matches.get("MONTH").unwrap());

    assert_eq!(None, matches.get("BACULA_LOG_END_VOLUME"));
    assert_eq!(None, matches.get("doesn't exist"));

    let matches = HashMap::<&str, &str>::from_iter(matches.iter());
    assert_eq!(9, matches.len());

    // BACULA_LOG_END_VOLUME End of medium on Volume \"%{BACULA_VOLUME:volume}\" Bytes=%{BACULA_CAPACITY} Blocks=%{BACULA_CAPACITY} at %{MONTHDAY}-%{MONTH}-%{YEAR} %{HOUR}:%{MINUTE}.

    let log_line = "03-Feb 11:22 HostName JobId 1234: End of medium on Volume \"Volume1\" Bytes=1000000000 Blocks=1000000 at 01-Mar-2026 01:02.";
    let matches = pattern.match_against(log_line).unwrap();
    eprintln!("{:?}", matches);
}

mod bench_apache {
    use super::*;

    #[test]
    fn r#match() {
        let msg = r#"220.181.108.96 - - [13/Jun/2015:21:14:28 +0000] "GET /blog/geekery/xvfb-firefox.html HTTP/1.1" 200 10975 "-" "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)""#;

        let grok = Grok::default();
        let pattern = grok.compile(r#"%{IPORHOST:clientip} %{USER:ident} %{USER:auth} \[%{HTTPDATE:timestamp}\] "%{WORD:verb} %{DATA:request} HTTP/%{NUMBER:httpversion}" %{NUMBER:response} %{NUMBER:bytes} %{QS:referrer} %{QS:agent}"#, false)
            .expect("Error while compiling!");

        assert!(pattern.match_against(msg).is_some());
    }

    #[test]
    fn no_match_start() {
        let msg = r#"tash-scale11x/css/fonts/Roboto-Regular.ttf HTTP/1.1" 200 41820 "http://semicomplete.com/presentations/logs"#;

        let grok = Grok::default();
        let pattern = grok.compile(r#"%{IPORHOST:clientip} %{USER:ident} %{USER:auth} \[%{HTTPDATE:timestamp}\] "%{WORD:verb} %{DATA:request} HTTP/%{NUMBER:httpversion}" %{NUMBER:response} %{NUMBER:bytes} %{QS:referrer} %{QS:agent}"#, false)
            .expect("Error while compiling!");

        assert!(pattern.match_against(msg).is_none());
    }

    #[test]
    fn no_match_middle() {
        let msg = r#"220.181.108.96 - - [13/Jun/2015:21:14:28 +0000] "111 /blog/geekery/xvfb-firefox.html HTTP/1.1" 200 10975 "-" "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)""#;

        let grok = Grok::default();
        let pattern = grok.compile(r#"%{IPORHOST:clientip} %{USER:ident} %{USER:auth} \[%{HTTPDATE:timestamp}\] "%{WORD:verb} %{DATA:request} HTTP/%{NUMBER:httpversion}" %{NUMBER:response} %{NUMBER:bytes} %{QS:referrer} %{QS:agent}"#, false)
            .expect("Error while compiling!");

        assert!(pattern.match_against(msg).is_some());
    }

    #[test]
    fn no_match_end() {
        let msg = r#"220.181.108.96 - - [13/Jun/2015:21:14:28 +0000] "GET /blog/geekery/xvfb-firefox.html HTTP/1.1" 200 10975 "-" 1"#;

        let grok = Grok::default();
        let pattern = grok.compile(r#"%{IPORHOST:clientip} %{USER:ident} %{USER:auth} \[%{HTTPDATE:timestamp}\] "%{WORD:verb} %{DATA:request} HTTP/%{NUMBER:httpversion}" %{NUMBER:response} %{NUMBER:bytes} %{QS:referrer} %{QS:agent}"#, false)
            .expect("Error while compiling!");

        assert!(pattern.match_against(msg).is_none());
    }

    #[test]
    fn match_anchor() {
        let msg = r#"220.181.108.96 - - [13/Jun/2015:21:14:28 +0000] "GET /blog/geekery/xvfb-firefox.html HTTP/1.1" 200 10975 "-" "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)""#;

        let grok = Grok::default();
        let pattern = grok.compile(r#"^%{IPORHOST:clientip} %{USER:ident} %{USER:auth} \[%{HTTPDATE:timestamp}\] "%{WORD:verb} %{DATA:request} HTTP/%{NUMBER:httpversion}" %{NUMBER:response} %{NUMBER:bytes} %{QS:referrer} %{QS:agent}$"#, false)
            .expect("Error while compiling!");

        assert!(pattern.match_against(msg).is_some());
    }

    #[test]
    fn no_match_start_anchor() {
        let msg = r#"tash-scale11x/css/fonts/Roboto-Regular.ttf HTTP/1.1" 200 41820 "http://semicomplete.com/presentations/logs"#;

        let grok = Grok::default();
        let pattern = grok.compile(r#"^%{IPORHOST:clientip} %{USER:ident} %{USER:auth} \[%{HTTPDATE:timestamp}\] "%{WORD:verb} %{DATA:request} HTTP/%{NUMBER:httpversion}" %{NUMBER:response} %{NUMBER:bytes} %{QS:referrer} %{QS:agent}$"#, false)
            .expect("Error while compiling!");

        assert!(pattern.match_against(msg).is_none());
    }

    #[test]
    fn no_match_middle_anchor() {
        let msg = r#"220.181.108.96 - - [13/Jun/2015:21:14:28 +0000] "111 /blog/geekery/xvfb-firefox.html HTTP/1.1" 200 10975 "-" "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)""#;

        let grok = Grok::default();
        let pattern = grok.compile(r#"^%{IPORHOST:clientip} %{USER:ident} %{USER:auth} \[%{HTTPDATE:timestamp}\] "%{WORD:verb} %{DATA:request} HTTP/%{NUMBER:httpversion}" %{NUMBER:response} %{NUMBER:bytes} %{QS:referrer} %{QS:agent}$"#, false)
            .expect("Error while compiling!");

        assert!(pattern.match_against(msg).is_some());
    }

    #[test]
    fn no_match_end_anchor() {
        let msg = r#"220.181.108.96 - - [13/Jun/2015:21:14:28 +0000] "GET /blog/geekery/xvfb-firefox.html HTTP/1.1" 200 10975 "-" 1"#;

        let grok = Grok::default();
        let pattern = grok.compile(r#"^%{IPORHOST:clientip} %{USER:ident} %{USER:auth} \[%{HTTPDATE:timestamp}\] "%{WORD:verb} %{DATA:request} HTTP/%{NUMBER:httpversion}" %{NUMBER:response} %{NUMBER:bytes} %{QS:referrer} %{QS:agent}$"#, false)
            .expect("Error while compiling!");

        assert!(pattern.match_against(msg).is_none());
    }
}

mod bench_log {
    use super::*;

    #[test]
    fn r#match() {
        let msg = "2016-09-19T18:19:00 [8.8.8.8:prd] DEBUG this is an example log message";

        let grok = Grok::default();
        let pattern = grok.compile(r"%{TIMESTAMP_ISO8601:timestamp} \[%{IPV4:ip}:%{WORD:environment}\] %{LOGLEVEL:log_level} %{GREEDYDATA:message}", false)
            .expect("Error while compiling!");

        assert!(pattern.match_against(msg).is_some());
    }

    #[test]
    fn no_match() {
        let msg = "2016-09-19T18:19:00 [8.8.8.8:prd] DEBUG this is an example log message";

        let grok = Grok::default();
        let pattern = grok.compile(r"%{TIMESTAMP_ISO8601:timestamp} \[%{IPV4:ip};%{WORD:environment}\] %{LOGLEVEL:log_level} %{GREEDYDATA:message}", false)
            .expect("Error while compiling!");

        assert!(pattern.match_against(msg).is_none());
    }

    #[test]
    fn match_anchor() {
        let msg = "2016-09-19T18:19:00 [8.8.8.8:prd] DEBUG this is an example log message";

        let grok = Grok::default();
        let pattern = grok.compile(r"^%{TIMESTAMP_ISO8601:timestamp} \[%{IPV4:ip}:%{WORD:environment}\] %{LOGLEVEL:log_level} %{GREEDYDATA:message}$", false)
            .expect("Error while compiling!");

        assert!(pattern.match_against(msg).is_some());
    }

    #[test]
    fn no_match_anchor() {
        let msg = "2016-09-19T18:19:00 [8.8.8.8;prd] DEBUG this is an example log message";

        let grok = Grok::default();
        let pattern = grok.compile(r"^%{TIMESTAMP_ISO8601:timestamp} \[%{IPV4:ip}:%{WORD:environment}\] %{LOGLEVEL:log_level} %{GREEDYDATA:message}$", false)
            .expect("Error while compiling!");

        assert!(pattern.match_against(msg).is_none());
    }
}

mod bench_pattern {
    use super::*;

    #[test]
    fn create_with_default_patterns() {
        let grok = Grok::with_default_patterns();
        black_box(grok);
        Once.bench(|| {
            let grok = Grok::with_default_patterns();
            black_box(grok);
        });
    }

    #[test]
    fn parse_complex_pattern() {
        let grok = Grok::with_default_patterns();
        Once.bench(|| {
            let pattern = grok.compile("%{BACULA_LOGLINE}", false).unwrap();
            black_box(pattern);
        });
    }

    #[test]
    fn parse_complex_pattern_alias_only() {
        let grok = Grok::with_default_patterns();
        Once.bench(|| {
            let pattern = grok.compile("%{BACULA_LOGLINE}", true).unwrap();
            black_box(pattern);
        });
    }
}

mod bench_simple {
    use super::*;

    #[test]
    fn r#match() {
        let mut grok = Grok::empty();
        grok.add_pattern("USERNAME", r"[a-zA-Z0-9._-]+");
        let pattern = grok
            .compile("%{USERNAME}", false)
            .expect("Error while compiling!");

        assert!(pattern.match_against("user").is_some());
    }

    #[test]
    fn no_match() {
        let mut grok = Grok::empty();
        grok.add_pattern("USERNAME", r"[a-zA-Z0-9._-]+");
        let pattern = grok
            .compile("%{USERNAME}", false)
            .expect("Error while compiling!");

        assert!(pattern.match_against("$$$$").is_none());
    }

    #[test]
    fn match_anchor() {
        let mut grok = Grok::empty();
        grok.add_pattern("USERNAME", r"[a-zA-Z0-9._-]+");
        let pattern = grok
            .compile("^%{USERNAME}$", false)
            .expect("Error while compiling!");

        assert!(pattern.match_against("user").is_some());
    }

    #[test]
    fn no_match_anchor() {
        let mut grok = Grok::empty();
        grok.add_pattern("USERNAME", r"[a-zA-Z0-9._-]+");
        let pattern = grok
            .compile("^%{USERNAME}$", false)
            .expect("Error while compiling!");

        assert!(pattern.match_against("$$$$").is_none());
    }
}
