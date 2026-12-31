// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/access.rs
// Purpose:   Access log formats, translated to dissect patterns
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A web server's access log format string becomes a dissect pattern, so the
//! line it writes splits on the same literals it was built from.
//!
//! nginx's `$name` and `${name}` become `%{name}`. Apache's directives (`%h`,
//! `%>s`, `%{User-agent}i`) become their usual field names, `%t` the time
//! between the brackets Apache writes around it, and `%%` a literal `%`. A
//! directive this doesn't translate is an [`AccessError`], where a field of no
//! name would split the line somewhere else.

use super::dissect::{Dissect, DissectConfig, DissectError};
use crate::sub::core::Brief;

/// An nginx `log_format` string as a dissect pattern. The text `%{` in it is left as it is, which
/// dissect reads as a key and [`nginx`] refuses.
#[must_use]
pub fn nginx_pattern(format: &str) -> String {
    let mut out = String::with_capacity(format.len() + 16);
    let mut rest = format;
    while let Some((text, after)) = rest.split_once('$') {
        out.push_str(text);
        // `${name}` holds the same name, for text that follows it with a name byte.
        let braced = after.strip_prefix('{');
        let from = braced.unwrap_or(after);
        let end = from.find(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_');
        let (name, tail) = from.split_at(end.unwrap_or(from.len()));
        let tail = braced.map_or(Some(tail), |_| tail.strip_prefix('}'));
        if let Some(tail) = tail.filter(|_| !name.is_empty()) {
            out.push_str("%{");
            out.push_str(name);
            out.push('}');
            rest = tail;
        } else {
            out.push('$');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// The field name for an Apache directive letter, or `None` for one this
/// doesn't name.
const fn apache_name(directive: char) -> Option<&'static str> {
    Some(match directive {
        'h' => "remote_host",
        'a' => "remote_addr",
        'l' => "remote_logname",
        'u' => "remote_user",
        'r' => "request",
        's' => "status",
        'b' | 'B' => "bytes_sent",
        'D' => "duration_us",
        'T' => "duration_s",
        'v' => "server_name",
        'p' => "server_port",
        'm' => "method",
        'U' => "url_path",
        'q' => "query_string",
        'H' => "protocol",
        _ => return None,
    })
}

/// Why an Apache `LogFormat` didn't become a parser.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AccessError {
    /// A directive this doesn't translate, or a `%` that starts none.
    #[error("the Apache directive {:?} isn't one this translates", Brief(.0))]
    Directive(String),
    /// The translated pattern didn't compile.
    #[error(transparent)]
    Dissect(#[from] DissectError),
}

/// The bytes that make a dissect key skip, append or pair, which a header name can't carry into
/// one.
const DISSECT_MODIFIERS: [char; 5] = ['+', '?', '*', '&', '/'];

/// An Apache `LogFormat` string as a dissect pattern.
///
/// A directive is `%`, then an optional `!` and status codes that decide
/// whether it writes, then `<` or `>`, then an optional `{argument}`, then its
/// letter. The condition and the `<` or `>` don't change the field a line
/// holds: a condition that isn't met writes `-`. `%{Name}i` becomes the request
/// header `name`, lower-cased with `-` as `_`, `%t` is `[%{time}]` as Apache writes it, and `%%` is a `%`.
///
/// # Errors
///
/// [`AccessError::Directive`] for any other directive: one with an argument
/// but not `i`, a header name holding a dissect modifier (`+`, `?`, `*`, `&` or `/`), a `%t` with
/// a condition, which writes no brackets when it isn't met, a letter this doesn't name, a `%`
/// with no letter after it, or `%%{`, which dissect can't write.
pub fn apache_pattern(format: &str) -> Result<String, AccessError> {
    let mut out = String::with_capacity(format.len() + 32);
    let b = format.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'%' {
            let len = format[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&format[i..i + len]);
            i += len;
            continue;
        }
        if b.get(i + 1) == Some(&b'%') {
            // A dissect pattern has no way to write a literal `%{`.
            if b.get(i + 2) == Some(&b'{') {
                return Err(AccessError::Directive(format[i..i + 3].to_owned()));
            }
            out.push('%');
            i += 2;
            continue;
        }
        let mut j = i + 1;
        if b.get(j) == Some(&b'!') {
            j += 1;
        }
        while matches!(b.get(j), Some(b'0'..=b'9' | b',')) {
            j += 1;
        }
        let conditional = j > i + 1;
        while matches!(b.get(j), Some(b'>' | b'<')) {
            j += 1;
        }
        let argument = if b.get(j) == Some(&b'{')
            && let Some(close) = format[j..].find('}')
        {
            let arg = &format[j + 1..j + close];
            j += close + 1;
            Some(arg)
        } else {
            None
        };
        let letter = format[j..].chars().next();
        let end = j + letter.map_or(0, char::len_utf8);
        let unknown = || AccessError::Directive(format[i..end].to_owned());
        match (argument, letter) {
            (Some(arg), Some('i')) if !arg.contains(DISSECT_MODIFIERS) => {
                out.push_str("%{");
                out.push_str(&arg.to_ascii_lowercase().replace('-', "_"));
                out.push('}');
            }
            (None, Some('t')) if !conditional => out.push_str("[%{time}]"),
            (None, Some(d)) => {
                let name = apache_name(d).ok_or_else(unknown)?;
                out.push_str("%{");
                out.push_str(name);
                out.push('}');
            }
            _ => return Err(unknown()),
        }
        i = end;
    }
    Ok(out)
}

/// A dissect parser for an nginx `log_format`. A value between quotes runs to a quote no backslash
/// escapes, and is written with its escapes as the line has them.
///
/// # Errors
///
/// [`DissectError::Literal`] for the text `%{` in `format`, else as [`Dissect::from_config`] on the
/// translated pattern.
pub fn nginx(format: &str) -> Result<Dissect, DissectError> {
    if let Some(at) = format.find("%{") {
        return Err(DissectError::Literal(at));
    }
    parser(nginx_pattern(format))
}

fn parser(pattern: String) -> Result<Dissect, DissectError> {
    let config = DissectConfig {
        pattern,
        ..DissectConfig::default()
    };
    Dissect::from_config(&config).map(Dissect::with_escaped_quotes)
}

/// A dissect parser for an Apache `LogFormat`, which reads a quoted value as [`nginx`] does.
///
/// # Errors
///
/// [`AccessError::Directive`] as [`apache_pattern`], and
/// [`AccessError::Dissect`] as [`Dissect::from_config`] on the translated pattern.
pub fn apache(format: &str) -> Result<Dissect, AccessError> {
    Ok(parser(apache_pattern(format)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::parser::parse::{Fields, Parsed, Parser};

    const LINE: &str = r#"10.1.2.3 - alice [26/Nov/2026:11:22:33 +1100] "GET /a?b=1 HTTP/1.1" 200 512 "-" "curl/8.0""#;

    /// What Apache's stock `combined` `LogFormat` writes: `%t` carries its own
    /// brackets, so none stand beside it in the format.
    const COMBINED: &str = r#"%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i""#;

    fn read(p: &Dissect, line: &str) -> Vec<(String, String)> {
        let mut out = Fields::new();
        assert_eq!(p.parse(line.as_bytes(), &mut out).unwrap(), Parsed::Done);
        out.iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect()
    }

    #[test]
    fn nginx_combined_format() {
        let fmt = r#"$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent""#;
        assert!(nginx_pattern(fmt).starts_with("%{remote_addr} - %{remote_user} [%{time_local}]"));
        let f = read(&nginx(fmt).unwrap(), LINE);
        assert_eq!(f[0], ("remote_addr".into(), "10.1.2.3".into()));
        assert_eq!(f[3], ("request".into(), "GET /a?b=1 HTTP/1.1".into()));
        assert_eq!(f[7], ("http_user_agent".into(), "curl/8.0".into()));
    }

    /// `${name}` is `$name`, and the braces let a name byte follow it.
    #[test]
    fn nginx_braced_variables_are_variables() {
        assert_eq!(
            nginx_pattern("${remote_addr}x $a ${b}_c $ ${} ${a b"),
            "%{remote_addr}x %{a} %{b}_c $ ${} ${a b"
        );
        let fmt = r#"${remote_addr} - ${remote_user} [${time_local}] "${request}" ${status} ${body_bytes_sent} "${http_referer}" "${http_user_agent}""#;
        let f = read(&nginx(fmt).unwrap(), LINE);
        assert_eq!(f[0], ("remote_addr".into(), "10.1.2.3".into()));
        assert_eq!(f[7], ("http_user_agent".into(), "curl/8.0".into()));
    }

    #[test]
    fn apache_combined_format() {
        assert_eq!(
            apache_pattern(COMBINED).unwrap(),
            r#"%{remote_host} %{remote_logname} %{remote_user} [%{time}] "%{request}" %{status} %{bytes_sent} "%{referer}" "%{user_agent}""#
        );
        let f = read(&apache(COMBINED).unwrap(), LINE);
        assert_eq!(f[3], ("time".into(), "26/Nov/2026:11:22:33 +1100".into()));
        assert_eq!(f[5], ("status".into(), "200".into()));
        assert_eq!(f[8], ("user_agent".into(), "curl/8.0".into()));
    }

    /// Lines a real Apache httpd wrote under its stock `combined` format.
    #[test]
    fn apache_combined_reads_what_apache_wrote() {
        use grippo_testkit::corpus;
        let parser = apache(COMBINED).unwrap();
        let bytes = corpus::file_bytes("own-httpd", "access.log");
        let mut lines = 0;
        for (_, line) in corpus::lines(&bytes) {
            let line = String::from_utf8_lossy(line);
            let f = read(&parser, &line);
            assert_eq!(f[3].0, "time");
            assert!(!f[3].1.starts_with('['), "{line}");
            assert!(f[3].1.contains("/Dec/2026:"), "{line}");
            lines += 1;
        }
        assert!(lines > 0, "no own-httpd combined line");
    }

    /// Apache writes a quote in a header as `\"` and a backslash as `\\`, and nginx does under
    /// `escape=json`, so only a quote no backslash escapes ends the field.
    #[test]
    fn an_escaped_quote_stays_in_its_field() {
        let agent_first = apache(r#""%{User-Agent}i" %>s"#).unwrap();
        for (line, agent) in [
            (
                r#""curl/8 (say \"hi\" today)" 200"#,
                r#"curl/8 (say \"hi\" today)"#,
            ),
            (r#""ends in one \\" 200"#, r"ends in one \\"),
            (r#""" 200"#, ""),
        ] {
            let want = [("user_agent", agent), ("status", "200")];
            assert_eq!(
                read(&agent_first, line),
                want.map(|(n, v)| (n.to_owned(), v.to_owned())),
                "{line}"
            );
        }
        // Two values in one pair of quotes: the second is still the client's to write.
        let two = apache(r#""%h %{User-Agent}i" %>s %b"#).unwrap();
        let got = read(&two, r#""1.1.1.1 x\" 200 5" 404 12"#);
        let want = [
            ("remote_host", "1.1.1.1"),
            ("user_agent", r#"x\" 200 5"#),
            ("status", "404"),
            ("bytes_sent", "12"),
        ];
        assert_eq!(got, want.map(|(n, v)| (n.to_owned(), v.to_owned())));
        let bytes = grippo_testkit::corpus::file_bytes(
            "logtriage",
            "samples/nginx/malicious/nginx_prompt_injection.log",
        );
        let combined = apache(COMBINED).unwrap();
        let mut escaped = 0;
        for (_, line) in grippo_testkit::corpus::lines(&bytes) {
            let line = String::from_utf8_lossy(line);
            let f = read(&combined, &line);
            assert_eq!(f[5].0, "status");
            assert!(f[5].1.parse::<u16>().is_ok(), "{line}");
            assert!(line.ends_with(&format!("\"{}\"", f[8].1)), "{line}");
            escaped += usize::from(f[8].1.contains(r#"\""#));
        }
        assert!(escaped > 0, "no line with an escaped quote");
    }

    #[test]
    fn apache_percent_and_conditions() {
        let f = |fmt: &str| apache_pattern(fmt).unwrap();
        assert_eq!(f("100%% %h"), "100% %{remote_host}");
        assert_eq!(
            f("%400,501{User-agent}i|%!200s|%<s|%>s"),
            "%{user_agent}|%{status}|%{status}|%{status}"
        );
        assert_eq!(f("%t"), "[%{time}]");
        for bad in [
            "%{c}a", "%{%F}t", "%{ms}T", "%{VAR}e", "%Z", "%", "%>", "%{x", "%%{x}", "%{?X}i",
            "%{+X}i", "%{*X}i", "%{&X}i", "%{X/2}i", "%200t", "%!200t",
        ] {
            assert!(
                matches!(apache_pattern(bad), Err(AccessError::Directive(_))),
                "{bad}"
            );
        }
        assert!(matches!(
            apache("%h %{c}a"),
            Err(AccessError::Directive(d)) if d == "%{c}a"
        ));
        assert!(matches!(
            nginx("%{tag} $status"),
            Err(DissectError::Literal(0))
        ));
        assert!(nginx("100%$status").is_ok());
        assert!(matches!(
            apache("no directive"),
            Err(AccessError::Dissect(_))
        ));
    }
}
