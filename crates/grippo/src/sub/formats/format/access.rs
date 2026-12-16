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

/// An nginx `log_format` string as a dissect pattern.
#[must_use]
pub fn nginx_pattern(format: &str) -> String {
    let mut out = String::with_capacity(format.len() + 16);
    let mut chars = format.char_indices();
    let name_byte = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    while let Some((i, c)) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        let rest = &format[i + 1..];
        // `${name}` holds the same name, for text that follows it with a name byte.
        let (name, used) = match rest.strip_prefix('{').and_then(|r| r.split_once('}')) {
            Some((name, _)) if !name.is_empty() && name.chars().all(name_byte) => {
                (name, name.len() + 2)
            }
            _ => {
                let n = rest.find(|ch: char| !name_byte(ch)).unwrap_or(rest.len());
                (&rest[..n], n)
            }
        };
        if name.is_empty() {
            out.push(c);
            continue;
        }
        out.push_str("%{");
        out.push_str(name);
        out.push('}');
        for _ in 0..used {
            chars.next();
        }
    }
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
    #[error("the Apache directive {0:?} isn't one this translates")]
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
/// holds. `%{Name}i` becomes the request header `name`, lower-cased with `-`
/// as `_`, `%t` is `[%{time}]` as Apache writes it, and `%%` is a `%`.
///
/// # Errors
///
/// [`AccessError::Directive`] for any other directive: one with an argument
/// but not `i`, a header name holding a dissect modifier (`+`, `?`, `*`, `&` or `/`), a letter
/// this doesn't name, a `%` with no letter after it, or `%%{`, which dissect can't write.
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
            (None, Some('t')) => out.push_str("[%{time}]"),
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

/// A dissect parser for an nginx `log_format`.
///
/// # Errors
///
/// As [`Dissect::from_config`] on the translated pattern.
pub fn nginx(format: &str) -> Result<Dissect, DissectError> {
    Dissect::from_config(&DissectConfig {
        pattern: nginx_pattern(format),
        ..DissectConfig::default()
    })
}

/// A dissect parser for an Apache `LogFormat`.
///
/// # Errors
///
/// [`AccessError::Directive`] as [`apache_pattern`], and
/// [`AccessError::Dissect`] as [`Dissect::from_config`] on the translated pattern.
pub fn apache(format: &str) -> Result<Dissect, AccessError> {
    Ok(Dissect::from_config(&DissectConfig {
        pattern: apache_pattern(format)?,
        ..DissectConfig::default()
    })?)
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
            "%{+X}i", "%{*X}i", "%{&X}i", "%{X/2}i",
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
            apache("no directive"),
            Err(AccessError::Dissect(_))
        ));
    }
}
