# URIs

`uri` splits a URI reference into its parts, reads it the way Java does and percent-decodes it. `split` and `java::parts` return spans of the text and allocate nothing. `percent::decode` allocates only where an escape, or a `+` read as a space, changes the text. `whatwg::WhatwgUri` is the exception: it owns the normalized URL.

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::uri` | `uri` | `crates/grippo/src/sub/text/uri/mod.rs` | `split(text)`, `extension(path)` |
| `grippo::uri::java` | `uri` | `crates/grippo/src/sub/text/uri/java.rs` | `parts(text)` |
| `grippo::uri::percent` | `uri` | `crates/grippo/src/sub/text/uri/percent.rs` | `decode(text, mode)` |
| `grippo::uri::whatwg` | `uri-whatwg` | `crates/grippo/src/sub/text/uri/whatwg.rs` | `WhatwgUri::parse(text)` |

```rust
use grippo::uri::java::{parts, Reading};
use grippo::uri::extension;

let p = parts("https://u@ex.com:8443/a/b.php?q=1#f").unwrap();
assert_eq!(p.reading, Reading::Uri);
assert_eq!((p.scheme, p.username(), p.host, p.port), (Some("https"), Some("u"), Some("ex.com"), Some(8443)));
assert_eq!(p.decoded_path().as_deref().and_then(extension), Some("php"));
assert!(parts("203.0.113.24:8080/index.html").is_none());
```

`split` is RFC 3986's generic split with nothing checked: scheme, user info, host, port, path, query and fragment. Any text splits. A bare host or a relative reference without `//` comes back as a path. `host` is `Some` whenever there's a `//` authority, even an empty one. The port starts at the authority's last colon. After a bracketed host a colon counts only past the closing bracket.

`extension` is the text after the last dot of a path's last segment. A path with no `/` has none, so `subdomain.domain.tld` has no extension.

`WhatwgUri::parse` (feature `uri-whatwg`) reads an absolute URL as browsers and the `url` crate do. It lower-cases the scheme. For the special schemes (`http`, `https`, `ws`, `wss`, `ftp` and `file`) it also lower-cases the host, writes an IDNA host in ASCII, reads an empty path as `/` and drops any default port. IDNA is the standard that spells a non-ASCII domain name with `xn--` labels. Any other scheme keeps its host's case. A relative reference is `None`.

## The Java reading

`java::parts` reads a reference the way `java.net.URI` does and falls back to `java.net.URL` where `URI` throws. `None` means both throw or the text is empty. `reading` says which parser took it.

The table shows the reading and the parts each input gives. A `-` in the Reading column is `None`.

| Input | Reading | Parts |
| --- | --- | --- |
| `/config/` | Uri | path `/config/` |
| `subdomain.domain.tld` | Uri | path `subdomain.domain.tld` |
| `https://bob:hunter2@example.com:8443/a?b=1#c` | Uri | every part, port 8443 |
| `http://010.1.1.1/a` | Uri | host `010.1.1.1` |
| `http://my_host.example.com/a` | Uri | no host, path `/a` |
| `mongodb://m1:27017,m2:27018/?replicaSet=rs0` | Uri | scheme, path `/`, query, no host or port |
| `http://example.com:80-/a` | Uri | no host or port, path `/a` |
| `http://[fe80::1%25eth0]/a` | Uri | host `[fe80::1%25eth0]` |
| `http://a@b@h:80/a` | Uri | no user info, host or port, path `/a` |
| `http://example.com/admin/..%2F..%2Ffile` | Uri | path decoded to `/admin/../../file` |
| `blob:chrome-extension://abcdef/1234` | Opaque | scheme only |
| `http://h/a b` | Url | path `/a b` |
| `http://example.com/a[1]?q=x%20y` | Url | query `q=x%20y`, not decoded |
| `"https:// "` | Url | scheme, empty path, no host |
| `203.0.113.24:8080/index.html` | - | - |
| `"http://h:80-/ "` | - | - |

A quoted input ends in a space, the quotes aside.

The `URI` reading follows these rules:

- Every character is in RFC 2396's legal set or is non-ASCII and neither a control nor a space. A `%` outside a bracketed host needs two hex digits. The path takes no bracket but the query, the fragment and an opaque part do.
- The first colon before any `/`, `?` or `#` has a scheme name in front of it and something other than a fragment after it. `//` can't be all that follows the scheme.
- A bracket in the authority is legal only as a host's IPv6 literal. Its zone after a `%` is ASCII letters, digits, `_` and `.`.
- The authority is server-based when it has at most one `@`, its host is a hostname, a dotted IPv4 address (leading zeros allowed) or a bracketed IPv6 literal and its port is empty or digits no greater than `i32::MAX`, as Java's port is an `int`. Otherwise it's a registry authority, which has no user info, host or port. A bracketed host with a port past `i32::MAX` fails both readings.
- A scheme with a non-empty remainder that doesn't start with `/` is opaque: only the scheme and fragment are set.

The `URL` fallback trims characters at or below a space off both ends. It needs one of the schemes `http`, `https`, `file`, `ftp`, `jar` or `mailto`. A bracketed host must be an IPv6 address, with any non-empty zone, and a port must be empty or a whole number from -1 to `i32::MAX`, a `+` allowed. Other hosts with a `:` fail and the rest are taken as written, where JDK 25 rejects one with a space, a control or any of ``"<>[]\^`{|}``. An authority with two `@` has no user info, host or port. What a `jar` URL holds isn't checked, and a `mailto` URL is split as the others are where Java gives it no host or fragment.

The path is `Some("")` where an authority has no path and `None` where neither is there.

`decoded_path` and `decoded_query` match `getPath` and `getQuery`. Under `Reading::Uri` they decode once, with bad UTF-8 as U+FFFD. Under `Reading::Url` they don't. Both borrow when there's no escape. The raw spans are `path` and `query`.

## Percent-decoding

`percent::decode` takes a `Mode` with three settings: what `+` decodes to, what a `%` without two hex digits does and what decoded bytes that aren't UTF-8 do. `%XX` takes exactly two hex digits, so `%+5` is a bad escape. It returns borrowed text when nothing changes.

The table shows what each preset mode returns for one input.

| Input | `Mode::FORM` | `Mode::URI` | `Mode::LENIENT` |
| --- | --- | --- | --- |
| `a+b` | `a b` | `a+b` | `a+b` |
| `a%20b` | `a b` | `a b` | `a b` |
| `%C3%A9` | U+00E9 | U+00E9 | U+00E9 |
| `100%` | `BadEscape { offset: 3 }` | `BadEscape { offset: 3 }` | `100%` |
| `%+5` | `BadEscape { offset: 0 }` | `BadEscape { offset: 0 }` | `%+5` |
| `%FF` | U+FFFD | U+FFFD | U+FFFD |
| `abc` | borrowed | borrowed | borrowed |

`FORM` is `java.net.URLDecoder` with UTF-8 as JDK 25 reads it, but an encoded surrogate such as `%ED%A0%80` is three U+FFFD, in every preset, where Java writes one. JDK 17 and 21 parse the two digits with `Integer.parseInt`, which takes `%+5` as U+0005. `URI` is `java.net.URI`'s decoding getters. `LENIENT` never fails and leaves a bad escape as written. `Mode::new(plus, bad_escape, utf8)` builds any other mix, where `Utf8::Error` returns `PercentError::Utf8` with how many decoded bytes were UTF-8.

See [domains](domain.md) to split a URI's host at its public suffix.
