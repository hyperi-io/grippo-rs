# Domains

`domain::split` cuts a host name at its public suffix, from the list the psl crate compiles in. Each part comes back as a span of the name as written, so nothing is allocated and you build what you need from the spans.

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::domain` | `domain` | `crates/grippo/src/sub/text/domain.rs` | `split(name, case)` |

```rust
use grippo::domain::{Case, SuffixKind, split};

let d = split("a.example.co.uk", Case::Fold).unwrap();
assert_eq!((d.suffix, d.registrable, d.subdomain), ("co.uk", Some("example.co.uk"), Some("a")));
assert_eq!(d.kind, SuffixKind::Icann);
```

A `-` is `None`. Each row is one name split under `Case::Fold`.

| Name | Suffix | Registrable | Subdomain | Kind |
| --- | --- | --- | --- | --- |
| `www.example.com` | `com` | `example.com` | `www` | `Icann` |
| `static-s-msn-com.akamaized.net` | `akamaized.net` | `static-s-msn-com.akamaized.net` | - | `Private` |
| `co.uk` | `co.uk` | - | - | `Icann` |
| `domain.tld` | `tld` | `domain.tld` | - | `Unlisted` |
| `a.example.com.example.com` | `com` | `example.com` | `a.example.com` | `Icann` |

Every entry on the list is lower case. `Case::Fold` folds ASCII letters before the lookup and keeps the spans in the case written, where `Case::AsGiven` reads `WWW.EXAMPLE.CO.UK` as an unlisted `UK`. `split` drops one trailing dot and leaves it out of every span. An empty name, a name over 253 bytes, or one that starts with a dot gives `None`.

The subdomain is the part of the name before the registrable domain, by length, so a name that repeats its registrable domain keeps the repeat in the subdomain.

The list comes from the psl release your lockfile resolves, so you decide how fresh it is.

See [URIs](uri.md) to take the host out of a URL first.
