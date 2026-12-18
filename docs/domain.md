# Domains

`domain::split` cuts a host name at its public suffix, the part below which anyone can register a name, such as `com` or `co.uk`. The suffix comes from the list the psl crate compiles in. Each part comes back as a span of the name as written, so nothing is allocated and you build what you need from the spans.

The suffix list is compiled into the crate when it's built, so a split is best effort. The list updates when the psl crate is bumped. A top-level suffix added after the build reads as `Unlisted`, and the name's last label counts as the suffix. A suffix added beneath a listed one reads as the listed one.

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::domain` | `domain` | `crates/grippo/src/sub/text/domain.rs` | `split(name, case)` |

```rust
use grippo::domain::{Case, SuffixKind, split};

let d = split("a.example.co.uk", Case::Fold).unwrap();
assert_eq!((d.suffix, d.registrable, d.subdomain), ("co.uk", Some("example.co.uk"), Some("a")));
assert_eq!(d.kind, SuffixKind::Icann);
```

The registrable domain is the suffix and one label above it. The `kind` field (`SuffixKind`) says which part of the list the suffix comes from: `Icann`, `Private` or `Unlisted`. A `-` is `None`. Each row is one name split under `Case::Fold`.

| Name | Suffix | Registrable | Subdomain | Kind |
| --- | --- | --- | --- | --- |
| `www.example.com` | `com` | `example.com` | `www` | `Icann` |
| `static-s-msn-com.akamaized.net` | `akamaized.net` | `static-s-msn-com.akamaized.net` | - | `Private` |
| `co.uk` | `co.uk` | - | - | `Icann` |
| `domain.tld` | `tld` | `domain.tld` | - | `Unlisted` |
| `a.example.com.example.com` | `com` | `example.com` | `a.example.com` | `Icann` |

Every entry on the list is lower case. `Case::Fold` folds ASCII letters before the lookup and keeps the spans in the case written, where `Case::AsGiven` reads `WWW.EXAMPLE.CO.UK` as an unlisted `UK`. `split` drops one trailing dot and leaves it out of every span. An empty name, a name over 253 bytes, or one that starts with a dot gives `None`. `split_with` always folds ASCII case and takes a `DomainRules` for the two cases `split` fixes: `NameIsSuffix` for a name that is itself a suffix and `TrailingDot` for a trailing dot.

The subdomain is the part of the name before the registrable domain, by length, so a name that repeats its registrable domain keeps the repeat in the subdomain.

A URL goes to its base domain in two steps: `uri::split` takes the host out and `domain::split` gives that host's registrable domain. See [URIs](uri.md) for the URL side.

```rust
use grippo::domain::{Case, split};
use grippo::uri;

let host = uri::split("https://openbao.devex.hyperi.io/login").host.unwrap();
let d = split(host, Case::Fold).unwrap();
assert_eq!(d.registrable, Some("hyperi.io"));
```
