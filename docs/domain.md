# Domains

A host name split at its public suffix, from the list the psl crate compiles in. Each part comes back as a span of the name as written, so nothing is allocated and the caller builds what it needs from them.

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::domain` | `domain` | `crates/grippo/src/sub/text/domain.rs` | `split(name, case)` |

```rust
use grippo::domain::{Case, SuffixKind, split};

let d = split("a.example.co.uk", Case::Fold).unwrap();
assert_eq!((d.suffix, d.registrable, d.subdomain), ("co.uk", Some("example.co.uk"), Some("a")));
assert_eq!(d.kind, SuffixKind::Icann);
```

| Name | suffix | registrable | subdomain | kind |
| --- | --- | --- | --- | --- |
| `www.example.com` | `com` | `example.com` | `www` | Icann |
| `static-s-msn-com.akamaized.net` | `akamaized.net` | `static-s-msn-com.akamaized.net` | none | Private |
| `co.uk` | `co.uk` | none | none | Icann |
| `domain.tld` | `tld` | `domain.tld` | none | Unlisted |
| `a.example.com.example.com` | `com` | `example.com` | `a.example.com` | Icann |

Every entry on the list is lower case. `Case::Fold` folds ASCII letters before the lookup and keeps the spans in the case written, where `Case::AsGiven` reads `WWW.EXAMPLE.CO.UK` as an unlisted `UK`. No span includes a trailing dot. An empty name, a name over 253 bytes, or one that starts with a dot gives `None`.

The subdomain is the part of the name before the registrable domain, by length, so a name that repeats its registrable domain keeps the repeat in the subdomain.

Whichever psl release the build resolves holds the list. A new release follows each change upstream, so a consumer's lockfile decides how fresh it is.
