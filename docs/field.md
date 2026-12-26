# Field scanners

A field scanner reads one typed value at a known position: an IPv4 address, a number, a timestamp. Each one is exact to the grok regex of the same name, so [grok](grok.md) can swap a capture's regex for it. Reading timestamps into instants, and writing them back, is covered in [timestamps](time.md). The scanners are the Field scanners box in [grippo architecture](architecture.md).

The module, its features and where it lives:

| Module | Features | Source | Full list |
| --- | --- | --- | --- |
| `grippo::field`, `grippo::ip` | `field` | `crates/grippo/src/sub/field/` | `field::FIELDS`, printed on [the replaces page](replaces.md) |

```rust
use grippo::field::{Scan, field, validator};

let ipv4 = field("IPV4").unwrap();
assert_eq!(
    (ipv4.scan)(b"192.168.1.255:80", 0),
    Scan::Match(13),
    "exact to the regex"
);
assert_eq!((ipv4.scan)(b"192.168.1.256", 0), Scan::NoMatch);
let check = validator("IPV4").unwrap();
assert!(!check(b"192.168.1.256"));
assert!(check(b"192.168.1.255"));
```

## What a scan answers

`scan(hay, at)` answers what the regex, anchored at `at`, would: `Match(end)`, `NoMatch` or `Defer`. Bytes before `at` are context, so a `\b` sees the character before the field. A lookaround the upstream definition has, such as `IPV4`'s `(?<![0-9])`, stays in `regex` as written. Each is an `Edge`, and the scan makes the check. The input can be any bytes. A text field stops at a byte that isn't UTF-8, and grok's [`lossy_utf8`](grok-reference.md#invalid-utf-8) reads one as U+FFFD instead.

On valid UTF-8, `Defer` happens in one place. A `UNIXPATH` segment with a non-ASCII byte is in the path only if the byte is a Unicode letter, mark or digit, so the caller runs the regex for that span. On ASCII input a field never defers. Every numeric field reads `[0-9]`, so a Unicode digit is no digit and never defers. `\w`, `\b` and `\s` use the regex engine's Unicode tables, so a non-ASCII letter or space is answered natively.

A field's answer is the regex's first one, leftmost-first. Inside a longer pattern the regex can back into a field to try another length. The grok planner [lowers](grok.md#what-lowers-to-native-steps) a capture where it can't, so one answer is enough.

`Field::new` makes a field of your own from a regex and a scan that keeps to the same rules, and [grok](grok-reference.md#your-own-fields) runs it as it runs these. `Field::score` gives a stock field's three marks out of 10 (`common`, `faster`, `small`). It is `None` for `SEMVER`, and for your own field unless `with_score` set one.

Property tests hold every answer that isn't `Defer` to the regex's, on lines with a byte that isn't UTF-8 too. The checked IPv6 fields defer beside such a byte. A stock `WORD`, `HOSTNAME` or `IPV6` scan you call yourself right after one can match where its regex doesn't. No grippo parser takes that answer.

## Where the definitions differ

The definitions are the ones grok patterns have long used under these names, and [provenance](provenance.md) and `NOTICE` credit their source. Some changes keep a definition on the linear engine, and the last two read characters as a value converts them. Each is still exact in its field:

- `BASE16NUM` drops its lookbehind.
- `WINPATH` drops an atomic group that its first byte decides.
- The timestamps inline `MONTH` and `TIME`.
- The numeric fields and the timestamps read digits as `[0-9]`, where `\d` also takes Unicode digits, so a field matches only ASCII digits. `number_from_hint` reads one as `i64`, then as `u64`, and gives `None` past that, so the caller keeps the text.
- `UNIXPATH` takes a Unicode letter, mark or digit in a segment, where the regex crate reads `[[:alnum:]]` as ASCII.

Two definitions match more than upstream. `TIMESTAMP_ISO8601` takes an offset of hours alone (`+10`) and `+HHMM` or `+HH:MM` after a space (`2026-11-30 10:00:00 +1000`), and `LOGLEVEL` adds `fatal`, `severe` and `panic`.

`NUMBER` and `BASE10NUM` read `1.234,56` as `1.234`, `1,234.56` as `1` and `1e5` as `1`, and `IPV6` reads `::ffff:192.168.1.1` as `::ffff:192`, as upstream does. `validate(true)` reads the address whole.

`EMAILLOCALPART` is the grok library's ECS (Elastic Common Schema) definition and not the legacy one: dot-separated runs of RFC 5322 `atext` (letters, digits and ``!#$%&'*+-/=?^_`{|}~``), the first at most 64 characters and each after at most 62. grippo leaves out ECS's cap of 64 on the runs. So `a@b.co` and `o'brien@example.ie` match whole, and `;`, `<` and `,` end the local part.

`EMAILADDRESS` is that local part, an `@` and a `HOSTNAME`. A quoted local part and an `[address]` domain don't match, so it is less than RFC 5322. To mask addresses, use [scrub's email rule](scrub.md).

Grok's `wide_ipv6_zone(true)` replaces the stock `IPV6`, `IP` and `IPORHOST` with ones whose zone id runs to the end of the line, and `atomic_number(true)` reads `NUMBER` and `BASE10NUM` as atomic groups. See [IP addresses](grok-reference.md#ip-addresses) and [numbers](grok-reference.md#numbers) in the grok reference.

## Stricter checks

`validator(name)` gives a stricter check for `IPV4`, `IPV6`, `IP`, `IPORHOST` and `PORT`: octets up to 255, an address `std::net::Ipv6Addr` reads (then an optional `%zone`), and ports up to 65535. A value with a `:` is IPv6 for `IP` and `IPORHOST`, and `IPORHOST` lets any other value through as a host name. `IPV4` and the IPv4 half of `IP` and `IPORHOST` range-check their octets in the regex, as upstream does, so the validator adds nothing there. For IPv6 and ports it steps away from the regex on purpose. Call it on a matched value where a sender's addresses must be real ones. Or build grok with `validate(true)` to read IPv6 addresses whole in `IPV6`, `IP` and `IPORHOST`.

The validator sees the matched text only, so `2001:db8::1x` still scans as `2001:db8::1` and passes. `checked(name)` gives the field that grok's `validate(true)` reads in place of `field(name)`, for `IPV6`, `IP` and `IPORHOST`. It takes an IPv6 address in its longest form with no word character beside it. It rejects one that a `:` or `.` beside it would extend (`Edge::Ipv6Before` and `Edge::Ipv6After`). grippo-py's `Field(..., validate=True)` reads it.

## IP networks

`ip::IpNetwork` reads a network in CIDR notation, `10.0.0.0/8` or `fe80::/10`, and `contains(addr)` says whether an `IpAddr` is in it. What a filter does with the answer stays with the caller.

```rust
use grippo::ip::IpNetwork;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let private: IpNetwork = "172.16.0.0/12".parse()?;
    assert!(private.contains("172.31.0.9".parse()?));
    assert!(!private.contains("::ffff:172.31.0.9".parse()?));
    Ok(())
}
```

- The address is what std's `IpAddr` reads, so a zone (`%en0`) or a leading zero in an octet is rejected. The prefix length is 1 to 3 digits, no leading zero, up to 32 or 128.
- Host bits stay as written: `192.168.0.1/24` is a network, and `masked()` gives `192.168.0.0/24`. CEL's `cidr()` reads it the same way.
- An address of the other family is never inside, and an IPv4-mapped IPv6 address against an IPv4 network is the other family. A mapped network such as `::ffff:0:0/96` is IPv6. CEL rejects it, and IANA's special-purpose registry lists it.
- `contains_network(&other)` says whether every address of `other` is inside.

`IpNetwork` is tested against the CEL conformance suite's `cidr` rows and the IANA special-purpose rows.

### Sets of networks

`ip::IpSet` compiles a list of networks, addresses and range names once, and `contains(addr)` is one binary search. It reads the list as Elasticsearch's `network_direction` reads `internal_networks`.

```rust
use grippo::ip::IpSet;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let internal = IpSet::new(["private", "loopback", "192.0.2.0/24"])?;
    assert!(internal.contains("10.1.2.3".parse()?));
    assert!(internal.contains("::ffff:192.0.2.7".parse()?));
    assert!(!internal.contains("8.8.8.8".parse()?));
    Ok(())
}
```

- An IPv4 address and its IPv4-mapped IPv6 form are one address, unlike in `IpNetwork::contains`. `IpSet::with_families(entries, Families::Apart)` reads them as two, as `IpNetwork::contains` does: `::/0` holds no IPv4 address, and `::ffff:10.0.0.0/104` is an IPv6 network.
- The rustdoc lists each range name's blocks. IPv6 `private` is `fd00::/8`, so add `fc00::/7` for all of RFC 4193.
- A bad entry fails the build with its place in the list, a prefix on an IPv4-mapped address included unless the families are apart.
- `network_direction` drops a `%zone` suffix and `IpAddr` rejects one, so strip it before the lookup.

`IpSet` is tested against `network_direction`'s answers for every range name.

See [grok](grok.md) for how a pattern uses these scanners.
