# Field scanners

A field scanner reads one typed value at a known position: an IPv4 address, a number, a timestamp. Each one is exact to the grok regex of the same name, so [Grok](grok.md) can swap a capture's regex for it. They are the Field scanners box in [grippo architecture](architecture.md).

| Modules | Features | Source | Full list |
| --- | --- | --- | --- |
| `grippo::field`, `grippo::time` | `field`, `time`, `time-tz` | `crates/grippo/src/sub/field/field/`, `crates/grippo/src/sub/field/time/` | `field::FIELDS`, printed in [replaces.md](replaces.md) |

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

`scan(hay, at)` answers what the regex, anchored at `at`, would: `Match(end)`, `NoMatch` or `Defer`. Bytes before `at` are context, so a `\b` sees the character before the field. A lookaround the upstream definition has, such as `IPV4`'s `(?<![0-9])`, stays in `regex` as written. Each is an `Edge`, and the scan makes the check. The input must be valid UTF-8, which grok checks once per record.

`Defer` happens in one place. A `UNIXPATH` segment holds a non-ASCII byte, which is in the path only if it is a Unicode letter, mark or digit, so the caller runs the regex for that span. On ASCII input a field never defers. Every numeric field reads `[0-9]`, so a Unicode digit is no digit and never defers. `\w`, `\b` and `\s` use the regex engine's Unicode tables, so a non-ASCII letter or space is answered natively.

A field's answer is the regex's first one, leftmost-first. Inside a longer pattern the regex can back into a field to try another length. The grok planner lowers a capture where it can't, so one answer is enough.

A property test holds every answer that isn't `Defer` to the regex's, and a second does so on lines with a byte that isn't UTF-8 in them. The regex reads whole characters only, so a text field stops at such a byte, and the checked IPv6 fields defer beside one.

## Where the definitions differ

The definitions are the ones grok patterns have long used under these names. [provenance.md](provenance.md) and `NOTICE` credit their source. Five kinds of change, three to stay on the linear engine and two to read characters as a value converts them, each still exact in its field:

- `BASE16NUM` drops its lookbehind.
- `WINPATH` drops an atomic group that its first byte decides.
- The timestamps inline `MONTH` and `TIME`.
- The numeric fields and the timestamps read digits as `[0-9]`, where `\d` also takes Unicode digits, so a field matches only text that converts.
- `UNIXPATH` takes a Unicode letter, mark or digit in a segment, where the regex crate reads `[[:alnum:]]` as ASCII.

Two definitions match more than upstream. `TIMESTAMP_ISO8601` takes an offset of hours alone (`+10`) and `+HH:MM` after a space (`2026-11-30 10:00:00 +1000`), and `LOGLEVEL` adds `fatal`, `severe` and `panic`.

`NUMBER` and `BASE10NUM` read `1.234,56` as `1.234`, `1,234.56` as `1` and `1e5` as `1`, and `IPV6` reads `::ffff:192.168.1.1` as `::ffff:192`, as upstream does. `validate(true)` reads the address whole.

`EMAILLOCALPART` is the grok library's ECS definition, not the legacy one: dot-separated runs of RFC 5322 `atext` (letters, digits and ``!#$%&'*+-/=?^_`{|}~``), the first at most 64 characters and each after at most 62. ECS also caps the runs at 64, which grippo leaves out because it multiplies the NFA states of an access-log pattern eightfold. So `a@b.co` and `o'brien@example.ie` match whole, and `;`, `<` and `,` end the local part.

`EMAILADDRESS` is that local part, an `@` and a `HOSTNAME`, not all of RFC 5322: a quoted local part and an `[address]` domain don't match. To mask addresses, use scrub's email rule ([scrub.md](scrub.md)), not this field.

Grok's `wide_ipv6_zone(true)` replaces `IPV6`, `IP` and `IPORHOST` with ones whose zone id runs to the end of the line, and `atomic_number(true)` reads `NUMBER` and `BASE10NUM` as atomic groups. [grok.md](grok.md) has both.

`validator(name)` gives a stricter check for `IPV4`, `IPV6`, `IP`, `IPORHOST` and `PORT`: octets up to 255, an address `std::net::Ipv6Addr` reads (then an optional `%zone`), ports up to 65535. A value with a `:` is IPv6 for `IP` and `IPORHOST`, and `IPORHOST` lets any other value through as a host name. `IPV4`, and the IPv4 half of `IP` and `IPORHOST`, range-check their octets in the regex, as upstream does, so the validator adds nothing there. For IPv6 and ports it steps away from the regex on purpose. Call it on a matched value where a sender's addresses must be real ones, or build grok with `validate(true)` to read IPv6 addresses whole in `IPV6`, `IP` and `IPORHOST`.

The validator sees the matched text only, so `2001:db8::1x` still scans as `2001:db8::1` and passes. `checked(name)` gives the field that grok's `validate(true)` reads in place of `field(name)`, for `IPV6`, `IP` and `IPORHOST`: it takes an IPv6 address in its longest form with no word character beside it, and refuses one that a `:` or `.` beside it would extend (`Edge::Ipv6Before` and `Edge::Ipv6After`). grippo-py's `Field(..., validate=True)` reads it.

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

- The address is what std's `IpAddr` reads, so a zone (`%en0`) or a leading zero in an octet is refused. The prefix length is 1 to 3 digits, no leading zero, up to 32 or 128.
- Host bits stay as written: `192.168.0.1/24` is a network, and `masked()` gives `192.168.0.0/24`. CEL's `cidr()` reads it the same way.
- An address of the other family is never inside, and an IPv4-mapped IPv6 address against an IPv4 network is the other family. A mapped network such as `::ffff:0:0/96` is IPv6. CEL refuses it, and IANA's special-purpose registry lists it.
- `contains_network(&other)` says whether every address of `other` is inside.

The tests hold every `cidr` row of the CEL conformance suite, and every address in the corpus against each IANA special-purpose row, read bit by bit.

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

- `network_direction` drops a `%zone` suffix and `IpAddr` refuses one, so strip it before the lookup.

The tests check each corpus address `IpAddr` reads against every name using answers from `network_direction`'s code, plus the 49 directions in the upstream integration tests.

## Timestamps to instants

With the `time` feature, `time::parse(&format, bytes, &defaults)` turns a timestamp into a `Stamp`, whose `timestamp` is the `jiff::Timestamp`.

| `TimeFormat` | Reads |
| --- | --- |
| `Iso(IsoProfile::GROK)` | What grok's `TIMESTAMP_ISO8601` matches, comma fractions, `+1100` offsets and `+1100` after a space included, and RFC 3339's lowercase `t` and `z` and an offset of hours alone, `+10`. An offset past 23:59 is an error. A leap second, `:60`, reads as `:59`, as it does in `HttpDate`, `Syslog`, `Strptime` and `Java`. The `Chrono` dialect keeps chrono's own reading, and `JAVA_STRICT` and `STRICT` refuse it |
| `Iso(IsoProfile::JAVA_STRICT)` | `GROK` with `T` and `Z` upper case and no space for the `T`, as the Java reference's `ISO8601` date format reads it. A date alone, `2025-03-01`, is midnight in `TimeDefaults::zone` |
| `Iso(IsoProfile::STRICT)` | `T`, `t` or a space, `:SS` required, a `.` fraction only, and no offset, `Z`, `z`, `+HH`, `+HHMM` or `+HH:MM` |
| `Iso(profile)` | Any other mix of those rules. See [ISO profiles](#iso-profiles) |
| `HttpDate`, `Syslog` | What the grok field of that name matched |
| `Epoch(unit)` | Seconds, milliseconds, microseconds or nanoseconds, with an optional fraction, a leading `+` and an exponent (`1.7e9`). `Auto` picks the unit by size. `FileTime` and `DotNetTicks` read Windows tick counts: 100 ns from 1601 and from year 1. Other units count from other epochs. See [Counts from other epochs](#counts-from-other-epochs) |
| `MsJsonDate` | `/Date(ms)/` or `/Date(ms+hhmm)/`, as .NET and Windows PowerShell 5.1 write a JSON date, each `/` with or without its `\` |
| `Tai64n` | A TAI64N label, 24 hex digits after the `@` daemontools and runit write, which may be left off |
| `Rfc2822` | The date form mail and HTTP headers write. A zone name reads through `ZoneNames::abbreviation`. See [Zone names](#zone-names) |
| `Strptime(format)` | A strptime format in jiff's dialect, from `TimeFormat::strptime` |
| `Java(pattern)` | A Java-style date pattern such as `yyyy-MM-dd'T'HH:mm:ss.SSSXXX` |
| `Chrono(format)` | A strptime format read exactly as chrono 0.4.45 reads it, `%f` and `%s` and all. See [Chrono formats](#chrono-formats) |

`TimeFormat::strptime(dialect, format)` translates a format written in another strptime dialect (`PercentL`, `Ctime` or `PercentN`), such as `%L` or `%3N`. It rejects a directive jiff can't read, such as a zone abbreviation (`%Z`), a locale form (`%c`) or `%?`, when the format is built, in jiff's own dialect as in the others, so a bad config fails at load and never per record. It is the only way to build a `StrptimeFormat`, which holds the text it reads by (`as_str()`).

### ISO profiles

`IsoProfile` has eight switches over one ISO 8601 reader: `loose_separator` (`t` or a space for `T`), `seconds_optional` (seconds left out, or the colon before them missing), `leap_second` (`:60` as `:59`, or refused), `any_fraction_mark` (`,` and `:` as well as `.`), `lower_z`, `spaced_offset` and `one_digit_second` (one digit of seconds with or without the colon, `10:00:5` or `10:005`, as grok's `TIMESTAMP_ISO8601` matches and only `GROK` takes) and `time_optional` (a date alone as midnight, which only `JAVA_STRICT` takes). Every profile reads `YYYY-MM-DDTHH:MM`, a `.` fraction cut to 9 digits, and `Z`, `+HH`, `+HHMM` or `+HH:MM` up to 23:59. A text with no offset takes the defaults' zone.

Take `GROK`, `JAVA_STRICT` or `STRICT`, or start from one and set the fields. The tests hold `STRICT` to a regex of its rules on every ISO-like text in the corpus.

Text a format doesn't read is `TimeError::Shape`, or `TimeError::Syntax` where jiff reads it, as for `Rfc2822` and `Strptime`. A date or time that can't be, such as 30 February, is `TimeError::Range`. The ISO reader holds the date to its range before it reads the rest, so text with a date that can't be and an ending it can't read is `Range`.

`time::parse_any(&formats, bytes, &defaults)` tries a list of formats in order and the first that reads the text wins, as a config that accepts ISO 8601, then epoch milliseconds, then a pattern does. A text a format doesn't fit, or whose field is out of range, passes to the next, so `13/02/2026` fails `%m/%d` and reads as `%d/%m`. A text that fit and then met a rule stops the list with that error: `TimeError::Zone` for a zone name that is unknown or ambiguous, `TimeError::Dst` for a gap or fold under `DstRule::Reject`, and `TimeError::NoYear`. With none read, the error is the last format's.

`time::parse_value(&format, &value, &defaults)` takes a `grippo::Value` from a record read. A string is read as `parse` reads its text, and a number as the digits it prints, so `1700000000` under `EpochUnit::Seconds` is an instant and under a date pattern is refused. A bool, a null, a list or a map is `TimeError::Shape`.

### Zone names

`time::ZoneNames` is one table of names with two lookups, chosen by where the text sits.

- `zone(text)` reads a setting or a record field as `ZoneId.of` does: an alias, `Z`, `UTC`, `GMT`, `UT` or an offset (`+h`, `+hh`, `+hhmm`, `+hh:mm`, `+hhmmss`, `+hh:mm:ss`, up to 18:00, after an optional `UTC`, `GMT` or `UT`), a tz database id or link such as `CET`, `EST` or `US/Eastern`, then a POSIX TZ string. `CET` is the zone with its daylight saving. `EDT`, `PST` and `AEST` fail.
- `abbreviation(text)` reads zone text inside a stamp: an alias, then the abbreviation table as a fixed offset, then the same `Z`, offset and id forms. `CET` is +01:00 and `EDT` is -04:00. `EST`, `EDT`, `CST`, `CDT`, `MST`, `MDT`, `PST` and `PDT` keep the US offsets RFC 5322 gives them. `IST` and `AST` are `ZoneError::Ambiguous`, naming India, Israel and Ireland, and Atlantic and Arabia.
- `alias(name, zone)` wins over every built-in name in both lookups, whatever its ASCII case. `PST` as `America/Los_Angeles` is one.
- `with_windows_names()` makes `zone(text)` also read a Windows zone name such as `AUS Eastern Standard Time`, in any ASCII case, as the tz database zone CLDR's windowsZones table gives it for territory 001, ahead of a POSIX string. An alias, an id and an offset win over it. `abbreviation(text)` never reads one.
- Ids come from the tz database jiff bundles with `time-tz`, so every host reads them the same, and match exactly, as Java reads them, so `cet` is unknown. Text over 64 bytes is `ZoneError::Unknown`.

`Rfc2822` reads a name of three or more letters through `abbreviation`, and a `TimeReader` with an alias reads any name through it first, `EST`, `GMT` and `UT` included. `CET` and `AEDT` give their offsets, `IST` is `TimeError::Zone`, and a name the table lacks stays UTC. RFC 5322 section 4.3 reads an alphabetic zone as `-0000` unless something outside the text says what it means, and the table is that.

### The offset the text named

A `Stamp` holds the instant and the offset the text gave. That tells zoned text from zone-less, and lets a writer keep the text's own offset.

- A numeric offset or `Z` is that offset, and a zone name, such as `AEDT` or `America/Chicago`, is its offset at that instant.
- An epoch count, a FILETIME, a TAI64N label and a JSON date with no offset are UTC. A JSON date's `+hhmm` is its offset.
- Text that names none, which `TimeDefaults::zone` placed, has `None`.

Three more fields say how the zone placed it:

- `effective` is the offset in force at the instant whichever zone placed it, so `render` in `TimeZone::fixed(stamp.effective)` writes the local time the stamp was read as.
- `from` is `ZoneFrom::Text` where the text named an offset or a zone, `ZoneFrom::Format` where the format fixes UTC (an epoch count, a TAI64N label, a FILETIME), and `ZoneFrom::Reader` where `TimeDefaults::zone` placed it. Under a `TimeReader` it is `Record`, `Batch`, `Reader` or `Fallback`, whichever zone placed it.
- `resolution` is `Resolution::Unique` except for a local time in a daylight saving change. A time the clock showed twice is `Fold` and reads as the earlier instant. A time the clock skipped is `Gap` and reads as java.time reads it, with the clock run on: `2026-10-04 02:30` in Sydney is 03:30 AEDT.

`stamp.zone_or(&zone)` is the text's own offset as a fixed zone, or `zone` for a stamp with none, so `render` in it writes `2026-11-30T10:00:00+10:00` back with its `+10:00`. See [Instants to text](#instants-to-text).

### Reading under a zone chain

`time::TimeReader::new(formats, options)` holds a list of formats and a `ReadOptions` once, and is `Send + Sync`. A stamp whose text names no zone takes the record's, else the batch's, else the reader's `ReadOptions::zone`, else `ZoneFallback`: `Utc`, or `System` for the host's zone, read once by `new`. Epoch counts, TAI64N labels and FILETIMEs are UTC and skip the chain.

- `read(bytes, &record)` and `read_value(&value, &record)` read one record. `read_number(n, &record)` reads a `number::Number` you hold as `read_value` reads it, with no `Value` to build. `RecordContext::zone` is the text of a zone field, read through `ReadOptions::names` and only where the stamp's text names none. Empty is unset. Text that names no zone is `TimeError::Zone`, and never a step down the chain.
- `batch(&BatchContext)` gives a `BatchReader` for one batch on one worker. `BatchContext` and `RecordContext` carry a `year` and a `date`. A time of day with no date takes the record's date, then the batch's. With neither, a Java pattern reads 1 January and strptime fails.
- `ReadOptions::dst` is the `DstRule` for a local time in a gap or fold. `now` and `year_rule` give a year-less stamp its year in the zone that places it, and a batch's `now` wins.
- A `ReadOptions::names` alias settles an ambiguous name such as `IST` for a record zone and an `Rfc2822` stamp.

### Epoch units by size

`EpochUnit::Auto` reads the size of the number's whole part, sign aside:

| Whole part | Unit |
| --- | --- |
| up to 10^12 | seconds |
| up to 10^15 | milliseconds |
| up to 10^18 | microseconds |
| above | nanoseconds |

`1764460800000` is milliseconds and `1764460800` seconds. Seconds cover 1970 to year 9999, and each finer unit starts at 2001-09-09, where its count passes the bound below it. A finer count from before then reads one unit too coarse: from before 1978 it lands in the wrong year, and from 1978 on it's an error. Name the unit where the data goes back that far. A positive 18-digit count is `TimeError::UnitNeeded`: as microseconds it lands in year 5138 or later, and it is the size of a Windows tick count, which `Auto` never picks. `FileTime` counts 100 ns ticks from 1601 in UTC. `DotNetTicks` counts from year 1 on the writer's clock, which `TimeDefaults::zone` places. 0 and 9223372036854775807 are `TimeError::Never` in both.

### Counts from other epochs

A count is read as decimal digits and never passes through a float, so `43044.480556` is exactly that many days. A leading `+` and an exponent read the same as the digits they stand for: `1.7e9` is `1700000000`. A fraction past nanoseconds is dropped.

| Unit | Counts | From | Rules |
| --- | --- | --- | --- |
| `WebKit` | microseconds | 1601-01-01 | whole units, a sign allowed. Chrome's visit and cookie times |
| `Cocoa` | seconds | 2001-01-01 | sign and fraction. `NSDate` and Core Data |
| `HfsPlus` | seconds | 1904-01-01 | whole units, a sign allowed |
| `Excel1904` | days | 1904-01-01 | fraction of a day, no negative serial |
| `JulianDay` | days | -4713-11-24T12:00 | sign and fraction |
| `ModifiedJulianDay` | days | 1858-11-17 | sign and fraction |
| `OleDate` | days | 1899-12-30 | the digits after the point are the time of day whatever the sign: `-1.25` is 1899-12-29T06:00 |

Excel's 1900 date system is an `OleDate` from serial 61 (1900-03-01). Below that Excel counts a 1900-02-29 that never was, so serial 59 is 1900-02-28 in Excel and 1900-02-27 as an `OleDate`. A count past what `Timestamp` holds, such as a Julian day over 5373484, is an error.

### TAI64N

A label is 16 hex digits of seconds and 8 of nanoseconds, with or without the `@`. The seconds count from 2^62 plus 10, the 10 seconds TAI was ahead of UTC in 1970. daemontools and runit write the label from the system clock, so the leap seconds since 1972 aren't in it, and none are taken out. A writer that adds them reads 27 seconds late. Nanoseconds past 999,999,999 are an error.

### Java-style date patterns

`TimeFormat::strptime(StrptimeDialect::Java, pattern)` builds a `TimeFormat::Java`. Each letter becomes a step, built once, that reads the text as jiff's strtime directive for it would, and jiff resolves the result.

| Letters | Reads |
| --- | --- |
| `yyyy`, `uuuu`, `yy` | The year. Four letters need four digits of the year's own, so `23` and `-023` fail and fall through to a `yy` format. `yy` reads 2000 to 2099, as java.time's base 2000 does |
| `M`, `MM`, `MMM`, `MMMM`, and `L` the same | The month as digits, `Nov` or `November` |
| `d`, `dd`, `D` | The day of the month, or of the year |
| `E` to `EEE`, `EEEE` | `Mon` or `Monday`, read and ignored: the date comes from the numbers |
| `H`, `h` with `a` | The hour, 24-hour or 12-hour with `AM` or `PM`. An `a` beside `H` or `k` must agree with it, so `14:30 AM` and `02:30 PM` under `HH:mm a` fail, as java.time refuses them |
| `k` | The clock hour, 1 to 24, where 24 is hour 0 |
| `m`, `s` | The minute and second |
| `S` to `SSSSSSSSS` | Fraction digits. Any count reads, so `.SSS` takes `.25`. `StrptimeDialect::JavaStrict` reads exactly as many as there are letters, as java.time does, so `.SSS` takes `.250` and refuses `.25` and `.2500` |
| `n`, `N` | Nanoseconds as a count: `.9196243` is 9,196,243 ns |
| `X`, `x`, `Z` | A numeric offset up to 18 hours, its minutes and seconds up to 59: `+11`, `+1100` or `+11:00`. `X` and `ZZZZZ` take `Z` for zero |
| `z`, `v`, `VV`, `ZZZZ` | A zone name: `UTC`, `GMT+01:00`, an abbreviation with one offset such as `AEST` or `PST`, an IANA id, or an offset |
| `G` | The era, `AD` or `BC`, where `BC` counts the year back from year 0 |
| `Y` | A week-based year. Its month and day digits are read and dropped, and the date is the Sunday on or before 1 January, as Java resolves it. Joda's `YYYY` was the year, so write `yyyy` |

`'T'` is literal text and `''` a quote. `[...]` is an optional section, nested or not, read where it stands and skipped when the rest then doesn't read, so the fullest reading wins. Past 1,024 readings the pattern is an error.

Java resolves some patterns to less than they spell, and so does this:

- `h` with no `a`, or a fraction with no second, reads the date at midnight.
- A pattern with a month and no year takes `TimeDefaults::year`, else the year `year_rule` gives. Java takes the year it is read in, which is `YearRule::ThisYear`. One with no date at all reads 1 January of `year`, else of the year `now` is in, and a year with no month or day is 1 January of it.

An abbreviation with one offset, such as `CET` or `PST`, is that offset. Java's other short ids name zones with daylight saving, such as `CST` for `America/Chicago` and `IST` for `Asia/Kolkata`, and they and IANA ids need `time-tz`. Other abbreviations are misses. A region id the database doesn't spell exactly, such as `Mars/Olympus_Mons` or `australia/sydney`, is `TimeError::Zone`, with a year in the text or without one. A letter grippo doesn't read, such as `Q` or `K`, a letter beside `Y` that isn't a number, an unclosed quote or a `]` with no `[` is a `FormatError::Pattern` when the format is built.

`TimeDefaults` fills in what a timestamp leaves out:

- `zone`, for a text with no offset: UTC, a fixed offset, or with `time-tz` a zone such as `Europe/Berlin` that follows its daylight saving rules.
- `year`, for a syslog timestamp or a strptime format with a month and no year.
- `now`, used when `year` is unset, with `year_rule`. `YearRule::Nearest`, the default, takes the year that puts the month and day nearest `now`: a December line read in early January lands in the year before, and a November line read on 1 March is last year's. A March line read on 6 December is next year's, so a backfill sets `year` or `YearRule::ThisYear`. `YearRule::ThisYear` takes the year `now` is in.
- Both read `now` in the zone that places the stamp, which is the one the text names, else `zone`. `Jan 01 00:30:00 +1100` read at 18:00 UTC on 31 December is in 2027, because it is already 2027 at +11:00. Elasticsearch takes the year in UTC, so it differs for the hours either side of new year where the zone and UTC disagree.

Day 31 of November is an error.

## Chrono formats

`TimeFormat::strptime(StrptimeDialect::Chrono, format)` reads a format as chrono 0.4.45 does, for text a consumer reads today with `NaiveDateTime::parse_from_str` or a pipeline language's `parse_timestamp`. The jiff dialect reads some of the same letters differently, and stays as it is.

- `%f` counts nanoseconds, so `%S.%f` reads `01.5` as 5 ns. `%.f` reads it as half a second.
- `%3f`, `%6f`, `%9f`, `%.3f`, `%.6f` and `%.9f` read exactly that many digits.
- `%s` takes no sign. `%Y` and `%G` take one, with no space after it.
- `%z`, `%:z`, `%::z` and `%:::z` read alike: a sign, hours, any colons or spaces, then minutes, and never seconds. `%#z` also takes `Z` and hours alone.
- A number skips white space before it, a space in the format reads any white space or none, and `%Z` skips a name and sets nothing.
- `%+` reads RFC 3339 as loosely as chrono does.

Past the fields, text with an offset is `Parsed::to_datetime`, and text with none is placed in `TimeDefaults::zone` as `Parsed::to_datetime_with_timezone` places it. A local time that falls twice in a daylight saving fold is an error, and so is one in a gap. There is no default year, so a format with no year is an error.

Dates are chrono's proleptic Gregorian ones, but an instant has to be one jiff holds. A year past 9999 reads in chrono and is out of range here. A miss is `TimeError::Shape` where chrono says the text doesn't fit and `TimeError::Range` where the fields don't make a date. The grok matcher for the dialect is `%{:ts:chrono(FORMAT)}`, see [grok.md](grok.md).

## Instants to text

`time::render(ts, &format, &zone)` writes an instant in a zone, and `render_into` appends to a `String` you keep.

| `RenderFormat` | Writes |
| --- | --- |
| `Rfc3339(fraction)` | `2026-11-30T10:00:00.000+10:00`, with `Z` where the offset is zero. An offset's seconds are cut and the time is the one at the cut offset, so the text is the instant |
| `EpochSeconds` | `1764496800`, and the fraction where the instant has one, sign on the whole: `-0.5` is half a second before 1970 |
| `EpochMillis`, `EpochMicros`, `EpochNanos` | A whole count, rounded down |
| `Date` | The date in the zone, `2026-11-30` |
| `Strftime(format)` | A strftime format in jiff's dialect, from `RenderFormat::strftime` |
| `Java(pattern)` | A Java-style date pattern, printed as Java prints it |

`Fraction` picks the digits of a second. `Digits(3)` writes exactly three, cut not rounded, and `Digits(0)` none. `Trimmed(3)` drops trailing zeros but keeps three, so `.000`, `.120` and `.1951498`. `Groups(3)` writes the fewest of 3, 6 or 9 digits that hold it, so `.120` and `.123400`, and `Groups(0)` writes none for a whole second.

A stamp from `parse` writes in its own offset with `stamp.zone_or(&zone)`, and a stamp with no offset in `zone`.

`RenderFormat::strftime(dialect, format)` builds a format from text as `TimeFormat::strptime` does, and writes one instant so a directive jiff can't write fails then, not per record. It is the only way to build a `StrftimeFormat`. jiff has no `%+`.

### Java-style patterns printed

Every optional section prints, since an instant in a zone has every field. Each letter prints at Java's widths:

- `yyyy` pads to four digits, so year 23 is `0023`, `yy` is the last two, and `y` is unpadded.
- `Y` is the week-based year the reader takes: from the Sunday on or before 1 January, so 29 December 2019 is in 2020. `w` is the week of it, `W` the week of the month and `F` the week of the month counted from day 1.
- `S` to `SSSSSSSSS` cut the fraction, `n` is the nanosecond count and `N` the nanoseconds since midnight.
- `X` writes `Z` for zero, and `+10`, `+1000` or `+10:00` at one, two or three letters, with the minutes at one letter where they aren't zero. `x` writes `+00`, `+0000` or `+00:00` for zero. Four and five letters add the seconds where they aren't zero. `Z` to `ZZZ` are `+1000`, `ZZZZ` is `GMT+10:00`, and `ZZZZZ` is `+10:00` or `Z`.
- `z` and `v` write the zone's abbreviation, such as `AEDT`, or a fixed zone's offset. `VV` writes the IANA id, or the offset. Java's long zone names aren't written: `zzzz` writes the abbreviation too.
- `h` is the 12-hour clock with or without `a`, and `k` writes midnight as 24.

### Formats built at run time

`FormatCache` holds formats a caller gets as text per record, such as a format argument. `cache.time_format(dialect, text)` and `cache.render_format(dialect, text)` build a text the first time it is asked for and share it after, as an `Arc`. It keeps up to `limit` texts each, 1,024 by default. Past that a text is built each time and not kept, so a stream of distinct formats can't grow it. A format that doesn't build isn't kept.
