# Timestamp format reference

What each format reads, how zones and offsets are read, and how a count becomes an instant. To read and write a timestamp, start with [timestamps](time.md).

## The formats

A `TimeFormat` reads ISO 8601 text through four forms:

- `Iso(IsoProfile::GROK)` reads what grok's `TIMESTAMP_ISO8601` matches, comma fractions and `+1100` offsets included, with `+1100` or `+11:00` allowed after a space. It also reads RFC 3339's lowercase `t` and `z` and an offset of hours alone, `+10`. An offset past 23:59 is an error. A leap second, `:60`, reads as `:59`, as it does in `HttpDate`, `Syslog`, `Strptime` and `Java`. The `Chrono` dialect keeps chrono's own reading, and `JAVA_STRICT` and `STRICT` reject it.
- `Iso(IsoProfile::JAVA_STRICT)` reads `GROK` with `T` and `Z` upper case, two-digit seconds, no space for the `T` and no spaced offset, as Java's `ISO8601` date format does. A date alone, `2025-03-01`, is midnight in `TimeDefaults::zone`.
- `Iso(IsoProfile::STRICT)` reads `T`, `t` or a space, requires `:SS`, takes a `.` fraction only, and takes no offset, `Z`, `z`, `+HH`, `+HHMM` or `+HH:MM`.
- `Iso(profile)` reads any other mix of those rules. See [ISO profiles](#iso-profiles).

The other formats read these:

- `HttpDate` reads what grok's `HTTPDATE` matches, with a four-digit offset such as `+1100`.
- `Syslog` reads what grok's `SYSLOGTIMESTAMP` matches. It has no year ([defaults](time.md#defaults-for-what-a-timestamp-leaves-out)).

Counts and labels:

- `Epoch(unit)` reads seconds, milliseconds, microseconds or nanoseconds, with an optional fraction, a leading `+` and an exponent (`1.7e9`). `Auto` picks the unit by size. `FileTime` and `DotNetTicks` read Windows tick counts, 100 ns from 1601 and from year 1. Other units count from other epochs. See [Counts from other epochs](#counts-from-other-epochs).
- `MsJsonDate` reads `/Date(ms)/` or `/Date(ms+hhmm)/`, as .NET and Windows PowerShell 5.1 write a JSON date, each `/` with or without its `\`.
- `Tai64n` reads a TAI64N label, 24 hex digits after the `@` that daemontools and runit write, which may be left off.

Text formats:

- `Rfc2822` reads the date form mail and HTTP headers write. A zone name reads through `ZoneNames::abbreviation`. See [Zone names](#zone-names).
- `Strptime(format)` reads jiff's dialect (`StrptimeDialect::Jiff`), and `Java(pattern)` is under [Java-style date patterns](#java-style-date-patterns).
- `Chrono(format)` reads a strptime format the way chrono does, `%f` and `%s` and all. See [chrono's format strings](#chronos-format-strings).

## ISO profiles

`IsoProfile` has switches over one ISO 8601 reader: `loose_separator` (`t` or a space for `T`), `seconds_optional` (seconds left out, or the colon before them missing), `leap_second` (`:60` as `:59`, or rejected), `any_fraction_mark` (`,` and `:` as well as `.`), `lower_z`, `spaced_offset` and `one_digit_second` (one digit of seconds with or without the colon, `10:00:5` or `10:005`, the latter only with `seconds_optional`, as grok's `TIMESTAMP_ISO8601` matches and only `GROK` takes) and `time_optional` (a date alone as midnight, which only `JAVA_STRICT` takes). Every profile reads `YYYY-MM-DDTHH:MM`, then `:SS` unless it sets `seconds_optional`, a `.` fraction cut to 9 digits, and `Z`, `+HH`, `+HHMM` or `+HH:MM` up to 23:59. A text with no offset takes the defaults' zone.

Take `GROK`, `JAVA_STRICT` or `STRICT`, or start from one and set the fields. `STRICT` is tested against a regex of its rules.

Text a format doesn't read is `TimeError::Shape`, or `TimeError::Syntax` where jiff reads it, as for `Rfc2822` and `Strptime`. A date or time that can't be, such as 30 February, is `TimeError::Range`. The ISO reader holds the date to its range before it reads what follows the minutes, so text with a date that can't be and an ending it can't read is `Range`.

## Zone names

`time::ZoneNames` is one table of names with two lookups, chosen by where the text sits.

- `zone(text)` reads a setting or a record field as `ZoneId.of` does: an alias, `Z`, `UTC`, `GMT`, `UT` or an offset (`+h`, `+hh`, `+hhmm`, `+hh:mm`, `+hhmmss`, `+hh:mm:ss`, up to 18:00, after an optional `UTC`, `GMT` or `UT`), a tz database id or link such as `CET`, `EST` or `US/Eastern`, then a POSIX TZ string. `CET` is the zone with its daylight saving. `EDT`, `PST` and `AEST` fail.
- `abbreviation(text)` reads zone text inside a stamp: an alias, then the abbreviation table as a fixed offset, then the same `Z`, offset and id forms. `CET` is +01:00 and `EDT` is -04:00. `EST`, `EDT`, `CST`, `CDT`, `MST`, `MDT`, `PST` and `PDT` keep the US offsets RFC 5322 gives them. `IST` and `AST` are `ZoneError::Ambiguous`, naming India, Israel and Ireland, and Atlantic and Arabia.
- `alias(name, zone)` wins over every built-in name in both lookups, whatever its ASCII case. `PST` as `America/Los_Angeles` is one.
- `with_windows_names()` makes `zone(text)` also read a Windows zone name such as `AUS Eastern Standard Time`, in any ASCII case, as the tz database zone Unicode CLDR's windowsZones table gives it for territory 001, ahead of a POSIX string. An alias, an id and an offset win over it. `abbreviation(text)` never reads one.
- Ids come from the tz database jiff bundles with `time-tz`, so every host reads them the same, and match exactly, as Java reads them, so `cet` is unknown. Text over 64 bytes is `ZoneError::Unknown`.

`Rfc2822` reads a name of three or more letters through `abbreviation`, and a `TimeReader` with an alias reads any name through it first, `EST`, `GMT` and `UT` included. `CET` and `AEDT` give their offsets, `IST` is `TimeError::Zone`, and a name the table lacks stays UTC. RFC 5322 section 4.3 reads an alphabetic zone as `-0000` unless something outside the text says what it means, and the table is that.

## The offset the text named

A `Stamp` holds the instant and the offset the text gave. That tells zoned text from zone-less, and lets a writer keep the text's own offset.

- A numeric offset or `Z` is that offset, and a zone name, such as `AEDT` or `America/Chicago`, is its offset at that instant.
- An epoch count (`DotNetTicks` aside), a FILETIME, a TAI64N label and a JSON date with no offset are UTC. A JSON date's `+hhmm` is its offset.
- Text that names none, which `TimeDefaults::zone` placed, has `None`.

Three more fields say how the zone placed it:

- `effective` is the offset in force at the instant whichever zone placed it, so `render` in `TimeZone::fixed(stamp.effective)` writes the local time the stamp was read as.
- `from` is `ZoneFrom::Text` where the text named an offset or a zone, `ZoneFrom::Format` where the format fixes UTC (an epoch count bar `DotNetTicks`, a TAI64N label, a FILETIME), and `ZoneFrom::Reader` where `TimeDefaults::zone` placed it. Under a `TimeReader` a zone it chose reads `Record`, `Batch`, `Reader` or `Fallback`.
- `resolution` is `Resolution::Unique` except for a local time in a daylight saving change. A time the clock showed twice is `Fold`, and one it skipped `Gap`. By default a fold reads as the earlier instant and a gap as java.time reads it, with the clock run on: `2026-10-04 02:30` in Sydney is 03:30 AEDT.

`stamp.zone_or(&zone)` is the text's own offset as a fixed zone, or `zone` for a stamp with none, so `render` in it writes `2026-11-30T10:00:00+10:00` back with its `+10:00`. See [Instants to text](time.md#instants-to-text).

## Epoch units by size

`EpochUnit::Auto` reads the size of the number's whole part, sign aside:

| Whole part | Unit |
| --- | --- |
| up to 10^12 | seconds |
| up to 10^15 | milliseconds |
| up to 10^18 | microseconds, bar a positive 18-digit count |
| above | nanoseconds |

`1764460800000` is milliseconds and `1764460800` seconds. Seconds cover 1970 to year 9999, and each finer unit starts at 2001-09-09, where its count passes the bound below it. A finer count from before then reads one unit too coarse. From before 1978 it lands in the wrong year, and from 1978 on it's an error, except the 18-digit count below. Name the unit where the data goes back that far. <!-- doclint-disable-line DOC-AGE-4 -->

A positive 18-digit count is `TimeError::UnitNeeded`. As microseconds it lands in year 5138 or later, and it is the size of a Windows tick count, which `Auto` never picks. `FileTime` counts 100 ns ticks from 1601 in UTC. `DotNetTicks` counts from year 1 on the writer's clock, which `TimeDefaults::zone` places. 0 and 9223372036854775807 are `TimeError::Never` in both.

## Counts from other epochs

A count is read as decimal digits and never passes through a float, so `43044.480556` is exactly that many days. A leading `+` and an exponent read the same as the digits they stand for: `1.7e9` is `1700000000`. A fraction past nanoseconds is dropped.

<!-- doclint-disable-start DOC-AGE-4 -->

| Unit | Counts | From | Rules |
| --- | --- | --- | --- |
| `WebKit` | microseconds | 1601-01-01 | whole units, sign allowed (Chrome times) |
| `Cocoa` | seconds | 2001-01-01 | sign and fraction (`NSDate`) |
| `HfsPlus` | seconds | 1904-01-01 | whole units, a sign allowed |
| `Excel1904` | days | 1904-01-01 | fraction of a day, no negative serial |
| `JulianDay` | days | -4713-11-24T12:00 | sign and fraction |
| `ModifiedJulianDay` | days | 1858-11-17 | sign and fraction |
| `OleDate` | days | 1899-12-30 | the fraction is the time of day, whatever the sign |

<!-- doclint-disable-end DOC-AGE-4 -->

An `OleDate` of `-1.25` is 1899-12-29T06:00. Excel's 1900 date system is an `OleDate` from serial 61 (1900-03-01). Below that Excel counts a 1900-02-29 that never was, so serial 59 is 1900-02-28 in Excel and 1900-02-27 as an `OleDate`. A count past what `Timestamp` holds, such as a Julian day of 5373484.5 or more, is an error. <!-- doclint-disable-line DOC-AGE-4 -->

## TAI64N

A label is 16 hex digits of seconds and 8 of nanoseconds, with or without the `@`. The seconds count from 2^62 plus 10, the 10 seconds TAI was ahead of UTC in 1970. daemontools and runit write the label from the system clock, so the leap seconds since 1972 aren't in it, and none are taken out. If a writer adds them, the label reads late by the leap seconds since 1972. Nanoseconds past 999,999,999 are an error.

## Java-style date patterns

grippo doesn't use java.time. `TimeFormat::strptime(StrptimeDialect::Java, pattern)` builds a `TimeFormat::Java` that reads a pattern the way java.time's `DateTimeFormatter` does, Each letter becomes a step, built once, and jiff resolves the result into an instant.

- `yyyy`, `uuuu`, `yy` - The year. Four letters need four digits of the year's own, so `23` fails and falls through to a `yy` format in `parse_any`, and `-023` fails both. `yy` reads 2000 to 2099
- `M`, `MM`, `MMM`, `MMMM`, and `L` the same - The month as digits, `Nov` or `November`
- `d`, `dd`, `D` - The day of the month, or of the year
- `E` to `EEE`, `EEEE` - `Mon` or `Monday`, read and ignored: the date comes from the numbers

The time:

- `H`, `h` with `a` - The 24-hour or 12-hour clock hour. An `a` beside `H` or `k` must agree: `14:30 AM` and `02:30 PM` fail under `HH:mm a`, as in java.time
- `k` - The clock hour, 1 to 24, where 24 is hour 0
- `m`, `s` - The minute and second
- `S` to `SSSSSSSSS` - Fraction digits. Any count from 1 to 9 reads, so `.SSS` takes `.25`
- `S` to `SSSSSSSSS` under `StrptimeDialect::JavaStrict` - Exactly as many digits as letters, as java.time does, so `.SSS` takes `.250` and rejects `.25` and `.2500`
- `n` - Nanoseconds as a count: `.9196243` is 9,196,243 ns
- `N` - Nanoseconds since midnight, which every other clock letter has to agree with, in either order

Zones, era and week year:

- `X`, `x`, `Z` - A numeric offset up to 18 hours, its minutes and seconds up to 59: `+11`, `+1100` or `+11:00`. `X` and `ZZZZZ` take `Z` for zero
- `z`, `v`, `VV`, `ZZZZ` - A zone name: `UTC`, `GMT+01:00`, an abbreviation with one offset such as `AEST` or `PST`, an IANA tz database id, or an offset. An offset `X`, `x` or a shorter `Z` reads beside a name gives the instant, whichever is first
- `G` - The era, `AD` or `BC`, where `BC` counts the year back from year 0
- `Y` - A week-based year. Its month and day digits are read and dropped, and the date is the Sunday on or before 1 January

`'T'` is literal text and `''` a quote. `[...]` is an optional section, nested or not, read where it stands and skipped when the rest then doesn't read, so the fullest reading wins. Past 1,024 readings the pattern is an error. Joda's `YYYY` was the year, so write `yyyy`.

Java resolves some patterns to less than they spell, and so does this:

- `h` with no `a`, `H` or `k`, or an hour with a fraction or seconds but no minute and second, reads the date at midnight, unless `N` gave the time.
- A pattern with a month and no year takes `TimeDefaults::year`, else the year `year_rule` gives. Java takes the year it is read in, which is `YearRule::ThisYear`. One with no date at all takes the record's or batch's date under a `TimeReader`, else 1 January of `year`, else of the year `now` is in. A year with no month or day is 1 January of it, and a `D` day with no year takes `year`, else the year `now` is in.

An abbreviation with one offset, such as `CET` or `PST`, is that offset. Java's other short ids name zones, such as `CST` for `America/Chicago` and `IST` for `Asia/Kolkata`, and they and IANA ids need `time-tz`. Other abbreviations are misses. A region id the database doesn't spell exactly, such as `Mars/Olympus_Mons` or `australia/sydney`, is `TimeError::Zone`, with a year in the text or without one. A letter grippo doesn't read, such as `Q` or `K`, a letter beside `Y` other than `M L d D w W F H k m s S`, an unclosed quote or a `]` with no `[` is a `FormatError::Pattern` when the format is built.

## chrono's format strings

grippo doesn't use chrono. `StrptimeDialect::Chrono` reads a format string the way chrono does, as `NaiveDateTime::parse_from_str` and VRL's `parse_timestamp` take it. grippo reads it with its own code into a jiff instant. The jiff dialect reads some of the same letters differently. Use `TimeFormat::strptime(StrptimeDialect::Chrono, format)` to build one.

Where chrono's letters differ from jiff's:

- `%f` counts nanoseconds, so `%S.%f` reads `01.5` as 5 ns. `%.f` reads it as half a second.
- `%3f`, `%6f`, `%9f`, `%.3f`, `%.6f` and `%.9f` read exactly that many digits, the `%.` forms only where a dot is there.
- `%s` takes no sign. `%Y` and `%G` take one, with no space after it.
- `%z`, `%:z`, `%::z` and `%:::z` read alike: a sign, hours, any colons or spaces, then minutes, and never seconds. `%#z` also takes `Z` and hours alone.
- A number skips white space before it, a space in the format reads any white space or none, and `%Z` skips a name and sets nothing.
- `%+` reads RFC 3339 as loosely as chrono does.

Once the fields are read, text with an offset becomes an instant as chrono's `Parsed::to_datetime` makes one. Text with none is placed in `TimeDefaults::zone` as `Parsed::to_datetime_with_timezone` places it. A local time that falls twice in a daylight saving fold is an error, and so is one in a gap. A format with no year directive is an error, unless `%s` supplies the instant.

Dates are chrono's proleptic Gregorian ones, but an instant has to be one jiff holds. A year past 9999 reads in chrono and is out of range here. A miss is `TimeError::Shape` where chrono says the text doesn't fit and `TimeError::Range` where the fields don't make a date. To match the dialect inside a pattern, use `%{:ts:chrono(FORMAT)}`, as [grok](grok.md) describes.

## Java-style patterns printed

Every optional section prints, since an instant in a zone has every field. Each letter prints at Java's widths:

- `yyyy` pads to four digits, so year 23 is `0023`, `yy` is the last two, and `y` is unpadded.
- `Y` is the week-based year the reader takes: from the Sunday on or before 1 January, so 29 December 2019 is in 2020. Beside `Y`, `w` is the week of it, `W` the week of the month and `F` the week of the month counted from day 1. <!-- doclint-disable-line DOC-AGE-4 -->
- `S` to `SSSSSSSSS` cut the fraction, `n` is the nanosecond count and `N` the nanoseconds since midnight.
- `X` writes `Z` for zero, and `+10`, `+1000` or `+10:00` at one, two or three letters, with the minutes at one letter where they aren't zero. `x` writes `+00`, `+0000` or `+00:00` for zero. Four and five letters add the seconds where they aren't zero. `Z` to `ZZZ` are `+1000`, `ZZZZ` is `GMT+10:00`, and `ZZZZZ` is `+10:00` or `Z`.
- `z` and `v` write the zone's abbreviation, such as `AEDT`, or a fixed zone's offset. `VV` writes the IANA id, or the offset. Java's long zone names aren't written: `zzzz` writes the abbreviation too.
- `h` is the 12-hour clock with or without `a`, and `k` writes midnight as 24.
