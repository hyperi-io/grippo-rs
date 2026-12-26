# Timestamps

`grippo::time` reads a timestamp into an instant and writes an instant back as text. It reads ISO 8601, syslog, HTTP and RFC 2822 dates, epoch counts, .NET JSON dates, TAI64N, and strptime, Java and chrono patterns. It keeps the offset the text named and places text with none in a zone you choose.

The module, its features and where it lives:

| Module | Features | Source |
| --- | --- | --- |
| `grippo::time` | `time`, and `time-tz` for zone names and the tz database | `crates/grippo/src/sub/field/time/` |

## Timestamps to instants

With the `time` feature, `time::parse(&format, bytes, &defaults)` turns a timestamp into a `Stamp`, whose `timestamp` is the `jiff::Timestamp`.

A `TimeFormat` says how to read the text:

| Format | Reads |
| --- | --- |
| `Iso(profile)` | ISO 8601, under [a profile](time-reference.md#iso-profiles) |
| `HttpDate` | grok's `HTTPDATE` |
| `Syslog` | grok's `SYSLOGTIMESTAMP` |
| `Rfc2822` | The date form mail and HTTP headers write |
| `Epoch(unit)` | A count in a unit from seconds to nanoseconds, or a Windows, .NET or other epoch's, such as `Epoch(EpochUnit::FileTime)` |
| `MsJsonDate` | `/Date(ms)/`, as .NET writes a JSON date |
| `Tai64n` | A TAI64N label |
| `Strptime(format)` | A strptime format in jiff's dialect |
| `Java(pattern)` | A Java date pattern, as java.time reads it |
| `Chrono(format)` | A strptime format, as chrono reads it |

A syslog timestamp has no year, so set `TimeDefaults::year` or `now`, or the read fails with `TimeError::NoYear`. Text a format doesn't read is `TimeError::Shape` or `TimeError::Syntax`, and a date that can't be is `TimeError::Range`. Each format's rules, the zone names, Java and chrono patterns and [counts from other epochs](time-reference.md#counts-from-other-epochs) are in [the timestamp reference](time-reference.md).

`TimeFormat::strptime(dialect, format)` translates a format written in another strptime dialect (`PercentL`, `Ctime` or `PercentN`), such as `%L` or `%3N`. It rejects a directive jiff can't read when the format is built, so a bad config fails at load. In jiff's own dialect that is a zone abbreviation (`%Z`), a locale form (`%c`) and `%?`. `Ctime` reads `%c`, `%x` and `%X`, and `Chrono` reads `%Z` and `%c`. It is the only way to build a `StrptimeFormat`, which holds the text it reads by (`as_str()`).

`time::parse_any(&formats, bytes, &defaults)` tries a list of formats in order, and the first that reads the text wins. Use it for a config that accepts ISO 8601, then epoch milliseconds, then a pattern. A text a format doesn't fit, or whose field is out of range, passes to the next, so `13/02/2026` fails `%m/%d/%Y` and reads as `%d/%m/%Y`. A text that fit and then met a rule stops the list with that error: `TimeError::Zone` for a zone name that is unknown or ambiguous, `TimeError::Dst` for a gap or fold under `DstRule::Reject` (a `Chrono` format ignores the rule and fails with `TimeError::Range`), and `TimeError::NoYear`. With none read, the error is the last format's.

`time::parse_value(&format, &value, &defaults)` takes a `grippo::Value` from a record read. A string is read as `parse` reads its text, and a number as the digits it prints, so `1700000000` under `EpochUnit::Seconds` is an instant and under `IsoProfile::GROK` is rejected. A bool, a null, a list or a map is `TimeError::Shape`.

## Reading under a zone chain

`time::TimeReader::new(formats, options)` holds a list of formats and a `ReadOptions` once, and is `Send + Sync`. A stamp whose text names no zone takes the record's, else the batch's, else the reader's `ReadOptions::zone`, else `ZoneFallback`: `Utc`, or `System` for the host's zone, read once by `new`. Epoch counts (`DotNetTicks` aside), TAI64N labels and FILETIMEs are UTC and skip the chain.

- `read(bytes, &record)` and `read_value(&value, &record)` read one record. `read_number(n, &record)` reads a `number::Number` you hold as `read_value` reads it, with no `Value` to build. `RecordContext::zone` is the text of a zone field, read through `ReadOptions::names` and only where the stamp's text names none. Empty is unset. Text that names no zone is `TimeError::Zone`, and never a step down the chain.
- `batch(&BatchContext)` gives a `BatchReader` for one batch on one worker. `BatchContext` and `RecordContext` carry a `year` and a `date`. A time of day with no date takes the record's date, then the batch's. With neither, a Java pattern reads 1 January and strptime fails.
- `ReadOptions::dst` is the `DstRule` for a local time in a gap or fold. `now` and `year_rule` give a year-less stamp its year in the zone that places it, and a batch's `now` wins.
- A `ReadOptions::names` alias settles an ambiguous name such as `IST` for a record zone and an `Rfc2822` stamp.

## Defaults for what a timestamp leaves out

`TimeDefaults` applies to the syslog, ISO, strptime and Java formats, and its `zone` to `Chrono` and `DotNetTicks`:

- `zone`, for a text with no offset: UTC, a fixed offset, or with `time-tz` a zone such as `Europe/Berlin` that follows its daylight saving rules.
- `year`, for a syslog timestamp or a strptime format with a month and no year.
- `now`, used when `year` is unset, with `year_rule`. `YearRule::Nearest`, the default, takes the year that puts the month and day, or strptime's `%j`, nearest `now`: a December line read in early January lands in the year before, and a November line read on 1 March is last year's. A March line read on 6 December is next year's, so a backfill sets `year` or `YearRule::ThisYear`. `YearRule::ThisYear` takes the year `now` is in.
- `year_rule` reads `now` in the zone that places the stamp, which is the one the text names, else `zone`. `Jan 01 00:30:00 +1100` read at 18:00 UTC on 31 December takes the new year, because it is already 1 January at +11:00. Elasticsearch takes the year in UTC, so it differs for the hours either side of new year where the zone and UTC disagree.

## Instants to text

`time::render(ts, &format, &zone)` writes an instant in a zone, and `render_into` appends to a `String` you keep. `Timestamp` and `TimeZone` are re-exported from `grippo::time`, so a caller needs no `jiff` dependency of its own.

An instant that comes as seconds and nanoseconds goes through `render_parts(secs, nanos, &format, &zone)`, which takes a nanosecond count of a second to under two as a leap second. On the last second of a minute `Rfc3339` writes it as second 60 (`2016-12-31T23:59:60.5Z`), where an instant can't hold it. Any other format, second or count is `TimeError::Range`. Reading is unchanged: a format that takes `:60` reads it as `:59`.

- `Rfc3339(fraction)` - `2026-11-30T10:00:00.000+10:00`, with `Z` for a zero offset. An offset's seconds are cut, and the time is the one at the cut offset
- `EpochSeconds` - `1764496800`, and the fraction where the instant has one, sign on the whole: `-0.5` is half a second before 1970
- `EpochMillis`, `EpochMicros`, `EpochNanos` - A whole count, rounded down
- `Date` - The date in the zone, `2026-11-30`
- `Strftime(format)` - A strftime format in jiff's dialect, from `RenderFormat::strftime`
- `Java(pattern)` - A Java-style date pattern, printed as Java prints it

`Fraction` picks the digits of a second. `Digits(3)` writes exactly three, truncated, and `Digits(0)` none. `Trimmed(3)` drops trailing zeros but keeps three, so `.000`, `.120` and `.1951498`. `Groups(3)` writes the fewest of 3, 6 or 9 digits that hold it, so `.120` and `.123400`, and `Groups(0)` writes none for a whole second.

A stamp from `parse` writes in its own offset with `stamp.zone_or(&zone)`, and a stamp with no offset in `zone`.

`RenderFormat::strftime(dialect, format)` builds a format from text as `TimeFormat::strptime` does. Outside the Java dialects it writes one instant, so a directive jiff can't write fails then. It rejects `StrptimeDialect::Chrono`, which only reads. It is the only way to build a `StrftimeFormat`. jiff has no `%+`.

## Formats built at run time

`FormatCache` holds formats a caller gets as text per record, such as a format argument. `cache.time_format(dialect, text)` and `cache.render_format(dialect, text)` build a text the first time it is asked for and share it after, as an `Arc`. It keeps up to `limit` texts each, 1,024 by default. Past that a text is built each time and not kept, so a stream of distinct formats can't grow it. A format that doesn't build isn't kept. A pattern that comes with each document, such as `yyyy-MM-dd'T'HH:mm[:ss[.SSSSSSSSS]]XXXXX['['VV']']` (java.time's `ISO_ZONED_DATE_TIME`) or the same without the offset (`ISO_LOCAL_DATE_TIME`), is built once and shared.

See [grok](grok.md) for `%{:ts:date(...)}` and `%{:ts:chrono(...)}`, which read timestamps inside a pattern.
