# What grippo replaces

Each grok pattern below has native grippo code that gives the same answer as its regex, and a test holds each row to that regex.

`field("IPV4")` and its siblings are `grippo::field::field`, which needs the `field` feature and gives the scanner for a pattern's name. Each scans at a position and gives what the regex would. The Field [tier](strmatch.md#tiers) is an anchored parser that never backtracks. One case defers to the regex: a non-ASCII byte inside a `UNIXPATH` segment. More in [how the field scanners work](field.md).

<details>
<summary>Grok patterns and what replaces each</summary>

<!-- replaces:begin -->
| Pattern | Dialect | Replaced by | Tier |
| --- | --- | --- | --- |
| `GREEDYDATA` | grok | `field("GREEDYDATA")` | Field |
| `NOTSPACE` | grok | `field("NOTSPACE")` | Field |
| `SPACE` | grok | `field("SPACE")` | Field |
| `WORD` | grok | `field("WORD")` | Field |
| `INT` | grok | `field("INT")` | Field |
| `NUMBER` | grok | `field("NUMBER")` | Field |
| `POSINT` | grok | `field("POSINT")` | Field |
| `NONNEGINT` | grok | `field("NONNEGINT")` | Field |
| `PORT` | grok | `field("PORT")` | Field |
| `USERNAME` | grok | `field("USERNAME")` | Field |
| `IPV4` | grok | `field("IPV4")` | Field |
| `IPV6` | grok | `field("IPV6")` | Field |
| `IP` | grok | `field("IP")` | Field |
| `HOSTNAME` | grok | `field("HOSTNAME")` | Field |
| `IPORHOST` | grok | `field("IPORHOST")` | Field |
| `URIPROTO` | grok | `field("URIPROTO")` | Field |
| `MAC` | grok | `field("MAC")` | Field |
| `UUID` | grok | `field("UUID")` | Field |
| `QUOTEDSTRING` | grok | `field("QUOTEDSTRING")` | Field |
| `LOGLEVEL` | grok | `field("LOGLEVEL")` | Field |
| `MONTH` | grok | `field("MONTH")` | Field |
| `MONTHDAY` | grok | `field("MONTHDAY")` | Field |
| `YEAR` | grok | `field("YEAR")` | Field |
| `HOUR` | grok | `field("HOUR")` | Field |
| `MINUTE` | grok | `field("MINUTE")` | Field |
| `SECOND` | grok | `field("SECOND")` | Field |
| `TIME` | grok | `field("TIME")` | Field |
| `ISO8601_TIMEZONE` | grok | `field("ISO8601_TIMEZONE")` | Field |
| `TIMESTAMP_ISO8601` | grok | `field("TIMESTAMP_ISO8601")` | Field |
| `SYSLOGTIMESTAMP` | grok | `field("SYSLOGTIMESTAMP")` | Field |
| `HTTPDATE` | grok | `field("HTTPDATE")` | Field |
| `BASE10NUM` | grok | `field("BASE10NUM")` | Field |
| `BASE16NUM` | grok | `field("BASE16NUM")` | Field |
| `URIPATH` | grok | `field("URIPATH")` | Field |
| `URIPARAM` | grok | `field("URIPARAM")` | Field |
| `UNIXPATH` | grok | `field("UNIXPATH")` | Field |
| `WINPATH` | grok | `field("WINPATH")` | Field |
| `JAVACLASS` | grok | `field("JAVACLASS")` | Field |
| `EMAILLOCALPART` | grok | `field("EMAILLOCALPART")` | Field |
| `EMAILADDRESS` | grok | `field("EMAILADDRESS")` | Field |
<!-- replaces:end -->

</details>

A whole pattern built from these rows can run natively too. [Grok lowering](grok.md#what-lowers-to-native-steps) puts a grok pattern onto them where it can, and the regex takes over when a pattern doesn't lower or a line spends its work budget. [`strmatch`](strmatch.md) does the same for a regex or glob that is bytes and literals underneath. A parser written on the primitives directly needs no pattern at all, and [the parse guide](parse.md) starts there.

A timestamp a grok field matched converts to an instant with [`time::parse`](time.md), which needs the `time` feature and also reads epoch numbers, RFC 2822 and strptime formats. It returns an error where the text isn't a real instant, such as a date out of range.

See [what each field scanner reads](field.md).
