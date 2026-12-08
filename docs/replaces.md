# What grippo replaces

Each row is a pattern, written the way its dialect writes it, and the native grippo code that gives the same answer. A row is here once a test holds the native code to the pattern's regex.

The table is rendered from `field::FIELDS`, and a test fails when the two disagree. `field("IPV4")` and its siblings scan at a position and give what the regex would. They defer to the regex in one case, a non-ASCII byte inside a `UNIXPATH` segment. See [field.md](field.md).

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

A whole pattern built from these rows runs natively as well: [grok.md](grok.md) lowers a grok pattern onto them, and [strmatch.md](strmatch.md) does the same for a regex or glob that is bytes and literals underneath. That is the shortcut for porting patterns you have. A parser written on the primitives directly is the faster road, and [parse.md](parse.md) starts there.

A timestamp a grok field matched converts to an instant with `time::parse`, as do epoch numbers, RFC 2822 and strptime formats.
