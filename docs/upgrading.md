# Upgrading

<!-- doc-age: history -->

## To 0.5.10

0.5.10 (sandline release) is the release DFE 2.2.6 pins, and the baseline later releases are measured against. It changes no API.

- A JavaScript-dialect pattern with a repeat JavaScript runs differently from the other engines is now rejected by name: an optional group that tries empty first, or a capture that some iteration may not set, such as the sign in `(,(\+|-)?\d+%){2}`. Before, it built and could match other spans or captures than JavaScript. Make the group need a character, or move the capture outside the repeat.
- A CEF or LEEF header that doesn't end in the first 16 KiB of its line is no match. 0.5.9 read one of any length.

## To 0.5.7

- `KvReading::Elasticsearch` (`reading: elasticsearch`) splits a line as the Elasticsearch `kv` processor does, with literal `pair` and `separator` and no quotes. `KvConfigError::ElasticsearchReading` refuses the settings it can't take. `KvReading` is `#[non_exhaustive]`, so a `match` on it already has a `_` arm. `KvConfig::strip_brackets` is the processor's `strip_brackets` and reads under that reading only. `pair_pattern` and `separator_pattern` take the processor's Java regexes there, with lookbehind at the start and lookahead at the end, and `KvConfigError::ElasticsearchPattern` refuses one that can't run exactly. Python takes the same settings in `kv_pairs` and `format.parse`.

## To 0.5.5

- `GrokBuilder::lossy_utf8(true)` reads each invalid UTF-8 sequence of a line as one U+FFFD, as VRL's lossy decode does, so `.` and `GREEDYDATA` match it. The default reads a line with an invalid byte as bytes, as before.

## To 0.5.3

- `GrokBuilder::atomic_number(true)` builds a pattern that ends the number in `.*` on a whole line, or follows it with `%{SPACE}%{WORD}` or another rest that can't start on the digits and point a shorter number leaves. Each failed with `GrokBuildError::Atomic` before.
- `GrokBuilder::ascii_classes(false)` reads `\d`, `\w` and `\s` under `Dialect::Oniguruma` as Oniguruma's default syntax does, in VRL and the `grok` crate. The default stays ASCII, as joni and Onigmo read them.

## To 0.5.2

- `IpSet::with_families(entries, Families::Apart)` builds a set that keeps IPv4 and IPv6 apart: `::/0` holds no IPv4 address, an IPv4 address is held by IPv4 entries only, and an IPv6 address, an IPv4-mapped one included, by IPv6 entries only. `IpSet::new` reads as before, with `Families::Mapped` ([field.md](field.md#sets-of-networks)).

## To 0.5.1

- Python: `Program.eval`, `Program.matches`, `ValueProgram.eval` and `ProgramSet.matching` take a parsed `Mapping` as well as `bytes` and `str`. A record of any other type is still a `TypeError`, its message now naming `Mapping` too. `Refusal` has a `diags` list, which `grippo.expr.check` fills and every other refusal leaves empty ([python-cel.md](python-cel.md#syntax-trees)).

## To 0.5

0.5.0 (gunrain grind) ground the hot paths down on Gungraun's instruction counts. These API changes came with it.

### Errors and results

- `RefusalError`'s `span`, `why` and `class` are methods: `span()` returns a `Range<usize>`, `why()` a `&str` and `class()` an `ErrorClass`.
- `ParseOutcome`'s `layers`, `rest`, `status` and `error` are methods: `layers()` returns a `usize`, `rest()` an `Option<Range<usize>>`, `status()` a `ParseStatus` and `error()` an `Option<&ParseError>`. `instance(&plan)` is `None` for a plan that didn't parse the record, where it gave the name at the same index in another plan.
- `TimeFormat::strptime`, `RenderFormat::strftime` and `FormatCache` return a `FormatError`. It holds the `Directive` and `Pattern` variants that `TimeError` had.
- `TimeError` is `Copy`. `Range` holds a `RangeError` and `Syntax` a `&'static str`, so a refused time read no longer has jiff's message text or `source()`.
- `ZoneError` is `Copy`.
- An error's byte position is `offset`, and its words are `reason`: `at` is `offset` in `json::KeyError::Malformed`, `PathError::Syntax`, `xml::XmlPathError::Syntax`, `strmatch::BuildError::GlobSyntax`, every `ReplaceError` variant, `uri::percent::PercentError::BadEscape` and `framing::PointerError::Tilde`, and `why` is `reason` in the two `Syntax` variants.
- `json::Slot` reads as `xml::Slot` and `record::Miss` do: `MissingKey` and `MissingParent(i)` are `MissingRoot`, for the path's first key, and `MissingField(i)`, for the key or index at step `i` after it. `xml::Slot` is `#[non_exhaustive]`, so a `match` on it needs a `_` arm.
- Every public error type implements `Classify`: `IpNetworkError`, `IpSetError`, `RangeError`, `ZoneError`, `AccessError`, `FieldsJsonError` and `UnknownLogFp` gain it.

### Renames

- `Scrubber::gitleaks()` and `ScrubRules::gitleaks()` are now `bundled()`, which adds grippo's own rules to gitleaks' defaults. Python's default config is the bundled rules too. `GITLEAKS` still holds gitleaks' rules alone, so code building from it doesn't get grippo's. Build from `BUNDLED` or `RuleConfig::bundled()` instead.
- `Parsed::Body { span, hint }` is `Parsed::Body { span, format }`, and `Decoded::with_hint` and `hint()` are `with_format` and `format()`. A process that registers more than 64 distinct formats gets `other` from `ParseOutcome::format()` for each past the 64th.
- A parser builds from its config with `from_config`: `Csv::new(config)`, `CsvReader::new(config)`, `Kv::new(&config)` and `Dissect::new(&config)` are `from_config(&config)`. `Csv` and `CsvReader` take the config by reference, as the others do.
- `expr::Options`' setters are `with_allow_regex`, `with_root_presence`, `with_missing_parent_false`, `with_dotted_root_keys`, `with_fallback` and `with_whole_record`. The fields keep their names.
- `SetMatch::pattern_idx` is `index`, as `SignatureMatch` and `SetError` name theirs.
- `json::LiteralIndex` and `record::LiteralRows` are both `LiteralRowSet`, as the other matcher sets end in `Set`. On `record::LiteralRowSet`, `first` and `matching` are `first_record` and `matching_record`, as `ProgramSet` names them, and `index()` is `json()`.
- `framing::WriteRefused` is `WriteError`, `strmatch::BacktrackLimit` is `BacktrackLimitError`, `expr::Refusal` is `RefusalError` and `parse::both_paths::Disagreement` is `DisagreementError`. Python's `grippo.Refusal` keeps its name.
- Cargo features: `formats` is `formats-native`, `stock` is `formats-common`, `both-paths` is `parse-both-paths`, `compare-number` is `json-compare-number` and `meter` is `grok-meter`. `full` keeps its name and now turns on `format-kv-patterns` too.

### Types and construction

- `NumberText` no longer implements `fmt::Write`. Take a number's text from `write(number)`.
- These types are `#[non_exhaustive]`, so a later field or variant ships in a patch: the structs `Arg`, `Capture`, `ChainError`, `Family`, `field::Field`, `FieldValue`, `LayeredBytes`, `SetError`, `TimeDefaults` and `ua::{Client, Device, DeviceRule, Os, OsRule, Rules, UserAgent, UserAgentRule}`, and the enums `Edge`, `Escaped`, `Levels`, `parse::Scope`, `field::Scan`, `ua::RegexFlag` and `Specificity`. A `match` on one of the enums needs a `_` arm, and destructuring one of the structs needs `..`. Code `grok!` writes reads a `Scan` a later grippo adds as `Defer`, so the regex decides.
- Build `Capture`, `FieldValue`, `LayeredBytes` and the three ua rules with `new`, `TimeDefaults` with `default()` and its `with_zone`, `with_year`, `with_now` and `with_year_rule`, and `Rules` from `default()` with its lists pushed to.
- `Chain`'s field is private. Make one with `Chain::from(hops)` or by parsing text, read it as a slice (`chain.iter()`, `chain[0]`) and take the hops back with `Vec::from(chain)` or `for hop in chain`. A hop can be edited in place, as `for hop in &mut chain` does, and none can be added.
- `scrub::LogFp::ALL` is a `&'static [LogFp]`. `log_fp` and `skip_log_fp` take any iterator of `LogFp` or `&LogFp`, so `log_fp(LogFp::ALL)` still reads.
- `grippo::parse` exports `EditSink`, `FieldEdits` and `Scope`.
- `Parser::parse_counted` is `#[doc(hidden)]`, outside the API a release keeps stable. A custom parser implements `parse` and keeps the default.
- `record::KeyPath`, which `Walk::walk_named` passes with each name, is `#[doc(hidden)]` too. It takes a `KeyVisit`, `&mut dyn FnMut(&str) -> ControlFlow<()>`, and returns a `ControlFlow<()>`, where the 0.5 prereleases' took `&mut dyn FnMut(&str)` and returned nothing. A `walk_named` that builds one writes `|visit: KeyVisit<'_>| keys.try_for_each(|key| visit(key))`, and the visit returns `Break` once it needs no more keys.

### Values and frames

- `Fields::write_json(reading, &mut out)` writes a record as one JSON object that `serde_json` reads, or returns a `FieldsJsonError`. Use it in place of a writer of your own ([record.md](record.md#sources)).
- `Fields::write_json` writes a repeated XML element as a list of objects. Code that handled `FieldsJsonError::Clash` for one can drop that path.
- `TimeReader` and `BatchReader` have `read_number(n, &record)`, which reads a `number::Number` as `read_value` reads it, so code that builds a `Value::Int`, `Value::UInt` or `Value::Float` only to call `read_value` can pass the number. It replaces the `read_int`, `read_uint` and `read_float` each had in the 0.5 prereleases. The `time` feature exports `grippo::number`.
- A repeated JSON key reads as its first copy on every read route. `json::repeated_key(bytes)` gives the first repeated key at any depth as a `RepeatedKey { name, offset }`. A pipeline that filters then stores rejects a record unless it gives `Ok(None)`, because an `Err` stops the walk before a later repeat ([record.md](record.md#raw-json)).
- `FramingPlan::frame_each(input, state, now, each)` gives each record to a closure in place of a `Vec`. `frame` is unchanged. A `FrameState` that `finish` ended no longer keeps its stream buffers, so the next stream's first cut record allocates again.
- `Frame::context` is a `FrameContext` in place of a `Vec`. It derefs to the same slice of `(name, bytes)` pairs, and an empty one costs nothing to make or drop. Build one with `collect()`.
- `StrMatcher::reason()` on the byte and literal [tiers](strmatch.md#tiers) starts with the tier, `byte:` or `literal:`, in place of `shape:`. `shape:contains-byte` is `byte:contains`, `shape:byte-set` is `byte:set`, `shape:contains-literal` is `literal:contains`, `shape:exact-match` is `literal:exact`, and `starts-with`, `ends-with` and `exact` take `byte:` for one byte. Update any code or dashboard that matches on the old strings.
- `StrMatcher::cost()` gives the row of the engine the plan runs: `literal`, a compare at a fixed place, for an anchored literal or start classes, where it gave `memchr` or `memmem`. A class run that ends the haystack has no row and gives `None`.

### Text readers

- A dissect pattern with a `\r` or `\n` that misses on the trimmed input is retried on the input as given, so `...\r\n\r\n` matches an HTTP request that ends in its blank line. A line that matches today reads the same. `DissectConfig::trim_line_end` set false skips the trim, so the last key keeps a line end.
- `strip_html` decodes character references in text with no tag too, as Lucene's `HTMLStripCharFilter` does: `a &lt; b` gives `a < b`, where 0.4 returned it as written.
- `logfmt` undoes the escapes Go's `strconv.Quote` writes, so `msg="a\tb"` gives a tab where 0.4 kept `\t`. `KvConfig::escapes` picks the set, `basic` for 0.4's reading and `go` for logfmt's.
- `KvConfig::escapes` other than `basic` under the pairs reading fails `Kv::from_config` with `KvConfigError::EscapesReading`, because the pairs reading takes the byte after a backslash as written whatever the set.
- `KvConfig::whitespace` `strict` under the pairs reading fails `Kv::from_config` with `KvConfigError::WhitespaceReading`, because the pairs reading splits on the separator with the text around it.
- A `grok!` pattern the regex can't build fails your crate's build, where it failed on the first line.
- Under `literal_leading_dot`, a glob that nests `*{...}` more than 4 deep fails to build, where it built with the leading-dot rule broken.

### Limits, scrub and Python

- The `au-abn`, `au-acn`, `au-medicare` and `au-tfn` checks are back, off by default: `ScrubRules::builder().regions(["au"])`, or `regions=["au"]` in Python ([scrub.md](scrub.md)).
- `max_invocations` over 65,536 fails `ParsePlan::compile` with `PlanError::OverLimit`, as `max_depth` over 64 does.
- `XmlConfig::check` and serde refuse an empty `attr_prefix` (`EnvelopeError::EmptyAttrPrefix`) and an element `carry` entry at or inside an earlier entry's element (`EnvelopeError::CarryOverlap`), which wrote one key twice or dropped the entry.
- Python: the wheel is abi3 for Python 3.11 and later, where it needed 3.14. <!-- doclint-disable-line DOC-AGE-2 -->
- Python: `known_rules()` returns `RuleId(rule, layer)` rows. They compare equal to the `(rule, layer)` tuples it returned and unpack the same.
- Python: `MISSING`, `NULL` and `COMPOSITE` come back from `pickle` and `copy` as themselves, so `is MISSING` holds on a copied result.

## Behaviour in 0.5

0.5 also changes what some inputs read as and what some rules mask. Check each item against your code.

**Parse and formats:**

- Three stock grok patterns are wider, as the upstream grok library's legacy patterns have them. `SYSLOG5424PRI` takes any number where it stopped at 191, `PROG` runs through a colon where it stopped before one, and `MONGO3_SEVERITY` is one word character where it took five letters. Lines they dropped or split wrongly now match. `SYSLOG5424SD` still follows RFC 5424.
- `chain: auto` with the default `fallback: raw` detects the body of the last parser. A CEF or JSON message inside syslog is parsed where it stayed a plain `message` field. It needs `detect_bodies` on and room under `max_depth`, and `auto*` and `detect_bodies: false` read as before.
- `Formats::register` and `register_factory` return `ResolveError::Undetectable` when `auto` detects neither the replacement nor any configured variant. A plan with an explicit `candidates` list gets the same check ([parse.md](parse.md#formats)).
- A JSON reader rejects a raw byte under 0x20 inside a string, and a string with no closing quote. It took the last byte of an unclosed string for the quote.
- A raw snappy block whose header length is over 22 times its size is rejected before a buffer is allocated.
- YAML alias expansion stops where the nodes the aliases expand to pass 100 times the events read. The 64 MiB document cap alone let a 459-byte record grow to 27 MB.
- MessagePack nests 64 containers, the root counted, then returns `ParseError::Limit`. It stopped near 31, because rmpv counts each container twice.

**Format readers:**

- Protobuf nested past the 100 levels prost decodes is `ParseError::Limit`, as past 64 already was, where it was `Malformed`.
- A Prometheus sample timestamp of `NaN` or an infinity is `ParseError::Malformed`.
- A dotenv value with no quotes ends at the first `#` after a space or a tab, so `KEY=foo\t# note` gives `foo`.
- A `.properties` `\u` escape needs four hex digits. `\u00zz` fails the record.
- `apache_pattern` refuses `%%{`, and a `%{...}i` header name holding `+`, `?`, `*`, `&` or `/`, with `AccessError::Directive`. Dissect can't write either.
- `Syslog::cisco(true).fp_estimate()` is `None`, because the false-positive count is for the stock reading.

**Time:**

- A `TimeReader` whose `ZoneNames` has an alias reads an RFC 2822 zone word through the alias first, `EST`, `GMT` and `UT` included.
- Java `yyyy` and `uuuu` need four year digits, so `23-01-01 00:00:00.0023`, `-23` and `-023` are refused under `yyyy-MM-dd HH:mm:ss.SSSS`.
- A Java `H` or `k` hour on the other side of noon from its `a` is `RangeError::Impossible`, as `14:30 AM` is.
- An unknown Java region id is `TimeError::Zone` in a stamp with no year too, and outranks a bad date.
- .NET ticks and TAI64N out of range are `RangeError::Instant`.

**Framing:**

- Octet-counted framing reads the count once and stops at the first digit past the frame cap, so a long digit run costs time in proportion to its length.
- A stream framing's `FrameError::Malformed` offset counts from the stream's start, where 0.4 counted from the start of the input that call was given.
- A JSON pointer framing that misses still reads the rest of the document, so `{"a": 1 garbage}` at `/a/b` is `FrameError::Malformed` where 0.4 framed nothing.

**Scrub, expressions and records:**

- The bundled scrub rules mask more. They catch a private key whose END line a size cap cut off, GitHub App installation tokens, Slack rotated access and refresh tokens, and the password after mysql's `-p` and sqlcmd's `-P`.
- `expr::check` and `compile_with` reject `0X1F` (CEL hex is a lowercase `0x` only) and `1e999` (a double that overflows). The lowering accepted both.
- Both CEL parsers reject text over 100,000 code points.
- `Record::value_exact` keeps the text of a number inside a list or a map. A long integer in a `Float` field is no longer rounded, `5` keeps its text, and a number past `f64` is written as a string of its text where it made a JSON list `Malformed`.
- A JSON path of more than `json::MAX_DEPTH` (64) keys is read to that depth: the miss its first 64 keys give, `WrongParentType` past a list or a scalar there, or `Malformed` past an object nested deeper.
- `LayerPlan::over` reads a JSON record that opens with a byte order mark as `Malformed`, as `open` does.
- `record::Xml::splice_text` refuses two edits of one empty element or one attribute as `Malformed`, where both landed or one was dropped. A keyed rule's quoted step, `Event["a.b"]`, now applies to `record::Xml`.
- `json::KeyIndex::read_tail_first` with no names reads the record forward, so text that isn't an object is an error and `{}` reads whole.

**Patterns:**

- `EMAILLOCALPART`, and so `EMAILADDRESS`, is the grok library's ECS definition: dot-separated runs of RFC 5322 `atext`, with no cap on the number of runs. It takes a local part led by a digit, of one character, or with `'`, `!`, `#`, `%` and the rest, and no longer takes `,`, `:`, `;`, `<`, a second dot in a row or a last dot. `a@b.co` and `o'brien@example.ie` now match whole.
- On the backtracking tier, a backreference to a repeated group whose content also repeats reads the group's last iteration, as the source language does. `^(?:(\d+)+,)\1$` now matches `12,2` and `^(a+)+\1$` matches `aaa`, where 0.4 folded the repeat into one iteration and missed both. Such a pattern can now reach the backtrack limit on a long line it doesn't match.
- grok's Oniguruma dialect reads `\x{41 42}` and `\o{101 102}` as `A` then `B`, with or without `(?x)`. 0.4 failed the build on both, except `\x{41 42}` under `(?x)`, which matched U+4142. A run Oniguruma rejects, such as `\x{41 zz}` or `[A-\x{43-45}]`, fails the build with `GrokError::CodePoints`.
- Under `(?x)` a space or `#` in an Oniguruma class is the character, and an `m` in any flag group, as in `(?im)`, sets whether `.` crosses a newline. 0.4 read both as Rust does.

## To 0.4

0.4 changes what some parse calls match and what scrub masks by default. Check each item against your code.

**Parse:**

- `field("a*b")` is a glob, and `field` takes a list of names. Escape `\*` and `\?` to match those characters literally ([parse.md](parse.md#the-driver)).
- `candidates` limits body detection as well as the top-level format.
- The body a final parser, a fallback or an `auto` hop's fallback hands on gets one implicit detection hop, with a budget of its own the size of the chain's. `detect_bodies: false` turns it off.
- A detection that runs out of budget adds a `DetectionDropped` trace step and counts in `grippo_parse_detection_dropped_total{plan}`.
- A syslog body is detected only with a valid `<PRI>`. A body with no PRI needs an explicit hop.
- Metric names start with `grippo_`, and parse counters carry a `plan` label. Update dashboards and alerts.

**Scrub builds:**

- A build fails when a rule or field path can't run. `Strictness::Lenient` leaves it out and lists it in `skipped()`. A rule gated on a file path is listed there in either mode and fails no build.
- A config with an unknown key fails to read.
- An `AND` allowlist with no regex or stopword fails the build.
- `grippo::scrub::config` and the hidden `grippo::parse::{Counter, counter, quoted_span, without_trailing_cr}` are no longer exported. `RuleConfig` and the other config types stay at `grippo::scrub`.

**Scrub masking:**

- Every value in a `headers` name/value list masks by default. Keep one with `except_fields(["<path>.headers.Host"])`, `<path>` being where the list sits in the record ([scrub.md](scrub.md#structured-records)).
- Exceptions match a key as the record writes it, so `headers.host` doesn't keep `Host`.
- A value under a credential name masks at any depth, and `passcode` is a credential word.
- A name holding `password`, `passwd`, `passphrase`, `pw`, `authorization` or `authorisation` as a whole word masks its value, as in `password_confirmation` and `user_pw_new`. A later word about the credential, as in `PasswordLastSet`, keeps it.
- Scrubbed as plain text, an XML element, SQL `IDENTIFIED BY` or a name/value object isn't read as a field. Text rules still match its contents, and field-name rules don't. Parse it first to apply them.
- A flag and its argument in a JSON string list aren't paired when the list is scrubbed as text. Parse the JSON first.
- A closed `"` or `'` stays around the mask in text: `token = "abc123"` becomes `token = "[MASK]"`, where 0.3 wrote `token = [MASK]` ([scrub.md](scrub.md#where-a-text-value-ends)).
- The `au-abn`, `au-acn`, `au-medicare` and `au-tfn` rules are gone, and naming one fails a strict build. A national id needs your own gitleaks-format rule.

**Python:**

- Options are keyword-only, and `strict` defaults to `True`, as in Rust.
- `scrub_value` takes a `max_nodes` budget.
- A list or dict that `max_strings` or `max_nodes` cuts partway comes back as `["<elided: N more items>"]` or `{"<elided>": "N more entries"}` with N its full length, and so does each list or dict holding it short of the record. 0.3 kept the items read before the cut. `max_strings` is 64 by default. `max_strings=None` lifts that limit and leaves `max_nodes` and `max_depth` in force.
- Reports return rows as named tuples.

See the [changelog](../CHANGELOG.md) for every change in each release.
