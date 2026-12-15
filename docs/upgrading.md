# Upgrading

## To 0.5

- `Refusal`'s `span` and `why` are methods: `span()` returns a `Range<usize>` and `why()` a `&str`.
- `ParseOutcome`'s `layers` and `rest` are methods: `layers()` returns a `usize` and `rest()` an `Option<Range<usize>>`.
- `Scrubber::gitleaks()` and `ScrubRules::gitleaks()` are now `bundled()`, which adds grippo's own rules to gitleaks' defaults. Python's default config is the bundled rules too. `GITLEAKS` still holds gitleaks' rules alone, so code building from it doesn't get grippo's. Build from `BUNDLED` or `RuleConfig::bundled()` instead.
- `Fields::write_json(reading, &mut out)` writes a record as one JSON object that `serde_json` reads, or returns a `FieldsJsonError`. Use it in place of a writer of your own ([record.md](record.md#sources)).
- `Fields::write_json` writes a repeated XML element as a list of objects. Code that handled `FieldsJsonError::Clash` for one can drop that path.
- `record::KeyPath` is `&dyn Fn(KeyVisit<'_>) -> ControlFlow<()>`, where it was `&dyn Fn(&mut dyn FnMut(&str))`. A `KeyVisit` returns `Continue` to go on or `Break` to stop the walk.
- A dissect pattern with a `\r` or `\n` that misses on the trimmed input is retried on the input as given, so `...\r\n\r\n` matches an HTTP request that ends in its blank line. A line that matches today reads the same. `DissectConfig::trim_line_end` set false skips the trim, so the last key keeps a line end.
- `NumberText` no longer implements `fmt::Write`. Take a number's text from `write(number)`.
- `TimeFormat::strptime`, `RenderFormat::strftime` and `FormatCache` return a `FormatError`. It holds the `Directive` and `Pattern` variants that `TimeError` had.
- `TimeError` is `Copy`. `Range` holds a `RangeError` and `Syntax` a `&'static str`, so a refused time read no longer has jiff's message text or `source()`.
- `ZoneError` is `Copy`.
- `FramingPlan::frame_each(input, state, now, each)` gives each record to a closure in place of a `Vec`. `frame` is unchanged. A `FrameState` that `finish` ended no longer keeps its stream buffers, so the next stream's first cut record allocates again.
- `Frame::context` is a `FrameContext` in place of a `Vec`. It derefs to the same slice of `(name, bytes)` pairs, and an empty one costs nothing to make or drop. Build one with `collect()`.
- `strip_html` decodes character references in text with no tag too, as Lucene's `HTMLStripCharFilter` does: `a &lt; b` gives `a < b`, where 0.4 returned it as written.
- `logfmt` undoes the escapes Go's `strconv.Quote` writes, so `msg="a\tb"` gives a tab where 0.4 kept `\t`. `KvConfig::escapes` picks the set, `basic` for 0.4's reading and `go` for logfmt's.
- These types are `#[non_exhaustive]`, so a later field or variant ships in a patch: the structs `Arg`, `Capture`, `ChainError`, `Family`, `field::Field`, `FieldValue`, `LayeredBytes`, `SetError`, `TimeDefaults` and `ua::{Client, Device, DeviceRule, Os, OsRule, Rules, UserAgent, UserAgentRule}`, and the enums `Edge`, `Escaped`, `Levels`, `ua::RegexFlag` and `Specificity`. A `match` on one of the enums needs a `_` arm, and destructuring one of the structs needs `..`.
- Build `Capture`, `FieldValue`, `LayeredBytes` and the three ua rules with `new`, `TimeDefaults` with `default()` and its `with_zone`, `with_year`, `with_now` and `with_year_rule`, and `Rules` from `default()` with its lists pushed to.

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
