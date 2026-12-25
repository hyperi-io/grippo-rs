// Project:   grippo
// File:      crates/grippo/src/corpus_tests.rs
// Purpose:   Every parser and reader over the test corpus
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each test runs one area over every corpus record tagged for it and checks
//! only what holds for any real input: no panic, a typed answer, a round trip
//! where the format writes back, agreement with an oracle where one exists, a
//! hit count no lower than its floor, and a cost that grows in proportion to
//! the input (`Tally::scales`).
//!
//! The corpus is real-world data but `logtriage`, whose samples are made up. It
//! alone holds the AWS load balancer, S3, VPC flow and W3C logs.

#![allow(
    unused_imports,
    dead_code,
    reason = "each test sits behind its own feature"
)]

use crate::shared_tests::corpus::{Join, Record, Tally, for_each_record, for_each_record_of};

/// `bytes` with a 0xff in the middle, and cut at the middle: a stray
/// Windows-1252 byte and a record a read boundary split.
fn mutations(bytes: &[u8]) -> [Vec<u8>; 2] {
    let mid = bytes.len() / 2;
    let mut bad = bytes.to_vec();
    bad.insert(mid, 0xff);
    [bad, bytes[..mid].to_vec()]
}

/// `copies` copies of `seed` as the elements of an array under `"a"`, after `head`'s members.
fn json_grown(head: &str, seed: &[u8], copies: usize) -> Vec<u8> {
    let mut out = format!("{{{head}\"a\":").into_bytes();
    out.extend(Join::ARRAY.repeat(seed, copies));
    out.push(b'}');
    out
}

#[cfg(feature = "parse")]
mod parsers {
    use std::ops::Range;

    use super::{Join, Record, Tally, for_each_record_of, json_grown, mutations};
    use crate::parse::{FieldBuffers, Fields, Parsed, Parser};
    use crate::shared_tests::corpus::SCALE_SEED_CAP;
    use crate::shared_tests::corpus::Unit;

    /// What one parse wrote: whether it took the input, its body, and each
    /// field with the range of the input a borrowed value came from.
    struct Seen {
        parsed: bool,
        body: Option<Range<usize>>,
        fields: Vec<(String, Vec<u8>, Option<Range<usize>>)>,
    }

    fn read(parser: &dyn Parser, input: &[u8]) -> Seen {
        let mut out = FieldBuffers::new().open(input);
        let result = parser.parse(input, &mut out);
        let (parsed, body) = match &result {
            Ok(Parsed::Done | Parsed::Decoded(_)) => (true, None),
            Ok(Parsed::Body { span, .. }) => (true, Some(span.clone())),
            _ => (false, None),
        };
        let fields = if parsed {
            out.iter()
                .enumerate()
                .map(|(i, (n, v))| (n.to_owned(), v.bytes.to_vec(), out.span_at(i)))
                .collect()
        } else {
            Vec::new()
        };
        Seen {
            parsed,
            body,
            fields,
        }
    }

    /// Each of the first fields written back with its own value, through the
    /// parser's escape, reads back as the same fields.
    fn round_trip(parser: &dyn Parser, input: &[u8], seen: &Seen) -> Result<(), String> {
        let want: Vec<(&String, &Vec<u8>)> = seen.fields.iter().map(|(n, v, _)| (n, v)).collect();
        for (i, (name, value, at)) in seen.fields.iter().enumerate().take(8) {
            let Some(at) = at else { continue };
            let mut text = Vec::new();
            let Some(replaced) = parser.escape_value(input, i, at.clone(), value, &mut text) else {
                continue;
            };
            let mut rewritten = input[..replaced.start].to_vec();
            rewritten.extend_from_slice(&text);
            rewritten.extend_from_slice(&input[replaced.end..]);
            let again = read(parser, &rewritten);
            let got: Vec<(&String, &Vec<u8>)> =
                again.fields.iter().map(|(n, v, _)| (n, v)).collect();
            if got != want {
                let at = got
                    .iter()
                    .zip(&want)
                    .position(|(a, b)| a != b)
                    .unwrap_or_else(|| got.len().min(want.len()));
                let show = |v: &[(&String, &Vec<u8>)]| {
                    v.get(at)
                        .map(|(n, b)| format!("{n}={:?}", String::from_utf8_lossy(b)))
                };
                return Err(format!(
                    "{name} written back as {:?} reads differently: {} fields for {}, first apart {:?} against {:?}",
                    String::from_utf8_lossy(&text),
                    got.len(),
                    want.len(),
                    show(&got),
                    show(&want)
                ));
            }
        }
        Ok(())
    }

    /// One parser over every record of `tags`, its cost grown from copies joined by a space, or
    /// by a newline where the records are files.
    pub(super) fn check(check: &str, parser: &dyn Parser, tags: &[&str]) {
        check_grown(check, parser, tags, None);
    }

    /// [`check`], its cost grown from inputs `grow` builds from copies of a record, where joined
    /// copies wouldn't parse as one input.
    pub(super) fn check_grown(
        check: &str,
        parser: &dyn Parser,
        tags: &[&str],
        grow: Option<&dyn Fn(&[u8], usize) -> Vec<u8>>,
    ) {
        let mut tally = Tally::default();
        let mut join = Join::SPACE;
        let mut seed = Vec::new();
        let n = for_each_record_of(tags, |r| {
            if r.unit == Unit::File {
                join = Join::LINES;
            }
            let fits = r.bytes.len() > seed.len() && r.bytes.len() <= SCALE_SEED_CAP;
            if one(check, parser, r, &mut tally) && fits {
                seed = r.bytes.to_vec();
            }
        });
        assert!(n > 0, "{check}: no records tagged {tags:?}");
        // The corpus holds no record these readers take, so their floors are
        // zero and a record written to the format stands in.
        let made: &[u8] = match check {
            "leef" => b"LEEF:1.0|Acme|Box|1.0|100|src=192.0.2.1",
            "gelf" => br#"{"version":"1.1","host":"h","short_message":"x"}"#,
            "dotenv" => b"KEY=value",
            "http-headers" => b"Host: example.com\r\n\r\n",
            _ => b"",
        };
        if !made.is_empty() {
            assert!(read(parser, made).parsed, "{check}: refused its own format");
            if seed.is_empty() {
                seed = made.to_vec();
            }
        }
        // With no record parsed there is no valid input to grow, and the hit floors catch that.
        if seed.is_empty() {
            eprintln!(
                "{check}: no record of {SCALE_SEED_CAP} bytes or fewer parsed, so no cost check"
            );
            tally.finish(check);
            return;
        }
        let build = |seed: &[u8], copies| {
            grow.map_or_else(|| join.repeat(seed, copies), |g| g(seed, copies))
        };
        tally.scales_built(check, &seed, build, |input| {
            assert!(
                read(parser, input).parsed,
                "{check}: {} bytes grown from a record don't parse",
                input.len()
            );
        });
        tally.finish(check);
    }

    /// Whether `parser` parsed the record.
    fn one(check: &str, parser: &dyn Parser, r: &Record<'_>, tally: &mut Tally) -> bool {
        let Some(seen) = tally.caught(check, r, || read(parser, r.bytes)) else {
            return false;
        };
        tally.count(check, r, seen.parsed);
        if seen.parsed && !parser.signature().may_match(r.bytes) {
            tally.problem(check, r, "parsed, but its signature rules it out");
        }
        if let Some(span) = &seen.body
            && (span.start > span.end || span.end > r.bytes.len())
        {
            tally.problem(check, r, &format!("body {span:?} is outside the input"));
        }
        if seen.parsed
            && r.unit == Unit::Line
            && let Some(Err(e)) = tally.caught(check, r, || round_trip(parser, r.bytes, &seen))
        {
            tally.problem(check, r, &e);
        }
        for m in mutations(r.bytes) {
            let mutated = Record { bytes: &m, ..*r };
            tally.caught(check, &mutated, || read(parser, &m));
        }
        seen.parsed
    }

    #[cfg(feature = "format-syslog")]
    #[test]
    fn syslog_reads_real_lines() {
        use crate::format::syslog::Syslog;
        check("syslog", &Syslog::new(), &["syslog", "mixed", "leef"]);
        check(
            "syslog-no-pri",
            &Syslog::pri_optional(),
            &["syslog", "mixed"],
        );
    }

    #[cfg(feature = "format-cef")]
    #[test]
    fn cef_reads_real_lines() {
        check("cef", &crate::format::cef::Cef::new(), &["cef", "mixed"]);
    }

    #[cfg(feature = "format-leef")]
    #[test]
    fn leef_reads_real_lines() {
        // Joined copies would be one long value.
        let grow =
            |seed: &[u8], copies: usize| [seed, &b"\tk=v".repeat(seed.len() * copies / 4)].concat();
        check_grown(
            "leef",
            &crate::format::leef::Leef::new(),
            &["leef", "mixed"],
            Some(&grow),
        );
    }

    #[cfg(feature = "format-kv")]
    #[test]
    fn kv_reads_real_lines() {
        use crate::format::kv::Kv;
        check("kv", &Kv::default(), &["kv", "logfmt", "syslog", "mixed"]);
        check("logfmt", &Kv::logfmt(), &["kv", "logfmt", "mixed"]);
    }

    /// A quoted value followed by a comma, not a separator, keeps its quotes
    /// when it is written back, so the line reads back as the same 32 fields.
    #[cfg(feature = "format-kv")]
    #[test]
    fn kv_writes_back_a_quoted_value_before_a_comma() {
        use crate::format::kv::Kv;
        let bytes = crate::shared_tests::corpus::file_bytes(
            "logtriage",
            "samples/f5-asm/benign/f5_asm_normal.log",
        );
        let line = crate::shared_tests::corpus::lines(&bytes)
            .next()
            .unwrap()
            .1
            .to_vec();
        let parser = Kv::default();
        let seen = read(&parser, &line);
        assert!(seen.parsed);
        assert_eq!(seen.fields.len(), 32);
        round_trip(&parser, &line, &seen).unwrap();
    }

    #[cfg(feature = "format-csv")]
    #[test]
    fn csv_reads_real_lines() {
        use crate::format::csv::{Csv, CsvConfig};
        let grow = |seed: &[u8], copies| Join::between(b",").repeat(seed, copies);
        check_grown(
            "csv",
            &Csv::from_config(&CsvConfig::default()).unwrap(),
            &["csv"],
            Some(&grow),
        );
        let tab = CsvConfig {
            delimiter: '\t',
            ..CsvConfig::default()
        };
        check("tsv", &Csv::from_config(&tab).unwrap(), &["tsv"]);
    }

    #[cfg(feature = "format-cri")]
    #[test]
    fn cri_reads_real_lines() {
        check("cri", &crate::format::cri::Cri::new(), &["cri"]);
    }

    #[cfg(feature = "format-ndjson")]
    #[test]
    fn ndjson_reads_real_records() {
        use crate::format::ndjson::Ndjson;
        let grow = |seed: &[u8], copies| json_grown("", seed, copies);
        check_grown(
            "ndjson",
            &Ndjson::new(),
            &["json", "ndjson", "json-suite"],
            Some(&grow),
        );
    }

    #[cfg(feature = "format-gelf")]
    #[test]
    fn gelf_reads_real_records() {
        use crate::format::gelf::Gelf;
        let head = r#""version":"1.1","host":"h","short_message":"x","#;
        let grow = |seed: &[u8], copies| json_grown(head, seed, copies);
        check_grown(
            "gelf",
            &Gelf::new(),
            &["json", "ndjson", "json-suite"],
            Some(&grow),
        );
    }

    #[cfg(feature = "format-hec")]
    #[test]
    fn hec_reads_real_events() {
        use crate::format::hec::Hec;
        // Copies under `fields`, as HEC keeps no other key of its own beside `event`.
        let grow = |seed: &[u8], copies| {
            let mut out = json_grown(r#""event":"x","fields":{"#, seed, copies);
            out.push(b'}');
            out
        };
        check_grown("hec", &Hec::new(), &["hec"], Some(&grow));
    }

    /// The exporter's log event, as the receiver reads it: the envelope's
    /// keys at the root, a dotted name in `fields` quoted, the string event
    /// `message` and the body `auto*` reads next.
    #[cfg(feature = "format-hec")]
    #[test]
    fn a_real_hec_event_is_written_as_the_record_it_carries() {
        use crate::format::hec::Hec;
        let bytes = crate::shared_tests::corpus::file_bytes(
            "otel-hec-events",
            "exporter/splunkhecexporter/testdata/hec_log_event.json",
        );
        let seen = read(&Hec::new(), &bytes);
        assert!(seen.parsed);
        let written: Vec<(&str, &[u8])> = seen
            .fields
            .iter()
            .map(|(n, v, _)| (n.as_str(), v.as_slice()))
            .collect();
        let want: [(&str, &[u8]); 7] = [
            ("host", b"myhost"),
            ("source", b"myapp"),
            ("sourcetype", b"myapp-type"),
            ("index", b"myindex"),
            ("message", b"mylog"),
            (r#"["otel.log.name"]"#, b"0_0_0"),
            ("custom", b"custom"),
        ];
        assert_eq!(written, want, "the record's keys in its order");
        let body = seen.body.expect("a string event is the body");
        assert_eq!(&bytes[body], b"mylog");
    }

    /// Every line the exporter posted, one event a request: the event first,
    /// then the envelope as the record holds it with `fields` at the root,
    /// and the event is the `message` the parser hands on.
    #[cfg(feature = "format-hec")]
    #[test]
    fn every_real_hec_line_is_written_as_the_record_it_carries() {
        use crate::format::hec::Hec;
        use crate::shared_tests::corpus::{file_bytes, lines};
        let quoted = |name: &str| format!(r#"["{name}"]"#);
        let rows: [(&str, Vec<String>); 2] = [
            (
                "hec-a-bare-single.ndjson",
                vec![
                    "message".into(),
                    quoted("log.file.name"),
                    "host".into(),
                    "time".into(),
                ],
            ),
            (
                "hec-b-fields-single.ndjson",
                vec![
                    "message".into(),
                    quoted("lab.capture"),
                    quoted("log.file.name"),
                    "host".into(),
                    "source".into(),
                    "sourcetype".into(),
                    "index".into(),
                    "time".into(),
                ],
            ),
        ];
        for (file, names) in rows {
            let bytes = file_bytes("lab-hec", file);
            let mut events = 0;
            let mut borrowed = 0;
            for (at, line) in lines(&bytes) {
                let seen = read(&Hec::new(), line);
                assert!(seen.parsed, "{file}:{at}");
                let got: Vec<&str> = seen.fields.iter().map(|(n, ..)| n.as_str()).collect();
                assert_eq!(got, names, "{file}:{at}");
                if let Some(body) = seen.body {
                    assert_eq!(&line[body], seen.fields[0].1.as_slice(), "{file}:{at}");
                    borrowed += 1;
                }
                events += 1;
            }
            assert_eq!(events, 385, "{file}");
            assert!(
                0 < borrowed && borrowed < events,
                "{file}: {borrowed} of {events} events borrowed"
            );
        }
    }

    /// A batched body is one event a line, so the `lf` and `json_concat`
    /// splits cut it into the events the exporter sent, and each is a `hec`
    /// record. The body whole is several objects, which is not one record.
    #[cfg(all(feature = "format-hec", feature = "framing"))]
    #[test]
    fn a_batched_hec_body_splits_into_hec_events() {
        use crate::format::hec::Hec;
        use crate::framing::{ScanStep, Scanner, StreamConfig, StreamSplit};

        fn split(body: &[u8], split: StreamSplit) -> Vec<Vec<u8>> {
            let config = StreamConfig {
                split,
                ..StreamConfig::default()
            };
            let mut scanner = Scanner::new(&config);
            let mut buf = body.to_vec();
            let mut records = Vec::new();
            loop {
                let step = scanner.next(&buf, true);
                if let ScanStep::Record { record, .. } = &step {
                    records.push(buf[record.clone()].to_vec());
                }
                let consumed = step.consume(&buf);
                if consumed == 0 {
                    break;
                }
                buf.drain(..consumed);
            }
            records
        }

        let mut events = 0;
        let bodies = for_each_record_of(&["hec-batch"], |r| {
            let by_line = split(r.bytes, StreamSplit::Lf);
            assert_eq!(
                by_line,
                split(r.bytes, StreamSplit::JsonConcat),
                "{}",
                r.file
            );
            for event in &by_line {
                assert!(read(&Hec::new(), event).parsed, "{}", r.file);
            }
            if by_line.len() > 1 {
                assert!(!read(&Hec::new(), r.bytes).parsed, "{}", r.file);
            }
            events += by_line.len();
        });
        assert_eq!((bodies, events), (14, 770));
    }

    #[cfg(feature = "format-beats")]
    #[test]
    fn beats_reads_real_events() {
        use crate::format::beats::Beats;
        let grow = |seed: &[u8], copies| json_grown(r#""@metadata":{"beat":"b"},"#, seed, copies);
        check_grown("beats", &Beats::new(), &["beats"], Some(&grow));
    }

    /// Every line Filebeat wrote as JSON is a beats event with `@metadata`
    /// kept and a `message`, and none of the lines of the text codec's
    /// output is one.
    #[cfg(feature = "format-beats")]
    #[test]
    fn every_real_beats_line_reads_and_no_text_line_does() {
        use crate::format::beats::Beats;
        use crate::shared_tests::corpus::{file_bytes, lines};
        for (file, want) in [
            ("filebeat-run1-default.ndjson", 547),
            ("filebeat-run2-multiline-fields.ndjson", 385),
        ] {
            let bytes = file_bytes("lab-beats", file);
            let mut events = 0;
            for (at, line) in lines(&bytes) {
                let seen = read(&Beats::new(), line);
                assert!(seen.parsed, "{file}:{at}");
                let beat = seen.fields.iter().find(|(n, ..)| n == "@metadata.beat");
                assert_eq!(beat.map(|(_, v, _)| v.as_slice()), Some(&b"filebeat"[..]));
                assert!(
                    seen.fields.iter().any(|(n, ..)| n == "message"),
                    "{file}:{at}"
                );
                events += 1;
            }
            assert_eq!(events, want, "{file}");
        }
        let text = file_bytes("lab-beats", "filebeat-run3-codec-format.txt");
        let mut text_lines = 0;
        for (at, line) in lines(&text) {
            assert!(!Beats::new().signature().may_match(line), "text line {at}");
            assert!(!read(&Beats::new(), line).parsed, "text line {at}");
            text_lines += 1;
        }
        assert_eq!(text_lines, 547);
    }

    #[cfg(feature = "format-xml")]
    #[test]
    fn xml_reads_real_documents() {
        check_grown(
            "xml",
            &crate::format::xml::Xml::new(),
            &["xml", "xml-lines"],
            Some(&xml_grown),
        );
    }

    #[cfg(feature = "format-prometheus")]
    #[test]
    fn prometheus_reads_real_lines() {
        use crate::format::prometheus::Prometheus;
        check("prometheus", &Prometheus::new(), &["prometheus"]);
    }

    #[cfg(feature = "format-cloud")]
    #[test]
    fn cloud_logs_read_made_up_lines() {
        use crate::format::cloud::CloudLog;
        check("aws-alb", &CloudLog::aws_alb(), &["cloud-alb"]);
        // Copies joined on one line read as a user agent that forges fields, so
        // the agent grows instead, by quotes a client sent.
        let grow = |seed: &[u8], copies: usize| {
            let close = memchr::memrchr(b'"', seed).unwrap_or(seed.len());
            let sent = b"\" x".repeat(seed.len() * copies / 3);
            [&seed[..close], &sent, &seed[close..]].concat()
        };
        check_grown("aws-s3", &CloudLog::aws_s3(), &["cloud-s3"], Some(&grow));
        check("aws-vpc-flow", &CloudLog::aws_vpc_flow(), &["cloud-vpc"]);
    }

    /// Real cloud and IIS lines against a plain regex of each layout, a letter a column: a
    /// `w`ord, or one in `b`rackets or `q`uotes.
    #[cfg(all(feature = "format-cloud", feature = "format-w3c"))]
    #[test]
    fn cloud_and_iis_lines_read_as_a_regex_reads_them() {
        use crate::format::{cloud::CloudLog, w3c::W3c};
        use crate::shared_tests::corpus::for_each_record;
        let mut iis = W3c::new();
        let names = "date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip \
            cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken";
        let fields = format!("#Fields: {names}");
        for header in [
            "#Software: Microsoft Internet Information Services 8.5",
            &fields,
        ] {
            iis.line(header.as_bytes(), &mut Fields::new()).unwrap();
        }
        let (alb, s3, vpc) = (
            CloudLog::aws_alb(),
            CloudLog::aws_s3(),
            CloudLog::aws_vpc_flow(),
        );
        for (tag, layout, cloud) in [
            ("cloud-alb", "wwwwwwwwwwwwqqwwwqqqwwqqqqqqq", Some(&alb)),
            ("cloud-s3", "wwbwwwwwqwwwwwwqqwwwwwwwww", Some(&s3)),
            ("cloud-vpc", "wwwwwwwwwwwwww", Some(&vpc)),
            ("real-alb", "wwwwwwwwwwwwqqwwwqqqwwqq", Some(&alb)),
            ("real-s3", "wwbwwwwwqwwwwwwqqw", Some(&s3)),
            ("real-vpc-flow", "wwwwwwwwwwwwww", Some(&vpc)),
            ("real-w3c", "wwwwwwwwwwwwwww", None),
        ] {
            let columns: Vec<&str> = (layout.bytes())
                .map(|kind| match kind {
                    b'b' => r"\[([^\]]*)\]",
                    b'q' => r#""([^"]*)""#,
                    _ => r"(\S+)",
                })
                .collect();
            let columns = regex::bytes::Regex::new(&format!("^{}$", columns.join(" "))).unwrap();
            let n = for_each_record(tag, |r| {
                let mut out = Fields::new();
                let read = match cloud {
                    Some(cloud) => cloud.parse(r.bytes, &mut out).is_ok(),
                    None => iis.line(r.bytes, &mut out).is_ok(),
                };
                let found = columns.captures(r.bytes);
                let found = found.unwrap_or_else(|| panic!("{}: not {tag}", r.at()));
                let want: Vec<&[u8]> = (found.iter().skip(1))
                    .map(|c| c.unwrap().as_bytes())
                    // W3C reads a `-` as empty.
                    .map(|v| match v {
                        b"-" if tag == "real-w3c" => b"",
                        v => v,
                    })
                    .collect();
                let got: Vec<_> = out.iter().map(|(_, value)| value.bytes).collect();
                let same = got.iter().map(|value| &value[..]).eq(want);
                assert!(read && same, "{}", r.at());
            });
            // A `real-` tag's files are here only where they have been fetched.
            assert!(n > 0 || tag.starts_with("real-"), "{tag}: no records");
        }
    }

    #[cfg(feature = "format-access")]
    #[test]
    fn access_formats_read_real_lines() {
        use crate::format::access::{apache, nginx};
        let combined = r#"%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-agent}i""#;
        check_grown(
            "apache-combined",
            &apache(combined).unwrap(),
            &["access", "mixed"],
            Some(&quoted_grown),
        );
        check(
            "apache-common",
            &apache(r#"%h %l %u %t "%r" %>s %b"#).unwrap(),
            &["access"],
        );
        let nginx_combined = r#"$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent""#;
        check_grown(
            "nginx-combined",
            &nginx(nginx_combined).unwrap(),
            &["access", "mixed"],
            Some(&quoted_grown),
        );
    }

    #[cfg(feature = "format-ini")]
    #[test]
    fn ini_reads_real_files() {
        use crate::format::ini::{Ini, IniSyntax};
        check("ini", &Ini::new(IniSyntax::Ini), &["ini"]);
        check("dotenv", &Ini::new(IniSyntax::Dotenv), &["ini"]);
    }

    /// `seed` with `copies - 1` more copies of itself inside its last quoted field, their own
    /// quotes and backslashes swapped out so the field stays one value.
    pub(super) fn quoted_grown(seed: &[u8], copies: usize) -> Vec<u8> {
        let close = seed.iter().rposition(|&b| b == b'"').unwrap_or(seed.len());
        let filler: Vec<u8> = seed
            .iter()
            .map(|&b| match b {
                b'"' => b'\'',
                b'\\' => b'/',
                b => b,
            })
            .collect();
        let mut out = seed[..close].to_vec();
        for _ in 1..copies {
            out.push(b' ');
            out.extend(&filler);
        }
        out.extend(&seed[close..]);
        out
    }

    /// `copies` copies of the document `seed` as the children of one root, its prolog dropped.
    #[cfg(feature = "format-xml")]
    fn xml_grown(seed: &[u8], copies: usize) -> Vec<u8> {
        let mut body = seed;
        while let Some(at) = body.iter().position(|&b| b == b'<')
            && (body[at..].starts_with(b"<?") || body[at..].starts_with(b"<!DOCTYPE"))
        {
            let end = body[at..]
                .iter()
                .position(|&b| b == b'>')
                .map_or(body.len(), |e| at + e + 1);
            body = &body[end..];
        }
        let mut out = b"<r>".to_vec();
        out.extend(Join::NONE.repeat(body, copies));
        out.extend(b"</r>");
        out
    }

    /// `copies` copies of the YAML document `seed`, each indented under its own key `cN`.
    #[cfg(feature = "format-yaml")]
    fn yaml_grown(seed: &[u8], copies: usize) -> Vec<u8> {
        use std::fmt::Write as _;
        let text = String::from_utf8_lossy(seed);
        let mut out = String::new();
        for i in 0..copies {
            writeln!(out, "c{i}:").unwrap();
            for line in text
                .lines()
                .filter(|l| !l.starts_with("---") && !l.starts_with('%'))
            {
                writeln!(out, "  {line}").unwrap();
            }
        }
        out.into_bytes()
    }

    /// `copies` copies of the TOML document `seed`, each under its own table `cN`, its own table
    /// headers moved below it.
    #[cfg(feature = "format-toml")]
    fn toml_grown(seed: &[u8], copies: usize) -> Vec<u8> {
        use std::fmt::Write as _;
        let text = String::from_utf8_lossy(seed);
        let mut out = String::new();
        for i in 0..copies {
            writeln!(out, "[c{i}]").unwrap();
            for line in text.lines() {
                let header = line.trim();
                let is_header = header.starts_with('[') && header.ends_with(']');
                let line = match header.strip_prefix("[[") {
                    Some(rest) if is_header => format!("[[c{i}.{rest}"),
                    None if is_header => format!("[c{i}.{}", &header[1..]),
                    _ => line.to_owned(),
                };
                out.push_str(&line);
                out.push('\n');
            }
        }
        out.into_bytes()
    }

    #[cfg(feature = "format-toml")]
    #[test]
    fn toml_reads_real_files() {
        use crate::format::toml::Toml;
        check_grown(
            "toml",
            &Toml::new(),
            &["toml-valid", "toml-invalid"],
            Some(&toml_grown),
        );
    }

    #[cfg(feature = "format-yaml")]
    #[test]
    fn yaml_reads_real_files() {
        check_grown(
            "yaml",
            &crate::format::yaml::Yaml::new(),
            &["yaml"],
            Some(&yaml_grown),
        );
    }

    #[cfg(feature = "format-http")]
    #[test]
    fn http_reads_real_headers() {
        use crate::format::http::{Http, HttpKind};
        // Copies after the blank line would be a body, which no header reader looks at.
        let grow = |seed: &[u8], copies: usize| {
            let head = seed.strip_suffix(b"\r\n\r\n").unwrap_or(seed);
            [head, &b" x".repeat(seed.len() * copies / 2), b"\r\n\r\n"].concat()
        };
        let headers = Http::new(HttpKind::Headers);
        check_grown("http-headers", &headers, &["http"], Some(&grow));
        check("http-message", &Http::new(HttpKind::Message), &["http"]);
    }

    /// Every encoding of every value in the msgpack test suite.
    #[cfg(feature = "format-msgpack")]
    #[test]
    fn msgpack_reads_the_test_suite() {
        let parser = crate::format::msgpack::Msgpack::new();
        let mut tally = Tally::default();
        let mut seed = Vec::new();
        crate::shared_tests::corpus::for_each_record("msgpack", |r| {
            let suite: serde_json::Value = serde_json::from_slice(r.bytes).unwrap();
            let mut n = 0;
            for cases in suite.as_object().unwrap().values() {
                for case in cases.as_array().unwrap() {
                    for hex in case["msgpack"].as_array().unwrap() {
                        let bytes: Vec<u8> = hex
                            .as_str()
                            .unwrap()
                            .split('-')
                            .map(|b| u8::from_str_radix(b, 16).unwrap())
                            .collect();
                        n += 1;
                        let at = Record {
                            line: n,
                            bytes: &bytes,
                            ..*r
                        };
                        let fits = bytes.len() > seed.len() && bytes.len() <= SCALE_SEED_CAP;
                        if one("msgpack", &parser, &at, &mut tally) && fits {
                            seed.clone_from(&bytes);
                        }
                    }
                }
            }
        });
        // Copies as the values of one map, so the grown input is one record.
        let grow = |seed: &[u8], copies: usize| {
            let mut out = vec![0xdf];
            out.extend(u32::try_from(copies).unwrap().to_be_bytes());
            for i in 0..copies {
                let key = format!("k{i}");
                out.extend([0xd9, u8::try_from(key.len()).unwrap()]);
                out.extend(key.as_bytes());
                out.extend(seed);
            }
            out
        };
        tally.scales_built("msgpack", &seed, grow, |input| {
            assert!(read(&parser, input).parsed, "{} grown bytes", input.len());
        });
        tally.finish("msgpack");
    }

    /// W3C keeps the names its `#Fields:` line gave, so it reads one file's
    /// lines in order.
    #[cfg(feature = "format-w3c")]
    #[test]
    fn w3c_reads_made_up_logs() {
        use crate::format::w3c::{W3c, W3cLine};
        let mut tally = Tally::default();
        let mut file = String::new();
        let mut reader = W3c::new();
        let mut seed = Vec::new();
        crate::shared_tests::corpus::for_each_record("w3c", |r| {
            if r.file != file {
                file = r.file.to_owned();
                reader = W3c::new();
            }
            let got = tally.caught("w3c", r, || {
                let mut out = Fields::new();
                reader.line(r.bytes, &mut out).map(|l| (l, out.len()))
            });
            if let Some(got) = got {
                let record = matches!(got, Ok((W3cLine::Record(_), _)));
                tally.count("w3c", r, record);
                if record && r.bytes.len() > seed.len() && r.bytes.len() <= SCALE_SEED_CAP {
                    seed = r.bytes.to_vec();
                }
                if let Ok((W3cLine::Record(n), written)) = got
                    && n != written
                {
                    tally.problem("w3c", r, &format!("said {n} fields, wrote {written}"));
                }
            }
        });
        // A `#Fields:` line naming as many fields as the grown line holds, so it reads as a record.
        tally.scales("w3c", &seed, Join::SPACE, |input| {
            let names: Vec<String> = (0..input.split(|&b| b == b' ').count())
                .map(|i| format!("f{i}"))
                .collect();
            let mut reader = W3c::new();
            let header = format!("#Fields: {}", names.join(" "));
            reader.line(header.as_bytes(), &mut Fields::new()).unwrap();
            let got = reader.line(input, &mut Fields::new());
            assert!(
                matches!(got, Ok(W3cLine::Record(_))),
                "{} grown bytes: {got:?}",
                input.len()
            );
        });
        tally.finish("w3c");
    }

    /// The query and URI parsers over every input of the URL test data.
    #[cfg(feature = "format-uri")]
    #[test]
    fn uri_and_query_parsers_read_real_urls() {
        let urls = super::url_inputs();
        let uri = crate::format::uri::Uri::new();
        let mut tally = Tally::default();
        for (r, _, url) in &urls {
            let rec = Record {
                bytes: url.as_bytes(),
                ..r.as_record()
            };
            one("uri", &uri, &rec, &mut tally);
            #[cfg(feature = "format-query")]
            if let Some((_, q)) = url.split_once('?') {
                let q = q.split('#').next().unwrap_or(q);
                let query = crate::format::query::Query::new();
                one(
                    "query",
                    &query,
                    &Record {
                        bytes: q.as_bytes(),
                        ..rec
                    },
                    &mut tally,
                );
            }
        }
        tally.scales_longest("uri", Join::between(b"/"), |input| {
            read(&uri, input);
        });
        tally.finish("uri");
    }

    /// The chain driver with `auto*` over every line: each line's answer
    /// alone equals its answer inside the mixed stream of every line.
    #[cfg(all(
        feature = "format-syslog",
        feature = "format-cef",
        feature = "format-ndjson"
    ))]
    #[test]
    fn auto_star_reads_every_real_line_the_same_alone_and_mixed() {
        use crate::parse::{ParsePlan, ParseStatus};
        let registry = crate::format::Formats::stock();
        let plan = ParsePlan::from_chain("auto*", &registry).unwrap();
        let mut mixed = plan.scratch();
        let mut tally = Tally::default();
        let tags = [
            "syslog",
            "cef",
            "leef",
            "kv",
            "mixed",
            "access",
            "text",
            "cri",
            "ndjson",
            "csv",
            "tsv",
            "prometheus",
            "naughty",
            "cloud-alb",
            "cloud-s3",
            "cloud-vpc",
            "w3c",
        ];
        for_each_record_of(&tags, |r| {
            let Some(rows) = tally.caught("auto*", r, || {
                let mut alone = Fields::new();
                let a = plan.parse(r.bytes, &mut alone);
                let mut out = Fields::new();
                let m = plan.parse_with(r.bytes, &mut mixed, &mut out);
                let rows = |f: &Fields<'_>| -> Vec<(String, Vec<u8>)> {
                    f.iter()
                        .map(|(n, v)| (n.to_owned(), v.bytes.to_vec()))
                        .collect()
                };
                (
                    (a.status(), a.layers(), rows(&alone)),
                    (m.status(), m.layers(), rows(&out)),
                )
            }) else {
                return;
            };
            tally.count("auto*", r, rows.0.1 > 0);
            if rows.0.0 == ParseStatus::Truncated {
                tally.problem("auto*", r, "a real line used up the chain's work budget");
            }
            if rows.0 != rows.1 {
                tally.problem("auto*", r, "reads differently alone and in a mixed stream");
            }
        });
        tally.scales_longest("auto*", Join::SPACE, |input| {
            let _ = plan.parse(input, &mut Fields::new());
        });
        tally.finish("auto*");
    }
}

/// One URL test record, standing in for a corpus record while its inputs
/// are read out of the JSON.
#[cfg(any(feature = "format-uri", feature = "uri", feature = "domain"))]
struct UrlRecord {
    source: String,
    file: String,
    line: usize,
}

#[cfg(any(feature = "format-uri", feature = "uri", feature = "domain"))]
impl UrlRecord {
    fn as_record(&self) -> Record<'_> {
        Record {
            source: self.source.as_str(),
            file: self.file.as_str(),
            line: self.line,
            bytes: b"",
            unit: crate::shared_tests::corpus::Unit::Line,
        }
    }
}

/// Every `input`, and every `href` and `hostname`, of the URL test data,
/// each with its entry's number.
#[cfg(any(feature = "format-uri", feature = "uri", feature = "domain"))]
fn url_inputs() -> Vec<(UrlRecord, &'static str, String)> {
    let mut out = Vec::new();
    for_each_record("uri", |r| {
        let cases: serde_json::Value = serde_json::from_slice(r.bytes).unwrap();
        for (i, case) in cases.as_array().unwrap().iter().enumerate() {
            for key in ["input", "href", "hostname"] {
                if let Some(s) = case.get(key).and_then(serde_json::Value::as_str) {
                    let at = UrlRecord {
                        source: r.source.to_owned(),
                        file: r.file.to_owned(),
                        line: i + 1,
                    };
                    out.push((at, key, s.to_owned()));
                }
            }
        }
    });
    assert!(!out.is_empty(), "no URL test data");
    out
}

/// `uri::split`'s parts are pieces of the input in order, and an input
/// with a scheme gives the scheme the test data's `protocol` names.
#[cfg(feature = "uri")]
#[test]
fn uri_split_reads_real_urls() {
    let mut tally = Tally::default();
    for (at, _, url) in url_inputs() {
        let r = Record {
            bytes: url.as_bytes(),
            ..at.as_record()
        };
        let Some(parts) = tally.caught("uri::split", &r, || crate::uri::split(&url)) else {
            continue;
        };
        tally.count("uri::split", &r, parts.host.is_some());
        let pieces = [
            parts.scheme,
            parts.user_info,
            parts.host,
            parts.port,
            Some(parts.path),
            parts.query,
            parts.fragment,
        ];
        let mut from = 0;
        for piece in pieces.into_iter().flatten() {
            let start = piece.as_ptr() as usize - url.as_ptr() as usize;
            if start < from || start + piece.len() > url.len() {
                tally.problem(
                    "uri::split",
                    &r,
                    "parts are out of order or outside the input",
                );
                break;
            }
            from = start + piece.len();
        }
    }
    // An `href` is the URL as the standard serialises it, so its scheme is the entry's `protocol`.
    let mut schemes = 0;
    for_each_record("uri", |r| {
        let cases: serde_json::Value = serde_json::from_slice(r.bytes).unwrap();
        for case in cases.as_array().unwrap() {
            let field = |key: &str| case.get(key).and_then(serde_json::Value::as_str);
            let (Some(href), Some(protocol)) = (field("href"), field("protocol")) else {
                continue;
            };
            let scheme = crate::uri::split(href).scheme.map(str::to_ascii_lowercase);
            assert_eq!(scheme.map(|s| s + ":").as_deref(), Some(protocol), "{href}");
            schemes += 1;
        }
    });
    assert!(
        schemes > 0,
        "no URL test entry holds an href and a protocol"
    );
    tally.scales_longest("uri::split", Join::between(b"/"), |input| {
        if let Ok(url) = std::str::from_utf8(input) {
            let _ = crate::uri::split(url);
        }
    });
    tally.finish("uri::split");
}

/// `domain::split` on every host the URL data and the IDNA data hold: the
/// registrable part ends with the suffix, and subdomain, registrable and
/// suffix rebuild the name.
#[cfg(feature = "domain")]
#[test]
fn domain_split_reads_real_hosts() {
    use crate::domain::{Case, split};
    let mut hosts: Vec<(UrlRecord, String)> = url_inputs()
        .into_iter()
        .filter(|(_, key, _)| *key == "hostname")
        .map(|(at, _, host)| (at, host))
        .collect();
    for_each_record("domain", |r| {
        let cases: serde_json::Value = serde_json::from_slice(r.bytes).unwrap();
        for (i, case) in cases.as_array().unwrap().iter().enumerate() {
            for key in ["input", "output"] {
                if let Some(s) = case.get(key).and_then(serde_json::Value::as_str) {
                    let at = UrlRecord {
                        source: r.source.to_owned(),
                        file: r.file.to_owned(),
                        line: i + 1,
                    };
                    hosts.push((at, s.to_owned()));
                }
            }
        }
    });
    let mut tally = Tally::default();
    for (at, host) in &hosts {
        let r = Record {
            bytes: host.as_bytes(),
            ..at.as_record()
        };
        let Some(got) = tally.caught("domain", &r, || split(host, Case::Fold)) else {
            continue;
        };
        tally.count(
            "domain",
            &r,
            got.as_ref().is_some_and(|d| d.registrable.is_some()),
        );
        let Some(d) = got else { continue };
        let name = host.strip_suffix('.').unwrap_or(host);
        if !name.ends_with(d.suffix) {
            tally.problem("domain", &r, "the suffix isn't the end of the name");
        }
        if let Some(reg) = d.registrable {
            let rebuilt = d
                .subdomain
                .map_or_else(|| reg.to_owned(), |s| format!("{s}.{reg}"));
            if !reg.ends_with(d.suffix) || rebuilt != name {
                tally.problem("domain", &r, &format!("{d:?} doesn't rebuild the name"));
            }
        }
    }
    tally.scales_longest("domain", Join::between(b"."), |input| {
        if let Ok(host) = std::str::from_utf8(input) {
            let _ = split(host, Case::Fold);
        }
    });
    tally.finish("domain");
}

/// Every regex case of the regex crate's test data that strmatch builds:
/// the first match on each haystack is the regex crate's.
#[cfg(feature = "strmatch")]
#[test]
fn strmatch_finds_what_the_regex_crate_finds_on_its_test_data() {
    use crate::strmatch::StrMatcher;
    let mut tally = Tally::default();
    let mut widest: (Option<StrMatcher>, Vec<u8>) = (None, Vec::new());
    for_each_record("regex", |r| {
        let doc: toml::Table = std::str::from_utf8(r.bytes).unwrap().parse().unwrap();
        let Some(cases) = doc.get("test").and_then(toml::Value::as_array) else {
            return;
        };
        for (i, case) in cases.iter().enumerate() {
            let case = case.as_table().unwrap();
            let (Some(pattern), Some(hay)) = (
                case.get("regex").and_then(toml::Value::as_str),
                case.get("haystack").and_then(toml::Value::as_str),
            ) else {
                continue;
            };
            // A case with any setting past these searches some other way.
            let plain = ["name", "regex", "haystack", "matches", "match-limit"];
            if case.keys().any(|k| !plain.contains(&k.as_str())) {
                continue;
            }
            let at = Record {
                line: i + 1,
                bytes: pattern.as_bytes(),
                ..*r
            };
            let Ok(oracle) = regex::bytes::Regex::new(pattern) else {
                continue;
            };
            let Some(Ok(ours)) = tally.caught("strmatch", &at, || StrMatcher::new(pattern)) else {
                tally.count("strmatch", &at, false);
                continue;
            };
            tally.count("strmatch", &at, true);
            let want = oracle.find(hay.as_bytes()).map(|m| (m.start(), m.end()));
            let got = tally.caught("strmatch", &at, || {
                ours.find(hay.as_bytes()).map(|m| (m.start, m.end))
            });
            if let Some(got) = got
                && got != want
            {
                tally.problem(
                    "strmatch",
                    &at,
                    &format!("on {hay:?} found {got:?}, regex {want:?}"),
                );
            }
            if hay.len() > widest.1.len() {
                widest = (Some(ours), hay.as_bytes().to_vec());
            }
        }
    });
    tally.scales_longest("strmatch build", Join::NONE, |input| {
        if let Ok(pattern) = std::str::from_utf8(input) {
            let _ = StrMatcher::new(pattern);
        }
    });
    if let (Some(ours), hay) = &widest {
        tally.scales("strmatch find", hay, Join::SPACE, |input| {
            let _ = ours.find(input);
        });
    }
    tally.finish("strmatch");
}

/// The secret, credential and PII layers over every real line: no panic, and
/// a scrubbed line scrubbed again changes nothing.
#[cfg(feature = "scrub")]
#[test]
fn scrub_reads_real_lines_and_settles() {
    use crate::scrub::Scrubber;
    let scrubber = Scrubber::bundled().unwrap();
    let mut scratch = scrubber.scratch();
    let mut report = scrubber.report();
    let mut tally = Tally::default();
    let tags = [
        "syslog", "cef", "leef", "kv", "mixed", "access", "text", "csv", "tsv", "json", "ndjson",
        "naughty", "xml", "http",
    ];
    for_each_record_of(&tags, |r| {
        let Some(once) = tally.caught("scrub", r, || {
            scrubber.scrub_text_with(r.bytes, &mut scratch, &mut report)
        }) else {
            return;
        };
        tally.count("scrub", r, once.is_some());
        if let Some(once) = once {
            let twice = tally.caught("scrub", r, || {
                scrubber.scrub_text_with(&once, &mut scratch, &mut report)
            });
            if let Some(Some(changed)) = &twice
                && *changed == once
            {
                tally.problem(
                    "scrub",
                    r,
                    "said a scrubbed line changed though its bytes didn't",
                );
            } else if let Some(Some(changed)) = twice {
                tally.problem(
                    "scrub",
                    r,
                    &format!(
                        "a second pass changed {:?} to {:?}",
                        String::from_utf8_lossy(&once),
                        String::from_utf8_lossy(&changed)
                    ),
                );
            }
        }
        for m in mutations(r.bytes) {
            let at = Record { bytes: &m, ..*r };
            tally.caught("scrub", &at, || {
                scrubber.scrub_text_with(&m, &mut scratch, &mut report)
            });
        }
    });
    tally.scales_longest("scrub", Join::SPACE, |input| {
        let _ = scrubber.scrub_text_with(input, &mut scratch, &mut report);
    });
    tally.finish("scrub");
}

/// [`crate::scrub::Scrubber::scrub_text_with`] promises `None` when the bytes stay
/// as they are, so a scrubbed line scrubbed again gives `None`, a line that
/// held `x_forwarded_for_header_value="N/A",` included: the token the first
/// pass wrote, followed by `,`, is not the start of a value.
#[cfg(feature = "scrub")]
#[test]
fn scrubbing_scrubbed_lines_changes_nothing() {
    use crate::scrub::Scrubber;
    let scrubber = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    let files = [
        ("logtriage", "samples/auth-log/benign/authlog_normal.log"),
        ("logtriage", "samples/f5-asm/benign/f5_asm_normal.log"),
        ("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log"),
        ("logtriage", "samples/syslog/benign/syslog_normal.log"),
    ];
    let mut changed = 0;
    for (id, path) in files {
        let bytes = crate::shared_tests::corpus::file_bytes(id, path);
        for (n, line) in crate::shared_tests::corpus::lines(&bytes) {
            let Some(once) = scrubber.scrub_text_with(line, &mut scratch, &mut report) else {
                continue;
            };
            changed += 1;
            let twice = scrubber.scrub_text_with(&once, &mut scratch, &mut report);
            assert!(
                twice.is_none(),
                "{path}:{n} changed again: {}",
                String::from_utf8_lossy(&twice.unwrap_or_default())
            );
        }
    }
    assert!(changed > 5, "{changed} lines changed on a first pass");
}

/// Every `PWD=` value in free text masks: sudo's working directory in a
/// real sudo line, as a real `PWD=` password pair does.
#[cfg(feature = "scrub")]
#[test]
fn scrub_masks_every_pwd_value_sudos_included() {
    use crate::scrub::Scrubber;
    let scrubber = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    let mut sudo_lines = 0;
    for_each_record_of(&["syslog", "text", "mixed"], |r| {
        let line = String::from_utf8_lossy(r.bytes);
        let tty_layout = line.contains("TTY=") || line.contains("CHROOT=");
        if !(line.contains(" sudo") && line.contains(" ; PWD=/") && tty_layout) {
            return;
        }
        sudo_lines += 1;
        let out = scrubber
            .scrub_text_with(r.bytes, &mut scratch, &mut report)
            .unwrap_or_else(|| panic!("{}: {line}", r.at()));
        let out = String::from_utf8_lossy(&out);
        assert!(
            out.contains(" ; PWD=[CREDENTIAL_FIELD_REDACTED]"),
            "{}: {out}",
            r.at()
        );
    });
    assert!(sudo_lines >= 10, "{sudo_lines} real sudo lines");

    // The connection string in Microsoft's ODBC Driver for SQL Server docs,
    // https://learn.microsoft.com/en-us/sql/connect/odbc/dsn-connection-string-attribute
    let docs = "Driver={ODBC Driver 18 for SQL Server};Server=tcp:<server>;Database=<database>;UID=<user_id>;PWD=<password>;Encrypt=yes;TrustServerCertificate=no;MARS_Connection=Yes;WSID=app-node-01;";
    let out = scrubber
        .scrub_text_with(docs.as_bytes(), &mut scratch, &mut report)
        .expect("a PWD password is masked");
    let out = String::from_utf8(out).unwrap();
    assert!(
        out.contains("UID=<user_id>;PWD=[CREDENTIAL_FIELD_REDACTED]"),
        "{out}"
    );
    assert!(!out.contains("<password>"), "{out}");
}

/// JSON depth, the record reader and the path reader over real JSON: the
/// depth check agrees with `serde_json`, and each top-level key reads as
/// `serde_json` reads it.
#[cfg(all(feature = "json", feature = "record"))]
#[test]
fn json_readers_agree_with_serde_json_on_real_records() {
    use crate::json::{MAX_DEPTH, Paths, Slot, Slots, depth_within};
    use crate::path::Path;
    use crate::record::{Json, Record as _};
    use crate::shared_tests::corpus::SCALE_SEED_CAP;
    let mut tally = Tally::default();
    let mut slots = Slots::new();
    let root = Paths::new([Path::from_pointer("").unwrap()]);
    let mut roots = 0;
    let mut seed = Vec::new();
    for_each_record_of(&["json", "ndjson", "json-suite"], |r| {
        let parsed: Option<serde_json::Value> = serde_json::from_slice(r.bytes).ok();
        let fits = r.bytes.len() > seed.len() && r.bytes.len() <= SCALE_SEED_CAP;
        if parsed.is_some() && fits {
            seed = r.bytes.to_vec();
        }
        let Some(within) = tally.caught("json", r, || depth_within(r.bytes, MAX_DEPTH)) else {
            return;
        };
        tally.count("json", r, parsed.is_some());
        if let Some(v) = &parsed
            && depth(v) <= MAX_DEPTH
            && !within
        {
            tally.problem("json", r, "valid JSON within the depth refused");
        }
        // The empty pointer is the whole record, as serde_json's `pointer("")` reads it.
        if let Some(v) = &parsed {
            let whole = tally.caught("json", r, || {
                root.read_with(r.bytes, &mut slots)
                    .get(0)
                    .and_then(Slot::found)
                    .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw.text()).ok())
            });
            match whole {
                Some(Some(got)) if got == *v => roots += 1,
                Some(_) => tally.problem("json", r, "the root path read a different value"),
                None => {}
            }
        }
        let Some(serde_json::Value::Object(map)) = &parsed else {
            tally.caught("record", r, || Json::new(r.bytes).find(&["a"]).is_ok());
            return;
        };
        let keys: Vec<&String> = map.keys().take(16).collect();
        let paths = Paths::new(
            keys.iter()
                .filter_map(|k| Path::from_keys([k.as_str()]).ok()),
        );
        let got = tally.caught("json", r, || {
            paths
                .read_with(r.bytes, &mut slots)
                .iter()
                .map(|s| match s {
                    Slot::Found(raw) => serde_json::from_str::<serde_json::Value>(raw.text()).ok(),
                    _ => None,
                })
                .collect::<Vec<_>>()
        });
        let json = Json::new(r.bytes);
        let text = String::from_utf8_lossy(r.bytes);
        for (i, key) in keys.iter().enumerate() {
            // A key written twice reads first-wins here and last-wins in
            // serde_json. RFC 8259 leaves it open, so neither is wrong.
            let quoted = serde_json::to_string(key).unwrap();
            if text.matches(quoted.as_str()).count() > 1 {
                continue;
            }
            let want = map.get(*key);
            if let Some(got) = &got
                && got.get(i).cloned().flatten().as_ref() != want
            {
                tally.problem("json", r, &format!("paths read {key} differently"));
            }
            let found = tally.caught("record", r, || json.find(&[key.as_str()]).is_ok());
            if found == Some(false) {
                tally.problem("record", r, &format!("record::Json missed {key}"));
            }
        }
    });
    assert!(roots > 0, "no real record read back whole by the root path");
    tally.scales_longest("json depth", Join::ARRAY, |input| {
        let _ = depth_within(input, MAX_DEPTH);
    });
    tally.scales_built(
        "json record",
        &seed,
        |seed, copies| json_grown("", seed, copies),
        |input| {
            assert!(
                Json::new(input).find(&["a"]).is_ok(),
                "{} bytes grown from a record",
                input.len()
            );
        },
    );
    tally.finish("json");
}

/// `unwrap_strings` over real JSON: the record it gives reads as `serde_json`
/// reads the same walk over a parsed value, and a record with no string that
/// holds JSON comes back as it was.
#[cfg(feature = "json")]
#[test]
fn json_unwrap_agrees_with_a_serde_json_walk_on_real_records() {
    use crate::json::{Spliced, unwrap_strings};
    use serde_json::Value;

    /// Replaces each string within `levels` containers that holds an object
    /// or array with it, as a parsed tree is walked.
    fn unwrap(value: &mut Value, level: usize, levels: usize) {
        let children: Vec<&mut Value> = match value {
            Value::Object(map) => map.values_mut().collect(),
            Value::Array(items) => items.iter_mut().collect(),
            _ => return,
        };
        if level >= levels {
            return;
        }
        for child in children {
            if let Value::String(text) = child
                && let Ok(inner @ (Value::Object(_) | Value::Array(_))) =
                    serde_json::from_str::<Value>(text)
            {
                *child = inner;
            }
            unwrap(child, level + 1, levels);
        }
    }

    let mut tally = Tally::default();
    let mut changed = 0;
    let mut out = Vec::new();
    for_each_record_of(&["json", "ndjson", "json-suite"], |r| {
        let Ok(parsed) = serde_json::from_slice::<Value>(r.bytes) else {
            return;
        };
        let Some(got) = tally.caught("json-unwrap", r, || {
            out.clear();
            unwrap_strings(r.bytes, 4, &mut out)
                .map(|spliced| matches!(spliced, Spliced::Written(_)))
        }) else {
            return;
        };
        let wrote = match got {
            Ok(wrote) => wrote,
            Err(e) => {
                tally.problem("json-unwrap", r, &format!("a valid record refused: {e}"));
                return;
            }
        };
        let mut want = parsed.clone();
        unwrap(&mut want, 0, 4);
        let read = if wrote {
            changed += 1;
            serde_json::from_slice::<Value>(&out)
        } else {
            Ok(parsed.clone())
        };
        let agrees = read.as_ref().is_ok_and(|read| *read == want);
        if !agrees {
            tally.problem(
                "json-unwrap",
                r,
                "the unwrapped record differs from serde_json's",
            );
        }
        if !wrote && want != parsed {
            tally.problem("json-unwrap", r, "a string that holds JSON was left");
        }
    });
    assert!(
        changed >= 2,
        "real records that hold a string with JSON in it: {changed}"
    );
    tally.finish("json-unwrap");
}

/// Every value a walk reaches on a real record reads as the one value type:
/// `kind` names what the walk found, `value` has that kind, a list's or an
/// object's text is JSON `serde_json` reads, `scalar` is `value` but for a
/// list or an object, and `value_exact` keeps the kind but for a number it
/// keeps as its text.
#[cfg(feature = "record")]
#[test]
fn every_value_on_a_real_record_reads_as_its_kind() {
    use crate::record::{Json, Walk};

    /// The values `record`'s walk reaches checked, or the first that isn't
    /// read as its kind. A record that doesn't walk has none.
    fn agree<'a, R: Walk<'a>>(record: R) -> Result<usize, String> {
        use crate::Value;
        use crate::record::Kind;

        let mut nodes = Vec::new();
        if record.walk(|n| nodes.push((n.kind, n.at))).is_err() {
            return Ok(0);
        }
        for &(walked, at) in &nodes {
            let kind = record.kind(at).map_err(|m| format!("kind: {m:?}"))?;
            if kind != walked {
                return Err(format!("the walk found {walked:?}, kind says {kind:?}"));
            }
            // A number past f64 has no value cel's reading takes.
            let Ok(value) = record.value(at) else {
                continue;
            };
            if value.kind() != kind {
                return Err(format!("{kind:?} read as {value:?}"));
            }
            if let Value::List(text) | Value::Map(text) = &value
                && let Err(e) = serde_json::from_str::<serde_json::Value>(text)
            {
                return Err(format!("{kind:?} text {text:?} isn't JSON: {e}"));
            }
            let container = matches!(kind, Kind::List | Kind::Map);
            let scalar = record.scalar(at);
            if scalar != Ok((!container).then(|| value.clone())) {
                return Err(format!("{value:?} reads by scalar as {scalar:?}"));
            }
            if let Ok(exact) = record.value_exact(at) {
                let kept = kind == Kind::Number && matches!(exact, Value::Str(_));
                if !kept && exact.kind() != kind {
                    return Err(format!("{kind:?} reads exactly as {exact:?}"));
                }
            }
        }
        Ok(nodes.len())
    }

    let mut tally = Tally::default();
    let mut read = |what: &str, tags: &[&str], check: &dyn Fn(&[u8]) -> Result<usize, String>| {
        let mut values = 0;
        for_each_record_of(tags, |r| match tally.caught(what, r, || check(r.bytes)) {
            Some(Ok(n)) => values += n,
            Some(Err(e)) => tally.problem(what, r, &e),
            None => {}
        });
        assert!(values > 0, "{what}: no value read on {tags:?}");
    };
    read("json", &["json", "ndjson"], &|bytes| {
        agree(Json::new(bytes))
    });
    #[cfg(feature = "xml")]
    read("xml", &["xml", "xml-lines"], &|bytes| {
        agree(crate::record::Xml::new(bytes))
    });
    #[cfg(all(
        feature = "format-syslog",
        feature = "format-cef",
        feature = "format-ndjson"
    ))]
    {
        use crate::format::{cef::Cef, ndjson::Ndjson, syslog::Syslog};
        use crate::parse::{Fields, Parser};

        fn fields(parser: &dyn Parser, bytes: &[u8]) -> Result<usize, String> {
            let mut fields = Fields::new();
            if parser.parse(bytes, &mut fields).is_err() {
                return Ok(0);
            }
            agree(&fields)
        }
        let (syslog, cef, ndjson) = (Syslog::new(), Cef::new(), Ndjson::new());
        read("syslog fields", &["syslog"], &|b| fields(&syslog, b));
        read("cef fields", &["cef"], &|b| fields(&cef, b));
        read("ndjson fields", &["ndjson"], &|b| fields(&ndjson, b));
    }
    tally.finish("value");
}

#[cfg(all(feature = "json", feature = "record"))]
fn depth(v: &serde_json::Value) -> usize {
    match v {
        serde_json::Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        serde_json::Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// Every real date string through the stock forms: no panic, and an
/// ISO 8601 instant grippo reads is the one jiff reads.
#[cfg(feature = "time")]
#[test]
fn time_reads_real_date_strings() {
    use crate::time::{IsoProfile, TimeDefaults, TimeFormat, parse, parse_any};
    let forms = [
        TimeFormat::Iso(IsoProfile::GROK),
        TimeFormat::Rfc2822,
        TimeFormat::HttpDate,
        TimeFormat::Syslog,
    ];
    let defaults = TimeDefaults {
        year: Some(2026),
        ..TimeDefaults::default()
    };
    let mut tally = Tally::default();
    for_each_record("time", |r| {
        let Some(any) = tally.caught("time", r, || parse_any(&forms, r.bytes, &defaults)) else {
            return;
        };
        tally.count("time", r, any.is_ok());
        let iso = parse(&TimeFormat::Iso(IsoProfile::GROK), r.bytes, &defaults);
        let jiff: Option<jiff::Timestamp> = std::str::from_utf8(r.bytes)
            .ok()
            .and_then(|s| s.parse().ok());
        if let (Ok(ours), Some(theirs)) = (iso, jiff)
            && ours.timestamp != theirs
        {
            tally.problem(
                "time",
                r,
                &format!("ours {}, jiff {theirs}", ours.timestamp),
            );
        }
    });
    tally.scales_longest("time", Join::SPACE, |input| {
        let _ = parse_any(&forms, input, &defaults);
    });
    tally.finish("time");
}

/// Every whitespace-separated token of every real line through the
/// conversions: an int, float, bool or IP the standard library reads is
/// read to the same value.
#[cfg(feature = "convert")]
#[test]
fn convert_reads_real_tokens_as_std_does() {
    use crate::convert::{Width, parse_bool, parse_float, parse_int, parse_ip};
    let mut tally = Tally::default();
    for_each_record_of(
        &["syslog", "access", "cloud-vpc", "cloud-alb", "tsv", "csv"],
        |r| {
            let Ok(line) = std::str::from_utf8(r.bytes) else {
                return;
            };
            for token in line
                .split([' ', '\t', ',', '=', '"', '[', ']'])
                .filter(|t| !t.is_empty())
            {
                let at = Record {
                    bytes: token.as_bytes(),
                    ..*r
                };
                let Some((int, float, ip)) = tally.caught("convert", &at, || {
                    if let Ok(std) = token.parse::<bool>() {
                        assert_eq!(parse_bool(token).ok(), Some(std), "{token:?}");
                    }
                    (
                        parse_int(token),
                        parse_float(token, Width::Double),
                        parse_ip(token),
                    )
                }) else {
                    continue;
                };
                if let Ok(std) = token.parse::<i64>()
                    && int.as_ref().ok() != Some(&std)
                {
                    tally.problem("convert", &at, &format!("int {int:?}, std {std}"));
                }
                if token.parse::<std::net::IpAddr>().is_ok() && ip.is_err() {
                    tally.problem("convert", &at, "an IP std reads was refused");
                }
                let same = |ours: f64, std: f64| {
                    ours.to_bits() == std.to_bits() || ours.is_nan() && std.is_nan()
                };
                if let Ok(std) = token.parse::<f64>()
                    && !float.as_ref().is_ok_and(|&ours| same(ours, std))
                {
                    tally.problem("convert", &at, &format!("float {float:?}, std {std}"));
                }
            }
            tally.count("convert", r, true);
        },
    );
    tally.scales_longest("convert", Join::NONE, |input| {
        if let Ok(token) = std::str::from_utf8(input) {
            let _ = parse_bool(token);
            let _ = (
                parse_int(token),
                parse_float(token, Width::Double),
                parse_ip(token),
            );
        }
    });
    tally.finish("convert");
}

/// Every stock decoder on the base64, hex and gzip of real lines: each one
/// that takes an encoding gives back the line.
#[cfg(any(
    feature = "decode-base64",
    feature = "decode-hex",
    feature = "decode-gzip",
    feature = "decode-zlib"
))]
#[test]
fn decoders_give_back_real_lines() {
    use crate::parse::{Fields, Parsed, Parser};
    use base64::Engine;
    /// `bytes` in each encoding a stock decoder reads, by decoder name.
    fn encodings(bytes: &[u8]) -> [(&'static str, Vec<u8>); 5] {
        let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
        let url = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let hex = bytes.iter().fold(String::new(), |mut s, b| {
            let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
            s
        });
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, bytes).unwrap();
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut zlib, bytes).unwrap();
        [
            ("base64", b64.into_bytes()),
            ("base64url", url.into_bytes()),
            ("hex", hex.into_bytes()),
            ("gzip", gz.finish().unwrap()),
            ("zlib", zlib.finish().unwrap()),
        ]
    }
    let mut tally = Tally::default();
    let decoders = crate::decode::stock();
    for_each_record_of(&["syslog", "cef", "mixed", "json", "naughty"], |r| {
        let encodings = encodings(r.bytes);
        for d in &decoders {
            let Some((_, encoded)) = encodings.iter().find(|(name, _)| *name == d.name()) else {
                continue;
            };
            let got = tally.caught(d.name(), r, || match d.parse(encoded, &mut Fields::new()) {
                Ok(Parsed::Decoded(out)) => Some(out.bytes().to_vec()),
                _ => None,
            });
            if let Some(bytes) = got {
                tally.count(d.name(), r, true);
                if bytes.as_deref() != Some(r.bytes) {
                    tally.problem(d.name(), r, "didn't decode to its bytes");
                }
            }
        }
    });
    // Each input's encodings are made on its first, untimed run, so the timed runs decode alone.
    let mut encoded: std::collections::HashMap<usize, [(&'static str, Vec<u8>); 5]> =
        std::collections::HashMap::new();
    tally.scales_longest("decode", Join::SPACE, |plain| {
        let encodings = encoded
            .entry(plain.len())
            .or_insert_with(|| encodings(plain));
        for d in &decoders {
            if let Some((_, bytes)) = encodings.iter().find(|(name, _)| *name == d.name()) {
                let got = d.parse(bytes, &mut Fields::new());
                assert!(
                    matches!(&got, Ok(Parsed::Decoded(out)) if out.bytes() == plain),
                    "{} didn't give back {} grown bytes",
                    d.name(),
                    plain.len()
                );
            }
        }
    });
    tally.finish("decode");
}

#[cfg(feature = "framing")]
mod framing {
    use std::io::{BufReader, Read};

    use super::Record;
    use crate::framing::{StreamConfig, StreamSplit};
    use crate::framing::{StreamFrame, Writer, frames};
    use crate::shared_tests::corpus::Tally;

    /// A reader that hands out its bytes in sizes a seeded generator draws,
    /// 1 to 97.
    struct Wobbly<'a> {
        bytes: &'a [u8],
        state: u64,
    }

    impl Read for Wobbly<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            let n = usize::try_from(self.state % 97).unwrap_or(0) + 1;
            let n = n.min(out.len()).min(self.bytes.len());
            out[..n].copy_from_slice(&self.bytes[..n]);
            self.bytes = &self.bytes[n..];
            Ok(n)
        }
    }

    /// Read sizes: the whole input, a byte, 7 and 4,096 bytes, and 0 for
    /// random sizes.
    pub(super) const SIZES: [usize; 5] = [usize::MAX, 1, 7, 4096, 0];

    /// The frames of `bytes` read `size` bytes at a time.
    pub(super) fn read(c: &StreamConfig, bytes: &[u8], size: usize) -> Vec<StreamFrame<Vec<u8>>> {
        if size == 0 {
            let wobbly = Wobbly {
                bytes,
                state: 0x9e37_79b9_7f4a_7c15,
            };
            frames(BufReader::with_capacity(128, wobbly), c)
                .map(Result::unwrap)
                .collect()
        } else {
            let size = size.min(bytes.len()).max(1);
            frames(BufReader::with_capacity(size, bytes), c)
                .map(Result::unwrap)
                .collect()
        }
    }

    /// The same frames with each oversize frame's length zeroed, for a
    /// comparison with records whose framed length isn't known here.
    fn unmeasured(frames: &[StreamFrame<Vec<u8>>]) -> Vec<StreamFrame<Vec<u8>>> {
        frames
            .iter()
            .cloned()
            .map(|f| match f {
                StreamFrame::Oversize { cut, head, .. } => {
                    StreamFrame::Oversize { len: 0, cut, head }
                }
                other => other,
            })
            .collect()
    }

    /// Where two runs of frames first differ, for a failure message.
    pub(super) fn apart(got: &[StreamFrame<Vec<u8>>], want: &[StreamFrame<Vec<u8>>]) -> String {
        let at = got
            .iter()
            .zip(want)
            .position(|(a, b)| a != b)
            .unwrap_or_else(|| got.len().min(want.len()));
        let show = |v: &[StreamFrame<Vec<u8>>]| match v.get(at) {
            Some(StreamFrame::Record(r)) => {
                String::from_utf8_lossy(&r[..r.len().min(120)]).into_owned()
            }
            other => format!("{other:?}"),
        };
        format!(
            "{} frames for {}, first apart at {at}: {:?} against {:?}",
            got.len(),
            want.len(),
            show(got),
            show(want)
        )
    }

    /// Write `records` framed for `split`, keeping those the writer takes,
    /// and read them back at every read size, at the default cap and at 64
    /// bytes, where a longer record is an oversize frame, reported with the
    /// same length at every read size.
    pub(super) fn round_trip(
        tally: &mut Tally,
        r: &Record<'_>,
        split: StreamSplit,
        records: &[&[u8]],
    ) {
        let c = StreamConfig {
            split,
            ..StreamConfig::default()
        };
        let mut writer = Writer::new(&c);
        let mut body = Vec::new();
        let kept: Vec<&[u8]> = records
            .iter()
            .copied()
            .filter(|record| writer.frame(record, &mut body).is_ok())
            .collect();
        writer.finish(&mut body);
        for max in [c.max_bytes, 64] {
            let mut c = c.clone();
            c.max_bytes = max;
            let want: Vec<StreamFrame<Vec<u8>>> = kept
                .iter()
                .map(|record| {
                    if record.len() > max {
                        StreamFrame::Oversize {
                            len: 0,
                            cut: false,
                            head: None,
                        }
                    } else {
                        StreamFrame::Record(record.to_vec())
                    }
                })
                .collect();
            let mut first: Option<Vec<StreamFrame<Vec<u8>>>> = None;
            for size in SIZES {
                let got = tally.caught("framing", r, || read(&c, &body, size));
                if let Some(got) = got {
                    if unmeasured(&got) != want {
                        let why = apart(&unmeasured(&got), &want);
                        tally.problem(
                            "framing",
                            r,
                            &format!("{split:?} capped at {max}, read {size} at a time: {why}"),
                        );
                    }
                    let whole = first.get_or_insert_with(|| got.clone());
                    if *whole != got {
                        let why = apart(&got, whole);
                        tally.problem(
                            "framing",
                            r,
                            &format!("{split:?} capped at {max}, read {size} at a time against the whole: {why}"),
                        );
                    }
                }
            }
        }
    }
}

#[cfg(all(feature = "framing", feature = "format-msgpack"))]
mod msgpack_framing;

/// Every real line file framed as LF lines, and its lines written as LF, NUL
/// and octet-counted streams, read back whole, a byte at a time, in 7 and
/// 4,096 byte reads and in random sizes: the same frames every time, and the
/// lines that were written. Real JSON records go the same way through the
/// three JSON splits.
#[cfg(feature = "framing")]
#[test]
fn framing_splits_real_streams_the_same_at_any_read_size() {
    use crate::framing::{StreamConfig, StreamSplit};
    let mut tally = Tally::default();
    let tags = [
        "syslog",
        "cef",
        "mixed",
        "access",
        "csv",
        "tsv",
        "prometheus",
        "naughty",
    ];
    let mut files = std::collections::BTreeSet::new();
    for_each_record_of(&tags, |r| {
        files.insert((r.source.to_owned(), r.file.to_owned()));
    });
    for (source, file) in files {
        let bytes = crate::shared_tests::corpus::file_bytes(&source, &file);
        let r = Record {
            source: &source,
            file: &file,
            line: 0,
            bytes: &bytes,
            unit: crate::shared_tests::corpus::Unit::File,
        };
        let lf = StreamConfig::default();
        let Some(whole) = tally.caught("framing", &r, || framing::read(&lf, &bytes, usize::MAX))
        else {
            continue;
        };
        tally.count("framing", &r, !whole.is_empty());
        for size in framing::SIZES {
            let got = tally.caught("framing", &r, || framing::read(&lf, &bytes, size));
            if let Some(got) = got
                && got != whole
            {
                let why = framing::apart(&got, &whole);
                tally.problem("framing", &r, &format!("read {size} at a time: {why}"));
            }
        }
        let lines: Vec<&[u8]> = crate::shared_tests::corpus::lines(&bytes)
            .map(|(_, l)| l)
            .collect();
        framing::round_trip(&mut tally, &r, StreamSplit::Lf, &lines);
        framing::round_trip(&mut tally, &r, StreamSplit::Nul, &lines);
        // Octet counting is RFC 6587's syslog framing, a count before a `<`, so the writer takes only lines with a PRI.
        framing::round_trip(&mut tally, &r, StreamSplit::OctetCounted, &lines);
    }
    let mut json: Vec<Vec<u8>> = Vec::new();
    for_each_record_of(&["json", "ndjson"], |r| {
        let value = r.bytes.trim_ascii();
        if serde_json::from_slice::<serde::de::IgnoredAny>(value).is_ok() {
            json.push(value.to_vec());
        }
    });
    let all: Vec<u8> = json.concat();
    let r = Record {
        source: "json and ndjson",
        file: "every record",
        line: 0,
        bytes: &all,
        unit: crate::shared_tests::corpus::Unit::File,
    };
    let records: Vec<&[u8]> = json.iter().map(Vec::as_slice).collect();
    assert!(records.len() > 50, "{} JSON records", records.len());
    for split in [
        StreamSplit::JsonConcat,
        StreamSplit::JsonSeq,
        StreamSplit::JsonArray,
    ] {
        framing::round_trip(&mut tally, &r, split, &records);
    }
    tally.scales_longest("framing", Join::LINES, |input| {
        let _ = framing::read(&StreamConfig::default(), input, 4096);
    });
    tally.finish("framing");
}

/// Every real XML document to JSON: the JSON reads, and a document
/// `roxmltree` reads is one grippo converts.
#[cfg(feature = "xml")]
#[test]
fn xml_to_json_reads_real_documents() {
    use crate::xml::{XmlConfig, to_json};
    let config = XmlConfig::default();
    let mut tally = Tally::default();
    for_each_record_of(&["xml", "xml-lines"], |r| {
        let Some(json) = tally.caught("xml::to_json", r, || to_json(r.bytes, &config)) else {
            return;
        };
        tally.count("xml::to_json", r, json.is_ok());
        if let Ok(json) = &json
            && serde_json::from_slice::<serde_json::Value>(json).is_err()
        {
            tally.problem("xml::to_json", r, "wrote JSON that doesn't read");
        }
        let well_formed =
            std::str::from_utf8(r.bytes).is_ok_and(|s| roxmltree::Document::parse(s).is_ok());
        if well_formed && json.is_err() {
            tally.problem(
                "xml::to_json",
                r,
                &format!("refused a document roxmltree reads: {json:?}"),
            );
        }
        for m in mutations(r.bytes) {
            let at = Record { bytes: &m, ..*r };
            tally.caught("xml::to_json", &at, || to_json(&m, &config));
        }
    });
    let wrapped = Join {
        open: b"<r>",
        sep: b"",
        close: b"</r>",
    };
    tally.scales_longest("xml::to_json", wrapped, |input| {
        let _ = to_json(input, &config);
    });
    tally.finish("xml::to_json");
}

/// Every real XML document with `trim_text` off: each text is the trimmed one
/// with white space around it, and the only key it adds is a white space `#text`.
/// It counts under `xml::to_json`, so it shares that test's floors.
#[cfg(feature = "xml")]
#[test]
fn xml_trim_text_off_adds_only_white_space_on_real_documents() {
    use crate::xml::{XmlConfig, to_json};
    use serde_json::Value as Json;
    /// An attribute's value is the same either way, and any other string is
    /// the trimmed one with white space around it.
    fn same(kept: &Json, trimmed: &Json, attribute: bool) -> bool {
        let space = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n');
        match (kept, trimmed) {
            (Json::String(k), Json::String(t)) if attribute => k == t,
            (Json::String(k), Json::String(t)) => k.trim_matches(space) == t,
            (Json::Array(k), Json::Array(t)) => {
                k.len() == t.len() && k.iter().zip(t).all(|(k, t)| same(k, t, false))
            }
            (Json::Object(k), Json::Object(t)) => {
                t.iter()
                    .all(|(key, t)| k.get(key).is_some_and(|k| same(k, t, key.starts_with('@'))))
                    && k.iter().all(|(key, k)| {
                        t.contains_key(key)
                            || (key == "#text"
                                && matches!(k, Json::String(s) if s.trim_matches(space).is_empty()))
                    })
            }
            (k, t) => k == t,
        }
    }
    let keep = XmlConfig {
        trim_text: false,
        ..XmlConfig::default()
    };
    let trim = XmlConfig::default();
    let mut tally = Tally::default();
    for_each_record_of(&["xml", "xml-lines"], |r| {
        let Some(kept) = tally.caught("xml::trim_text", r, || to_json(r.bytes, &keep)) else {
            return;
        };
        let trimmed = to_json(r.bytes, &trim);
        if kept.is_ok() != trimmed.is_ok() {
            tally.problem(
                "xml::trim_text",
                r,
                "one setting reads it and the other refuses",
            );
        }
        let (Ok(kept), Ok(trimmed)) = (kept, trimmed) else {
            return;
        };
        let (Ok(k), Ok(t)) = (
            serde_json::from_slice::<Json>(&kept),
            serde_json::from_slice::<Json>(&trimmed),
        ) else {
            tally.problem("xml::trim_text", r, "wrote JSON that doesn't read");
            return;
        };
        let agree = same(&k, &t, false);
        tally.count("xml::to_json", r, agree);
        if !agree {
            tally.problem("xml::trim_text", r, "kept text isn't the trimmed text");
        }
    });
    tally.finish("xml::trim_text");
}

/// The Public Suffix List's own test cases: each name's registrable domain
/// is the one the list's maintainers expect.
#[cfg(feature = "domain")]
#[test]
fn domain_split_passes_the_public_suffix_list_tests() {
    use crate::domain::{Case, split};
    let case = regex::Regex::new(r"^checkPublicSuffix\((null|'[^']*'), (null|'[^']*')\);").unwrap();
    let unquote = |s: &str| (s != "null").then(|| s.trim_matches('\'').to_owned());
    let mut tally = Tally::default();
    for_each_record("domain-psl", |r| {
        let Some(c) = std::str::from_utf8(r.bytes)
            .ok()
            .and_then(|l| case.captures(l))
        else {
            return;
        };
        let (Some(name), want) = (unquote(&c[1]), unquote(&c[2])) else {
            return;
        };
        let Some(got) = tally.caught("domain-psl", r, || {
            split(&name, Case::Fold).and_then(|d| d.registrable.map(str::to_ascii_lowercase))
        }) else {
            return;
        };
        tally.count("domain-psl", r, got == want);
        if got != want {
            tally.problem(
                "domain-psl",
                r,
                &format!("{name}: {got:?}, the list expects {want:?}"),
            );
        }
    });
    tally.scales_longest("domain-psl", Join::between(b"."), |input| {
        if let Ok(name) = std::str::from_utf8(input) {
            let _ = split(name, Case::Fold);
        }
    });
    tally.finish("domain-psl");
}
