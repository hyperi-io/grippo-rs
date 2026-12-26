// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/column_tests.rs
// Purpose:   Every parser into a sink of column vectors, held to the row output
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`Columns`] keeps a batch of records as one vector a field name. Each parser
//! writes the same lines into it and into [`Fields`], which must hold the same,
//! and its allocations into a sink that keeps nothing are held to
//! `column_allocs.tsv`.

#![cfg(feature = "full")]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;

use prost_reflect::prost::Message as _;
use prost_reflect::{DynamicMessage, SerializeOptions};
use serde_json::{Value as Settings, json};

use super::csv::{CsvConfig, CsvReader};
use super::w3c::W3c;
use crate::format::Formats;
use crate::shared_tests::corpus::{file_bytes, lines};
use crate::sub::core::number::{Number, NumberText};
use crate::sub::framing::frame::{OTLP_LOGS, otlp_pool};
use crate::sub::parser::parse::fields::within;
use crate::sub::parser::parse::{
    FieldSink, FieldValue, Fields, Hint, Parsed, Parser, PrefixStack, Resolve, SinkMark,
    walk_scopes,
};
use crate::sub::plan::plan::ParsePlan;

/// Where a value is kept in its column.
#[derive(Clone, Copy)]
enum Held {
    Bytes { start: usize, len: usize },
    Number(Number),
}

#[derive(Clone, Copy)]
struct Cell {
    row: usize,
    /// The value's place in its record, which orders it against the edges.
    seq: usize,
    hint: Hint,
    held: Held,
}

/// One field name's values over the batch. A record with no cell lacks the name.
#[derive(Default)]
struct Column {
    name: String,
    bytes: Vec<u8>,
    cells: Vec<Cell>,
}

/// A repeated element of `name` starting at value `seq` of record `row`.
struct Edge {
    row: usize,
    seq: usize,
    name: String,
}

#[derive(Default)]
struct Columns {
    cols: Vec<Column>,
    by_name: HashMap<String, usize>,
    edges: Vec<Edge>,
    /// The column of each value of the open record, in write order.
    open: Vec<usize>,
    prefixes: PrefixStack,
    rows: usize,
    /// The columns the batch held when the open record began.
    known: usize,
    /// Values that a rollback took back.
    taken_back: usize,
}

impl Columns {
    fn begin(&mut self) {
        self.open.clear();
        self.prefixes.clear();
        self.known = self.cols.len();
    }

    const fn commit(&mut self) {
        self.rows += 1;
    }

    fn abort(&mut self) {
        self.take_back(0);
        for column in self.cols.drain(self.known..) {
            self.by_name.remove(&column.name);
        }
    }

    fn take_back(&mut self, keep: usize) {
        while self.open.len() > keep {
            let Some(at) = self.open.pop() else { break };
            let column = &mut self.cols[at];
            if let Some(Cell {
                held: Held::Bytes { start, .. },
                ..
            }) = column.cells.pop()
            {
                column.bytes.truncate(start);
            }
        }
        let row = self.rows;
        while self
            .edges
            .last()
            .is_some_and(|e| e.row == row && e.seq >= keep)
        {
            self.edges.pop();
        }
    }

    /// Adds a cell to the column of `name`, its value made by `held`.
    fn push(&mut self, name: &str, hint: Hint, held: impl FnOnce(&mut Vec<u8>) -> Held) {
        let (by_name, columns) = (&mut self.by_name, &mut self.cols);
        let at = self.prefixes.with_full(name, |full| {
            if let Some(&at) = by_name.get(full) {
                return at;
            }
            by_name.insert(full.to_owned(), columns.len());
            columns.push(Column {
                name: full.to_owned(),
                ..Column::default()
            });
            columns.len() - 1
        });
        let column = &mut self.cols[at];
        let held = held(&mut column.bytes);
        column.cells.push(Cell {
            row: self.rows,
            seq: self.open.len(),
            hint,
            held,
        });
        self.open.push(at);
    }

    /// What record `row` holds, the open one when `row` is [`Self::rows`].
    fn row(&self, row: usize) -> Record {
        let mut items = Vec::new();
        for column in &self.cols {
            for cell in column.cells.iter().filter(|c| c.row == row) {
                let (bytes, number) = match cell.held {
                    Held::Bytes { start, len } => (column.bytes[start..start + len].to_vec(), None),
                    Held::Number(n) => (NumberText::new().write(n).to_vec(), Some(n)),
                };
                items.push((cell.seq, column.name.as_str(), (bytes, cell.hint, number)));
            }
        }
        let edges: Vec<(usize, &str)> = self
            .edges
            .iter()
            .filter(|e| e.row == row)
            .map(|e| (e.seq, e.name.as_str()))
            .collect();
        record(items, &edges)
    }
}

fn append(bytes: &mut Vec<u8>, fill: impl FnOnce(&mut Vec<u8>)) -> Held {
    let start = bytes.len();
    fill(bytes);
    let len = bytes.len() - start;
    Held::Bytes { start, len }
}

impl<'a> FieldSink<'a> for Columns {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        self.field_copy(name, &value.bytes, value.hint);
    }

    fn number(&mut self, name: &str, number: Number) {
        self.push(name, number.hint(), |_| Held::Number(number));
    }

    fn field_copy(&mut self, name: &str, value: &[u8], hint: Hint) {
        self.push(name, hint, |bytes| {
            append(bytes, |b| b.extend_from_slice(value))
        });
    }

    fn field_with(
        &mut self,
        name: &str,
        hint: Hint,
        _len_hint: usize,
        fill: &mut dyn FnMut(&mut Vec<u8>),
    ) {
        self.push(name, hint, |bytes| append(bytes, fill));
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.prefixes.push(prefix);
    }

    fn pop_prefix(&mut self) {
        self.prefixes.pop();
    }

    fn repeat(&mut self) {
        self.edges.push(Edge {
            row: self.rows,
            seq: self.open.len(),
            name: self.prefixes.current().to_owned(),
        });
    }

    fn mark(&self) -> SinkMark {
        SinkMark(self.open.len())
    }

    fn rollback(&mut self, mark: SinkMark) {
        self.taken_back += self.open.len().saturating_sub(mark.0);
        self.take_back(mark.0);
    }
}

type Value = (Vec<u8>, Hint, Option<Number>);

/// One record as both sides give it.
#[derive(Debug, Default, PartialEq)]
struct Record {
    /// Each name's values in order.
    names: BTreeMap<String, Vec<Value>>,
    /// For each repeated name, the names and values of each element in turn.
    elements: BTreeMap<String, Vec<Vec<(String, Vec<u8>)>>>,
}

/// `items` as (place, name, value) and `edges` as (place, name). An element
/// runs to the next edge of its name or one above it, and one with no value
/// isn't told apart from none.
fn record(mut items: Vec<(usize, &str, Value)>, edges: &[(usize, &str)]) -> Record {
    let mut out = Record::default();
    for (_, name, value) in &items {
        let values = out.names.entry((*name).to_owned()).or_default();
        values.push(value.clone());
    }
    items.sort_by_key(|&(at, ..)| at);
    for &(_, repeated) in edges {
        let mut elements: BTreeMap<usize, Vec<(String, Vec<u8>)>> = BTreeMap::new();
        for (at, name, value) in items.iter().filter(|i| within(i.1, repeated)) {
            let element = edges
                .iter()
                .filter(|(start, edge)| start <= at && within(repeated, edge))
                .count();
            let held = elements.entry(element).or_default();
            held.push(((*name).to_owned(), value.0.clone()));
        }
        if elements.len() > 1 {
            let elements = elements.into_values().collect();
            out.elements.insert(repeated.to_owned(), elements);
        }
    }
    out
}

/// What the row output holds.
fn of_fields(fields: &Fields<'_>) -> Record {
    let items = (0..fields.len())
        .map(|i| {
            let value = fields.value_at(i).expect("a field");
            let name = fields.name_at(i).expect("a name");
            let value = (value.bytes.to_vec(), value.hint, fields.number_at(i));
            (i, name, value)
        })
        .collect();
    let starts = fields.repeat_starts();
    let edges: Vec<(usize, &str)> = starts.iter().map(|&(at, name, _)| (at, name)).collect();
    record(items, &edges)
}

/// What reads a line into a sink.
enum Reader {
    Parser(Arc<dyn Parser>),
    Plan(Box<ParsePlan>),
    W3c(RefCell<W3c>),
    Csv(Box<CsvReader>),
}

impl Reader {
    /// Reads `input`: whether its record is kept, and what the call answered,
    /// the body's range and any decoded bytes included.
    fn read<'a>(&self, input: &'a [u8], out: &mut dyn FieldSink<'a>) -> (bool, String) {
        match self {
            Self::Parser(parser) => {
                let got = parser.parse(input, out);
                let kept = !matches!(got, Ok(Parsed::NoMatch) | Err(_));
                (kept, format!("{got:?}"))
            }
            Self::Plan(plan) => (true, format!("{:?}", plan.parse(input, out))),
            Self::W3c(reader) => {
                let got = reader.borrow_mut().line(input, out);
                (got.is_ok(), format!("{got:?}"))
            }
            Self::Csv(reader) => {
                let got = reader.parse(input, out);
                let kept = !matches!(got, Ok(Parsed::NoMatch) | Err(_));
                (kept, format!("{got:?}"))
            }
        }
    }

    /// [`Self::read`] with the answer dropped, so nothing is allocated for it.
    fn run<'a>(&self, input: &'a [u8], out: &mut dyn FieldSink<'a>) {
        match self {
            Self::Parser(parser) => drop(parser.parse(input, out)),
            Self::Plan(plan) => drop(plan.parse(input, out)),
            Self::W3c(reader) => drop(reader.borrow_mut().line(input, out)),
            Self::Csv(reader) => drop(reader.parse(input, out)),
        }
    }

    fn restart(&self) {
        if let Self::W3c(reader) = self {
            *reader.borrow_mut() = W3c::new();
        }
    }
}

/// `batch` read into rows and into one [`Columns`], held to each other line by
/// line and again once the batch is whole. Returns the columns and the number
/// of records not kept.
fn agree(name: &str, reader: &Reader, batch: &[Vec<u8>]) -> (Columns, usize) {
    let mut columns = Columns::default();
    let mut want = Vec::new();
    reader.restart();
    let rows: Vec<(Fields<'_>, (bool, String))> = batch
        .iter()
        .map(|line| {
            let mut fields = Fields::new();
            let said = reader.read(line, &mut fields);
            (fields, said)
        })
        .collect();
    reader.restart();
    for (at, (line, (fields, said))) in batch.iter().zip(rows).enumerate() {
        let shown = String::from_utf8_lossy(&line[..line.len().min(200)]);
        columns.begin();
        let got = reader.read(line, &mut columns);
        assert_eq!(got, said, "{name} line {at}: {shown}");
        let row = of_fields(&fields);
        assert_eq!(columns.row(columns.rows), row, "{name} line {at}: {shown}");
        if got.0 {
            columns.commit();
            want.push(row);
        } else {
            columns.abort();
        }
    }
    for (at, row) in want.iter().enumerate() {
        assert_eq!(&columns.row(at), row, "{name} record {at} after the batch");
    }
    let names: BTreeSet<&str> = want
        .iter()
        .flat_map(|r| r.names.keys().map(String::as_str))
        .collect();
    let held: BTreeSet<&str> = columns
        .cols
        .iter()
        .filter(|c| !c.cells.is_empty())
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(held, names, "{name}: the column names");
    let cells = columns.cols.iter().flat_map(|c| &c.cells);
    assert!(cells.into_iter().all(|c| c.row < columns.rows), "{name}");
    (columns, batch.len() - want.len())
}

/// One parser and the lines it reads.
struct Case {
    name: String,
    reader: Reader,
    lines: Vec<Vec<u8>>,
}

/// Up to 40 lines of a committed corpus file.
fn corpus(source: &str, path: &str) -> Vec<Vec<u8>> {
    let bytes = file_bytes(source, path);
    lines(&bytes).take(40).map(|(_, l)| l.to_vec()).collect()
}

fn files(source: &str, paths: &[&str]) -> Vec<Vec<u8>> {
    paths.iter().map(|p| file_bytes(source, p)).collect()
}

fn inline(rows: &[&[u8]]) -> Vec<Vec<u8>> {
    rows.iter().map(|r| r.to_vec()).collect()
}

/// `text` as the stock decoder `codec` takes it.
fn encoded(codec: &str, text: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let units = || {
        String::from_utf8_lossy(text)
            .encode_utf16()
            .collect::<Vec<u16>>()
    };
    match codec {
        "base64" | "base64url" => {
            use base64::Engine as _;
            use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
            let engine = if codec == "base64" {
                STANDARD_NO_PAD
            } else {
                URL_SAFE_NO_PAD
            };
            engine.encode(text).into_bytes()
        }
        "hex" => text
            .iter()
            .flat_map(|b| format!("{b:02x}").into_bytes())
            .collect(),
        "gzip" => {
            let level = flate2::Compression::default();
            let mut e = flate2::write::GzEncoder::new(Vec::new(), level);
            e.write_all(text).expect("writes");
            e.finish().expect("gzip")
        }
        "zlib" => {
            let level = flate2::Compression::default();
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), level);
            e.write_all(text).expect("writes");
            e.finish().expect("zlib")
        }
        "zstd" => zstd::stream::encode_all(text, 3).expect("zstd"),
        "snappy" => {
            let mut e = snap::write::FrameEncoder::new(Vec::new());
            e.write_all(text).expect("writes");
            e.into_inner().expect("snappy")
        }
        "snappy_raw" => snap::raw::Encoder::new()
            .compress_vec(text)
            .expect("snappy"),
        "utf16le" => units().iter().flat_map(|u| u.to_le_bytes()).collect(),
        "utf16be" => units().iter().flat_map(|u| u.to_be_bytes()).collect(),
        "rsyslog" => [text, b"#011tab"].concat(),
        _ => text.to_vec(),
    }
}

/// The OTLP/JSON test export as `LogsData` protobuf, and again with 64-bit
/// attributes past 2^53.
fn otlp() -> Vec<Vec<u8>> {
    let desc = otlp_pool()
        .get_message_by_name("opentelemetry.proto.logs.v1.LogsData")
        .expect("LogsData");
    let json = file_bytes("otlp-examples", "examples/logs.json");
    let mut source = serde_json::Deserializer::from_slice(&json);
    let message = DynamicMessage::deserialize(desc.clone(), &mut source).expect("the export");
    let options = SerializeOptions::new().stringify_64_bit_integers(true);
    let mut json = message
        .serialize_with_options(serde_json::value::Serializer, &options)
        .expect("serialises");
    json["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["attributes"] = json!([
        {"key": "wide", "value": {"intValue": "9223372036854775807"}},
        {"key": "wide", "value": {"intValue": "-9007199254740993"}},
    ]);
    let wide = DynamicMessage::deserialize(desc, json).expect("the wide export");
    vec![message.encode_to_vec(), wide.encode_to_vec()]
}

/// The settings and lines of the stock registry's parser `name`.
#[allow(clippy::literal_string_with_formatting_args, reason = "grok syntax")]
fn registry_case(name: &str) -> Option<(Option<Settings>, Vec<Vec<u8>>)> {
    let syslog = || corpus("logtriage", "samples/auth-log/benign/authlog_normal.log");
    let access = || {
        corpus(
            "logtriage",
            "samples/nginx/benign/nginx_normal_browsing.log",
        )
    };
    let http = || {
        files(
            "jc",
            &[
                "tests/fixtures/generic/http_headers--example-com.out",
                "tests/fixtures/generic/http_headers--google-com.out",
            ],
        )
    };
    let urls = || {
        inline(&[
            b"https://u:p@example.org:8443/a%20b/c?q=1&q=2&flag#top",
            b"/search?x=%ff&y=&=z",
            b"a=1&a=2&b=%e2%82%ac+c",
        ])
    };
    let lines = match name {
        "syslog" | "syslog_nopri" => syslog(),
        "cef" => corpus("logtriage", "samples/cef/benign/cef_firewall_normal.log"),
        // The corpus lines open with a syslog header, which isn't LEEF's.
        "leef" => corpus("logtriage", "samples/leef/benign/leef_normal_events.log")
            .into_iter()
            .filter_map(|l| {
                let at = l.windows(5).position(|w| w == b"LEEF:")?;
                Some(l[at..].to_vec())
            })
            .collect(),
        "cri" => inline(&[
            b"2024-04-13T07:59:37.505201-05:00 stdout F standalone crio line",
            b"2024-04-13T07:59:37.505201Z stderr P partial \xff line",
        ]),
        "kv" => [
            corpus("logtriage", "samples/fortigate/benign/fortigate_normal.log"),
            inline(&[b"a=1 a=2 b= c=\"q \\\"x\\\"\" d=\xfe\xff"]),
        ]
        .concat(),
        "ndjson" => [
            corpus("own-nginx", "access.json"),
            inline(&[
                br#"{"n":9223372036854775807,"f":1.5,"e":"","z":null,"a":[{"x":1},{"y":[2,3]}]}"#,
                br#"{"k":1,"k":2,"a.b":{"c":"\u00e9\n"},"u":18446744073709551615}"#,
            ]),
        ]
        .concat(),
        "gelf" => inline(&[
            br#"{"version":"1.1","host":"a","short_message":"x","_n":9007199254740993,"_o":{"p":1}}"#,
            br#"{"version":"1.1","host":"b","short_message":"y","level":3,"timestamp":1.5}"#,
        ]),
        "hec" => corpus("lab-hec", "hec-b-fields-single.ndjson"),
        "beats" => corpus("lab-beats", "filebeat-run1-default.ndjson"),
        "xml" => [
            corpus("logtriage", "samples/evtx/benign/windows_normal_logons.xml"),
            files("jc", &["tests/fixtures/generic/xml-cd_catalog.xml"]),
            inline(&[b"<r><a k=\"1\"><x>1</x></a><a><y>2</y></a><a/><b>t</b></r>"]),
        ]
        .concat(),
        "csv" => [
            corpus("logtriage", "samples/panos/benign/panos_normal_traffic.log"),
            inline(&[b"a,\"b \"\"c\"\"\",,\xff"]),
        ]
        .concat(),
        "dissect" | "grok" => access(),
        "ini" | "properties" => files("jc", &["tests/fixtures/generic/ini-mariadb.ini"]),
        "dotenv" => inline(&[b"A=1\nB=\"two words\"\nA=3\n", b"export C='x'\n"]),
        "http" => http(),
        // A header block is a message with no first line.
        "headers" => http()
            .into_iter()
            .filter_map(|m| {
                let at = m.iter().position(|&b| b == b'\n')?;
                Some(m[at + 1..].to_vec())
            })
            .collect(),
        "aws_alb" => corpus("logtriage", "samples/aws-alb/benign/alb_normal.log"),
        "aws_s3" => corpus(
            "logtriage",
            "samples/aws-s3-access/benign/s3_access_normal.log",
        ),
        "aws_vpc_flow" => corpus("logtriage", "samples/vpc-flow/benign/vpc_flow_benign.log"),
        // The NLB and ELB records are AWS's examples, edited:
        // <https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-access-logs.html>
        // and <https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/access-log-collection.html>.
        "aws_nlb" => inline(&[
            b"tls 2.0 2018-12-20T02:59:40 net/nlb/c6e7 g3d4 72.21.218.154:51341 172.100.100.185:443 5 2 98 246 - arn:aws:acm:us-east-2:1:certificate/2a - ECDHE tlsv12 - my-nlb.elb.amazonaws.com - - - 2018-12-20T02:59:30",
        ]),
        "aws_elb" => inline(&[
            b"2015-05-13T23:39:43.945958Z my-elb 192.168.131.39:2817 10.0.0.1:80 0.000073 0.001048 0.000057 200 200 0 29 \"GET http://www.example.com:80/ HTTP/1.1\" \"curl/7.38.0\" - -",
        ]),
        "uri" | "query" => urls(),
        "otlp" | "protobuf" => otlp(),
        "base64" | "base64url" | "hex" | "gzip" | "zlib" | "zstd" | "snappy" | "snappy_raw"
        | "utf8" | "utf16le" | "utf16be" | "charset" | "charset:windows-1252" | "rsyslog" => {
            // The last encodes to the two symbols the base64 alphabets differ in.
            let lines = syslog().into_iter().take(7).chain([b"ab?ab>".to_vec()]);
            lines.map(|l| encoded(name, &l)).collect()
        }
        _ => return None,
    };
    let settings = match name {
        "dissect" => Some(json!({
            "pattern": "%{ip} %{} %{user} [%{ts} %{+ts}] \"%{method} %{path} %{}\" %{status} %{rest}"
        })),
        "grok" => Some(json!({
            "patterns": ["%{NOTSPACE:ip} %{NOTSPACE:w} %{NOTSPACE:w} \\[%{HTTPDATE:ts}\\] \"%{WORD:verb} %{NOTSPACE:path} [^\"]*\" %{INT:status:int} %{INT:bytes:int}"]
        })),
        "protobuf" => {
            use base64::Engine as _;
            let set = base64::engine::general_purpose::STANDARD.encode(OTLP_LOGS);
            let message = "opentelemetry.proto.logs.v1.LogsData";
            Some(json!({"descriptors": set, "message": message}))
        }
        "otlp" => Some(json!({"message": "opentelemetry.proto.logs.v1.LogsData"})),
        "charset" => Some(json!({"charset": "windows-1252"})),
        _ => None,
    };
    Some((settings, lines))
}

/// The parsers and readers the stock registry doesn't hold.
fn unregistered() -> Vec<Case> {
    let parser = |name: &str, parser: Arc<dyn Parser>, lines| Case {
        name: name.to_owned(),
        reader: Reader::Parser(parser),
        lines,
    };
    let packed = file_bytes("fluent-bit-msgpack", "tests/internal/data/mp/apache_10k.mp");
    let mut rest = packed.as_slice();
    let mut packed: Vec<Vec<u8>> = (0..20)
        .map(|_| {
            let from = rest;
            rmpv::decode::read_value_ref(&mut rest).expect("a record");
            from[..from.len() - rest.len()].to_vec()
        })
        .collect();
    // An array of a `u64` and an `i64` at their ends.
    let ends = [u64::MAX.to_be_bytes(), i64::MIN.to_be_bytes()];
    packed.push([&[0x92, 0xcf][..], &ends[0], &[0xd3], &ends[1]].concat());
    // nginx's `combined` format: <https://nginx.org/en/docs/http/ngx_http_log_module.html>.
    let combined = r#"$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent""#;
    let header = ["name", "size, kb", "name"].map(str::to_owned).to_vec();
    let csv = CsvConfig {
        header,
        ..CsvConfig::default()
    };
    let toml = [
        "tests/valid/array/array-subtables.toml",
        "tests/valid/integer/long.toml",
        "tests/valid/datetime/datetime.toml",
        "tests/valid/inline-table/inline-table.toml",
    ];
    let yaml = [
        files(
            "yaml-test-suite",
            &["229Q/in.yaml", "26DV/in.yaml", "7BUB/in.yaml"],
        ),
        inline(&[b"a: 9223372036854775807\nb: [{c: 1}, {d: 2}]\n"]),
    ]
    .concat();
    let metrics = [
        "tests/testdata/parsers/simple_histogram/metrics",
        "tests/testdata/parsers/label_escaping/metrics",
        "tests/testdata/parsers/histogram_exemplars/metrics",
    ];
    let metrics = metrics
        .iter()
        .flat_map(|p| corpus("openmetrics-tests", p))
        .collect();
    vec![
        parser("msgpack", Arc::new(super::msgpack::Msgpack::new()), packed),
        parser(
            "toml",
            Arc::new(super::toml::Toml::new()),
            files("toml-test", &toml),
        ),
        parser("yaml", Arc::new(super::yaml::Yaml::new()), yaml),
        parser(
            "prometheus",
            Arc::new(super::prometheus::Prometheus::new()),
            metrics,
        ),
        parser(
            "nginx",
            Arc::new(super::access::nginx(combined).expect("a format")),
            corpus(
                "logtriage",
                "samples/nginx/benign/nginx_normal_browsing.log",
            ),
        ),
        parser(
            "logfmt",
            Arc::new(super::kv::Kv::logfmt()),
            corpus("logalize", "testlogs/grafana.log"),
        ),
        Case {
            name: "w3c".to_owned(),
            reader: Reader::W3c(RefCell::new(W3c::new())),
            lines: corpus("logtriage", "samples/iis/malicious/iis_attack.log"),
        },
        Case {
            name: "csv-reader".to_owned(),
            reader: Reader::Csv(Box::new(CsvReader::from_config(&csv).expect("a reader"))),
            lines: inline(&[b"a,1,b", b"c,2", b"\"d\"\"\",3,\xff"]),
        },
    ]
}

/// Every case, each with a record cut short, one with a stray byte and one
/// that is no format's among its own lines.
fn cases() -> Vec<Case> {
    let formats = Formats::stock();
    let mut unsampled = Vec::new();
    let mut all = Vec::new();
    for name in formats.formats() {
        let Some((settings, lines)) = registry_case(name) else {
            unsampled.push(name);
            continue;
        };
        let parser = formats
            .resolve(name, settings.as_ref())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        all.push(Case {
            name: name.to_owned(),
            reader: Reader::Parser(parser),
            lines,
        });
    }
    assert!(
        unsampled.is_empty(),
        "stock parsers with no sample: {unsampled:?}"
    );
    all.extend(unregistered());
    for case in &mut all {
        let first = case.lines[0].clone();
        let mut stray = first.clone();
        stray.insert(stray.len() / 2, 0xff);
        let cut = first[..first.len() * 2 / 3].to_vec();
        let at = case.lines.len() / 2;
        case.lines
            .splice(at..at, [cut, b"\x00\x01 {<\"".to_vec(), stray]);
    }
    all
}

#[test]
fn every_parser_writes_columns_that_hold_what_its_rows_hold() {
    let (mut dropped, mut wide) = (0, 0);
    let mut wrote_nothing = Vec::new();
    for case in cases() {
        let (columns, lost) = agree(&case.name, &case.reader, &case.lines);
        dropped += lost;
        wide += columns
            .cols
            .iter()
            .flat_map(|c| &c.cells)
            .filter(|c| match c.held {
                Held::Number(Number::Int(n)) => n.unsigned_abs() > 1 << 53,
                Held::Number(Number::UInt(_)) => true,
                _ => false,
            })
            .count();
        let decodes = matches!(&case.reader, Reader::Parser(p) if p.decodes());
        if !decodes && columns.cols.iter().all(|c| c.cells.is_empty()) {
            wrote_nothing.push(case.name);
        }
    }
    assert!(wrote_nothing.is_empty(), "no field from {wrote_nothing:?}");
    assert!(dropped > 0, "no record was left out");
    assert!(wide >= 3, "{wide} native integers past 2^53");
}

#[test]
fn chains_write_columns_that_hold_what_their_rows_hold() {
    let formats = Formats::stock();
    let lines = [
        corpus("logtriage", "samples/auth-log/benign/authlog_normal.log"),
        corpus("logtriage", "samples/cef/benign/cef_firewall_normal.log"),
        inline(&[
            b"<13>Nov  6 08:01:02 fw01 CEF:0|Acme|Wall|1|100|blocked|7|src=10.1.2.3 act=deny",
            br#"{"events":["CEF:0|A|G|1|1|one|5|x=1","CEF:0|A|G|1|2|two|5|x=2"]}"#,
            br#"{"a":1,"b":[1,2],"c":{"d":2"#,
            b"<r><a>1</a><b x=\"2\">",
            b"a=1 b=2",
            b"",
        ]),
    ]
    .concat();
    let mut taken_back = 0;
    for chain in [
        "auto*",
        "syslog > cef",
        "ndjson > each:cef",
        "(ndjson, kv)",
        "(xml, cef, kv)",
    ] {
        let plan = ParsePlan::from_chain(chain, &formats).expect("a chain");
        let (columns, _) = agree(chain, &Reader::Plan(Box::new(plan)), &lines);
        taken_back += columns.taken_back;
    }
    assert!(taken_back > 0, "no chain rolled a parser back");
}

#[test]
fn a_nested_rollback_and_repeated_scopes_match_the_rows() {
    let mut fields = Fields::new();
    let mut columns = Columns::default();
    columns.begin();
    for sink in [&mut fields as &mut dyn FieldSink<'static>, &mut columns] {
        walk_scopes(sink);
        let outer = sink.mark();
        sink.field("kept", FieldValue::borrowed(b"no", Hint::Text));
        walk_scopes(sink);
        let inner = sink.mark();
        walk_scopes(sink);
        sink.rollback(inner);
        sink.rollback(outer);
        sink.number("n", Number::UInt(u64::MAX));
    }
    assert_eq!(columns.row(0), of_fields(&fields));
    assert!(!columns.row(0).elements.is_empty());
}

/// A sink that keeps nothing, so what is counted is the parser's own.
#[derive(Default)]
struct Nothing {
    written: usize,
    buffer: Vec<u8>,
}

impl<'a> FieldSink<'a> for Nothing {
    fn field(&mut self, _name: &str, _value: FieldValue<'a>) {
        self.written += 1;
    }

    fn number(&mut self, _name: &str, _number: Number) {
        self.written += 1;
    }

    fn field_copy(&mut self, _name: &str, _bytes: &[u8], _hint: Hint) {
        self.written += 1;
    }

    fn field_with(
        &mut self,
        _name: &str,
        _hint: Hint,
        _len_hint: usize,
        fill: &mut dyn FnMut(&mut Vec<u8>),
    ) {
        self.buffer.clear();
        fill(&mut self.buffer);
        self.written += 1;
    }

    fn push_prefix(&mut self, _prefix: &str) {}

    fn pop_prefix(&mut self) {}

    fn mark(&self) -> SinkMark {
        SinkMark(self.written)
    }

    fn rollback(&mut self, mark: SinkMark) {
        self.written = mark.0;
    }
}

/// The fields each parser writes over its lines, and the allocation calls it makes, as measured.
const ALLOCS: &str = include_str!("column_allocs.tsv");

#[test]
fn each_parser_writes_its_rows_fields_in_no_more_allocations() {
    let mut rows: BTreeMap<&str, (usize, usize)> = ALLOCS
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let mut columns = l.split('\t');
            let name = columns.next().expect("a name");
            let fields: usize = columns.next().expect("fields").parse().expect("a count");
            let (n, aarch64) = (columns.next().expect("a count"), columns.next());
            let n = aarch64
                .filter(|_| cfg!(target_arch = "aarch64"))
                .unwrap_or(n);
            (name, (fields, n.parse().expect("a count")))
        })
        .collect();
    let mut measured = String::new();
    let mut over = Vec::new();
    for case in cases() {
        let mut sink = Nothing::default();
        let (mut calls, mut fields) = (0, 0);
        // The first pass grows what a parser and the sink keep between lines.
        for _ in 0..2 {
            sink.written = 0;
            case.reader.restart();
            let pass = || {
                for line in &case.lines {
                    case.reader.run(line, &mut sink);
                }
            };
            ((), calls) = grippo_testkit::alloc::calls_by(pass);
            fields = sink.written;
        }
        writeln!(measured, "{}\t{fields}\t{calls}", case.name).expect("writes");
        match rows.remove(case.name.as_str()) {
            Some((want, row)) if fields == want && calls <= row => {}
            row => over.push(format!(
                "{}: {fields} fields, {calls} allocations, row {row:?}",
                case.name
            )),
        }
    }
    over.extend(rows.keys().map(|n| format!("{n}: a row with no parser")));
    assert!(over.is_empty(), "{over:#?}\nmeasured:\n{measured}");
}
