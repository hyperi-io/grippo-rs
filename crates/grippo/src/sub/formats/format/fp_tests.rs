// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/fp_tests.rs
// Purpose:   Every stock parser's false-positive estimate: the count and the coverage
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![cfg(all(
    feature = "format-syslog",
    feature = "format-ndjson",
    feature = "format-gelf",
    feature = "format-hec",
    feature = "format-beats",
    feature = "format-cef",
    feature = "format-leef",
    feature = "format-cri",
    feature = "format-kv",
    feature = "format-xml"
))]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::sub::core::fp::{self, Method};
use crate::sub::parser::parse::{Fields, Parsed, Parser, Parsers};
use crate::sub::plan::plan::{ParsePlan, Trace, TraceEvent};
use grippo_testkit::fp::{self as count, CorpusSet, Counts, Decisions, Item, Row, Shares};

use crate::sub::formats::format;

/// The outer formats a line file of the corpus can name. A label needs a
/// `&'static str`, and these are all of them.
const FORMATS: &[&str] = &[
    "syslog",
    "zeek",
    "csv",
    "access",
    "text",
    "cef",
    "prometheus",
    "kv",
    "alb",
    "s3",
    "w3c",
    "vpc-flow",
    "cri",
    "xml",
    "ndjson",
    "hec",
    "beats",
];

/// The formats each stock parser names. A parser takes a line right when its
/// format is one of these.
const NAMES: &[(&str, &[&str])] = &[
    ("beats", &["beats"]),
    ("cef", &["cef"]),
    ("cri", &["cri"]),
    ("gelf", &["gelf"]),
    ("hec", &["hec"]),
    ("kv", &["kv"]),
    ("leef", &["leef"]),
    ("ndjson", &["ndjson", "hec", "beats"]),
    ("syslog", &["syslog"]),
    ("syslog_nopri", &["syslog"]),
    ("xml", &["xml"]),
];

/// One clause of a judged reason with its evidence: inputs with whether the
/// parser takes each. [`built`] and [`capped`] add rows a fixed byte string
/// can't hold, by clause.
type Clause = (&'static str, &'static [(&'static [u8], bool)]);

/// The figure of a stock parser the corpus can't count, with its reason as
/// clauses, each proven by its evidence. The note is the clauses joined.
type Judged = (&'static str, u8, &'static [Clause]);

/// The 10 bytes a framed snappy stream opens with.
const SNAPPY_ID: &[u8] = b"\xff\x06\x00\x00sNaPpY";

const JUDGED: &[Judged] = &[
    (
        "gelf",
        5,
        &[(
            "any JSON object with `version`, `short_message` and a `host` string with something in it",
            &[
                (br#"{"version":"1.1","host":"a","short_message":"x"}"#, true),
                (br#"{"version":"1.1","short_message":"x"}"#, false),
                (br#"{"version":"1.1","host":"","short_message":"x"}"#, false),
                (br#"{"version":"1.1","host":"a"}"#, false),
                (
                    br#"[{"version":"1.1","host":"a","short_message":"x"}]"#,
                    false,
                ),
            ],
        )],
    ),
    (
        "leef",
        1,
        &[
            (
                "a line starting `LEEF:` with five `|`-ended header fields",
                &[
                    (b"LEEF:1.0|Vendor|Product|1.0|id|k=v", true),
                    (b"LEEF:1.0|V|P|1", false),
                    (b"x LEEF:1.0|V|P|1.0|id|k=v", false),
                ],
            ),
            (
                "and at version 2.0, attributes or a separator field after them",
                &[
                    (b"LEEF:2.0|V|P|1|E|a=1\tb=2", true),
                    (b"LEEF:2.0|V|P|1|E|^|a=1^b=2", true),
                    (b"LEEF:2.0|V|P|1|E|", false),
                    (b"LEEF:2.0|V|P|1|E|ab|a=1", false),
                ],
            ),
        ],
    ),
    (
        "base64",
        100,
        &[
            (
                "decodes the base64 alphabet, so a match says nothing of what the bytes were",
                &[
                    (b"aGVsbG8=", true),
                    (b"+/09AZaz", true),
                    (b"a$bc", false),
                    (b"ab-_", false),
                ],
            ),
            (
                "with padding optional or partial",
                &[
                    (b"aQ", true),
                    (b"aQ=", true),
                    (b"aQ==", true),
                    (b"aGk", true),
                    (b"aGk=", true),
                    (b"aGk==", false),
                    (b"abcd=", false),
                ],
            ),
            (
                "but not a lone trailing symbol",
                &[(b"abcd", true), (b"abcde", false), (b"a===", false)],
            ),
            (
                "or bits left over in the last symbol",
                &[
                    (b"aQ==", true),
                    (b"aGk", true),
                    (b"ab==", false),
                    (b"aGl", false),
                ],
            ),
        ],
    ),
    (
        "base64url",
        100,
        &[(
            "decodes the URL-safe base64 alphabet",
            &[(b"-_09AZaz", true), (b"ab+/", false)],
        )],
    ),
    (
        "hex",
        100,
        &[(
            "decodes any even run of hex digits",
            &[
                (b"deadbeef", true),
                (b"09afAF", true),
                (b"abc", false),
                (b"xy", false),
            ],
        )],
    ),
    (
        "gzip",
        1,
        &[
            (
                "one or more gzip members, each opening with the 3-byte magic",
                &[(b"\x1f\x8c\x08", false)],
            ),
            (
                "each a deflate stream that decodes whole, with nothing after the last",
                &[(b"\x1f\x8b\x08not a stream", false)],
            ),
            ("and a CRC-32 and length that must match", &[]),
        ],
    ),
    (
        "zlib",
        5,
        &[
            (
                "a 2-byte header whose check bits hold",
                &[(b"\x78\x9d", false)],
            ),
            (
                "a deflate stream that decodes whole with nothing after it",
                &[(b"\x78\x9cnot a stream", false)],
            ),
            ("and an Adler-32 that must match", &[]),
        ],
    ),
    (
        "zstd",
        1,
        &[
            ("the 4-byte magic", &[(b"\x28\xb5\x2f\xfc", false)]),
            (
                "frames that decode whole with nothing after them",
                &[(b"\x28\xb5\x2f\xfdnot a frame", false)],
            ),
            (
                "and the content checksum checked where a frame carries one",
                &[],
            ),
        ],
    ),
    (
        "snappy",
        1,
        &[
            (
                "the 10-byte stream identifier, which alone is a whole stream",
                &[(SNAPPY_ID, true), (b"sNaPpY then text", false)],
            ),
            ("data chunks whose CRC-32C must match", &[]),
            (
                "padding and skippable chunks with their payload unchecked",
                &[
                    (b"\xff\x06\x00\x00sNaPpY\xfe\x02\x00\x00\x00\x00", true),
                    (b"\xff\x06\x00\x00sNaPpY\xfe\x02\x00\x00\x01\x02", true),
                    (b"\xff\x06\x00\x00sNaPpY\x80\x02\x00\x00\x01\x02", true),
                    (b"\xff\x06\x00\x00sNaPpY\x02\x02\x00\x00\x01\x02", false),
                ],
            ),
            (
                "and every chunk as long as its length says",
                &[
                    (b"\xff\x06\x00\x00sNaPpY\x80\x02\x00\x00\x01\x02", true),
                    (b"\xff\x06\x00\x00sNaPpY\x80\x04\x00\x00\x01\x02", false),
                    (b"\xff\x06\x00\x00sNaPpY\xfe\x04\x00\x00\x00\x00", false),
                    (b"\xff\x06\x00\x00sNaPpY\xfe\x02", false),
                ],
            ),
        ],
    ),
    (
        "snappy_raw",
        50,
        &[(
            "a length then raw blocks that must decode to exactly that length, with no magic number or checksum, so a changed literal still decodes",
            &[(b"\x02\x04hi", true)],
        )],
    ),
    (
        "utf8",
        100,
        &[(
            "takes any bytes, invalid UTF-8 included, up to a cap on the decoded output",
            &[(b"plain text", true), (b"\xff", true)],
        )],
    ),
    (
        "utf16le",
        100,
        &[(
            "takes any run of bytes, an odd one included, up to a cap on the decoded output",
            &[(b"ab", true), (b"abc", true)],
        )],
    ),
    (
        "utf16be",
        100,
        &[(
            "takes any run of bytes, an odd one included, up to a cap on the decoded output",
            &[(b"ab", true), (b"abc", true)],
        )],
    ),
    (
        "charset:windows-1252",
        100,
        &[(
            "takes any bytes of the code page up to a cap on the decoded output",
            &[(b"caf\xe9", true), (b"plain", true)],
        )],
    ),
    (
        "rsyslog",
        100,
        &[(
            "unescapes any text up to a cap on the decoded output",
            &[(b"plain", true), (b"tab#011here", true)],
        )],
    ),
];

/// The note of a judged row: its clauses, joined.
fn note(clauses: &[Clause]) -> String {
    clauses
        .iter()
        .map(|(text, _)| *text)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Evidence an encoder builds at test time, by clause: a valid frame for
/// each, and for each clause the break it is about, keeping the whole magic
/// or stream identifier where the break is past it.
#[cfg(all(
    feature = "decode-base64",
    feature = "decode-hex",
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy",
    feature = "decode-text",
    feature = "decode-rsyslog"
))]
fn built(name: &str) -> Vec<(usize, Vec<u8>, bool)> {
    use std::io::Write as _;
    let text = b"hello hello hello hello";
    let flip = |v: &[u8], at: usize| {
        let mut v = v.to_vec();
        v[at] ^= 0x55;
        v
    };
    let rows = |ok: Vec<u8>, head: Option<usize>, body: usize, check: Option<usize>| {
        let mut out = vec![
            (0, ok.clone(), true),
            (1, ok.clone(), true),
            (1, flip(&ok, body), false),
            (1, ok[..ok.len() - 1].to_vec(), false),
            (1, [&ok[..], b"junk"].concat(), false),
        ];
        if let Some(at) = head {
            out.push((0, flip(&ok, at), false));
        }
        if let Some(at) = check {
            out.push((2, ok.clone(), true));
            out.push((2, flip(&ok, at), false));
        }
        out
    };
    match name {
        "gzip" => {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(text).expect("writes");
            let ok = e.finish().expect("a gzip stream");
            let (crc, size) = (ok.len() - 6, ok.len() - 2);
            let mut out = rows(ok.clone(), Some(1), 12, Some(crc));
            out.push((0, [&ok[..], &ok[..]].concat(), true));
            out.push((2, flip(&ok, size), false));
            out
        }
        "zlib" => {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(text).expect("writes");
            let ok = e.finish().expect("a zlib stream");
            let adler = ok.len() - 2;
            rows(ok, Some(1), 3, Some(adler))
        }
        "zstd" => {
            let mut e = zstd::stream::Encoder::new(Vec::new(), 3).expect("an encoder");
            e.include_checksum(true).expect("a checksum");
            e.write_all(text).expect("writes");
            let ok = e.finish().expect("a zstd frame");
            let check = ok.len() - 2;
            rows(ok, Some(0), 7, Some(check))
        }
        "snappy" => {
            let mut e = snap::write::FrameEncoder::new(Vec::new());
            e.write_all(text).expect("writes");
            let ok = e.into_inner().expect("a snappy stream");
            let mut out = vec![
                (0, ok.clone(), true),
                (0, flip(&ok, 0), false),
                (1, ok.clone(), true),
                (1, flip(&ok, 15), false),
            ];
            out.push((1, ok[..ok.len() - 1].to_vec(), false));
            out
        }
        "snappy_raw" => {
            let ok = snap::raw::Encoder::new()
                .compress_vec(text)
                .expect("a snappy block");
            vec![
                (0, ok.clone(), true),
                (0, flip(&ok, 2), true),
                (0, flip(&ok, 0), false),
                (0, ok[..ok.len() - 1].to_vec(), false),
                (0, [&ok[..], b"junk"].concat(), false),
            ]
        }
        _ => Vec::new(),
    }
}

/// The cap a decoder that takes any bytes holds to: the same decoder capped
/// at 4 bytes decodes an input to exactly 4 and fails one decoding to 5 with
/// [`ParseError::Limit`](crate::sub::parser::parse::ParseError::Limit). The cap is on the output, so an input that grows
/// past 4 fails, and one longer than 4 that shrinks to it doesn't. Each row is
/// the input and the bytes it decodes to.
#[cfg(all(
    feature = "decode-base64",
    feature = "decode-hex",
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy",
    feature = "decode-text",
    feature = "decode-rsyslog"
))]
fn capped(
    name: &str,
) -> Option<(
    crate::sub::formats::decode::Decoder,
    &'static [(&'static [u8], usize)],
)> {
    let rows: &'static [(&'static [u8], usize)] = match name {
        "utf8" => &[(b"abcd", 4), (b"abcde", 5), (b"\xff", 3), (b"\xff\xff", 6)],
        "charset:windows-1252" => &[
            (b"abcd", 4),
            (b"abcde", 5),
            (b"\xe9\xe9", 4),
            (b"\xe9\xe9\xe9", 6),
        ],
        "rsyslog" => &[(b"abcd", 4), (b"abcde", 5), (b"a#011b#011", 4)],
        "utf16le" => &[(b"a\0b\0c\0d\0", 4), (b"a\0b\0c\0d\0e\0", 5)],
        "utf16be" => &[(b"\0a\0b\0c\0d", 4), (b"\0a\0b\0c\0d\0e", 5)],
        _ => return None,
    };
    let config: crate::sub::formats::decode::DecoderConfig =
        serde_json::from_value(serde_json::json!({"max_bytes": 4})).expect("a config");
    let decoder =
        crate::sub::formats::decode::Decoder::from_config(name, &config).expect("a decoder");
    Some((decoder, rows))
}

/// Every evidence input of every judged row, static and built, with its
/// clause and whether the parser takes it.
#[cfg(all(
    feature = "decode-base64",
    feature = "decode-hex",
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy",
    feature = "decode-text",
    feature = "decode-rsyslog"
))]
fn evidence() -> Vec<(&'static str, usize, Vec<u8>, bool)> {
    let mut out = Vec::new();
    for (name, _, clauses) in JUDGED {
        for (i, (_, rows)) in clauses.iter().enumerate() {
            out.extend(
                rows.iter()
                    .map(|(input, want)| (*name, i, input.to_vec(), *want)),
            );
        }
        out.extend(
            built(name)
                .into_iter()
                .map(|(i, input, want)| (*name, i, input, want)),
        );
    }
    out
}

/// The evidence inputs, as probes every parser's results are digested on.
#[cfg(all(
    feature = "decode-base64",
    feature = "decode-hex",
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy",
    feature = "decode-text",
    feature = "decode-rsyslog"
))]
fn evidence_probes() -> Vec<Vec<u8>> {
    evidence()
        .into_iter()
        .map(|(_, _, input, _)| input)
        .collect()
}

/// No evidence probes where a decoder the evidence needs is compiled out.
#[cfg(not(all(
    feature = "decode-base64",
    feature = "decode-hex",
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy",
    feature = "decode-text",
    feature = "decode-rsyslog"
)))]
const fn evidence_probes() -> Vec<Vec<u8>> {
    Vec::new()
}

/// Every judged clause holds: the parser takes each evidence input or not, as
/// its row says, and every clause has an input it takes and one it doesn't,
/// a capped copy's limit counting for the last. A capped copy decodes its
/// rows to exactly the bytes they say, and fails the one over with
/// [`ParseError::Limit`](crate::sub::parser::parse::ParseError::Limit).
#[test]
#[cfg(all(
    feature = "decode-base64",
    feature = "decode-hex",
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy",
    feature = "decode-text",
    feature = "decode-rsyslog"
))]
fn every_judged_reason_holds() {
    let stock = format::stock();
    let mut wrong = Vec::new();
    let mut sides: BTreeMap<(&str, usize), (bool, bool)> = BTreeMap::new();
    for (name, clause, input, want) in evidence() {
        let p = stock
            .iter()
            .find(|p| p.name() == name)
            .unwrap_or_else(|| panic!("{name} isn't a stock parser"));
        let (_, took) = try_line(p.as_ref(), &input);
        let side = sides.entry((name, clause)).or_default();
        if want {
            side.0 = true;
        } else {
            side.1 = true;
        }
        if took != want {
            wrong.push(format!(
                "{name} clause {clause}: {:?} taken {took}, the row says {want}",
                String::from_utf8_lossy(&input)
            ));
        }
    }
    for (name, _, clauses) in JUDGED {
        if let Some((decoder, rows)) = capped(name) {
            for &(input, len) in rows {
                let mut out = Vec::new();
                match decoder.decode(input, &mut out) {
                    Ok(()) if len <= 4 && out.len() == len => {}
                    Err(crate::sub::parser::parse::ParseError::Limit { .. }) if len > 4 => {}
                    got => wrong.push(format!(
                        "{name} capped at 4: {input:?} gave {got:?} with {} bytes",
                        out.len()
                    )),
                }
            }
            sides.entry((*name, clauses.len() - 1)).or_default().1 = true;
        }
        for (i, (text, _)) in clauses.iter().enumerate() {
            if sides.get(&(*name, i)) != Some(&(true, true)) {
                wrong.push(format!(
                    "{name} ({text}): the clause needs an input taken and one not"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The bytes the random probes are drawn from: what the formats are made of.
const PROBE_BYTES: &[u8] = b"0123456789abcxyzABCXYZ <>{}[]\":=|,;/\\#-_.\n\t\x00\xff";

/// Random probes a parser's results are digested on.
const RANDOM_PROBES: usize = 2_000;

/// Distinct corpus lines, at most, cut and set in context as probes.
const PROBED_LINES: usize = 3_000;

/// What `p` makes of `probe`, as [`Decisions::note_result`] codes it: 0 when
/// it doesn't take it, else the fields it writes plus 1.
fn parsed(p: &dyn Parser, probe: &[u8]) -> u64 {
    let mut out = Fields::new();
    match p.parse(probe, &mut out) {
        Ok(Parsed::NoMatch) | Err(_) => 0,
        Ok(_) => u64::try_from(out.len()).unwrap_or(u64::MAX - 1) + 1,
    }
}

/// What a parser does with one line: whether its signature claims it and
/// whether the parser takes it.
fn try_line(p: &dyn Parser, line: &[u8]) -> (bool, bool) {
    let claimed = p.signature().may_match(line);
    let mut out = Fields::new();
    let taken = !matches!(p.parse(line, &mut out), Ok(Parsed::NoMatch) | Err(_));
    (claimed, taken)
}

/// The static label of a format a manifest entry names.
fn label(format: &str) -> &'static str {
    FORMATS
        .iter()
        .find(|f| **f == format)
        .copied()
        .unwrap_or_else(|| panic!("{format} isn't in FORMATS"))
}

/// The row of a parser named `name` from what it took of each format.
fn row_of(name: &str, shares: &Shares, corpus: &str, date: &str, kind: &str) -> Row {
    let names = NAMES
        .iter()
        .find(|(n, _)| *n == name)
        .map_or(&[][..], |(_, l)| *l);
    let mut row = Row {
        name: format!("{kind}.{name}"),
        value: 100,
        method: Method::Judged.name(),
        basis: "format",
        wrong: 0,
        counted: 0,
        corpus: String::new(),
        date: date.to_owned(),
        definition: None,
        note: String::new(),
    };
    match (
        count::even_mix(shares, names),
        JUDGED.iter().find(|(n, ..)| *n == name),
    ) {
        (Some(mix), _) => {
            row.value = mix.value;
            row.method = Method::Labelled.name();
            row.wrong = mix.wrong;
            row.counted = mix.counted;
            corpus.clone_into(&mut row.corpus);
            row.note = mix.worst.map_or_else(
                || format!("point {}", mix.point),
                |l| format!("point {}, most wrong on `{l}` lines", mix.point),
            );
        }
        (None, Some((_, value, clauses))) => {
            row.value = *value;
            row.note = note(clauses);
        }
        (None, None) => "too few labelled lines of its format to count".clone_into(&mut row.note),
    }
    row
}

/// Every stock parser has a row, read by its accessor.
#[test]
fn every_stock_parser_has_an_estimate() {
    for p in format::stock() {
        assert!(p.is_stock(), "parser.{} doesn't say it is stock", p.name());
        let e = p
            .fp_estimate()
            .unwrap_or_else(|| panic!("parser.{} has no row in fp/parser.tsv", p.name()));
        assert_eq!(fp::of(&format!("parser.{}", p.name())), Some(e));
    }
}

/// A zlib stream and a raw snappy block have no marker, so their signatures
/// ask the format's header, and a `MessagePack` map or array opens with a
/// marker byte that UTF-8 text can share, so `Msgpack::looks_like` asks the
/// bytes too. None of the labelled corpus lines opens as any of them, and a
/// line compressed into either of the first two, or packed as `MessagePack`,
/// still does. Nor does any other record of the committed corpus look like
/// `MessagePack`.
#[cfg(all(feature = "decode-zlib", feature = "decode-snappy"))]
#[test]
fn no_corpus_line_opens_as_a_zlib_stream_a_snappy_block_or_messagepack() {
    use std::io::Write;

    use crate::sub::formats::decode::{Codec, Decoder};
    #[cfg(feature = "format-msgpack")]
    use crate::sub::formats::format::msgpack::Msgpack;

    let zlib = Decoder::new(Codec::Zlib);
    let snappy = Decoder::new(Codec::SnappyRaw);
    let mut claimed: Vec<String> = Vec::new();
    let mut lines = 0_usize;
    let mut unclaimed: Vec<String> = Vec::new();
    let total = count::for_each_formatted_line(CorpusSet::Committed, |format, record| {
        lines += 1;
        for decoder in [&zlib, &snappy] {
            if decoder.signature().may_match(record.bytes) {
                claimed.push(format!("{} claims a {format} line", decoder.name()));
            }
        }
        // Every 97th line, compressed, is still claimed.
        if lines.is_multiple_of(97) {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(record.bytes).unwrap();
            let stream = encoder.finish().unwrap();
            let block = snap::raw::Encoder::new()
                .compress_vec(record.bytes)
                .unwrap();
            if !zlib.signature().may_match(&stream) {
                unclaimed.push(format!("zlib, a {format} line"));
            }
            if !snappy.signature().may_match(&block) {
                unclaimed.push(format!("snappy_raw, a {format} line"));
            }
            #[cfg(feature = "format-msgpack")]
            {
                let record = rmpv::Value::Map(vec![(
                    "line".into(),
                    rmpv::Value::Binary(record.bytes.to_vec()),
                )]);
                let mut packed = Vec::new();
                rmpv::encode::write_value(&mut packed, &record).unwrap();
                if !Msgpack::looks_like(&packed) {
                    unclaimed.push(format!("msgpack, a {format} line"));
                }
            }
        }
    });
    #[cfg(feature = "format-msgpack")]
    {
        use grippo_testkit::corpus::{self, Mode, Unit};

        let mut records = 0_usize;
        for source in corpus::MANIFEST
            .iter()
            .filter(|s| s.mode == Mode::Committed)
        {
            // Fluent Bit's records are the one file that looks like `MessagePack`.
            for file in source
                .files
                .iter()
                .filter(|f| !f.tags.iter().any(|t| t == "msgpack-stream"))
            {
                let bytes = corpus::load(source, file).unwrap();
                let whole = [(0, bytes.as_slice())];
                let each: Vec<(usize, &[u8])> = corpus::lines(&bytes).collect();
                let chosen: &[(usize, &[u8])] = match file.unit {
                    Unit::File => &whole,
                    Unit::Line => &each,
                };
                for &(line, record) in chosen {
                    records += 1;
                    if Msgpack::looks_like(record) {
                        claimed.push(format!(
                            "msgpack takes {}/{}:{line}: {:x?}",
                            source.id,
                            file.path,
                            &record[..record.len().min(16)]
                        ));
                    }
                }
            }
        }
        assert!(records > 50_000, "{records} records");
    }
    assert!(total > 10_000, "{total} lines");
    assert!(
        claimed.is_empty(),
        "{} claims: {:?}",
        claimed.len(),
        &claimed[..claimed.len().min(5)]
    );
    assert!(unclaimed.is_empty(), "{unclaimed:?}");
}

/// A parser built from other settings under a stock name has no estimate:
/// the figure belongs to the stock settings it was counted on.
#[test]
fn a_configured_parser_has_no_estimate() {
    use crate::sub::formats::format::kv::{Kv, KvConfig};
    use crate::sub::formats::format::ndjson::{Arrays, Ndjson, Nulls};
    use crate::sub::formats::format::syslog::{Levels, Syslog};
    use crate::sub::formats::format::xml::{Xml, XmlParserConfig};

    let kv = KvConfig {
        separator: ":".into(),
        ..KvConfig::default()
    };
    let keyed: XmlParserConfig = serde_json::from_value(serde_json::json!({
        "keyed": [{"path": "Event.Data", "attribute": "Name"}]
    }))
    .expect("an xml config");
    let configured: Vec<Box<dyn Parser>> = vec![
        Box::new(Kv::from_config(&kv).expect("kv")),
        Box::new(Ndjson::new().arrays(Arrays::Json)),
        Box::new(Ndjson::new().nulls(Nulls::Keep)),
        Box::new(Syslog::new().levels(Levels::Names)),
        Box::new(Syslog::new().cisco(true)),
        Box::new(Syslog::pri_optional().levels(Levels::Names)),
        Box::new(Xml::from_config("xml", &keyed).expect("xml")),
    ];
    for p in &configured {
        assert!(
            fp::of_in("parser", p.name()).is_some(),
            "{} has a stock row",
            p.name()
        );
        assert_eq!(p.fp_estimate(), None, "{} with other settings", p.name());
    }
    let stock: Vec<Box<dyn Parser>> = vec![
        Box::new(Kv::from_config(&KvConfig::default()).expect("kv")),
        Box::new(Ndjson::new()),
        Box::new(Syslog::new()),
        Box::new(Syslog::pri_optional()),
        Box::new(Xml::new()),
    ];
    for p in &stock {
        assert!(
            p.fp_estimate().is_some(),
            "{} with stock settings",
            p.name()
        );
    }
    #[cfg(feature = "decode-base64")]
    {
        let wide: crate::sub::formats::decode::DecoderConfig =
            serde_json::from_value(serde_json::json!({"max_bytes": 1024})).expect("a config");
        let small =
            crate::sub::formats::decode::Decoder::from_config("base64", &wide).expect("base64");
        assert_eq!(small.fp_estimate(), None, "base64 with another cap");
    }
}

/// What every stock parser and `auto` did over every labelled line.
struct Tally {
    names: Vec<String>,
    accepted: Vec<Shares>,
    decided: Vec<Decisions>,
    claimed: Vec<BTreeMap<&'static str, u32>>,
    decodes: Vec<bool>,
    picked: BTreeMap<String, (Shares, Decisions)>,
    corpus: String,
}

/// The parser `auto` picks for `line`, if any.
fn picked_by(auto: &ParsePlan, line: &[u8]) -> Option<String> {
    let mut trace = Trace::new();
    let mut out = Fields::new();
    let _ = auto.parse_traced(line, &mut out, &mut trace);
    trace
        .steps()
        .iter()
        .find(|s| s.hop == 0 && s.event == TraceEvent::Parsed)
        .and_then(|s| s.parser.clone())
}

/// Runs every stock parser and `auto` over every line of the committed corpus
/// with a format label.
fn tally() -> Tally {
    let stock = format::stock();
    let mut accepted: Vec<Shares> = vec![Shares::default(); stock.len()];
    let mut decided = vec![Decisions::default(); stock.len()];
    let mut claimed: Vec<BTreeMap<&'static str, u32>> = vec![BTreeMap::new(); stock.len()];
    let mut registry = Parsers::new();
    format::register_stock(&mut registry).expect("stock names");
    let auto = ParsePlan::from_chain("auto", &registry).expect("auto");
    let mut picks: Vec<(&'static str, Item, Option<String>)> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let records = count::for_each_formatted_line(CorpusSet::Committed, |format, record| {
        seen.insert(record.bytes.to_vec());
        let format = label(format);
        let item = Item::new(record, record.bytes, format);
        for (i, p) in stock.iter().enumerate() {
            let (claims, takes) = try_line(p.as_ref(), record.bytes);
            accepted[i].count(format, takes);
            decided[i].note(&item, takes);
            *claimed[i].entry(format).or_default() += u32::from(claims);
        }
        picks.push((format, item, picked_by(&auto, record.bytes)));
    });
    println!("{records} formatted lines");
    let mut picked: BTreeMap<String, (Shares, Decisions)> = BTreeMap::new();
    for name in picks.iter().filter_map(|(.., p)| p.clone()) {
        picked.entry(name).or_default();
    }
    for (name, (shares, decisions)) in &mut picked {
        for (format, item, pick) in &picks {
            let taken = pick.as_deref() == Some(name.as_str());
            shares.count(format, taken);
            decisions.note(item, taken);
        }
    }
    let step = seen.len().div_ceil(PROBED_LINES).max(1);
    let evidence = evidence_probes();
    let mut sample: Vec<&[u8]> = seen.iter().step_by(step).map(Vec::as_slice).collect();
    sample.extend(evidence.iter().map(Vec::as_slice));
    for probe in count::probes(&sample, PROBE_BYTES, RANDOM_PROBES)
        .into_iter()
        .chain(evidence.iter().cloned())
    {
        let item = Item::made(&probe, "probe");
        for (p, d) in stock.iter().zip(&mut decided) {
            d.note_result(&item, parsed(p.as_ref(), &probe));
        }
        let pick = picked_by(&auto, &probe);
        for (name, (_, d)) in &mut picked {
            d.note_result(&item, u64::from(pick.as_deref() == Some(name.as_str())));
        }
    }
    Tally {
        names: stock.iter().map(|p| p.name().to_owned()).collect(),
        decodes: stock.iter().map(|p| p.decodes()).collect(),
        accepted,
        decided,
        claimed,
        picked,
        corpus: count::corpus_id(CorpusSet::Committed),
    }
}

/// The published parser table, the counts it is a function of, and the
/// confusion grid, from one tally.
fn published(t: &Tally, date: &str) -> (Vec<Row>, Counts, String) {
    let mut counts = Counts {
        corpus: t.corpus.clone(),
        ..Counts::default()
    };
    let mut rows = Vec::new();
    let parsers = t.names.iter().zip(t.accepted.iter().zip(&t.decided));
    let autos = t.picked.iter().map(|(n, (s, d))| (n, (s, d)));
    for (kind, (name, (s, d))) in parsers
        .map(|p| ("parser", p))
        .chain(autos.map(|p| ("auto", p)))
    {
        let check = format!("{kind}.{name}");
        for (format, &(taken, total)) in &s.0 {
            counts.set(&check, format, taken, total);
        }
        counts.decided(&check, *d);
        rows.push(row_of(name, s, &t.corpus, date, kind));
    }
    let mut grid = String::from("parser\tformat\tlines\tclaimed\taccepted\n");
    for (i, name) in t.names.iter().enumerate().filter(|(i, _)| !t.decodes[*i]) {
        for (format, (taken, n)) in &t.accepted[i].0 {
            let claims = t.claimed[i].get(format).copied().unwrap_or(0);
            let _ = writeln!(grid, "{name}\t{format}\t{n}\t{claims}\t{taken}");
        }
    }
    (rows, counts, grid)
}

/// Every published parser and `auto` row, and the confusion grid, are what a
/// recount of the committed corpus gives, from the same lines taken. A parser
/// change that moves any decision fails here until `by_hand_count_the_parsers` runs
/// again.
#[test]
#[cfg(all(
    feature = "decode-base64",
    feature = "decode-hex",
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy",
    feature = "decode-text",
    feature = "decode-rsyslog"
))]
fn the_parser_table_is_the_recount() {
    let (rows, counts, grid) = published(&tally(), "");
    count::assert_published("parser.tsv", &rows, &counts);
    let held = std::fs::read_to_string(count::table_path("confusion.tsv")).unwrap_or_default();
    assert_eq!(held, grid, "confusion.tsv isn't what its recount gives");
}

/// Every parser row of the table names a stock parser, so a row can't sit
/// under a parser that no longer answers `is_stock`.
#[test]
#[cfg(all(
    feature = "decode-base64",
    feature = "decode-hex",
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy",
    feature = "decode-text",
    feature = "decode-rsyslog"
))]
fn every_parser_row_is_a_stock_parser() {
    let stock: Vec<String> = format::stock()
        .iter()
        .filter(|p| p.is_stock())
        .map(|p| format!("parser.{}", p.name()))
        .collect();
    for (name, _) in fp::all().filter(|(n, _)| n.starts_with("parser.")) {
        assert!(
            stock.iter().any(|s| s == name),
            "{name} isn't a stock parser"
        );
    }
}

/// Counts every stock parser and what `auto` picks over every line with a
/// format label, and writes `fp/parser.tsv`, `fp/parser.counts.tsv` and
/// `fp/confusion.tsv`.
#[test]
#[ignore = "a count run: GRIPPO_FP_OUT=parser.tsv writes the lane's three files"]
fn by_hand_count_the_parsers() {
    let (rows, counts, grid) = published(&tally(), &count::today());
    count::write_published("parser.tsv", &rows, &counts);
    println!("confusion.tsv:\n{grid}");
    if count::lane_writes("parser.tsv") {
        std::fs::write(count::table_path("confusion.tsv"), grid).expect("confusion.tsv");
    }
}
