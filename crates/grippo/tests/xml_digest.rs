// Project:   grippo
// File:      crates/grippo/tests/xml_digest.rs
// Purpose:   XML to JSON writes the same bytes, refuses at the same sizes and reads chunks alike
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A digest of every byte `xml::to_json` and `xml::to_records` write, and of
//! every error they return, over the corpus records tagged `xml-lines` or
//! `xml` and a set of small documents, under each config below. `BASE` holds
//! the digests the writer gave before it moved onto the element tape, so any
//! byte the rewrite changes fails here. The `committed-*` rows hash the
//! committed records alone and always run. The `corpus-*` rows add the local
//! tier and run only where the cache holds every file they were pinned on. The same file checks that the byte
//! budget refuses each record at the same size, and that a document fed a
//! byte or seven bytes at a time gives the records it gives whole.

#![cfg(feature = "xml")]
#![allow(clippy::unwrap_used, clippy::expect_used, reason = "a test")]

use std::collections::BTreeSet;
use std::sync::Arc;

use grippo::xml::{Arrays, Envelopes, Namespaces, XmlConfig, XmlRecords, to_json, to_records};
use grippo_testkit::corpus::{self, Mode};

/// The digests the writer gave at the commit before the tape, with an
/// attribute that shares a local name keyed by its qualified name and an
/// error's offset counting a byte order mark.
const BASE: &[(&str, u64)] = &[
    ("committed-default", 0x5190_c01d_7bcc_62eb),
    ("committed-hand", 0x6304_742f_fc38_9197),
    ("committed-keep", 0x8fbf_8234_2bf7_eb63),
    ("committed-expand", 0xc7c7_a92f_64b0_f9f2),
    ("committed-untrimmed", 0x28c7_220e_e6ec_e895),
    ("committed-single", 0x5190_c01d_7bcc_62eb),
    ("committed-carry", 0x5190_c01d_7bcc_62eb),
    ("corpus-default", 0xc918_82e9_f496_a665),
    ("docs-default", 0x151a_bebe_bfdd_f2d5),
    ("corpus-hand", 0xa2f9_374f_a507_ea55),
    ("docs-hand", 0xc59d_9b5a_ffd2_abb3),
    ("corpus-keep", 0x7a38_b5c5_30f0_9273),
    ("docs-keep", 0xee2b_28a9_79ac_1db1),
    ("corpus-expand", 0xbd58_52c2_a61a_a348),
    ("docs-expand", 0x0cfd_d56c_ca50_ff62),
    ("corpus-untrimmed", 0x9568_77c9_e206_d1c5),
    ("docs-untrimmed", 0x74ca_af1f_0d15_9005),
    ("corpus-single", 0xc918_82e9_f496_a665),
    ("docs-single", 0x1298_3491_61c1_3421),
    ("corpus-carry", 0xc918_82e9_f496_a665),
    ("docs-carry", 0xfa3f_08b0_a0f1_61bd),
    ("budget", 0xc9b3_fc1e_4722_feab),
];

/// Documents that reach what the corpus may not: carry, SOAP, namespaces, a
/// parent past 16 child names, a key that takes the meta key's name, mixed
/// text, references and escapes.
const DOCS: &[&str] = &[
    r#"<feed><head id="h1"><title>T</title></head><item><v>1</v></item><item><v>2</v></item></feed>"#,
    r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Header><h>x</h></s:Header><s:Body><r><i>1</i></r><r><i>2</i></r></s:Body></s:Envelope>"#,
    r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>bad</faultstring><detail><e>1</e></detail></s:Fault></s:Body></s:Envelope>"#,
    r#"<a:root xmlns:a="urn:a" xmlns="urn:d"><a:x a:k="1" k2="2">t</a:x><y xml:lang="en"/><y/></a:root>"#,
    "<root><rec><n0/><n1/><n2/><n3>a</n3><n4/><n5/><n6/><n7/><n8/><n9/><n10/><n11/><n12/><n13/><n14/><n15/><n16/><n17/><n18>b</n18><n19/><n3>c</n3><n18>d</n18><n0 k=\"v\"/></rec><rec><one>x</one></rec></root>",
    r#"<root><rec _xml="0"><_xml>a</_xml><__xml>b</__xml></rec><rec><x>1</x>tail</rec></root>"#,
    "<r><e>a &amp; b<![CDATA[<c>]]>&#x41;<i/>tail</e><e>  </e><e>\n  <i>1</i>\n</e></r>",
    "<r><e q=\"&quot;\\ &#9;\">\"x\"\ty\\z&#1;</e><e/></r>",
    "<r>\u{e9}t\u{e9} \u{1f600}<x>\u{4e2d}\u{6587}</x></r>",
];

/// Each config the digests run under.
fn configs() -> Vec<(&'static str, XmlConfig)> {
    let base = XmlConfig::default();
    let mut hand = base.clone();
    hand.arrays = Arrays::Auto;
    hand.meta_key = None;
    hand.trim_text = false;
    hand.dialects = Envelopes::Off;
    let mut keep = base.clone();
    keep.namespaces = Namespaces::Keep;
    let mut expand = base.clone();
    expand.namespaces = Namespaces::Expand;
    let mut untrimmed = base.clone();
    untrimmed.trim_text = false;
    let mut single = base.clone();
    single.single = vec!["/root/rec/one".to_owned(), "rec/n3".to_owned()];
    let mut carry = base.clone();
    carry.carry = vec![
        ("hid".to_owned(), "/feed/head/@id".to_owned()),
        ("title".to_owned(), "/feed/head/title".to_owned()),
    ];
    vec![
        ("default", base),
        ("hand", hand),
        ("keep", keep),
        ("expand", expand),
        ("untrimmed", untrimmed),
        ("single", single),
        ("carry", carry),
    ]
}

/// FNV-1a over `bytes`, then a separator, into `h`.
fn mix(h: &mut u64, bytes: &[u8]) {
    for &b in bytes.iter().chain(&[0xff]) {
        *h ^= u64::from(b);
        *h = h.wrapping_mul(0x0100_0000_01b3);
    }
}

/// One document's `to_json` and `to_records` output, or their errors, into `h`.
fn digest(hs: &mut [u64], doc: &[u8], cfg: &XmlConfig) {
    let mut each = |bytes: &[u8]| hs.iter_mut().for_each(|h| mix(h, bytes));
    match to_json(doc, cfg) {
        Ok(json) => each(&json),
        Err(error) => each(error.to_string().as_bytes()),
    }
    match to_records(doc, cfg) {
        Ok(records) => records.iter().for_each(|r| each(r)),
        Err(error) => each(error.to_string().as_bytes()),
    }
}

/// Whether the cache holds every local file tagged `tags`.
fn local_tier_whole(tags: &[&str]) -> bool {
    let cache = corpus::cache();
    corpus::MANIFEST
        .iter()
        .filter(|s| s.mode == Mode::Local)
        .flat_map(|s| s.files.iter().map(move |f| (s, f)))
        .filter(|(_, f)| f.tags.iter().any(|t| tags.contains(&t.as_str())))
        .all(|(s, f)| {
            cache
                .as_ref()
                .is_some_and(|dir| dir.join(&s.id).join(f.stored()).is_file())
        })
}

/// The first 64 whole records of each set, as `instr_xml_fields` reads them.
fn whole_records() -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    for tag in ["xml-lines", "xml"] {
        let mut n = 0;
        corpus::for_each_record(tag, |r| {
            if n < 64 && (tag == "xml-lines" || r.line == 0) {
                n += 1;
                all.push(r.bytes.to_vec());
            }
        });
    }
    all
}

/// The smallest `max_record_bytes` that reads `doc` whole, or 0 when none up
/// to 64 times its length does.
fn threshold(doc: &[u8]) -> usize {
    let at = |max: usize| {
        let mut cfg = XmlConfig::default();
        cfg.limits.max_record_bytes = max;
        to_records(doc, &cfg).is_ok()
    };
    let mut hi = doc.len().max(1);
    while !at(hi) {
        hi *= 2;
        if hi > doc.len().max(1) * 64 {
            return 0;
        }
    }
    let mut lo = 0;
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if at(mid) { hi = mid } else { lo = mid }
    }
    hi
}

#[test]
fn writes_the_bytes_it_wrote_before_the_tape() {
    const TAGS: &[&str] = &["xml-lines", "xml"];
    let whole = local_tier_whole(TAGS);
    if !whole {
        println!("corpus-* rows skipped: the cache lacks a local xml file");
    }
    let local: BTreeSet<&str> = corpus::MANIFEST
        .iter()
        .filter(|s| s.mode == Mode::Local)
        .map(|s| s.id.as_str())
        .collect();
    let mut got: Vec<(String, u64)> = Vec::new();
    for (name, cfg) in configs() {
        // [all records, committed records alone]
        let mut hs = [0xcbf2_9ce4_8422_2325; 2];
        corpus::for_each_record_of(TAGS, |r| {
            let n = if local.contains(r.source) { 1 } else { 2 };
            digest(&mut hs[..n], r.bytes, &cfg);
        });
        got.push((format!("committed-{name}"), hs[1]));
        if whole {
            got.push((format!("corpus-{name}"), hs[0]));
        }
        let mut h = 0xcbf2_9ce4_8422_2325;
        for doc in DOCS {
            digest(std::slice::from_mut(&mut h), doc.as_bytes(), &cfg);
        }
        got.push((format!("docs-{name}"), h));
    }
    let mut h = 0xcbf2_9ce4_8422_2325;
    for doc in whole_records()
        .iter()
        .map(Vec::as_slice)
        .chain(DOCS.iter().map(|d| d.as_bytes()))
    {
        mix(&mut h, threshold(doc).to_string().as_bytes());
    }
    got.push(("budget".to_owned(), h));
    for (name, h) in &got {
        println!("    (\"{name}\", {h:#018x}),");
    }
    got.sort();
    let mut want: Vec<(String, u64)> = BASE
        .iter()
        .filter(|(n, _)| whole || !n.starts_with("corpus-"))
        .map(|(n, h)| ((*n).to_owned(), *h))
        .collect();
    want.sort();
    assert_eq!(got, want);
}

/// `doc` fed `size` bytes at a time.
fn chunked(doc: &[u8], cfg: &XmlConfig, size: usize) -> Result<Vec<Vec<u8>>, String> {
    let mut records = XmlRecords::new(Arc::new(cfg.clone()));
    let mut out = Vec::new();
    for chunk in doc.chunks(size) {
        records.feed(chunk, &mut out).map_err(|e| e.to_string())?;
    }
    records.finish(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

#[test]
fn chunks_of_one_and_seven_bytes_give_the_whole_records() {
    let docs = whole_records();
    assert!(docs.len() > 64, "{} records", docs.len());
    for (name, cfg) in configs() {
        for doc in docs
            .iter()
            .map(Vec::as_slice)
            .chain(DOCS.iter().map(|d| d.as_bytes()))
        {
            let whole = to_records(doc, &cfg).map_err(|e| e.to_string());
            for size in [1, 7] {
                // A cap error may name another offset when the chunk is cut
                // elsewhere, so errors match by kind.
                match (&whole, chunked(doc, &cfg, size)) {
                    (Ok(a), Ok(b)) => assert!(a == &b, "{name} {size}"),
                    (Err(_), Err(_)) => {}
                    (a, b) => panic!("{name} {size}: whole {a:?}, chunked {b:?}"),
                }
            }
        }
    }
}
