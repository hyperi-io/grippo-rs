// Project:   grippo
// File:      crates/grippo/src/sub/xml/xml/tests.rs
// Purpose:   XML to JSON records: the convention, the split, the caps
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::sync::Arc;

use super::*;
use crate::sub::core::{Classify, ErrorClass};

fn records(doc: &str, cfg: &XmlConfig) -> Vec<String> {
    to_records(doc.as_bytes(), cfg)
        .unwrap()
        .into_iter()
        .map(|r| String::from_utf8(r).unwrap())
        .collect()
}

const ATOM: &str = r#"<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Status</title>
  <link href="https://status.example.com/"/>
  <updated>2026-11-20T03:00:00Z</updated>
  <entry>
    <id>urn:uuid:1</id>
    <title type="text">Degraded API</title>
    <updated>2026-11-20T02:10:00Z</updated>
    <content type="html">&lt;p&gt;Investigating&lt;/p&gt;</content>
  </entry>
  <entry>
    <id>urn:uuid:2</id>
    <title type="text">Resolved</title>
    <updated>2026-11-20T02:50:00Z</updated>
  </entry>
</feed>"#;

#[test]
fn an_atom_feed_splits_into_its_entries() {
    let out = records(ATOM, &XmlConfig::default());
    assert_eq!(out.len(), 2);
    assert_eq!(
        out[0],
        r##"{"id":["urn:uuid:1"],"title":[{"@type":"text","#text":"Degraded API"}],"updated":["2026-11-20T02:10:00Z"],"content":[{"@type":"html","#text":"<p>Investigating</p>"}],"_xml":{"element":"entry","path":"/feed/entry","index":0}}"##
    );
    assert!(out[1].ends_with(r#""_xml":{"element":"entry","path":"/feed/entry","index":1}}"#));
}

#[test]
fn every_chunk_boundary_gives_the_same_records() {
    let marked = |doc: &str| format!("\u{feff}{doc}");
    for (doc, record, first) in [
        (ATOM.to_owned(), "auto", r#"{"id":["urn:uuid:1"]"#),
        (marked(ATOM), "auto", r#"{"id":["urn:uuid:1"]"#),
        (marked(ATOM), "/feed/entry", r#"{"id":["urn:uuid:1"]"#),
        (marked("<r>x</r>"), "/r", r##"{"#text":"x""##),
        (marked("<r><r>x</r></r>"), "auto", r#"{"r":["x"]"#),
        // The mark's character inside a document is text.
        (
            "<r><a/>\u{feff}\u{feff}x</r>".to_owned(),
            "/r",
            "{\"a\":[\"\"],\"#text\":\"\u{feff}\u{feff}x\"",
        ),
        (
            "<r><![CDATA[a\r\nb\rc]]>\r\n<!-- > -->d<?p > ?>&amp;e</r>".to_owned(),
            "/r",
            r##"{"#text":"a\nb\nc\nd&e""##,
        ),
    ] {
        let cfg = Arc::new(XmlConfig {
            record: RecordSpec::try_from(record.to_owned()).unwrap(),
            ..XmlConfig::default()
        });
        let bytes = doc.as_bytes();
        let whole = to_records(bytes, &cfg).unwrap();
        let start = String::from_utf8_lossy(&whole[0]);
        assert!(start.starts_with(first), "{doc}: {start}");
        for cut in 0..=bytes.len() {
            let mut stream = XmlRecords::new(Arc::clone(&cfg));
            let mut out = Vec::new();
            stream.feed(&bytes[..cut], &mut out).unwrap();
            stream.feed(&bytes[cut..], &mut out).unwrap();
            stream.finish(&mut out).unwrap();
            assert_eq!(out, whole, "{record} of {doc} cut at {cut}");
        }
        let mut stream = XmlRecords::new(cfg);
        let mut out = Vec::new();
        for b in bytes {
            stream.feed(std::slice::from_ref(b), &mut out).unwrap();
        }
        stream.finish(&mut out).unwrap();
        assert_eq!(out, whole, "{record} of {doc} a byte at a time");
    }
}

const INVENTORY: &str = r#"<inv:inventory xmlns:inv="urn:example:inv" xmlns:h="urn:example:host">
  <h:host h:id="a1"><h:name>web01</h:name></h:host>
  <h:host h:id="a2"><h:name>web02</h:name></h:host>
</inv:inventory>"#;

#[test]
fn namespaces_strip_keep_and_expand() {
    let mode = |namespaces| XmlConfig {
        namespaces,
        ..XmlConfig::default()
    };
    assert_eq!(
        records(INVENTORY, &mode(Namespaces::Strip))[0],
        r#"{"@id":"a1","name":["web01"],"_xml":{"element":"host","path":"/inventory/host","index":0}}"#
    );
    assert_eq!(
        records(INVENTORY, &mode(Namespaces::Keep))[0],
        r#"{"@h:id":"a1","h:name":["web01"],"_xml":{"element":"h:host","path":"/inv:inventory/h:host","index":0}}"#
    );
    assert_eq!(
        records(INVENTORY, &mode(Namespaces::Expand))[0],
        r#"{"@{urn:example:host}id":"a1","{urn:example:host}name":["web01"],"_xml":{"element":"{urn:example:host}host","path":"/{urn:example:inv}inventory/{urn:example:host}host","index":0}}"#
    );
}

const PM: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<measCollecFile xmlns="http://www.3gpp.org/ftp/specs/archive/32_series/32.435#measCollec">
  <fileHeader fileFormatVersion="32.435 V10.0" vendorName="Company NN">
    <measCollec beginTime="2000-03-01T14:00:00+02:00"/>
  </fileHeader>
  <measData>
    <measInfo measInfoId="RNC-Cell">
      <measValue measObjLdn="Gbg-997"><r p="1">234</r></measValue>
      <measValue measObjLdn="Gbg-998"><r p="1">890</r><suspect>true</suspect></measValue>
    </measInfo>
  </measData>
  <fileFooter><measCollec endTime="2000-03-01T14:15:00+02:00"/></fileFooter>
</measCollecFile>"#;

#[test]
fn three_different_children_make_one_whole_record() {
    let out = records(PM, &XmlConfig::default());
    assert_eq!(out.len(), 1);
    assert!(out[0].starts_with(
        r#"{"fileHeader":[{"@fileFormatVersion":"32.435 V10.0","@vendorName":"Company NN","measCollec":[{"@beginTime":"2000-03-01T14:00:00+02:00"}]}],"measData":["#
    ));
    assert!(
        out[0].ends_with(
            r#""_xml":{"element":"measCollecFile","path":"/measCollecFile","index":0}}"#
        )
    );
}

#[test]
fn a_record_path_overrides_the_split() {
    let cfg = XmlConfig {
        record: RecordSpec::try_from("/measCollecFile/measData/measInfo/measValue".to_owned())
            .unwrap(),
        ..XmlConfig::default()
    };
    let out = records(PM, &cfg);
    assert_eq!(
        out,
        [
            r##"{"@measObjLdn":"Gbg-997","r":[{"@p":"1","#text":"234"}],"_xml":{"element":"measValue","path":"/measCollecFile/measData/measInfo/measValue","index":0}}"##,
            r##"{"@measObjLdn":"Gbg-998","r":[{"@p":"1","#text":"890"}],"suspect":["true"],"_xml":{"element":"measValue","path":"/measCollecFile/measData/measInfo/measValue","index":1}}"##,
        ]
    );
    assert!(RecordSpec::try_from("a/b".to_owned()).is_err());
    assert!(RecordSpec::try_from("/a//b".to_owned()).is_err());
}

#[test]
fn a_record_spec_writes_only_what_reads_back() {
    for text in ["auto", "/feed/entry"] {
        let spec = RecordSpec::try_from(text.to_owned()).unwrap();
        let json = serde_json::to_string(&spec).unwrap();
        assert_eq!(json, format!("{text:?}"));
        assert_eq!(serde_json::from_str::<RecordSpec>(&json).unwrap(), spec);
    }
    // `check` finds what serde rejects.
    for bad in [vec![], vec![String::new()], vec!["a/b".to_owned()]] {
        let cfg = XmlConfig {
            record: RecordSpec::Path(bad),
            ..XmlConfig::default()
        };
        assert!(serde_json::to_string(&cfg).is_err(), "{:?}", cfg.record);
        assert!(cfg.check().is_err(), "{:?}", cfg.record);
    }
    for path in ["/a//b", "/a/@b/c", "a.@id.b", "a..c", "no/slash", ""] {
        let cfg = XmlConfig {
            carry: vec![("k".to_owned(), path.to_owned())],
            ..XmlConfig::default()
        };
        assert!(serde_json::to_string(&cfg).is_err(), "{path:?}");
        assert!(cfg.check().is_err(), "{path:?}");
        let text = format!(r#"{{"carry": {{"k": "{path}"}}}}"#);
        assert!(serde_json::from_str::<XmlConfig>(&text).is_err(), "{path}");
    }
    let mut twice = XmlConfig::default();
    twice.envelopes.push(twice.envelopes[0].clone());
    assert!(serde_json::to_string(&twice).is_err());
    let json = serde_json::to_string(&XmlConfig::default()).unwrap();
    assert_eq!(
        serde_json::from_str::<XmlConfig>(&json).unwrap(),
        XmlConfig::default()
    );
}

#[test]
fn arrays_auto_and_single() {
    let doc = "<rows><row><a>1</a><b>2</b><b>3</b></row><row><a>4</a></row></rows>";
    let auto = XmlConfig {
        arrays: Arrays::Auto,
        ..XmlConfig::default()
    };
    assert_eq!(
        records(doc, &auto)[0],
        r#"{"a":"1","b":["2","3"],"_xml":{"element":"row","path":"/rows/row","index":0}}"#
    );
    let single = XmlConfig {
        single: vec!["/rows/row/a".to_owned(), "/rows/row/b".to_owned()],
        ..XmlConfig::default()
    };
    // A single name that repeats stays an array rather than losing values.
    assert_eq!(
        records(doc, &single)[0],
        r#"{"a":"1","b":["2","3"],"_xml":{"element":"row","path":"/rows/row","index":0}}"#
    );
    let dotted = XmlConfig {
        single: vec!["rows.row.a".to_owned(), r#"rows["row"].b"#.to_owned()],
        ..XmlConfig::default()
    };
    assert_eq!(records(doc, &dotted), records(doc, &single));
    let named = XmlConfig {
        single: vec![r#"r["a.b"]"#.to_owned()],
        ..XmlConfig::default()
    };
    assert!(
        records("<r><a.b>1</a.b><c>2</c></r>", &named)[0].starts_with(r#"{"a.b":"1","c":["2"]"#)
    );
    for (meta_key, want) in [
        (
            Some("meta".to_owned()),
            r#"{"a":"1","b":["2","3"],"meta":{"element":"row","path":"/rows/row","index":0}}"#,
        ),
        (None, r#"{"a":"1","b":["2","3"]}"#),
    ] {
        let cfg = XmlConfig {
            meta_key,
            ..auto.clone()
        };
        assert_eq!(records(doc, &cfg)[0], want);
    }
}

#[test]
fn text_entities_cdata_and_mixed_content() {
    let doc = "<a x=\"1 &amp; 2\">  one &lt;&#x41;&#66;&gt; <![CDATA[<raw>]]> <b/> two  </a>";
    let out = to_json(doc.as_bytes(), &XmlConfig::default()).unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        r##"{"@x":"1 & 2","b":[""],"#text":"one <AB> <raw>  two","_xml":{"element":"a","path":"/a","index":0}}"##
    );
}

#[test]
fn trim_text_off_keeps_each_text_as_written() {
    let keep = XmlConfig {
        trim_text: false,
        meta_key: None,
        ..XmlConfig::default()
    };
    let trim = XmlConfig {
        meta_key: None,
        ..XmlConfig::default()
    };
    let mixed = "<a x=\"1 &amp; 2\">  one &lt;&#x41;&#66;&gt; <![CDATA[<raw>]]> <b/> two  </a>";
    let out = to_json(mixed.as_bytes(), &keep).unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        r##"{"@x":"1 & 2","b":[""],"#text":"  one <AB> <raw>  two  "}"##
    );
    // An object store's listing: the spaces in a key belong to the key, and
    // the indentation between elements is no text either way.
    let listing = "<ListBucketResult>\n  <Contents>\n    <Key> a b </Key>\n    <Size>3</Size>\n  </Contents>\n  <Contents><Key>c</Key><Size> </Size></Contents>\n</ListBucketResult>";
    for (cfg, want) in [
        (
            &trim,
            [
                r#"{"Key":["a b"],"Size":["3"]}"#,
                r#"{"Key":["c"],"Size":[""]}"#,
            ],
        ),
        (
            &keep,
            [
                r#"{"Key":[" a b "],"Size":["3"]}"#,
                r#"{"Key":["c"],"Size":[" "]}"#,
            ],
        ),
    ] {
        assert_eq!(records(listing, cfg), want);
    }
    // White space alone is the text of an element with no child, attributes or not.
    let attrs = r#"<k a="1">  </k>"#;
    assert_eq!(
        records(attrs, &keep),
        [r##"{"@a":"1","#text":"  "}"##.to_owned()]
    );
    assert_eq!(records(attrs, &trim), [r#"{"@a":"1"}"#.to_owned()]);
    let cfg: XmlConfig = serde_json::from_str(r#"{"trim_text": false}"#).unwrap();
    assert!(!cfg.trim_text && XmlConfig::default().trim_text);
}

#[test]
fn trim_text_off_keeps_a_faults_text_too() {
    let fault = |reason: &str| {
        format!(
            "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><soap:Fault><faultcode>soap:Client</faultcode><faultstring>{reason}</faultstring></soap:Fault></soap:Body></soap:Envelope>"
        )
    };
    for (trim_text, want) in [(true, "Invalid session"), (false, " Invalid session ")] {
        let cfg = XmlConfig {
            trim_text,
            ..XmlConfig::default()
        };
        match to_records(fault(" Invalid session ").as_bytes(), &cfg) {
            Err(XmlError::SoapFault(f)) => assert_eq!(f.reason, want),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn hostile_and_broken_documents_are_refused() {
    let cfg = XmlConfig::default();
    let err = |doc: &str| to_records(doc.as_bytes(), &cfg).unwrap_err();
    assert_eq!(
        err("<!DOCTYPE x [<!ENTITY a \"aaaa\">]><x>&a;</x>"),
        XmlError::Doctype
    );
    let mut stream = XmlRecords::new(Arc::new(cfg.clone()));
    let mut out = Vec::new();
    let mut bytes = b"<!DOCTYPE".chunks(1);
    let refused = bytes.find_map(|b| stream.feed(b, &mut out).err());
    assert_eq!(refused, Some(XmlError::Doctype));
    assert!(matches!(err("<a><b></a>"), XmlError::Malformed { .. }));
    assert!(matches!(err("<a>&nbsp;</a>"), XmlError::Malformed { .. }));
    assert!(matches!(err("<a>"), XmlError::Malformed { .. }));
    assert!(matches!(err(""), XmlError::Malformed { .. }));
    assert!(matches!(err("<a/><b/>"), XmlError::Malformed { .. }));
    assert_eq!(
        err("<?xml version=\"1.0\" encoding=\"no-such-charset\"?><a/>"),
        XmlError::Encoding {
            label: "no-such-charset".to_owned()
        }
    );
    let deep = "<a>".repeat(65) + &"</a>".repeat(65);
    assert_eq!(err(&deep), XmlError::TooDeep { max: 64 });
    let tight = XmlConfig {
        limits: XmlLimits {
            max_record_bytes: 64,
            max_attributes: 2,
            ..XmlLimits::default()
        },
        ..XmlConfig::default()
    };
    let big = format!("<rows><row>{}</row><row/></rows>", "x".repeat(100));
    assert_eq!(
        to_records(big.as_bytes(), &tight).unwrap_err(),
        XmlError::RecordTooLarge { max: 64 }
    );
    assert_eq!(
        to_records(b"<a x=\"1\" y=\"2\" z=\"3\"/>", &tight).unwrap_err(),
        XmlError::TooManyAttributes { max: 2 }
    );
}

#[test]
fn xml_media_types() {
    for t in [
        "application/xml",
        "text/xml; charset=utf-8",
        "application/soap+xml",
        "APPLICATION/ATOM+XML",
    ] {
        assert!(is_xml_media_type(t), "{t}");
    }
    for t in ["application/json", "text/plain", "application/xmlx"] {
        assert!(!is_xml_media_type(t), "{t}");
    }
}

#[test]
fn config_reads_from_yaml_shaped_json_and_writes_back() {
    let cfg: XmlConfig = serde_json::from_str(
        r#"{"record": "/feed/entry", "arrays": "auto", "namespaces": "keep", "limits": {"max_depth": 8},
            "carry": {"z": "/feed/@id", "a": "feed.title"}}"#,
    )
    .unwrap();
    let written = serde_json::to_string(&cfg).unwrap();
    assert!(
        written.contains(r#""carry":{"z":"/feed/@id","a":"feed.title"}"#),
        "{written}"
    );
    assert_eq!(serde_json::from_str::<XmlConfig>(&written).unwrap(), cfg);
    assert_eq!(
        cfg.record,
        RecordSpec::Path(vec!["feed".into(), "entry".into()])
    );
    assert_eq!(cfg.limits.max_depth, 8);
    assert_eq!(cfg.limits.max_attributes, 256);
    assert_eq!(cfg.meta_key.as_deref(), Some("_xml"));
    let bare: XmlConfig = serde_json::from_str(r#"{"meta_key": null}"#).unwrap();
    assert_eq!(bare.meta_key, None);
    assert!(serde_json::from_str::<XmlConfig>(r#"{"recrod": "auto"}"#).is_err());
}

#[test]
fn a_line_break_cut_between_cr_and_lf_reads_as_one() {
    let cfg = Arc::new(XmlConfig::default());
    let doc = b"<rows><row>a\r\nb</row><row>c\r\nd</row></rows>";
    let whole = to_records(doc, &cfg).unwrap();
    assert!(String::from_utf8_lossy(&whole[0]).starts_with(r##"{"#text":"a\nb""##));
    for cut in 0..=doc.len() {
        let mut stream = XmlRecords::new(Arc::clone(&cfg));
        let mut out = Vec::new();
        stream.feed(&doc[..cut], &mut out).unwrap();
        stream.feed(&doc[cut..], &mut out).unwrap();
        stream.finish(&mut out).unwrap();
        assert_eq!(out, whole, "cut at {cut}");
    }
}

#[test]
fn mixed_content_survives_every_chunk_boundary() {
    let cfg = Arc::new(XmlConfig::default());
    let doc = "<r><a x=\"1 &amp; 2\">  one &lt;&#x41;&#66;&gt; <![CDATA[<raw>]]> <b/> two \r\n three </a><a>x</a></r>";
    let whole = to_records(doc.as_bytes(), &cfg).unwrap();
    for cut in 0..=doc.len() {
        let mut stream = XmlRecords::new(Arc::clone(&cfg));
        let mut out = Vec::new();
        stream.feed(&doc.as_bytes()[..cut], &mut out).unwrap();
        stream.feed(&doc.as_bytes()[cut..], &mut out).unwrap();
        stream.finish(&mut out).unwrap();
        assert_eq!(
            out.iter()
                .map(|r| String::from_utf8_lossy(r))
                .collect::<Vec<_>>(),
            whole
                .iter()
                .map(|r| String::from_utf8_lossy(r))
                .collect::<Vec<_>>(),
            "cut at {cut}"
        );
    }
}

const PM_FULL: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<measCollecFile xmlns="http://www.3gpp.org/ftp/specs/archive/32_series/32.435#measCollec">
  <fileHeader fileFormatVersion="32.435 V10.0" vendorName="Company NN" dnPrefix="DC=a1.companyNN.com,SubNetwork=1,IRPAgent=1">
    <fileSender localDn="SubNetwork=CountryNN,MeContext=MEC-Gbg-1,ManagedElement=RNC-Gbg-1" elementType="RNC"/>
    <measCollec beginTime="2000-03-01T14:00:00+02:00"/>
  </fileHeader>
  <measData>
    <managedElement localDn="SubNetwork=CountryNN,MeContext=MEC-Gbg-1,ManagedElement=RNC-Gbg-1" userLabel="RNC Telecomville"/>
    <measInfo measInfoId="RNC-Cell">
      <job jobId="1231"/>
      <granPeriod duration="PT900S" endTime="2000-03-01T14:14:30+02:00"/>
      <repPeriod duration="PT1800S"/>
      <measType p="1">attTCHSeizures</measType>
      <measType p="2">succTCHSeizures</measType>
      <measValue measObjLdn="RncFunction=RF-1,UtranCell=Gbg-997">
        <r p="1">234</r>
        <r p="2">345</r>
      </measValue>
      <measValue measObjLdn="RncFunction=RF-1,UtranCell=Gbg-998">
        <r p="1">890</r>
        <r p="2">901</r>
        <suspect>true</suspect>
      </measValue>
    </measInfo>
    <measInfo measInfoId="Other">
      <measType p="1">x</measType>
      <measValue measObjLdn="o"><r p="1">1</r></measValue>
    </measInfo>
  </measData>
  <fileFooter>
    <measCollec endTime="2000-03-01T14:15:00+02:00"/>
  </fileFooter>
</measCollecFile>"#;

#[test]
fn carry_copies_the_context_a_record_sits_in() {
    let cfg: XmlConfig = serde_json::from_str(
        r#"{
            "record": "/measCollecFile/measData/measInfo/measValue",
            "carry": {
                "file_header": "/measCollecFile/fileHeader",
                "managed_element": "/measCollecFile/measData/managedElement",
                "meas_info_id": "measCollecFile.measData.measInfo.@measInfoId",
                "job": "measCollecFile.measData.measInfo.job",
                "gran_period": "/measCollecFile/measData/measInfo/granPeriod",
                "rep_period": "/measCollecFile/measData/measInfo/repPeriod",
                "meas_types": "/measCollecFile/measData/measInfo/measType"
            }
        }"#,
    )
    .unwrap();
    let out = records(PM_FULL, &cfg);
    assert_eq!(out.len(), 3);
    assert_eq!(
        out[0],
        r##"{"@measObjLdn":"RncFunction=RF-1,UtranCell=Gbg-997","r":[{"@p":"1","#text":"234"},{"@p":"2","#text":"345"}],"_xml":{"element":"measValue","path":"/measCollecFile/measData/measInfo/measValue","index":0,"context":{"file_header":[{"@fileFormatVersion":"32.435 V10.0","@vendorName":"Company NN","@dnPrefix":"DC=a1.companyNN.com,SubNetwork=1,IRPAgent=1","fileSender":[{"@localDn":"SubNetwork=CountryNN,MeContext=MEC-Gbg-1,ManagedElement=RNC-Gbg-1","@elementType":"RNC"}],"measCollec":[{"@beginTime":"2000-03-01T14:00:00+02:00"}]}],"managed_element":[{"@localDn":"SubNetwork=CountryNN,MeContext=MEC-Gbg-1,ManagedElement=RNC-Gbg-1","@userLabel":"RNC Telecomville"}],"meas_info_id":"RNC-Cell","job":[{"@jobId":"1231"}],"gran_period":[{"@duration":"PT900S","@endTime":"2000-03-01T14:14:30+02:00"}],"rep_period":[{"@duration":"PT1800S"}],"meas_types":[{"@p":"1","#text":"attTCHSeizures"},{"@p":"2","#text":"succTCHSeizures"}]}}}"##
    );
    assert!(out[1].contains(r#""suspect":["true"],"_xml""#));
    // A new measInfo clears the last one's id, job, periods and types.
    assert!(out[2].ends_with(
        r##""context":{"file_header":[{"@fileFormatVersion":"32.435 V10.0","@vendorName":"Company NN","@dnPrefix":"DC=a1.companyNN.com,SubNetwork=1,IRPAgent=1","fileSender":[{"@localDn":"SubNetwork=CountryNN,MeContext=MEC-Gbg-1,ManagedElement=RNC-Gbg-1","@elementType":"RNC"}],"measCollec":[{"@beginTime":"2000-03-01T14:00:00+02:00"}]}],"managed_element":[{"@localDn":"SubNetwork=CountryNN,MeContext=MEC-Gbg-1,ManagedElement=RNC-Gbg-1","@userLabel":"RNC Telecomville"}],"meas_info_id":"Other","meas_types":[{"@p":"1","#text":"x"}]}}}"##
    ));
    // A namespace declaration is no attribute, whatever prefix it binds.
    let id: XmlConfig =
        serde_json::from_str(r#"{"record": "/r/i", "carry": {"id": "/r/@id"}}"#).unwrap();
    for (attrs, want) in [(r#" id="42""#, true), ("", false)] {
        let doc = format!(r#"<r xmlns:id="urn:example"{attrs}><i/></r>"#);
        let out = &records(&doc, &id)[0];
        assert_eq!(out.contains(r#""context":{"id":"42"}"#), want, "{out}");
        assert!(!out.contains("urn:example"), "{out}");
    }
}

#[test]
fn a_soap_response_unwraps_to_its_items() {
    let doc = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Header><ns:Session xmlns:ns="urn:example:svc">abc123</ns:Session></soap:Header>
  <soap:Body>
    <ns:GetAlarmsResponse xmlns:ns="urn:example:svc">
      <ns:alarm id="1"><ns:severity>major</ns:severity></ns:alarm>
      <ns:alarm id="2"><ns:severity>minor</ns:severity></ns:alarm>
    </ns:GetAlarmsResponse>
  </soap:Body>
</soap:Envelope>"#;
    let out = records(doc, &XmlConfig::default());
    assert_eq!(out.len(), 2);
    assert_eq!(
        out[0],
        r#"{"@id":"1","severity":["major"],"_xml":{"element":"alarm","path":"/Envelope/Body/GetAlarmsResponse/alarm","index":0,"soap":{"version":"1.1","header":{"Session":["abc123"]}}}}"#
    );
    assert!(out[1].contains(r#""soap":{"version":"1.1"}"#), "{}", out[1]);
    assert!(!out[1].contains("Session"), "{}", out[1]);
    let off = XmlConfig {
        dialects: Envelopes::Off,
        ..XmlConfig::default()
    };
    let plain = records(doc, &off);
    assert_eq!(plain.len(), 1);
    assert!(plain[0].ends_with(r#""_xml":{"element":"Envelope","path":"/Envelope","index":0}}"#));
}

#[test]
fn soap_faults_are_typed_errors() {
    let v11 = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <soap:Fault>
      <faultcode>soap:Client</faultcode>
      <faultstring>Invalid session</faultstring>
      <detail><e:code xmlns:e="urn:example:err">401</e:code></detail>
    </soap:Fault>
  </soap:Body>
</soap:Envelope>"#;
    let v12 = r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns:m="urn:example:err">
  <env:Body>
    <env:Fault>
      <env:Code><env:Value>env:Sender</env:Value><env:Subcode><env:Value>m:BadSession</env:Value></env:Subcode></env:Code>
      <env:Reason><env:Text xml:lang="en">Invalid session</env:Text></env:Reason>
      <env:Detail><m:hint>re-authenticate</m:hint></env:Detail>
    </env:Fault>
  </env:Body>
</env:Envelope>"#;
    let v11_json =
        r#"{"version":"1.1","code":"Client","reason":"Invalid session","detail":{"code":["401"]}}"#;
    let v12_json = r#"{"version":"1.2","code":"Sender","subcode":"BadSession","reason":"Invalid session","detail":{"hint":["re-authenticate"]}}"#;
    let long = v11.replace(
        "<soap:Body>",
        "<soap:Header><h>1</h></soap:Header><soap:Body>",
    );
    let spelled = long.replace("envelope/", "envelope&#47;");
    // The split settled while the header is still open.
    let mut early = XmlConfig::default();
    early.limits.detect_bytes = 90;
    for (doc, cfg, want) in [
        (v11, XmlConfig::default(), v11_json),
        (v12, XmlConfig::default(), v12_json),
        (&long, XmlConfig::default(), v11_json),
        (&spelled, XmlConfig::default(), v11_json),
        (&long, early, v11_json),
    ] {
        let (mut stream, mut out) = (XmlRecords::new(Arc::new(cfg)), Vec::new());
        let (start, rest) = doc.as_bytes().split_at(90);
        let got = stream
            .feed(start, &mut out)
            .and_then(|()| stream.feed(rest, &mut out))
            .and_then(|()| stream.finish(&mut out));
        match got {
            Err(e @ XmlError::SoapFault(_)) => {
                assert_eq!(e.kind(), "soap_fault");
                let XmlError::SoapFault(fault) = e else {
                    unreachable!("matched above")
                };
                assert_eq!(String::from_utf8(fault.to_json()).unwrap(), want);
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn declared_encodings_decode_as_they_stream() {
    let cfg = Arc::new(XmlConfig::default());
    let mut latin1 = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><rows><row>caf".to_vec();
    latin1.push(0xE9);
    latin1.extend_from_slice(b"</row><row>x</row></rows>");
    let whole = to_records(&latin1, &cfg).unwrap();
    assert_eq!(
        String::from_utf8(whole[0].clone()).unwrap(),
        "{\"#text\":\"caf\u{e9}\",\"_xml\":{\"element\":\"row\",\"path\":\"/rows/row\",\"index\":0}}"
    );
    for cut in 0..=latin1.len() {
        let mut stream = XmlRecords::new(Arc::clone(&cfg));
        let mut out = Vec::new();
        stream.feed(&latin1[..cut], &mut out).unwrap();
        stream.feed(&latin1[cut..], &mut out).unwrap();
        stream.finish(&mut out).unwrap();
        assert_eq!(out, whole, "cut at {cut}");
    }

    let text = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><rows><row>\u{e9}t\u{e9}</row><row>y</row></rows>";
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    let out = to_records(&utf16, &cfg).unwrap();
    assert!(
        String::from_utf8(out[0].clone())
            .unwrap()
            .starts_with("{\"#text\":\"\u{e9}t\u{e9}\"")
    );

    let mut bad = b"<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><a>".to_vec();
    bad.extend_from_slice(&[0x81, 0x20]);
    bad.extend_from_slice(b"</a>");
    for bad in [
        &bad[..],
        b"\xFF\xFE<\0a\0/\0>\0\0\xD8",
        b"\xFF\xFE<\0a\0/\0>",
    ] {
        let err = to_records(bad, &cfg).unwrap_err();
        assert_eq!(err.class(), ErrorClass::Malformed, "{err}");
    }

    // The records before a bad byte or a bad tag come out however the document is cut.
    let rows = Arc::new(XmlConfig {
        record: RecordSpec::try_from("/a/b".to_owned()).unwrap(),
        ..XmlConfig::default()
    });
    for doc in [
        &b"<?xml version=\"1.0\" encoding=\"ISO-8859-8\"?><a><b>x</b><b>y</b>\xBF</a>"[..],
        b"<a><b>x</b><b>y</b></c>",
    ] {
        for size in [1, doc.len()] {
            let mut stream = XmlRecords::new(Arc::clone(&rows));
            let mut out = Vec::new();
            let fed = doc.chunks(size).try_for_each(|c| stream.feed(c, &mut out));
            assert!(fed.and_then(|()| stream.finish(&mut out)).is_err());
            assert_eq!(out.len(), 2, "{} bytes in reads of {size}", doc.len());
        }
    }

    // An instruction whose target only starts with `xml` declares nothing.
    for pi in [
        r#"<?xml-stylesheet encoding="windows-1252"?>"#,
        r#"<?xml-stylesheet href="encoding" type="text/xsl"?>"#,
        r#"<?xml version="1.0" standalone="yes"?><?p encoding="latin1"?>"#,
    ] {
        let out = &records(&format!("{pi}<r>\u{e9}</r>"), &cfg)[0];
        assert!(out.starts_with("{\"#text\":\"\u{e9}\""), "{pi}: {out}");
    }

    // A chunk after `finish` is the caller's mistake in any encoding.
    for doc in [&b"<a/>"[..], b"\xFF\xFE<\0a\0/\0>\0"] {
        let (mut stream, mut out) = (XmlRecords::new(Arc::clone(&cfg)), Vec::new());
        stream.feed(doc, &mut out).unwrap();
        stream.finish(&mut out).unwrap();
        stream.finish(&mut out).unwrap();
        let err = stream.feed(doc, &mut out).unwrap_err();
        assert_eq!(err.class(), ErrorClass::State, "{err}");
        assert_eq!(out.len(), 1);
    }
}

/// Real documents from the corpus, their XML declarations dropped so each
/// can sit inside an envelope.
fn corpus_documents() -> [&'static str; 2] {
    let strip = |doc: &'static str| doc.split_once("?>").map_or(doc, |(_, rest)| rest).trim();
    [
        strip(include_str!(
            "../../../../../../crates/grippo-bench/benches/instr/fixtures/jc/tests/fixtures/generic/xml-cd_catalog.xml"
        )),
        strip(include_str!(
            "../../../../../../crates/grippo-bench/benches/instr/fixtures/jc/tests/fixtures/generic/xml-foodmenu.xml"
        )),
    ]
}

const SOAP_11: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const SOAP_12: &str = "http://www.w3.org/2003/05/soap-envelope";

fn soap(namespace: &str, doc: &str) -> String {
    format!(
        r#"<s:Envelope xmlns:s="{namespace}"><s:Header><id>7</id></s:Header><s:Body>{doc}</s:Body></s:Envelope>"#
    )
}

fn wrapper(namespace: &str, doc: &str) -> String {
    format!(
        r#"<w:Wrapper xmlns:w="{namespace}"><w:Meta><id>7</id></w:Meta><w:Payload>{doc}</w:Payload></w:Wrapper>"#
    )
}

fn wrapper_spec(namespace: &str, version: &str) -> EnvelopeSpec {
    EnvelopeSpec {
        version: version.to_owned(),
        namespace: namespace.to_owned(),
        element: "Wrapper".to_owned(),
        content: "Payload".to_owned(),
        header: Some("Meta".to_owned()),
        fault: Some("Payload/Error".to_owned()),
        fault_fields: FaultPaths {
            code: Some("code".to_owned()),
            reason: Some("text".to_owned()),
            ..FaultPaths::default()
        },
    }
}

/// The records without `_xml`, so a document reads the same wherever it sits.
fn content(doc: &str, cfg: &XmlConfig) -> Vec<String> {
    let cfg = XmlConfig {
        meta_key: None,
        ..cfg.clone()
    };
    records(doc, &cfg)
}

/// The envelope version a document was unwrapped as, `None` for none.
fn unwrapped_as(doc: &str, cfg: &XmlConfig) -> Option<String> {
    let first: serde_json::Value = serde_json::from_str(&records(doc, cfg)[0]).unwrap();
    first["_xml"]["soap"]["version"].as_str().map(str::to_owned)
}

fn with_envelopes(envelopes: Vec<EnvelopeSpec>) -> XmlConfig {
    XmlConfig {
        envelopes,
        ..XmlConfig::default()
    }
}

#[test]
fn soap_envelopes_unwrap_by_default() {
    let cfg = XmlConfig::default();
    assert!(cfg.check().is_ok());
    for doc in corpus_documents() {
        let bare = content(doc, &cfg);
        assert!(bare.len() > 1, "{bare:?}");
        for (namespace, version) in [(SOAP_11, "1.1"), (SOAP_12, "1.2")] {
            let wrapped = soap(namespace, doc);
            assert_eq!(content(&wrapped, &cfg), bare, "{version}");
            assert_eq!(unwrapped_as(&wrapped, &cfg).as_deref(), Some(version));
        }
        // Not an envelope of the config's: read as plain XML.
        let other = wrapper("urn:x", doc);
        assert_eq!(unwrapped_as(&other, &cfg), None);
    }
}

#[test]
fn a_config_lists_its_own_envelopes() {
    let mut added = XmlConfig::default();
    added.envelopes.push(wrapper_spec("urn:x", "w1"));
    let replaced = with_envelopes(vec![wrapper_spec("urn:x", "w1")]);
    let off = XmlConfig {
        dialects: Envelopes::Off,
        ..added.clone()
    };
    for doc in corpus_documents() {
        let bare = content(doc, &XmlConfig::default());
        let custom = wrapper("urn:x", doc);
        let soapy = soap(SOAP_11, doc);
        assert_eq!(content(&custom, &added), bare);
        assert_eq!(unwrapped_as(&custom, &added).as_deref(), Some("w1"));
        assert_eq!(unwrapped_as(&soapy, &added).as_deref(), Some("1.1"));
        // A list given replaces the SOAP defaults.
        assert_eq!(unwrapped_as(&custom, &replaced).as_deref(), Some("w1"));
        assert_eq!(unwrapped_as(&soapy, &replaced), None);
        // Off wins over any list.
        assert_eq!(unwrapped_as(&custom, &off), None);
        assert_eq!(unwrapped_as(&soapy, &off), None);
    }
    let fault = r#"<w:Wrapper xmlns:w="urn:x"><w:Payload><w:Error><code>x:Busy</code><text>try later</text></w:Error></w:Payload></w:Wrapper>"#;
    match to_records(fault.as_bytes(), &added) {
        Err(XmlError::SoapFault(f)) => assert_eq!(
            String::from_utf8(f.to_json()).unwrap(),
            r#"{"version":"w1","code":"Busy","reason":"try later"}"#
        ),
        other => panic!("{other:?}"),
    }
}

/// Two configs with different envelopes, read at once in one process.
#[test]
fn two_configs_keep_their_own_envelopes() {
    let a = Arc::new(with_envelopes(vec![wrapper_spec("urn:a", "a")]));
    let b = Arc::new(with_envelopes(vec![wrapper_spec("urn:b", "b")]));
    let [doc, _] = corpus_documents();
    let to_a = wrapper("urn:a", doc);
    let to_b = wrapper("urn:b", doc);
    std::thread::scope(|s| {
        let mut runs = Vec::new();
        for _ in 0..4 {
            runs.push(s.spawn(|| {
                (
                    unwrapped_as(&to_a, &a),
                    unwrapped_as(&to_b, &a),
                    unwrapped_as(&to_a, &b),
                    unwrapped_as(&to_b, &b),
                )
            }));
        }
        for run in runs {
            assert_eq!(
                run.join().unwrap(),
                (Some("a".to_owned()), None, None, Some("b".to_owned()))
            );
        }
    });
    // Two readers fed in turns keep theirs too.
    let mut ra = XmlRecords::new(Arc::clone(&a));
    let mut rb = XmlRecords::new(Arc::clone(&b));
    let (mut oa, mut ob) = (Vec::new(), Vec::new());
    for chunk in to_a.as_bytes().chunks(64) {
        ra.feed(chunk, &mut oa).unwrap();
        rb.feed(chunk, &mut ob).unwrap();
    }
    ra.finish(&mut oa).unwrap();
    rb.finish(&mut ob).unwrap();
    assert!(String::from_utf8_lossy(&oa[0]).contains(r#""version":"a""#));
    assert!(!String::from_utf8_lossy(&ob[0]).contains(r#""soap""#));
}

#[test]
fn a_duplicate_envelope_reads_with_the_first_listed() {
    let cfg = with_envelopes(vec![
        wrapper_spec("urn:x", "first"),
        wrapper_spec("urn:x", "second"),
    ]);
    assert_eq!(
        cfg.check(),
        Err(EnvelopeError::Duplicate {
            namespace: "urn:x".to_owned(),
            element: "Wrapper".to_owned(),
        })
    );
    for doc in corpus_documents() {
        assert_eq!(
            unwrapped_as(&wrapper("urn:x", doc), &cfg).as_deref(),
            Some("first")
        );
    }
}

#[test]
fn an_envelope_with_a_bad_path_never_matches() {
    let plain = XmlConfig {
        dialects: Envelopes::Off,
        ..XmlConfig::default()
    };
    let mut specs = Vec::new();
    for (row, set) in [
        (
            "content",
            (|s, p| s.content = p) as fn(&mut EnvelopeSpec, String),
        ),
        ("header", |s, p| s.header = Some(p)),
        ("fault", |s, p| s.fault = Some(p)),
        ("code", |s, p| s.fault_fields.code = Some(p)),
        ("subcode", |s, p| s.fault_fields.subcode = Some(p)),
        ("reason", |s, p| s.fault_fields.reason = Some(p)),
        ("node", |s, p| s.fault_fields.node = Some(p)),
        ("role", |s, p| s.fault_fields.role = Some(p)),
        ("detail", |s, p| s.fault_fields.detail = Some(p)),
    ] {
        for path in ["a//b", "", "Meta/"] {
            let mut spec = wrapper_spec("urn:x", "w1");
            set(&mut spec, path.to_owned());
            specs.push((format!("{row} {path:?}"), spec));
        }
    }
    for (row, spec) in specs {
        let cfg = with_envelopes(vec![spec]);
        assert_eq!(
            cfg.check(),
            Err(EnvelopeError::BadPath(["{", "urn:x", "}Wrapper"].concat())),
            "{row}"
        );
        for doc in corpus_documents() {
            let wrapped = wrapper("urn:x", doc);
            assert_eq!(unwrapped_as(&wrapped, &cfg), None, "{row}");
            assert_eq!(records(&wrapped, &cfg), records(&wrapped, &plain), "{row}");
        }
    }
}

#[test]
fn serde_rejects_a_bad_envelope_list() {
    let spec = |ns: &str, content: &str| {
        format!(r#"{{"version":"w","namespace":"{ns}","element":"Wrapper","content":"{content}"}}"#)
    };
    let read =
        |list: &str| serde_json::from_str::<XmlConfig>(&format!(r#"{{"envelopes":[{list}]}}"#));
    let custom = read(&spec("urn:x", "Payload")).unwrap();
    assert_eq!(custom.envelopes.len(), 1);
    assert!(custom.check().is_ok());
    let twice = read(&format!(
        "{},{}",
        spec("urn:x", "Payload"),
        spec("urn:x", "Other")
    ));
    let duplicate = EnvelopeError::Duplicate {
        namespace: "urn:x".to_owned(),
        element: "Wrapper".to_owned(),
    };
    assert!(
        twice
            .unwrap_err()
            .to_string()
            .contains(&duplicate.to_string())
    );
    let bad_path = EnvelopeError::BadPath(["{", "urn:x", "}Wrapper"].concat());
    let with_fault = |fields: &str| {
        let spec = spec("urn:x", "Payload");
        format!(r#"{},"fault_fields":{fields}}}"#, &spec[..spec.len() - 1])
    };
    assert!(read(&with_fault(r#"{"code":"faultcode"}"#)).is_ok());
    for bad in [
        spec("urn:x", "a//b"),
        with_fault(r#"{"code":""}"#),
        with_fault(r#"{"detail":"a//b"}"#),
        with_fault(r#"{"role":"x/"}"#),
    ] {
        let err = read(&bad).unwrap_err().to_string();
        assert!(err.contains(&bad_path.to_string()), "{bad}: {err}");
    }
    assert_eq!(
        serde_json::from_str::<XmlConfig>("{}").unwrap().envelopes,
        XmlConfig::default().envelopes
    );
}

/// A reader that settles on its records before the document ends reads the
/// end tags around them in later chunks: an envelope, or a document past
/// `detect_bytes`.
#[test]
fn closing_tags_after_the_records_read_in_any_chunks() {
    let early = XmlConfig {
        limits: XmlLimits {
            detect_bytes: 256,
            ..XmlLimits::default()
        },
        ..XmlConfig::default()
    };
    let mut custom = XmlConfig::default();
    custom.envelopes.push(wrapper_spec("urn:x", "w"));
    for doc in corpus_documents() {
        for (wrapped, cfg) in [
            (doc.to_owned(), &early),
            (soap(SOAP_11, doc), &custom),
            (wrapper("urn:x", doc), &custom),
        ] {
            let whole = records(&wrapped, cfg);
            for size in [1, 7, 64, 500] {
                let mut reader = XmlRecords::new(Arc::new(cfg.clone()));
                let mut out = Vec::new();
                for chunk in wrapped.as_bytes().chunks(size) {
                    reader.feed(chunk, &mut out).unwrap();
                }
                reader.finish(&mut out).unwrap();
                let out: Vec<String> = out
                    .into_iter()
                    .map(|r| String::from_utf8(r).unwrap())
                    .collect();
                assert_eq!(out, whole, "chunks of {size}");
            }
        }
    }
}

/// Feed `doc` in chunks of `size` until the first error, then finish.
fn stream(mut reader: XmlRecords, doc: &str, size: usize) -> (Vec<String>, Option<XmlError>) {
    let mut out = Vec::new();
    let mut result = Ok(());
    for chunk in doc.as_bytes().chunks(size) {
        result = reader.feed(chunk, &mut out);
        if result.is_err() {
            break;
        }
    }
    if result.is_ok() {
        result = reader.finish(&mut out);
    }
    let out = out
        .into_iter()
        .map(|r| String::from_utf8(r).unwrap())
        .collect();
    (out, result.err())
}

/// End tags that don't close what is open, and a document cut short, fail in
/// any chunks, and every record read before the error is a whole record from
/// before the bad part.
#[test]
fn bad_end_tags_and_truncation_fail_in_any_chunks() {
    let [cds, foods] = corpus_documents();
    let docs = [(cds, "CD", "CATALOG"), (foods, "food", "breakfast_menu")];
    let early = XmlConfig {
        limits: XmlLimits {
            detect_bytes: 256,
            ..XmlLimits::default()
        },
        ..XmlConfig::default()
    };
    for (doc, record, root) in docs {
        let (open, close) = (format!("<{record}>"), format!("</{record}>"));
        let second = doc.match_indices(&open).nth(1).unwrap().0 + open.len();
        let second_end = doc.match_indices(&close).nth(1).unwrap().0;
        let all = doc.matches(&open).count();
        // Each case, and how many records end before its bad part.
        let cases = [
            (
                "stray end tag",
                [&doc[..second], "</stray>", &doc[second..]].concat(),
                1,
            ),
            (
                "mismatched end tag",
                [
                    &doc[..second_end],
                    "</other>",
                    &doc[second_end + close.len()..],
                ]
                .concat(),
                1,
            ),
            (
                "end tag after the root",
                [doc, "</", root, ">"].concat(),
                all,
            ),
            ("truncated", doc[..second + 20].to_owned(), 1),
        ];
        for cfg in [XmlConfig::default(), early.clone()] {
            let good = records(doc, &cfg);
            assert_eq!(good.len(), all);
            let cfg = Arc::new(cfg);
            for (case, bad, before) in &cases {
                assert!(to_records(bad.as_bytes(), &cfg).is_err(), "{case}");
                assert!(to_json(bad.as_bytes(), &cfg).is_err(), "{case}");
                for size in [1, 7, 64, bad.len()] {
                    let (out, err) = stream(XmlRecords::new(Arc::clone(&cfg)), bad, size);
                    assert!(err.is_some(), "{case}, chunks of {size}");
                    assert!(out.len() <= *before, "{case}, chunks of {size}: {out:?}");
                    assert_eq!(out, good[..out.len()], "{case}, chunks of {size}");
                    // Read whole, the root is the one record: whole only when
                    // the bad part comes after it.
                    let (out, err) = stream(XmlRecords::whole(Arc::clone(&cfg)), bad, size);
                    assert!(err.is_some(), "{case} whole, chunks of {size}");
                    assert!(
                        out.len() <= usize::from(before == &all),
                        "{case} whole, {size}"
                    );
                }
            }
        }
    }
}

/// A config whose record cap is `max`, the record at `path` and the rest the
/// defaults.
fn capped(max: usize, record: &str) -> XmlConfig {
    XmlConfig {
        record: RecordSpec::try_from(record.to_owned()).unwrap(),
        limits: XmlLimits {
            max_record_bytes: max,
            ..XmlLimits::default()
        },
        ..XmlConfig::default()
    }
}

/// Feed `chunk` over and over until a feed fails, at most `feeds` times.
fn feed_until_error(reader: &mut XmlRecords, chunk: &[u8], feeds: usize) -> Option<XmlError> {
    let mut out = Vec::new();
    (0..feeds).find_map(|_| reader.feed(chunk, &mut out).err())
}

/// Text that runs to the end of every chunk is held until it ends, so the cap
/// has to count what is held, in a record or between them.
#[test]
fn text_still_open_at_the_end_of_a_chunk_is_held_within_the_cap() {
    let max = 1024;
    let (text, marks) = ([b'x'; 100], "\u{feff}".repeat(40));
    for (record, opening, chunk) in [
        ("/r/a", &b"<r><a>"[..], &text[..]),
        ("/r/a", b"<r><b>", &text),
        ("/r/a", b"<r>", &text),
        ("/r/a", b"<r><a>", marks.as_bytes()),
    ] {
        let mut reader = XmlRecords::new(Arc::new(capped(max, record)));
        reader.feed(opening, &mut Vec::new()).unwrap();
        let got = feed_until_error(&mut reader, chunk, 100);
        assert_eq!(
            got,
            Some(XmlError::RecordTooLarge { max }),
            "{record} after {}",
            String::from_utf8_lossy(opening)
        );
    }
}

/// An entity ends at its `;`, so a chunk that ends on one adds nothing held to
/// the text after it, in a record or between them.
#[test]
fn an_entity_at_the_end_of_a_chunk_is_not_held_with_the_text_after_it() {
    let text = "x".repeat(200);
    let between = format!("<r>a&#x41;{text}&amp;b<i/></r>");
    let inside = format!("<r><i>a&#x41;{text}&amp;b</i></r>");
    let fits = |max: &usize| to_records(inside.as_bytes(), &capped(*max, "/r/i")).is_ok();
    // The text and `<r>`'s own 3 bytes, and the record with a cut `</i`.
    let caps = [text.len() + 3, (1..=1024).find(fits).unwrap() + 3];
    for (doc, max) in [&between, &inside].into_iter().zip(caps) {
        let cfg = Arc::new(capped(max, "/r/i"));
        let whole = to_records(doc.as_bytes(), &cfg).unwrap();
        let whole: Vec<_> = whole.iter().map(|r| String::from_utf8_lossy(r)).collect();
        for size in 1..=doc.len() {
            let (out, err) = stream(XmlRecords::new(Arc::clone(&cfg)), doc, size);
            assert_eq!(err, None, "{doc} in chunks of {size}");
            assert_eq!(out, whole, "{doc} in chunks of {size}");
        }
    }
}

/// A SOAP Header or Fault and a carried element are read into trees of their
/// own, which the record cap holds too.
#[test]
fn an_envelope_part_and_carried_context_count_against_the_cap() {
    let max = 512;
    let big = "x".repeat(max);
    let header = format!(
        r#"<s:Envelope xmlns:s="{SOAP_11}"><s:Header><h>{big}</h></s:Header><s:Body><r><i>1</i><i>2</i></r></s:Body></s:Envelope>"#
    );
    let fault = format!(
        r#"<s:Envelope xmlns:s="{SOAP_11}"><s:Body><s:Fault><faultcode>s:Server</faultcode><faultstring>{big}</faultstring></s:Fault></s:Body></s:Envelope>"#
    );
    let carry = |path: &str| XmlConfig {
        carry: vec![("k".to_owned(), path.to_owned())],
        ..capped(max, "/root/rec")
    };
    let meta = format!("<root><meta>{big}</meta><rec/><rec/></root>");
    let many = format!(
        "<root>{}<rec/><rec/></root>",
        "<m>0123456789</m>".repeat(60)
    );
    let attrs = format!(r#"<root><a id="{}"/><rec/></root>"#, "z".repeat(600));
    for (name, doc, cfg) in [
        ("header", header, capped(max, "auto")),
        ("fault", fault, capped(max, "auto")),
        ("carried tree", meta, carry("/root/meta")),
        ("carried values", many, carry("/root/m")),
        ("carried attributes", attrs, carry("/root/a/@id")),
    ] {
        for size in [usize::MAX, 64, 1] {
            let size = size.min(doc.len());
            let (_, err) = stream(XmlRecords::new(Arc::new(cfg.clone())), &doc, size);
            assert_eq!(
                err,
                Some(XmlError::RecordTooLarge { max }),
                "{name}, chunks of {size}"
            );
        }
    }
}

/// The open elements and the namespace table are owned strings, so they count
/// against the cap until their element closes.
#[test]
fn open_elements_and_namespaces_count_against_the_cap() {
    let max = 512;
    let uri = "u".repeat(30);
    let nested = |open: &dyn Fn(usize) -> String, name: &dyn Fn(usize) -> String| {
        let opens: String = (0..40).map(open).collect();
        let closes = (0..40)
            .rev()
            .map(|i| format!("</{}>", name(i)))
            .collect::<Vec<_>>()
            .concat();
        format!("<root>{opens}<rec/><rec/>{closes}</root>")
    };
    let long = |i: usize| format!("element_with_a_long_name_{i}");
    let cases = [
        (
            "namespaces",
            nested(&|_| format!(r#"<e xmlns:p="{uri}">"#), &|_| "e".to_owned()),
            format!("/root{}/rec", "/e".repeat(40)),
        ),
        (
            "element names",
            nested(&|i| format!("<{}>", long(i)), &long),
            format!(
                "/root/{}/rec",
                (0..40).map(long).collect::<Vec<_>>().join("/")
            ),
        ),
    ];
    for (name, doc, path) in cases {
        for size in [usize::MAX, 64] {
            let size = size.min(doc.len());
            let cfg = capped(max, &path);
            let (_, err) = stream(XmlRecords::new(Arc::new(cfg)), &doc, size);
            assert_eq!(
                err,
                Some(XmlError::RecordTooLarge { max }),
                "{name}, chunks of {size}"
            );
        }
        let roomy = capped(1 << 20, &path);
        assert_eq!(
            to_records(doc.as_bytes(), &roomy).unwrap().len(),
            2,
            "{name}"
        );
    }
    // One declaration lengthens every name it expands, which counts where the
    // names are read and isn't done where they aren't.
    let attrs = (0..200)
        .map(|i| format!(r#" p:a{i}="""#))
        .collect::<Vec<_>>()
        .concat();
    let doc = format!(r#"<r xmlns:p="{}"{attrs}><i/></r>"#, "u".repeat(300));
    for (record, want) in [
        ("/r", Err(XmlError::RecordTooLarge { max: 8192 })),
        ("/r/i", Ok(1)),
    ] {
        let mut cfg = capped(8192, record);
        cfg.namespaces = Namespaces::Expand;
        let got = to_records(doc.as_bytes(), &cfg).map(|out| out.len());
        assert_eq!(got, want, "{record}");
    }
    // The refusal comes before every name has been written out.
    let mut cfg = capped(8192, "/r");
    cfg.namespaces = Namespaces::Expand;
    let mut reader = stream::Records::borrowed(&cfg);
    reader.feed(doc.as_bytes(), &mut Vec::new()).unwrap_err();
    let written = reader.attr_text.len();
    assert!(written < 2 * 8192, "{written} bytes of names");
}

/// A record that opens and closes in one event, or passes the cap only at its
/// closing tag, is held to it as any other is.
#[test]
fn a_record_is_held_to_the_cap_at_the_event_that_ends_it() {
    let max = 512;
    let cfg = capped(max, "/root/rec");
    // An empty element whose attribute alone is past the cap.
    let empty = format!(r#"<root><rec a="{}"/></root>"#, "x".repeat(600));
    // A record whose span is 518 bytes: 512 up to its last child, 6 more for
    // the closing tag.
    let closing = format!("<root><rec><!--{}--></rec></root>", "c".repeat(max - 12));
    for (name, doc) in [("empty", &empty), ("closing tag", &closing)] {
        for size in [usize::MAX, 64, 1] {
            let size = size.min(doc.len());
            let (_, err) = stream(XmlRecords::new(Arc::new(cfg.clone())), doc, size);
            assert_eq!(
                err,
                Some(XmlError::RecordTooLarge { max }),
                "{name}, chunks of {size}"
            );
        }
    }
    // One of exactly 512 bytes is read.
    let inside = format!("<root><rec><!--{}--></rec></root>", "c".repeat(max - 18));
    assert_eq!(to_records(inside.as_bytes(), &cfg).unwrap().len(), 1);
}

/// A tree costs its elements as well as its bytes: 500 empty elements span
/// 2,000 bytes and hold far more.
#[test]
fn a_record_tree_is_charged_for_its_elements() {
    let doc = format!("<rows><row>{}</row><row/></rows>", "<a/>".repeat(500));
    let cfg = capped(4096, "auto");
    assert_eq!(
        to_records(doc.as_bytes(), &cfg).unwrap_err(),
        XmlError::RecordTooLarge { max: 4096 }
    );
    let roomy = capped(1 << 20, "auto");
    assert_eq!(to_records(doc.as_bytes(), &roomy).unwrap().len(), 2);
}

/// An element, attribute or text named as the metadata key is written with a
/// `_` before it, so a reader that keeps one value a key sees both.
#[test]
fn an_element_named_as_the_metadata_key_is_written_apart_from_it() {
    let cfg = XmlConfig::default();
    let out = records("<doc><r><_xml>data</_xml><a/></r><r><b/></r></doc>", &cfg);
    assert_eq!(out.len(), 2);
    let first: serde_json::Value = serde_json::from_str(&out[0]).unwrap();
    assert_eq!(first["__xml"], serde_json::json!(["data"]));
    assert_eq!(first["_xml"]["element"], "r");
    let meta_less = XmlConfig {
        meta_key: None,
        ..XmlConfig::default()
    };
    assert!(
        records("<doc><r><_xml>x</_xml></r><r/></doc>", &meta_less)[0].contains(r#""_xml":["x"]"#)
    );
    // Two keys a config makes the same are written as two, nested or not.
    let doc = r#"<r x="1"><_x>2</_x>3<n x="4"><_x>5</_x><_x>6</_x><__x>7</__x></n></r>"#;
    for (attr_prefix, text_key, meta_key, want) in [
        (
            "_",
            "#text",
            None,
            r##"{"_x":"1","__x":["2"],"n":[{"_x":"4","___x":["5","6"],"__x":["7"]}],"#text":"3"}"##,
        ),
        (
            "_",
            "_x",
            None,
            r#"{"_x":"1","__x":["2"],"n":[{"_x":"4","___x":["5","6"],"__x":["7"]}],"___x":"3"}"#,
        ),
        (
            "@",
            "n",
            None,
            r#"{"@x":"1","_x":["2"],"n":[{"@x":"4","_x":["5","6"],"__x":["7"]}],"_n":"3"}"#,
        ),
        (
            "_",
            "n",
            Some("_x"),
            r#"{"__x":"1","___x":["2"],"n":[{"_x":"4","___x":["5","6"],"__x":["7"]}],"_n":"3","_x":{"element":"r","path":"/r","index":0}}"#,
        ),
        (
            "@",
            "m",
            Some("m"),
            r#"{"@x":"1","_x":["2"],"n":[{"@x":"4","_x":["5","6"],"__x":["7"]}],"_m":"3","m":{"element":"r","path":"/r","index":0}}"#,
        ),
    ] {
        let cfg = XmlConfig {
            attr_prefix: attr_prefix.to_owned(),
            text_key: text_key.to_owned(),
            meta_key: meta_key.map(str::to_owned),
            ..XmlConfig::default()
        };
        let got = String::from_utf8(to_json(doc.as_bytes(), &cfg).unwrap()).unwrap();
        assert_eq!(got, want, "{attr_prefix} {text_key} {meta_key:?}");
        assert_eq!(repeated_keys(&got), Vec::<String>::new());
    }
}

/// An empty attribute prefix, and an element carry entry at or inside another
/// entry's element, are refused by serde and by `check`.
#[test]
fn a_config_that_writes_a_key_twice_or_drops_a_carry_is_refused() {
    let prefixless = XmlConfig {
        attr_prefix: String::new(),
        ..XmlConfig::default()
    };
    assert_eq!(prefixless.check(), Err(EnvelopeError::EmptyAttrPrefix));
    assert!(serde_json::from_str::<XmlConfig>(r#"{"attr_prefix":""}"#).is_err());
    for carry in [
        r#"{"a":"/doc/head","b":"/doc/head"}"#,
        r#"{"a":"/doc/head","b":"/doc/head/title"}"#,
        r#"{"a":"/doc/head/title","b":"doc.head"}"#,
    ] {
        let text = format!(r#"{{"carry":{carry}}}"#);
        assert!(serde_json::from_str::<XmlConfig>(&text).is_err(), "{carry}");
    }
    let apart: XmlConfig =
        serde_json::from_str(r#"{"carry":{"a":"/doc/head","b":"/doc/head/@id","c":"/doc/tail"}}"#)
            .unwrap();
    assert!(apart.check().is_ok());
    let nested = XmlConfig {
        carry: vec![
            ("a".to_owned(), "/doc/head".to_owned()),
            ("b".to_owned(), "/doc/head/title".to_owned()),
        ],
        ..XmlConfig::default()
    };
    assert_eq!(
        nested.check(),
        Err(EnvelopeError::CarryOverlap {
            key: "b".to_owned(),
            path: "/doc/head/title".to_owned(),
        })
    );
}

/// A renamed key takes a name no other key of the record uses, so a document
/// holding the metadata key and its `_` form loses neither.
#[test]
fn a_renamed_key_never_lands_on_another_key_of_the_record() {
    let cfg = XmlConfig::default();
    let out = records("<doc><r><_xml>a</_xml><__xml>b</__xml></r><r/></doc>", &cfg);
    let text = &out[0];
    assert_eq!(text.matches("\"__xml\"").count(), 1, "{text}");
    let first: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(first["__xml"], serde_json::json!(["b"]));
    assert_eq!(first["___xml"], serde_json::json!(["a"]));
    assert_eq!(first["_xml"]["element"], "r");
}

/// The SOAP header describes the whole document, so the first record carries
/// it and the rest don't.
#[test]
fn the_soap_header_goes_into_the_first_record_only() {
    let doc = soap(SOAP_11, "<r><i>1</i></r><r><i>2</i></r><r><i>3</i></r>");
    let out = records(&doc, &XmlConfig::default());
    assert_eq!(out.len(), 3);
    assert!(out[0].contains(r#""soap":{"version":"1.1","header":{"id":["7"]}}"#));
    for later in &out[1..] {
        assert!(later.contains(r#""soap":{"version":"1.1"}"#), "{later}");
        assert!(!later.contains("header"), "{later}");
    }
    for size in [1, 5, 64] {
        let (streamed, err) = stream(XmlRecords::new(Arc::new(XmlConfig::default())), &doc, size);
        assert_eq!((streamed, err), (out.clone(), None), "chunks of {size}");
    }
}

/// An envelope that never reaches its content is decided at `detect_bytes`
/// and read as one record, held within the cap, not held without end.
#[test]
fn an_envelope_with_no_content_is_not_held_past_detect_bytes() {
    let cfg = XmlConfig {
        limits: XmlLimits {
            detect_bytes: 256,
            max_record_bytes: 4096,
            ..XmlLimits::default()
        },
        ..XmlConfig::default()
    };
    let mut reader = XmlRecords::new(Arc::new(cfg.clone()));
    let mut out = Vec::new();
    reader
        .feed(
            format!(r#"<s:Envelope xmlns:s="{SOAP_11}"><s:Header>"#).as_bytes(),
            &mut out,
        )
        .unwrap();
    let got = feed_until_error(&mut reader, b"<h>0123456789</h>", 1000);
    assert_eq!(got, Some(XmlError::RecordTooLarge { max: 4096 }));
    // A header that does end, and a body that never comes, is the whole
    // document as one record.
    let doc = format!(
        r#"<s:Envelope xmlns:s="{SOAP_11}"><s:Header><h>{}</h></s:Header></s:Envelope>"#,
        "y".repeat(300)
    );
    for size in [1, 50, doc.len()] {
        let (got, err) = stream(XmlRecords::new(Arc::new(cfg.clone())), &doc, size);
        assert_eq!(err, None, "chunks of {size}");
        assert_eq!(got.len(), 1, "chunks of {size}");
        assert!(got[0].contains(r#""element":"Envelope""#), "{}", got[0]);
    }
    // A body still empty at `detect_bytes` gives what it goes on to hold.
    let doc = soap(SOAP_11, "<row>42</row><row>43</row>");
    let start = doc.find("<row>").unwrap();
    let mut open = cfg;
    open.limits.detect_bytes = start;
    for cut in [start, start + 2] {
        let (mut reader, mut out) = (XmlRecords::new(Arc::new(open.clone())), Vec::new());
        reader.feed(&doc.as_bytes()[..cut], &mut out).unwrap();
        reader.feed(&doc.as_bytes()[cut..], &mut out).unwrap();
        reader.finish(&mut out).unwrap();
        assert_eq!(out.len(), 2, "cut at {cut}");
        let last = String::from_utf8_lossy(&out[1]);
        assert!(last.starts_with(r##"{"#text":"43""##), "{last}");
        assert!(last.contains(r#""path":"/Envelope/Body/row""#), "{last}");
    }
}

/// A `<!` that starts no comment, CDATA section or DOCTYPE is refused as soon
/// as its bytes say so, never held for the rest.
#[test]
fn an_opening_no_markup_starts_is_refused_as_it_arrives() {
    let envelope = format!(r#"<s:Envelope xmlns:s="{SOAP_11}">"#);
    let cases: [(&str, &str, usize); 6] = [
        ("/r", "", 0),
        ("auto", "", 0),
        ("auto", "<r>", 0),
        ("auto", "<r><a/><b><c/>", 0),
        ("auto", "<r><a/><a/>", 2),
        ("auto", &envelope, 0),
    ];
    for (record, before, rows) in cases {
        for held in ["<!", "<!D", "<!-", "<!["] {
            let mut reader = XmlRecords::new(Arc::new(capped(1 << 20, record)));
            let mut out = Vec::new();
            reader
                .feed(format!("{before}{held}").as_bytes(), &mut out)
                .unwrap();
            let got = reader.feed(b"x", &mut out);
            assert!(
                matches!(got, Err(XmlError::Malformed { offset, .. }) if offset == before.len() as u64),
                "{record} {before}{held}x: {got:?}"
            );
            // The records before it are read, as from the whole document.
            assert_eq!(out.len(), rows, "{before}{held}x");
        }
    }
}

/// An error ends the stream, whatever is fed or asked of it next.
#[test]
fn a_stream_that_failed_reads_no_further() {
    for first in [&b"<r><a>&x;</a>"[..], b"<r></s>", b"<!DOCTYPE r>"] {
        let mut reader = XmlRecords::new(Arc::new(capped(1 << 20, "/r/a")));
        let mut out = Vec::new();
        reader.feed(first, &mut out).unwrap_err();
        for next in [&b"y"[..], b""] {
            assert_eq!(reader.feed(next, &mut out), Err(XmlError::Finished));
        }
        assert_eq!(reader.finish(&mut out), Err(XmlError::Finished));
    }
    // So does an end that comes too early.
    let mut reader = XmlRecords::new(Arc::new(XmlConfig::default()));
    let mut out = Vec::new();
    reader.feed(b"<r>", &mut out).unwrap();
    let got = reader.finish(&mut out);
    assert!(matches!(got, Err(XmlError::Malformed { .. })), "{got:?}");
    assert_eq!(reader.finish(&mut out), Err(XmlError::Finished));
}

/// XML allows neither U+FFFE nor U+FFFF by reference. One written as itself in
/// an attribute is read, whatever else the value needs decoded.
#[test]
fn only_a_reference_to_a_noncharacter_is_refused_in_an_attribute() {
    for (value, read) in [
        ("\u{ffff}", true),
        ("&amp;\u{ffff}", true),
        ("\t\u{fffe}", true),
        ("&#xFFFF;", false),
        ("\u{ffff}&#65534;", false),
    ] {
        let doc = format!(r#"<r a="{value}"/>"#);
        let got = to_json(doc.as_bytes(), &XmlConfig::default());
        assert_eq!(got.is_ok(), read, "{doc:?}: {got:?}");
    }
}

/// An element named as an attribute's key or the text's would write that key
/// twice.
#[test]
fn an_element_named_as_an_attribute_or_the_text_is_refused() {
    let dollar = XmlConfig {
        attr_prefix: "$".to_owned(),
        ..XmlConfig::default()
    };
    for (doc, cfg) in [
        ("<r><a>t<#text>u</#text></a></r>", &XmlConfig::default()),
        (r#"<r><a x="1"><@x>2</@x></a></r>"#, &XmlConfig::default()),
        (r#"<r><a x="1"><p:@x/></a></r>"#, &XmlConfig::default()),
        (r#"<r><a x="1"><$x/></a></r>"#, &dollar),
    ] {
        let got = to_json(doc.as_bytes(), cfg);
        assert!(
            matches!(got, Err(XmlError::Malformed { .. })),
            "{doc}: {got:?}"
        );
    }
}

/// A namespace declaration is no attribute, so a carry reads none.
#[test]
fn a_carry_reads_no_namespace_declaration() {
    let mut cfg = capped(1 << 20, "/r/a");
    cfg.carry = vec![("k".to_owned(), "/r/@xmlns".to_owned())];
    let got = records(r#"<r xmlns="u" xmlns:xmlns="v"><a/></r>"#, &cfg);
    assert!(!got[0].contains("context"), "{}", got[0]);
    let got = records(r#"<r xmlns="u" p:xmlns="w"><a/></r>"#, &cfg);
    assert!(got[0].contains(r#""context":{"k":"w"}"#), "{}", got[0]);
}

/// A document fed in small chunks hands the XML reader each byte a few times
/// at most, whatever event the chunks cut short and whether or not the record
/// element is known.
#[test]
fn each_byte_is_read_a_few_times_however_it_arrives() {
    let rows = (0..400)
        .map(|i| format!("<row><n>{i}</n></row>"))
        .collect::<Vec<_>>()
        .concat();
    let (plain, marks) = ("x".repeat(20_000), ">".repeat(20_000));
    for (body, count) in [
        (rows, 400),
        (format!("<a>{plain}</a><b/>"), 1),
        (format!("<a>{}</a><b/>", "x&amp;".repeat(3000)), 1),
        (format!("<!--{plain}-->"), 1),
        (format!("<!--{marks}-->"), 1),
        (format!("<![CDATA[{marks}]]>"), 1),
        (format!("<?p {marks}?>"), 1),
        (format!(r#"<a b="{plain}"/>"#), 1),
        (format!(r#"<a b='{marks}' c="{marks}"/>"#), 1),
    ] {
        let doc = format!("<r>{body}</r>");
        for (record, count) in [("auto", count), ("/r", 1)] {
            let mut reader = XmlRecords::new(Arc::new(capped(1 << 20, record)));
            let mut out = Vec::new();
            stream::READ.set(0);
            for chunk in doc.as_bytes().chunks(16) {
                reader.feed(chunk, &mut out).unwrap();
            }
            reader.finish(&mut out).unwrap();
            let read = stream::READ.get();
            let shown = format!("{record} of {}", &doc[..20]);
            assert_eq!(out.len(), count, "{shown}");
            assert!(read < 8 * doc.len(), "{shown}: {read} of {}", doc.len());
        }
    }
    // A declaration to be dropped from decoded text is searched for its end
    // as it arrives.
    let plain = "x".repeat(20_000);
    let doc = format!("<?xml-p {plain}?><r/>");
    let utf16 = std::iter::once(0xfeff)
        .chain(doc.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let mut reader = XmlRecords::new(Arc::new(capped(1 << 20, "/r")));
    let mut out = Vec::new();
    stream::READ.set(0);
    for chunk in utf16.chunks(16) {
        reader.feed(chunk, &mut out).unwrap();
    }
    reader.finish(&mut out).unwrap();
    let read = stream::READ.get();
    assert_eq!(out.len(), 1);
    assert!(
        read < 8 * doc.len(),
        "utf-16 declaration: {read} of {}",
        doc.len()
    );
}

/// A root with many distinct children names each once and is one record.
#[test]
fn many_distinct_children_are_one_record_in_order() {
    let names = (0..20_000)
        .map(|i| format!("<n{i}/>"))
        .collect::<Vec<_>>()
        .concat();
    let doc = format!("<root>{names}</root>");
    let out = records(&doc, &XmlConfig::default());
    assert_eq!(out.len(), 1);
    let first: serde_json::Value = serde_json::from_str(&out[0]).unwrap();
    let keys = first.as_object().unwrap().keys().count();
    assert_eq!(keys, 20_001, "20,000 children and `_xml`");
    let repeated = format!("<root>{names}<n7/></root>");
    let out = records(&repeated, &XmlConfig::default());
    assert_eq!(
        out.len(),
        2,
        "the repeated name makes its elements the records"
    );
}

/// A character reference is digits alone, naming a character XML 1.1 allows,
/// in text and in an attribute alike.
#[test]
fn a_bad_character_reference_is_refused() {
    let cfg = XmlConfig {
        trim_text: false,
        meta_key: None,
        ..XmlConfig::default()
    };
    let read = |reference: &str| {
        let text = to_records(format!("<a>{reference}</a>").as_bytes(), &cfg);
        let attr = to_records(format!(r#"<a v="{reference}"/>"#).as_bytes(), &cfg);
        [(text, "#text"), (attr, "@v")]
    };
    let padded = format!("&#{}65;", "0".repeat(40));
    for (ok, want) in [
        ("&#65;", "A"),
        ("&#x41;", "A"),
        (&padded, "A"),
        ("&#x1F600;", "\u{1f600}"),
        ("&amp;", "&"),
        ("&#1;", "\u{1}"),
        ("&#x1f;", "\u{1f}"),
        ("&#x7f;", "\u{7f}"),
    ] {
        let want = serde_json::json!(want);
        for (got, key) in read(ok) {
            let got: serde_json::Value = serde_json::from_slice(&got.unwrap()[0]).unwrap();
            assert_eq!(got[key], want, "{ok} in {key}");
        }
    }
    for bad in [
        "&#+65;",
        "&#x+41;",
        "&#-1;",
        "&#0;",
        "&#xD800;",
        "&#xFFFE;",
        "&#xFFFF;",
        "&#x110000;",
        "&#;",
        "&#x;",
        "&nbsp;",
    ] {
        for (got, key) in read(bad) {
            assert!(
                matches!(got, Err(XmlError::Malformed { .. })),
                "{bad} in {key}: {got:?}"
            );
        }
    }
}

/// An element with too many attributes is a limit, as it is for every reader
/// here.
#[test]
fn too_many_attributes_is_a_limit_error() {
    let cfg = XmlConfig {
        limits: XmlLimits {
            max_attributes: 2,
            ..XmlLimits::default()
        },
        ..XmlConfig::default()
    };
    let err = to_records(br#"<a x="1" y="2" z="3"/>"#, &cfg).unwrap_err();
    assert_eq!(err, XmlError::TooManyAttributes { max: 2 });
    assert_eq!(err.kind(), "too_many_attributes");
}

/// The keys `json` repeats inside one object, at any depth. A JSON reader
/// keeps one value of each, so every other one is lost.
fn repeated_keys(json: &str) -> Vec<String> {
    use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
    use std::cell::RefCell;

    struct Keys<'a>(&'a RefCell<Vec<String>>);
    impl<'de> DeserializeSeed<'de> for Keys<'_> {
        type Value = ();
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
            d.deserialize_any(self)
        }
    }
    impl<'de> Visitor<'de> for Keys<'_> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("JSON")
        }
        fn visit_bool<E>(self, _: bool) -> Result<(), E> {
            Ok(())
        }
        fn visit_i64<E>(self, _: i64) -> Result<(), E> {
            Ok(())
        }
        fn visit_u64<E>(self, _: u64) -> Result<(), E> {
            Ok(())
        }
        fn visit_f64<E>(self, _: f64) -> Result<(), E> {
            Ok(())
        }
        fn visit_str<E>(self, _: &str) -> Result<(), E> {
            Ok(())
        }
        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            while seq.next_element_seed(Keys(self.0))?.is_some() {}
            Ok(())
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            let mut seen: Vec<String> = Vec::new();
            while let Some(key) = map.next_key::<String>()? {
                map.next_value_seed(Keys(self.0))?;
                if seen.contains(&key) {
                    self.0.borrow_mut().push(key);
                } else {
                    seen.push(key);
                }
            }
            Ok(())
        }
    }

    let repeated = RefCell::new(Vec::new());
    Keys(&repeated)
        .deserialize(&mut serde_json::Deserializer::from_str(json))
        .unwrap();
    repeated.into_inner()
}

#[test]
fn attributes_sharing_a_local_name_both_survive() {
    let mode = |namespaces| XmlConfig {
        namespaces,
        ..XmlConfig::default()
    };
    let rows = [
        (
            r#"p:name="ns" name="""#,
            Namespaces::Strip,
            r#"{"@p:name":"ns","@name":"""#,
        ),
        (
            r#"name="" p:name="ns""#,
            Namespaces::Strip,
            r#"{"@name":"","@p:name":"ns""#,
        ),
        (
            r#"p:name="a" q:name="b""#,
            Namespaces::Strip,
            r#"{"@p:name":"a","@q:name":"b""#,
        ),
        (
            r#"xml:lang="en" lang="fr""#,
            Namespaces::Strip,
            r#"{"@xml:lang":"en","@lang":"fr""#,
        ),
        // No collision: the prefix still goes.
        (
            r#"p:name="ns" id="7""#,
            Namespaces::Strip,
            r#"{"@name":"ns","@id":"7""#,
        ),
        // A qualified name that a third attribute's local name repeats.
        (
            r#"a:b:c="1" x:b:c="2" y:a:b:c="3""#,
            Namespaces::Strip,
            r#"{"@a:b:c":"1","@x:b:c":"2","@y:a:b:c":"3""#,
        ),
        // The same attributes reversed get the same keys.
        (
            r#"y:a:b:c="3" x:b:c="2" a:b:c="1""#,
            Namespaces::Strip,
            r#"{"@y:a:b:c":"3","@x:b:c":"2","@a:b:c":"1""#,
        ),
        (
            r#"p:name="ns" name="""#,
            Namespaces::Keep,
            r#"{"@p:name":"ns","@name":"""#,
        ),
        (
            r#"p:name="ns" name="""#,
            Namespaces::Expand,
            r#"{"@{urn:example:p}name":"ns","@name":"""#,
        ),
        // Two prefixes of one namespace spell one key.
        (
            r#"p:name="a" q:name="b" r:name="c""#,
            Namespaces::Expand,
            r#"{"@{urn:example:p}name":["a","c"],"@{urn:example:q}name":"b""#,
        ),
    ];
    // Each row again with 17 more attributes, past the pairwise limit.
    let mut padding = String::new();
    for n in 0..17 {
        std::fmt::Write::write_fmt(&mut padding, format_args!(r#" z{n}="""#)).unwrap();
    }
    for (attrs, namespaces, want) in rows {
        for attrs in [attrs.to_owned(), format!("{attrs}{padding}")] {
            let doc = format!(
                r#"<log xmlns:p="urn:example:p" xmlns:q="urn:example:q" xmlns:r="urn:example:p"><e {attrs}/><e {attrs}/></log>"#
            );
            let got = records(&doc, &mode(namespaces));
            assert!(
                got[0].starts_with(want),
                "{attrs} {namespaces:?}: {}",
                got[0]
            );
            assert_eq!(repeated_keys(&got[0]), Vec::<String>::new(), "{attrs}");
        }
    }

    // x, a:x, a:a:x and on: each qualified name repeats the next local name.
    let chain: Vec<String> = (0..200).map(|n| format!("{}x", "a:".repeat(n))).collect();
    let mut attrs = String::new();
    for (n, name) in chain.iter().enumerate() {
        std::fmt::Write::write_fmt(&mut attrs, format_args!(r#" {name}="{n}""#)).unwrap();
    }
    let got = records(
        &format!("<log><e{attrs}/><e{attrs}/></log>"),
        &mode(Namespaces::Strip),
    );
    assert_eq!(repeated_keys(&got[0]), Vec::<String>::new());
    for (n, name) in chain.iter().enumerate() {
        assert!(got[0].contains(&format!(r#""@{name}":"{n}""#)), "{name}");
    }

    // Past the pairwise limit with no repeat: every prefix still goes.
    let mut attrs = String::new();
    for n in 0..20 {
        std::fmt::Write::write_fmt(&mut attrs, format_args!(r#" p:n{n}="{n}""#)).unwrap();
    }
    let got = records(
        &format!(r#"<log xmlns:p="urn:example:p"><e{attrs}/><e{attrs}/></log>"#),
        &mode(Namespaces::Strip),
    );
    for n in 0..20 {
        assert!(
            got[0].contains(&format!(r#""@n{n}":"{n}""#)),
            "n{n}: {}",
            got[0]
        );
    }

    let sample = include_str!(
        "../../../../../../crates/grippo-bench/benches/instr/fixtures/quick-xml-documents/tests/documents/sample_ns.xml"
    );
    for namespaces in [Namespaces::Strip, Namespaces::Keep, Namespaces::Expand] {
        for record in records(sample, &mode(namespaces)) {
            assert_eq!(
                repeated_keys(&record),
                Vec::<String>::new(),
                "{namespaces:?}: {record}"
            );
        }
    }
    let stripped = records(sample, &mode(Namespaces::Strip)).concat();
    for pair in [
        r#""@p:name":"ns","@name":"""#,
        r#""@p:name":"ns","@name":"dat1""#,
        r#""@dash-dot.prefix:name":"ns","@name":"dat2""#,
    ] {
        assert!(stripped.contains(pair), "{pair} in {stripped}");
    }
}
