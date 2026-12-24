// Project:   grippo
// File:      crates/grippo/benches/common/xml_events.rs
// Purpose:   Generated XML event records, and the sink and bare reader their benches share
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fmt::Write as _;

use grippo::parse::{FieldSink, FieldValue, SinkMark};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

/// Counts field bytes so no arm pays for storing them.
#[derive(Default)]
pub struct Count(pub usize);

impl<'a> FieldSink<'a> for Count {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        self.0 += name.len() + value.bytes.len();
    }
    fn push_prefix(&mut self, _prefix: &str) {}
    fn pop_prefix(&mut self) {}
    fn mark(&self) -> SinkMark {
        SinkMark(0)
    }
    fn rollback(&mut self, _mark: SinkMark) {}
}

/// An event document about `bytes` long: a fixed system block, then data
/// elements until it is full. Every fourth value holds an entity.
pub fn event(bytes: usize, n: usize) -> String {
    let mut xml = format!(
        r#"<Event xmlns="http://schemas.example.com/2004/08/events/event"><System><Provider Name="Security-Auditing" Guid="{{54849625-5478-4994-A5BA-3E3B0328C30D}}"/><EventID>{}</EventID><TimeCreated SystemTime="2026-11-28T01:02:{:02}.123456789Z"/><Computer>host{:02}.example.com</Computer></System><EventData>"#,
        4624 + n % 9,
        n % 60,
        n % 40
    );
    let tail = "</EventData></Event>";
    let mut i = 0;
    while xml.len() + tail.len() + 44 < bytes {
        let joiner = if i % 4 == 3 { " &amp; " } else { " and " };
        write!(
            xml,
            r#"<Data Name="Field{i}">value {}{joiner}more</Data>"#,
            n * 31 + i
        )
        .unwrap();
        i += 1;
    }
    xml.push_str(tail);
    xml
}

fn element(e: &BytesStart<'_>) -> usize {
    let mut bytes = e.name().as_ref().len();
    for attribute in e.attributes() {
        let attribute = attribute.unwrap();
        bytes += attribute.key.as_ref().len() + attribute.value.len();
    }
    bytes
}

/// Every event of `xml`, with the bytes a field writer would hand on.
pub fn events(xml: &str) -> usize {
    let mut reader = Reader::from_str(xml);
    let mut bytes = 0;
    loop {
        match reader.read_event().unwrap() {
            Event::Start(e) | Event::Empty(e) => bytes += element(&e),
            Event::Text(t) => bytes += t.into_inner().len(),
            Event::GeneralRef(r) => bytes += r.into_inner().len(),
            Event::Eof => return bytes,
            _ => {}
        }
    }
}
