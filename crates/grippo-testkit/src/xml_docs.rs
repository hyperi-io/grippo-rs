// Project:   grippo
// File:      crates/grippo-testkit/src/xml_docs.rs
// Purpose:   Generated XML documents for property tests
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! XML documents proptest generates, written with every form a reader meets.

use std::fmt::Write as _;

use proptest::prelude::*;

/// A generated element.
#[derive(Debug, Clone)]
pub struct El {
    prefix: bool,
    local: &'static str,
    attributes: Vec<(&'static str, &'static str)>,
    content: Vec<Item>,
    open_close: bool,
}

#[derive(Debug, Clone)]
pub enum Item {
    El(El),
    Text(&'static str),
    Cdata(&'static str),
    Comment,
}

const LOCALS: [&str; 5] = ["a", "b", "password", "user", "Data"];
const ATTRIBUTE_NAMES: [&str; 4] = ["n", "secret", "id", "p:n"];
const ATTRIBUTE_VALUES: [&str; 6] = [
    "1",
    "a &amp; b",
    "s3cr3t-value-0123456789",
    "x&#9;y z",
    "q&quot;'",
    "bob@example.com",
];
const TEXTS: [&str; 7] = [
    "x",
    " ",
    "hunter2",
    "a &amp; b",
    "&lt;t&gt;",
    "mail bob@example.com",
    "1\r\n2",
];

fn attributes() -> impl Strategy<Value = Vec<(&'static str, &'static str)>> {
    prop::collection::vec(
        (
            prop::sample::select(&ATTRIBUTE_NAMES[..]),
            prop::sample::select(&ATTRIBUTE_VALUES[..]),
        ),
        0..3,
    )
    .prop_map(|mut list| {
        let mut seen = Vec::new();
        list.retain(|(name, _)| {
            let fresh = !seen.contains(name);
            seen.push(*name);
            fresh
        });
        list
    })
}

fn element() -> impl Strategy<Value = El> {
    let leaf = (
        any::<bool>(),
        prop::sample::select(&LOCALS[..]),
        attributes(),
        any::<bool>(),
    )
        .prop_map(|(prefix, local, attributes, open_close)| El {
            prefix,
            local,
            attributes,
            content: Vec::new(),
            open_close,
        });
    leaf.prop_recursive(4, 40, 5, |inner| {
        let item = prop_oneof![
            3 => inner.prop_map(Item::El),
            2 => prop::sample::select(&TEXTS[..]).prop_map(Item::Text),
            1 => prop::sample::select(&["", "c <d> &", "hunter2"][..]).prop_map(Item::Cdata),
            1 => Just(Item::Comment),
        ];
        (
            any::<bool>(),
            prop::sample::select(&LOCALS[..]),
            attributes(),
            prop::collection::vec(item, 0..5),
            any::<bool>(),
        )
            .prop_map(|(prefix, local, attributes, content, open_close)| El {
                prefix,
                local,
                attributes,
                content,
                open_close,
            })
    })
}

/// A document: a root `r` binding `p`, around generated content.
pub fn document() -> impl Strategy<Value = El> {
    (attributes(), prop::collection::vec(element(), 0..5)).prop_map(|(attributes, children)| El {
        prefix: false,
        local: "r",
        attributes,
        content: children.into_iter().map(Item::El).collect(),
        open_close: false,
    })
}

pub fn write_element(el: &El, root: bool, out: &mut String) {
    let qname = if el.prefix {
        format!("p:{}", el.local)
    } else {
        el.local.to_owned()
    };
    write!(out, "<{qname}").unwrap();
    if root {
        out.push_str(r#" xmlns:p="urn:p""#);
    }
    for (i, (name, value)) in el.attributes.iter().enumerate() {
        if i % 2 == 1 && !value.contains('\'') {
            write!(out, "\n {name} = '{value}'").unwrap();
        } else {
            write!(out, " {name}=\"{value}\"").unwrap();
        }
    }
    if el.content.is_empty() && !el.open_close {
        out.push_str("/>");
        return;
    }
    out.push('>');
    for item in &el.content {
        match item {
            Item::El(child) => write_element(child, false, out),
            Item::Text(text) => out.push_str(text),
            Item::Cdata(text) => write!(out, "<![CDATA[{text}]]>").unwrap(),
            Item::Comment => out.push_str("<!-- <a>x</a> -->"),
        }
    }
    write!(out, "</{qname}>").unwrap();
}
