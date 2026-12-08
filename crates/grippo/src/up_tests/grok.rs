// Project:   grippo
// File:      crates/grippo/src/up_tests/grok.rs
// Purpose:   A grok capture name read back through a record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::Dialect;
use crate::grok::Grok;
use crate::parse::{Fields, Parser};

#[test]
fn a_named_group_with_bracketed_keys_writes_its_field_path() {
    for (pattern, name) in [
        (r"(?<[a][b]>\d+)", "a.b"),
        (r"(?<[a.b][c]>\d+)", r#"["a.b"].c"#),
        (r"(?<x>\d+)", "x"),
    ] {
        let g = Grok::builder("grok:named")
            .pattern(pattern)
            .dialect(Dialect::Oniguruma)
            .build()
            .unwrap();
        let mut out = Fields::new();
        g.parse(b"12", &mut out).unwrap();
        let got = out
            .get(name)
            .map(|v| String::from_utf8_lossy(&v.bytes).into_owned());
        assert_eq!(got.as_deref(), Some("12"), "{pattern}");
        #[cfg(feature = "record")]
        {
            use crate::record::Record;
            let keys: Vec<_> = crate::path::keys(name).collect();
            let at = (&out).find(&keys[..]).unwrap();
            assert_eq!((&out).text(at).unwrap(), "12", "{pattern}");
        }
    }
}
