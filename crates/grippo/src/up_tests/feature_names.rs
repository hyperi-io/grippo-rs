// Project:   grippo
// File:      crates/grippo/src/up_tests/feature_names.rs
// Purpose:   The features the registry names are grippo's own
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

/// A `FeatureOff` error tells a consumer which `grippo` feature to turn on,
/// so each name it can give is one `crates/grippo/Cargo.toml` declares.
#[test]
fn every_feature_the_registry_names_is_a_grippo_feature() {
    let manifest: toml::Table = toml::from_str(include_str!("../../Cargo.toml")).unwrap();
    let features = manifest["features"].as_table().unwrap();
    for name in crate::sub::registry::feature_names() {
        assert!(features.contains_key(name), "{name} isn't a grippo feature");
    }
}
