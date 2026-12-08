#![deny(deprecated)]

fn main() {
    let tokens = grippo::pattern!("AKIA|ghp_|sk_live_");
    assert!(tokens.is_match(b"key ghp_abc"));
    let logs = grippo::glob!("*.log");
    assert!(logs.is_match(b"app.log"));
    let words = grippo::pattern!(regex_ok, r"\bfoo\b");
    assert!(words.is_match(b"a foo b"));
}
