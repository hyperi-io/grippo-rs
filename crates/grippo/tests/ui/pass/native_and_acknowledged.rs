#![deny(deprecated)]

fn main() {
    let tokens = grippo_macros::pattern!("AKIA|ghp_|sk_live_");
    assert!(tokens.is_match(b"key ghp_abc"));
    let logs = grippo_macros::glob!("*.log");
    assert!(logs.is_match(b"app.log"));
    let words = grippo_macros::pattern!(regex_ok, r"\bfoo\b");
    assert!(words.is_match(b"a foo b"));
    let odd = grippo_macros::glob!(regex_ok, "a*b*c");
    assert!(odd.is_match(b"aXbYc"));
}
