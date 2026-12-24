fn main() {
    let _ = grippo_macros::grok!("^%{SEMVER:version}$");
}
