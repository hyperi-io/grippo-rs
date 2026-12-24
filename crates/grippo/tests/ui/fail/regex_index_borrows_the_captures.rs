use grippo::regex::Regex;

fn word(hay: &str) -> &str {
    let re = Regex::new(r"(?<word>\w+)").unwrap();
    let caps = re.captures(hay).unwrap();
    &caps["word"]
}

fn main() {
    let _ = word("disk");
}
