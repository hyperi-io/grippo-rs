use grippo::regex::{Captures, Match, Regex};

fn first<'h>(hay: &'h str) -> Option<(Match<'h>, Captures<'h>)> {
    let re = Regex::new(r"(?<word>\w+) \d").ok()?;
    Some((re.find(hay)?, re.captures(hay)?))
}

fn word<'h>(caps: Captures<'h>) -> &'h str {
    caps.name("word").map_or("", |m| m.as_str())
}

fn main() {
    let hay = String::from("disk 7");
    let (found, caps) = first(&hay).unwrap();
    assert_eq!(found.as_str(), "disk 7");
    assert_eq!(&caps["word"], "disk");
    assert_eq!(word(caps), "disk");
}
