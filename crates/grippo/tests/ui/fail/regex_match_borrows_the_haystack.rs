use grippo::regex::Regex;

fn main() {
    let re = Regex::new(r"\w+").unwrap();
    let found = {
        let hay = String::from("disk");
        re.find(&hay)
    };
    let _ = found;
}
