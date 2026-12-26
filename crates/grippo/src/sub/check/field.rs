// Project:   grippo
// File:      crates/grippo/src/sub/check/field.rs
// Purpose:   Hold a field to its regex, alone and in a grok parser
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::time::{Duration, Instant};

use fancy_regex::{MatchBytes, Regex, RegexInput};

use super::{Report, caught};
use crate::sub::field::field::{Field, Scan, char_before};
use crate::sub::grok::grok::{Grok, Library};
use crate::sub::parser::parse::{Fields, Parser};

/// Where a pattern puts the field: anywhere, as the whole line, between other
/// fields, and twice.
pub(super) const PLACES: [&str; 4] = [
    "%{F:own}",
    "^%{F:own}$",
    r"^(?<before>\S+) %{F:own} (?<after>.*)$",
    "(?<before>[a-z]+)=%{F:own}(?:,%{F:next})?",
];

/// What goes in at each byte of a match and in place of it, a `|` between each:
/// no byte, text that ends or extends a value, characters past ASCII, and bytes
/// that aren't UTF-8.
const PUT: &[u8] = b"|0|9|a|Z|.|-|:| |\n|\xc3\xa9|\xd9\xa3|\xc3|\x80|\xff";

/// The note on a text the regex's engine has no answer for.
const GAVE_UP: &str = "not compared, as the regex gave up on";

/// Holds a [`Field`] of your own to its regex, over your lines and texts made
/// from the matches in them.
///
/// The scan is asked at every character of each line and at its end, and has to
/// give the regex's end or [`Scan::Defer`]. Then a match of each length, 32 at
/// most and 64 bytes of each, is cut at every byte, has each byte changed and
/// others put in, some that aren't UTF-8, and is repeated to 8 KB. A grok
/// parser with the field has to give what one with the regex alone gives. The
/// check stops at a panic.
///
/// Give it lines the field is for and some it isn't. A scan that matches in
/// none of them is a problem, as nothing was checked.
///
/// A broken scan can still pass in three places:
///
/// - on text unlike both your lines and the texts made from them
/// - where the regex's engine gives up, which is a note
/// - right after a byte that isn't UTF-8 or on text that ends inside a
///   character, where the scan is held to three things: no panic, the same
///   answer twice and an end inside the line.
///
/// The other notes are how fast the scan was beside its regex, that no parser
/// tried runs it, and work that grows with the square of the length. That last
/// one is elapsed time on repeats of your own matches, so it can't see growth
/// that only other text brings out.
///
/// ```
/// use grippo::check;
/// use grippo::field::{Field, Scan};
///
/// static TICKET: Field = Field::new("TICKET", "#[0-9]", |line, at| match &line[at..] {
///     [b'#', b'0'..=b'9', ..] => Scan::Match(at + 2),
///     _ => Scan::NoMatch,
/// });
/// check::field(&TICKET, &["closes #7", "no ticket"]).require();
/// ```
pub fn field(field: &'static Field, lines: &[impl AsRef<[u8]>]) -> Report {
    let mut report = Report::new(field.name);
    let lines: Vec<&[u8]> = lines.iter().map(AsRef::as_ref).collect();
    match Regex::new(field.regex) {
        // `None` is a scan that panicked, which the report has.
        Ok(regex) => {
            if let Err(why) = caught(|| report.hold(field, &regex, &lines)) {
                report.broke("the scan panicked", "", 0, "an answer", &why);
            }
        }
        Err(why) => report.broke("its regex is broken", "", 0, field.regex, &why.to_string()),
    }
    report
}

/// Each place in `text` a parser can ask a scan at, and a scan can end at.
fn places(text: &[u8]) -> impl Iterator<Item = usize> {
    (0..=text.len()).filter(|&at| text.get(at).is_none_or(|b| b & 0xC0 != 0x80))
}

/// Whether the end cuts a character short, where fancy-regex 0.21 can panic.
pub(super) fn cut_short(text: &[u8]) -> bool {
    let mut ends = (text.len().saturating_sub(3)..text.len()).map(|at| &text[at..]);
    ends.any(|end| std::str::from_utf8(end).is_err_and(|e| e.error_len().is_none()))
}

fn time(call: impl FnOnce()) -> Duration {
    let start = Instant::now();
    call();
    start.elapsed()
}

/// The regex's answer: `Defer` where it gives up, and `None` right after a byte
/// that isn't UTF-8, where `\b` never matches.
fn regex_at(regex: &Regex, text: &[u8], at: usize) -> Option<Scan> {
    let here = RegexInput::new(text).from_pos(at).anchored(true);
    let whole = (at == 0 || char_before(text, at).is_some()) && !cut_short(text);
    let scan = |m: Option<MatchBytes<'_>>| m.map_or(Scan::NoMatch, |m| Scan::Match(m.end()));
    whole.then(|| regex.find_input(here).map_or(Scan::Defer, scan))
}

impl Report {
    fn hold(&mut self, field: &'static Field, regex: &Regex, lines: &[&[u8]]) -> Option<()> {
        // A match of each length, and 64 bytes of it.
        let mut own = BTreeMap::new();
        for line in lines {
            for at in places(line) {
                if let Scan::Match(end) = self.ask(field, regex, line, at)? {
                    own.insert(end - at, line[at..end.min(at + 64)].to_vec());
                }
            }
        }
        own.remove(&0);
        if own.is_empty() {
            let why = "it matched in none of your lines\n    give it one the field reads";
            self.problems.push(why.to_owned());
        }
        let every = |call: &dyn Fn(&[u8], usize) -> Option<Scan>| {
            let line = |l: &&[u8]| places(l).for_each(|at| _ = black_box(call(l, at)));
            time(|| lines.iter().for_each(line)).as_secs_f64()
        };
        let slow = every(&|line, at| regex_at(regex, line, at));
        let speed = slow / every(&|line, at| Some((field.scan)(line, at)));
        let build = if cfg!(debug_assertions) {
            " in this debug build, so ask again with --release"
        } else {
            ""
        };
        if !lines.is_empty() && speed.is_finite() {
            let note = format!("{speed:.1}x as fast as its regex{build}");
            self.notes.push(note);
        }
        let own: Vec<_> = own.into_values().take(32).collect();
        self.made(field, regex, &own)?;
        self.parsed(field, lines, &own);
        Some(())
    }

    /// Asks the scan twice at `at` and gives the answer it should have, or
    /// `None` when it panicked.
    pub(super) fn ask(&mut self, f: &Field, regex: &Regex, text: &[u8], at: usize) -> Option<Scan> {
        let scan = || (f.scan)(text, at);
        let (first, again) = caught(|| (scan(), scan()))
            .map_err(|why| self.broke("the scan panicked", text, at, "an answer", &why))
            .ok()?;
        let known = regex_at(regex, text, at);
        if known == Some(Scan::Defer) {
            self.note(GAVE_UP, text);
        }
        let want = known.unwrap_or(Scan::NoMatch);
        let rule = match first {
            _ if first != again => "the same call gave two answers",
            Scan::Match(end) if !(at..=text.len()).contains(&end) => {
                "the scan ended before its start or past the line"
            }
            Scan::Defer => return Some(first),
            _ if [None, Some(first), Some(Scan::Defer)].contains(&known) => return Some(want),
            Scan::Match(end) if text.get(end).is_some_and(|b| b & 0xC0 == 0x80) => {
                "the scan split a character"
            }
            _ => "the scan and its regex disagree",
        };
        let got = if first == again {
            format!("{first:?}")
        } else {
            format!("{first:?}, then {again:?}")
        };
        self.broke(rule, text, at, &format!("{want:?}"), &got);
        Some(want)
    }

    /// Asks at texts made from matches: cut short at each byte, with each of
    /// `PUT` put in there or in its place, and 8 KB of each match and character.
    fn made(&mut self, field: &Field, regex: &Regex, own: &[Vec<u8>]) -> Option<()> {
        let mut repeats = BTreeSet::new();
        for own in own {
            let text = [b"x ", &**own, b" y"].concat();
            for i in 0..=text.len() {
                let (head, tail) = text.split_at(i);
                let less = tail.get(1..).unwrap_or_default();
                let put = PUT.split(|&b| b == b'|');
                let put = put.flat_map(|put| [tail, less].map(|tail| [head, put, tail].concat()));
                for text in put.chain([head.to_vec()]) {
                    for at in places(&text).filter(|at| [0, 2, i, text.len()].contains(at)) {
                        self.ask(field, regex, &text, at)?;
                    }
                }
            }
            let own = String::from_utf8_lossy(own);
            let first: String = own.chars().take(1).collect();
            repeats.extend(own.chars().map(|c| (first.clone(), c.to_string())));
            repeats.insert((first, own.into_owned()));
        }
        for (first, unit) in &repeats {
            let text = |len| format!("{first}{}", unit.repeat(len / unit.len())).into_bytes();
            let (short, long) = (text(256), text(8192));
            self.ask(field, regex, &short, 0)?;
            self.ask(field, regex, &long, 0)?;
            self.ask(field, regex, &long, first.len())?;
            let scan = |text: &[u8]| _ = black_box((field.scan)(text, 0));
            // The same bytes in 32 texts cost a 32nd where work grows with the
            // square, and one try of five under 8 times clears it of that.
            let few = || time(|| (0..32).for_each(|_| scan(&short))).max(Duration::from_micros(30));
            if (0..5).all(|_| time(|| scan(&long)) > few() * 8) {
                self.note("work grows with the length squared on", &long);
                break;
            }
        }
        Some(())
    }

    /// Runs parsers with the field against ones with its regex as a plain definition.
    fn parsed(&mut self, field: &'static Field, lines: &[&[u8]], own: &[Vec<u8>]) {
        let (mut with, mut plain) = (Library::default(), Library::default());
        // A field's `%{` is the regex's own, which a definition would read as a reference.
        let literal = field.regex.split(r"\\").map(|part| {
            let bare = part.replace(r"\%{", "%{");
            bare.replace("%{", r"\x25{")
        });
        plain.add("CHECKED_REGEX", literal.collect::<Vec<_>>().join(r"\\"));
        // A name grok can't hold fails every build below.
        _ = (with.add_field(field)).or_else(|_| with.replace_field(field));
        let mut lines: Vec<Vec<u8>> = lines.iter().map(|line| line.to_vec()).collect();
        for own in own {
            lines.push([b"go ", &**own, b" on"].concat());
            lines.push([b"go ", &**own, b"\xff on"].concat());
            lines.push([b"key=", &**own, b",", own].concat());
        }
        let mut native = false;
        for place in PLACES {
            let with = build(&with, field.name, place);
            let both = with.and_then(|with| Ok((with, build(&plain, "CHECKED_REGEX", place)?)));
            if let Err(why) = &both {
                self.broke("no parser can be built with it", place, 0, "a parser", why);
            }
            let Ok((with, plain)) = both else { continue };
            native |= with.blocked()[0].is_none();
            for line in lines.iter().filter(|line| !cut_short(line)) {
                let Ok(want) = answer(&plain, line) else {
                    self.note(GAVE_UP, line);
                    continue;
                };
                let (Ok(got) | Err(got)) = caught(|| answer(&with, line)).flatten();
                if got != want {
                    // Two long captures can part past what prints, so it starts near there.
                    let same = want.chars().zip(got.chars()).take_while(|(a, b)| a == b);
                    let skip = same.count().saturating_sub(60);
                    let near = |text: &str| text.chars().skip(skip).take(120).collect::<String>();
                    let want = format!("{} from {place}", near(&want));
                    self.broke("a parser with it disagrees", line, 0, &want, &near(&got));
                }
            }
        }
        if !native {
            self.notes.push("no parser tried ran the scan".to_owned());
        }
    }
}

pub(super) fn build(library: &Library, name: &str, place: &str) -> Result<Grok, String> {
    let text = place.replace("%{F", &format!("%{{{name}"));
    let start = || Grok::builder("grok:check").library(library.clone());
    let built = start().pattern(&*text).build();
    #[cfg(feature = "backtracking")]
    let built = built.or_else(|_| start().backtracking_pattern(&*text).build());
    built.map_err(|why| why.to_string())
}

/// What a parser gives, and each field in it.
pub(super) fn answer(grok: &Grok, line: &[u8]) -> Result<String, String> {
    let mut out = Fields::new();
    let parsed = (grok.parse(line, &mut out)).map_err(|why| why.to_string())?;
    let fields = (out.iter()).map(|(name, v)| format!(" {name}=\"{}\"", v.bytes.escape_ascii()));
    Ok(format!("{parsed:?}{}", fields.collect::<String>()))
}
