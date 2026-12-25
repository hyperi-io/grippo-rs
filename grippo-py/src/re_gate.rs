// Project:   grippo
// File:      grippo-py/src/re_gate.rs
// Purpose:   Which `re` patterns `grippo.re` answers itself, read from the pattern's text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The allow list of `grippo.re`: a pattern that stands for a few fixed texts,
//! such as `GET|POST`, `[Ee]rror` or `(?:in|out)put`, and one that is a row of
//! characters and repeated classes, such as `([a-z]+)=([0-9]+)`. Any other goes to `re`.
//!
//! `scripts/py_re_kinds.json` holds what each kind of pattern costs on both, and
//! one that is slower here than on `re` is left to it. So the texts don't all
//! start with one character, which `re` searches for faster. None starts another,
//! so one at most matches at a place and `fullmatch` needs no search of its own.

/// The most texts a pattern here stands for.
const MOST_TEXTS: usize = 64;

/// The most where they aren't written out as words, since `re` reads a class in one step.
const MOST_BUILT: usize = 5;

/// The most where each is one character, which is as many as one scan looks for.
const MOST_SINGLE: usize = 3;

/// The most where some are one character and others aren't.
const MOST_MIXED: usize = 2;

/// The most characters the classes with members past ASCII take, counting a run with no most by its
/// least. The matcher compiles its engine with the pattern where `\w` takes 194.
const MOST_WIDE: usize = 128;

/// The fewest copies of `\w` whose engine takes over 10 million instructions to build, about a
/// million for each.
const DEAR_WORDS: usize = 11;

/// The deepest groups nest here.
const NEST_LIMIT: usize = 32;

/// What repeats the item before it.
const REPEATS: [char; 4] = ['*', '+', '?', '{'];

/// The texts `pattern`, which is ASCII, stands for, or `None` to leave it to `re`.
pub fn texts(pattern: &str) -> Option<Vec<String>> {
    let mut reader = Reader {
        rest: pattern,
        ..Reader::default()
    };
    let mut texts = reader.branches(0)?;
    texts.sort_unstable();
    let head = |text: Option<&String>| text?.bytes().next();
    let most = match texts.iter().filter(|t| t.len() == 1).count() {
        0 if !reader.built => MOST_TEXTS,
        0 => MOST_BUILT,
        singles if singles == texts.len() => MOST_SINGLE,
        _ => MOST_MIXED,
    };
    let taken = reader.rest.is_empty()
        && texts.len() <= most
        && head(texts.first()) != head(texts.last())
        && texts.windows(2).all(|pair| !pair[1].starts_with(&pair[0]));
    taken.then_some(texts)
}

/// The fewest characters a match has of `pattern`, the group that closes last, 0 for none, and
/// whether it has [`DEAR_WORDS`]. `None` unless `pattern`, which is ASCII, is a row of characters,
/// classes and groups that every Python reads as the matcher does. `shorthands` says whether the
/// matcher's `\w` and `\d` are the running Python's, `ascii` whether they and `\s` have ASCII members
/// alone, and `ends` whether its `$` is.
pub fn row(
    pattern: &str,
    shorthands: bool,
    ascii: bool,
    ends: bool,
) -> Option<(usize, usize, bool)> {
    let mut reader = Reader {
        rest: pattern,
        shorthands,
        ascii,
        ..Reader::default()
    };
    let (mut shortest, mut groups, mut last) = (0, 0, 0);
    // The groups still open, 0 for one that isn't captured.
    let mut open = Vec::new();
    // `re` searches faster for a character the pattern starts with.
    let anchored = pattern.starts_with('^');
    let mut led = anchored;
    // It is as fast at one class too, or at any with groups or a `^` where none has a count.
    let mut long = false;
    let (mut copies, mut words) = (0, 0);
    // The engine reads the accents before a match, which `re` does faster, unless a search looks
    // for a class, for a plain character after one item, or for no group at `$`.
    let (mut items, mut wide, mut near, mut plain) = (0, false, true, false);
    while let Some(c) = reader.next() {
        let class = match c {
            '(' => {
                let mut number = 0;
                if !reader.eat("?:") {
                    reader.name()?;
                    groups += 1;
                    number = groups;
                }
                open.push(number);
                continue;
            }
            ')' => {
                let number = open.pop()?;
                last = if number > 0 { number } else { last };
                None
            }
            '^' => None,
            '$' if ends => None,
            '$' | '.' | '|' | '*' | '+' | '?' | '{' | '}' | ']' => return None,
            '[' => {
                reader.class()?;
                Some(true)
            }
            '\\' => {
                let class = reader.shorthand().is_some();
                if !class {
                    reader.escape()?;
                }
                Some(class)
            }
            _ => Some(false),
        };
        let repeated = reader.rest.starts_with(REPEATS);
        if let Some(class) = class {
            led |= class || repeated;
            long |= repeated || shortest > 0 && !anchored && groups == 0;
            let (least, most) = reader.repeat()?;
            shortest += least;
            if !class && !repeated && !plain {
                (plain, near) = (true, items < 2 || !wide);
            }
            let past = std::mem::take(&mut reader.wide);
            copies += if past { most } else { 0 };
            if std::mem::take(&mut reader.word) {
                words += most;
            }
            // `re` is faster at `\w\w` where an accent starts a search.
            if !led || past && !(ends && repeated) || copies > MOST_WIDE {
                return None;
            }
            wide |= past;
            items += 1;
        } else if repeated {
            return None;
        }
    }
    near &= groups == 0 || !pattern.contains('$');
    // Two of them alone are slower here on a few characters that start with an accent.
    near &= items > 1 || copies != 2;
    let taken = long && (anchored || !wide || near) && open.is_empty();
    taken.then_some((shortest, last, words >= DEAR_WORDS))
}

/// Each of `texts` followed by each of `ends`, where that is few enough.
fn followed(mut texts: Vec<String>, ends: &[String]) -> Option<Vec<String>> {
    if let [end] = ends {
        texts.iter_mut().for_each(|text| text.push_str(end));
        return Some(texts);
    }
    let pairs = texts
        .iter()
        .flat_map(|t| ends.iter().map(move |e| format!("{t}{e}")));
    (texts.len() * ends.len() <= MOST_TEXTS).then(|| pairs.collect())
}

#[derive(Default)]
struct Reader<'p> {
    rest: &'p str,
    /// Whether a class or a group multiplied the texts.
    built: bool,
    /// Whether `\w` and `\d` are read, as `\s` always is.
    shorthands: bool,
    /// Whether those three have ASCII members alone.
    ascii: bool,
    /// Whether a class read had members past ASCII.
    wide: bool,
    /// Whether it read a `\w` with those.
    word: bool,
}

impl<'p> Reader<'p> {
    fn next(&mut self) -> Option<char> {
        let mut chars = self.rest.chars();
        let c = chars.next();
        self.rest = chars.as_str();
        c
    }

    /// The next character where it is one of `known`.
    fn first_of(&mut self, known: &str) -> Option<char> {
        self.rest
            .starts_with(|c| known.contains(c))
            .then(|| self.next())?
    }

    fn eat(&mut self, text: &str) -> bool {
        let rest = self.rest.strip_prefix(text);
        self.rest = rest.unwrap_or(self.rest);
        rest.is_some()
    }

    /// The texts of the branches up to a `)` or the end.
    fn branches(&mut self, depth: usize) -> Option<Vec<String>> {
        if depth > NEST_LIMIT {
            return None;
        }
        let mut all = Vec::new();
        loop {
            let mut texts = vec![String::new()];
            while !self.rest.is_empty() && !self.rest.starts_with([')', '|']) {
                let ends = self.item(depth)?;
                self.built |= ends.len() > 1;
                texts = followed(texts, &ends)?;
            }
            all.append(&mut texts);
            if all.len() > MOST_TEXTS {
                return None;
            }
            if !self.eat("|") {
                return Some(all);
            }
        }
    }

    /// The texts of one character, class or group, and of the `?` after it.
    fn item(&mut self, depth: usize) -> Option<Vec<String>> {
        let mut texts = if self.eat("(?:") {
            let texts = self.branches(depth + 1)?;
            self.eat(")").then_some(texts)?
        } else {
            let chars = match self.next()? {
                '[' => self.class()?.chars()?,
                '\\' => vec![self.escape()?],
                '(' | '.' | '^' | '$' | '*' | '+' | '?' | '{' | '}' | ']' => return None,
                c => vec![c],
            };
            chars.into_iter().map(String::from).collect()
        };
        if self.eat("?") {
            texts.push(String::new());
        }
        (!self.rest.starts_with(REPEATS)).then_some(texts)
    }

    /// Read the `?P<name>` after a `(` where it has one. `None` for a group `re` reads another way.
    fn name(&mut self) -> Option<()> {
        if !self.eat("?") {
            return Some(());
        }
        let (name, rest) = self.rest.strip_prefix("P<")?.split_once('>')?;
        self.rest = rest;
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let named = name.chars().all(word) && !name.starts_with(|c: char| c.is_ascii_digit());
        (named && !name.is_empty()).then_some(())
    }

    /// Read `\d`, `\w`, `\s` or `\S`, whose `\` is read, and give its letter.
    fn shorthand(&mut self) -> Option<char> {
        let known = if self.shorthands { "sSdw" } else { "sS" };
        let letter = self.first_of(known)?;
        self.wide |= !self.ascii || letter == 'S';
        self.word |= !self.ascii && letter == 'w';
        Some(letter)
    }

    /// Read the count after a character or a class and the `?` after that, and give the least it
    /// may be and the most, or with no most the least again, 1 for 0. `None` for one `re` rejects,
    /// or reads as text or as possessive.
    fn repeat(&mut self) -> Option<(usize, usize)> {
        let (least, most) = if self.eat("{") {
            let (count, rest) = self.rest.split_once('}')?;
            self.rest = rest;
            let (min, max) = count.split_once(',').unwrap_or((count, count));
            let number = |text: &str| -> Option<usize> {
                let digits = text.len() <= 3 && text.bytes().all(|b| b.is_ascii_digit());
                digits.then(|| text.parse().ok())?
            };
            let least = number(min)?;
            let most = if max.is_empty() {
                least.max(1)
            } else {
                number(max)?
            };
            if most < least {
                return None;
            }
            (least, most)
        } else if let Some(mark) = self.first_of("*+?") {
            (usize::from(mark == '+'), 1)
        } else {
            return Some((1, 1));
        };
        self.eat("?");
        (!self.rest.starts_with(REPEATS)).then_some((least, most))
    }

    /// The character an escape stands for.
    fn escape(&mut self) -> Option<char> {
        Some(match self.next()? {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'f' => '\x0C',
            'v' => '\x0B',
            c if c.is_ascii_punctuation() || c == ' ' => c,
            _ => return None,
        })
    }

    /// A class, up to its `]`. One with a raw character `re` may warn about is left to it, and
    /// so is a `[^` whose run goes on past a space, as `re` is faster over the accents in one.
    fn class(&mut self) -> Option<Class> {
        let not = self.eat("^");
        self.wide |= not;
        let (ascii, more) = (0, not);
        let mut class = Class { ascii, more };
        let mut empty = true;
        loop {
            let from = match self.next()? {
                ']' if !empty => {
                    return (!not || class.ascii >> b' ' & 1 == 1).then_some(class);
                }
                '\\' if !self.rest.starts_with('S')
                    && let Some(letter) = self.shorthand() =>
                {
                    class.more = true;
                    class.ascii |= u128::from(letter == 's') << b' ';
                    empty = false;
                    // A range from it is an error.
                    if self.rest.starts_with('-') && !self.rest.starts_with("-]") {
                        return None;
                    }
                    continue;
                }
                '\\' => self.escape()?,
                // The matcher reads the `--` that opens a `bytes` class as two of them, not a range.
                '-' if (!empty || self.rest.starts_with('-')) && !self.rest.starts_with(']') => {
                    return None;
                }
                // `re` warns about a doubled one.
                c @ ('&' | '~' | '|') if self.rest.starts_with(c) => return None,
                '[' | ']' | '^' => return None,
                c => c,
            };
            let mut to = from;
            if self.rest.starts_with('-') && !self.rest.starts_with("-]") {
                self.next();
                to = match self.next()? {
                    '\\' => self.escape()?,
                    '[' | ']' | '^' | '-' | '&' | '~' | '|' => return None,
                    c => c,
                };
            }
            if from > to {
                return None;
            }
            (from..=to).for_each(|c| class.ascii |= 1 << u32::from(c));
            empty = false;
        }
    }
}

/// The members of a class.
struct Class {
    /// Those written out, a bit for each.
    ascii: u128,
    /// The class has others, or is `[^`.
    more: bool,
}

impl Class {
    /// Every member, `None` where there are too many to list.
    fn chars(&self) -> Option<Vec<char>> {
        let few = !self.more && self.ascii.count_ones() as usize <= MOST_TEXTS;
        let has = |&c: &char| self.ascii >> u32::from(c) & 1 == 1;
        few.then(|| ('\0'..='\x7F').filter(has).collect())
    }
}
