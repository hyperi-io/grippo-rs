// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/rule.rs
// Purpose:   One gitleaks rule and its allowlists, compiled
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A rule's regex in RE2 syntax, compiled ASCII-only as RE2 runs it, and the
//! allowlists, entropy gate and secret group that decide what it reports.

use std::collections::HashMap;
use std::ops::Range;

use crate::sub::core::ErrorClass;
use aho_corasick::AhoCorasick;
use regex_automata::meta::Regex;
use regex_automata::nfa::thompson::backtrack::{self, BoundedBacktracker};
use regex_automata::nfa::thompson::{self, WhichCaptures};
use regex_automata::util::captures::Captures;
use regex_automata::util::syntax;
use regex_automata::{Anchored, Input, PatternID};
use regex_syntax::hir::Hir;

use super::config::AllowlistConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Secret,
    Match,
    Line,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Condition {
    /// A regex or a stopword matches.
    Any,
    /// Every configured check matches.
    All,
    /// An `AND` list with a path or commit check, which log text never meets.
    Never,
}

/// One allowlist, compiled. A clone shares its regexes and automaton.
#[derive(Debug, Clone)]
pub(super) struct Allow {
    regexes: Vec<Regex>,
    /// Lower-cased stopwords in one automaton, matched without ASCII case.
    stopwords: Option<AhoCorasick>,
    target: Target,
    condition: Condition,
}

#[derive(Debug)]
pub(super) struct Rule {
    pub regex: Regex,
    /// Where a match can start, for a rule led by a bounded run before its
    /// keyword. `None` searches the whole text.
    pub starts: Option<KeywordStarts>,
    pub secret_group: Option<usize>,
    pub entropy: Option<f64>,
    pub allow: Vec<Allow>,
    /// The config's `logFpDigest`: a find may be [`super::LogFp::Digest`].
    pub log_fp_digest: bool,
    /// Reads the groups of a match too long for meta's own backtracker,
    /// from [`tracker`].
    pub track: Option<BoundedBacktracker>,
}

/// One thread's group search for a rule: its captures, and the cache of its
/// [`Rule::track`] when it has one.
#[derive(Debug, Clone)]
pub(super) struct Groups {
    caps: Captures,
    track: Option<backtrack::Cache>,
}

/// The visited set a rule's own backtracker may fill: a match up to about
/// 320 bytes long for a 52K-state rule.
const TRACK_VISITED: usize = 2 << 20;

/// The match length under which meta's backtracker, with its 256 KiB visited
/// set, still reads a rule's groups.
const META_REACH: usize = 64;

/// A backtracker for the groups of a rule whose NFA is too large for meta's
/// own to read a [`META_REACH`]-byte match, so its groups would fall to the
/// slower `PikeVM`. `None` for any other rule.
pub(super) fn tracker(regex: &Regex, hir: Option<&Hir>) -> Option<BoundedBacktracker> {
    if regex.memory_usage() < 1 << 20 {
        return None;
    }
    let nfa = thompson::Compiler::new()
        .configure(
            thompson::Config::new()
                .utf8(false)
                .which_captures(WhichCaptures::All),
        )
        .build_from_hir(hir?)
        .ok()?;
    if (256 << 10) * 8 / nfa.states().len().max(1) > META_REACH {
        return None;
    }
    BoundedBacktracker::builder()
        .configure(backtrack::Config::new().visited_capacity(TRACK_VISITED))
        .build_from_nfa(nfa)
        .ok()
}

/// `text` lower-cased into `out`: the one fold a rule's keywords and the text
/// they gate share, so a keyword gates exactly the text it names.
///
/// ASCII text lower-cases byte by byte. Other text lower-cases a character at
/// a time, as Go's `strings.ToLower` does for gitleaks' own keywords, and a
/// byte that isn't UTF-8 stays as it is.
///
/// `ascii` says the caller has seen `text` is ASCII, which spares a second scan.
#[inline]
pub(super) fn fold_into(text: &[u8], ascii: bool, out: &mut Vec<u8>) {
    out.clear();
    if ascii || text.is_ascii() {
        out.extend(text.iter().map(u8::to_ascii_lowercase));
    } else {
        fold_wide(text, out);
    }
}

/// [`fold_into`] for text that isn't ASCII, onto `out`: each ASCII run
/// lowercased a byte at a time, as `char::to_lowercase` lowercases ASCII, and
/// only the characters past it decoded.
#[inline(never)]
fn fold_wide(text: &[u8], out: &mut Vec<u8>) {
    let mut utf8 = [0; 4];
    for chunk in text.utf8_chunks() {
        let mut rest = chunk.valid();
        while !rest.is_empty() {
            let ascii = rest.bytes().take_while(u8::is_ascii).count();
            out.extend(rest.as_bytes()[..ascii].iter().map(u8::to_ascii_lowercase));
            rest = &rest[ascii..];
            if let Some(c) = rest.chars().next() {
                for lower in c.to_lowercase() {
                    out.extend_from_slice(lower.encode_utf8(&mut utf8).as_bytes());
                }
                rest = &rest[c.len_utf8()..];
            }
        }
        out.extend_from_slice(chunk.invalid());
    }
}

/// A keyword as [`fold_into`] writes the text it gates.
pub(super) fn fold_keyword(keyword: &str) -> String {
    let mut out = Vec::with_capacity(keyword.len());
    fold_into(keyword.as_bytes(), false, &mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// Words found in any ASCII case in short text, such as a key, by walking
/// their automaton a byte at a time, where a search's set-up costs more than
/// the text.
#[derive(Debug)]
pub(super) struct ShortWords(aho_corasick::dfa::DFA);

impl ShortWords {
    /// `None` when the words can't be built.
    pub(super) fn new<P: AsRef<[u8]>>(words: impl IntoIterator<Item = P>) -> Option<Self> {
        use aho_corasick::automaton::Automaton;
        let dfa = aho_corasick::dfa::Builder::new()
            .ascii_case_insensitive(true)
            .prefilter(false)
            .build(words)
            .ok()?;
        dfa.start_state(aho_corasick::Anchored::No).ok()?;
        Some(Self(dfa))
    }

    /// Calls `on` with each word in `text`, overlapping ones included, as
    /// its index and span, by end, until `on` returns `false`.
    pub(super) fn each(&self, text: &[u8], mut on: impl FnMut(usize, Range<usize>) -> bool) {
        use aho_corasick::automaton::Automaton;
        let dfa = &self.0;
        // `new` saw this start.
        let Ok(mut sid) = dfa.start_state(aho_corasick::Anchored::No) else {
            return;
        };
        let mut end = 0;
        loop {
            if dfa.is_special(sid) && dfa.is_match(sid) {
                for i in 0..dfa.match_len(sid) {
                    let word = dfa.match_pattern(sid, i);
                    if !on(word.as_usize(), end - dfa.pattern_len(word)..end) {
                        return;
                    }
                }
            }
            let Some(&b) = text.get(end) else {
                return;
            };
            sid = dfa.next_state(aho_corasick::Anchored::No, sid, b);
            end += 1;
        }
    }

    /// Whether `text` holds a word.
    pub(super) fn any_in(&self, text: &[u8]) -> bool {
        let mut found = false;
        self.each(text, |_, _| {
            found = true;
            false
        });
        found
    }
}

/// The allowlists beside a rule's own: the config's global ones, the
/// policy's global ones, and the policy's for this rule.
#[derive(Clone, Copy)]
pub(super) struct Allows<'a> {
    pub config: &'a [Allow],
    pub policy: &'a [Allow],
    pub own: &'a [Allow],
}

/// What one regex match came to. Every match comes to one, so a scan that
/// sees none found no match at all.
pub(super) enum Outcome {
    /// A secret. `leave` says the caller may leave it in place, which a
    /// caller's callback answers `true` to, so the rule reads on inside it.
    Found {
        matched: Range<usize>,
        secret: Range<usize>,
        leave: bool,
    },
    LowEntropy {
        secret: Range<usize>,
    },
    Allowlisted {
        secret: Range<usize>,
    },
    /// A line holding `gitleaks:allow`, or no secret group to read.
    Dropped,
}

/// `true` when `rest`, just past a `{`, holds `n}`, `n,}` or `n,m}`.
fn is_repeat(rest: &[u8]) -> bool {
    let digits = |s: &[u8]| s.iter().take_while(|b| b.is_ascii_digit()).count();
    let n = digits(rest);
    if n == 0 {
        return false;
    }
    match rest.get(n) {
        Some(b'}') => true,
        Some(b',') => {
            let m = digits(&rest[n + 1..]);
            rest.get(n + 1 + m) == Some(&b'}')
        }
        _ => false,
    }
}

/// RE2 syntax as regex-syntax reads it: a `{` that opens no repeat is a
/// literal in RE2 and an error here, so it is escaped.
pub(super) fn from_re2(re: &str) -> String {
    let b = re.as_bytes();
    let mut out = String::with_capacity(re.len() + 8);
    let (mut i, mut class) = (0, false);
    while i < b.len() {
        match b[i] {
            b'\\' => {
                // The escaped character may be a multi-byte one.
                let escaped = re[i + 1..].chars().next().map_or(0, char::len_utf8);
                let end = i + 1 + escaped;
                out.push_str(&re[i..end]);
                i = end;
                continue;
            }
            b'[' if !class => {
                class = true;
                out.push('[');
                i += 1;
                // A `]` straight after `[` or `[^` is a literal member.
                if b.get(i) == Some(&b'^') {
                    out.push('^');
                    i += 1;
                }
                if b.get(i) == Some(&b']') {
                    out.push(']');
                    i += 1;
                }
                continue;
            }
            b'[' if b.get(i + 1) == Some(&b':') => {
                if let Some(len) = re[i..].find(":]") {
                    out.push_str(&re[i..i + len + 2]);
                    i += len + 2;
                    continue;
                }
            }
            b']' if class => class = false,
            b'{' if !class && !is_repeat(&b[i + 1..]) => {
                out.push_str("\\{");
                i += 1;
                continue;
            }
            _ => {}
        }
        let len = re[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&re[i..i + len]);
        i += len;
    }
    out
}

/// The most a rule's lazy DFA keeps between searches. The generic rules'
/// counted runs build many states: at the library's 2 MiB the cache fills,
/// clears and builds again on the same line, which made those rules run at
/// half speed. Real lines grow it by about 2 MiB a thread at this ceiling.
const DFA_CACHE: usize = 8 << 20;

/// The fewest bytes a match of `hir` takes, 0 when that can't be read.
pub(super) fn shortest_match(hir: Option<&Hir>) -> usize {
    hir.and_then(|hir| hir.properties().minimum_len())
        .unwrap_or(0)
}

/// Whether `hir` holds `^`, `$`, `\A` or `\z` outside multi-line mode, which
/// matches at the start or end of a text and nowhere else in it. `true`
/// when it can't be read.
pub(super) fn text_anchored(hir: Option<&Hir>) -> bool {
    use regex_syntax::hir::Look;
    hir.is_none_or(|hir| {
        let looks = hir.properties().look_set();
        looks.contains(Look::Start) || looks.contains(Look::End)
    })
}

/// Whether a match of `hir` can hold `=` or a blank, as a match that runs
/// from a name into the value after it must. `true` when it can't be read.
pub(super) fn crosses_a_gap(hir: Option<&Hir>) -> bool {
    use regex_syntax::hir::{Class, HirKind};
    fn holds(hir: &Hir, b: u8) -> bool {
        match hir.kind() {
            HirKind::Empty | HirKind::Look(_) => false,
            HirKind::Literal(l) => l.0.contains(&b),
            HirKind::Class(Class::Bytes(c)) => c
                .ranges()
                .iter()
                .any(|r| (r.start()..=r.end()).contains(&b)),
            HirKind::Class(Class::Unicode(c)) => c
                .ranges()
                .iter()
                .any(|r| (r.start()..=r.end()).contains(&char::from(b))),
            HirKind::Repetition(r) => r.max != Some(0) && holds(&r.sub, b),
            HirKind::Capture(c) => holds(&c.sub, b),
            HirKind::Concat(all) | HirKind::Alternation(all) => all.iter().any(|h| holds(h, b)),
        }
    }
    hir.is_none_or(|hir| holds(hir, b'=') || holds(hir, b' '))
}

/// `re` as the syntax tree its rule compiles from.
pub(super) fn parse(re: &str) -> Option<Hir> {
    regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .build()
        .parse(&from_re2(re))
        .ok()
}

fn builder() -> regex_automata::meta::Builder {
    let mut builder = Regex::builder();
    builder
        .configure(Regex::config().hybrid_cache_capacity(DFA_CACHE))
        .syntax(syntax::Config::new().unicode(false).utf8(false));
    builder
}

pub(super) fn compile(re: &str) -> Result<Regex, Box<regex_automata::meta::BuildError>> {
    builder().build(&from_re2(re)).map_err(Box::new)
}

/// `re` built from `hir`, its tree from [`parse`], so a long regex is read
/// once. A regex that didn't parse builds from its text for the error.
pub(super) fn compile_parsed(
    re: &str,
    hir: Option<&Hir>,
) -> Result<Regex, Box<regex_automata::meta::BuildError>> {
    hir.map_or_else(
        || compile(re),
        |hir| builder().build_from_hir(hir).map_err(Box::new),
    )
}

/// `cfg` compiled, or the failure's class and text.
pub(super) fn allow(cfg: &AllowlistConfig) -> Result<Allow, (ErrorClass, String)> {
    let and = cfg
        .condition
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case("AND"));
    // With nothing to hold to, every condition of an AND list holds.
    let unconditioned = [&cfg.regexes, &cfg.stopwords, &cfg.paths, &cfg.commits]
        .iter()
        .all(|list| list.is_empty());
    if and && unconditioned {
        return Err((
            ErrorClass::Malformed,
            "an AND allowlist with no regex or stopword would allow every find".to_owned(),
        ));
    }
    let regexes: Vec<Regex> = cfg
        .regexes
        .iter()
        .map(|r| compile(r))
        .collect::<Result<_, _>>()
        .map_err(|e| (crate::sub::strmatch::regex_error_class(&*e), e.to_string()))?;
    let stopwords = if cfg.stopwords.is_empty() {
        None
    } else {
        let words: Vec<String> = cfg.stopwords.iter().map(|s| s.to_lowercase()).collect();
        let ac = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&words)
            .map_err(|e| (ErrorClass::Limit, e.to_string()))?;
        Some(ac)
    };
    Ok(Allow {
        regexes,
        stopwords,
        target: match cfg.regex_target.as_deref() {
            Some("match") => Target::Match,
            Some("line") => Target::Line,
            _ => Target::Secret,
        },
        condition: match (and, cfg.paths.is_empty() && cfg.commits.is_empty()) {
            (false, _) => Condition::Any,
            (true, true) => Condition::All,
            (true, false) => Condition::Never,
        },
    })
}

/// Shannon entropy as gitleaks computes it: counts over characters, divided
/// by the length in bytes.
pub(super) fn entropy(secret: &[u8]) -> f64 {
    if secret.is_empty() {
        return 0.0;
    }
    #[allow(
        clippy::cast_precision_loss,
        reason = "a secret is far shorter than 2^52 bytes"
    )]
    let inv = 1.0 / secret.len() as f64;
    let term = |n: u32| {
        let f = f64::from(n) * inv;
        -f * f.log2()
    };
    if secret.is_ascii() {
        let mut counts = [0_u32; 128];
        for &b in secret {
            counts[usize::from(b)] += 1;
        }
        return counts.iter().filter(|&&n| n > 0).map(|&n| term(n)).sum();
    }
    let text = String::from_utf8_lossy(secret);
    let mut counts: HashMap<char, u32> = HashMap::new();
    for c in text.chars() {
        *counts.entry(c).or_default() += 1;
    }
    counts.values().map(|&n| term(n)).sum()
}

/// The line of `text` that holds `m`: from the byte after the line break before it
/// to the line break after it.
pub(super) fn line_bounds(text: &[u8], m: &Range<usize>) -> Range<usize> {
    let start = memchr::memrchr(b'\n', &text[..m.start]).map_or(0, |p| p + 1);
    let end = memchr::memchr(b'\n', &text[m.end..]).map_or(text.len(), |p| m.end + p);
    start..end
}

/// Whether any of `allows` drops the match `m` in `text`, read as a rule's match
/// would be: the match is both the secret and the whole match. `line` is the line
/// of `m`, and `line_hits` holds each allowlist's answer for the line's regexes,
/// `None` until asked. A caller that judges many matches on one line finds the
/// line once and clears `line_hits` only when the line changes.
pub(super) fn allowlisted_in(
    allows: &[Allow],
    text: &[u8],
    m: Range<usize>,
    line: Range<usize>,
    line_hits: &mut [Option<bool>],
) -> bool {
    let found = &text[m];
    allows
        .iter()
        .zip(line_hits)
        .any(|(a, hit)| a.allows(found, found, &text[line.clone()], hit))
}

impl Allow {
    pub(super) fn memory_usage(&self) -> usize {
        self.regexes.iter().map(Regex::memory_usage).sum()
    }

    /// `line_hit` caches the line regexes' answer, which is the same for
    /// every match on one line.
    fn allows(
        &self,
        secret: &[u8],
        matched: &[u8],
        line: &[u8],
        line_hit: &mut Option<bool>,
    ) -> bool {
        if self.condition == Condition::Never {
            return false;
        }
        let any = |target: &[u8]| self.regexes.iter().any(|r| r.is_match(target));
        let regex = match self.target {
            Target::Secret => any(secret),
            Target::Match => any(matched),
            Target::Line => *line_hit.get_or_insert_with(|| any(line)),
        };
        let stop = self.stopwords.as_ref().is_some_and(|ac| {
            if secret.is_ascii() {
                ac.is_match(secret)
            } else {
                ac.is_match(String::from_utf8_lossy(secret).to_lowercase().as_bytes())
            }
        });
        match self.condition {
            Condition::All => {
                (self.regexes.is_empty() || regex) && (self.stopwords.is_none() || stop)
            }
            Condition::Any | Condition::Never => regex || stop,
        }
    }
}

/// A rule whose regex is a run of up to `reach` bytes of one class, then an
/// expression every match of which starts with one of the rule's keywords.
///
/// Every match then starts in the run of the class that ends at one of its
/// keywords, no further back than `reach` and not before where the search
/// starts. The earliest such start for a keyword reaches every match through
/// it, so the rule's own regex held to start there gives the match a search
/// from that place would.
#[derive(Debug)]
pub(super) struct KeywordStarts {
    /// Every occurrence of the rule's keywords, without ASCII case.
    keywords: AhoCorasick,
    class: [bool; 256],
    reach: usize,
}

impl KeywordStarts {
    /// The starts for `hir`, or `None` when it isn't a bounded run then
    /// keyword-led text.
    pub(super) fn new(hir: Option<&Hir>, keywords: &[String]) -> Option<Self> {
        use regex_syntax::hir::literal::{ExtractKind, Extractor};
        use regex_syntax::hir::{Class, HirKind};
        if keywords.iter().any(String::is_empty) {
            return None;
        }
        let hir = hir?;
        let HirKind::Concat(parts) = hir.kind() else {
            return None;
        };
        let HirKind::Repetition(run) = parts.first()?.kind() else {
            return None;
        };
        let HirKind::Class(Class::Bytes(bytes)) = run.sub.kind() else {
            return None;
        };
        let reach = usize::try_from(run.max?).ok()?;
        let mut class = [false; 256];
        for r in bytes.ranges() {
            for b in r.start()..=r.end() {
                class[usize::from(b)] = true;
            }
        }
        // Every match of what follows the run starts with one of these. A
        // set too large to list is no set.
        let mut extract = Extractor::new();
        extract
            .kind(ExtractKind::Prefix)
            .limit_class(4)
            .limit_repeat(4)
            .limit_literal_len(64)
            .limit_total(4096);
        let rest = Hir::concat(parts.get(1..)?.to_vec());
        let prefixes = extract.extract(&rest);
        let words: Vec<Vec<u8>> = keywords
            .iter()
            .map(|k| k.as_bytes().to_ascii_lowercase())
            .collect();
        let covered = prefixes.literals().is_some_and(|literals| {
            !literals.is_empty()
                && literals.iter().all(|l| {
                    let l = l.as_bytes().to_ascii_lowercase();
                    words.iter().any(|w| l.starts_with(w))
                })
        });
        if run.min != 0 || !covered {
            return None;
        }
        let keywords = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(keywords)
            .ok()?;
        Some(Self {
            keywords,
            class,
            reach,
        })
    }

    /// Where each keyword starts in `text`, in order.
    pub(super) fn hits(&self, text: &[u8]) -> Vec<usize> {
        let mut hits: Vec<usize> = self
            .keywords
            .find_overlapping_iter(text)
            .map(|m| m.start())
            .collect();
        hits.sort_unstable();
        hits.dedup();
        hits
    }

    /// The first match `regex` finds in `text` from `floor`, as a search from
    /// there gives it, and the keyword start it was found from. `hits` are
    /// the keyword starts, and those at or before `past` are passed over.
    pub(super) fn next(
        &self,
        regex: &Regex,
        text: &[u8],
        floor: usize,
        past: Option<usize>,
        hits: &[usize],
    ) -> Option<(Range<usize>, usize)> {
        let mut tried = None;
        let from = hits.partition_point(|&h| h < floor || past.is_some_and(|p| h <= p));
        for &hit in &hits[from..] {
            let mut start = hit;
            while start > floor
                && hit - start < self.reach
                && self.class[usize::from(text[start - 1])]
            {
                start -= 1;
            }
            if tried == Some(start) {
                continue;
            }
            tried = Some(start);
            let input = Input::new(text).range(start..).anchored(Anchored::Yes);
            if let Some(m) = regex.search(&input) {
                return Some((m.range(), hit));
            }
        }
        None
    }
}

#[cfg(test)]
thread_local! {
    /// The bytes the rules' searches have read on this thread: from where
    /// each starts to the end of its match, or to the end of the text.
    pub(super) static SEARCHED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// `at` moved past the character that starts there.
fn next_char(text: &[u8], at: usize) -> usize {
    let mut i = at + 1;
    while text.get(i).is_some_and(|&b| b & 0xC0 == 0x80) {
        i += 1;
    }
    i
}

impl Rule {
    /// A thread's group search for this rule.
    pub(super) fn groups(&self) -> Groups {
        Groups {
            caps: self.regex.create_captures(),
            track: self.track.as_ref().map(BoundedBacktracker::create_cache),
        }
    }

    /// The first match in `text` from `at`, and the keyword start it came
    /// from for a rule that has [`KeywordStarts`], `hits` its keyword starts
    /// and those at or before `past` passed over.
    fn next_match(
        &self,
        text: &[u8],
        at: usize,
        past: Option<usize>,
        hits: Option<&[usize]>,
    ) -> Option<(Range<usize>, Option<usize>)> {
        if at > text.len() {
            return None;
        }
        let found = match (&self.starts, hits) {
            (Some(starts), Some(hits)) => starts
                .next(&self.regex, text, at, past, hits)
                .map(|(m, hit)| (m, Some(hit))),
            _ => self
                .regex
                .search(&Input::new(text).range(at..))
                .map(|m| (m.range(), None)),
        };
        #[cfg(test)]
        SEARCHED.with(|s| {
            let to = found.as_ref().map_or(text.len(), |(m, _)| m.end);
            s.set(s.get() + to.saturating_sub(at));
        });
        found
    }

    /// Call `on` with the outcome of every match in `text`.
    ///
    /// After a secret the rule reads on from the secret's end, so text a
    /// match read past its secret can start the next match. A match left in
    /// place, one an allowlist or the entropy gate exempts or a find `on`
    /// answers `true` to, hides nothing: the rule reads on from a character
    /// past its start, so an overlapping match is found. One that
    /// gives the same secret again is that secret, and passed over, as is a
    /// keyword start the left match reached. Each kind of read again covers
    /// at most four times the text and 1 KiB, so the work stays linear. Past
    /// that the rule reads on from a match's end, and a match is a find no
    /// caller may leave.
    pub(super) fn run(
        &self,
        text: &[u8],
        extra: Allows<'_>,
        honour_marker: bool,
        groups: &mut Groups,
        mut on: impl FnMut(Outcome) -> bool,
    ) {
        // The lines the last match spanned, and whether they hold the marker.
        // Matches come in order, so each byte is scanned for lines once.
        let mut lines: Option<(Range<usize>, bool)> = None;
        // Each allowlist's line-regex answer for `lines`, cleared when it moves.
        let mut line_hits: Vec<Option<bool>> = Vec::new();
        let mut reusable = false;
        let hits = self.starts.as_ref().map(|starts| starts.hits(text));
        let mut room = 4 * text.len() + 1024;
        let mut again = room;
        let mut slashes = Slashes::default();
        let mut at = 0;
        // The secret of the last match left, and the keyword start it came from.
        let (mut left_secret, mut past): (Option<Range<usize>>, Option<usize>) = (None, None);
        while let Some((matched, hit)) = self.next_match(text, at, past, hits.as_deref()) {
            let inside = next_char(text, matched.start);
            let cost = matched.end.saturating_sub(inside);
            (at, past) = (matched.end.max(matched.start + 1), None);
            let (span, marked) = match &lines {
                Some((span, marked))
                    if reusable && span.start <= matched.start && matched.end <= span.end =>
                {
                    (span.clone(), *marked)
                }
                _ => {
                    let floor = match &lines {
                        Some((s, _)) if s.start <= matched.start => s.start,
                        _ => 0,
                    };
                    let start = memchr::memrchr(b'\n', &text[floor..matched.start])
                        .map_or(floor, |p| floor + p + 1);
                    let end = memchr::memchr(b'\n', &text[matched.end..])
                        .map_or(text.len(), |p| matched.end + p);
                    let lines_text = &text[start..end];
                    let marked = honour_marker
                        && memchr::memmem::find(lines_text, b"gitleaks:allow").is_some();
                    // A span over several lines serves only the match that made it.
                    let one_line = memchr::memchr(b'\n', lines_text).is_none();
                    lines = Some((start..end, marked));
                    reusable = one_line;
                    line_hits.fill(None);
                    (start..end, marked)
                }
            };
            if marked {
                on(Outcome::Dropped);
                continue;
            }
            let line = &text[span];
            let Some((found, fallback)) = self.secret_in(text, matched.clone(), groups) else {
                on(Outcome::Dropped);
                continue;
            };
            let secret = escape_whole(text, found.clone(), &mut slashes);
            let (back, resume) = (
                matched.end.saturating_sub(secret.end),
                secret.end.max(matched.start + 1),
            );
            // The secret left last, found again from a later start.
            if left_secret.as_ref() == Some(&secret) {
                if cost <= room {
                    room -= cost;
                    (at, past) = (inside, hit);
                }
                continue;
            }
            let bytes = &text[found];
            let leave = cost <= room;
            // The entropy floor is for the secret, which a fallback never read.
            let low = !fallback && self.entropy.is_some_and(|min| entropy(bytes) <= min);
            let allowed = !low && {
                let whole = &text[matched.clone()];
                let lists = [extra.config, extra.policy, self.allow.as_slice(), extra.own];
                line_hits.resize(lists.iter().map(|l| l.len()).sum(), None);
                lists
                    .into_iter()
                    .flatten()
                    .zip(line_hits.iter_mut())
                    .any(|(a, hit)| a.allows(bytes, whole, line, hit))
            };
            let kept = secret.clone();
            let left = match (low, allowed) {
                (true, _) if leave => {
                    on(Outcome::LowEntropy { secret });
                    true
                }
                (_, true) if leave => {
                    on(Outcome::Allowlisted { secret });
                    true
                }
                _ => on(Outcome::Found {
                    matched,
                    secret,
                    leave,
                }),
            };
            left_secret = None;
            if left && leave {
                room -= cost;
                (at, past, left_secret) = (inside, hit, Some(kept));
            } else if back <= again {
                // Text the match read after a masked secret is searched again, so it can start the next match.
                again -= back;
                at = resume;
            }
        }
    }

    /// The secret within the match at `matched` in `text`: the configured
    /// group, else the first non-empty group, else the whole match, read from
    /// the search that found it so `$` and `\b` see the text around it. A
    /// configured group that is empty or took no part gives the whole match,
    /// flagged `true`, so the match is masked rather than kept. `None` when the
    /// configured group doesn't exist.
    fn secret_in(
        &self,
        text: &[u8],
        matched: Range<usize>,
        groups: &mut Groups,
    ) -> Option<(Range<usize>, bool)> {
        let caps = &mut groups.caps;
        // A regex with no group of its own has nothing to pick from.
        if caps.group_info().group_len(PatternID::ZERO) < 2 {
            return Some((matched, false));
        }
        // Held to the match's start, the search finds the same match.
        let input = Input::new(text)
            .range(matched.start..)
            .anchored(Anchored::Yes);
        let tracked = match (&self.track, &mut groups.track) {
            (Some(track), Some(cache)) if matched.len() < track.max_haystack_len() => track
                .try_search(cache, &input.clone().range(matched.clone()), caps)
                .is_ok(),
            _ => false,
        };
        if !tracked {
            self.regex.search_captures(&input, caps);
        }
        let groups = caps.group_len();
        if !caps.is_match() || groups < 2 {
            return Some((matched, self.secret_group.is_some()));
        }
        let (secret, fallback) = match self.secret_group {
            Some(g) if g >= groups => return None,
            Some(g) => caps
                .get_group(g)
                .filter(|s| !s.is_empty())
                .map_or((matched, true), |s| (s.range(), false)),
            None => (
                (1..groups)
                    .find_map(|g| caps.get_group(g).filter(|s| !s.is_empty()))
                    .map_or(matched, |s| s.range()),
                false,
            ),
        };
        Some((secret, fallback))
    }
}

/// `span` of `text` grown to take the backslash that escapes its first
/// character, and moved off a last backslash that escapes the character after
/// it, so a mask over it leaves every escape whole. The secret is masked
/// where it is found, so the masked text stays JSON when it was. A span that
/// is only that backslash takes the character it escapes, and an edge inside
/// a `\uXXXX` escape takes the whole escape. An empty span stays.
fn escape_whole(text: &[u8], span: Range<usize>, slashes: &mut Slashes) -> Range<usize> {
    let Range { mut start, mut end } = span;
    if start == end {
        return span;
    }
    if let Some(at) = unicode_escape_around(text, start, slashes) {
        start = at;
    } else if slashes.escaped(text, start) {
        start -= 1;
    }
    if let Some(at) = unicode_escape_around(text, end, slashes) {
        end = at + 6;
    } else if end < text.len() && slashes.escaped(text, end) {
        end = if end > start + 1 {
            end - 1
        } else {
            (end + utf8_width(text[end])).min(text.len())
        };
    }
    start..end
}

/// The start of the `\uXXXX` escape that `at` falls strictly inside.
fn unicode_escape_around(text: &[u8], at: usize, slashes: &mut Slashes) -> Option<usize> {
    (at.saturating_sub(5)..at).find(|&e| {
        text.get(e..e + 6).is_some_and(|esc| {
            esc.starts_with(b"\\u") && esc[2..].iter().all(u8::is_ascii_hexdigit)
        }) && !slashes.escaped(text, e)
    })
}

/// The run of backslashes read last in one text, so edges that fall in it
/// one after another read it once.
#[derive(Default)]
struct Slashes(Range<usize>);

impl Slashes {
    /// Whether an odd run of backslashes ends just before `at`.
    fn escaped(&mut self, text: &[u8], at: usize) -> bool {
        if at == 0 || text[at - 1] != b'\\' {
            return false;
        }
        let Range { start, end } = self.0;
        let from = if start < at && at <= end {
            start
        } else if start < end && end < at && text[end..at].iter().all(|&b| b == b'\\') {
            self.0.end = at;
            start
        } else {
            let from = at - text[..at].iter().rev().take_while(|&&b| b == b'\\').count();
            self.0 = from..at;
            from
        };
        (at - from) % 2 == 1
    }
}

/// The bytes of the UTF-8 character that opens with `lead`, 1 for a byte that opens none.
const fn utf8_width(lead: u8) -> usize {
    match lead {
        0xF0..=0xF7 => 4,
        0xE0..=0xEF => 3,
        0xC0..=0xDF => 2,
        _ => 1,
    }
}

#[cfg(test)]
mod escape_tests {
    use std::ops::Range;

    use super::Slashes;

    fn escape_whole(text: &[u8], span: Range<usize>) -> Range<usize> {
        super::escape_whole(text, span, &mut Slashes::default())
    }

    /// One `Slashes` read across a text answers as a fresh one does at every position.
    #[test]
    fn a_kept_backslash_run_answers_as_a_fresh_read() {
        let text = br"a\\\b\c\\\\\\d\".as_slice();
        let mut kept = Slashes::default();
        let order = (0..=text.len())
            .chain((0..=text.len()).rev())
            .chain([9, 3, 12, 4, 15]);
        for at in order {
            let fresh = Slashes::default().escaped(text, at);
            assert_eq!(kept.escaped(text, at), fresh, "{at}");
        }
    }

    #[test]
    fn a_span_never_splits_a_backslash_escape() {
        for (text, span, whole) in [
            (r#"p4ss\""#, 0..5, 0..4),
            (r#"p4ss\\""#, 0..6, 0..6),
            (r#"p4ss\\\""#, 0..7, 0..6),
            (r#"\"p4ss"#, 1..6, 0..6),
            (r"\\p4ss", 2..6, 2..6),
            (r"p4ss\", 0..5, 0..5),
            (r"x\y", 1..2, 1..3),
            (r#"a\"b"#, 2..2, 2..2),
            (r#"a\"b"#, 1..2, 1..3),
            ("a\\\u{e9}b", 1..2, 1..4),
            (r"p4\u00e9ss", 0..4, 0..8),
            (r"p4\u00e9ss", 5..10, 2..10),
            (r"p4\u00e9ss", 2..8, 2..8),
            (r"p4\\u00e9ss", 0..5, 0..5),
            (r"p4\u00zzss", 0..3, 0..2),
        ] {
            assert_eq!(escape_whole(text.as_bytes(), span), whole, "{text}");
        }
        let long = ["\\".repeat(257).as_str(), "\"p4ss"].concat();
        assert_eq!(escape_whole(long.as_bytes(), 257..262), 256..262);
        // A UTF-8 lead byte cut off at the text's end.
        assert_eq!(escape_whole(b"a\\\xf0\x9f", 1..2), 1..4);
    }
}

#[cfg(test)]
mod fold_tests {
    use super::fold_into;

    /// `text` folded a character at a time through `char::to_lowercase`.
    fn by_char(text: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut utf8 = [0; 4];
        for chunk in text.utf8_chunks() {
            for c in chunk.valid().chars().flat_map(char::to_lowercase) {
                out.extend_from_slice(c.encode_utf8(&mut utf8).as_bytes());
            }
            out.extend_from_slice(chunk.invalid());
        }
        out
    }

    #[test]
    fn every_code_point_folds_as_to_lowercase_does() {
        let mut out = Vec::new();
        for c in (0..=0x0010_FFFF_u32).filter_map(char::from_u32) {
            let text = format!("Ab{c}Cd\u{e9}");
            fold_into(text.as_bytes(), false, &mut out);
            assert_eq!(out, by_char(text.as_bytes()), "U+{:04X}", u32::from(c));
        }
        for text in [
            &b"Pass\xffWORD\xc3"[..],
            "\u{212a}EY \u{17f}ecret \u{130}D \u{201c}Token\u{201d}".as_bytes(),
        ] {
            fold_into(text, false, &mut out);
            assert_eq!(out, by_char(text), "{text:?}");
        }
        fold_into("\u{212a}ey".as_bytes(), false, &mut out);
        assert_eq!(out, b"key");
    }
}
