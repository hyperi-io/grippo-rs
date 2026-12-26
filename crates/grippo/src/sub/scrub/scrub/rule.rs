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
use crate::sub::core::escape::backslash_run;
use crate::sub::strmatch::strmatch::dense::{self, Deferred};
use crate::sub::strmatch::strmatch::scan::LiteralScan;
use aho_corasick::MatchKind;
use regex_automata::meta::Regex;
use regex_automata::util::captures::Captures;
use regex_automata::util::syntax;
use regex_automata::{Anchored, Input, PatternID};

use super::command::{CommandRule, CommandScan};
use super::config::AllowlistConfig;
use super::field::{Open, stray_quote_end};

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
    regexes: Vec<Deferred>,
    /// Lower-cased stopwords in one scan, matched without ASCII case.
    stopwords: Option<LiteralScan>,
    target: Target,
    condition: Condition,
}

/// What finds a rule's matches.
#[derive(Debug)]
pub(super) enum Matcher {
    Regex(Deferred),
    /// A Windows command's argument, read with no regex.
    Command(CommandRule),
}

impl Matcher {
    /// Heap bytes held by a regex or a command rule's search.
    pub(super) fn memory_usage(&self) -> usize {
        match self {
            Self::Regex(r) => r.memory_usage(),
            Self::Command(c) => c.finder.memory_usage(),
        }
    }

    /// The regex, `None` for a command rule.
    const fn regex(&self) -> Option<&Deferred> {
        match self {
            Self::Regex(r) => Some(r),
            Self::Command(_) => None,
        }
    }

    /// Captures for the regex, empty for a command rule.
    pub(super) fn create_captures(&self) -> Captures {
        match self {
            Self::Regex(r) => r.lazy().create_captures(),
            Self::Command(_) => Captures::empty(regex_automata::util::captures::GroupInfo::empty()),
        }
    }
}

#[derive(Debug)]
pub(super) struct Rule {
    pub matcher: Matcher,
    /// Where a match can start, for a rule led by a bounded run before its
    /// keyword. `None` searches the whole text.
    pub starts: Option<KeywordStarts>,
    pub secret_group: Option<usize>,
    pub entropy: Option<f64>,
    pub allow: Vec<Allow>,
    /// The config's `logFpDigest`: a find may be [`super::LogFp::Digest`].
    pub log_fp_digest: bool,
}

/// `text` as the keyword search reads it: as it is when `ascii`, else
/// lower-cased into `out`. A keyword is lower-cased the same way, so it gates
/// exactly the text it names.
///
/// It lower-cases a character at a time, as Go's `strings.ToLower` does for
/// gitleaks' own keywords, and a byte that isn't UTF-8 stays as it is.
pub(super) fn folded<'t>(text: &'t [u8], ascii: bool, out: &'t mut Vec<u8>) -> &'t [u8] {
    if ascii {
        return text;
    }
    out.clear();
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
    out
}

/// A keyword as [`folded`] writes the text it gates.
pub(super) fn fold_keyword(keyword: &str) -> String {
    let mut out = Vec::with_capacity(keyword.len());
    folded(keyword.as_bytes(), false, &mut out);
    String::from_utf8_lossy(&out).into_owned()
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

/// The fewest bytes a match of `re` takes, 0 when that can't be read.
pub(super) fn shortest_match(re: &str) -> usize {
    parse(re)
        .and_then(|hir| hir.properties().minimum_len())
        .unwrap_or(0)
}

/// Whether `re` holds `^`, `$`, `\A` or `\z` outside multi-line mode, which
/// matches at the start or end of a text and nowhere else in it. `true`
/// when it can't be read.
pub(super) fn text_anchored(re: &str) -> bool {
    use regex_syntax::hir::Look;
    parse(re).is_none_or(|hir| {
        let looks = hir.properties().look_set();
        looks.contains(Look::Start) || looks.contains(Look::End)
    })
}

/// Whether a match of `re` can hold `=` or a blank, as a match that runs from
/// a name into the value after it must. `true` when it can't be read.
pub(super) fn crosses_a_gap(re: &str) -> bool {
    use regex_syntax::hir::{Class, Hir, HirKind};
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
    parse(re).is_none_or(|hir| holds(&hir, b'=') || holds(&hir, b' '))
}

/// `re` as the syntax tree its rule compiles from.
fn parse(re: &str) -> Option<regex_syntax::hir::Hir> {
    regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .build()
        .parse(&from_re2(re))
        .ok()
}

/// `re` compiled, its dense DFA bought once the bytes searched repay it.
pub(super) fn compile(re: &str) -> Result<Deferred, Box<regex_automata::meta::BuildError>> {
    let pattern = from_re2(re);
    let syntax = syntax::Config::new().unicode(false).utf8(false);
    let config = Regex::config().hybrid_cache_capacity(DFA_CACHE);
    let Ok(hir) = syntax::parse_with(&pattern, &syntax) else {
        // meta's own build names the pattern and the error.
        return Err(Regex::builder()
            .configure(config)
            .syntax(syntax)
            .build(&pattern)
            .err()
            .map_or_else(
                || unreachable!("invariant: meta parses as parse_with"),
                Box::new,
            ));
    };
    let regex = |hir: &regex_syntax::hir::Hir, config: regex_automata::meta::Config| {
        Regex::builder()
            .configure(config)
            .build_from_hir(hir)
            .map_err(Box::new)
    };
    // A field's searches are short and many, and run slower on the NFA floor.
    dense::lazy_first(
        &config,
        dense::Floor::Lazy,
        dense::fewest_states(&hir),
        |config| regex(&hir, config),
        || {
            let hir = std::sync::Arc::new(hir.clone());
            let nfa = std::sync::Arc::clone(&hir);
            (
                move |config| regex(&hir, config),
                move |compiler: &mut regex_automata::nfa::thompson::Compiler| {
                    compiler.build_from_hir(&nfa).ok()
                },
            )
        },
        Deferred::new,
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
    let regexes: Vec<Deferred> = cfg
        .regexes
        .iter()
        .map(|r| compile(r))
        .collect::<Result<_, _>>()
        .map_err(|e| (crate::sub::strmatch::regex_error_class(&*e), e.to_string()))?;
    let stopwords = if cfg.stopwords.is_empty() {
        None
    } else {
        let words: Vec<String> = cfg.stopwords.iter().map(|s| s.to_lowercase()).collect();
        let scan = LiteralScan::with_kind(&words, true, MatchKind::Standard, None)
            .map_err(|e| (ErrorClass::Limit, e.to_string()))?;
        Some(scan)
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

/// Shannon entropy in bits a character. gitleaks divides by the length in
/// bytes, which scores one accented letter repeated above 0.
pub(super) fn entropy(secret: &[u8]) -> f64 {
    if secret.is_empty() {
        return 0.0;
    }
    let ascii = secret.is_ascii();
    let length = if ascii {
        secret.len()
    } else {
        String::from_utf8_lossy(secret).chars().count()
    };
    #[allow(
        clippy::cast_precision_loss,
        reason = "a secret is far shorter than 2^52 bytes"
    )]
    let inv = 1.0 / length as f64;
    let term = |n: u32| {
        let f = f64::from(n) * inv;
        -f * f.log2()
    };
    if ascii {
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
        let stopwords = self.stopwords.as_ref();
        self.regexes
            .iter()
            .map(Deferred::memory_usage)
            .sum::<usize>()
            + stopwords.map_or(0, LiteralScan::memory_usage)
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
        let any = |target: &[u8]| {
            self.regexes
                .iter()
                .any(|r| r.engine(target.len()).is_match(target))
        };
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
    pub(super) keywords: LiteralScan,
    class: [bool; 256],
    reach: usize,
}

impl KeywordStarts {
    /// The starts for `re`, or `None` when `re` isn't a bounded run then
    /// keyword-led text.
    pub(super) fn new(re: &str, keywords: &[String]) -> Option<Self> {
        use regex_syntax::hir::literal::{ExtractKind, Extractor};
        use regex_syntax::hir::{Class, Hir, HirKind};
        if keywords.iter().any(String::is_empty) {
            return None;
        }
        let hir = parse(re)?;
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
        let keywords = LiteralScan::with_kind(keywords, true, MatchKind::Standard, None).ok()?;
        Some(Self {
            keywords,
            class,
            reach,
        })
    }

    /// Where each keyword starts in `text`, in order, into `hits`.
    pub(super) fn hits(&self, text: &[u8], hits: &mut Vec<usize>) {
        hits.clear();
        hits.extend(self.keywords.find_overlapping_iter(text).map(|m| m.start()));
        hits.sort_unstable();
        hits.dedup();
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
    // A character has at most 3 bytes after its first.
    let rest = text.get(at + 1..).unwrap_or_default().iter().take(3);
    at + 1 + rest.take_while(|&&b| b & 0xC0 == 0x80).count()
}

impl Rule {
    /// Whether the rule reads a command's words, which split on ASCII white
    /// space only, so it reads the text with its other white space kept.
    pub(super) const fn reads_commands(&self) -> bool {
        match &self.matcher {
            Matcher::Regex(_) => false,
            Matcher::Command(_) => true,
        }
    }

    /// Whether the rule reads from the start of `text`, which one of its
    /// keywords opens: its regex matches there, or the keyword is a program.
    pub(super) fn starts(&self, text: &[u8]) -> bool {
        let input = Input::new(text).anchored(Anchored::Yes);
        let regex = self.matcher.regex();
        regex.is_none_or(|r| r.engine(text.len()).is_match(input))
    }

    /// Whether the keyword gate's hits give the rule where to read.
    pub(super) fn reads_hits(&self) -> bool {
        match &self.matcher {
            Matcher::Regex(_) => false,
            Matcher::Command(c) => c.reads_hits(),
        }
    }

    /// The first match in `text` from `at`, the keyword start it came from
    /// for a rule that has [`KeywordStarts`], and the secret when the
    /// matcher picked it. `hits` are the keyword or command starts, and those
    /// at or before `past` are passed over.
    fn next_match(
        &self,
        regex: Option<&Regex>,
        text: &[u8],
        at: usize,
        past: Option<usize>,
        hits: Option<&[usize]>,
        scan: &mut CommandScan<'_>,
    ) -> Option<(Range<usize>, Option<usize>, Option<Range<usize>>)> {
        if at > text.len() {
            return None;
        }
        let found = match (&self.matcher, regex, &self.starts, hits) {
            (Matcher::Command(c), _, _, _) => c
                .next(text, at, hits.unwrap_or_default(), scan)
                .map(|(m, secret)| (m, None, Some(secret))),
            (Matcher::Regex(_), None, _, _) => None,
            (Matcher::Regex(_), Some(regex), Some(starts), Some(hits)) => starts
                .next(regex, text, at, past, hits)
                .map(|(m, hit)| (m, Some(hit), None)),
            (Matcher::Regex(_), Some(regex), _, _) => regex
                .search(&Input::new(text).range(at..))
                .map(|m| (m.range(), None, None)),
        };
        #[cfg(test)]
        SEARCHED.with(|s| {
            let to = found.as_ref().map_or(text.len(), |(m, _, _)| m.end);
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
        caps: &mut Captures,
        (keyword_hits, located, open): (&mut Vec<usize>, Option<&[(usize, usize)]>, &mut Open),
        mut on: impl FnMut(Outcome) -> bool,
    ) {
        // The lines the last match spanned, and whether they hold the marker.
        // Matches come in order, so each byte is scanned for lines once.
        let mut lines: Option<(Range<usize>, bool)> = None;
        // Each allowlist's line-regex answer for `lines`, cleared when it moves.
        let mut line_hits: Vec<Option<bool>> = Vec::new();
        let mut reusable = false;
        let hits = match (&self.starts, &self.matcher) {
            (Some(starts), _) => {
                starts.hits(text, keyword_hits);
                Some(&keyword_hits[..])
            }
            (None, Matcher::Command(c)) => {
                c.starts(text, located, keyword_hits);
                Some(&keyword_hits[..])
            }
            _ => None,
        };
        // The text counts once towards the dense upgrade, however many matches it holds.
        let regex = self.matcher.regex().map(|r| r.engine(text.len()));
        let mut room = 4 * text.len() + 1024;
        let mut again = room;
        let mut slashes = Slashes::default();
        let mut reading = CommandScan::new(open);
        let mut at = 0;
        // The secret of the last match left, and the keyword start it came from.
        let (mut left_secret, mut past): (Option<Range<usize>>, Option<usize>) = (None, None);
        while let Some((matched, hit, picked)) =
            self.next_match(regex, text, at, past, hits, &mut reading)
        {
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
            let line_start = span.start;
            let line = &text[span];
            // A command rule's reader picked its secret with the match.
            let read = picked.is_some();
            let Some((found, fallback)) = picked
                .map(|s| (s, false))
                .or_else(|| self.secret_in(regex, text, matched.clone(), caps))
            else {
                on(Outcome::Dropped);
                continue;
            };
            // A command rule's reader already ends its secret on whole escapes.
            let secret = if read {
                found.clone()
            } else {
                let whole = escape_whole(text, found.clone(), &mut slashes);
                // A generic rule's value class stops at a quote the value may hold.
                let end = if self.log_fp_digest {
                    stray_quote_end(text, reading.open, line_start, whole.start, whole.end)
                } else {
                    whole.end
                };
                whole.start..end
            };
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
    /// group, else the first non-empty group, else the whole match without the
    /// white space that ends it, read from the search that found it so `$` and
    /// `\b` see the text around it. A
    /// configured group that is empty or took no part gives the whole match,
    /// flagged `true`, so the match is masked rather than kept. `None` when the
    /// configured group doesn't exist.
    fn secret_in(
        &self,
        regex: Option<&Regex>,
        text: &[u8],
        matched: Range<usize>,
        caps: &mut Captures,
    ) -> Option<(Range<usize>, bool)> {
        // A command rule picks its own secret, and a regex with no group of
        // its own has nothing to pick from.
        let Some(regex) = regex else {
            return Some((matched, false));
        };
        if caps.group_info().group_len(PatternID::ZERO) < 2 {
            let len = text[matched.clone()].trim_ascii_end().len();
            let end = [matched.start + len, matched.end][usize::from(len == 0)];
            return Some((matched.start..end, false));
        }
        // Held to the match's start, the search finds the same match.
        let input = Input::new(text)
            .range(matched.start..)
            .anchored(Anchored::Yes);
        regex.search_captures(&input, caps);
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

/// The run of backslashes last read in one text, so a run is read once
/// however many matches fall in it.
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
            let from = at - backslash_run(&text[..at]);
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
    }

    /// A backslash before a cut-off UTF-8 character at the end of the text.
    #[test]
    fn a_span_never_runs_past_the_text() {
        use super::super::{RuleConfig, Scrubber};
        assert_eq!(escape_whole(b"a\\\xf0\x9f", 1..2), 1..4);
        let config = RuleConfig::from_toml("[[rules]]\nid = \"t\"\nregex = 'k=(\\\\)'\n").unwrap();
        let s = Scrubber::new(&config).unwrap();
        let text = b"k=\\\xf0\x9f";
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let found = s.find_with(text, &mut scratch);
        assert!(found.iter().all(|f| f.secret.end <= text.len()));
        assert!(s.scrub_text_with(text, &mut scratch, &mut report).is_some());
    }
}

#[cfg(test)]
mod fold_tests {
    use super::folded;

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
            folded(text.as_bytes(), false, &mut out);
            assert_eq!(out, by_char(text.as_bytes()), "U+{:04X}", u32::from(c));
        }
        for text in [
            &b"Pass\xffWORD\xc3"[..],
            "\u{212a}EY \u{17f}ecret \u{130}D \u{201c}Token\u{201d}".as_bytes(),
        ] {
            folded(text, false, &mut out);
            assert_eq!(out, by_char(text), "{text:?}");
        }
        folded("\u{212a}ey".as_bytes(), false, &mut out);
        assert_eq!(out, b"key");
    }
}
