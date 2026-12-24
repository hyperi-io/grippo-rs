// Project:   grippo
// File:      crates/grippo/src/sub/ua/ua/mod.rs
// Purpose:   User agents, operating systems and devices read with uap-core's rules
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! User agent strings read with a uap-core style rule table: the first rule
//! whose regex matches names the browser, the operating system or the
//! device, and its replacement fields fill in the answer.
//!
//! The caller passes the table in, deserialised from `regexes.yaml` with
//! whatever reader it has. Each rule's required literals go into one
//! signature set per domain, so a string runs only the rules whose literals
//! it holds, in rule order, until one matches. Results are filled as
//! ua-parser 0.2.2 fills them, and borrow from the string and the parser
//! except where a `$N` template builds new text.

mod literals;
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::sub::core::TierCounts;
use crate::sub::core::lease;
use crate::sub::kernel::kernel::pool::Pool;
use serde::Deserialize;
use thiserror::Error;

use crate::sub::ua::strmatch::{
    BuildError, Captures, MAX_ALL_OF, ReplaceSyntax, Replacement, Signature, SignatureError,
    SignatureScratch, SignatureSet, StrMatcher,
};
use literals::Required;

/// The id the next parser takes, so a scratch can tell which parser built it.
static NEXT_PARSER: AtomicU64 = AtomicU64::new(0);

/// A rule table laid out as `regexes.yaml` is. Keys the reader doesn't know are
/// ignored, and a missing list is empty.
#[derive(Debug, Clone, Default, Deserialize)]
#[non_exhaustive]
pub struct Rules {
    /// Browser rules, tried in order.
    #[serde(default)]
    pub user_agent_parsers: Vec<UserAgentRule>,
    /// Operating system rules, tried in order.
    #[serde(default)]
    pub os_parsers: Vec<OsRule>,
    /// Device rules, tried in order.
    #[serde(default)]
    pub device_parsers: Vec<DeviceRule>,
}

/// One browser rule.
#[derive(Debug, Clone, Default, Deserialize)]
#[non_exhaustive]
pub struct UserAgentRule {
    /// The pattern, in the regex crate's syntax.
    pub regex: String,
    /// The family. `$1` in it is replaced by group 1. Without it, group 1.
    pub family_replacement: Option<String>,
    /// The major version as written. Without it, group 2.
    pub v1_replacement: Option<String>,
    /// The minor version as written. Without it, group 3.
    pub v2_replacement: Option<String>,
    /// The patch as written. Without it, group 4.
    pub v3_replacement: Option<String>,
    /// The minor patch as written. Without it, group 5.
    pub v4_replacement: Option<String>,
}

impl UserAgentRule {
    /// A browser rule for `regex` with no replacements.
    #[must_use]
    pub fn new(regex: impl Into<String>) -> Self {
        Self {
            regex: regex.into(),
            ..Self::default()
        }
    }
}

/// One operating system rule. A replacement holding `$N` is a template,
/// expanded from the groups and trimmed.
#[derive(Debug, Clone, Default, Deserialize)]
#[non_exhaustive]
pub struct OsRule {
    /// The pattern, in the regex crate's syntax.
    pub regex: String,
    /// The family. Without it, group 1.
    pub os_replacement: Option<String>,
    /// The major version. Without it, group 2.
    pub os_v1_replacement: Option<String>,
    /// The minor version. Without it, group 3.
    pub os_v2_replacement: Option<String>,
    /// The patch. Without it, group 4.
    pub os_v3_replacement: Option<String>,
    /// The minor patch. Without it, group 5.
    pub os_v4_replacement: Option<String>,
}

impl OsRule {
    /// An operating system rule for `regex` with no replacements.
    #[must_use]
    pub fn new(regex: impl Into<String>) -> Self {
        Self {
            regex: regex.into(),
            ..Self::default()
        }
    }
}

/// One device rule. A replacement holding `$N` is a template, expanded from
/// the groups and trimmed.
#[derive(Debug, Clone, Default, Deserialize)]
#[non_exhaustive]
pub struct DeviceRule {
    /// The pattern, in the regex crate's syntax.
    pub regex: String,
    /// `i` folds Unicode simple case in the pattern.
    pub regex_flag: Option<RegexFlag>,
    /// The family. Without it, group 1.
    pub device_replacement: Option<String>,
    /// The brand. Without it, none.
    pub brand_replacement: Option<String>,
    /// The model. Without it, group 1.
    pub model_replacement: Option<String>,
}

impl DeviceRule {
    /// A device rule for `regex` with no replacements.
    #[must_use]
    pub fn new(regex: impl Into<String>) -> Self {
        Self {
            regex: regex.into(),
            ..Self::default()
        }
    }
}

/// A device rule's flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub enum RegexFlag {
    /// Written `i`: the rule folds Unicode simple case, so KELVIN SIGN is a `k`.
    #[serde(rename = "i")]
    IgnoreCase,
}

/// One of the three rule lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Domain {
    /// `user_agent_parsers`.
    UserAgent,
    /// `os_parsers`.
    Os,
    /// `device_parsers`.
    Device,
}

impl Domain {
    /// Every domain, in table order.
    pub const ALL: &'static [Self] = &[Self::UserAgent, Self::Os, Self::Device];

    /// The shortest literal worth searching for, ua-parser's own lengths.
    const fn atom_len(self) -> usize {
        match self {
            Self::Device => 2,
            Self::UserAgent | Self::Os => 3,
        }
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UserAgent => "user agent",
            Self::Os => "os",
            Self::Device => "device",
        })
    }
}

/// Why a rule table did not build.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum UaError {
    /// A rule's regex doesn't build.
    #[error("ua: {domain} rule {index}: {source}")]
    Pattern {
        /// The rule's list.
        domain: Domain,
        /// The rule's position in it.
        index: usize,
        /// The matcher's error.
        #[source]
        source: Box<BuildError>,
    },
    /// A browser rule's `family_replacement` names `$1` and its regex has no
    /// group, which ua-parser refuses too.
    #[error("ua: user agent rule {index}: family_replacement names $1 and the regex has no group")]
    MissingGroup {
        /// The rule's position in `user_agent_parsers`.
        index: usize,
    },
    /// A domain's literals don't build into a signature set.
    #[error("ua: {domain} rules: {source}")]
    Signatures {
        /// The list.
        domain: Domain,
        /// The set's error.
        #[source]
        source: SignatureError,
    },
}

/// The browser a rule named.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UserAgent<'a> {
    /// The browser family, empty when the rule gives none.
    pub family: Cow<'a, str>,
    /// The major version.
    pub major: Option<&'a str>,
    /// The minor version.
    pub minor: Option<&'a str>,
    /// The patch.
    pub patch: Option<&'a str>,
    /// The minor patch.
    pub patch_minor: Option<&'a str>,
}

/// The operating system a rule named.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Os<'a> {
    /// The family, empty when the rule gives none.
    pub family: Cow<'a, str>,
    /// The major version.
    pub major: Option<Cow<'a, str>>,
    /// The minor version.
    pub minor: Option<Cow<'a, str>>,
    /// The patch.
    pub patch: Option<Cow<'a, str>>,
    /// The minor patch.
    pub patch_minor: Option<Cow<'a, str>>,
}

/// The device a rule named.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Device<'a> {
    /// The family, empty when the rule gives none.
    pub family: Cow<'a, str>,
    /// The brand.
    pub brand: Option<Cow<'a, str>>,
    /// The model.
    pub model: Option<Cow<'a, str>>,
}

/// All three answers for one string. `None` where no rule matched, which
/// uap-core reports as the family `Other`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Client<'a> {
    /// The browser.
    pub user_agent: Option<UserAgent<'a>>,
    /// The operating system.
    pub os: Option<Os<'a>>,
    /// The device.
    pub device: Option<Device<'a>>,
}

/// How one output field is filled.
#[derive(Debug, Clone)]
enum Field {
    /// No value.
    None,
    /// Text from the rule, as written.
    Text(Box<str>),
    /// A group, none when it took no part or matched nothing.
    Group(usize),
    /// Every `$1` replaced by group 1, the browser family's reading.
    Family(Box<str>),
    /// `$N` expanded, trimmed, none when empty.
    Template(Replacement),
}

/// `$` then a digit, ua-parser's test for a template.
fn has_group_ref(s: &str) -> bool {
    s.as_bytes()
        .windows(2)
        .any(|w| w[0] == b'$' && w[1].is_ascii_digit())
}

/// A field that takes a `$N` template: OS fields and device fields.
fn templated(m: &StrMatcher, repl: Option<&str>, groups: usize, index: usize) -> Field {
    match repl.filter(|s| !s.trim().is_empty()) {
        Some(s) if has_group_ref(s) => Field::Template(m.replacement(s, ReplaceSyntax::Rust)),
        Some(s) => Field::Text(s.into()),
        None if groups >= index => Field::Group(index),
        None => Field::None,
    }
}

/// A browser version: the replacement as written, else the group.
fn version(repl: Option<&str>, groups: usize, index: usize) -> Field {
    match repl.filter(|s| !s.is_empty()) {
        Some(s) => Field::Text(s.into()),
        None if groups >= index => Field::Group(index),
        None => Field::None,
    }
}

/// One rule, built.
#[derive(Debug)]
struct Rule {
    matcher: StrMatcher,
    fields: [Field; 5],
}

/// One domain's rules and the signature set over their literals.
#[derive(Debug)]
struct Table {
    rules: Vec<Rule>,
    set: SignatureSet,
    /// The rule each signature came from, in signature order.
    owner: Vec<u32>,
    /// Rules with no required literal, tried on every string.
    always: Vec<u32>,
    /// Case-folded rules with a required literal. Their signatures fold ASCII
    /// alone, so a string with a byte past ASCII tries them all, where the
    /// regex's Unicode folding can match what the signature can't.
    folded: Vec<u32>,
}

/// A rule's pattern text, case flag and five replacements, from any domain.
struct Source<'r> {
    regex: &'r str,
    folded: bool,
    repl: [Option<&'r str>; 5],
}

fn index_u32(i: usize, domain: Domain) -> Result<u32, UaError> {
    u32::try_from(i).map_err(|_| UaError::Signatures {
        domain,
        source: SignatureError::TooMany {
            max: u32::MAX as usize,
        },
    })
}

/// A literal that more clauses than this list is dropped from a clause that
/// holds a rarer one. It rules out little, and each clause that lists it costs
/// a visit on every string that holds it.
const MAX_FAN_OUT: usize = 9;

/// The most a mixed-case table's literal DFA may take, built once a process.
/// A larger one stays a contiguous NFA, which reads a string in more steps.
const PREFILTER_DFA_BYTES: usize = 5 << 20;

/// `src`'s matcher, and the literals the pattern it runs needs.
fn prepare(
    src: &Source<'_>,
    domain: Domain,
    index: usize,
) -> Result<(StrMatcher, Required), UaError> {
    let mut pattern = literals::rewrite(src.regex);
    // An empty regex stays empty so the builder rejects it: a `(?i)` prefix
    // would turn it into a pattern that matches every string.
    if src.folded && !pattern.is_empty() {
        pattern.insert_str(0, "(?i)");
    }
    let refused = |source| UaError::Pattern {
        domain,
        index,
        source: Box::new(source),
    };
    let matcher = StrMatcher::builder()
        .short_texts()
        .build(&pattern)
        .map_err(refused)?;
    // The matcher reads bytes, and ua-parser refuses a pattern that isn't text's.
    let hir = regex_syntax::parse(&pattern).map_err(|e| {
        refused(BuildError::Syntax {
            pattern,
            source: Box::new(e),
            hint: "match whole characters, as a user agent is read as text",
        })
    })?;
    let required = literals::required(&hir, domain.atom_len(), src.folded);
    Ok((matcher, required))
}

/// How many clauses list each literal.
fn fan_out<'r>(required: impl Iterator<Item = &'r Required>) -> HashMap<&'r [u8], usize> {
    let mut fan: HashMap<&'r [u8], usize> = HashMap::new();
    for r in required {
        match r {
            Required::Nothing => {}
            Required::Clauses(clauses) => {
                for c in clauses {
                    let mut own: Vec<&[u8]> = c.iter().map(Vec::as_slice).collect();
                    own.sort_unstable();
                    own.dedup();
                    for l in own {
                        *fan.entry(l).or_default() += 1;
                    }
                }
            }
            Required::Flat { all_of, any_of } => {
                for l in all_of.iter().chain(any_of) {
                    *fan.entry(l).or_default() += 1;
                }
            }
        }
    }
    fan
}

impl Table {
    /// The table of `sources`. With `prune`, a clause keeps only its rarest
    /// literals and a rule's repeated clauses are dropped, which leaves
    /// candidates a regex then refuses and loses no match.
    fn build<'r>(
        domain: Domain,
        sources: impl Iterator<Item = Source<'r>>,
        prune: bool,
    ) -> Result<Self, UaError> {
        let sources: Vec<Source<'r>> = sources.collect();
        let prepared: Vec<(StrMatcher, Required)> = sources
            .iter()
            .enumerate()
            .map(|(index, src)| prepare(src, domain, index))
            .collect::<Result<_, _>>()?;
        let fan = fan_out(prepared.iter().map(|(_, required)| required));
        let mut fields = Vec::new();
        let mut sigs = Vec::new();
        let mut owner = Vec::new();
        let mut always = Vec::new();
        let mut folded = Vec::new();
        // Whether an exact signature, then a folded one, went into `sigs`.
        let mut cases = [false; 2];
        for (index, (src, (matcher, required))) in sources.iter().zip(&prepared).enumerate() {
            let rule = index_u32(index, domain)?;
            let groups = matcher.group_len() - 1;
            fields.push(
                Self::fields(domain, matcher, &src.repl, groups)
                    .ok_or(UaError::MissingGroup { index })?,
            );
            let mut done: Vec<Vec<Vec<u8>>> = Vec::new();
            let mut push = |all_of: &[Vec<u8>], any_of: &[Vec<u8>]| -> Result<(), UaError> {
                let mut all_of: Vec<&Vec<u8>> = all_of.iter().collect();
                if prune && any_of.is_empty() {
                    let rare = |l: &&Vec<u8>| fan[l.as_slice()] <= MAX_FAN_OUT;
                    if all_of.iter().any(rare) {
                        all_of.retain(rare);
                    }
                }
                all_of.sort_by_key(|l| std::cmp::Reverse(l.len()));
                all_of.truncate(MAX_ALL_OF);
                if prune && any_of.is_empty() {
                    let key: Vec<Vec<u8>> = all_of.iter().map(|l| (*l).clone()).collect();
                    if done.contains(&key) {
                        return Ok(());
                    }
                    done.push(key);
                }
                let sig = Signature::builder()
                    .all_of(all_of)
                    .any_of(any_of)
                    .ascii_case_insensitive(src.folded)
                    .build()
                    .map_err(|source| UaError::Signatures { domain, source })?;
                sigs.push(sig);
                owner.push(rule);
                cases[usize::from(src.folded)] = true;
                Ok(())
            };
            if src.folded && !matches!(required, Required::Nothing) {
                folded.push(rule);
            }
            match required {
                Required::Nothing => always.push(rule),
                Required::Clauses(clauses) => {
                    for c in clauses {
                        push(c, &[])?;
                    }
                }
                Required::Flat { all_of, any_of } => push(all_of, any_of)?,
            }
        }
        // Every candidate's regex decides, so a folded scan's extra candidates
        // change no answer, and a mix of cases then takes one pass.
        let set = if cases == [true, true] {
            SignatureSet::prefilter(&sigs, PREFILTER_DFA_BYTES)
        } else {
            SignatureSet::new(&sigs)
        }
        .map_err(|source| UaError::Signatures { domain, source })?;
        let rules = prepared.into_iter().zip(fields);
        Ok(Self {
            rules: rules
                .map(|((matcher, _), fields)| Rule { matcher, fields })
                .collect(),
            set,
            owner,
            always,
            folded,
        })
    }

    /// The five fields as ua-parser 0.2.2's resolvers read them. `None` for a
    /// browser family that names `$1` with no group to take it from.
    fn fields(
        domain: Domain,
        m: &StrMatcher,
        repl: &[Option<&str>; 5],
        groups: usize,
    ) -> Option<[Field; 5]> {
        Some(match domain {
            Domain::UserAgent => {
                let family = match repl[0] {
                    Some(s) if s.contains("$1") => {
                        if groups < 1 {
                            return None;
                        }
                        Field::Family(s.into())
                    }
                    Some(s) if !s.is_empty() => Field::Text(s.into()),
                    _ if groups >= 1 => Field::Group(1),
                    _ => Field::None,
                };
                [
                    family,
                    version(repl[1], groups, 2),
                    version(repl[2], groups, 3),
                    version(repl[3], groups, 4),
                    version(repl[4], groups, 5),
                ]
            }
            Domain::Os => [
                templated(m, repl[0], groups, 1),
                templated(m, repl[1], groups, 2),
                templated(m, repl[2], groups, 3),
                templated(m, repl[3], groups, 4),
                templated(m, repl[4], groups, 5),
            ],
            Domain::Device => [
                templated(m, repl[0], groups, 1),
                templated(m, repl[1], 0, 1),
                templated(m, repl[2], groups, 1),
                Field::None,
                Field::None,
            ],
        })
    }

    fn scratch(&self) -> TableScratch {
        TableScratch {
            sigs: self.set.scratch(),
            candidates: Vec::with_capacity(self.rules.len().min(64)),
            caps: vec![None; self.rules.len()],
        }
    }

    /// The candidate rules for `hay`, in rule order, into `s.candidates`.
    fn candidates(&self, hay: &[u8], s: &mut TableScratch) {
        let out = &mut s.candidates;
        out.clear();
        // The set reports in signature order and a rule's signatures sit
        // together, so a repeat is always the one just pushed.
        self.set.for_each_match(hay, &mut s.sigs, |m| {
            let rule = self.owner[m.index];
            if out.last() != Some(&rule) {
                out.push(rule);
            }
        });
        if !self.folded.is_empty() && !hay.is_ascii() {
            out.extend_from_slice(&self.folded);
            out.extend_from_slice(&self.always);
            out.sort_unstable();
            out.dedup();
        } else if !self.always.is_empty() {
            // Both lists are in rule order and share no rule: merge them from
            // the back.
            let (mut i, mut j) = (out.len(), self.always.len());
            out.resize(i + j, 0);
            let mut k = out.len();
            while j > 0 {
                k -= 1;
                out[k] = if i > 0 && out[i - 1] > self.always[j - 1] {
                    i -= 1;
                    out[i]
                } else {
                    j -= 1;
                    self.always[j]
                };
            }
        }
    }

    /// The first rule that matches `ua`, its groups left in `s.caps`.
    fn first(&self, ua: &str, s: &mut TableScratch) -> Option<usize> {
        self.candidates(ua.as_bytes(), s);
        s.candidates.iter().map(|&r| r as usize).find(|&r| {
            let matcher = &self.rules[r].matcher;
            let caps = s.caps[r].get_or_insert_with(|| matcher.create_captures());
            matcher.captures_into_str(ua, caps)
        })
    }
}

/// Group `index` of the match, none when it took no part, matched nothing
/// or falls off a character boundary.
fn group<'a>(ua: &'a str, caps: &Captures, index: usize) -> Option<&'a str> {
    caps.get(index)
        .and_then(|m| ua.get(m.start..m.end))
        .filter(|s| !s.is_empty())
}

/// Fill `field` from the match.
fn resolve<'a>(
    field: &'a Field,
    ua: &'a str,
    caps: &Captures,
    buf: &mut Vec<u8>,
) -> Option<Cow<'a, str>> {
    match field {
        Field::None => None,
        Field::Text(s) => Some(Cow::Borrowed(s)),
        Field::Group(i) => group(ua, caps, *i).map(Cow::Borrowed),
        Field::Family(t) => Some(Cow::Owned(
            t.replace("$1", group(ua, caps, 1).unwrap_or("")),
        )),
        Field::Template(rep) => {
            buf.clear();
            caps.expand(ua.as_bytes(), rep, buf);
            let text = String::from_utf8_lossy(buf);
            let trimmed = text.trim();
            (!trimmed.is_empty()).then(|| Cow::Owned(trimmed.to_owned()))
        }
    }
}

/// A browser version, never owned: only text and groups fill one.
fn borrowed<'a>(field: &'a Field, ua: &'a str, caps: &Captures) -> Option<&'a str> {
    match field {
        Field::Text(s) => Some(s),
        Field::Group(i) => group(ua, caps, *i),
        Field::None | Field::Family(_) | Field::Template(_) => None,
    }
}

/// Per-domain buffers.
#[derive(Debug, Clone)]
struct TableScratch {
    sigs: SignatureScratch,
    candidates: Vec<u32>,
    /// Each rule's groups, made the first time the rule is a candidate.
    caps: Vec<Option<Captures>>,
}

/// Per-thread buffers, reused across strings.
///
/// A lookup allocates for a template's text, the first time a rule is tried
/// and for more candidates than any string before. One from another parser is
/// rebuilt on first use.
#[derive(Debug, Clone)]
pub struct UaScratch {
    /// The parser these buffers were made for.
    parser: u64,
    tables: Vec<TableScratch>,
    buf: Vec<u8>,
}

/// A rule table built once and shared across threads. Each thread brings
/// its own [`UaScratch`].
///
/// ```
/// use grippo::ua::{Rules, UaParser, UserAgentRule};
///
/// let mut rules = Rules::default();
/// rules.user_agent_parsers.push(UserAgentRule::new(r"(Firefox)/(\d+)\.(\d+)"));
/// let parser = UaParser::new(&rules)?;
/// let mut scratch = parser.scratch();
/// let ua = parser.user_agent_with("Mozilla/5.0 Firefox/133.0", &mut scratch).unwrap();
/// assert_eq!((&*ua.family, ua.major, ua.minor), ("Firefox", Some("133"), Some("0")));
/// assert!(parser.os_with("Mozilla/5.0 Firefox/133.0", &mut scratch).is_none());
/// # Ok::<(), grippo::ua::UaError>(())
/// ```
#[derive(Debug)]
pub struct UaParser {
    /// Tells this parser's [`UaScratch`] from another's, as no two parsers
    /// share an id.
    id: u64,
    tables: [Table; 3],
    /// Buffers for the plain forms, one value for each thread that has called
    /// one and spares up to the host's cores.
    pool: Pool<UaScratch>,
}

impl UaParser {
    /// Build every rule in `rules`, each read as ua-parser 0.2.2 reads it:
    /// `\d` and `\w` as ASCII, and a `{0,N}` or `{1,N}` with N of 100 or
    /// more as `*` or `+`.
    ///
    /// # Errors
    ///
    /// [`UaError::Pattern`] for a regex that doesn't build,
    /// [`UaError::MissingGroup`] for a browser family template with no group
    /// to fill it, and [`UaError::Signatures`] when a domain's literals don't
    /// build into a set.
    pub fn new(rules: &Rules) -> Result<Self, UaError> {
        Self::build(rules, true)
    }

    /// [`UaParser::new`] with every clause's literals kept, for a test that
    /// holds the pruned tables to what they were.
    #[cfg(test)]
    fn unpruned(rules: &Rules) -> Result<Self, UaError> {
        Self::build(rules, false)
    }

    fn build(rules: &Rules, prune: bool) -> Result<Self, UaError> {
        let user_agent = Table::build(
            Domain::UserAgent,
            rules.user_agent_parsers.iter().map(|r| Source {
                regex: &r.regex,
                folded: false,
                repl: [
                    r.family_replacement.as_deref(),
                    r.v1_replacement.as_deref(),
                    r.v2_replacement.as_deref(),
                    r.v3_replacement.as_deref(),
                    r.v4_replacement.as_deref(),
                ],
            }),
            prune,
        )?;
        let os = Table::build(
            Domain::Os,
            rules.os_parsers.iter().map(|r| Source {
                regex: &r.regex,
                folded: false,
                repl: [
                    r.os_replacement.as_deref(),
                    r.os_v1_replacement.as_deref(),
                    r.os_v2_replacement.as_deref(),
                    r.os_v3_replacement.as_deref(),
                    r.os_v4_replacement.as_deref(),
                ],
            }),
            prune,
        )?;
        let device = Table::build(
            Domain::Device,
            rules.device_parsers.iter().map(|r| Source {
                regex: &r.regex,
                folded: r.regex_flag == Some(RegexFlag::IgnoreCase),
                repl: [
                    r.device_replacement.as_deref(),
                    r.brand_replacement.as_deref(),
                    r.model_replacement.as_deref(),
                    None,
                    None,
                ],
            }),
            prune,
        )?;
        let id = NEXT_PARSER.fetch_add(1, Ordering::Relaxed);
        let tables = [user_agent, os, device];
        Ok(Self {
            id,
            tables,
            pool: Pool::new(),
        })
    }

    /// Buffers for one thread.
    #[must_use]
    pub fn scratch(&self) -> UaScratch {
        UaScratch {
            parser: self.id,
            tables: self.tables.iter().map(Table::scratch).collect(),
            buf: Vec::new(),
        }
    }

    /// `f` on a scratch from the parser's pool, built when the pool has none.
    /// A template buffer grown past [`lease::KEEP_BYTES`] is dropped before
    /// the scratch goes back.
    fn pooled<R>(&self, f: impl FnOnce(&mut UaScratch) -> R) -> R {
        let mut scratch = self.pool.get(|| self.scratch());
        let out = f(&mut scratch);
        lease::trim(&mut scratch.buf);
        out
    }

    /// The browser `ua` names, `None` when no rule matches, on a buffer from
    /// the parser's pool. A hot loop calls [`UaParser::user_agent_with`].
    #[must_use]
    pub fn user_agent<'a>(&'a self, ua: &'a str) -> Option<UserAgent<'a>> {
        self.pooled(|scratch| self.user_agent_with(ua, scratch))
    }

    /// The operating system `ua` names, on a buffer from the parser's pool.
    #[must_use]
    pub fn os<'a>(&'a self, ua: &'a str) -> Option<Os<'a>> {
        self.pooled(|scratch| self.os_with(ua, scratch))
    }

    /// The device `ua` names, on a buffer from the parser's pool.
    #[must_use]
    pub fn device<'a>(&'a self, ua: &'a str) -> Option<Device<'a>> {
        self.pooled(|scratch| self.device_with(ua, scratch))
    }

    /// The browser, operating system and device `ua` names, on one buffer
    /// from the parser's pool.
    #[must_use]
    pub fn parse<'a>(&'a self, ua: &'a str) -> Client<'a> {
        self.pooled(|scratch| self.parse_with(ua, scratch))
    }

    /// How many of `domain`'s rules run on each tier: `counts[Tier::Regex]`.
    #[must_use]
    pub fn tier_counts(&self, domain: Domain) -> TierCounts {
        let mut counts = TierCounts::default();
        for r in &self.table(domain).rules {
            counts.add(r.matcher.tier());
        }
        counts
    }

    const fn table(&self, domain: Domain) -> &Table {
        match domain {
            Domain::UserAgent => &self.tables[0],
            Domain::Os => &self.tables[1],
            Domain::Device => &self.tables[2],
        }
    }

    /// The first matching rule of `domain` and its fields, its groups in
    /// the scratch.
    fn lookup<'s>(
        &self,
        domain: Domain,
        ua: &str,
        scratch: &'s mut UaScratch,
    ) -> Option<(&[Field; 5], &'s Captures, &'s mut Vec<u8>)> {
        if scratch.parser != self.id {
            *scratch = self.scratch();
        }
        let table = self.table(domain);
        let s = &mut scratch.tables[domain as usize];
        let rule = table.first(ua, s)?;
        let caps = s.caps[rule].as_ref()?;
        Some((&table.rules[rule].fields, caps, &mut scratch.buf))
    }

    /// The browser `ua` names, `None` when no rule matches.
    #[must_use]
    pub fn user_agent_with<'a>(
        &'a self,
        ua: &'a str,
        scratch: &mut UaScratch,
    ) -> Option<UserAgent<'a>> {
        let (f, caps, buf) = self.lookup(Domain::UserAgent, ua, scratch)?;
        Some(UserAgent {
            family: resolve(&f[0], ua, caps, buf).unwrap_or(Cow::Borrowed("")),
            major: borrowed(&f[1], ua, caps),
            minor: borrowed(&f[2], ua, caps),
            patch: borrowed(&f[3], ua, caps),
            patch_minor: borrowed(&f[4], ua, caps),
        })
    }

    /// The operating system `ua` names, `None` when no rule matches.
    #[must_use]
    pub fn os_with<'a>(&'a self, ua: &'a str, scratch: &mut UaScratch) -> Option<Os<'a>> {
        let (f, caps, buf) = self.lookup(Domain::Os, ua, scratch)?;
        Some(Os {
            family: resolve(&f[0], ua, caps, buf).unwrap_or(Cow::Borrowed("")),
            major: resolve(&f[1], ua, caps, buf),
            minor: resolve(&f[2], ua, caps, buf),
            patch: resolve(&f[3], ua, caps, buf),
            patch_minor: resolve(&f[4], ua, caps, buf),
        })
    }

    /// The device `ua` names, `None` when no rule matches.
    #[must_use]
    pub fn device_with<'a>(&'a self, ua: &'a str, scratch: &mut UaScratch) -> Option<Device<'a>> {
        let (f, caps, buf) = self.lookup(Domain::Device, ua, scratch)?;
        Some(Device {
            family: resolve(&f[0], ua, caps, buf).unwrap_or(Cow::Borrowed("")),
            brand: resolve(&f[1], ua, caps, buf),
            model: resolve(&f[2], ua, caps, buf),
        })
    }

    /// The browser, operating system and device `ua` names.
    #[must_use]
    pub fn parse_with<'a>(&'a self, ua: &'a str, scratch: &mut UaScratch) -> Client<'a> {
        Client {
            user_agent: self.user_agent_with(ua, scratch),
            os: self.os_with(ua, scratch),
            device: self.device_with(ua, scratch),
        }
    }
}
