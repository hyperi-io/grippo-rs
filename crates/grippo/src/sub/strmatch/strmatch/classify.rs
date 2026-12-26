// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/classify.rs
// Purpose:   Classify a regex pattern into a strmatch tier
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! HIR-walking classifier that decides which [`super::plan::Plan`] best
//! handles a given regex pattern.
//!
//! Five outcomes, the first three by what the pattern reduces to:
//!
//! - **Shape**: the pattern reduces to a single byte / byte-set /
//!   anchored or unanchored literal. Dispatched via direct `memchr` /
//!   `starts_with` / `ends_with` / `memmem` calls at match time.
//! - **`LiteralOnly`**: an alternation (or extracted prefix set) of
//!   *exact* literals with no look-around assertions, each folded or not as
//!   one set. Dispatched via the [`super::scan::LiteralScan`] picked for
//!   the set. The regex engine is never invoked at match time.
//! - **Meta**: anything else. Dispatched via
//!   `regex_automata::meta::Regex`, which has its own internal
//!   prefilter pipeline (memchr -> Teddy -> AC -> NFA/DFA).
//! - **Backtrack**: lookaround or a backreference, which the regex engine
//!   can't run, on `fancy-regex` when the builder allows it.
//! - **`LineEnd`**: any of the above under a dialect whose `$` or `.` reads
//!   line terminators the regex engine doesn't, wrapped to read them.
//!
//! The classifier never returns "this regex is invalid" -- that's the
//! parser's job. It returns a [`Plan`] and a [`Descriptor`] explaining
//! which tier was chosen and (if Meta) why.

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::{Arc, LazyLock, OnceLock};

use regex_automata::meta;
use regex_automata::nfa::thompson;
use regex_automata::util::captures::GroupInfo;
use regex_automata::util::primitives::PatternID;
use regex_syntax::hir::literal::{ExtractKind, Extractor};
use regex_syntax::hir::{Class, Hir, HirKind, Literal, Look};

use super::cached::{CachedRegex, LateRegex};
use super::chain::{Chain, Links};
use super::charset::Set;
use super::dense;
use super::dialect::{self, EndRefusal, JavaEnds, KINDS, Reading, Terminators};
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
use super::plan::Backtrack;
use super::plan::{
    Anchor, EndLiterals, EndRule, JavaEnd, LineEnd, Plan, SetStart, ShapeOp, SmallByteSet,
};
use super::scan::{LiteralScan, undominated};
use super::{BuildError, Tier};
use crate::sub::kernel::kernel::ByteClass;

/// Soft-cap on the size of a character class we'll attempt to reduce to
/// a small byte set. An ASCII `\w` is 63 bytes, and a Unicode `\w` or
/// `\p{L}` is over 100,000 codepoints. Past this limit we fall through to
/// Meta rather than produce a giant byte set that scans no faster than a
/// regex.
const CLASS_BYTE_CAP: usize = 16;

/// Most bytes checked against a class each, with a 272-byte table for each class.
pub(super) const START_CLASS_CAP: usize = 16;

/// The backtracks one backtracking-tier search may take before it fails.
const SEARCH_BACKTRACKS: usize = 1_000_000;

/// Soft-cap on the number of literals we'll lift into an Aho-Corasick
/// automaton. Beyond this the AC build cost dominates and the meta
/// engine's compiled NFA is usually competitive.
pub(super) const LITERAL_SET_CAP: usize = 2048;

/// What the classifier picked, plus the human-readable trail.
pub struct Classified {
    pub plan: Plan,
    pub descriptor: Descriptor,
    pub groups: Groups,
    /// Iterate with Java's rule for empty matches. Set only when the option
    /// is on and the pattern can match empty, as no other pattern meets the
    /// rule.
    pub java_empty: bool,
    /// Every match is at least one byte long, so no search can match at or
    /// past the end of the haystack. On the backtracking tier it is read from
    /// fancy-regex's parse, where lookaround counts no length.
    pub non_empty: bool,
    /// Every match of valid UTF-8 starts and ends on a character boundary:
    /// none is empty and the pattern matches only valid UTF-8.
    pub boundary_safe: bool,
    /// The parsed pattern, for an engine over several of them. `None` where
    /// the plan reads the pattern another way, and for a plain word list.
    pub hir: Option<Box<Hir>>,
    /// The terminators a `$` stands before, for a pattern with one and no `\z`. A search that ends
    /// short of the haystack reads that `$` as the end of the haystack cut there.
    pub line_end: Option<Terminators>,
}

impl Classified {
    /// A pattern about which nothing more is claimed.
    const fn new(plan: Plan, descriptor: Descriptor, groups: Groups) -> Self {
        Self {
            plan,
            descriptor,
            groups,
            java_empty: false,
            non_empty: false,
            boundary_safe: false,
            hir: None,
            line_end: None,
        }
    }
}

/// Where a matcher's capture groups come from.
pub struct Groups {
    pub info: GroupInfo,
    /// Reads the groups of a hit a literal plan found, anchored at its start.
    /// `None` when the plan reads groups itself or group 0 is the only one.
    pub anchored: Option<Box<LateRegex>>,
}

impl Groups {
    /// Groups the plan reads itself, or group 0 alone.
    const fn of(info: GroupInfo) -> Self {
        Self {
            info,
            anchored: None,
        }
    }
}

/// The builder options the classifier reads.
#[derive(Debug, Clone, Copy, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent switches, one per builder option"
)]
pub struct Options {
    pub case_insensitive: bool,
    /// Case folding has to stay ASCII on every tier, so the backtracking
    /// tier, which folds Unicode, refuses a folded pattern.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    pub ascii_fold_only: bool,
    pub ascii_classes: bool,
    pub java_line_end: bool,
    pub java_dot: bool,
    pub java_empty_matches: bool,
    /// The line terminators a `$` stands before.
    pub terminators: Terminators,
    /// An empty match falls between characters alone, never inside one.
    pub char_boundaries: bool,
    /// The matcher reads short texts, too few to repay a dense DFA, so it builds none.
    pub short_texts: bool,
    pub crlf: bool,
    /// Every match has to end the haystack, for [`super::Hold::Whole`].
    pub whole: bool,
    /// The pattern is refused, with [`dialect::EMPTY_RETRY`], where its
    /// parse fails or [`dialect::empty_retry`] holds on an empty-matching
    /// tree: the dialect left that check to this parse.
    pub empty_retry: bool,
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    pub backtracking: bool,
    /// The pattern runs on the backtracking tier alone, as the linear parser
    /// would read it with another meaning.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    pub require_backtracking: bool,
}

/// How each regex engine behind a plan is built.
#[derive(Debug, Clone)]
pub enum Engines {
    /// On the cheapest engines, with a faster build bought once it pays. With
    /// `chars` an empty match falls between characters alone.
    Ladder { chars: bool, short_texts: bool },
    /// Once, by this config, for an API that has to act as the regex crate.
    Fixed(meta::Config),
}

impl Engines {
    /// The most bytes an NFA may take.
    fn nfa_limit(&self) -> Option<usize> {
        match self {
            Self::Fixed(config) => config.get_nfa_size_limit(),
            Self::Ladder { .. } => meta::Config::new().get_nfa_size_limit(),
        }
    }
}

/// Why the planner chose what it chose.
#[derive(Debug, Clone)]
pub struct Descriptor {
    pub tier: Tier,
    /// Short machine-readable reason: `"literal-only:{n}"` for `LiteralOnly`,
    /// `"byte:{name}"` or `"literal:{name}"` for a shape, by its tier. For Meta
    /// this names the disqualifying feature.
    pub reason: &'static str,
    /// Human-readable hint pointing at a fix (Rustc-style).
    /// Empty `""` when no hint applies (Shape / `LiteralOnly` success
    /// paths don't need one).
    pub hint: &'static str,
}

impl Descriptor {
    const fn plain(tier: Tier, reason: &'static str) -> Self {
        Self {
            tier,
            reason,
            hint: "",
        }
    }
}

/// Classify `text`, the regex crate's form of `pattern`, which errors name, with its
/// [`dialect::Read::sets`].
/// Returns `Err(BuildError::Syntax)` only if the pattern fails to parse as
/// regex.
///
/// `case_insensitive` is honoured at *match time* via
/// `aho_corasick::AhoCorasickBuilder::ascii_case_insensitive`, not via
/// HIR rewriting. Wrapping the pattern in `(?i:...)` before parsing would
/// expand literals into per-byte case classes, which the shape tier can't
/// dispatch.
///
/// When `case_insensitive` is set:
/// - The Shape tier is unavailable (`memchr` does not fold case).
/// - Single-literal patterns become a one-literal folded set.
/// - Alternation, anchored alternation, and extractor-fallback all
///   build folded sets.
/// - The regex engines run on a copy of the pattern with every ASCII letter
///   folded, so every tier folds ASCII and nothing else.
///
/// A literal whose every ASCII letter is a class of that letter's two cases,
/// as an inline `(?i)` writes it, is a folded set without the flag.
pub fn classify(
    pattern: &str,
    text: &str,
    sets: &[Set],
    opts: Options,
) -> Result<Classified, BuildError> {
    if text.is_empty() {
        return Err(BuildError::Empty);
    }
    let text: Cow<'_, str> = if opts.ascii_classes {
        dialect::ascii_classes(text).map_err(|hint| BuildError::Dialect {
            pattern: pattern.to_string(),
            hint,
        })?
    } else {
        Cow::Borrowed(text)
    };
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    if opts.require_backtracking {
        return backtrack(pattern, &text, opts)?
            .ok_or_else(|| dialect_error(pattern, BACKTRACK_REFUSED));
    }

    if let Some(classified) = word_list(pattern, &text, opts)? {
        return Ok(classified);
    }

    // A class folds before it negates or takes another away, so what is left of one is read folded.
    let folds_first = |class: &str| {
        class.trim_start().starts_with(['^', '#'])
            || ["&&", "--", "~~"].iter().any(|op| class.contains(op))
    };
    let base = Reading {
        fold: opts.case_insensitive && text.split('[').skip(1).any(folds_first),
        java_dot: opts.java_dot,
        crlf: opts.crlf,
        sets,
    };
    let reading = Reading {
        fold: opts.case_insensitive,
        ..base
    };
    let (hir, folded, ends) = match trees(pattern, &text, (base, reading), opts) {
        Ok(trees) => trees,
        Err(exit) => return exit,
    };
    let engine: &Hir = folded.as_ref().unwrap_or(&hir);
    let engines = &Engines::Ladder {
        chars: opts.char_boundaries,
        short_texts: opts.short_texts,
    };
    if opts.whole {
        return held_to_end(pattern, engine, engines);
    }
    let (mut plan, descriptor, end_set) =
        choose(pattern, &hir, engine, opts.case_insensitive, engines)?;
    if let Plan::Meta(regex) = &mut plan {
        regex.ask_by(ask_plan(pattern, engine, engines)?);
    }
    // Java's `$` finds an end-anchored set's hits by its literals.
    let literal_hits = end_set.is_some() && ends.is_some();
    let groups = groups(pattern, &plan, literal_hits, &hir, engine, engines)?;
    let non_empty = hir.properties().minimum_len().is_some_and(|len| len > 0);
    // Each `$` reads as `EndLF` there, so an `End` left is a `\z`. The rewrite costs 2% of a build.
    let ends_too = |e: &JavaEnds| e.rewrite_eol().properties().look_set().contains(Look::End);
    let before = ends.as_ref().map(|e| e.terminators);
    let before = before.filter(|_| !(text.contains(r"\z") && ends.as_ref().is_some_and(ends_too)));
    let mut joins = true;
    let plan = match ends {
        Some(ends) => {
            let rules = end_rules(&ends, non_empty);
            // Each `$` holds at the end alone, so the plan reading it as the end
            // answers every haystack.
            if rules.iter().all(|rule| *rule == EndRule::Whole) {
                plan
            } else {
                joins = false;
                let end = end_set.or_else(|| plan.end_literals());
                line_end(pattern, plan, end, &groups, &ends, rules, engines)?
            }
        }
        None => plan,
    };
    Ok(Classified {
        plan,
        descriptor,
        groups,
        java_empty: opts.java_empty_matches
            && hir.properties().minimum_len().is_none_or(|n| n == 0),
        non_empty,
        boundary_safe: non_empty && hir.properties().is_utf8(),
        hir: joins.then(|| Box::new(folded.unwrap_or(hir))),
        line_end: before,
    })
}

/// The plain tree of `text`, the folded one the engines read where the option is on, and the `$`s
/// read as Java's. `Err` holds what [`classify`] returns.
fn trees(
    pattern: &str,
    text: &str,
    (base, reading): (Reading, Reading),
    opts: Options,
) -> Result<(Hir, Option<Hir>, Option<JavaEnds>), Result<Classified, BuildError>> {
    let refuse = |e: Box<regex_syntax::Error>| refused(pattern, text, *e, opts);
    // The first read of the plain tree, which the empty-retry check reads.
    let first = |read: Result<Hir, Box<regex_syntax::Error>>| match read {
        Ok(hir) if !opts.empty_retry || !dialect::retries_empty(&hir) => Ok(hir),
        Err(e) if !opts.empty_retry => Err(refuse(e)),
        _ => Err(Err(dialect_error(pattern, dialect::EMPTY_RETRY))),
    };
    let fold = opts.case_insensitive;
    if !opts.java_line_end {
        let hir = first(dialect::parse(text, base))?;
        let folded = fold.then(|| dialect::parse(text, reading)).transpose();
        return Ok((hir, folded.map_err(refuse)?, None));
    }
    // With `$` read as Java's the pattern parses once, marked, and its tree
    // unmarked is the plain one. Folding reads a second tree for the engines.
    let plain = fold
        .then(|| first(dialect::parse(text, base)))
        .transpose()?;
    let marked = dialect::parse_marked(text, reading);
    let marked = if fold {
        marked.map_err(refuse)
    } else {
        first(marked)
    }?;
    match (dialect::java_line_ends(marked, opts.terminators), plain) {
        (Ok((read, ends)), Some(hir)) => Ok((hir, Some(read), ends)),
        (Ok((read, ends)), None) => Ok((read, None, ends)),
        (Err(EndRefusal::Multiline), _) => {
            Err(Err(dialect_error(pattern, dialect::MULTILINE_END_REFUSED)))
        }
        (Err(EndRefusal::NotLast), _) => Err(not_last(pattern, text, opts)),
    }
}

/// `engine` with the end of the haystack after it, on the regex engine.
fn held_to_end(pattern: &str, engine: &Hir, engines: &Engines) -> Result<Classified, BuildError> {
    let held = Hir::concat(vec![engine.clone(), Hir::look(Look::End)]);
    let (plan, descriptor) = meta_plan(pattern, &held, engines, "held-to-end", "")?;
    let groups = groups(pattern, &plan, false, &held, &held, engines)?;
    Ok(Classified::new(plan, descriptor, groups))
}

/// The most strings a finite pattern may stand for before [`classify_hir`]
/// leaves it to the regex engine: past Teddy's 64 patterns, listing them costs
/// more than the engine's own build.
const FIXED_STRINGS_CAP: usize = 64;

/// Classify `hir`, which the caller parsed from `pattern`, with every regex
/// engine built by `config`. A pattern that can match empty is left to the
/// regex engine.
pub fn classify_hir(
    pattern: &str,
    hir: &Hir,
    config: &meta::Config,
) -> Result<Classified, BuildError> {
    let engines = &Engines::Fixed(config.clone());
    let non_empty = hir.properties().minimum_len().is_some_and(|len| len > 0);
    let (plan, descriptor) = if non_empty {
        let (plan, descriptor, _) = choose(pattern, hir, hir, false, engines)?;
        (plan, descriptor)
    } else {
        meta_plan(pattern, hir, engines, "matches-empty", "")?
    };
    // The groups of a hit are read inside its span, where no search is left to speed up.
    let anchored = config.clone().auto_prefilter(false).hybrid(false);
    let groups = groups(pattern, &plan, false, hir, hir, &Engines::Fixed(anchored))?;
    Ok(Classified {
        non_empty,
        boundary_safe: non_empty && hir.properties().is_utf8(),
        ..Classified::new(plan, descriptor, groups)
    })
}

/// How many strings `hir` matches, where [`hard_reject`] has passed it.
fn strings(hir: &Hir) -> usize {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) | HirKind::Literal(_) => 1,
        HirKind::Class(cls) => class_byte_count(cls).unwrap_or(usize::MAX),
        HirKind::Capture(c) => strings(&c.sub),
        HirKind::Repetition(r) => strings(&r.sub).saturating_pow(r.min),
        HirKind::Concat(parts) => parts.iter().map(strings).fold(1, usize::saturating_mul),
        HirKind::Alternation(branches) => {
            branches.iter().map(strings).fold(0, usize::saturating_add)
        }
    }
}

/// Bytes of a word the regex parser reads as the byte itself, outside a class.
const WORD_BYTES: &[u8] = b"_-:/=,;@%'\"<>!&~ ";

/// A plain word list, `|` between words of ASCII letters, digits and
/// [`WORD_BYTES`], classified as the parse route classifies it, with no
/// parse. `None` for anything else, and for any option that rewrites or
/// anchors the text. Words all one byte long parse to a class, so they take
/// the parse route.
fn word_list(pattern: &str, text: &str, opts: Options) -> Result<Option<Classified>, BuildError> {
    #[cfg(test)]
    if WORDS_OFF.with(std::cell::Cell::get) {
        return Ok(None);
    }
    if opts.case_insensitive || opts.ascii_classes || opts.java_line_end || opts.whole {
        return Ok(None);
    }
    let known = |b: &u8| b.is_ascii_alphanumeric() || *b == b'|' || WORD_BYTES.contains(b);
    let splits = memchr::memchr_iter(b'|', text.as_bytes()).count();
    if !(1..LITERAL_SET_CAP).contains(&splits) || !text.as_bytes().iter().all(known) {
        return Ok(None);
    }
    let words: Vec<Vec<u8>> = text.split('|').map(|w| w.as_bytes().to_vec()).collect();
    if words.iter().any(Vec::is_empty) || words.iter().all(|w| w.len() == 1) {
        return Ok(None);
    }
    let Some(scan) = LiteralScan::new(&undominated(&words, false), false) else {
        return Ok(None);
    };
    let plan = Plan::LiteralOnly {
        scan: Box::new(scan),
        start: SetStart::Anywhere,
        literals: literals_to_boxed(words),
        case_insensitive: false,
    };
    let descriptor = Descriptor::plain(Tier::LiteralSet, "literal-only:alternation");
    let groups = Groups::of(group_info(pattern, [None])?);
    Ok(Some(Classified {
        non_empty: true,
        boundary_safe: true,
        ..Classified::new(plan, descriptor, groups)
    }))
}

/// Wrap `plan` to read each `$` as Java's on a haystack that ends in a line
/// terminator. An end-anchored literal plan stays literal, tried at both
/// places `$` holds. Anything else gets the rewritten regex. A pattern with
/// no empty match that can't take the terminator is cut before it instead,
/// where a search has the rewritten regex's answer. `rules` says which of
/// them each kind of final terminator gets.
fn line_end(
    pattern: &str,
    plan: Plan,
    end: Option<EndLiterals>,
    groups: &Groups,
    ends: &JavaEnds,
    rules: [EndRule; KINDS],
    engines: &Engines,
) -> Result<Plan, BuildError> {
    let java = match end {
        Some((literals, case_insensitive, exact)) if ends.count == 1 => JavaEnd::Literals {
            literals,
            case_insensitive,
            exact,
        },
        _ => {
            let group_len = groups.info.group_len(PatternID::ZERO);
            let marker = u32::try_from(group_len)
                .map_err(|_| dialect_error(pattern, "use fewer capture groups"))?;
            let rewritten = ends.rewrite(1, false);
            let find = Box::new(late_meta(pattern, &rewritten, engines)?.1);
            let (kept, layout) = if group_len == 1 {
                (None, group_info(pattern, [None, None])?)
            } else {
                let (layout, regex) = late_meta(pattern, &ends.rewrite(marker, true), engines)?;
                (Some(Box::new(regex)), layout)
            };
            // Every match ending at the end and none tied to the start lets meta
            // search back from the end, whatever the haystack's length.
            let props = rewritten.properties();
            let from_end = props.look_set_suffix().contains(Look::End)
                && !props.look_set_prefix().contains(Look::Start);
            let eol = if ends.terminators == Terminators::Lf
                && rules[0] == EndRule::Marked
                && !from_end
            {
                Some(Box::new(
                    late_meta(pattern, &ends.rewrite_eol(), engines)?.1,
                ))
            } else {
                None
            };
            JavaEnd::Regex {
                find,
                groups: kept,
                layout,
                eol,
            }
        }
    };
    let uniform = rules.iter().all(|rule| *rule == rules[0]);
    Ok(Plan::LineEnd(Box::new(LineEnd {
        inner: plan,
        java,
        terminators: ends.terminators,
        rule: if uniform { rules[0] } else { EndRule::PerKind },
        per_kind: (!uniform).then(|| Box::new(rules)),
    })))
}

/// The rule for each kind of final terminator: the plan that reads each `$`
/// as the end where the pattern takes every character of the kind before it,
/// the haystack cut where it takes none, the ordered search where the end is
/// a class loop after a prefix of one length, else the marked search.
fn end_rules(ends: &JavaEnds, non_empty: bool) -> [EndRule; KINDS] {
    let kinds = ends.terminators.kinds();
    let rule = |kind: usize| {
        if reads_whole(ends, kind) {
            EndRule::Whole
        } else if non_empty && ends.cuttable(kind) {
            EndRule::Cut
        } else if let Some(tie_long) = non_empty.then(|| ends.ordered(kind)).flatten() {
            EndRule::Ordered { tie_long }
        } else {
            EndRule::Marked
        }
    };
    std::array::from_fn(|kind| rule(kind.min(kinds - 1)))
}

/// [`JavaEnds::whole`], unless a test has turned it off to build the
/// marked search it replaces.
fn reads_whole(ends: &JavaEnds, kind: usize) -> bool {
    #[cfg(test)]
    if WHOLE_OFF.with(std::cell::Cell::get) {
        return false;
    }
    ends.whole(kind)
}

#[cfg(test)]
thread_local! {
    /// Builds a whole pattern as a [`LineEnd`] with its marked search.
    pub(super) static WHOLE_OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Sends a plain word list down the parse route.
    pub(super) static WORDS_OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether [`word_list`] takes `text`.
#[cfg(test)]
pub(super) fn word_list_taken(text: &str, opts: Options) -> bool {
    matches!(word_list(text, text, opts), Ok(Some(_)))
}

fn dialect_error(pattern: &str, hint: &'static str) -> BuildError {
    BuildError::Dialect {
        pattern: pattern.to_string(),
        hint,
    }
}

/// A `$` with more pattern after it runs on the backtracking tier when it's
/// on, which reads `$` with a lookahead.
#[cfg_attr(
    not(any(feature = "backtracking", feature = "format-kv-patterns")),
    expect(
        unused_variables,
        reason = "text and opts feed only the backtracking tier"
    )
)]
fn not_last(pattern: &str, text: &str, opts: Options) -> Result<Classified, BuildError> {
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    if opts.backtracking
        && let Some(classified) = backtrack(pattern, text, opts)?
    {
        return Ok(classified);
    }
    Err(dialect_error(pattern, dialect::NOT_LAST_END_REFUSED))
}

fn choose(
    pattern: &str,
    hir: &Hir,
    engine: &Hir,
    case_insensitive: bool,
    engines: &Engines,
) -> Result<Choice, BuildError> {
    // 0. A start-anchored run of ASCII classes, before the class cap below
    //    sends `[A-Z]` to the regex engine.
    if !case_insensitive && let Some(shape) = start_class_run(hir) {
        return Ok(shape_choice(shape));
    }

    // 1. Hard rejection: any feature we can't safely reduce.
    if let Some((reason, hint)) = hard_reject(hir) {
        if let Some(choice) = chain_plan(pattern, engine, engines)? {
            return Ok(choice);
        }
        let (plan, descriptor) = meta_plan(pattern, engine, engines, reason, hint)?;
        return Ok((plan, descriptor, None));
    }

    // 2. Single-pattern simple shape (skipped when case-insensitive --
    //    memchr/memmem can't fold case. We route those through a
    //    one-literal folded set below instead).
    if !case_insensitive && let Some(shape) = try_simple_shape(hir) {
        return Ok(shape_choice(shape));
    }

    // 3. Top-level alternation of literals (and Concat-wrapped
    //    anchored alternation: `^(?:foo|bar)$`).
    if let Some(set) = try_literal_alternation(hir, case_insensitive)
        && let Some(choice) = set_plan(pattern, engine, engines, set, "literal-only:alternation")?
    {
        return Ok(choice);
    }

    // 4. A single literal that folds, by the flag or by its own classes.
    //    The Shape tier above has every single literal that doesn't.
    if let Some(set) = try_single_folded_literal(hir, case_insensitive)
        && let Some(choice) = set_plan(
            pattern,
            engine,
            engines,
            set,
            "literal-only:case-insensitive",
        )?
    {
        return Ok(choice);
    }

    // 5. Extractor fallback: literals are exact and finite. Counted first, as the extractor lists
    //    up to its limit before it gives up on `[0-9]{8}`.
    let most = match engines {
        Engines::Ladder { .. } => LITERAL_SET_CAP,
        Engines::Fixed(_) => FIXED_STRINGS_CAP,
    };
    if (2..=most).contains(&strings(hir))
        && let Some((anchor, literals)) = try_extractor_fallback(hir)
        && let Some(choice) = set_plan(
            pattern,
            engine,
            engines,
            (anchor, literals, case_insensitive),
            "literal-only:extracted",
        )?
    {
        return Ok(choice);
    }

    // 6. A chain of literals and class runs, walked with no engine.
    if let Some(choice) = chain_plan(pattern, engine, engines)? {
        return Ok(choice);
    }

    // 7. Fall through to the meta engine.
    let (plan, descriptor) = meta_plan(
        pattern,
        engine,
        engines,
        "complex-shape",
        "the pattern combines anchors, classes, and quantifiers in a way that \
         prevents safe literal reduction; consider splitting into smaller \
         patterns or accepting the Regex tier",
    )?;
    Ok((plan, descriptor, None))
}

/// The plan, its descriptor, and an end-anchored set's literals for `line_end`.
type Choice = (Plan, Descriptor, Option<EndLiterals>);

/// The plan for a literal set, matched without ASCII case when `fold`. An
/// end-anchored set keeps the `LiteralSet` tier but searches on the regex
/// engine, which beat a reverse scan of the literals on every end row. `None`
/// when the scan can't be built, and the next step is tried.
fn set_plan(
    pattern: &str,
    engine: &Hir,
    engines: &Engines,
    (anchor, literals, fold): (Anchor, Vec<Vec<u8>>, bool),
    reason: &'static str,
) -> Result<Option<Choice>, BuildError> {
    let descriptor = Descriptor::plain(Tier::LiteralSet, reason);
    let chars = matches!(engines, Engines::Ladder { chars: true, .. });
    let (scan, start) = match anchor {
        // The scan finds an empty literal inside a character.
        Anchor::Anywhere if chars && literals.iter().any(Vec::is_empty) => return Ok(None),
        // The scan drops literals leftmost-first never reaches, where no
        // capture could report them. The plan keeps every literal, for
        // `StrMatcherSet`'s leftmost-longest merge.
        Anchor::Anywhere if engine.properties().explicit_captures_len() == 0 => (
            LiteralScan::new(&undominated(&literals, fold), fold),
            SetStart::Anywhere,
        ),
        Anchor::Anywhere => (LiteralScan::new(&literals, fold), SetStart::Anywhere),
        Anchor::AtStart => (LiteralScan::anchored(&literals, fold), SetStart::AtStart),
        Anchor::AtEnd | Anchor::Exact => {
            let plan = Plan::Meta(Box::new(build_meta(pattern, engine, engines)?));
            let end = (literals_to_boxed(literals), fold, anchor == Anchor::Exact);
            return Ok(Some((plan, descriptor, Some(end))));
        }
    };
    let Some(scan) = scan else {
        return Ok(None);
    };
    let plan = Plan::LiteralOnly {
        scan: Box::new(scan),
        start,
        literals: literals_to_boxed(literals),
        case_insensitive: fold,
    };
    Ok(Some((plan, descriptor, None)))
}

/// The plan for a chain of literals and class runs, `None` when `engine` isn't one.
fn chain_plan(
    pattern: &str,
    engine: &Hir,
    engines: &Engines,
) -> Result<Option<Choice>, BuildError> {
    let Some(links) = Links::of(engine) else {
        return Ok(None);
    };
    let (info, regex) = late_meta(pattern, engine, engines)?;
    let ask = if links.is_one_way() {
        None
    } else {
        ask_plan(pattern, engine, engines)?
    };
    let chain = Chain::new(links, info, regex, ask);
    let mut choice = shape_choice(ShapeOp::Chain(Box::new(chain)));
    if choice.1.tier == Tier::Regex {
        choice.1.hint = "use classes with no character past ASCII, such as [0-9] for \\d, and \
                         anchor the pattern with ^, or accept the Regex tier";
    }
    Ok(Some(choice))
}

fn shape_choice(shape: ShapeOp) -> Choice {
    let descriptor = Descriptor::plain(tier_for_shape(&shape), shape_reason(&shape));
    (Plan::Shape(shape), descriptor, None)
}

/// The plan that answers `is_match` for `hir`, `None` where its own is as good.
fn ask_plan(pattern: &str, hir: &Hir, engines: &Engines) -> Result<Option<Arc<Plan>>, BuildError> {
    let least = least(hir).filter(|hir| hard_reject(hir).is_none() || Links::of(hir).is_some());
    let Some(least) = least else {
        return Ok(None);
    };
    let (plan, ..) = choose(pattern, &least, &least, false, engines)?;
    Ok(Some(Arc::new(plan)))
}

/// `hir` cut to the least a match needs at each end, which is in the same haystacks: `foo` for
/// `.*(foo).*`. `None` where neither end can match nothing, or all of it can.
fn least(hir: &Hir) -> Option<Hir> {
    if !loose(hir, false) && !loose(hir, true) {
        return None;
    }
    let bare = dialect::rebuild(hir, &|_, sub| sub);
    let cut = cut_end(&cut_end(&bare, false), true);
    (cut.properties().minimum_len()? > 0).then_some(cut)
}

/// Whether the first part of `hir`, or its `last`, can match nothing.
fn loose(hir: &Hir, last: bool) -> bool {
    match hir.kind() {
        HirKind::Repetition(rep) => rep.min == 0,
        HirKind::Capture(group) => loose(&group.sub, last),
        HirKind::Concat(parts) => {
            let end = if last { parts.last() } else { parts.first() };
            end.is_some_and(|end| loose(end, last))
        }
        _ => false,
    }
}

/// `hir`, which has no groups, with its first part or its `last` repeated the fewest times it may
/// be.
fn cut_end(hir: &Hir, last: bool) -> Hir {
    match hir.kind() {
        HirKind::Repetition(rep) if rep.min == 0 => Hir::empty(),
        HirKind::Repetition(rep) if rep.min == 1 => cut_end(&rep.sub, last),
        HirKind::Concat(parts) => {
            let from_end = |i| if last { parts.len() - 1 - i } else { i };
            let mut cuts = (0..parts.len())
                .map(from_end)
                .map(|at| (at, cut_end(&parts[at], last)));
            Hir::concat(match cuts.find(|(_, cut)| *cut.kind() != HirKind::Empty) {
                Some((at, cut)) if last => [&parts[..at], &[cut]].concat(),
                Some((at, cut)) => [&[cut][..], &parts[at + 1..]].concat(),
                None => Vec::new(),
            })
        }
        HirKind::Alternation(branches) => {
            let cut = branches.iter().map(|branch| cut_end(branch, last));
            Hir::alternation(cut.collect())
        }
        _ => hir.clone(),
    }
}

/// A literal plan, or a regex plan whose hits `literal_hits` finds by
/// literal, finds a hit with no regex. Groups past group 0 need the engine,
/// built and run only on a hit.
fn groups(
    pattern: &str,
    plan: &Plan,
    literal_hits: bool,
    hir: &Hir,
    engine: &Hir,
    engines: &Engines,
) -> Result<Groups, BuildError> {
    if let Plan::Meta(r) = plan
        && !literal_hits
    {
        return Ok(Groups::of(r.group_info().clone()));
    }
    if let Plan::Shape(ShapeOp::Chain(chain)) = plan {
        return Ok(Groups::of(chain.group_info().clone()));
    }
    if hir.properties().explicit_captures_len() == 0 {
        return Ok(Groups::of(group_info(pattern, [None])?));
    }
    let (info, regex) = late_meta(pattern, engine, engines)?;
    Ok(Groups {
        info,
        anchored: Some(Box::new(regex)),
    })
}

/// The groups of `hir`, and [`build_meta`] of it left to the first search that needs it. Where its
/// NFA might pass the size limit it is built here, so a pattern that is too big fails now.
fn late_meta(
    pattern: &str,
    hir: &Hir,
    engines: &Engines,
) -> Result<(GroupInfo, LateRegex), BuildError> {
    let limit = engines.nfa_limit().unwrap_or(usize::MAX);
    // A ladder's first engine reads forward alone.
    let both = matches!(engines, Engines::Fixed(_));
    if dense::may_pass(hir, limit, both) {
        let regex = build_meta(pattern, hir, engines)?;
        let info = regex.group_info().clone();
        let built: LateRegex = LazyLock::new(Box::new(|| regex));
        // Forced, as an unforced cell reads as a regex still to be compiled.
        LazyLock::force(&built);
        return Ok((info, built));
    }
    let mut names = vec![None];
    group_names(hir, &mut names);
    let info = group_info(pattern, names)?;
    let (hir, engines) = (hir.clone(), engines.clone());
    Ok((
        info,
        LazyLock::new(Box::new(move || build_late(&hir, &engines))),
    ))
}

/// [`build_meta`] with no size limit, so an NFA over its estimate builds rather than panics in a
/// search.
pub(super) fn build_late(hir: &Hir, engines: &Engines) -> CachedRegex {
    build_within(None, "", hir, engines)
        .unwrap_or_else(|e| unreachable!("invariant: an NFA fails by its size alone here: {e}"))
}

/// Writes the name of each group in `hir` to `names`, by its number.
fn group_names<'h>(hir: &'h Hir, names: &mut Vec<Option<&'h str>>) {
    if let HirKind::Capture(group) = hir.kind() {
        let at = group.index as usize;
        names.resize(names.len().max(at + 1), None);
        names[at] = group.name.as_deref();
    }
    for sub in hir.kind().subs() {
        group_names(sub, names);
    }
}

/// A one-pattern group table from its names in group order. A name used
/// twice keeps only its last group, the one fancy-regex reads it as.
fn group_info<'a>(
    pattern: &str,
    names: impl IntoIterator<Item = Option<&'a str>>,
) -> Result<GroupInfo, BuildError> {
    let mut names: Vec<Option<&str>> = names.into_iter().collect();
    let mut seen = HashSet::new();
    for name in names.iter_mut().rev() {
        *name = name.filter(|n| seen.insert(*n));
    }
    GroupInfo::new([names]).map_err(|e| BuildError::Groups {
        pattern: pattern.to_string(),
        source: Box::new(e),
        hint: "use fewer capture groups",
    })
}

/// The parser refused the pattern. With backtracking on, fancy-regex may
/// still take it, lookaround and backreferences above all.
#[cfg_attr(
    not(any(feature = "backtracking", feature = "format-kv-patterns")),
    expect(
        unused_variables,
        reason = "text and opts feed only the backtracking tier"
    )
)]
fn refused(
    pattern: &str,
    text: &str,
    err: regex_syntax::Error,
    opts: Options,
) -> Result<Classified, BuildError> {
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    if opts.backtracking
        && let Some(classified) = backtrack(pattern, text, opts)?
    {
        return Ok(classified);
    }
    let hint = if needs_backtracking(&err) {
        BACKTRACK_HINT
    } else {
        SYNTAX_HINT
    };
    Err(BuildError::Syntax {
        pattern: pattern.to_string(),
        source: Box::new(err),
        hint,
    })
}

/// `text` on fancy-regex, `None` when fancy-regex refuses it too.
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
fn backtrack(pattern: &str, text: &str, opts: Options) -> Result<Option<Classified>, BuildError> {
    if opts.case_insensitive && opts.ascii_fold_only {
        return Err(dialect_error(pattern, FOLD_BACKTRACK_REFUSED));
    }
    // A dialect writes `(?-u:\b)` for the linear tiers before a later
    // fallback lands here.
    let mut text: Cow<'_, str> = dialect::ascii_boundaries_text(text);
    if opts.java_dot {
        let read = dialect::java_dots_text(&text).map_err(|hint| dialect_error(pattern, hint))?;
        text = Cow::Owned(read.into_owned());
    }
    let java_end_text = if opts.java_line_end
        && let Cow::Owned(read) = dialect::java_line_ends_text(&text, opts.terminators)
            .map_err(|hint| dialect_error(pattern, hint))?
    {
        Some(read)
    } else {
        None
    };
    // With the flag `build` sets, as the optimiser compares what it reads.
    let fold = if opts.case_insensitive { "(?i)" } else { "" };
    let tree = fancy_regex::Expr::parse_tree(&[fold, &text].concat()).map(|tree| tree.expr);
    let optimize = tree.as_ref().is_ok_and(|e| !repeats_rewritten(e));
    let build = |text: &str| {
        let text = if opts.crlf {
            Cow::Owned(format!("(?R){text}"))
        } else {
            Cow::Borrowed(text)
        };
        let mut builder = super::broken::builder(&text);
        builder
            .case_insensitive(opts.case_insensitive)
            .backtrack_limit(SEARCH_BACKTRACKS)
            .optimize(optimize);
        builder.build().ok()
    };
    // A pattern that ends in a verbose comment swallows the bracket, so that
    // build fails and the bracket goes on its own line.
    let build = |text: &str| {
        if opts.whole {
            build(&format!(r"(?:{text})\z")).or_else(|| build(&format!("(?:{text}\n)\\z")))
        } else {
            build(text)
        }
    };
    let Some(r) = build(java_end_text.as_deref().unwrap_or(&text)) else {
        return Ok(None);
    };
    let info = group_info(pattern, r.capture_names())?;
    // `\K` anywhere moves the reported start, so no length is claimed.
    let non_empty = tree.is_ok_and(|e| {
        !e.has_descendant_or_self(|e| matches!(e, fancy_regex::Expr::KeepOut)) && min_len(&e) > 0
    });
    let backtrack = match java_end_text.and_then(|_| build(&text)) {
        Some(plain) => Backtrack {
            plain,
            java_end: Some(r),
            terminators: opts.terminators,
        },
        None => Backtrack {
            plain: r,
            java_end: None,
            terminators: opts.terminators,
        },
    };
    let descriptor = Descriptor {
        tier: Tier::Backtracking,
        reason: "backtracking",
        hint: "rewrite the pattern without lookaround or backreferences \
               to reach the Regex tier",
    };
    let plan = Plan::Backtrack(Box::new(backtrack));
    Ok(Some(Classified {
        java_empty: opts.java_empty_matches,
        non_empty,
        boundary_safe: non_empty && !drops_unicode(&text),
        ..Classified::new(plan, descriptor, Groups::of(info))
    }))
}

/// Whether a group of `text` may turn Unicode off, which lets a match split a character.
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
fn drops_unicode(text: &str) -> bool {
    text.split("(?").skip(1).any(|group| {
        let flags = group.split([':', ')']).next().unwrap_or(group);
        flags
            .split_once('-')
            .is_some_and(|(_, off)| off.contains('u'))
    })
}

/// Whether fancy-regex 0.21's optimiser may rewrite the repeats of `e`: one
/// straight inside another, or two of the same thing round a third. Rewritten,
/// `a+b??a*(?!z)` takes all of `ab`, where every backtracking engine takes
/// `a`, and `(a+?)*` loses the group's last turn.
#[cfg(any(
    feature = "backtracking",
    feature = "format-kv-patterns",
    feature = "grok"
))]
pub(crate) fn repeats_rewritten(e: &fancy_regex::Expr) -> bool {
    use fancy_regex::Expr;
    fn repeated(e: &Expr) -> Option<&Expr> {
        match e {
            Expr::Repeat { child, .. } => Some(child),
            _ => None,
        }
    }
    // A merge needs both ends greedy, and both unbounded or both taken at least once.
    let ends = |a: &Expr, b: &Expr| {
        matches!((a, b), (
            Expr::Repeat { child: left, lo: left_lo, hi: left_hi, greedy: true },
            Expr::Repeat { child: right, lo, hi, greedy: true },
        ) if left == right && (*hi.min(left_hi) == usize::MAX || *lo.min(left_lo) > 0))
    };
    let exact = |e: &Expr| {
        matches!(e, Expr::Repeat { child, lo, hi, .. }
            if lo == hi && matches!(**child, Expr::Delegate { .. }))
    };
    e.has_descendant_or_self(|e| match e {
        Expr::Concat(parts) => parts.array_windows().any(|[first, middle, last]| {
            // `[ab]{2}c?[ab]{2}` has one way to match each class, so rewritten it matches the same.
            let lazy = matches!(middle, Expr::Repeat { greedy: false, .. });
            let read = lazy || !exact(first) || !exact(last);
            read && repeated(middle).is_some() && ends(first, last)
        }),
        Expr::Repeat { child, hi, .. } => match &**child {
            Expr::Repeat { .. } => true,
            Expr::Group(inner) => *hi > 1 && repeated(inner).is_some(),
            Expr::Concat(parts) => matches!(&parts[..], [first, rest]
                if *hi > 1 && matches!(repeated(rest), Some(Expr::Concat(rest))
                    if matches!(&rest[..], [_, last] if ends(first, last)))),
            _ => false,
        },
        _ => false,
    })
}

/// The fewest characters a match of `e` covers, for a pattern with no `\K`.
/// Lookaround, assertions, backreferences and any node not named here count
/// 0, so it never overstates.
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
fn min_len(e: &fancy_regex::Expr) -> usize {
    use fancy_regex::{AstNode, Expr};
    match e {
        Expr::Any { .. } | Expr::Delegate { .. } | Expr::GeneralNewline { .. } => 1,
        Expr::Literal { val, .. } => val.chars().count(),
        Expr::LiteralBytes { bytes } => bytes.len(),
        Expr::Concat(parts) => parts.iter().map(min_len).fold(0, usize::saturating_add),
        Expr::Alt(branches) => branches.iter().map(min_len).min().unwrap_or(0),
        Expr::Group(inner) => min_len(inner),
        Expr::AtomicGroup(inner) | Expr::AstNode(AstNode::AstGroup { inner, .. }, _) => {
            min_len(inner)
        }
        Expr::Repeat { child, lo, .. } => min_len(child).saturating_mul(*lo),
        _ => 0,
    }
}

/// Why a pattern that has to fold ASCII alone can't run on the backtracking
/// tier.
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
const FOLD_BACKTRACK_REFUSED: &str = "the backtracking tier folds case by Unicode, where Java's \
     (?i) folds ASCII alone: drop the (?i), or the construct that needs backtracking";

/// Why a pattern bound for the backtracking tier failed there.
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
const BACKTRACK_REFUSED: &str = "the backtracking engine doesn't read the pattern: check a \
     backreference names a group that comes before it";

fn needs_backtracking(err: &regex_syntax::Error) -> bool {
    use regex_syntax::ast::ErrorKind as K;
    matches!(
        err,
        regex_syntax::Error::Parse(e)
            if matches!(e.kind(), K::UnsupportedLookAround | K::UnsupportedBackreference)
    )
}

// ---------------------------------------------------------------------------
// Hard-reject features
// ---------------------------------------------------------------------------

const SYNTAX_HINT: &str = "check the regex syntax and ensure it parses under \
                           the regex-syntax crate's default flags";

const BACKTRACK_HINT: &str = "lookaround and backreferences run only on the backtracking tier: \
                              enable the backtracking feature and \
                              StrMatcherBuilder::backtracking(true), or rewrite the pattern \
                              without them";

fn hard_reject(hir: &Hir) -> Option<(&'static str, &'static str)> {
    use HirKind as K;
    match hir.kind() {
        K::Look(l) => match l {
            // Start/End anchors are fine -- we handle them in the
            // simple-shape detector. Everything else (word boundaries,
            // multi-line anchors, lookarounds) prevents safe reduction.
            Look::Start | Look::End => None,
            Look::WordAscii
            | Look::WordAsciiNegate
            | Look::WordUnicode
            | Look::WordUnicodeNegate
            | Look::WordStartAscii
            | Look::WordEndAscii
            | Look::WordStartUnicode
            | Look::WordEndUnicode
            | Look::WordStartHalfAscii
            | Look::WordEndHalfAscii
            | Look::WordStartHalfUnicode
            | Look::WordEndHalfUnicode => Some((
                "word-boundary",
                "remove the word-boundary assertion if the surrounding context \
                 is known, or accept the Regex tier",
            )),
            Look::StartLF | Look::EndLF | Look::StartCRLF | Look::EndCRLF => Some((
                "multiline-anchor",
                "split the haystack by line and use a non-multiline pattern, \
                 or accept the Regex tier",
            )),
        },
        K::Repetition(r) => {
            // Quantifiers with variable length (unbounded * + ? or
            // {n,} or {n,m} with n != m) prevent literal extraction
            // from yielding finite exact literals.
            if r.max.is_none_or(|max| max != r.min) {
                Some((
                    "unbounded-quantifier",
                    "repeat a fixed number of times, as `{3}` does, so the literals can \
                     be listed, or accept the Regex tier",
                ))
            } else {
                hard_reject(&r.sub)
            }
        }
        K::Capture(c) => {
            // A group doesn't change what matches, and its spans come from
            // the capture engine on a hit. Back-references never get here:
            // the parser refuses them.
            hard_reject(&c.sub)
        }
        K::Class(cls) => {
            if class_byte_count(cls).is_none() {
                Some((
                    "unicode-class",
                    "if ASCII-only is acceptable, use (?-u) to disable unicode \
                     classes, or accept the Regex tier",
                ))
            } else {
                None
            }
        }
        K::Concat(parts) | K::Alternation(parts) => parts.iter().find_map(hard_reject),
        K::Empty | K::Literal(_) => None,
    }
}

// ---------------------------------------------------------------------------
// Simple-shape detection
// ---------------------------------------------------------------------------

fn try_simple_shape(hir: &Hir) -> Option<ShapeOp> {
    match hir.kind() {
        HirKind::Literal(lit) => simple_literal(&lit.0),
        HirKind::Class(cls) => simple_class(cls),
        HirKind::Concat(parts) => anchored_literal(parts),
        // Capture wrapping a simple shape: walk in.
        HirKind::Capture(c) => try_simple_shape(&c.sub),
        _ => None,
    }
}

fn simple_literal(bytes: &[u8]) -> Option<ShapeOp> {
    match bytes.len() {
        0 => None,
        1 => Some(ShapeOp::ContainsByte(bytes[0])),
        _ => Some(ShapeOp::Contains(Box::new(
            memchr::memmem::Finder::new(bytes).into_owned(),
        ))),
    }
}

fn simple_class(cls: &Class) -> Option<ShapeOp> {
    let bytes = collect_class_bytes(cls)?;
    match bytes.len() {
        0 => None,
        1 => Some(ShapeOp::ContainsByte(bytes[0])),
        _ => SmallByteSet::new(&bytes).map(ShapeOp::ByteSet),
    }
}

fn anchored_literal(parts: &[Hir]) -> Option<ShapeOp> {
    let (anchor_start, body, anchor_end) = strip_anchors(parts)?;
    let body_bytes = collect_literal_bytes(body)?;
    if body_bytes.is_empty() {
        return None;
    }
    match (anchor_start, anchor_end) {
        (true, true) => Some(ShapeOp::ExactMatch(body_bytes.into_boxed_slice())),
        (true, false) => Some(ShapeOp::StartsWith(body_bytes.into_boxed_slice())),
        (false, true) => Some(ShapeOp::EndsWith(body_bytes.into_boxed_slice())),
        (false, false) => simple_literal(&body_bytes),
    }
}

/// `^` then a fixed-length run of ASCII literals and classes, one class at
/// least, as one [`ByteClass`] per byte. A capture, `$` or a non-ASCII
/// member leaves it to the tiers below.
fn start_class_run(hir: &Hir) -> Option<ShapeOp> {
    let HirKind::Concat(parts) = hir.kind() else {
        return None;
    };
    let (true, body, false) = strip_anchors(parts)? else {
        return None;
    };
    let mut masks: Vec<u128> = Vec::new();
    let (mut has_class, mut wide) = (false, false);
    for part in body {
        push_masks(part, &mut masks, &mut has_class, &mut wide)?;
    }
    (has_class && !wide)
        .then(|| ShapeOp::StartClasses(masks.into_iter().map(ByteClass::new).collect()))
}

/// The characters one text or class may start with.
#[derive(Clone, Copy, Default)]
pub(super) struct Members {
    /// The ASCII ones in bits.
    pub(super) ascii: u128,
    /// One lies past ASCII.
    pub(super) wide: bool,
    /// The ones of two bytes in bits, all of them for a class of bytes past ASCII.
    pub(super) pairs: [u128; 16],
    /// Whether one has three bytes or more, and whether each such character is one.
    pub(super) long: (bool, bool),
}

impl Members {
    /// Whether the ASCII byte `b` is one.
    pub(super) const fn has(&self, b: u8) -> bool {
        b.is_ascii() && self.ascii >> b & 1 == 1
    }

    /// Whether `other` has every member of this that is read with no regex, which one of three
    /// bytes or more is where every such character is a member.
    pub(super) fn is_within(&self, other: &Self) -> bool {
        let within = |(a, b): (&u128, &u128)| a & !b == 0;
        within((&self.ascii, &other.ascii))
            && (other.wide || !self.wide)
            && (other.long.1 || !self.long.1)
            && self.pairs.iter().zip(&other.pairs).all(within)
    }

    /// The character that starts `text`.
    pub(super) fn of(text: &[u8]) -> Self {
        let mut all = Self::default();
        match *text {
            [b, ..] if b.is_ascii() => all.ascii = 1 << b,
            [lead @ 0xC2..=0xDF, ref rest @ ..] => {
                // Alone, `lead` starts each character whose second byte the next part may hold.
                let next = rest.first().map_or(u64::MAX, |b| 1 << (b & 0x3F));
                let at = usize::from(lead & 0x1F) * 64;
                all.pairs[at / 128] = u128::from(next) << (at % 128);
                all.wide = true;
            }
            _ => (all.wide, all.long.0) = (true, true),
        }
        all
    }
}

/// The members of `cls`.
pub(super) fn class_members(cls: &Class) -> Members {
    let mut all = Members::default();
    let mut add = |lo: u32, hi: u32| {
        all.ascii |= ascii_mask(lo, hi.min(127)).unwrap_or(0);
        all.wide |= hi > 127;
        for word in (lo / 128).max(1)..=(hi / 128).min(15) {
            let past = 128 * word;
            let bits = ascii_mask(lo.saturating_sub(past), (hi - past).min(127));
            all.pairs[word as usize] |= bits.unwrap_or(0);
        }
        let long = hi >= 0x800;
        all.long = (long, lo <= 0x800 && hi == 0x10_FFFF);
        !long
    };
    let _ = match cls {
        Class::Bytes(b) => b.iter().all(|r| add(r.start().into(), r.end().into())),
        Class::Unicode(u) => u.iter().all(|r| add(r.start().into(), r.end().into())),
    };
    if all.wide && matches!(cls, Class::Bytes(_)) {
        (all.pairs, all.long.0) = ([!0; 16], true);
    }
    all
}

/// Append one member mask per byte `hir` matches, or `None` past
/// [`START_CLASS_CAP`] bytes or at anything but an ASCII literal, class or
/// fixed repeat. `wide` is set by a class with a member past ASCII.
fn push_masks(
    hir: &Hir,
    masks: &mut Vec<u128>,
    has_class: &mut bool,
    wide: &mut bool,
) -> Option<()> {
    match hir.kind() {
        HirKind::Literal(Literal(bytes)) => {
            for &b in bytes {
                masks.push(ascii_mask(b.into(), b.into())?);
            }
        }
        HirKind::Class(cls) => {
            let members = class_members(cls);
            *has_class = true;
            *wide |= members.wide;
            masks.push(members.ascii);
        }
        HirKind::Repetition(r) if r.max == Some(r.min) => {
            for _ in 0..r.min {
                push_masks(&r.sub, masks, has_class, wide)?;
            }
        }
        _ => return None,
    }
    (masks.len() <= START_CLASS_CAP).then_some(())
}

/// Bits `lo..=hi`, `None` when `hi` is past ASCII.
fn ascii_mask(lo: u32, hi: u32) -> Option<u128> {
    (hi < 128 && lo <= hi).then(|| (u128::MAX >> (127 - hi)) & (u128::MAX << lo))
}

/// Split a `Concat` into `(has_start_anchor, body, has_end_anchor)`, `None` with no body.
fn strip_anchors(parts: &[Hir]) -> Option<(bool, &[Hir], bool)> {
    let (mut lo, mut hi) = (0_usize, parts.len());
    let start = parts
        .first()
        .is_some_and(|p| matches!(p.kind(), HirKind::Look(Look::Start)));
    if start {
        lo += 1;
    }
    let end = parts
        .last()
        .is_some_and(|p| matches!(p.kind(), HirKind::Look(Look::End)));
    if end {
        hi -= 1;
    }
    if hi <= lo {
        return None;
    }
    Some((start, &parts[lo..hi], end))
}

/// Try to collect a contiguous run of literal-only `Hir` nodes into a
/// flat byte string. Returns `None` if any non-literal node is
/// encountered.
fn collect_literal_bytes(parts: &[Hir]) -> Option<Vec<u8>> {
    if parts.is_empty() {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    for p in parts {
        match p.kind() {
            HirKind::Literal(Literal(bytes)) => out.extend_from_slice(bytes),
            HirKind::Capture(c) => {
                // Single inner literal inside a capture is still a
                // literal for our purposes.
                let inner = capture_literal_bytes(c)?;
                out.extend_from_slice(&inner);
            }
            _ => return None,
        }
    }
    Some(out)
}

fn capture_literal_bytes(c: &regex_syntax::hir::Capture) -> Option<Vec<u8>> {
    match c.sub.kind() {
        HirKind::Literal(Literal(bytes)) => Some(bytes.to_vec()),
        HirKind::Concat(parts) => collect_literal_bytes(parts),
        _ => None,
    }
}

/// The lowercase bytes of a run of `Literal`, `Concat`, `Capture` and
/// `Class` nodes in which every class is the two cases of one ASCII letter
/// and no literal byte is an ASCII letter. `None` for any other run, or one
/// with no letter.
fn folded_literal(parts: &[Hir]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let read = parts.iter().all(|p| push_folded(p, &mut out));
    (read && out.iter().any(u8::is_ascii_alphabetic)).then_some(out)
}

fn push_folded(hir: &Hir, out: &mut Vec<u8>) -> bool {
    match hir.kind() {
        HirKind::Literal(Literal(bytes)) => {
            out.extend_from_slice(bytes);
            !bytes.iter().any(u8::is_ascii_alphabetic)
        }
        HirKind::Class(cls) => two_case_letter(cls).is_some_and(|lower| {
            out.push(lower);
            true
        }),
        HirKind::Concat(parts) => parts.iter().all(|p| push_folded(p, out)),
        HirKind::Capture(c) => push_folded(&c.sub, out),
        _ => false,
    }
}

/// The lowercase letter a class of exactly one ASCII letter's two cases
/// holds, as `(?i)` and `(?i-u)` write a letter.
fn two_case_letter(cls: &Class) -> Option<u8> {
    let (upper, lower) = match cls {
        Class::Unicode(u) => match u.ranges() {
            [a, b] if a.start() == a.end() && b.start() == b.end() => {
                (u8::try_from(a.start()).ok()?, u8::try_from(b.start()).ok()?)
            }
            _ => return None,
        },
        Class::Bytes(c) => match c.ranges() {
            [a, b] if a.start() == a.end() && b.start() == b.end() => (a.start(), b.start()),
            _ => return None,
        },
    };
    (upper.is_ascii_uppercase() && lower == upper.to_ascii_lowercase()).then_some(lower)
}

/// How the ASCII letters of a literal match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Case {
    /// The literal holds no ASCII letter.
    Neither,
    /// Letters match as written.
    Exact,
    /// Each letter is a class of its two cases, held lower-cased.
    Folded,
}

/// The bytes of a literal run, and how its letters match. `None` for a run
/// that isn't a literal or mixes letters as written with folded ones.
fn read_literal(parts: &[Hir]) -> Option<(Vec<u8>, Case)> {
    if let Some(bytes) = collect_literal_bytes(parts) {
        let case = if bytes.iter().any(u8::is_ascii_alphabetic) {
            Case::Exact
        } else {
            Case::Neither
        };
        return Some((bytes, case));
    }
    folded_literal(parts).map(|bytes| (bytes, Case::Folded))
}

/// A node as the run of parts a literal reads.
fn literal_parts(hir: &Hir) -> &[Hir] {
    match hir.kind() {
        HirKind::Concat(parts) => parts,
        _ => std::slice::from_ref(hir),
    }
}

/// Whether a set of literals folds: always under the flag, else when its
/// letters are folded classes. `None` for a set that mixes folded letters
/// with letters as written, which the extractor reads instead.
const fn set_fold(flag: bool, exact: bool, folded: bool) -> Option<bool> {
    match (flag, exact, folded) {
        (true, _, _) => Some(true),
        (false, true, true) => None,
        (false, _, folded) => Some(folded),
    }
}

/// The number of bytes in a `Class`, or `None` when it holds a non-ASCII
/// codepoint or more than [`CLASS_BYTE_CAP`] bytes.
fn class_byte_count(cls: &Class) -> Option<usize> {
    let bytes = collect_class_bytes(cls)?;
    Some(bytes.len())
}

fn collect_class_bytes(cls: &Class) -> Option<Vec<u8>> {
    match cls {
        Class::Bytes(b) => {
            let mut out = Vec::new();
            for r in b.iter() {
                for byte in r.start()..=r.end() {
                    out.push(byte);
                    if out.len() > CLASS_BYTE_CAP {
                        return None;
                    }
                }
            }
            Some(out)
        }
        Class::Unicode(u) => {
            // Only succeed if every codepoint is ASCII (<= 0x7F).
            let mut out = Vec::new();
            for r in u.iter() {
                if !r.end().is_ascii() {
                    return None;
                }
                for cp in r.start()..=r.end() {
                    out.push(u8::try_from(cp).ok()?);
                    if out.len() > CLASS_BYTE_CAP {
                        return None;
                    }
                }
            }
            Some(out)
        }
    }
}

// ---------------------------------------------------------------------------
// Top-level literal alternation
// ---------------------------------------------------------------------------

/// The anchor, literals and fold of a top-level alternation of literals.
fn try_literal_alternation(
    hir: &Hir,
    case_insensitive: bool,
) -> Option<(Anchor, Vec<Vec<u8>>, bool)> {
    // Accepted forms:
    //   Alternation([foo, bar])             -> Anchor::Anywhere
    //   Concat([^, Alternation, $])         -> Anchor inferred from outer ^/$
    //   Concat([^, Alternation])            -> Anchor::AtStart
    //   Concat([Alternation, $])            -> Anchor::AtEnd
    // We strip the outer anchors first, then require the inner node to
    // be an Alternation whose branches are all literals (with no
    // additional per-branch anchors, which would conflict with the
    // outer ones).
    let (outer_anchor, inner) = strip_outer_concat_anchors(hir)?;
    let HirKind::Alternation(branches) = inner.kind() else {
        return None;
    };
    if !(2..=LITERAL_SET_CAP).contains(&branches.len()) {
        return None;
    }

    let mut literals: Vec<Vec<u8>> = Vec::with_capacity(branches.len());
    let (mut exact, mut folded) = (false, false);
    for branch in branches {
        let (body_bytes, case) = read_literal(literal_parts(branch))?;
        if body_bytes.is_empty() {
            return None;
        }
        exact |= case == Case::Exact;
        folded |= case == Case::Folded;
        literals.push(body_bytes);
    }

    let fold = set_fold(case_insensitive, exact, folded)?;
    Some((outer_anchor, literals, fold))
}

/// Strip optional `^` start and `$` end anchors from a top-level
/// `Concat`. Returns `(anchor, inner_hir)`. If the HIR is not a Concat
/// (i.e. the user passed a bare alternation or literal), returns
/// `(Anywhere, hir)` unchanged.
fn strip_outer_concat_anchors(hir: &Hir) -> Option<(Anchor, &Hir)> {
    let HirKind::Concat(parts) = hir.kind() else {
        return Some((Anchor::Anywhere, hir));
    };
    let (start, body, end) = strip_anchors(parts)?;
    // A longer body is left to the extractor.
    let [one] = body else { return None };
    Some((anchor_of(start, end), one))
}

/// A top-level literal (possibly anchored) that folds, as a one-literal set
/// with its anchor. Under the flag any literal folds. Without it only a
/// literal whose letters are all folded classes does, and only it may span
/// several parts between the anchors, as each class is a part of its own.
fn try_single_folded_literal(
    hir: &Hir,
    case_insensitive: bool,
) -> Option<(Anchor, Vec<Vec<u8>>, bool)> {
    let (anchor, parts) = match hir.kind() {
        HirKind::Concat(parts) => {
            let (start, body, end) = strip_anchors(parts)?;
            (anchor_of(start, end), body)
        }
        _ => (Anchor::Anywhere, std::slice::from_ref(hir)),
    };
    let (body_bytes, case) = match parts {
        [one] => read_literal(literal_parts(one))?,
        many => read_literal(many).filter(|(_, case)| *case == Case::Folded)?,
    };
    if body_bytes.is_empty() {
        return None;
    }
    let fold = set_fold(case_insensitive, case == Case::Exact, case == Case::Folded)?;
    fold.then(|| (anchor, vec![body_bytes], fold))
}

// ---------------------------------------------------------------------------
// Extractor fallback (last-chance literal-only path)
// ---------------------------------------------------------------------------

fn try_extractor_fallback(hir: &Hir) -> Option<(Anchor, Vec<Vec<u8>>)> {
    // The extractor reads an assertion as the empty string, so only an outer
    // `^` or `$` can stay, as the plan's anchor.
    let (anchor, body) = match hir.kind() {
        HirKind::Concat(parts) => {
            let (start, body, end) = strip_anchors(parts)?;
            (anchor_of(start, end), Hir::concat(body.to_vec()))
        }
        _ => (Anchor::Anywhere, hir.clone()),
    };
    if !body.properties().look_set().is_empty() {
        return None;
    }
    let mut ex = Extractor::new();
    ex.kind(ExtractKind::Prefix);
    ex.limit_class(CLASS_BYTE_CAP);
    ex.limit_total(LITERAL_SET_CAP);
    let seq = ex.extract(&body);

    // Require the seq to be exact (every literal terminates a match)
    // and finite. Inexact sequences would need engine re-verification,
    // so they don't qualify for the "skip engine" path.
    if !seq.is_exact() {
        return None;
    }
    let literals = seq.literals()?;
    if literals.len() < 2 || literals.len() > LITERAL_SET_CAP {
        return None;
    }
    let owned: Vec<Vec<u8>> = literals.iter().map(|l| l.as_bytes().to_vec()).collect();
    Some((anchor, owned))
}

const fn anchor_of(start: bool, end: bool) -> Anchor {
    match (start, end) {
        (true, true) => Anchor::Exact,
        (true, false) => Anchor::AtStart,
        (false, true) => Anchor::AtEnd,
        (false, false) => Anchor::Anywhere,
    }
}

// ---------------------------------------------------------------------------
// Meta engine fall-through
// ---------------------------------------------------------------------------

/// A parsed pattern can still be refused here: parsing applies none of the
/// meta engine's size limits.
fn meta_plan(
    pattern: &str,
    engine: &Hir,
    engines: &Engines,
    reason: &'static str,
    hint: &'static str,
) -> Result<(Plan, Descriptor), BuildError> {
    let meta = build_meta(pattern, engine, engines)?;
    let descriptor = Descriptor {
        tier: Tier::Regex,
        reason,
        hint,
    };
    Ok((Plan::Meta(Box::new(meta)), descriptor))
}

/// Whether meta may search `hir` by a literal inside it: a pattern with no start anchor, no end
/// anchor, no literal to open it and no literal to close it, but one in the middle, as in a
/// dotted quad's `.`. meta's `is_match` on such a pattern runs from every start, where a search
/// that stops at the first match goes from literal to literal.
///
/// This follows meta's own order of choice, which tries a literal prefix, a reverse anchor and a
/// literal suffix first. It is a read of the pattern, so a pattern meta decides differently on
/// costs a little speed in `is_match` and never changes an answer.
fn goes_by_inner_literal(hir: &Hir) -> bool {
    let props = hir.properties();
    if props.look_set_prefix().contains(Look::Start) || props.look_set_suffix().contains(Look::End)
    {
        return false;
    }
    let mut whole = hir;
    while let HirKind::Capture(group) = whole.kind() {
        whole = &group.sub;
    }
    let HirKind::Concat(parts) = whole.kind() else {
        return false;
    };
    if has_literals(hir, ExtractKind::Prefix) || has_literals(hir, ExtractKind::Suffix) {
        return false;
    }
    // The parts from one place on start with literals only where a single part does.
    parts[1..]
        .iter()
        .any(|part| has_literals(part, ExtractKind::Prefix))
}

/// Whether `hir` starts (or, for [`ExtractKind::Suffix`], ends) with a finite set of literals,
/// none of them empty.
fn has_literals(hir: &Hir, kind: ExtractKind) -> bool {
    let mut extractor = Extractor::new();
    extractor.kind(kind);
    extractor
        .extract(hir)
        .literals()
        .is_some_and(|literals| !literals.is_empty() && literals.iter().all(|l| !l.is_empty()))
}

/// Empty matches fall at every byte, as on the regex crate's bytes API, and
/// with `chars` between characters alone, as in a language that matches strings
/// of characters. [`CachedRegex`] sees to that but for [`splits`], as
/// `utf8_empty(true)` drops any match that ends before a stray continuation
/// byte. [`Engines::Fixed`] takes its own config as it stands.
fn build_meta(pattern: &str, hir: &Hir, engines: &Engines) -> Result<CachedRegex, BuildError> {
    build_within(engines.nfa_limit(), pattern, hir, engines)
}

/// [`build_meta`], its NFA of at most `nfa_limit` bytes.
fn build_within(
    nfa_limit: Option<usize>,
    pattern: &str,
    hir: &Hir,
    engines: &Engines,
) -> Result<CachedRegex, BuildError> {
    let props = hir.properties();
    // `None` isn't "never matches": `(fail)?` gives it and matches empty.
    let shortest = props.minimum_len().unwrap_or(0);
    let once = props.look_set_prefix().contains(Look::Start)
        || props.look_set_suffix().contains(Look::End);
    let (chars, short_texts) = match *engines {
        Engines::Ladder { chars, short_texts } => (chars, short_texts),
        Engines::Fixed(ref config) => {
            return meta::Regex::builder()
                .configure(config.clone().nfa_size_limit(nfa_limit))
                .build_from_hir(hir)
                .map(|regex| CachedRegex::new(regex).shortest(shortest, false).once(once))
                .map_err(|e| compile_error(pattern, Box::new(e)));
        }
    };
    let by_inner = goes_by_inner_literal(hir);
    // Set once the floor has built, as a second tree of 100,000 parts takes 11 MB.
    let kept: Arc<OnceLock<Arc<Hir>>> = Arc::default();
    let keep = Arc::clone(&kept);
    let config = meta::Config::new()
        .nfa_size_limit(nfa_limit)
        .utf8_empty(chars && splits(hir))
        .dfa(!short_texts)
        .dfa_state_limit(dense_state_limit(hir));
    let meta = |hir: &Hir, config: meta::Config| {
        meta::Regex::builder()
            .configure(config)
            .build_from_hir(hir)
            .map_err(Box::new)
    };
    dense::lazy_first(
        &config,
        dense::Floor::Nfa,
        dense::fewest_states(hir),
        |config| meta(hir, config),
        || {
            let owned = Arc::clone(keep.get_or_init(|| Arc::new(hir.clone())));
            let nfa = Arc::clone(&owned);
            (
                move |config| meta(&owned, config),
                move |compiler: &mut thompson::Compiler| compiler.build_from_hir(&nfa).ok(),
            )
        },
        move |regex, next| {
            CachedRegex::new(regex)
                .shortest(shortest, chars)
                .once(once)
                .by_inner(by_inner)
                .next(next, kept.get().cloned())
        },
    )
    .map_err(|e| compile_error(pattern, e))
}

/// Whether a search for `hir` from the start of a character can find an empty
/// match inside one, as an ASCII `\B` holds there.
pub(super) fn splits(hir: &Hir) -> bool {
    let props = hir.properties();
    props.minimum_len().is_none_or(|len| len == 0)
        && props.look_set().contains(Look::WordAsciiNegate)
}

fn compile_error(pattern: &str, source: Box<meta::BuildError>) -> BuildError {
    BuildError::Compile {
        pattern: pattern.to_string(),
        source,
        hint: "shorten the pattern, or replace a large bounded repetition such as \
               `\\w{5000}` with `\\w+` or a length check",
    }
}

/// meta's dense DFA state limit for `hir`. A group adds two capture states to
/// the NFA and none to the DFA, so the gate counts the pattern as if it had
/// none.
pub(super) fn dense_state_limit(hir: &Hir) -> Option<usize> {
    let limit = meta::Config::new().get_dfa_state_limit();
    #[cfg(test)]
    if DENSE_DEFAULT.with(std::cell::Cell::get) {
        return limit;
    }
    let groups = hir.properties().explicit_captures_len();
    limit.map(|limit| limit + 2 * groups.min(limit))
}

#[cfg(test)]
thread_local! {
    /// Builds every regex with meta's default dense DFA state limit.
    pub(super) static DENSE_DEFAULT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// ---------------------------------------------------------------------------
// Reason strings for the shape tier (no hint needed -- success path).
// ---------------------------------------------------------------------------

/// The reason starts `byte:` or `literal:`, the way the op walks. A chain's tier
/// is that of the engine it may fall back to.
fn shape_reason(shape: &ShapeOp) -> &'static str {
    let byte = tier_for_shape(shape) == Tier::Byte;
    match shape {
        ShapeOp::ContainsByte(_) => "byte:contains",
        ShapeOp::ByteSet(_) => "byte:set",
        ShapeOp::StartClasses(_) => "byte:start-classes",
        ShapeOp::Chain(chain) if chain.has_tail() => "byte:end-run",
        ShapeOp::Chain(_) => "byte:chain",
        ShapeOp::Contains(_) => "literal:contains",
        ShapeOp::StartsWith(_) if byte => "byte:starts-with",
        ShapeOp::StartsWith(_) => "literal:starts-with",
        ShapeOp::EndsWith(_) if byte => "byte:ends-with",
        ShapeOp::EndsWith(_) => "literal:ends-with",
        ShapeOp::ExactMatch(_) if byte => "byte:exact",
        ShapeOp::ExactMatch(_) => "literal:exact",
    }
}

/// Map a `ShapeOp` to the public [`Tier`]. Single-byte
/// dispatch (memchr, hay.first/last, `hay == [b]`) and per-byte class
/// tests land in [`Tier::Byte`]. Multi-byte literals (memmem, multi-byte
/// `starts_with`/`ends_with`/eq) land in [`Tier::Literal`].
fn tier_for_shape(shape: &ShapeOp) -> Tier {
    match shape {
        ShapeOp::ContainsByte(_) | ShapeOp::ByteSet(_) | ShapeOp::StartClasses(_) => Tier::Byte,
        ShapeOp::Chain(chain) => chain.tier(),
        ShapeOp::StartsWith(b) | ShapeOp::EndsWith(b) | ShapeOp::ExactMatch(b) if b.len() == 1 => {
            Tier::Byte
        }
        ShapeOp::Contains(_)
        | ShapeOp::StartsWith(_)
        | ShapeOp::EndsWith(_)
        | ShapeOp::ExactMatch(_) => Tier::Literal,
    }
}

/// Compact `Vec<Vec<u8>>` for storage on `Plan::LiteralOnly`.
fn literals_to_boxed(lits: Vec<Vec<u8>>) -> Box<[Box<[u8]>]> {
    lits.into_iter()
        .map(Vec::into_boxed_slice)
        .collect::<Vec<_>>()
        .into_boxed_slice()
}
