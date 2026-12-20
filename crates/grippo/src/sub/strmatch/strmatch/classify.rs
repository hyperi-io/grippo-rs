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
use std::sync::Arc;

use regex_automata::meta;
use regex_automata::nfa::thompson;
use regex_automata::util::captures::GroupInfo;
use regex_automata::util::primitives::PatternID;
use regex_syntax::hir::literal::{ExtractKind, Extractor};
use regex_syntax::hir::{Class, Hir, HirKind, Literal, Look};

use super::cached::CachedRegex;
use super::dense;
use super::dialect::{self, EndRefusal, JavaEnds, KINDS, Reading, Terminators};
use super::endrun::{Chain, EndRun, Lead};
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

/// Most bytes a start-anchored class run checks, each with a 272-byte table.
const START_CLASS_CAP: usize = 16;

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
}

/// Where a matcher's capture groups come from.
pub struct Groups {
    pub info: GroupInfo,
    /// Reads the groups of a hit a literal plan found, anchored at its start.
    /// `None` when the plan reads groups itself or group 0 is the only one.
    pub anchored: Option<Box<CachedRegex>>,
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
    pub crlf: bool,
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

/// Classify `text`, the regex crate's form of `pattern`, which errors name.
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
pub fn classify(pattern: &str, text: &str, opts: Options) -> Result<Classified, BuildError> {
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

    let base = Reading {
        fold: false,
        java_dot: opts.java_dot,
        terminators: opts.terminators,
        crlf: opts.crlf,
    };
    let reading = Reading {
        fold: opts.case_insensitive,
        ..base
    };
    // The first read of the plain tree, which the empty-retry check reads.
    // `Err` holds what `classify` returns.
    let first = |reading: Reading, marked: bool| -> Result<Hir, Result<Classified, BuildError>> {
        let read = if marked {
            dialect::parse_marked(&text, reading)
        } else {
            dialect::parse(&text, reading)
        };
        match read {
            Ok(hir) if opts.empty_retry && dialect::retries_empty(&hir) => {
                Err(Err(dialect_error(pattern, dialect::EMPTY_RETRY)))
            }
            Ok(hir) => Ok(hir),
            Err(_) if opts.empty_retry => Err(Err(dialect_error(pattern, dialect::EMPTY_RETRY))),
            Err(e) => Err(refused(pattern, &text, *e, opts)),
        }
    };
    // With `$` read as Java's the pattern parses once, marked, and its tree
    // unmarked is the plain one. Folding reads a second tree for the engines.
    let (hir, folded, ends) = if opts.java_line_end {
        let plain = if opts.case_insensitive {
            match first(base, false) {
                Ok(hir) => Some(hir),
                Err(exit) => return exit,
            }
        } else {
            None
        };
        let marked = match plain {
            Some(_) => match dialect::parse_marked(&text, reading) {
                Ok(marked) => marked,
                Err(e) => return refused(pattern, &text, *e, opts),
            },
            None => match first(reading, true) {
                Ok(marked) => marked,
                Err(exit) => return exit,
            },
        };
        let (read, ends) = match dialect::java_line_ends(marked, reading.terminators) {
            Ok(read) => read,
            Err(EndRefusal::Multiline) => {
                return Err(dialect_error(pattern, dialect::MULTILINE_END_REFUSED));
            }
            Err(EndRefusal::NotLast) => return not_last(pattern, &text, opts),
        };
        match plain {
            Some(hir) => (hir, Some(read), ends),
            None => (read, None, ends),
        }
    } else {
        let hir = match first(base, false) {
            Ok(hir) => hir,
            Err(exit) => return exit,
        };
        let folded = if opts.case_insensitive {
            match dialect::parse(&text, reading) {
                Ok(folded) => Some(folded),
                Err(e) => return refused(pattern, &text, *e, opts),
            }
        } else {
            None
        };
        (hir, folded, None)
    };
    let engine: &Hir = folded.as_ref().unwrap_or(&hir);
    let chars = opts.char_boundaries;
    let (plan, descriptor, end_set) = choose(pattern, &hir, engine, opts.case_insensitive, chars)?;
    // Java's `$` finds an end-anchored set's hits by its literals.
    let literal_hits = end_set.is_some() && ends.is_some();
    let groups = groups(pattern, &plan, literal_hits, &hir, engine, chars)?;
    let non_empty = hir.properties().minimum_len().is_some_and(|len| len > 0);
    let plan = match ends {
        Some(ends) => {
            let rules = end_rules(&ends, non_empty);
            // Each `$` holds at the end alone, so the plan reading it as the end
            // answers every haystack.
            if rules.iter().all(|rule| *rule == EndRule::Whole) {
                plan
            } else {
                let end = end_set.or_else(|| plan.end_literals());
                line_end(pattern, plan, end, &groups, &ends, rules, chars)?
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
    })
}

/// Bytes of a word the regex parser reads as the byte itself, outside a class.
const WORD_BYTES: &[u8] = b"_-:/=,;@%'\"<>!&~ ";

/// A plain word list, `|` between words of ASCII letters, digits and
/// [`WORD_BYTES`], classified as the parse route classifies it, with no
/// parse. `None` for anything else, and for any option that rewrites or
/// anchors the text. Words all one byte long parse to a class, so they take
/// the parse route.
fn word_list(pattern: &str, text: &str, opts: Options) -> Result<Option<Classified>, BuildError> {
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    if opts.require_backtracking {
        return Ok(None);
    }
    #[cfg(test)]
    if WORDS_OFF.with(std::cell::Cell::get) {
        return Ok(None);
    }
    if opts.case_insensitive || opts.ascii_classes || opts.java_line_end {
        return Ok(None);
    }
    let plain = |b: &u8| b.is_ascii_alphanumeric() || *b == b'|' || WORD_BYTES.contains(b);
    if !text.as_bytes().iter().all(plain) {
        return Ok(None);
    }
    let words: Vec<Vec<u8>> = text.split('|').map(|w| w.as_bytes().to_vec()).collect();
    if words.len() < 2
        || words.len() > LITERAL_SET_CAP
        || words.iter().any(Vec::is_empty)
        || words.iter().all(|w| w.len() == 1)
    {
        return Ok(None);
    }
    let Some(scan) = LiteralScan::new(&undominated(&words, false), false) else {
        return Ok(None);
    };
    Ok(Some(Classified {
        plan: Plan::LiteralOnly {
            scan: Box::new(scan),
            start: SetStart::Anywhere,
            literals: literals_to_boxed(words),
            case_insensitive: false,
        },
        descriptor: Descriptor {
            tier: Tier::LiteralSet,
            reason: "literal-only:alternation",
            hint: "",
        },
        groups: Groups {
            info: group_info(pattern, [None])?,
            anchored: None,
        },
        java_empty: false,
        non_empty: true,
        boundary_safe: true,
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
    chars: bool,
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
            let find = Box::new(build_meta(pattern, &rewritten, chars)?);
            let (kept, layout) = if group_len == 1 {
                (None, group_info(pattern, [None, None])?)
            } else {
                let names = groups.info.pattern_names(PatternID::ZERO).chain([None]);
                let layout = group_info(pattern, names)?;
                (
                    Some(Box::new(build_meta(
                        pattern,
                        &ends.rewrite(marker, true),
                        chars,
                    )?)),
                    layout,
                )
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
                Some(Box::new(build_meta(pattern, &ends.rewrite_eol(), chars)?))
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
    chars: bool,
) -> Result<Choice, BuildError> {
    // 0. A start-anchored run of ASCII classes, before the class cap below
    //    sends `[A-Z]` to the regex engine.
    if !case_insensitive && let Some(shape) = start_class_run(hir) {
        let descriptor = Descriptor {
            tier: tier_for_shape(&shape),
            reason: shape_reason(&shape),
            hint: "",
        };
        return Ok((Plan::Shape(shape), descriptor, None));
    }

    // 0b. A chain of ASCII class runs that ends the haystack, likewise.
    if !case_insensitive && let Some(chain) = end_chain(hir) {
        let regex = build_meta(pattern, engine, chars)?;
        let shape = ShapeOp::EndRun(Box::new(EndRun::new(chain, regex)));
        let descriptor = Descriptor {
            tier: tier_for_shape(&shape),
            reason: shape_reason(&shape),
            hint: "",
        };
        return Ok((Plan::Shape(shape), descriptor, None));
    }

    // 1. Hard rejection: any feature we can't safely reduce.
    if let Some((reason, hint)) = hard_reject(hir) {
        let (plan, descriptor) = meta_plan(pattern, engine, chars, reason, hint)?;
        return Ok((plan, descriptor, None));
    }

    // 2. Single-pattern simple shape (skipped when case-insensitive --
    //    memchr/memmem can't fold case. We route those through a
    //    one-literal folded set below instead).
    if !case_insensitive && let Some(shape) = try_simple_shape(hir) {
        let descriptor = Descriptor {
            tier: tier_for_shape(&shape),
            reason: shape_reason(&shape),
            hint: "",
        };
        return Ok((Plan::Shape(shape), descriptor, None));
    }

    // 3. Top-level alternation of literals (and Concat-wrapped
    //    anchored alternation: `^(?:foo|bar)$`).
    if let Some(set) = try_literal_alternation(hir, case_insensitive)
        && let Some(choice) = set_plan(pattern, engine, chars, set, "literal-only:alternation")?
    {
        return Ok(choice);
    }

    // 4. A single literal that folds, by the flag or by its own classes.
    //    The Shape tier above has every single literal that doesn't.
    if let Some(set) = try_single_folded_literal(hir, case_insensitive)
        && let Some(choice) =
            set_plan(pattern, engine, chars, set, "literal-only:case-insensitive")?
    {
        return Ok(choice);
    }

    // 5. Extractor fallback: literals are exact and finite.
    if let Some((anchor, literals)) = try_extractor_fallback(hir)
        && let Some(choice) = set_plan(
            pattern,
            engine,
            chars,
            (anchor, literals, case_insensitive),
            "literal-only:extracted",
        )?
    {
        return Ok(choice);
    }

    // 6. Fall through to the meta engine.
    let (plan, descriptor) = meta_plan(
        pattern,
        engine,
        chars,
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
    chars: bool,
    (anchor, literals, fold): (Anchor, Vec<Vec<u8>>, bool),
    reason: &'static str,
) -> Result<Option<Choice>, BuildError> {
    let descriptor = Descriptor {
        tier: Tier::LiteralSet,
        reason,
        hint: "",
    };
    let (scan, start) = match anchor {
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
            let plan = Plan::Meta(Box::new(build_meta(pattern, engine, chars)?));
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

/// A literal plan, or a regex plan whose hits `literal_hits` finds by
/// literal, finds a hit with no regex. Groups past group 0 need the engine,
/// built once here and run only on a hit.
fn groups(
    pattern: &str,
    plan: &Plan,
    literal_hits: bool,
    hir: &Hir,
    engine: &Hir,
    chars: bool,
) -> Result<Groups, BuildError> {
    if let Plan::Meta(r) = plan
        && !literal_hits
    {
        return Ok(Groups {
            info: r.group_info().clone(),
            anchored: None,
        });
    }
    if hir.properties().explicit_captures_len() == 0 {
        return Ok(Groups {
            info: group_info(pattern, [None])?,
            anchored: None,
        });
    }
    let r = build_meta(pattern, engine, chars)?;
    Ok(Groups {
        info: r.group_info().clone(),
        anchored: Some(Box::new(r)),
    })
}

/// A one-pattern group table from its names in group order. A name used
/// twice keeps only its last group, the one fancy-regex reads it as.
fn group_info<'a>(
    pattern: &str,
    names: impl IntoIterator<Item = Option<&'a str>>,
) -> Result<GroupInfo, BuildError> {
    let given: Vec<Option<&str>> = names.into_iter().collect();
    let names: Vec<Option<&str>> = given
        .iter()
        .enumerate()
        .map(|(i, name)| name.filter(|n| !given[i + 1..].contains(&Some(*n))))
        .collect();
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
    let build = |text: &str| {
        let text = if opts.crlf {
            Cow::Owned(format!("(?R){text}"))
        } else {
            Cow::Borrowed(text)
        };
        let mut builder = fancy_regex::RegexBuilder::new(&text);
        builder
            .case_insensitive(opts.case_insensitive)
            .backtrack_limit(SEARCH_BACKTRACKS);
        builder.build().ok()
    };
    let Some(r) = build(java_end_text.as_deref().unwrap_or(&text)) else {
        return Ok(None);
    };
    let info = group_info(pattern, r.capture_names())?;
    // `\K` anywhere moves the reported start, so no length is claimed.
    let non_empty = fancy_regex::Expr::parse_tree(&text).is_ok_and(|tree| {
        !tree
            .expr
            .has_descendant_or_self(|e| matches!(e, fancy_regex::Expr::KeepOut))
            && min_len(&tree.expr) > 0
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
    Ok(Some(Classified {
        plan: Plan::Backtrack(Box::new(backtrack)),
        descriptor: Descriptor {
            tier: Tier::Backtracking,
            reason: "backtracking",
            hint: "rewrite the pattern without lookaround or backreferences \
                   to reach the Regex tier",
        },
        groups: Groups {
            info,
            anchored: None,
        },
        java_empty: opts.java_empty_matches,
        non_empty,
        boundary_safe: false,
    }))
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
                    "bound the quantifier (e.g. {1,64}) so literal extraction \
                     can yield finite exact prefixes, or accept the Regex tier",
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
        n if n <= 3 => SmallByteSet::new(&bytes).map(ShapeOp::ByteSet),
        _ => None,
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

/// A class, as its ASCII members in bits.
struct Members {
    ascii: u128,
    /// A member lies past ASCII.
    wide: bool,
}

/// A class or an ASCII byte, repeated.
struct Repeat {
    class: Members,
    min: usize,
    /// `None` is unbounded.
    max: Option<usize>,
}

/// The ASCII members of `cls`, and whether any member lies past ASCII.
fn class_members(cls: &Class) -> Members {
    let ranges: Vec<(u32, u32)> = match cls {
        Class::Bytes(b) => b
            .iter()
            .map(|r| (r.start().into(), r.end().into()))
            .collect(),
        Class::Unicode(u) => u
            .iter()
            .map(|r| (r.start().into(), r.end().into()))
            .collect(),
    };
    ranges.into_iter().fold(
        Members {
            ascii: 0,
            wide: false,
        },
        |all, (lo, hi)| Members {
            ascii: all.ascii | ascii_mask(lo, hi.min(127)).unwrap_or(0),
            wide: all.wide || hi > 127,
        },
    )
}

/// The members of `hir` when it is a class or an ASCII byte.
fn members(hir: &Hir) -> Option<Members> {
    match hir.kind() {
        HirKind::Class(cls) => Some(class_members(cls)),
        HirKind::Literal(Literal(bytes)) => match **bytes {
            [b] => Some(Members {
                ascii: ascii_mask(b.into(), b.into())?,
                wide: false,
            }),
            _ => None,
        },
        _ => None,
    }
}

/// `hir` when it is a class or an ASCII byte repeated.
fn repeat_of(hir: &Hir) -> Option<Repeat> {
    let HirKind::Repetition(r) = hir.kind() else {
        return None;
    };
    Some(Repeat {
        class: members(&r.sub)?,
        min: usize::try_from(r.min).ok()?,
        max: r.max.map(usize::try_from).transpose().ok()?,
    })
}

/// `[lead]+ fixed bytes [last]+ $` with every class inside the last and no
/// capture: a chain of ASCII class runs that [`EndRun`] finds from the end.
/// The lead is an unbounded run that shares no byte with what follows it.
/// The fixed bytes are read as a start-class run is.
fn end_chain(hir: &Hir) -> Option<Chain> {
    let HirKind::Concat(parts) = hir.kind() else {
        return None;
    };
    let (false, body, true) = strip_anchors(parts)? else {
        return None;
    };
    let (last, before) = body.split_last()?;
    let tail = repeat_of(last)?;
    if tail.min == 0 || tail.max.is_some() {
        return None;
    }
    let lead = before
        .first()
        .and_then(repeat_of)
        .filter(|run| run.max.is_none() && run.min > 0);
    let mut rest: Vec<u128> = Vec::new();
    let (mut has_class, mut wide) = (false, false);
    for part in &before[usize::from(lead.is_some())..] {
        push_masks(part, &mut rest, &mut has_class, &mut wide)?;
    }
    let inside = |m: &Members| m.ascii & !tail.class.ascii == 0 && (tail.class.wide || !m.wide);
    let fixed = Members {
        ascii: rest.iter().fold(0, |all, mask| all | mask),
        wide,
    };
    // The lead ends where the next class starts: the first fixed byte, or the last run.
    let next = rest.first().copied().unwrap_or(tail.class.ascii);
    if !inside(&fixed)
        || lead
            .as_ref()
            .is_some_and(|l| !inside(&l.class) || l.class.ascii & next != 0)
    {
        return None;
    }
    Some(Chain {
        tail: ByteClass::new(tail.class.ascii),
        wide: tail.class.wide,
        tail_min: tail.min,
        lead: lead.map(|run| Lead {
            class: ByteClass::new(run.class.ascii),
            min: run.min,
        }),
        rest: rest.into_iter().map(ByteClass::new).collect(),
    })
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

/// Split a `Concat` into `(has_start_anchor, body, has_end_anchor)`.
///
/// Returns `None` if the parts aren't "optional ^ + body + optional $",
/// such as disjoint literals inside the Concat that can't be joined.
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
    if branches.is_empty() {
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

    if literals.len() < 2 || literals.len() > LITERAL_SET_CAP {
        return None;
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
    let anchor = anchor_of(start, end);
    if body.len() == 1 {
        Some((anchor, &body[0]))
    } else {
        // Multi-element body -- synthesise a Concat representation by
        // returning None. The caller can route through the extractor
        // fallback instead.
        None
    }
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
    chars: bool,
    reason: &'static str,
    hint: &'static str,
) -> Result<(Plan, Descriptor), BuildError> {
    let meta = build_meta(pattern, engine, chars)?;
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
    let HirKind::Concat(parts) = hir.kind() else {
        return false;
    };
    if has_literals(hir, ExtractKind::Prefix) || has_literals(hir, ExtractKind::Suffix) {
        return false;
    }
    (1..parts.len()).any(|at| has_literals(&Hir::concat(parts[at..].to_vec()), ExtractKind::Prefix))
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

/// `utf8_empty(false)` puts empty matches at every byte, as the regex
/// crate's bytes API does. With `chars` they fall between characters alone,
/// as in a language that matches strings of characters.
fn build_meta(pattern: &str, hir: &Hir, chars: bool) -> Result<CachedRegex, BuildError> {
    let props = hir.properties();
    // `None` isn't "never matches": `(fail)?` gives it and matches empty.
    let shortest = props.minimum_len().unwrap_or(0);
    let once = props.look_set_prefix().contains(Look::Start)
        || props.look_set_suffix().contains(Look::End);
    let by_inner = goes_by_inner_literal(hir);
    let config = meta::Config::new()
        .utf8_empty(chars)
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
            let owned = Arc::new(hir.clone());
            let nfa = Arc::clone(&owned);
            (
                move |config| meta(&owned, config),
                move |compiler: &mut thompson::Compiler| compiler.build_from_hir(&nfa).ok(),
            )
        },
        move |regex, next| {
            CachedRegex::new(regex)
                .shortest(shortest)
                .once(once)
                .by_inner(by_inner)
                .next(next)
        },
    )
    .map_err(|e| BuildError::Compile {
        pattern: pattern.to_string(),
        source: e,
        hint: "shorten the pattern, or replace a large bounded repetition such as \
               `\\w{5000}` with `\\w+` or a length check",
    })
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

/// The reason's prefix is the tier the op lands on: `byte:` or `literal:`.
fn shape_reason(shape: &ShapeOp) -> &'static str {
    let byte = tier_for_shape(shape) == Tier::Byte;
    match shape {
        ShapeOp::ContainsByte(_) => "byte:contains",
        ShapeOp::ByteSet(_) => "byte:set",
        ShapeOp::StartClasses(_) => "byte:start-classes",
        ShapeOp::EndRun(_) => "byte:end-run",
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
        ShapeOp::ContainsByte(_)
        | ShapeOp::ByteSet(_)
        | ShapeOp::StartClasses(_)
        | ShapeOp::EndRun(_) => Tier::Byte,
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
