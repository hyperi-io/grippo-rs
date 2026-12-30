// Project:   grippo
// File:      crates/grippo/src/sub/field/field/edge.rs
// Purpose:   The lookarounds of the upstream grok fields, as checks on the bytes beside a match
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The upstream grok library writes some fields with a lookaround on the byte
//! or two beside a match. A field regex here writes the same lookaround, and
//! each one the linear engine can't run is an [`Edge`]: the scans make the
//! check, and grok's expansion marks where it sits.

use std::borrow::Cow;
use std::ops::Range;

use memchr::memchr3;

use crate::sub::core::dialect::{Dialect, posix_end};

/// A zero-width check on the bytes beside a position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Edge {
    /// `(?<![0-9])`.
    NoDigitBefore,
    /// `(?![0-9])`.
    NoDigitAfter,
    /// `(?<![0-9.+-])`.
    NoNumberBefore,
    /// `(?<!\\)`.
    NoBackslashBefore,
    /// Text comes next, or none came before, written as `(?:\A|(?!\z))`.
    TextToCome,
    /// No `:` before with a hex digit or `:` before that, and no `.` before
    /// with a hex digit before that: nothing that would extend an IPv6 address.
    Ipv6Before,
    /// [`Edge::Ipv6Before`] on the bytes after.
    Ipv6After,
    /// No digit before, no `.` or `_` before with a digit before that, and no
    /// `+` or `~` before with a letter or digit before that.
    #[cfg(feature = "semver")]
    SemverBefore,
    /// Nothing after that a longer version would hold: a letter, a digit, `+`,
    /// `-` or `~`, a `.` before a letter, a digit or `-`, or a `_` before a digit.
    #[cfg(feature = "semver")]
    SemverAfter,
}

/// Every check.
const ALL: &[Edge] = &[
    Edge::NoDigitBefore,
    Edge::NoDigitAfter,
    Edge::NoNumberBefore,
    Edge::NoBackslashBefore,
    Edge::TextToCome,
    Edge::Ipv6Before,
    Edge::Ipv6After,
    #[cfg(feature = "semver")]
    Edge::SemverBefore,
    #[cfg(feature = "semver")]
    Edge::SemverAfter,
];

impl Edge {
    /// Whether the check holds at `at` in `h`.
    #[must_use]
    pub fn holds(self, h: &[u8], at: usize) -> bool {
        let before = |back: usize| {
            debug_assert!(back >= 1, "a backward read stays below `at`");
            at.checked_sub(back).and_then(|i| h.get(i)).copied()
        };
        let after = |ahead: usize| {
            let at = at.saturating_add(ahead);
            super::touched(h, at.saturating_add(1));
            h.get(at).copied()
        };
        let extends = |side: Option<u8>, far: Option<u8>| match side {
            Some(b':') => far.is_some_and(|b| b.is_ascii_hexdigit() || b == b':'),
            Some(b'.') => far.is_some_and(|b| b.is_ascii_hexdigit()),
            _ => false,
        };
        match self {
            Self::NoDigitBefore => !before(1).is_some_and(|b| b.is_ascii_digit()),
            Self::NoDigitAfter => !after(0).is_some_and(|b| b.is_ascii_digit()),
            Self::NoNumberBefore => {
                !before(1).is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'+' | b'-'))
            }
            Self::NoBackslashBefore => before(1) != Some(b'\\'),
            Self::TextToCome => at == 0 || after(0).is_some(),
            Self::Ipv6Before => !extends(before(1), before(2)),
            Self::Ipv6After => !extends(after(0), after(1)),
            #[cfg(feature = "semver")]
            Self::SemverBefore => match before(1) {
                Some(b'.' | b'_') => !before(2).is_some_and(|b| b.is_ascii_digit()),
                Some(b'+' | b'~') => !before(2).is_some_and(|b| b.is_ascii_alphanumeric()),
                b => !b.is_some_and(|b| b.is_ascii_digit()),
            },
            #[cfg(feature = "semver")]
            Self::SemverAfter => match after(0) {
                Some(b'.') => !after(1).is_some_and(|b| b.is_ascii_alphanumeric() || b == b'-'),
                Some(b'_') => !after(1).is_some_and(|b| b.is_ascii_digit()),
                Some(b) => !b.is_ascii_alphanumeric() && !matches!(b, b'+' | b'-' | b'~'),
                None => true,
            },
        }
    }

    /// Whether the check reads the bytes before its position.
    #[must_use]
    pub const fn looks_back(self) -> bool {
        #[cfg(feature = "semver")]
        if matches!(self, Self::SemverBefore) {
            return true;
        }
        matches!(
            self,
            Self::NoDigitBefore | Self::NoNumberBefore | Self::NoBackslashBefore | Self::Ipv6Before
        )
    }

    /// The lookaround, as a field regex writes it.
    #[must_use]
    pub const fn lookaround(self) -> &'static str {
        match self {
            Self::NoDigitBefore => no_digit_before!(),
            Self::NoDigitAfter => no_digit_after!(),
            Self::NoNumberBefore => no_number_before!(),
            Self::NoBackslashBefore => r"(?<!\\)",
            Self::TextToCome => r"(?:\A|(?!\z))",
            Self::Ipv6Before => ipv6_before!(),
            Self::Ipv6After => ipv6_after!(),
            #[cfg(feature = "semver")]
            Self::SemverBefore => semver_before!(),
            #[cfg(feature = "semver")]
            Self::SemverAfter => semver_after!(),
        }
    }

    /// The check whose lookaround starts `text`, and the lookaround's length.
    #[must_use]
    pub fn at_start(text: &str) -> Option<(Self, usize)> {
        ALL.iter()
            .copied()
            .find(|e| text.starts_with(e.lookaround()))
            .map(|e| (e, e.lookaround().len()))
    }

    /// `regex` with every check's lookaround taken out: a regex the linear
    /// engine and its DFAs build, which matches wherever `regex` does and more.
    #[must_use]
    pub fn relaxed(regex: &str) -> Cow<'_, str> {
        if !regex.contains("(?<!") && !regex.contains("(?!") {
            return Cow::Borrowed(regex);
        }
        let mut out = String::with_capacity(regex.len());
        let mut from = 0;
        for (_, at) in checks(regex) {
            out.push_str(&regex[from..at.start]);
            // A quantifier, which `(?x)` lets a space or a comment precede, keeps an atom to repeat.
            let next = regex[at.end..].trim_start();
            if next.starts_with(['*', '+', '?', '{', '#']) {
                out.push_str("(?:)");
            }
            from = at.end;
        }
        out.push_str(&regex[from..]);
        Cow::Owned(out)
    }
}

/// Each check `regex` makes and where its lookaround sits. The same text in a class or after a
/// `\` is characters to match.
pub(super) fn checks(regex: &str) -> impl Iterator<Item = (Edge, Range<usize>)> {
    let (mut at, mut class) = (0, 0_usize);
    std::iter::from_fn(move || {
        loop {
            // Only an escape, a bracket and, outside a class, a group change the reading.
            let third = if class == 0 { b'(' } else { b']' };
            at += memchr3(b'\\', b'[', third, &regex.as_bytes()[at..])?;
            let rest = &regex[at..];
            let copied = verbatim(rest, &mut class, Dialect::Rust);
            let start = at;
            if copied == 0
                && let Some((edge, len)) = Edge::at_start(rest)
            {
                at += len;
                return Some((edge, start..at));
            }
            at += copied.max(1);
        }
    })
}

/// The length of the escape or class text `rest` starts with, which a scan
/// for references copies as it is, with `class` the depth of the class `rest`
/// starts in, kept up to date. 0 where `rest` starts outside both. A PCRE class
/// holds no other but a `[:name:]`.
pub(in crate::sub) fn verbatim(rest: &str, class: &mut usize, dialect: Dialect) -> usize {
    let Some(c) = rest.chars().next() else {
        return 0;
    };
    if c == '\\' {
        return 1 + rest[1..].chars().next().map_or(0, char::len_utf8);
    }
    if dialect == Dialect::Pcre && c == '[' && *class > 0 {
        let name = posix_end(rest).filter(|_| rest.starts_with("[:"));
        return name.map_or(1, |end| end + 4);
    }
    if c != '[' {
        let copied = if *class > 0 { c.len_utf8() } else { 0 };
        *class = class.saturating_sub(usize::from(c == ']'));
        return copied;
    }
    *class += 1;
    // A `]` first in a class, or after `^`, is the bracket itself.
    1 + ["^]", "^", "]"]
        .into_iter()
        .find(|lead| rest[1..].starts_with(lead))
        .map_or(0, str::len)
}

/// A field regex's checks, by where they sit: at its start, at its end, or
/// inside one branch.
#[derive(Debug, Clone, Default)]
pub struct Edges {
    /// Checks every match makes at its start.
    pub start: Vec<Edge>,
    /// Checks every match makes at its end.
    pub end: Vec<Edge>,
    /// Checks only some branches make. A branch's check sits where the field
    /// starts or ends.
    pub inner: Vec<Edge>,
}

impl Edges {
    /// The checks in `regex`, a field's.
    pub fn of(regex: &str) -> Self {
        let mut edges = Self::default();
        for (edge, at) in checks(regex) {
            let whole = if edge.looks_back() {
                at.start == 0
            } else {
                at.end == regex.len()
            };
            match (whole, edge.looks_back()) {
                (true, true) => edges.start.push(edge),
                (true, false) => edges.end.push(edge),
                (false, _) => edges.inner.push(edge),
            }
        }
        edges
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lookaround_reads_back_as_its_check() {
        for &edge in ALL {
            let text = format!("{}x", edge.lookaround());
            assert_eq!(Edge::at_start(&text), Some((edge, text.len() - 1)));
        }
        assert_eq!(Edge::at_start("(?<![a-z])"), None);
        assert_eq!(
            Edge::relaxed("(?<![0-9])a(?<![a-z])b(?![0-9])"),
            "a(?<![a-z])b"
        );
    }

    #[test]
    fn a_relaxed_regex_matches_what_the_regex_does() {
        for (regex, text) in [
            (r"^a(?:\A|(?!\z)){2}b$", "ab"),
            (r"^a(?![0-9])*b$", "ab"),
            (r"^(?![0-9])?ab$", "ab"),
            (r"(?x)^a(?![0-9]) {2}b$", "ab"),
            ("(?x)^a(?![0-9])# twice\n{2}b$", "ab"),
        ] {
            let relaxed = Edge::relaxed(regex);
            let built = regex::Regex::new(&relaxed);
            assert!(built.is_ok_and(|r| r.is_match(text)), "{regex}: {relaxed}");
        }
    }

    #[test]
    fn a_check_past_the_end_reads_nothing_after() {
        for &edge in ALL {
            for at in [usize::MAX - 1, usize::MAX] {
                let want = edge != Edge::TextToCome;
                assert_eq!(edge.holds(b":a", at), want, "{edge:?} at {at}");
            }
        }
    }

    #[test]
    fn a_check_looks_back_where_the_bytes_before_decide_it() {
        for &edge in ALL {
            let mut decides = false;
            for before in 0..=0x7f_u8 {
                for beside in *b"1a." {
                    let holds = |far| edge.holds(&[far, before, b'x'], 2);
                    decides |= holds(beside) != holds(b' ') || holds(b' ') != edge.holds(b"  x", 2);
                }
            }
            assert_eq!(edge.looks_back(), decides, "{edge:?}");
        }
    }

    #[test]
    fn the_ipv6_checks_read_both_bytes_beside() {
        let h = b"1::2::3 a.b 2001:db8::1. x";
        assert!(!Edge::Ipv6After.holds(h, 4));
        assert!(!Edge::Ipv6Before.holds(h, 6));
        assert!(Edge::Ipv6After.holds(h, 23));
        assert!(Edge::Ipv6Before.holds(h, 0));
        assert!(Edge::Ipv6Before.holds(h, 1));
    }

    #[test]
    fn a_field_regex_says_where_its_checks_sit() {
        let edges = Edges::of(super::super::field("IPV4").unwrap().regex);
        assert_eq!(edges.start, [Edge::NoDigitBefore]);
        assert_eq!(edges.end, [Edge::NoDigitAfter]);
        assert_eq!(edges.inner, []);
        let ip = Edges::of(super::super::field("IP").unwrap().regex);
        assert_eq!(ip.inner, [Edge::NoDigitBefore, Edge::NoDigitAfter]);
        assert_eq!(Edges::of(r"a(?:\A|(?!\z))").end, [Edge::TextToCome]);
    }

    #[test]
    fn a_field_lists_its_edges_in_the_order_its_regex_writes_them() {
        let field = |name| super::super::field(name).unwrap();
        assert_eq!(
            field("IPV4").edges(),
            [Edge::NoDigitBefore, Edge::NoDigitAfter]
        );
        assert_eq!(
            field("IP").edges(),
            [Edge::NoDigitBefore, Edge::NoDigitAfter]
        );
        assert_eq!(field("GREEDYDATA").edges(), []);
    }
}
