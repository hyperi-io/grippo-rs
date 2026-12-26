// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/written.rs
// Purpose:   Where the tokens a layer wrote sit in the text it handed on
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Where the tokens written so far sit in the latest text, so a later layer
//! reads each as one character, as the value it replaced was to a reader.

use std::ops::Range;

/// The tokens a run of passes wrote, and where they sit in the latest text.
///
/// A pass records each value it replaces with [`Written::wrote`] and, once
/// its text is built, [`Written::settle`] moves the spans to where they sit
/// in that text. A span a later edit overlaps is gone, the edit's own
/// replacement standing in its place.
#[derive(Debug, Default, Clone)]
pub(super) struct Written {
    /// Tokens written, one a value.
    pub count: usize,
    /// The tokens of the latest text, in order and apart.
    pub spans: Vec<Range<usize>>,
    /// Values a `LogFp` exemption left in the latest text, each with its
    /// report row, until the call's tokens are known.
    pub held: Vec<Held>,
    /// The report rows of held values a later edit masked, each still left
    /// by its own rule.
    pub spent: Vec<usize>,
    /// What the call's shadow stands in for, each where it sits in the latest
    /// text and its bytes in the text read. A code an edit covers went into
    /// the mask, and the part an edit leaves of one stands for all of it.
    pub codes: Vec<(Range<usize>, Range<usize>)>,
    /// The pass in progress: each input range replaced, and what replaced it
    /// in the pass's output, both in order.
    edits: Vec<(Range<usize>, Range<usize>)>,
}

/// A value an exemption left, and the report row it counts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Held {
    pub span: Range<usize>,
    pub row: usize,
}

impl Written {
    /// No tokens yet, and `held` left by exemptions.
    pub fn holding(held: Vec<Held>) -> Self {
        Self {
            held,
            ..Self::default()
        }
    }

    /// A token: input `from` replaced by output `to`.
    pub fn wrote(&mut self, from: Range<usize>, to: Range<usize>) {
        self.count += 1;
        self.edits.push((from, to));
    }

    /// Input `from` dropped, with no token, at output `at`.
    pub fn cut(&mut self, from: Range<usize>, at: usize) {
        self.edits.push((from, at..at));
    }

    /// Where input `at` sits in the output of the pass in progress, one inside a token after it.
    pub fn placed(&self, at: usize) -> usize {
        let after = self.edits.partition_point(|(from, _)| from.start < at);
        let last = after.checked_sub(1).map(|last| &self.edits[last]);
        last.map_or(at, |(from, to)| to.end + at.saturating_sub(from.end))
    }

    /// Hold `span`, left by an exemption on report row `row`. A value held
    /// twice counts once, from [`Written::tidy`].
    pub fn hold(&mut self, span: Range<usize>, row: usize) {
        self.held.push(Held { span, row });
    }

    /// Sort the held values by place and drop each held twice.
    pub fn tidy(&mut self) {
        self.held.sort_unstable_by(|a, b| {
            (a.span.start, a.span.end, a.row).cmp(&(b.span.start, b.span.end, b.row))
        });
        self.held.dedup();
    }

    /// Carry the spans through the pass's edits, and start the next pass. A
    /// held value an edit overlaps was masked, and is spent.
    #[inline]
    pub fn settle(&mut self) {
        if !self.edits.is_empty() {
            self.settle_edits();
        }
    }

    fn settle_edits(&mut self) {
        self.tidy();
        let (edits, spent) = (&self.edits, &mut self.spent);
        self.held.retain_mut(|h| {
            let Some(span) = moved(edits, &h.span) else {
                spent.push(h.row);
                return false;
            };
            h.span = span;
            true
        });
        let mut split = Vec::new();
        self.codes.retain_mut(|(span, code)| {
            if let Some(to) = moved(edits, span) {
                *span = to;
                return true;
            }
            let (mut at, end) = (span.start, span.end..span.end);
            let i = edits.partition_point(|(from, _)| from.end <= at);
            let cuts = edits[i..].iter().map(|(from, _)| from);
            for cut in cuts.take_while(|cut| cut.start < span.end).chain([&end]) {
                if at < cut.start
                    && let Some(left) = moved(edits, &(at..cut.start))
                {
                    let rest = code.end..code.end;
                    split.push((left, std::mem::replace(code, rest)));
                }
                at = cut.end;
            }
            false
        });
        if !split.is_empty() {
            self.codes.append(&mut split);
            self.codes.sort_by_key(|(span, _)| (span.start, span.end));
        }
        let mut out = Vec::with_capacity(self.spans.len() + self.edits.len());
        let mut edits = std::mem::take(&mut self.edits).into_iter().peekable();
        // The input and output ends of the last edit taken, which every later
        // place moves by.
        let mut last = (0, 0);
        for span in std::mem::take(&mut self.spans) {
            while let Some((from, to)) = edits.next_if(|(from, _)| from.end <= span.start) {
                last = (from.end, to.end);
                if !to.is_empty() {
                    out.push(to);
                }
            }
            if edits.peek().is_some_and(|(from, _)| from.start < span.end) {
                continue;
            }
            out.push(span.start - last.0 + last.1..span.end - last.0 + last.1);
        }
        out.extend(edits.map(|(_, to)| to).filter(|to| !to.is_empty()));
        self.spans = out;
    }
}

/// Where `span` sits once `edits`, sorted and apart, are made. `None` when one overlaps it.
fn moved(edits: &[(Range<usize>, Range<usize>)], span: &Range<usize>) -> Option<Range<usize>> {
    let i = edits.partition_point(|(from, _)| from.end <= span.start);
    if edits.get(i).is_some_and(|(from, _)| from.start < span.end) {
        return None;
    }
    let (end, to) = i
        .checked_sub(1)
        .map_or((0, 0), |i| (edits[i].0.end, edits[i].1.end));
    Some(span.start - end + to..span.end - end + to)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A span before, between, after and under the edits moves or goes.
    #[test]
    fn spans_follow_the_edits_that_replace_text_around_them() {
        let mut w = Written {
            spans: vec![0..2, 5..7, 10..12, 20..22],
            ..Written::default()
        };
        for span in [16..18, 4..5, 9..10] {
            w.hold(span, 1);
        }
        w.hold(4..5, 1);
        // A dropped code is an empty place: at an edit's end it follows the
        // edit, and inside one it goes.
        w.codes = vec![
            (1..2, 1..2),
            (3..4, 3..4),
            (4..4, 30..32),
            (10..10, 20..25),
            (12..13, 12..13),
        ];
        // Input 3..4 grows to 3..9, 9..11 (under the span 10..12) becomes 14..15.
        w.wrote(3..4, 3..9);
        w.wrote(9..11, 14..15);
        w.cut(15..16, 19);
        w.settle();
        assert_eq!(w.spans, [0..2, 3..9, 10..12, 14..15, 23..25]);
        let held: Vec<_> = w.held.iter().map(|h| h.span.clone()).collect();
        assert_eq!(held, [9..10, 19..21]);
        assert_eq!(w.spent, [1]);
        assert_eq!(w.codes, [(1..2, 1..2), (9..9, 30..32), (16..17, 12..13)]);
        assert_eq!(w.count, 2);
        w.settle();
        assert_eq!(w.spans, [0..2, 3..9, 10..12, 14..15, 23..25]);
    }
}
