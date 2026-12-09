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
            let i = edits.partition_point(|(from, _)| from.end <= h.span.start);
            if edits
                .get(i)
                .is_some_and(|(from, _)| from.start < h.span.end)
            {
                spent.push(h.row);
                return false;
            }
            let (end, to) = i
                .checked_sub(1)
                .map_or((0, 0), |i| (edits[i].0.end, edits[i].1.end));
            h.span = h.span.start - end + to..h.span.end - end + to;
            true
        });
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
        // Input 3..4 grows to 3..9, 9..11 (under the span 10..12) becomes 14..15.
        w.wrote(3..4, 3..9);
        w.wrote(9..11, 14..15);
        w.cut(15..16, 19);
        w.settle();
        assert_eq!(w.spans, [0..2, 3..9, 10..12, 14..15, 23..25]);
        let held: Vec<_> = w.held.iter().map(|h| h.span.clone()).collect();
        assert_eq!(held, [9..10, 19..21]);
        assert_eq!(w.spent, [1]);
        assert_eq!(w.count, 2);
        w.settle();
        assert_eq!(w.spans, [0..2, 3..9, 10..12, 14..15, 23..25]);
    }
}
