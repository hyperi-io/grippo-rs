// Project:   grippo
// File:      crates/grippo/src/sub/plan/plan/capture.rs
// Purpose:   Sinks the driver puts between a parser and the caller: capture, promote, budget
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A parser writes to the caller's sink. The driver steps in between only
//! when the next hop reads values ([`Capture`]) or the input is a value its
//! parser had to rewrite, which the fields below it can't borrow from
//! ([`Promote`]).

use std::borrow::Cow;
use std::cell::{Cell, RefCell};

use crate::sub::core::number::{Number, NumberText};
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint, PrefixStack, Scope, SinkMark};
use crate::sub::signature::signature::SignatureSet;

/// Room a capture of every value starts with.
const KEPT: usize = 16;

/// The most empty buffers a [`GotPool`] holds, and the most values one may have
/// room for when it goes back.
const POOLED: usize = 8;
pub(super) const POOLED_ROOM: usize = 128;

/// What keeping one value for the next hop is charged, on top of any copy,
/// so a flood of tiny values draws on the budget too.
const VALUE_COST: usize = 8;

/// The byte budget and its latch. A `Cell`, so a sink adapter can charge a
/// copy while the executor holds its own state.
///
/// It holds a second allowance of the same size for body detection, so a
/// detection never spends what the chain needs. [`Budget::swap`] puts the
/// other one in use.
#[derive(Debug)]
pub(super) struct Budget {
    left: Cell<usize>,
    spent: Cell<bool>,
    /// The allowance not in use: detection's while the chain charges, the
    /// chain's while a detection does.
    held: Cell<(usize, bool)>,
    /// What the promotes charged the allowance in use for copies, less what a
    /// failed attempt gave back.
    copied: Cell<usize>,
    /// The held allowance's.
    held_copied: Cell<usize>,
}

impl Budget {
    pub(super) const fn new(bytes: usize) -> Self {
        Self {
            left: Cell::new(bytes),
            spent: Cell::new(false),
            held: Cell::new((bytes, false)),
            copied: Cell::new(0),
            held_copied: Cell::new(0),
        }
    }

    /// Put the held allowance in use and hold the one that was.
    pub(super) fn swap(&self) {
        let (left, spent) = self.held.replace((self.left.get(), self.spent.get()));
        self.left.set(left);
        self.spent.set(spent);
        self.copied.swap(&self.held_copied);
    }

    pub(super) const fn is_spent(&self) -> bool {
        self.spent.get()
    }

    /// Add `bytes` to the allowance in use, and to the held one too when
    /// `both`, each unless it has run out. The chain's decoding is new input
    /// for a detection below it, but a detection's decoding must not give the
    /// chain more room than it has with detection off.
    pub(super) fn credit(&self, bytes: usize, both: bool) {
        if !self.spent.get() {
            self.left.set(self.left.get().saturating_add(bytes));
        }
        let (left, spent) = self.held.get();
        if both && !spent {
            self.held.set((left.saturating_add(bytes), spent));
        }
    }

    /// Take `bytes` off the budget. `false` once it has run out, for good.
    pub(super) fn charge(&self, bytes: usize) -> bool {
        if self.spent.get() {
            return false;
        }
        match self.left.get().checked_sub(bytes) {
            Some(left) => self.left.set(left),
            None => self.spent.set(true),
        }
        !self.spent.get()
    }

    /// [`Budget::charge`] for a copy a promote makes, counted so a failed
    /// attempt can give it back.
    pub(super) fn charge_copy(&self, bytes: usize) -> bool {
        let charged = self.charge(bytes);
        if charged {
            self.copied.set(self.copied.get().saturating_add(bytes));
        }
        charged
    }

    /// What the promotes have charged for copies, to hand to
    /// [`Budget::refund_copies`] when an attempt fails.
    pub(super) const fn copied(&self) -> usize {
        self.copied.get()
    }

    /// Give back the copies charged since [`Budget::copied`] read `since`,
    /// because the sink dropped them. An allowance that has run out stays out:
    /// the writes it refused don't come back.
    pub(super) fn refund_copies(&self, since: usize) {
        let back = self.copied.get().saturating_sub(since);
        if back > 0 {
            self.copied.set(since);
            self.credit(back, false);
        }
    }
}

/// A field-name pattern: `*` stands for any run of characters and `?` for one
/// character, and `\*` and `\?` are a literal star and question mark. A name
/// with no wildcard is matched whole.
#[derive(Debug, Clone)]
pub(super) struct Glob {
    /// The whole name, for a pattern with no wildcard.
    literal: Option<String>,
    tokens: Vec<Token>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Byte(u8),
    Star,
    One,
}

impl Glob {
    /// The pattern `pattern`, its escapes read.
    pub(super) fn new(pattern: &str) -> Self {
        if !Self::is_wild(pattern) {
            return Self::literal(Self::unescape(pattern).into_owned());
        }
        let bytes = pattern.as_bytes();
        let mut tokens = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while at < bytes.len() {
            match bytes[at] {
                b'\\' if matches!(bytes.get(at + 1), Some(b'*' | b'?')) => {
                    tokens.push(Token::Byte(bytes[at + 1]));
                    at += 1;
                }
                b'*' => tokens.push(Token::Star),
                b'?' => tokens.push(Token::One),
                byte => tokens.push(Token::Byte(byte)),
            }
            at += 1;
        }
        Self {
            literal: None,
            tokens,
        }
    }

    /// A pattern that matches `name` and nothing else.
    pub(super) const fn literal(name: String) -> Self {
        Self {
            literal: Some(name),
            tokens: Vec::new(),
        }
    }

    /// Whether `pattern` has a `*` or `?` that no backslash escapes, so it
    /// reads many values.
    pub(super) fn is_wild(pattern: &str) -> bool {
        let bytes = pattern.as_bytes();
        bytes
            .iter()
            .enumerate()
            .any(|(at, &byte)| matches!(byte, b'*' | b'?') && (at == 0 || bytes[at - 1] != b'\\'))
    }

    /// `pattern` with `\*` and `\?` read as `*` and `?`.
    pub(super) fn unescape(pattern: &str) -> Cow<'_, str> {
        if pattern.contains("\\*") || pattern.contains("\\?") {
            Cow::Owned(pattern.replace("\\*", "*").replace("\\?", "?"))
        } else {
            Cow::Borrowed(pattern)
        }
    }

    pub(super) fn matches(&self, name: &str) -> bool {
        if let Some(literal) = &self.literal {
            return literal == name;
        }
        let text = name.as_bytes();
        // The literal end rules most names out without a walk over a long prefix.
        let tail = self.tokens.iter().rev().map_while(|token| match token {
            Token::Byte(byte) => Some(byte),
            Token::Star | Token::One => None,
        });
        if tail.zip(text.iter().rev()).any(|(want, byte)| want != byte) {
            return false;
        }
        let (mut at, mut seen) = (0, 0);
        let mut star: Option<(usize, usize)> = None;
        while seen < text.len() {
            match self.tokens.get(at) {
                Some(Token::Star) => {
                    star = Some((at, seen));
                    at += 1;
                }
                Some(Token::One) => {
                    at += 1;
                    seen = (seen + scalar_len(text[seen])).min(text.len());
                }
                Some(Token::Byte(byte)) if *byte == text[seen] => {
                    at += 1;
                    seen += 1;
                }
                _ => match star {
                    Some((from, held)) => {
                        let next = (held + scalar_len(text[held])).min(text.len());
                        at = from + 1;
                        seen = next;
                        star = Some((from, next));
                    }
                    None => return false,
                },
            }
        }
        self.tokens[at..].iter().all(|token| *token == Token::Star)
    }
}

/// The bytes of the UTF-8 scalar that starts with `lead`.
const fn scalar_len(lead: u8) -> usize {
    match lead {
        0xF0.. => 4,
        0xE0.. => 3,
        0xC0.. => 2,
        _ => 1,
    }
}

/// What the next hop reads of a parser's output, so the driver keeps it.
#[derive(Debug, Clone, Copy)]
pub(super) enum Want<'p> {
    Nothing,
    /// The first value written under this name.
    Field(&'p str),
    /// Every value written under a name one of these matches.
    Names(&'p [Glob]),
    /// Every value, with or without the field that repeats the body. With
    /// `detect`, only the values a signature in that set could fire on.
    Values {
        body_too: bool,
        detect: Option<&'p SignatureSet>,
    },
}

/// What keeping `value` takes off the budget: [`VALUE_COST`], and its bytes
/// when the capture holds a copy.
const fn cost(value: &FieldValue<'_>) -> usize {
    let copied = match &value.bytes {
        Cow::Borrowed(_) => 0,
        Cow::Owned(bytes) => bytes.len(),
    };
    VALUE_COST.saturating_add(copied)
}

/// Empty buffers for the values a hop keeps, reused hop to hop and record to
/// record. A clone starts with none, since a buffer holds no value.
#[derive(Default)]
pub(super) struct GotPool(Vec<Vec<Captured<'static>>>);

impl Clone for GotPool {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl std::fmt::Debug for GotPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("GotPool").field(&self.0.len()).finish()
    }
}

impl GotPool {
    /// An empty buffer, one given back when the pool has one.
    pub(super) fn take<'i>(&mut self) -> Vec<Captured<'i>> {
        self.0.pop().map_or_else(Vec::new, relabel)
    }

    /// Keep `got`'s room for a later [`Self::take`].
    pub(super) fn give(&mut self, got: Vec<Captured<'_>>) {
        if got.capacity() > 0 && got.capacity() <= POOLED_ROOM && self.0.len() < POOLED {
            self.0.push(relabel(got));
        }
    }
}

/// `got` emptied, as a buffer for values that live for `'b`: std collects a
/// `Vec`'s own iterator into its allocation, and where it can't the buffer
/// starts with no room.
fn relabel<'b>(mut got: Vec<Captured<'_>>) -> Vec<Captured<'b>> {
    got.clear();
    got.into_iter()
        .map(|_| unreachable!("invariant: the buffer was emptied"))
        .collect()
}

/// A value kept for the next hop.
pub(super) struct Captured<'i> {
    /// Its name, kept for a trace alone.
    pub(super) name: Option<Box<str>>,
    pub(super) value: FieldValue<'i>,
}

/// Passes fields through to the sink below and keeps the values the next hop
/// reads.
pub(super) struct Capture<'s, 'i> {
    inner: &'s mut dyn FieldSink<'i>,
    want: Want<'s>,
    /// Prefixes the parser pushed, which are part of a field's name.
    prefixes: PrefixStack,
    got: Vec<Captured<'i>>,
    /// The sink's position when the capture began.
    began: SinkMark,
    /// The values kept and the sink's position at each mark given out, as a
    /// sink that drops a field stays where it was. The driver lends the list.
    pub(super) marks: RefCell<Vec<(usize, SinkMark)>>,
    budget: &'s Budget,
    /// Keep names, for a trace.
    named: bool,
}

impl<'s, 'i> Capture<'s, 'i> {
    /// A capture that keeps its values in `got`, an empty buffer.
    pub(super) fn new(
        inner: &'s mut dyn FieldSink<'i>,
        want: Want<'s>,
        got: Vec<Captured<'i>>,
        budget: &'s Budget,
        named: bool,
    ) -> Self {
        Self {
            began: inner.mark(),
            inner,
            want,
            prefixes: PrefixStack::new(),
            got,
            marks: RefCell::default(),
            budget,
            named,
        }
    }

    /// The values kept, in write order.
    pub(super) fn into_values(self) -> Vec<Captured<'i>> {
        self.got
    }

    /// Whether the next hop reads a value of `name` with these `bytes`.
    fn wants(&mut self, name: &str, bytes: &[u8], is_body: bool) -> bool {
        match self.want {
            Want::Nothing => false,
            Want::Field(wanted) => {
                self.got.is_empty() && self.prefixes.with_full(name, |full| full == wanted)
            }
            Want::Names(globs) => self
                .prefixes
                .with_full(name, |full| globs.iter().any(|g| g.matches(full))),
            Want::Values { body_too, detect } => {
                let skip = detect.is_some_and(|set| !set.could_fire(bytes));
                !(skip || (is_body && !body_too))
            }
        }
    }

    /// Keep `value` when the next hop reads it. `false` when keeping it
    /// would overrun the budget, so the write is refused.
    fn keep(&mut self, name: &str, value: &FieldValue<'i>, is_body: bool) -> bool {
        !self.wants(name, &value.bytes, is_body) || self.retain(name, cost(value), || value.clone())
    }

    /// Keep a copy of `bytes` when the next hop reads them. `false` as
    /// [`Self::keep`] gives it.
    fn keep_copy(&mut self, name: &str, bytes: &[u8], hint: Hint) -> bool {
        !self.wants(name, bytes, false)
            || self.retain(name, VALUE_COST.saturating_add(bytes.len()), || {
                FieldValue::owned(bytes.to_vec(), hint)
            })
    }

    /// Keep the value `make` gives, which the next hop reads, for `cost`.
    /// `false`, with nothing made, when that would overrun the budget.
    fn retain(&mut self, name: &str, cost: usize, make: impl FnOnce() -> FieldValue<'i>) -> bool {
        if !self.budget.charge(cost) {
            return false;
        }
        let name = self
            .named
            .then(|| self.prefixes.with_full(name, |full| Box::from(full)));
        if self.got.capacity() == 0 {
            self.got.reserve(match self.want {
                Want::Field(_) => 1,
                _ => KEPT,
            });
        }
        self.got.push(Captured {
            name,
            value: make(),
        });
        true
    }
}

impl<'i> FieldSink<'i> for Capture<'_, 'i> {
    fn field(&mut self, name: &str, value: FieldValue<'i>) {
        if !self.budget.is_spent() && self.keep(name, &value, false) {
            self.inner.field(name, value);
        }
    }

    fn body_field(&mut self, name: &str, value: FieldValue<'i>) {
        if !self.budget.is_spent() && self.keep(name, &value, true) {
            self.inner.body_field(name, value);
        }
    }

    /// The text goes to the next hop when it reads the value, and the sink
    /// below gets the number either way. The budget is charged for the text a
    /// kept value holds, as it is for any value a parser writes owned.
    fn number(&mut self, name: &str, number: Number) {
        if self.budget.is_spent() {
            return;
        }
        let mut text = NumberText::new();
        if self.keep_copy(name, text.write(number), number.hint()) {
            self.inner.number(name, number);
        }
    }

    /// A value the next hop doesn't read goes on without a copy. One it reads
    /// is copied once for the capture.
    fn field_copy(&mut self, name: &str, bytes: &[u8], hint: Hint) {
        if !self.budget.is_spent() && self.keep_copy(name, bytes, hint) {
            self.inner.field_copy(name, bytes, hint);
        }
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.prefixes.push(prefix);
        self.inner.push_prefix(prefix);
    }

    fn pop_prefix(&mut self) {
        self.prefixes.pop();
        self.inner.pop_prefix();
    }

    fn push_scope(&mut self, name: &str, scope: Scope) {
        self.prefixes.push(name);
        self.prefixes.dot();
        self.inner.push_scope(name, scope.unfilled());
    }

    fn pop_scope(&mut self) {
        self.prefixes.pop();
        self.inner.pop_scope();
    }

    fn repeat(&mut self) {
        self.inner.repeat();
    }

    fn input_text(&mut self, text: &'i str) {
        self.inner.input_text(text);
    }

    /// 0 for where the capture began, else a place in `marks`, from 1.
    fn mark(&self) -> SinkMark {
        let now = (self.got.len(), self.inner.mark());
        if now == (0, self.began) {
            return SinkMark(0);
        }
        let mut marks = self.marks.borrow_mut();
        if marks.last() != Some(&now) {
            marks.push(now);
        }
        SinkMark(marks.len())
    }

    /// The values written since `mark` are dropped and their cost goes back
    /// to the budget, since nothing reads them. A budget already spent stays
    /// spent, because the writes it refused don't come back.
    fn rollback(&mut self, mark: SinkMark) {
        let marks = self.marks.get_mut();
        marks.truncate(mark.0);
        let (kept, below) = match marks.last() {
            Some(&at) if mark.0 > 0 => at,
            _ => (0, self.began),
        };
        for dropped in self.got.drain(kept..) {
            self.budget.credit(cost(&dropped.value), false);
        }
        self.inner.rollback(below);
    }
}

/// Writes a subtree parsed from a rewritten value into a sink that outlives
/// the value, by copying each value that borrows from it.
///
/// A promote inside another promote's subtree only passes values on: the
/// outer one charges the one copy that is made.
pub(super) struct Promote<'s, 'o> {
    inner: &'s mut dyn FieldSink<'o>,
    budget: &'s Budget,
    /// Whether this promote charges the copies it hands on.
    charges: bool,
}

impl<'s, 'o> Promote<'s, 'o> {
    /// A promote into `inner`. `nested` when `inner` is itself, or sits under,
    /// a promote that charges.
    pub(super) fn new(inner: &'s mut dyn FieldSink<'o>, budget: &'s Budget, nested: bool) -> Self {
        Self {
            inner,
            budget,
            charges: !nested,
        }
    }

    /// Take `bytes` off the budget, `false` when it has run out. A promote
    /// that doesn't charge leaves that to the one below it.
    fn pay(&self, bytes: usize) -> bool {
        !self.charges || self.budget.charge_copy(bytes)
    }

    /// `value` owned, or `None` when the copy would overrun the budget. This
    /// promote makes the copy, so it charges it, nested or not: the promote
    /// above sees owned bytes and charges none.
    fn own(&self, value: FieldValue<'_>) -> Option<FieldValue<'static>> {
        let copies = match &value.bytes {
            Cow::Borrowed(bytes) => bytes.len(),
            Cow::Owned(_) => 0,
        };
        self.budget.charge_copy(copies).then(|| value.into_owned())
    }
}

impl<'x> FieldSink<'x> for Promote<'_, '_> {
    /// A borrowed value is copied by the sink below, which takes it as
    /// [`FieldSink::field_copy`], so no `Vec` is made here.
    fn field(&mut self, name: &str, value: FieldValue<'x>) {
        match value.bytes {
            Cow::Borrowed(bytes) => {
                if self.pay(bytes.len()) {
                    self.inner.field_copy(name, bytes, value.hint);
                }
            }
            Cow::Owned(_) => {
                if let Some(value) = self.own(value) {
                    self.inner.field(name, value);
                }
            }
        }
    }

    /// A number borrows no bytes, so it goes on as it is, unless the budget
    /// has run out: nothing is written after that.
    fn number(&mut self, name: &str, number: Number) {
        if self.pay(0) {
            self.inner.number(name, number);
        }
    }

    fn field_copy(&mut self, name: &str, bytes: &[u8], hint: Hint) {
        if self.pay(bytes.len()) {
            self.inner.field_copy(name, bytes, hint);
        }
    }

    fn body_field(&mut self, name: &str, value: FieldValue<'x>) {
        if let Some(value) = self.own(value) {
            self.inner.body_field(name, value);
        }
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.inner.push_prefix(prefix);
    }

    fn pop_prefix(&mut self) {
        self.inner.pop_prefix();
    }

    fn push_scope(&mut self, name: &str, scope: Scope) {
        self.inner.push_scope(name, scope.unfilled());
    }

    fn pop_scope(&mut self) {
        self.inner.pop_scope();
    }

    fn repeat(&mut self) {
        self.inner.repeat();
    }

    /// The sink below reads another input, so this text stops here.
    fn input_text(&mut self, _text: &'x str) {}

    fn mark(&self) -> SinkMark {
        self.inner.mark()
    }

    fn rollback(&mut self, mark: SinkMark) {
        self.inner.rollback(mark);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sink that logs the method each write came through.
    #[derive(Default)]
    struct Calls {
        log: Vec<String>,
    }

    impl<'a> FieldSink<'a> for Calls {
        fn field(&mut self, name: &str, value: FieldValue<'a>) {
            let text = String::from_utf8_lossy(&value.bytes).into_owned();
            self.log.push(format!("field {name}={text}"));
        }
        fn number(&mut self, name: &str, number: Number) {
            self.log.push(format!("number {name}={number:?}"));
        }
        fn field_copy(&mut self, name: &str, bytes: &[u8], _: Hint) {
            let text = String::from_utf8_lossy(bytes).into_owned();
            self.log.push(format!("copy {name}={text}"));
        }
        fn push_prefix(&mut self, _: &str) {}
        fn pop_prefix(&mut self) {}
        fn mark(&self) -> SinkMark {
            SinkMark(self.log.len())
        }
        fn rollback(&mut self, mark: SinkMark) {
            self.log.truncate(mark.0);
        }
    }

    fn left(budget: &Budget) -> usize {
        budget.left.get()
    }

    /// A capture or a promote over `Fields` leaves what a bare `Fields` holds
    /// after the same scopes.
    #[test]
    fn a_capture_and_a_promote_leave_the_fields_of_a_bare_sink() {
        use crate::sub::parser::parse::{scoped_fields, walk_scopes};
        let bare = scoped_fields(|fields| walk_scopes(fields));
        let budget = Budget::new(1000);
        let globs = [Glob::new("*")];
        let captured = scoped_fields(|fields| {
            let mut capture = Capture::new(fields, Want::Names(&globs), Vec::new(), &budget, false);
            walk_scopes(&mut capture);
        });
        let promoted = scoped_fields(|fields| {
            walk_scopes(&mut Promote::new(fields, &budget, false));
        });
        assert_eq!(captured, bare);
        assert_eq!(promoted, bare);
    }

    #[test]
    fn a_glob_matches_the_whole_name() {
        let rows = [
            ("a.b", "a.b", true),
            ("a.b", "a.bc", false),
            ("a.b", "xa.b", false),
            ("*", "", true),
            ("*", "any.name", true),
            ("*.payload", "event.payload", true),
            ("*.payload", "a.b.payload", true),
            ("*.payload", "payload", false),
            ("*.payload", "event.payloads", false),
            ("a.*.c", "a.b.c", true),
            ("a.*.c", "a.b.d.c", true),
            ("a.*.c", "a.c", false),
            ("a?c", "abc", true),
            ("a?c", "ac", false),
            ("a?c", "abbc", false),
            ("a*b*c", "aXbYbZc", true),
            ("a*b*c", "aXbYbZ", false),
            ("**", "x", true),
            ("a*", "a", true),
            ("*a", "ba", true),
            ("*a", "ab", false),
            // `?` is one character, not one byte.
            ("caf?", "caf\u{e9}", true),
            ("?", "\u{e9}", true),
            ("??", "\u{e9}", false),
            ("a?c", "a\u{e9}c", true),
            ("a?c", "a\u{1f600}c", true),
            ("?\u{e9}", "\u{e9}\u{e9}", true),
            ("*\u{e9}*", "x\u{e9}y", true),
            ("*?", "a\u{e9}", true),
            ("a*?c", "a\u{e9}\u{e9}c", true),
            ("a*?c", "ac", false),
            // A backslash makes a star or question mark a literal.
            ("a\\*b", "a*b", true),
            ("a\\*b", "axb", false),
            ("a\\?b", "a?b", true),
            ("a\\?b", "axb", false),
            ("a\\**", "a*xyz", true),
            ("a\\**", "axyz", false),
            ("\\*", "*", true),
            ("a\\b", "a\\b", true),
            // A bracket is a literal, never a character class.
            ("a[0]*", "a[0].x", true),
            ("a[0]*", "a0.x", false),
            ("[ab]", "a", false),
        ];
        for (pattern, name, want) in rows {
            assert_eq!(
                Glob::new(pattern).matches(name),
                want,
                "{pattern} on {name}"
            );
        }
    }

    /// Every field under a long key is matched by its full name, so a miss
    /// must not walk the key again for each.
    #[test]
    fn a_glob_misses_a_long_name_by_its_end() {
        let glob = Glob::new("*.payload");
        let name = format!("{}.a", "k".repeat(100_000));
        match grippo_testkit::instructions::user_instructions(|| {
            assert!(!glob.matches(std::hint::black_box(&name)));
        }) {
            Ok(work) => assert!(work < 50_000, "{work} instructions for one name"),
            Err(why) => grippo_testkit::instructions::not_counted("a glob's miss", &why),
        }
    }

    #[test]
    fn names_keeps_every_value_a_glob_or_a_name_matches() {
        let (mut inner, budget) = (Calls::default(), Budget::new(1000));
        let globs = [Glob::new("a"), Glob::new("*.x")];
        let mut capture = Capture::new(&mut inner, Want::Names(&globs), Vec::new(), &budget, false);
        capture.push_prefix("p.");
        for (name, text) in [("a", "1"), ("b.x", "2"), ("b.y", "3"), ("c.x", "4")] {
            capture.field(name, FieldValue::borrowed(text.as_bytes(), Hint::Text));
        }
        capture.pop_prefix();
        let got: Vec<String> = capture
            .into_values()
            .iter()
            .map(|v| String::from_utf8_lossy(&v.value.bytes).into_owned())
            .collect();
        assert_eq!(got, ["2", "4"]);
    }

    #[test]
    fn a_capture_that_reads_nothing_forwards_the_native_calls() {
        let (mut inner, budget) = (Calls::default(), Budget::new(1000));
        let mut capture = Capture::new(&mut inner, Want::Nothing, Vec::new(), &budget, false);
        capture.number("n", Number::Int(5));
        capture.field_copy("c", b"text", Hint::Text);
        assert!(capture.into_values().is_empty());
        assert_eq!(inner.log, ["number n=Int(5)", "copy c=text"]);
        assert_eq!(left(&budget), 1000);
    }

    #[test]
    fn a_wanted_number_is_kept_as_text_and_forwarded_as_a_number() {
        let (mut inner, budget) = (Calls::default(), Budget::new(1000));
        let mut capture = Capture::new(&mut inner, Want::Field("n"), Vec::new(), &budget, false);
        capture.number("other", Number::Int(1));
        capture.number("n", Number::Float(1.5));
        capture.field_copy("n", b"second", Hint::Text);
        let kept = capture.into_values();
        assert_eq!(kept.len(), 1);
        assert_eq!(&*kept[0].value.bytes, b"1.5");
        assert_eq!(kept[0].value.hint, Hint::Float);
        assert_eq!(
            inner.log,
            [
                "number other=Int(1)",
                "number n=Float(1.5)",
                "copy n=second"
            ]
        );
        // The charge is the one a parser's owned value of the same text gets.
        assert_eq!(left(&budget), 1000 - VALUE_COST - 3);
    }

    #[test]
    fn a_native_write_costs_what_the_same_text_as_a_field_does() {
        let by_field = Budget::new(1000);
        let by_number = Budget::new(1000);
        let by_copy = Budget::new(1000);
        let (mut s1, mut s2, mut s3) = (Calls::default(), Calls::default(), Calls::default());
        let values = Want::Values {
            body_too: false,
            detect: None,
        };
        let mut by1 = Capture::new(&mut s1, values, Vec::new(), &by_field, false);
        by1.field("n", FieldValue::owned(b"-12".to_vec(), Hint::Int));
        let mut by2 = Capture::new(&mut s2, values, Vec::new(), &by_number, false);
        by2.number("n", Number::Int(-12));
        let mut by3 = Capture::new(&mut s3, values, Vec::new(), &by_copy, false);
        by3.field_copy("n", b"-12", Hint::Int);
        assert_eq!(left(&by_number), left(&by_field));
        assert_eq!(left(&by_copy), left(&by_field));
    }

    #[test]
    fn a_spent_budget_refuses_a_native_write() {
        let (mut inner, budget) = (Calls::default(), Budget::new(VALUE_COST));
        let mut capture = Capture::new(&mut inner, Want::Field("n"), Vec::new(), &budget, false);
        capture.number("n", Number::Int(123));
        capture.number("m", Number::Int(1));
        capture.field_copy("m", b"1", Hint::Int);
        assert!(budget.is_spent());
        assert_eq!(inner.log, Vec::<String>::new());
    }

    /// A buffer given back keeps its room for the next take, at any lifetime,
    /// and one past the room bound is dropped.
    #[test]
    fn a_pooled_buffer_keeps_its_room() {
        let mut pool = GotPool::default();
        let text = String::from("v");
        let mut got: Vec<Captured<'_>> = Vec::with_capacity(KEPT);
        got.push(Captured {
            name: None,
            value: FieldValue::borrowed(text.as_bytes(), Hint::Text),
        });
        pool.give(got);
        let again: Vec<Captured<'static>> = pool.take();
        assert!(again.is_empty() && again.capacity() >= KEPT);
        pool.give(Vec::<Captured<'_>>::with_capacity(POOLED_ROOM + 1));
        let dropped: Vec<Captured<'static>> = pool.take();
        assert_eq!(dropped.capacity(), 0);
    }

    #[test]
    fn a_rollback_drops_the_numbers_a_capture_kept() {
        let (mut inner, budget) = (Calls::default(), Budget::new(1000));
        let mut capture = Capture::new(&mut inner, Want::Field("n"), Vec::new(), &budget, false);
        let mark = capture.mark();
        capture.number("n", Number::Int(9));
        capture.rollback(mark);
        assert!(capture.into_values().is_empty());
        assert_eq!(inner.log, Vec::<String>::new());
        assert_eq!(left(&budget), 1000);
    }

    /// A rollback gives back what each value it drops cost, a borrowed one, a
    /// number's text and a copy alike, and keeps what was written before it.
    #[test]
    fn a_rollback_credits_what_the_dropped_values_cost() {
        let (mut inner, budget) = (Calls::default(), Budget::new(1000));
        let values = Want::Values {
            body_too: true,
            detect: None,
        };
        let mut capture = Capture::new(&mut inner, values, Vec::new(), &budget, false);
        capture.field("a", FieldValue::borrowed(b"x", Hint::Text));
        let mark = capture.mark();
        capture.number("n", Number::Int(9));
        capture.field_copy("c", b"text", Hint::Text);
        capture.field("o", FieldValue::owned(b"xy".to_vec(), Hint::Text));
        let (number, copy, owned) = (VALUE_COST + 1, VALUE_COST + 4, VALUE_COST + 2);
        assert_eq!(left(&budget), 1000 - VALUE_COST - number - copy - owned);
        capture.rollback(mark);
        assert_eq!(left(&budget), 1000 - VALUE_COST);
        assert_eq!(capture.into_values().len(), 1);
    }

    /// A sink that drops a field stays where it was, and a rollback still keeps
    /// the value captured before its mark.
    #[test]
    fn a_rollback_keeps_what_a_sink_dropped_before_the_mark() {
        use crate::sub::parser::parse::{EditSink, FieldEdits, Fields};
        let mut edits = FieldEdits::new();
        edits.exclude = ["a".to_owned()].into();
        let (mut fields, budget) = (Fields::new(), Budget::new(1000));
        let mut inner = EditSink::new(&edits, &mut fields);
        let globs = [Glob::new("*")];
        let mut capture = Capture::new(&mut inner, Want::Names(&globs), Vec::new(), &budget, false);
        capture.field("a", FieldValue::borrowed(b"1", Hint::Text));
        let mark = capture.mark();
        capture.field("b", FieldValue::borrowed(b"2", Hint::Text));
        capture.rollback(mark);
        let kept = capture.into_values();
        assert_eq!(kept.len(), 1);
        assert_eq!(&*kept[0].value.bytes, b"1");
        assert!(fields.is_empty());
        assert_eq!(left(&budget), 1000 - VALUE_COST);
    }

    /// The latch stays thrown through a rollback: the writes a spent budget
    /// refused are gone, so the record can't read as whole.
    #[test]
    fn a_rollback_does_not_unspend_the_budget() {
        let (mut inner, budget) = (Calls::default(), Budget::new(VALUE_COST + 1));
        let values = Want::Values {
            body_too: true,
            detect: None,
        };
        let mut capture = Capture::new(&mut inner, values, Vec::new(), &budget, false);
        let mark = capture.mark();
        capture.field("a", FieldValue::borrowed(b"x", Hint::Text));
        capture.number("n", Number::Int(9));
        assert!(budget.is_spent());
        capture.rollback(mark);
        assert!(budget.is_spent());
        capture.field("b", FieldValue::borrowed(b"y", Hint::Text));
        assert_eq!(inner.log, Vec::<String>::new());
    }

    #[test]
    fn a_promote_forwards_a_number_and_copies_a_borrowed_value_once() {
        let (mut inner, budget) = (Calls::default(), Budget::new(1000));
        let mut promote = Promote::new(&mut inner, &budget, false);
        promote.number("n", Number::Int(7));
        promote.field("b", FieldValue::borrowed(b"abc", Hint::Text));
        promote.field("o", FieldValue::owned(b"xy".to_vec(), Hint::Text));
        promote.field_copy("c", b"de", Hint::Text);
        let mark = promote.mark();
        promote.number("gone", Number::Int(1));
        promote.rollback(mark);
        assert_eq!(
            inner.log,
            ["number n=Int(7)", "copy b=abc", "field o=xy", "copy c=de"]
        );
        // A borrowed value and a copy are charged their bytes. An owned one and a number, none.
        assert_eq!(left(&budget), 1000 - 3 - 2);
    }

    /// A failed attempt gives back the copies charged since it began, once
    /// however deep the promotes nest, and keeps the ones from before.
    #[test]
    fn a_refund_gives_back_the_copies_charged_since_the_checkpoint() {
        let (mut inner, budget) = (Calls::default(), Budget::new(1000));
        let mut outer = Promote::new(&mut inner, &budget, false);
        outer.field_copy("a", b"abc", Hint::Text);
        let since = budget.copied();
        {
            let mut nested = Promote::new(&mut outer, &budget, true);
            nested.field("b", FieldValue::borrowed(b"de", Hint::Text));
            nested.body_field("c", FieldValue::borrowed(b"fghi", Hint::Text));
            nested.number("n", Number::Int(1));
        }
        assert_eq!(left(&budget), 1000 - 3 - 2 - 4);
        budget.refund_copies(since);
        assert_eq!(left(&budget), 1000 - 3);
        budget.refund_copies(since);
        assert_eq!(left(&budget), 1000 - 3);
        assert_eq!(budget.copied(), 3);
    }

    /// The refund goes to the allowance that paid, and only while it has room.
    #[test]
    fn a_refund_credits_neither_a_spent_nor_a_swapped_budget() {
        let (mut inner, budget) = (Calls::default(), Budget::new(4));
        let mut promote = Promote::new(&mut inner, &budget, false);
        promote.field_copy("a", b"abc", Hint::Text);
        promote.field_copy("b", b"de", Hint::Text);
        assert!(budget.is_spent());
        budget.refund_copies(0);
        assert!(budget.is_spent());
        assert_eq!(left(&budget), 1);

        let (mut inner, budget) = (Calls::default(), Budget::new(10));
        let mut promote = Promote::new(&mut inner, &budget, false);
        promote.field_copy("a", b"abc", Hint::Text);
        budget.swap();
        budget.refund_copies(0);
        assert_eq!(left(&budget), 10);
        budget.swap();
        assert_eq!(left(&budget), 7);
    }

    /// One copy goes through three promotes, one inside another, and is charged
    /// once: a budget of exactly its length is enough.
    #[test]
    fn nested_promotes_charge_one_copy_once() {
        let mut inner = Calls::default();
        let budget = Budget::new(5);
        {
            let mut outer = Promote::new(&mut inner, &budget, false);
            let mut middle = Promote::new(&mut outer, &budget, true);
            let mut inmost = Promote::new(&mut middle, &budget, true);
            inmost.field("b", FieldValue::borrowed(b"abcde", Hint::Text));
        }
        assert_eq!(inner.log, ["copy b=abcde"]);
        assert!(!budget.is_spent());

        // Charged at each level, the same copy runs the budget out.
        let mut inner = Calls::default();
        let budget = Budget::new(5);
        {
            let mut outer = Promote::new(&mut inner, &budget, false);
            let mut middle = Promote::new(&mut outer, &budget, false);
            middle.field("b", FieldValue::borrowed(b"abcde", Hint::Text));
        }
        assert_eq!(inner.log, Vec::<String>::new());
        assert!(budget.is_spent());
    }

    /// A number written after a copy the budget refused is refused too, in a
    /// promote and in one nested in it.
    #[test]
    fn a_number_after_a_refused_copy_is_not_written() {
        let mut inner = Calls::default();
        let budget = Budget::new(3);
        {
            let mut promote = Promote::new(&mut inner, &budget, false);
            promote.field_copy("a", b"too long", Hint::Text);
            promote.number("n", Number::Int(1));
            let mut nested = Promote::new(&mut promote, &budget, true);
            nested.number("m", Number::Int(2));
        }
        assert!(budget.is_spent());
        assert_eq!(inner.log, Vec::<String>::new());
    }

    /// A body field is copied by the promote that sees it, so it is charged
    /// once however deep the promotes nest.
    #[test]
    fn a_nested_body_field_is_charged_for_its_copy() {
        for (budget, copied) in [(5, true), (4, false)] {
            let mut inner = Calls::default();
            let budget = Budget::new(budget);
            {
                let mut outer = Promote::new(&mut inner, &budget, false);
                let mut middle = Promote::new(&mut outer, &budget, true);
                let mut inmost = Promote::new(&mut middle, &budget, true);
                inmost.body_field("message", FieldValue::borrowed(b"abcde", Hint::Text));
            }
            assert_eq!(
                inner.log.len(),
                usize::from(copied),
                "budget {}",
                left(&budget)
            );
            assert_eq!(budget.is_spent(), !copied);
        }
    }
}
