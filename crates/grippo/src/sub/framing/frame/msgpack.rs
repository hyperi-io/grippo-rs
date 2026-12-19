// Project:   grippo
// File:      crates/grippo/src/sub/framing/frame/msgpack.rs
// Purpose:   Where a MessagePack value ends, read as markers and lengths and never decoded
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Where a `MessagePack` value ends, found by reading each marker and length
//! from a table built from `rmp`'s markers and skipping the bodies. Nothing is
//! decoded: a string isn't checked as UTF-8 and an extension's type isn't
//! looked at.
//!
//! The reserved marker `0xc1` and nesting past [`MAX_DEPTH`] containers fail.
//! A stream with a depth limit or a value budget set is scanned by
//! [`Pack::run_within`], so the default scan checks neither. Every other byte
//! starts a value, so the parser that runs next judges what the values hold.

use crate::sub::formats::format::msgpack_head::{HEADS, Kind, RESERVED};
use crate::sub::json::json::MAX_DEPTH;

/// Where a scan stands inside one value, so a value cut across reads is
/// scanned on from where the last read ended.
#[derive(Debug, Clone)]
pub struct Pack {
    /// Items still to read in each open array and map, the innermost at
    /// `depth - 1`, each at least 1. A map holds two items a pair.
    open: [u64; MAX_DEPTH],
    /// How many containers are open.
    depth: usize,
    /// Bytes of a string, binary or extension body still to skip.
    body: u64,
    /// Whether the stream met what can't be framed, and no byte says where
    /// the next value starts.
    spent: bool,
}

impl Default for Pack {
    fn default() -> Self {
        Self {
            open: [0; MAX_DEPTH],
            depth: 0,
            body: 0,
            spent: false,
        }
    }
}

/// What a scan came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackStep {
    /// The value ends just before this offset.
    End(usize),
    /// The input ended first. The next scan starts at this offset: the front
    /// of a marker or length the input cut, or the end of the input.
    More(usize),
    /// What can't be framed starts at this offset.
    Bad {
        /// Its offset.
        at: usize,
        /// What is wrong there.
        reason: &'static str,
    },
}

const TOO_DEEP: &str = "MessagePack nested past 64 containers";
const PAST_DEPTH: &str = "MessagePack nested past the depth limit";
const PAST_VALUES: &str = "MessagePack holds more values than the limit";

/// A length as the wider type the counts use.
fn wide(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// What a walk asks of the limits it runs under.
trait Bound {
    /// Why a container opened at the depth cap fails.
    const DEEP: &'static str;
    /// The most containers open at once.
    fn cap(&self) -> usize;
    /// Take the `count` items an array or map declares from the budget, and
    /// whether it held them.
    fn declare(&mut self, count: u64) -> bool;
    /// Record that the container at `depth` has `count` items still to read.
    fn open_at(&mut self, open: &mut [u64; MAX_DEPTH], depth: usize, count: u64);
    /// [`close`] over every open container.
    fn close(&mut self, open: &mut [u64; MAX_DEPTH], depth: &mut usize) -> bool;
    /// A value ended, and the next has the whole budget.
    fn finished(&mut self);
}

/// The default limits: [`MAX_DEPTH`] containers and no value budget, which the
/// walk checks nothing for.
struct Unbounded;

impl Bound for Unbounded {
    const DEEP: &'static str = TOO_DEEP;

    #[inline]
    fn cap(&self) -> usize {
        MAX_DEPTH
    }

    #[inline]
    fn declare(&mut self, _count: u64) -> bool {
        true
    }

    #[inline]
    fn open_at(&mut self, open: &mut [u64; MAX_DEPTH], depth: usize, count: u64) {
        open[depth] = count;
    }

    #[inline]
    fn close(&mut self, open: &mut [u64; MAX_DEPTH], depth: &mut usize) -> bool {
        close(open, depth)
    }

    #[inline]
    fn finished(&mut self) {}
}

/// A depth limit and a value budget that aren't the defaults. A [`Pack`] runs
/// under them through [`Pack::run_within`].
#[derive(Debug, Clone)]
pub struct Limits {
    /// The most containers open at once.
    max_depth: usize,
    /// What `room` is for a value that has opened nothing.
    allow: u64,
    /// Items the value in progress may still declare, each array or map
    /// counting its items as it opens.
    room: u64,
    /// The items still to read in each open container from [`MAX_DEPTH`] down,
    /// which a depth limit past it lets open. Its length is the deepest
    /// the stream has been past [`MAX_DEPTH`], and its slots are reused.
    deep: Vec<u64>,
}

impl Limits {
    /// The limits that fail a value nested past `max_depth` containers, or
    /// holding more than `max_values` values: itself, and every item of every
    /// array and map in it. `None` for the defaults, which [`Pack::run`] holds.
    pub fn of(max_depth: usize, max_values: usize) -> Option<Box<Self>> {
        let defaults = max_depth == MAX_DEPTH && max_values == usize::MAX;
        (!defaults).then(|| Box::new(Self::new(max_depth, max_values)))
    }

    fn new(max_depth: usize, max_values: usize) -> Self {
        // `usize::MAX` is no budget, though a 32-bit one is below what a map header declares.
        let allow = if max_values == usize::MAX {
            u64::MAX
        } else {
            wide(max_values).saturating_sub(1)
        };
        Self {
            max_depth,
            allow,
            room: allow,
            deep: Vec::new(),
        }
    }

    /// Give the value in progress its whole budget again.
    pub const fn rewind(&mut self) {
        self.room = self.allow;
    }

    /// [`Bound::open_at`] for a container past [`MAX_DEPTH`].
    #[cold]
    #[inline(never)]
    fn spill(&mut self, at: usize, count: u64) {
        match self.deep.get_mut(at) {
            Some(slot) => *slot = count,
            None => self.deep.push(count),
        }
    }
}

impl Bound for Limits {
    const DEEP: &'static str = PAST_DEPTH;

    fn cap(&self) -> usize {
        self.max_depth
    }

    fn declare(&mut self, count: u64) -> bool {
        let held = count <= self.room;
        if held {
            self.room -= count;
        }
        held
    }

    fn open_at(&mut self, open: &mut [u64; MAX_DEPTH], depth: usize, count: u64) {
        match open.get_mut(depth) {
            Some(slot) => *slot = count,
            None => self.spill(depth - MAX_DEPTH, count),
        }
    }

    fn close(&mut self, open: &mut [u64; MAX_DEPTH], depth: &mut usize) -> bool {
        while let Some(i) = depth.checked_sub(1) {
            let slot = if i < MAX_DEPTH {
                open.get_mut(i)
            } else {
                self.deep.get_mut(i - MAX_DEPTH)
            };
            let Some(left) = slot else { break };
            *left -= 1;
            if *left > 0 {
                return false;
            }
            *depth -= 1;
        }
        true
    }

    fn finished(&mut self) {
        self.rewind();
    }
}

/// The value ends at `at`.
#[allow(
    clippy::inline_always,
    reason = "`depth` stays in a register only where the walk inlines into `run`"
)]
#[inline(always)]
fn ended<B: Bound>(bound: &mut B, at: usize) -> PackStep {
    bound.finished();
    PackStep::End(at)
}

impl Pack {
    /// Forget the value in progress, and a stream that was spent.
    pub const fn reset(&mut self) {
        self.depth = 0;
        self.body = 0;
        self.spent = false;
    }

    /// Give up the stream: no value is in progress, and none will be read.
    pub const fn spend(&mut self) {
        self.reset();
        self.spent = true;
    }

    /// Whether the stream was given up.
    pub const fn spent(&self) -> bool {
        self.spent
    }

    /// Whether no value is in progress and the stream wasn't given up.
    pub const fn idle(&self) -> bool {
        self.depth == 0 && self.body == 0 && !self.spent
    }

    /// Scan `buf` from `at` for the end of the value that starts at its
    /// front. `at` is 0 for a new value, or the offset a [`PackStep::More`]
    /// gave for the same front.
    #[inline]
    pub fn run(&mut self, buf: &[u8], at: usize) -> PackStep {
        // The depth is a local so the walk keeps it in a register, and goes back to `self` on exit.
        let mut depth = self.depth;
        let step = self.walk(buf, at, &mut depth, &mut Unbounded);
        self.depth = depth;
        step
    }

    /// [`Self::run`] under `limits`.
    #[inline(never)]
    pub fn run_within(&mut self, limits: &mut Limits, buf: &[u8], at: usize) -> PackStep {
        let mut depth = self.depth;
        let step = self.walk(buf, at, &mut depth, limits);
        self.depth = depth;
        step
    }

    #[allow(
        clippy::inline_always,
        reason = "`depth` stays in a register only where the walk inlines into `run`"
    )]
    #[inline(always)]
    fn walk<B: Bound>(
        &mut self,
        buf: &[u8],
        mut at: usize,
        depth: &mut usize,
        bound: &mut B,
    ) -> PackStep {
        if self.body > 0 {
            let left = buf.len().saturating_sub(at);
            match usize::try_from(self.body) {
                Ok(body) if body <= left => at += body,
                _ => {
                    self.body -= wide(left);
                    return PackStep::More(buf.len());
                }
            }
            self.body = 0;
            if bound.close(&mut self.open, depth) {
                return ended(bound, at);
            }
        }
        loop {
            let Some(&first) = buf.get(at) else {
                return PackStep::More(buf.len());
            };
            let head = HEADS[usize::from(first)];
            let Some(bytes) = buf.get(at..at + usize::from(head.len)) else {
                return PackStep::More(at);
            };
            let next = at + bytes.len();
            let done = match head.kind {
                Kind::Whole => {
                    at = next;
                    bound.close(&mut self.open, depth)
                }
                Kind::Body => {
                    let len = head.length(bytes);
                    let left = buf.len() - next;
                    match usize::try_from(len) {
                        // A body the buffer holds is skipped here, never stored.
                        Ok(len) if len <= left => {
                            at = next + len;
                            bound.close(&mut self.open, depth)
                        }
                        _ => {
                            self.body = len - wide(left);
                            return PackStep::More(buf.len());
                        }
                    }
                }
                Kind::Items | Kind::Pairs => {
                    if *depth >= bound.cap() {
                        return PackStep::Bad {
                            at,
                            reason: B::DEEP,
                        };
                    }
                    let len = head.length(bytes);
                    let count = if head.kind == Kind::Pairs {
                        2 * len
                    } else {
                        len
                    };
                    if !bound.declare(count) {
                        return PackStep::Bad {
                            at,
                            reason: PAST_VALUES,
                        };
                    }
                    at = next;
                    if count == 0 {
                        bound.close(&mut self.open, depth)
                    } else {
                        bound.open_at(&mut self.open, *depth, count);
                        *depth += 1;
                        false
                    }
                }
                Kind::Reserved => {
                    return PackStep::Bad {
                        at,
                        reason: RESERVED,
                    };
                }
            };
            if done {
                return ended(bound, at);
            }
        }
    }

    /// The items still to read in each open container, the innermost last.
    #[cfg(test)]
    fn open(&self) -> &[u64] {
        &self.open[..self.depth]
    }
}

/// Count one item complete in the innermost of the `depth` open containers,
/// and each container that completes in turn as an item of the one around it.
/// Whether that completes the value.
#[allow(
    clippy::inline_always,
    reason = "a call would take `depth` out of its register for every value"
)]
#[inline(always)]
fn close(open: &mut [u64; MAX_DEPTH], depth: &mut usize) -> bool {
    while let Some(left) = depth.checked_sub(1).and_then(|i| open.get_mut(i)) {
        // An open container's count is at least 1: one of zero items closes as it opens.
        *left -= 1;
        if *left > 0 {
            return false;
        }
        *depth -= 1;
    }
    true
}
#[cfg(test)]
mod tests {
    use super::*;

    const fn end(n: usize) -> PackStep {
        PackStep::End(n)
    }

    const fn more(at: usize) -> PackStep {
        PackStep::More(at)
    }

    const fn bad(at: usize, reason: &'static str) -> PackStep {
        PackStep::Bad { at, reason }
    }

    /// `depth` one-item arrays around nil.
    fn nested(depth: usize) -> Vec<u8> {
        let mut bytes = vec![0x91; depth];
        bytes.push(0xc0);
        bytes
    }

    /// Where the first value of `bytes` ends, scanned whole.
    fn whole(bytes: &[u8]) -> PackStep {
        Pack::default().run(bytes, 0)
    }

    /// The same value with its bytes arriving as `first` and then the rest,
    /// the scan resumed at the offset the first read gave.
    fn split(bytes: &[u8], first: usize) -> PackStep {
        let mut pack = Pack::default();
        match pack.run(&bytes[..first], 0) {
            PackStep::More(at) => pack.run(bytes, at),
            done => done,
        }
    }

    #[test]
    fn a_value_ends_where_its_markers_and_lengths_say() {
        // Each value is followed by a 0xff the scan must not reach.
        let cases: Vec<(&str, Vec<u8>, usize)> = vec![
            ("positive fixint", vec![0x7f, 0xff], 1),
            ("negative fixint", vec![0xe0, 0xff], 1),
            ("nil", vec![0xc0, 0xff], 1),
            ("false", vec![0xc2, 0xff], 1),
            ("true", vec![0xc3, 0xff], 1),
            ("u8", vec![0xcc, 0x80, 0xff], 2),
            ("u16", vec![0xcd, 0x01, 0x00, 0xff], 3),
            ("u32", vec![0xce, 0, 0, 1, 0, 0xff], 5),
            ("u64", vec![0xcf, 0, 0, 0, 0, 0, 0, 1, 0, 0xff], 9),
            ("i8", vec![0xd0, 0x80, 0xff], 2),
            ("i16", vec![0xd1, 0x80, 0, 0xff], 3),
            ("i32", vec![0xd2, 0x80, 0, 0, 0, 0xff], 5),
            ("i64", vec![0xd3, 0x80, 0, 0, 0, 0, 0, 0, 0, 0xff], 9),
            ("f32", vec![0xca, 0x3f, 0x80, 0, 0, 0xff], 5),
            ("f64", vec![0xcb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0, 0xff], 9),
            ("empty fixstr", vec![0xa0, 0xff], 1),
            ("fixstr", vec![0xa3, b'a', b'b', b'c', 0xff], 4),
            ("str8", vec![0xd9, 2, b'a', b'b', 0xff], 4),
            ("str16", vec![0xda, 0, 1, b'a', 0xff], 4),
            ("str32", vec![0xdb, 0, 0, 0, 1, b'a', 0xff], 6),
            ("empty str8", vec![0xd9, 0, 0xff], 2),
            ("bin8", vec![0xc4, 2, 0xc1, 0xc1, 0xff], 4),
            ("bin16", vec![0xc5, 0, 1, 0xc1, 0xff], 4),
            ("bin32", vec![0xc6, 0, 0, 0, 1, 0xc1, 0xff], 6),
            ("empty bin8", vec![0xc4, 0, 0xff], 2),
            ("fixext1", vec![0xd4, 1, 9, 0xff], 3),
            ("fixext2", vec![0xd5, 1, 9, 9, 0xff], 4),
            ("fixext4", vec![0xd6, 1, 9, 9, 9, 9, 0xff], 6),
            (
                "fixext8, the Fluent event time",
                vec![0xd7, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0xff],
                10,
            ),
            ("fixext16", [&[0xd8, 1][..], &[9; 16], &[0xff]].concat(), 18),
            ("ext8", vec![0xc7, 3, 1, 9, 9, 9, 0xff], 6),
            ("ext16", vec![0xc8, 0, 1, 1, 9, 0xff], 5),
            ("ext32", vec![0xc9, 0, 0, 0, 1, 1, 9, 0xff], 7),
            ("empty ext8", vec![0xc7, 0, 5, 0xff], 3),
            ("empty fixarray", vec![0x90, 0xff], 1),
            ("empty fixmap", vec![0x80, 0xff], 1),
            ("empty array16", vec![0xdc, 0, 0, 0xff], 3),
            ("empty map32", vec![0xdf, 0, 0, 0, 0, 0xff], 5),
            ("fixarray", vec![0x92, 0x01, 0x02, 0xff], 3),
            ("array16", vec![0xdc, 0, 2, 0x01, 0x02, 0xff], 5),
            ("array32", vec![0xdd, 0, 0, 0, 2, 0xc0, 0xc0, 0xff], 7),
            (
                "fixmap, a pair being two items",
                vec![0x81, 0x01, 0x02, 0xff],
                3,
            ),
            ("map16", vec![0xde, 0, 1, 0x01, 0x02, 0xff], 5),
            ("map32", vec![0xdf, 0, 0, 0, 1, 0x01, 0x02, 0xff], 7),
            (
                "a Forward entry: an event time and a map holding an array",
                vec![
                    0x92, 0xd7, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0x81, 0xa1, b'k', 0x92, 0xa1, b'v',
                    0xc0, 0xff,
                ],
                18,
            ),
            (
                "an item that closes two containers at once",
                vec![0x92, 0x01, 0x91, 0x91, 0x02, 0xff],
                5,
            ),
            (
                "marker bytes inside a string are text",
                vec![0xa2, 0xc1, 0x92, 0xff],
                3,
            ),
        ];
        for (name, bytes, len) in cases {
            assert_eq!(whole(&bytes), end(len), "{name}");
            for first in 0..bytes.len() {
                assert_eq!(
                    split(&bytes, first),
                    end(len),
                    "{name} read in two at {first}"
                );
            }
        }
    }

    #[test]
    fn a_value_cut_anywhere_needs_more() {
        let value = vec![
            0x93, 0xd7, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0x82, 0xa1, b'a', 0xcd, 1, 2, 0xa1, b'b', 0xdc,
            0, 1, 0xc5, 0, 2, 9, 9, 0xdb, 0, 0, 0, 2, b'x', b'y',
        ];
        assert_eq!(whole(&value), end(value.len()));
        for cut in 0..value.len() {
            let got = whole(&value[..cut]);
            assert!(
                matches!(got, PackStep::More(at) if at <= cut),
                "cut at {cut}: {got:?}"
            );
        }
    }

    #[test]
    fn a_cut_scan_resumes_at_the_front_of_what_it_couldnt_read() {
        let cases: [(&str, &[u8], PackStep); 8] = [
            ("a u16 cut after its marker", &[0xcd], more(0)),
            ("a u64 cut inside its number", &[0xcf, 0, 0, 0], more(0)),
            ("a str16 cut inside its length", &[0xda, 0], more(0)),
            ("an ext32 cut before its type", &[0xc9, 0, 0, 0, 1], more(0)),
            ("a fixext8 cut inside its body", &[0xd7, 0, 1], more(3)),
            (
                "an array cut inside its second item",
                &[0x92, 1, 0xcd, 1],
                more(2),
            ),
            ("a string cut inside its body", &[0xa3, b'a'], more(2)),
            (
                "a map cut after its first key",
                &[0x81, 0xa1, b'k'],
                more(3),
            ),
        ];
        for (name, bytes, want) in cases {
            assert_eq!(whole(bytes), want, "{name}");
        }
    }

    #[test]
    fn the_reserved_marker_fails_wherever_it_stands() {
        let cases: [(&str, &[u8], PackStep); 5] = [
            ("alone", &[0xc1], bad(0, RESERVED)),
            ("before a value", &[0xc1, 0xc0], bad(0, RESERVED)),
            ("inside an array", &[0x92, 0x01, 0xc1], bad(2, RESERVED)),
            ("as a map key", &[0x81, 0xc1, 0x01], bad(1, RESERVED)),
            (
                "inside a nested value",
                &[0x81, 0x01, 0x91, 0xc1],
                bad(3, RESERVED),
            ),
        ];
        for (name, bytes, want) in cases {
            assert_eq!(whole(bytes), want, "{name}");
        }
        // Inside a body it is a byte of the text.
        assert_eq!(whole(&[0xa1, 0xc1]), end(2));
    }

    #[test]
    fn nesting_is_bounded_at_the_depth_the_parsers_hold() {
        assert_eq!(whole(&nested(MAX_DEPTH)), end(MAX_DEPTH + 1));
        assert_eq!(whole(&nested(MAX_DEPTH + 1)), bad(MAX_DEPTH, TOO_DEEP));
        // An empty container is a level too.
        let mut empty = vec![0x91; MAX_DEPTH];
        empty.push(0x90);
        assert_eq!(whole(&empty), bad(MAX_DEPTH, TOO_DEEP));
        // So is a map's value.
        let pairs: Vec<u8> = [0x81, 0x01]
            .into_iter()
            .cycle()
            .take(2 * (MAX_DEPTH + 1))
            .collect();
        assert_eq!(whole(&pairs), bad(2 * MAX_DEPTH, TOO_DEEP));
        // A run of openers holds no more than the bound however long it is.
        let mut pack = Pack::default();
        assert!(matches!(
            pack.run(&vec![0x91; 1 << 20], 0),
            PackStep::Bad { .. }
        ));
        assert!(pack.open().len() <= MAX_DEPTH);
    }

    /// A scan under limits, held as the scanner holds one.
    struct Within {
        pack: Pack,
        limits: Limits,
    }

    impl Within {
        fn new(depth: usize, values: usize) -> Self {
            Self {
                pack: Pack::default(),
                limits: Limits::new(depth, values),
            }
        }

        fn run(&mut self, buf: &[u8], at: usize) -> PackStep {
            self.pack.run_within(&mut self.limits, buf, at)
        }

        /// The items still to read in each open container, the innermost last.
        fn open(&self) -> Vec<u64> {
            let shallow = self.pack.depth.min(MAX_DEPTH);
            let past = self.pack.depth.saturating_sub(MAX_DEPTH);
            [&self.pack.open[..shallow], &self.limits.deep[..past]].concat()
        }
    }

    /// `bytes` scanned whole under a depth limit and a value budget.
    fn limited(depth: usize, values: usize, bytes: &[u8]) -> PackStep {
        Within::new(depth, values).run(bytes, 0)
    }

    /// `bytes` read as `first` bytes and then the rest, under the limits.
    fn limited_split(depth: usize, values: usize, bytes: &[u8], first: usize) -> PackStep {
        let mut within = Within::new(depth, values);
        match within.run(&bytes[..first], 0) {
            PackStep::More(at) => within.run(bytes, at),
            done => done,
        }
    }

    #[test]
    fn the_default_limits_are_no_limits() {
        assert!(Limits::of(MAX_DEPTH, usize::MAX).is_none());
        assert!(Limits::of(MAX_DEPTH - 1, usize::MAX).is_some());
        assert!(Limits::of(MAX_DEPTH, usize::MAX - 1).is_some());
        // The same scan, run under limits that say the same.
        let value = nested(MAX_DEPTH);
        assert_eq!(limited(MAX_DEPTH, usize::MAX, &value), whole(&value));
    }

    #[test]
    fn a_depth_limit_sets_how_many_containers_may_nest() {
        for depth in [1, 2, 3, 63, 64, 65, 200, 1_024] {
            let name = format!("a limit of {depth}");
            assert_eq!(
                limited(depth, usize::MAX, &nested(depth)),
                end(depth + 1),
                "{name}"
            );
            assert_eq!(
                limited(depth, usize::MAX, &nested(depth + 1)),
                bad(depth, PAST_DEPTH),
                "{name}"
            );
            let bytes = nested(depth);
            for first in 0..bytes.len() {
                assert_eq!(
                    limited_split(depth, usize::MAX, &bytes, first),
                    end(depth + 1),
                    "{name}, read in two at {first}"
                );
            }
        }
        // An empty container is a level, and so is a map's value.
        assert_eq!(limited(2, usize::MAX, &[0x91, 0x90]), end(2));
        assert_eq!(limited(1, usize::MAX, &[0x91, 0x90]), bad(1, PAST_DEPTH));
        assert_eq!(
            limited(1, usize::MAX, &[0x81, 0x01, 0x81, 0x01, 0x01]),
            bad(2, PAST_DEPTH)
        );
        // A scalar nests nothing, so a limit of 0 rejects containers.
        assert_eq!(limited(0, usize::MAX, &[0x01]), end(1));
        assert_eq!(limited(0, usize::MAX, &[0x90]), bad(0, PAST_DEPTH));
    }

    #[test]
    fn a_scan_past_the_inline_depth_reuses_its_slots_and_closes_every_level() {
        let mut within = Within::new(300, usize::MAX);
        for _ in 0..3 {
            assert_eq!(within.run(&nested(300), 0), end(301));
            assert!(within.pack.idle());
        }
        // Items counted down level by level past the inline levels.
        let mut mixed = vec![0x92; 100];
        mixed.extend_from_slice(&[0xc0; 101]);
        let mut within = Within::new(300, usize::MAX);
        assert_eq!(within.run(&mixed, 0), end(mixed.len()));
        assert_eq!(within.limits.deep.len(), 36);
        // Cut inside the deep levels, the counts survive the read.
        let mut within = Within::new(300, usize::MAX);
        assert_eq!(within.run(&mixed[..120], 0), more(120));
        assert_eq!(within.open().len(), 81);
        assert_eq!(within.run(&mixed, 120), end(mixed.len()));
        // A run of openers holds no more than the limit however long it is.
        let mut within = Within::new(300, usize::MAX);
        assert_eq!(within.run(&vec![0x91; 1 << 20], 0), bad(300, PAST_DEPTH));
        assert_eq!(within.open().len(), 300);
    }

    #[test]
    fn a_value_budget_counts_the_value_and_every_item_in_it() {
        let nils = |n: usize| -> Vec<u8> {
            let mut bytes = vec![0xdc, 0, u8::try_from(n).unwrap()];
            bytes.resize(3 + n, 0xc0);
            bytes
        };
        let cases: [(&str, Vec<u8>, usize, PackStep); 14] = [
            ("a number alone", vec![0x01], 1, end(1)),
            ("an empty array alone", vec![0x90], 1, end(1)),
            (
                "a string and its bytes are one value",
                vec![0xa3, 1, 2, 3],
                1,
                end(4),
            ),
            ("an array of 2 is 3 values", vec![0x92, 1, 2], 3, end(3)),
            (
                "one value under that",
                vec![0x92, 1, 2],
                2,
                bad(0, PAST_VALUES),
            ),
            ("a map's pair is 2 items", vec![0x81, 1, 2], 3, end(3)),
            ("a map one under", vec![0x81, 1, 2], 2, bad(0, PAST_VALUES)),
            ("an array of 5 nils is 6 values", nils(5), 6, end(8)),
            ("one under", nils(5), 5, bad(0, PAST_VALUES)),
            (
                "a nested array counts its own header and items",
                vec![0x92, 0x92, 1, 2, 3],
                5,
                end(5),
            ),
            (
                "the inner header is the one that goes over",
                vec![0x92, 0x92, 1, 2, 3],
                4,
                bad(1, PAST_VALUES),
            ),
            (
                "a header declaring 2^32 - 1 items is rejected before they arrive",
                vec![0xdd, 0xff, 0xff, 0xff, 0xff],
                1_000,
                bad(0, PAST_VALUES),
            ),
            (
                "a map header declaring 2^32 - 1 pairs, past a u32",
                vec![0xdf, 0xff, 0xff, 0xff, 0xff],
                usize::try_from(u32::MAX).unwrap(),
                bad(0, PAST_VALUES),
            ),
            (
                "a budget of 0 reads as 1",
                vec![0x91, 1],
                0,
                bad(0, PAST_VALUES),
            ),
        ];
        for (name, bytes, values, want) in cases {
            assert_eq!(limited(MAX_DEPTH, values, &bytes), want, "{name}");
            if let PackStep::End(len) = want {
                for first in 0..len {
                    assert_eq!(
                        limited_split(MAX_DEPTH, values, &bytes, first),
                        want,
                        "{name}, read in two at {first}"
                    );
                }
            }
        }
    }

    #[test]
    fn each_value_has_the_whole_budget_and_a_rewind_gives_it_back() {
        let two = [0x92, 1, 2];
        let mut within = Within::new(MAX_DEPTH, 3);
        for _ in 0..3 {
            assert_eq!(within.run(&two, 0), end(3));
        }
        assert_eq!(within.run(&[0x93, 1, 2, 3], 0), bad(0, PAST_VALUES));
        within.pack.reset();
        within.limits.rewind();
        assert_eq!(within.run(&two, 0), end(3));
        // A value that spent part of its budget and was cut, then forgotten.
        assert_eq!(within.run(&[0x92, 1], 0), more(2));
        within.pack.reset();
        within.limits.rewind();
        assert_eq!(within.run(&two, 0), end(3));
    }

    #[test]
    fn a_budget_of_no_bound_holds_a_map_that_declares_more_than_a_u32() {
        // 2 * (2^32 - 1) items, as a 32-bit `usize` budget would reject.
        let map = [0xdf, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(limited(1, usize::MAX, &map), more(5));
    }

    #[test]
    fn the_largest_counts_are_counted_down_and_never_reserved() {
        let largest = [0xff, 0xff, 0xff, 0xff];
        let mut array = Pack::default();
        assert_eq!(array.run(&[&[0xdd][..], &largest].concat(), 0), more(5));
        assert_eq!(array.open(), [u64::from(u32::MAX)]);
        let mut map = Pack::default();
        assert_eq!(map.run(&[&[0xdf][..], &largest].concat(), 0), more(5));
        assert_eq!(map.open(), [2 * u64::from(u32::MAX)]);
        let mut text = Pack::default();
        assert_eq!(text.run(&[&[0xdb][..], &largest].concat(), 0), more(5));
        assert_eq!(text.body, u64::from(u32::MAX));
        assert_eq!(text.run(&vec![0; 1 << 16], 0), more(1 << 16));
        assert_eq!(text.body, u64::from(u32::MAX) - (1 << 16));
    }

    #[test]
    fn a_reset_forgets_the_value_in_progress_and_a_spent_stream() {
        let mut pack = Pack::default();
        assert!(matches!(pack.run(&[0x92, 0x01], 0), PackStep::More(_)));
        pack.reset();
        assert_eq!(pack.run(&[0xc0], 0), end(1));
        pack.spend();
        assert!(pack.spent());
        pack.reset();
        assert!(!pack.spent());
    }
}
