// Project:   grippo
// File:      crates/grippo/src/sub/framing/frame/container.rs
// Purpose:   Container log lines joined from the pieces a runtime split them into
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A container runtime splits a long line into pieces: CRI marks each piece
//! but the last `P`, and the json-file driver leaves the trailing newline
//! off every piece's `log` but the last. The pieces of one line join here,
//! stdout and stderr apart, into a line of the same format, so the `cri` and
//! `ndjson` parsers read it as they read a whole one.

use std::borrow::Cow;
use std::ops::Range;
use std::time::{Duration, Instant};

use crate::sub::parser::parse::cri::tag as cri_tag;
use memchr::memchr;
use serde::{Deserialize, Serialize};

use super::Frame;
use super::json::members;
use crate::sub::core::escape::backslash_run;
use crate::sub::core::space::skip_space;
use crate::sub::json::json::string_is;

/// Which container log format the lines are in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ContainerFormat {
    /// `<time> <stream> <P|F>[:<tags>] <message>`, the CRI format a kubelet's
    /// runtime writes.
    #[default]
    Cri,
    /// A JSON object a line with `log`, `stream` and `time`, as the
    /// json-file logging driver writes.
    JsonFile,
}

/// Settings for [`FramingConfig::Container`](super::FramingConfig::Container).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct ContainerConfig {
    /// The lines' format.
    pub format: ContainerFormat,
    /// Most bytes one joined line holds. A line that would grow past it, or
    /// past 64 tags, is released as it stands, still marked as a piece, and
    /// the piece that didn't fit starts the next line.
    pub max_bytes: usize,
    /// How long a line waits for its next piece, in milliseconds. The next
    /// input or a flush releases one that has waited this long.
    pub timeout_ms: u64,
}

impl Default for ContainerConfig {
    fn default() -> Self {
        Self {
            format: ContainerFormat::Cri,
            max_bytes: 1 << 20,
            timeout_ms: 1000,
        }
    }
}

/// Most tags a joined line holds past its flag, as its pieces wrote them. A
/// piece that would take it past releases the line as it stands, and a first
/// piece with more goes on alone.
const MAX_TAGS: usize = 64;

/// The bytes a line's later tags keep room for between lines.
const TAGS_KEEP: usize = 256;

/// The line being joined on each stream: stdout, then stderr.
#[derive(Debug, Default, Clone)]
pub(super) struct Joins {
    runs: [Run; 2],
    /// Lines begun so far, which orders the lines held.
    begun: u64,
}

/// A line joined from the pieces so far.
#[derive(Debug, Default, Clone)]
struct Run {
    /// The first piece up to the end of its message, with each later piece's
    /// message added.
    bytes: Vec<u8>,
    /// The first piece after its message: nothing for a CRI line, the rest of
    /// a json-file line from the closing quote of its `log`. It goes back on
    /// at release, so a piece added moves none of it.
    tail: Vec<u8>,
    /// The CRI tag as the first piece wrote it, set to `F` and the line's tags
    /// when the last piece arrives.
    tag: Range<usize>,
    /// The tags of the pieces after the first, each piece's tag field from its
    /// first `:` as it wrote it, one after another. The first piece's are in
    /// `bytes`. These are bytes, whatever the tags are, so what a line holds
    /// is bounded by its size.
    tags: Vec<u8>,
    /// The tags the line holds, the first piece's included.
    tag_count: usize,
    /// Where the line began among the lines begun, so lines held on both
    /// streams come out in the order their first pieces arrived.
    order: u64,
    /// When the latest piece arrived, while a line is held.
    latest: Option<Instant>,
}

impl Run {
    /// Hand on the line with the tags the pieces carried. `whole` marks it
    /// `F`, the last piece having arrived. Any other release keeps the flag
    /// the first piece wrote, `P`.
    fn release(&mut self, whole: bool) -> Frame<'static> {
        let Range { start, end } = self.tag.clone();
        if end > start {
            if whole {
                self.bytes[start] = b'F';
            }
            drop(self.bytes.splice(end..end, self.tags.drain(..)));
        }
        self.bytes.extend_from_slice(&self.tail);
        self.tail.clear();
        self.tail.shrink_to(TAGS_KEEP);
        self.tags.clear();
        self.tags.shrink_to(TAGS_KEEP);
        self.tag_count = 0;
        self.latest = None;
        Frame::new(std::mem::take(&mut self.bytes))
    }

    /// The length the line has when released: its bytes, the first piece's
    /// tail and the later tags.
    const fn projected(&self) -> usize {
        self.bytes.len() + self.tail.len() + self.tags.len()
    }

    fn waited_out(&self, c: &ContainerConfig, now: Instant) -> bool {
        self.latest
            .is_some_and(|latest| now.duration_since(latest) >= Duration::from_millis(c.timeout_ms))
    }

    /// Hold `line`, the first piece, as line `order`. Every tag it wrote is
    /// kept, so a line released alone is the line that came in.
    fn begin(&mut self, line: &[u8], piece: &Piece, order: u64, now: Instant) {
        let (head, tail) = line.split_at(piece.message.end);
        self.bytes.clear();
        self.bytes.extend_from_slice(head);
        self.tail.clear();
        self.tail.extend_from_slice(tail);
        self.tag = piece.tag.clone();
        self.tags.clear();
        self.tag_count = tags_in(&line[piece.tag.clone()]).count;
        self.order = order;
        self.latest = Some(now);
    }

    /// Add a later piece's `message` and the tags of its field `tag`.
    fn add(&mut self, message: &[u8], tag: &[u8], now: Instant) {
        let later = tags_in(tag);
        self.bytes.reserve(message.len() + later.text.len());
        self.tags.extend_from_slice(later.text);
        self.tag_count += later.count;
        self.bytes.extend_from_slice(message);
        self.latest = Some(now);
    }
}

/// The tags of a tag field after the first, as written.
struct Tags<'t> {
    /// The field from its first `:`, empty when it has none.
    text: &'t [u8],
    /// How many tags: an empty one is a tag and a repeat is another.
    count: usize,
}

fn tags_in(field: &[u8]) -> Tags<'_> {
    let text = &field[memchr(b':', field).unwrap_or(field.len())..];
    Tags {
        text,
        count: memchr::memchr_iter(b':', text).count(),
    }
}

/// One line read as a piece.
struct Piece {
    /// 0 for stdout, 1 for stderr.
    stream: usize,
    /// The message, as a range of the line: a CRI line's text, or the body
    /// of a json-file line's `log` string.
    message: Range<usize>,
    /// Whether the line ends with this piece.
    last: bool,
    /// The CRI tag's range, empty for json-file.
    tag: Range<usize>,
}

const fn stream(name: &[u8]) -> Option<usize> {
    match name {
        b"stdout" => Some(0),
        b"stderr" => Some(1),
        _ => None,
    }
}

/// The stream and the start of the tag field of a CRI line: `<time> <stream> `.
fn cri_stream(line: &[u8]) -> Option<(usize, usize)> {
    let time = memchr(b' ', line).filter(|&end| end > 0)?;
    let name = time + 1;
    let name_end = name + memchr(b' ', &line[name..])?;
    Some((stream(&line[name..name_end])?, name_end + 1))
}

/// A CRI line: `<time> <stream> <tag> <message>`, the tag `P` or `F` and any
/// `:` tags after it.
fn cri(line: &[u8]) -> Option<Piece> {
    let (stream, tag) = cri_stream(line)?;
    let field = cri_tag(&line[tag..])?;
    let tag_end = tag + field.end;
    Some(Piece {
        stream,
        message: tag_end + 1..line.len(),
        last: !field.partial,
        tag: tag..tag_end,
    })
}

/// A json-file line: an object whose `log` and `stream` are strings.
fn json_file(line: &[u8]) -> Option<Piece> {
    let open = skip_space(line, 0);
    if line.get(open) != Some(&b'{') {
        return None;
    }
    let (mut log, mut name) = (None, None);
    let mut entries = members(line, open);
    for entry in entries.by_ref() {
        let (key, value) = entry.ok()?;
        if string_is(&line[key.clone()], b"log") {
            log = Some(value);
        } else if string_is(&line[key], b"stream") {
            name = Some(value);
        }
    }
    if skip_space(line, entries.close_end().ok()?) != line.len() {
        return None;
    }
    let (log, name) = (log?, name?);
    if line[log.start] != b'"' || line[name.start] != b'"' {
        return None;
    }
    let body = log.start + 1..log.end - 1;
    Some(Piece {
        stream: quoted_stream(&line[name])?,
        last: ends_in_newline(&line[body.clone()]),
        message: body,
        tag: 0..0,
    })
}

/// The stream a json-file line names, whether or not the line can join: the
/// `stream` string of a line that is one whole JSON object. A line that isn't
/// valid JSON, or whose `stream` isn't a string naming one, names none.
fn json_stream(line: &[u8]) -> Option<usize> {
    #[derive(Deserialize)]
    struct Named<'a> {
        #[serde(borrow)]
        stream: Cow<'a, str>,
    }
    let named: Named<'_> = serde_json::from_slice(line).ok()?;
    stream(named.stream.as_bytes())
}

/// The stream a quoted JSON string names, once decoded.
fn quoted_stream(quoted: &[u8]) -> Option<usize> {
    if string_is(quoted, b"stdout") {
        Some(0)
    } else if string_is(quoted, b"stderr") {
        Some(1)
    } else {
        None
    }
}

/// Whether a JSON string's body ends in the escape `\n`.
fn ends_in_newline(body: &[u8]) -> bool {
    body.strip_suffix(b"n")
        .is_some_and(|rest| backslash_run(rest) % 2 == 1)
}

/// Join the lines of `input`, appending each whole line to `out`.
pub(super) fn frame<'a>(
    c: &ContainerConfig,
    input: &'a [u8],
    joins: &mut Joins,
    now: Instant,
    out: &mut impl Extend<Frame<'a>>,
) {
    let mut rest = input;
    while !rest.is_empty() {
        let end = memchr(b'\n', rest).unwrap_or(rest.len());
        let line = &rest[..end];
        rest = rest.get(end + 1..).unwrap_or_default();
        if !line.is_empty() {
            expire(c, joins, now, out);
            piece(c, line, joins, now, out);
        }
    }
}

fn piece<'a>(
    c: &ContainerConfig,
    line: &'a [u8],
    joins: &mut Joins,
    now: Instant,
    out: &mut impl Extend<Frame<'a>>,
) {
    let read = match c.format {
        ContainerFormat::Cri => cri(line),
        ContainerFormat::JsonFile => json_file(line),
    };
    let Some(piece) = read else {
        // A line that can't join stands where it came: after the lines it
        // could have interrupted.
        interrupt(c, line, joins, out);
        out.extend([Frame::new(line)]);
        return;
    };
    let later = tags_in(&line[piece.tag.clone()]);
    let order = joins.begun;
    let run = &mut joins.runs[piece.stream];
    if run.latest.is_some()
        && (run.projected() + piece.message.len() + later.text.len() > c.max_bytes
            || run.tag_count + later.count > MAX_TAGS)
    {
        out.extend([run.release(false)]);
    }
    if run.latest.is_none() {
        if piece.last || line.len() > c.max_bytes || later.count > MAX_TAGS {
            out.extend([Frame::new(line)]);
        } else {
            run.begin(line, &piece, order, now);
            joins.begun += 1;
        }
        return;
    }
    run.add(&line[piece.message.clone()], &line[piece.tag.clone()], now);
    if piece.last {
        out.extend([run.release(true)]);
    }
}

/// Release every line held on either stream that has waited out its timeout at
/// `now`, the earliest first. A line is released before the next line is taken,
/// whichever stream that one is on, so a stream with nothing more to say still
/// has its line released by the traffic on the other. The check allocates
/// nothing. Releasing a line builds its record, which can allocate once.
fn expire<'a>(
    c: &ContainerConfig,
    joins: &mut Joins,
    now: Instant,
    out: &mut impl Extend<Frame<'a>>,
) {
    let late = [
        joins.runs[0].waited_out(c, now),
        joins.runs[1].waited_out(c, now),
    ];
    match late {
        [false, false] => {}
        [true, false] => out.extend([joins.runs[0].release(false)]),
        [false, true] => out.extend([joins.runs[1].release(false)]),
        [true, true] => {
            let first = usize::from(joins.runs[0].order > joins.runs[1].order);
            out.extend([joins.runs[first].release(false)]);
            out.extend([joins.runs[1 - first].release(false)]);
        }
    }
}

/// Release the lines held that a line which isn't a piece could have joined:
/// those of its stream, or of both when it names none. The earliest comes out
/// first.
fn interrupt<'a>(
    c: &ContainerConfig,
    line: &[u8],
    joins: &mut Joins,
    out: &mut impl Extend<Frame<'a>>,
) {
    let named = match c.format {
        ContainerFormat::Cri => cri_stream(line).map(|(stream, _)| stream),
        ContainerFormat::JsonFile => json_stream(line),
    };
    let streams: Vec<usize> = (0..2)
        .filter(|&stream| {
            joins.runs[stream].latest.is_some() && named.is_none_or(|named| named == stream)
        })
        .collect();
    release_in_order(joins, streams, out);
}

/// Release the lines held on `streams`, earliest first.
fn release_in_order<'a>(
    joins: &mut Joins,
    mut streams: Vec<usize>,
    out: &mut impl Extend<Frame<'a>>,
) {
    streams.sort_by_key(|&stream| joins.runs[stream].order);
    for stream in streams {
        out.extend([joins.runs[stream].release(false)]);
    }
}

/// Release a line that has waited out its timeout at `now`, or every held
/// line when `now` is `None`.
pub(super) fn flush(
    c: &ContainerConfig,
    joins: &mut Joins,
    now: Option<Instant>,
    out: &mut impl Extend<Frame<'static>>,
) {
    let streams: Vec<usize> = (0..2)
        .filter(|&stream| {
            let run = &joins.runs[stream];
            now.map_or_else(|| run.latest.is_some(), |now| run.waited_out(c, now))
        })
        .collect();
    release_in_order(joins, streams, out);
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    /// A line that held many tags gives its room back on release, whatever it
    /// held, so what a stream keeps between lines is a fixed size.
    #[test]
    fn a_released_line_gives_back_its_tag_room() {
        let c = ContainerConfig::default();
        let mut joins = Joins::default();
        let mut out = Vec::new();
        let now = Instant::now();
        let tags = "t".repeat(50);
        let mut input = String::new();
        for n in 0..1000 {
            writeln!(input, "2026-11-26T00:22:33Z stdout P:{tags} {n}").unwrap();
        }
        frame(&c, input.as_bytes(), &mut joins, now, &mut out);
        assert!(out.len() > 1, "the count bound released the line held");
        let mut held = Vec::new();
        flush(&c, &mut joins, None, &mut held);
        for run in &joins.runs {
            assert!(run.tags.capacity() <= TAGS_KEEP, "{}", run.tags.capacity());
            assert_eq!(run.tags.len(), 0);
            assert_eq!(run.tag_count, 0);
        }
    }
}
