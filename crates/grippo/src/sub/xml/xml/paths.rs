// Project:   grippo
// File:      crates/grippo/src/sub/xml/xml/paths.rs
// Purpose:   Many XML paths read from a raw document in one pass, with no tree and no event stream
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Many paths read from a raw XML document in one pass.
//!
//! [`Paths`] compiles a set of [`XmlPath`]s into a tree of wanted elements. A
//! read goes through the document once: each element on a wanted path has its
//! children's names looked up in that tree, every other element is skipped by
//! counting its tags with no name, attribute or text read, and the walk stops
//! once every path has its answer. Each path gets a [`Slot`]: the value's raw
//! bytes and its [`XmlKind`], or why there's none. Where two steps of the set
//! match one element, its content is read once for each.
//!
//! ```
//! use grippo::xml::{Paths, Slot, Slots, XmlKind, XmlPath};
//!
//! let paths = Paths::new([
//!     XmlPath::parse("Event.System.EventID")?,
//!     XmlPath::parse("Event.System.Provider@Name")?,
//!     XmlPath::parse(r#"Event.EventData.Data[@Name="TargetUserName"]"#)?,
//!     XmlPath::parse("Event.EventData.Data[1]")?,
//!     XmlPath::parse("Event.System.EventID.Value")?,
//! ]);
//! let mut slots = Slots::new();
//! let doc = br#"<Event xmlns="urn:example:event"><System><Provider Name="Security"/><EventID>4624</EventID></System><EventData><Data Name="SubjectUserName">svc</Data><Data Name="TargetUserName">a &amp; b</Data></EventData></Event>"#;
//! let values = paths.read_with(doc, &mut slots);
//!
//! let id = values.get(0).and_then(Slot::found);
//! assert_eq!(id.map(|v| (v.text(), v.kind())), Some(("4624", XmlKind::Text)));
//! let provider = values.get(1).and_then(Slot::found).and_then(|v| v.to_str());
//! assert_eq!(provider.as_deref(), Some("Security"));
//! let user = values.get(2).and_then(Slot::found).and_then(|v| v.to_str());
//! assert_eq!(user.as_deref(), Some("a & b"));
//! assert_eq!(values.get(3).and_then(Slot::found).map(|v| v.text()), Some("a &amp; b"));
//! assert_eq!(values.get(4), Some(Slot::WrongParentType(3)));
//! # Ok::<(), grippo::xml::XmlPathError>(())
//! ```

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Range;
use std::str::FromStr;

use memchr::{memchr, memchr2, memchr3, memmem};
use thiserror::Error;

use crate::sub::core::Brief;
pub use crate::sub::core::path::Malformed;
use crate::sub::core::space::{json_space, skip_space};

/// The namespace the `xml` prefix is always bound to.
const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";

/// The most elements a path steps through: a read calls itself for each.
const MAX_STEPS: usize = 256;

/// One path into an XML document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlPath {
    steps: Vec<Step>,
    /// An attribute of the last element, when the path ends in one.
    attribute: Option<Name>,
}

/// An element or attribute name: its local name, and the namespace URI it
/// must be in when the path gave it a prefix.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Name {
    local: Box<str>,
    namespace: Option<Box<str>>,
}

/// Which of the children with a step's name the step takes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Select {
    /// The nth, from 0.
    Nth(usize),
    /// The first whose attribute has this value.
    Attribute(Name, Box<str>),
}

/// One element step down a path.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Step {
    name: Name,
    select: Select,
}

/// Why a path can't be built.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum XmlPathError {
    /// A path with no steps.
    #[error("a path needs at least one element")]
    Empty,
    /// Path text that isn't a path.
    #[error("{reason} at byte {offset}")]
    Syntax {
        /// The byte offset where reading stopped.
        offset: usize,
        /// What was expected there.
        reason: &'static str,
    },
    /// A prefix with no namespace bound to it.
    #[error("the prefix {:?} has no namespace bound to it", Brief(.prefix))]
    UnboundPrefix {
        /// The prefix.
        prefix: String,
    },
}

impl XmlPath {
    /// A path in text, read with no prefixes bound but `xml`.
    ///
    /// # Errors
    ///
    /// As [`XmlPath::parse_prefixed`].
    pub fn parse(text: &str) -> Result<Self, XmlPathError> {
        Self::parse_prefixed(text, &[])
    }

    /// A path in text, its prefixes read through `prefixes`, each a prefix
    /// and the namespace URI bound to it.
    ///
    /// - `a.b.c` steps through three elements, each the first child of its
    ///   parent with that name.
    /// - `a.b@id` is the attribute `id` of `b`.
    /// - `a.b[2]` is the third `b`, counted from 0 as `json::Path` counts.
    /// - `a.b[@Name="x"]` is the first `b` whose attribute `Name` is `x`,
    ///   written in `"` or `'` with no escapes.
    /// - A name with no prefix matches the local name in any namespace. `e:b`
    ///   matches `b` only in the namespace bound to `e`. `xml` is always bound.
    ///
    /// A name can't hold `.`, `[`, `]`, `@`, `=`, a quote or whitespace.
    ///
    /// # Errors
    ///
    /// [`XmlPathError::Empty`] for empty text, [`XmlPathError::Syntax`] for an empty
    /// name, a bracket holding neither an index nor a predicate, text after
    /// the attribute, or more than 256 elements, and
    /// [`XmlPathError::UnboundPrefix`] for a prefix not in `prefixes`.
    pub fn parse_prefixed(text: &str, prefixes: &[(&str, &str)]) -> Result<Self, XmlPathError> {
        if text.is_empty() {
            return Err(XmlPathError::Empty);
        }
        let mut reader = PathReader {
            text,
            at: 0,
            prefixes,
        };
        let mut steps = Vec::new();
        loop {
            if steps.len() == MAX_STEPS {
                return Err(syntax(reader.at, "the end of a path of 256 elements"));
            }
            let name = reader.name()?;
            let select = if reader.eat(b'[') {
                reader.select()?
            } else {
                Select::Nth(0)
            };
            steps.push(Step { name, select });
            match reader.peek() {
                None => {
                    return Ok(Self {
                        steps,
                        attribute: None,
                    });
                }
                Some(b'.') => reader.at += 1,
                Some(b'@') => {
                    reader.at += 1;
                    let attribute = Some(reader.name()?);
                    if reader.peek().is_some() {
                        return Err(syntax(reader.at, "the end of the path after an attribute"));
                    }
                    return Ok(Self { steps, attribute });
                }
                Some(_) => return Err(syntax(reader.at, "`.`, `[` or `@` after a name")),
            }
        }
    }
}

impl FromStr for XmlPath {
    type Err = XmlPathError;

    fn from_str(text: &str) -> Result<Self, XmlPathError> {
        Self::parse(text)
    }
}

const fn syntax(at: usize, why: &'static str) -> XmlPathError {
    XmlPathError::Syntax {
        offset: at,
        reason: why,
    }
}

/// Path text as it's read.
struct PathReader<'t, 'p> {
    text: &'t str,
    at: usize,
    prefixes: &'p [(&'p str, &'p str)],
}

impl<'t> PathReader<'t, '_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        let hit = self.peek() == Some(byte);
        self.at += usize::from(hit);
        hit
    }

    fn run(&mut self) -> &'t str {
        let start = self.at;
        let len = self.text.as_bytes()[start..]
            .iter()
            .position(|&b| !path_name_byte(b))
            .unwrap_or(self.text.len() - start);
        self.at += len;
        &self.text[start..start + len]
    }

    /// A name, its prefix resolved.
    fn name(&mut self) -> Result<Name, XmlPathError> {
        let first = self.run().to_owned();
        if first.is_empty() {
            return Err(syntax(self.at, "a name"));
        }
        if !self.eat(b':') {
            return Ok(Name {
                local: first.into_boxed_str(),
                namespace: None,
            });
        }
        let local = self.run();
        if local.is_empty() {
            return Err(syntax(self.at, "a local name after `:`"));
        }
        let namespace = if first == "xml" {
            XML_NAMESPACE
        } else {
            self.prefixes
                .iter()
                .find(|(prefix, _)| *prefix == first)
                .map(|(_, uri)| *uri)
                .ok_or(XmlPathError::UnboundPrefix { prefix: first })?
        };
        Ok(Name {
            local: local.into(),
            namespace: Some(namespace.into()),
        })
    }

    /// The inside of a `[...]`, from just past the `[` to just past the `]`.
    fn select(&mut self) -> Result<Select, XmlPathError> {
        let select = if self.eat(b'@') {
            let name = self.name()?;
            if !self.eat(b'=') {
                return Err(syntax(self.at, "`=` after the attribute"));
            }
            let quote = self
                .peek()
                .filter(|&b| b == b'"' || b == b'\'')
                .ok_or_else(|| syntax(self.at, "a quoted value"))?;
            let from = self.at + 1;
            let len = memchr(quote, &self.text.as_bytes()[from..])
                .ok_or_else(|| syntax(self.at, "a closing quote"))?;
            self.at = from + len + 1;
            Select::Attribute(name, self.text[from..from + len].into())
        } else {
            let from = self.at;
            let digits = self.text.as_bytes()[from..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            let text = &self.text[from..from + digits];
            if text.len() > 1 && text.starts_with('0') {
                return Err(syntax(from, "an index with no leading zero"));
            }
            let index = text
                .parse::<usize>()
                .map_err(|_| syntax(from, "an index or `@`"))?;
            self.at += digits;
            Select::Nth(index)
        };
        if !self.eat(b']') {
            return Err(syntax(self.at, "`]`"));
        }
        Ok(select)
    }
}

/// Whether `b` can be part of a name in path text.
const fn path_name_byte(b: u8) -> bool {
    !matches!(
        b,
        b'.' | b'[' | b']' | b'@' | b'=' | b':' | b'"' | b'\'' | b' ' | b'\t' | b'\n' | b'\r'
    )
}

/// What a found value holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlKind {
    /// An element with no child elements and text that isn't all whitespace,
    /// or any attribute.
    Text,
    /// An element with at least one child element.
    Element,
    /// An element with no child elements and no text but whitespace.
    Empty,
}

/// Where a found value sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// Between an element's tags.
    Content,
    /// Between an attribute's quotes.
    Attribute,
}

/// A value found in the document: its raw bytes and what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Raw<'a> {
    text: &'a str,
    kind: XmlKind,
    /// The value's first byte in the document.
    start: usize,
    /// The `<` of the element whose content this is.
    lt: usize,
    source: Source,
}

impl<'a> Raw<'a> {
    /// The value's offsets in the document it was read from.
    #[must_use]
    pub const fn span(self) -> Range<usize> {
        self.start..self.start + self.text.len()
    }

    /// The offset of the `<` that opens the element holding the value as its
    /// content, `None` for an attribute's value.
    #[must_use]
    pub const fn element_start(self) -> Option<usize> {
        match self.source {
            Source::Content => Some(self.lt),
            Source::Attribute => None,
        }
    }

    /// The value as the document spells it, entities still encoded: an
    /// element's content between its tags, comments, CDATA and child elements
    /// included, or an attribute's value between its quotes.
    #[must_use]
    pub const fn text(self) -> &'a str {
        self.text
    }

    /// What the value holds.
    #[must_use]
    pub const fn kind(self) -> XmlKind {
        self.kind
    }

    /// Whether the value is an attribute's.
    #[must_use]
    pub const fn is_attribute(self) -> bool {
        matches!(self.source, Source::Attribute)
    }

    /// The value as a string, borrowed when it needs no decoding: entities
    /// decoded, line ends read as `\n`, and an element's CDATA kept and its
    /// comments and processing instructions dropped. An attribute's tabs and
    /// line ends read as spaces. `None` for an element with child elements.
    #[must_use]
    pub fn to_str(self) -> Option<Cow<'a, str>> {
        let bytes = self.text.as_bytes();
        let decoded = match self.source {
            Source::Content if self.kind == XmlKind::Element => return None,
            Source::Content => decoded_text(bytes),
            Source::Attribute => decoded_attribute(bytes),
        };
        Some(decoded.ok()?.map_or(Cow::Borrowed(self.text), Cow::Owned))
    }
}

/// What the document holds at one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Slot<'a> {
    /// The value at the path.
    Found(Raw<'a>),
    /// The root element isn't the path's first step.
    MissingRoot,
    /// The element or attribute at this index of the path isn't in its
    /// parent. The attribute's index is the number of element steps.
    MissingField(usize),
    /// The element that should hold the step at this index of the path is
    /// text, with no child elements.
    WrongParentType(usize),
    /// The document is malformed where the path was read.
    Malformed,
}

impl<'a> Slot<'a> {
    /// The value, when one was found.
    #[must_use]
    pub const fn found(self) -> Option<Raw<'a>> {
        match self {
            Self::Found(raw) => Some(raw),
            _ => None,
        }
    }
}

/// A compiled set of paths, read together from each document. `Send + Sync`,
/// so one set serves every worker.
#[derive(Debug, Clone)]
pub struct Paths {
    /// Node 0 is the document. Every other node is an element step below its
    /// parent.
    nodes: Vec<Node>,
    /// Each node's children grouped by name, sorted by local name.
    groups: Vec<Group>,
    selects: Vec<Selector>,
    /// Each node's wanted attributes.
    attributes: Vec<Name>,
    plans: Vec<Plan>,
    /// Some name in the set has a namespace, so the walk tracks bindings.
    namespaced: bool,
    /// Names are checked as [`Paths::checking_names`] says.
    names_checked: bool,
}

#[derive(Debug, Clone)]
struct Node {
    groups: Range<usize>,
    selects: Range<usize>,
    attributes: Range<usize>,
    /// A path ends at this element, so its content and kind are wanted.
    leaf: bool,
    /// Answers below and at this node a read still owes: one for finding
    /// the node, one for its content when it's a leaf, one per attribute.
    pending: usize,
}

/// A node's children with one name.
#[derive(Debug, Clone)]
struct Group {
    local: Box<str>,
    namespace: Option<Box<str>>,
    selects: Range<usize>,
    /// Matching a child needs its attributes read.
    attributes: bool,
}

#[derive(Debug, Clone)]
struct Selector {
    select: Select,
    node: usize,
}

#[derive(Debug, Clone)]
struct Plan {
    /// The nodes from the root element down.
    chain: Box<[usize]>,
    /// The wanted attribute, as an index into [`Paths::attributes`].
    attribute: Option<usize>,
}

impl Paths {
    /// Compiles `paths`, one slot each in the order given.
    #[must_use]
    pub fn new<I: IntoIterator<Item = XmlPath>>(paths: I) -> Self {
        let mut tree = Tree::default();
        let plans: Vec<(Vec<usize>, Option<(usize, usize)>)> =
            paths.into_iter().map(|path| tree.insert(path)).collect();
        tree.finish(plans)
    }

    /// The set, checking the name of each child of an element on a wanted
    /// path: one that is skipped must close with its own name, what is inside
    /// it unchecked, and a name holding a quote is refused. A read
    /// then ends each tag where a reader skipping by brackets and quotes
    /// alone ends it, and a fault is [`Slot::Malformed`] for every path read
    /// past it. A child after the last one wanted is passed over unchecked.
    #[must_use]
    pub const fn checking_names(mut self) -> Self {
        self.names_checked = true;
        self
    }

    /// The number of paths.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.plans.len()
    }

    /// Whether the set has no paths.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.plans.is_empty()
    }

    /// Reads every path from the document `xml` in one pass, into `slots`.
    ///
    /// `slots` is scratch reused from one document to the next. A read
    /// allocates nothing once it has grown to this set's size and to the most
    /// attributes and namespace declarations one tag of a document holds, so a
    /// document with more of either grows it, and a namespace URI spelled with
    /// a reference takes a string. The document is read only as far
    /// as the last answer, and its bytes are checked as [`Values::get`] says.
    pub fn read_with<'s, 'a>(&'s self, xml: &'a [u8], slots: &'s mut Slots) -> Values<'s, 'a> {
        let Slots {
            visits,
            attributes,
            counts,
            scope,
            tag,
        } = slots;
        visits.clear();
        visits.resize(self.nodes.len(), Visit::default());
        attributes.clear();
        attributes.resize(self.attributes.len(), Found::default());
        counts.clear();
        counts.resize(self.groups.len(), 0);
        scope.clear();
        if !self.plans.is_empty() {
            // A malformed document keeps what was read before the fault.
            let _ = Walk {
                paths: self,
                doc: xml,
                visits: visits.as_mut_slice(),
                attributes: attributes.as_mut_slice(),
                counts: counts.as_mut_slice(),
                scope,
                tag,
                left: self.nodes[0].pending,
            }
            .document();
        }
        Values {
            paths: self,
            visits: visits.as_slice(),
            attributes: attributes.as_slice(),
            doc: xml,
        }
    }

    /// The groups of `node` whose local name is `local`.
    fn groups_of(&self, node: usize, local: &[u8]) -> Range<usize> {
        let Range { start, end } = self.nodes[node].groups;
        let groups = &self.groups[start..end];
        let from = groups.partition_point(|g| g.local.as_bytes() < local);
        let len = groups[from..]
            .iter()
            .take_while(|g| g.local.as_bytes() == local)
            .count();
        start + from..start + from + len
    }
}

/// The node tree as it's built.
struct Tree {
    children: Vec<Vec<(Name, Select, usize)>>,
    attributes: Vec<Vec<Name>>,
    leaf: Vec<bool>,
    index: HashMap<(usize, Name, Select), usize>,
}

impl Default for Tree {
    fn default() -> Self {
        Self {
            children: vec![Vec::new()],
            attributes: vec![Vec::new()],
            leaf: vec![false],
            index: HashMap::new(),
        }
    }
}

impl Tree {
    /// The chain of nodes `path` goes through, adding the ones that are new,
    /// and its attribute as a node and an index among that node's.
    fn insert(&mut self, path: XmlPath) -> (Vec<usize>, Option<(usize, usize)>) {
        let mut at = 0;
        let mut chain = Vec::with_capacity(path.steps.len());
        for Step { name, select } in path.steps {
            let next = self.children.len();
            let node = *self
                .index
                .entry((at, name.clone(), select.clone()))
                .or_insert(next);
            if node == next {
                self.children.push(Vec::new());
                self.attributes.push(Vec::new());
                self.leaf.push(false);
                self.children[at].push((name, select, next));
            }
            chain.push(node);
            at = node;
        }
        let attribute = match path.attribute {
            None => {
                self.leaf[at] = true;
                None
            }
            Some(name) => {
                let wanted = &mut self.attributes[at];
                let i = wanted.iter().position(|n| *n == name).unwrap_or_else(|| {
                    wanted.push(name);
                    wanted.len() - 1
                });
                Some((at, i))
            }
        };
        (chain, attribute)
    }

    fn finish(self, plans: Vec<(Vec<usize>, Option<(usize, usize)>)>) -> Paths {
        let count = self.children.len();
        let mut nodes = Vec::with_capacity(count);
        let mut groups: Vec<Group> = Vec::new();
        let mut selects = Vec::new();
        let mut attributes = Vec::new();
        let mut namespaced = false;
        for ((mut children, wanted), leaf) in self
            .children
            .into_iter()
            .zip(self.attributes)
            .zip(self.leaf)
        {
            children.sort_unstable();
            let first_group = groups.len();
            let first_select = selects.len();
            for (name, select, node) in children {
                namespaced |= name.namespace.is_some();
                if let Select::Attribute(attribute, _) = &select {
                    namespaced |= attribute.namespace.is_some();
                }
                let fresh = groups.len() == first_group
                    || groups.last().is_some_and(|g: &Group| {
                        *g.local != *name.local || g.namespace != name.namespace
                    });
                if fresh {
                    groups.push(Group {
                        attributes: name.namespace.is_some(),
                        local: name.local,
                        namespace: name.namespace,
                        selects: selects.len()..selects.len(),
                    });
                }
                if let Some(group) = groups.last_mut() {
                    group.attributes |= matches!(select, Select::Attribute(..));
                    group.selects.end += 1;
                }
                selects.push(Selector { select, node });
            }
            let first_attribute = attributes.len();
            namespaced |= wanted.iter().any(|n| n.namespace.is_some());
            attributes.extend(wanted);
            nodes.push(Node {
                groups: first_group..groups.len(),
                selects: first_select..selects.len(),
                attributes: first_attribute..attributes.len(),
                leaf,
                pending: 0,
            });
        }
        // A child's id is always past its parent's, so children are summed first.
        for n in (0..count).rev() {
            let below: usize = selects[nodes[n].selects.clone()]
                .iter()
                .map(|s: &Selector| nodes[s.node].pending)
                .sum();
            let node = &mut nodes[n];
            node.pending =
                usize::from(n != 0) + usize::from(node.leaf) + node.attributes.len() + below;
        }
        let plans = plans
            .into_iter()
            .map(|(chain, attribute)| Plan {
                chain: chain.into_boxed_slice(),
                attribute: attribute.map(|(node, i)| nodes[node].attributes.start + i),
            })
            .collect();
        Paths {
            nodes,
            groups,
            selects,
            attributes,
            plans,
            namespaced,
            names_checked: false,
        }
    }
}

/// Scratch for [`Paths::read_with`], reused from one document to the next. One
/// `Slots` serves any set, and grows to the largest it has read.
#[derive(Debug, Clone, Default)]
pub struct Slots {
    visits: Vec<Visit>,
    attributes: Vec<Found>,
    /// Children of each group's name seen so far in the element being walked.
    counts: Vec<usize>,
    /// Namespace bindings in scope on the walked path.
    scope: Vec<Binding>,
    /// The attributes of the tag last read.
    tag: Vec<Attribute>,
}

impl Slots {
    /// Empty scratch. The first read sizes it.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            visits: Vec::new(),
            attributes: Vec::new(),
            counts: Vec::new(),
            scope: Vec::new(),
            tag: Vec::new(),
        }
    }
}

/// What a read found at one node.
#[derive(Debug, Clone, Copy, Default)]
struct Visit {
    /// One past the `<` of the element the node matched, 0 until one does.
    tag: usize,
    /// The content's offsets.
    start: usize,
    end: usize,
    /// Set once the walk passes the element's close, or for the document
    /// once its root element's tag is read.
    closed: bool,
    kind: Option<XmlKind>,
}

/// What a read found for one wanted attribute.
#[derive(Debug, Clone, Default)]
struct Found {
    /// The element's tag was read.
    read: bool,
    value: Option<Range<usize>>,
}

/// Whether an XML declaration's `encoding` label names UTF-8.
pub const fn utf8_label(label: &[u8]) -> bool {
    label.eq_ignore_ascii_case(b"utf-8") || label.eq_ignore_ascii_case(b"utf8")
}

/// The IANA names and aliases of US-ASCII, ISO-8859-1 and windows-1252,
/// which read ASCII bytes as UTF-8 does.
const ASCII_LABELS: [&[u8]; 23] = [
    b"us-ascii",
    b"ascii",
    b"ansi_x3.4-1968",
    b"iso646-us",
    b"iso-ir-6",
    b"us",
    b"ibm367",
    b"cp367",
    b"csascii",
    b"iso-8859-1",
    b"iso_8859-1",
    b"iso_8859-1:1987",
    b"iso8859-1",
    b"iso88591",
    b"latin1",
    b"l1",
    b"iso-ir-100",
    b"ibm819",
    b"cp819",
    b"csisolatin1",
    b"windows-1252",
    b"cp1252",
    b"x-cp1252",
];

/// Whether an XML declaration's `encoding` label names an encoding that
/// reads a document of ASCII bytes as UTF-8 does.
pub fn ascii_label(label: &[u8]) -> bool {
    ASCII_LABELS.iter().any(|l| label.eq_ignore_ascii_case(l))
}

/// The `<` of the root element, past a byte order mark, the XML declaration,
/// comments, processing instructions and whitespace.
pub fn prolog(doc: &[u8]) -> Result<usize, Malformed> {
    let mut at = if doc.starts_with(crate::sub::core::UTF8_BOM) {
        3
    } else {
        0
    };
    loop {
        at = skip_space(doc, at);
        if doc.get(at) != Some(&b'<') {
            return Err(Malformed);
        }
        match doc.get(at + 1) {
            Some(b'?') => at = find(doc, at + 2, b"?>")? + 2,
            // A DOCTYPE is refused, so no entity it declares is ever read.
            Some(b'!') if doc[at..].starts_with(b"<!--") => {
                at = find(doc, at + 4, b"-->")? + 3;
            }
            Some(b'!' | b'/') | None => return Err(Malformed),
            Some(_) => return Ok(at),
        }
    }
}

/// One part of a start tag.
pub enum TagPart {
    /// An attribute.
    Attribute(Attribute),
    /// The tag's `>`: the offset past it, and whether the tag closed itself.
    End { after: usize, closed: bool },
}

/// The tag part at `at`, from just past the tag's name or its last
/// attribute, with `at` moved past it.
#[inline]
pub fn tag_part(doc: &[u8], at: &mut usize) -> Result<TagPart, Malformed> {
    let gap = *at;
    let mut i = skip_space(doc, gap);
    match doc.get(i) {
        Some(b'>') => Ok(TagPart::End {
            after: i + 1,
            closed: false,
        }),
        Some(b'/') if doc.get(i + 1) == Some(&b'>') => Ok(TagPart::End {
            after: i + 2,
            closed: true,
        }),
        Some(_) if i > gap => {
            let start = i;
            while doc.get(i).is_some_and(|&b| attribute_name_byte(b)) {
                i += 1;
            }
            let name = start..i;
            i = skip_space(doc, i);
            if name.is_empty() || doc.get(i) != Some(&b'=') {
                return Err(Malformed);
            }
            i = skip_space(doc, i + 1);
            let quote = doc
                .get(i)
                .copied()
                .filter(|&b| b == b'"' || b == b'\'')
                .ok_or(Malformed)?;
            let end = find_byte(doc, i + 1, quote)?;
            let value = i + 1..end;
            if memchr(b'<', &doc[value.clone()]).is_some() {
                return Err(Malformed);
            }
            *at = end + 1;
            Ok(TagPart::Attribute(Attribute { name, value }))
        }
        _ => Err(Malformed),
    }
}

/// A namespace binding: a prefix, empty for the default, and its URI, decoded
/// once however many names it is asked for.
#[derive(Debug, Clone)]
struct Binding {
    /// Where the bindings of its tag start, which are in prefix order.
    first: usize,
    prefix: Range<usize>,
    uri: Range<usize>,
    /// The URI, where `uri` isn't as it reads.
    decoded: Result<Option<String>, ()>,
}

/// An attribute of a tag: its name and its value between the quotes.
#[derive(Debug, Clone)]
pub struct Attribute {
    pub name: Range<usize>,
    pub value: Range<usize>,
}

/// One document's slots, from [`Paths::read_with`].
#[derive(Debug, Clone, Copy)]
pub struct Values<'s, 'a> {
    paths: &'s Paths,
    visits: &'s [Visit],
    attributes: &'s [Found],
    doc: &'a [u8],
}

impl<'a> Values<'_, 'a> {
    /// The slot for path `i`, in the order the set was built, or `None` past
    /// the last.
    ///
    /// A found value is checked here: its UTF-8, and for text, an empty
    /// element or an attribute, its entity references, so a bad one is
    /// [`Slot::Malformed`]. The read checks each element on a wanted path
    /// closes with its own name, and the attributes of any tag it reads an
    /// attribute or a namespace from. An element it skips is read by its
    /// tags' brackets and quotes only, and by its close tag's name as well
    /// under [`Paths::checking_names`], but for a child after the last one wanted.
    #[must_use]
    pub fn get(&self, i: usize) -> Option<Slot<'a>> {
        self.paths.plans.get(i).map(|plan| self.slot(plan))
    }

    /// Every slot, in path order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Slot<'a>> {
        self.paths.plans.iter().map(|plan| self.slot(plan))
    }

    /// The number of slots.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.paths.plans.len()
    }

    /// Whether there are no slots.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.paths.plans.is_empty()
    }

    fn slot(&self, plan: &Plan) -> Slot<'a> {
        let mut parent = 0;
        for (i, &node) in plan.chain.iter().enumerate() {
            if self.visits[node].tag == 0 {
                let holder = self.visits[parent];
                return match (holder.closed, i, holder.kind) {
                    (false, _, _) => Slot::Malformed,
                    (true, 0, _) => Slot::MissingRoot,
                    (true, _, Some(XmlKind::Text)) => Slot::WrongParentType(i),
                    (true, _, _) => Slot::MissingField(i),
                };
            }
            parent = node;
        }
        if let Some(k) = plan.attribute {
            let found = &self.attributes[k];
            return match (&found.value, found.read) {
                (_, false) => Slot::Malformed,
                (None, true) => Slot::MissingField(plan.chain.len()),
                (Some(range), true) => {
                    self.found(range.clone(), 0, XmlKind::Text, Source::Attribute)
                }
            };
        }
        let visit = self.visits[parent];
        match visit.kind {
            Some(kind) if visit.closed => {
                self.found(visit.start..visit.end, visit.tag - 1, kind, Source::Content)
            }
            _ => Slot::Malformed,
        }
    }

    fn found(&self, range: Range<usize>, lt: usize, kind: XmlKind, source: Source) -> Slot<'a> {
        let start = range.start;
        let bytes = &self.doc[range];
        let well_formed = match (source, kind) {
            (Source::Content, XmlKind::Element) => true,
            (Source::Content, _) => decode_text(bytes, |_| {}).is_ok(),
            (Source::Attribute, _) => decode_attribute(bytes, |_| {}).is_ok(),
        };
        match std::str::from_utf8(bytes) {
            Ok(text) if well_formed => Slot::Found(Raw {
                text,
                kind,
                start,
                lt,
                source,
            }),
            _ => Slot::Malformed,
        }
    }
}

/// Whether a walk goes on, and from where.
type Next = Result<Option<usize>, Malformed>;

/// A read in progress.
struct Walk<'p, 'a, 's> {
    paths: &'p Paths,
    doc: &'a [u8],
    visits: &'s mut [Visit],
    attributes: &'s mut [Found],
    counts: &'s mut [usize],
    scope: &'s mut Vec<Binding>,
    tag: &'s mut Vec<Attribute>,
    /// Answers still owed. The walk stops at 0.
    left: usize,
}

impl Walk<'_, '_, '_> {
    /// Reads the prolog to the root element, then the root.
    fn document(&mut self) -> Result<(), Malformed> {
        self.child(0, prolog(self.doc)?)?;
        Ok(())
    }

    /// Reads the child element whose `<` is at `lt` below the walked element
    /// at `parent`, walks it for each node it matches, and skips it when it
    /// matches none. Gives the offset past its close, or `None` once the
    /// walk is done.
    fn child(&mut self, parent: usize, lt: usize) -> Next {
        let doc = self.doc;
        let paths = self.paths;
        let qname = lt + 1..name_end(doc, lt + 1)?;
        if paths.names_checked && memchr2(b'"', b'\'', &doc[qname.clone()]).is_some() {
            return Err(Malformed);
        }
        let local = local_name(&doc[qname.clone()]);
        let prefix = || &doc[qname.start..(qname.end - local.len()).max(qname.start + 1) - 1];
        let groups = paths.groups_of(parent, local);
        let parse = !groups.is_empty()
            && (paths.namespaced || paths.groups[groups.clone()].iter().any(|g| g.attributes));
        let scope = self.scope.len();
        let (content, closed) = if parse {
            let tag = self.read_tag(qname.end)?;
            if paths.namespaced {
                self.bind();
            }
            tag
        } else {
            tag_end(doc, qname.end)?
        };
        let mut matched = false;
        for g in groups.clone() {
            let group = &paths.groups[g];
            if let Some(uri) = &group.namespace
                && !self.prefix_in(prefix(), uri)?
            {
                continue;
            }
            let n = self.counts[g];
            self.counts[g] += 1;
            for selector in &paths.selects[group.selects.clone()] {
                if self.visits[selector.node].tag != 0 {
                    continue;
                }
                let hit = match &selector.select {
                    Select::Nth(k) => *k == n,
                    Select::Attribute(name, value) => self
                        .attribute(name)?
                        .map(|range| equal_decoded(&doc[range], value.as_bytes()))
                        .transpose()?
                        .unwrap_or(false),
                };
                if hit {
                    self.visits[selector.node].tag = lt + 1;
                    self.left -= 1;
                    matched = true;
                }
            }
        }
        if parent == 0 {
            // There's one root, so a root step it didn't match never will.
            self.visits[0].closed = true;
            self.close(0);
            if self.left == 0 {
                return Ok(None);
            }
        }
        if !matched {
            self.scope.truncate(scope);
            return if closed {
                Ok(Some(content))
            } else {
                let name = paths.names_checked.then_some(&doc[qname]);
                pass(doc, content, name, false).map(|passed| Some(passed.after))
            };
        }
        let mut after = content;
        for g in groups {
            for selector in &paths.selects[paths.groups[g].selects.clone()] {
                if self.visits[selector.node].tag != lt + 1 {
                    continue;
                }
                match self.element(selector.node, qname.clone(), content, closed)? {
                    Some(next) => after = next,
                    None => return Ok(None),
                }
            }
        }
        self.scope.truncate(scope);
        Ok(Some(after))
    }

    /// Walks the element `node` matched, from its content at `content`, or
    /// from the end of its tag when `closed` says it closed itself.
    fn element(&mut self, node: usize, qname: Range<usize>, content: usize, closed: bool) -> Next {
        let doc = self.doc;
        let paths = self.paths;
        let info = &paths.nodes[node];
        if !info.attributes.is_empty() {
            self.read_tag(qname.end)?;
            for k in info.attributes.clone() {
                let value = self.attribute(&paths.attributes[k])?;
                self.attributes[k] = Found { read: true, value };
                self.left -= 1;
            }
            if self.left == 0 {
                return Ok(None);
            }
        }
        self.visits[node].start = content;
        if closed {
            self.shut(node, content, XmlKind::Empty);
            return Ok((self.left > 0).then_some(content));
        }
        let name = &doc[qname];
        let mut child = false;
        let mut text = false;
        let mut at = content;
        if !info.groups.is_empty() {
            for g in info.groups.clone() {
                self.counts[g] = 0;
            }
            let mut open = info.selects.len();
            while open > 0 {
                let lt = find_byte(doc, at, b'<')?;
                text = text || !blank(&doc[at..lt]);
                match doc.get(lt + 1) {
                    Some(b'/') => {
                        let after = close_tag(doc, lt, name)?;
                        self.shut(node, lt, kind(child, text));
                        return Ok((self.left > 0).then_some(after));
                    }
                    Some(b'!' | b'?') => {
                        let (after, cdata) = markup(doc, lt)?;
                        text = text || cdata.is_some_and(|c| filled(&doc[c]));
                        at = after;
                    }
                    Some(_) => {
                        child = true;
                        match self.child(node, lt)? {
                            Some(next) => at = next,
                            None => return Ok(None),
                        }
                        open = paths.selects[info.selects.clone()]
                            .iter()
                            .filter(|s| self.visits[s.node].tag == 0)
                            .count();
                    }
                    None => return Err(Malformed),
                }
            }
        }
        let passed = pass(doc, at, Some(name), info.leaf)?;
        self.shut(
            node,
            passed.end,
            kind(child || passed.child, text || passed.text),
        );
        Ok((self.left > 0).then_some(passed.after))
    }

    /// Records the element at `node` as passed, its content ending at `end`,
    /// and settles what it owes.
    fn shut(&mut self, node: usize, end: usize, kind: XmlKind) {
        let visit = &mut self.visits[node];
        visit.end = end;
        visit.kind = Some(kind);
        visit.closed = true;
        self.close(node);
    }

    /// Settles what `node` owes once it can match no more children: its leaf
    /// answer, and every answer below a child it didn't find.
    fn close(&mut self, node: usize) {
        let paths = self.paths;
        let info = &paths.nodes[node];
        let mut settled = usize::from(info.leaf);
        for selector in &paths.selects[info.selects.clone()] {
            if self.visits[selector.node].tag == 0 {
                settled += paths.nodes[selector.node].pending;
            }
        }
        self.left -= settled;
    }

    /// Reads a tag's attributes into `self.tag`, from just past its name, and
    /// gives the offset past the tag and whether it closed itself.
    fn read_tag(&mut self, from: usize) -> Result<(usize, bool), Malformed> {
        self.tag.clear();
        let mut at = from;
        loop {
            match tag_part(self.doc, &mut at)? {
                TagPart::Attribute(attribute) => self.tag.push(attribute),
                TagPart::End { after, closed } => return Ok((after, closed)),
            }
        }
    }

    /// Puts the namespace declarations in `self.tag` in scope. Inlined, it
    /// slows the walk of paths with no namespace.
    #[inline(never)]
    fn bind(&mut self) {
        let doc = self.doc;
        let first = self.scope.len();
        for attribute in self.tag.as_slice() {
            let name = &doc[attribute.name.clone()];
            let prefix = if name == b"xmlns" {
                attribute.name.end..attribute.name.end
            } else if name.starts_with(b"xmlns:") {
                attribute.name.start + 6..attribute.name.end
            } else {
                continue;
            };
            self.scope.push(Binding {
                first,
                prefix,
                uri: attribute.value.clone(),
                decoded: decoded_attribute(&doc[attribute.value.clone()]).map_err(|Malformed| ()),
            });
        }
        self.scope[first..].sort_unstable_by_key(|b| (&doc[b.prefix.clone()], b.prefix.start));
    }

    /// The nearest binding of `prefix`: past a few in scope, a search of each
    /// open tag's bindings, which are at most one tag for each step of a path.
    #[inline(never)]
    fn bound(&self, prefix: &[u8]) -> Option<&Binding> {
        let name = |b: &Binding| &self.doc[b.prefix.clone()];
        let mut scope = self.scope.as_slice();
        if scope.len() < 16 {
            return scope.iter().rfind(|b| name(b) == prefix);
        }
        while let Some(last) = scope.last() {
            let (outer, tag) = scope.split_at(last.first);
            match tag[..tag.partition_point(|b| name(b) <= prefix)].last() {
                Some(b) if name(b) == prefix => return Some(b),
                _ => scope = outer,
            }
        }
        None
    }

    /// Whether `prefix`, empty for the default, is bound to `uri`.
    fn prefix_in(&self, prefix: &[u8], uri: &str) -> Result<bool, Malformed> {
        if prefix == b"xml" {
            return Ok(uri == XML_NAMESPACE);
        }
        let bound = self.bound(prefix);
        match bound.map(|b| (&b.decoded, &self.doc[b.uri.clone()])) {
            None if prefix.is_empty() => Ok(false),
            None | Some((Err(()), _)) => Err(Malformed),
            Some((Ok(decoded), raw)) => {
                Ok(decoded.as_ref().map_or(raw, |d| d.as_bytes()) == uri.as_bytes())
            }
        }
    }

    /// The value of the first attribute in `self.tag` that `name` matches,
    /// namespace declarations aside. An attribute with no prefix is in no
    /// namespace.
    fn attribute(&self, name: &Name) -> Result<Option<Range<usize>>, Malformed> {
        let doc = self.doc;
        for attribute in self.tag.as_slice() {
            let qname = &doc[attribute.name.clone()];
            if qname == b"xmlns" || qname.starts_with(b"xmlns:") {
                continue;
            }
            if local_name(qname) != name.local.as_bytes() {
                continue;
            }
            let hit = match (&name.namespace, memchr(b':', qname)) {
                (None, _) => true,
                (Some(_), None) => false,
                (Some(uri), Some(i)) => self.prefix_in(&qname[..i], uri)?,
            };
            if hit {
                return Ok(Some(attribute.value.clone()));
            }
        }
        Ok(None)
    }
}

/// A content's kind from whether it holds a child element and text.
const fn kind(child: bool, text: bool) -> XmlKind {
    match (child, text) {
        (true, _) => XmlKind::Element,
        (false, true) => XmlKind::Text,
        (false, false) => XmlKind::Empty,
    }
}

/// An element's content passed to its close.
pub struct Passed {
    /// The `<` of the close tag.
    pub end: usize,
    /// Just past the close tag.
    pub after: usize,
    pub child: bool,
    text: bool,
}

/// Passes an element's content from `at`, depth 1, to just past its close
/// tag.
///
/// It counts tag starts and ends with no name read. `name` is checked
/// against the close tag when given, and `track` notes child elements and
/// text at depth 1.
pub fn pass(doc: &[u8], at: usize, name: Option<&[u8]>, track: bool) -> Result<Passed, Malformed> {
    pass_from(doc, at, 1, name, track)
}

/// [`pass`] taken up at `at` with `depth` elements open, the element's own
/// content at depth 1: what `pass` from the content's start gives where it
/// reaches `at` with that depth.
pub fn pass_from(
    doc: &[u8],
    mut at: usize,
    mut depth: usize,
    name: Option<&[u8]>,
    track: bool,
) -> Result<Passed, Malformed> {
    let mut child = false;
    let mut text = false;
    loop {
        let lt = find_byte(doc, at, b'<')?;
        if track && depth == 1 && !text {
            text = !blank(&doc[at..lt]);
        }
        match doc.get(lt + 1) {
            Some(b'/') => {
                depth -= 1;
                if depth == 0 {
                    let after = match name {
                        Some(name) => close_tag(doc, lt, name)?,
                        None => find_byte(doc, lt + 2, b'>')? + 1,
                    };
                    return Ok(Passed {
                        end: lt,
                        after,
                        child,
                        text,
                    });
                }
                at = find_byte(doc, lt + 2, b'>')? + 1;
            }
            Some(b'!' | b'?') => {
                let (after, cdata) = markup(doc, lt)?;
                if track && depth == 1 && !text {
                    text = cdata.is_some_and(|c| filled(&doc[c]));
                }
                at = after;
            }
            Some(_) => {
                let (after, closed) = quoted_end(doc, lt + 1)?;
                child |= depth == 1;
                depth += usize::from(!closed);
                at = after;
            }
            None => return Err(Malformed),
        }
    }
}

/// Passes the comment, CDATA section or processing instruction whose `<` is
/// at `lt`. Gives the offset past it, and a CDATA section's contents.
pub fn markup(doc: &[u8], lt: usize) -> Result<(usize, Option<Range<usize>>), Malformed> {
    let rest = &doc[lt..];
    if rest.starts_with(b"<?") {
        Ok((find(doc, lt + 2, b"?>")? + 2, None))
    } else if rest.starts_with(b"<!--") {
        Ok((find(doc, lt + 4, b"-->")? + 3, None))
    } else if rest.starts_with(b"<![CDATA[") {
        let end = find(doc, lt + 9, b"]]>")?;
        Ok((end + 3, Some(lt + 9..end)))
    } else {
        Err(Malformed)
    }
}

/// The offset past the close tag at `lt`, once its name is checked as `name`.
pub fn close_tag(doc: &[u8], lt: usize, name: &[u8]) -> Result<usize, Malformed> {
    let from = lt + 2;
    let end = from + name.len();
    if doc.get(from..end) != Some(name) {
        return Err(Malformed);
    }
    let at = skip_space(doc, end);
    if doc.get(at) != Some(&b'>') {
        return Err(Malformed);
    }
    Ok(at + 1)
}

/// The offset past the tag whose name ends before `from`, found by its
/// brackets and quotes, and whether it closed itself.
#[inline]
pub fn tag_end(doc: &[u8], from: usize) -> Result<(usize, bool), Malformed> {
    // A tag with no attribute ends where its name does.
    if from > 0 && doc.get(from) == Some(&b'>') {
        return Ok((from + 1, doc[from - 1] == b'/'));
    }
    quoted_end(doc, from)
}

/// [`tag_end`] by a search for each quote and bracket.
fn quoted_end(doc: &[u8], mut from: usize) -> Result<(usize, bool), Malformed> {
    loop {
        let rest = doc.get(from..).ok_or(Malformed)?;
        let i = memchr3(b'"', b'\'', b'>', rest).ok_or(Malformed)?;
        let at = from + i;
        if doc[at] == b'>' {
            return Ok((at + 1, at > 0 && doc[at - 1] == b'/'));
        }
        from = find_byte(doc, at + 1, doc[at])? + 1;
    }
}

/// The offset past the element name that starts at `from`.
pub fn name_end(doc: &[u8], from: usize) -> Result<usize, Malformed> {
    let rest = doc.get(from..).ok_or(Malformed)?;
    let len = rest
        .iter()
        .position(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'/' | b'>'))
        .ok_or(Malformed)?;
    if len == 0 {
        return Err(Malformed);
    }
    Ok(from + len)
}

/// A qualified name's local part.
pub fn local_name(qname: &[u8]) -> &[u8] {
    memchr(b':', qname).map_or(qname, |i| &qname[i + 1..])
}

const fn attribute_name_byte(b: u8) -> bool {
    !matches!(
        b,
        b' ' | b'\t' | b'\n' | b'\r' | b'=' | b'>' | b'/' | b'"' | b'\'' | b'<'
    )
}

/// The offset of the first `byte` at or after `from`.
#[inline]
pub fn find_byte(doc: &[u8], from: usize, byte: u8) -> Result<usize, Malformed> {
    let rest = doc.get(from..).ok_or(Malformed)?;
    memchr(byte, rest).map(|i| from + i).ok_or(Malformed)
}

/// The offset of the first `needle` at or after `from`.
fn find(doc: &[u8], from: usize, needle: &[u8]) -> Result<usize, Malformed> {
    let rest = doc.get(from..).ok_or(Malformed)?;
    memmem::find(rest, needle)
        .map(|i| from + i)
        .ok_or(Malformed)
}

/// Whether a CDATA section holds more than whitespace. Inlined, it slows
/// [`pass_from`] on every tag.
#[inline(never)]
fn filled(cdata: &[u8]) -> bool {
    skip_space(cdata, 0) < cdata.len()
}

/// Whether text is all whitespace, read through any character reference.
#[inline(never)]
fn blank(text: &[u8]) -> bool {
    let mut at = 0;
    while let Some(&b) = text.get(at) {
        match b {
            b if json_space(b) => at += 1,
            b'&' => match entity(&text[at + 1..]) {
                Some((' ' | '\t' | '\n' | '\r', len)) => at += 1 + len,
                _ => return false,
            },
            _ => return false,
        }
    }
    true
}

/// Whether an attribute value byte needs decoding.
pub const fn attribute_special(b: u8) -> bool {
    matches!(b, b'&' | b'\t' | b'\n' | b'\r' | b'<')
}

/// The character the reference after an `&` spells, and its length with its
/// `;`. The five predefined entities and character references only.
fn entity(raw: &[u8]) -> Option<(char, usize)> {
    let semi = memchr(b';', raw)?;
    Some((reference(&raw[..semi])?, semi + 1))
}

/// The character a reference's name spells, `amp` or `#x41`: one of XML's
/// five predefined entities, or a character reference of digits alone, with no
/// sign, that names a character a reference may. Every reader of XML here
/// resolves a reference through it.
#[doc(hidden)]
#[must_use]
pub fn reference(name: &[u8]) -> Option<char> {
    match name {
        b"lt" => Some('<'),
        b"gt" => Some('>'),
        b"amp" => Some('&'),
        b"apos" => Some('\''),
        b"quot" => Some('"'),
        [b'#', b'x', hex @ ..] => code(hex, 16),
        [b'#', digits @ ..] => code(digits, 10),
        _ => None,
    }
}

/// A character reference's digits read in `radix`, when it names a
/// character a reference may: any but NUL, a surrogate, U+FFFE and U+FFFF,
/// which is XML 1.1's range. A Windows event writes `&#x1;` for a control
/// character in a command line, and refusing it would make an event whoever
/// wrote that command line can't be read.
fn code(digits: &[u8], radix: u32) -> Option<char> {
    if digits.is_empty() {
        return None;
    }
    let value = digits.iter().try_fold(0_u32, |acc, &b| {
        let digit = char::from(b).to_digit(radix)?;
        acc.checked_mul(radix)?.checked_add(digit)
    })?;
    let c = char::from_u32(value)?;
    (c != '\0' && !matches!(c, '\u{FFFE}' | '\u{FFFF}')).then_some(c)
}

/// Hands each decoded piece of `run` to `out`, with `\r\n` and a lone `\r`
/// read as one `\n`.
fn line_ends(mut run: &[u8], out: &mut impl FnMut(&[u8])) {
    while let Some(i) = memchr(b'\r', run) {
        out(&run[..i]);
        out(b"\n");
        let skip = if run.get(i + 1) == Some(&b'\n') { 2 } else { 1 };
        run = &run[i + skip..];
    }
    out(run);
}

/// Decodes an element's content with no child elements, handing each piece
/// to `out`.
///
/// Entities are decoded, line ends read as `\n`, CDATA kept, comments
/// and processing instructions dropped. A bad reference or tag is malformed.
pub fn decode_text(raw: &[u8], mut out: impl FnMut(&[u8])) -> Result<(), Malformed> {
    let mut at = 0;
    while at < raw.len() {
        let Some(i) = memchr2(b'&', b'<', &raw[at..]) else {
            line_ends(&raw[at..], &mut out);
            return Ok(());
        };
        line_ends(&raw[at..at + i], &mut out);
        at += i;
        if raw[at] == b'&' {
            let (c, len) = entity(&raw[at + 1..]).ok_or(Malformed)?;
            out(c.encode_utf8(&mut [0; 4]).as_bytes());
            at += 1 + len;
        } else {
            let (after, cdata) = markup(raw, at)?;
            if let Some(range) = cdata {
                line_ends(&raw[range], &mut out);
            }
            at = after;
        }
    }
    Ok(())
}

/// Decodes an attribute value, handing each piece to `out`: entities
/// decoded, and a tab, `\n`, `\r` or `\r\n` read as one space. A bad
/// reference or a `<` is malformed.
pub fn decode_attribute(raw: &[u8], mut out: impl FnMut(&[u8])) -> Result<(), Malformed> {
    let mut at = 0;
    loop {
        let rest = &raw[at..];
        let Some(i) = rest.iter().position(|&b| attribute_special(b)) else {
            out(rest);
            return Ok(());
        };
        out(&rest[..i]);
        at += i;
        match raw[at] {
            b'&' => {
                let (c, len) = entity(&raw[at + 1..]).ok_or(Malformed)?;
                out(c.encode_utf8(&mut [0; 4]).as_bytes());
                at += 1 + len;
            }
            b'<' => return Err(Malformed),
            b'\r' if raw.get(at + 1) == Some(&b'\n') => {
                out(b" ");
                at += 2;
            }
            _ => {
                out(b" ");
                at += 1;
            }
        }
    }
}

/// What [`decode_text`] makes of `raw`, or `None` when that is `raw` itself: it
/// holds no entity, markup or carriage return.
pub fn decoded_text(raw: &[u8]) -> Result<Option<String>, Malformed> {
    if memchr3(b'&', b'<', b'\r', raw).is_none() {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(raw.len());
    decode_text(raw, |part| out.extend_from_slice(part))?;
    String::from_utf8(out).map(Some).map_err(|_| Malformed)
}

/// What [`decode_attribute`] makes of `raw`, or `None` when that is `raw` itself.
pub fn decoded_attribute(raw: &[u8]) -> Result<Option<String>, Malformed> {
    if !raw.iter().any(|&b| attribute_special(b)) {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(raw.len());
    decode_attribute(raw, |part| out.extend_from_slice(part))?;
    String::from_utf8(out).map(Some).map_err(|_| Malformed)
}

/// Whether the attribute value `raw` decodes to `want`.
pub fn equal_decoded(raw: &[u8], want: &[u8]) -> Result<bool, Malformed> {
    if !raw.iter().any(|&b| attribute_special(b)) {
        return Ok(raw == want);
    }
    let mut at = 0;
    let mut equal = true;
    decode_attribute(raw, |part| {
        if equal && want.get(at..at + part.len()) == Some(part) {
            at += part.len();
        } else {
            equal = false;
        }
    })?;
    Ok(equal && at == want.len())
}

#[cfg(test)]
mod tests;
