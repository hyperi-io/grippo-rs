// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/names.rs
// Purpose:   The field paths a CEL expression reads and the functions it calls
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`names`]: the field paths and calls in any CEL text cel's lexer reads,
//! including forms [`super::Program`] refuses.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::ops::Range;

use crate::sub::core::ErrorClass;

use super::lex::{self, Braces, Tok, Token, dotted_run};
use super::parse::{INDEXED, RefusalError, is_name, length_refusal};
use crate::sub::expr::path::Path;

/// The method calls cel's parser expands as macros, by name, argument count
/// and the variables they bind inside the call, named by their first
/// arguments. Any other call is a call, its arguments read as written.
const MACROS: &[(&str, usize, usize)] = &[
    ("all", 2, 1),
    ("exists", 2, 1),
    ("exists_one", 2, 1),
    ("existsOne", 2, 1),
    ("map", 2, 1),
    ("map", 3, 1),
    ("filter", 2, 1),
    ("all", 3, 2),
    ("exists", 3, 2),
    ("exists_one", 3, 2),
    ("existsOne", 3, 2),
    ("transformList", 3, 2),
    ("transformList", 4, 2),
    ("transformMap", 3, 2),
    ("transformMap", 4, 2),
    ("transformMapEntry", 3, 2),
    ("transformMapEntry", 4, 2),
];

/// What a CEL expression reads and calls.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Names<'a> {
    /// Each field path read, once, in the order first read. A method's
    /// receiver counts, so `msg.contains("x")` reads `msg`.
    pub fields: Vec<Path>,
    /// Each call in text order, repeats included.
    pub calls: Vec<Call<'a>>,
}

/// A function or method call.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Call<'a> {
    /// The name called, as written before `(`: `size`, `matches`, or the
    /// `of` of `optional.of(1)`.
    pub name: &'a str,
    /// The function the call resolves to: `optional.of` for `optional.of(1)`,
    /// where cel registers a function under the qualified name, else `name`.
    /// Only the `expr-cel` feature's environment registers one, so without it
    /// this is `name`.
    pub function: String,
    /// Byte range of the name in the expression.
    pub span: Range<usize>,
    /// Called on a value, `x.name(...)`, rather than as a function: as
    /// `name(...)`, as the absolute `.name(...)`, or by a qualified name.
    pub method: bool,
}

/// The field paths `text` reads and the functions and methods it calls.
///
/// With the `expr-cel` feature, text cel parses is read from cel's tree, by
/// the walk that binds the fallback's fields, so it lists what the fallback
/// reads and calls. Other text, and every text without the feature, is read
/// from its tokens, so a form [`super::Program`] refuses reads as well. Each
/// field the lowering reads is listed too.
/// Literals and comments hold no names, and neither do a message literal's type
/// name and field labels, as in `pkg.Msg{a: 1}`. A variable a comprehension binds,
/// the `t` of `tags.exists(t, t == "x")`, is no field, and neither is a
/// member of a call's result. A macro, such as `has` or `exists`, is listed
/// as the call it's written as.
///
/// ```
/// use grippo::expr::names;
///
/// let n = names(r#"has(a.b) && msg.matches("^x") && size(tags["k"]) > 1"#).unwrap();
/// let fields: Vec<String> = n.fields.iter().map(ToString::to_string).collect();
/// assert_eq!(fields, ["a.b", "msg", "tags.k"]);
/// let calls: Vec<&str> = n.calls.iter().map(|c| c.name).collect();
/// assert_eq!(calls, ["has", "matches", "size"]);
/// ```
///
/// It reads with the lexer the compilers read with, so it never lists less
/// than either engine would run. A name written as a call is listed as one,
/// a backtick-quoted name before `(` included, though cel refuses that.
///
/// # Errors
///
/// A [`RefusalError`] classed [`ErrorClass::Malformed`] for text cel's lexer
/// rejects, which neither engine compiles: a character `CEL.g4` has no
/// token for, a vertical tab or a no-break space among them, an unclosed or
/// broken literal, or a lone backtick. One classed [`ErrorClass::Limit`] for
/// text over 100,000 code points, which neither engine compiles.
pub fn names(text: &str) -> Result<Names<'_>, RefusalError> {
    if let Some(refusal) = length_refusal(text) {
        return Err(refusal);
    }
    let tokens = lex::tokens(text)
        .map_err(|e| RefusalError::new(e.span, e.why.into(), ErrorClass::Malformed))?;
    let mut fields = Fields::default();
    // Text cel parses has its fields from cel's tree, so the tokens' are not kept.
    #[cfg(feature = "expr-cel")]
    let calls = match super::fallback::reads(text, true) {
        Some(read) => from_tree(read, &tokens, &mut fields, scan(text, &tokens, None)),
        None => scan(text, &tokens, Some(&mut fields)),
    };
    #[cfg(not(feature = "expr-cel"))]
    let calls = scan(text, &tokens, Some(&mut fields));
    // Each field the lowering reads is listed whatever the other reads say.
    for lowered in super::parse::paths(text) {
        fields.add(lowered.0);
    }
    Ok(Names {
        fields: fields.paths,
        calls,
    })
}

/// The field paths listed so far, each once, in the order first listed.
#[derive(Default)]
struct Fields {
    paths: Vec<Path>,
    /// Where in `paths` each is, by its text, once there are more than
    /// [`INDEXED`]. A path's text tells its keys apart: a key holding a dot,
    /// a bracket or a quote is written in brackets and escaped.
    index: HashMap<String, usize, ahash::RandomState>,
}

impl Fields {
    fn add(&mut self, keys: Vec<String>) {
        let Ok(path) = Path::from_keys(keys) else {
            return;
        };
        if self.paths.len() <= INDEXED {
            if !self.paths.contains(&path) {
                self.paths.push(path);
            }
            return;
        }
        if self.index.is_empty() {
            let held = self.paths.iter().enumerate();
            self.index.extend(held.map(|(at, p)| (p.to_string(), at)));
        }
        if let Entry::Vacant(slot) = self.index.entry(path.to_string()) {
            slot.insert(self.paths.len());
            self.paths.push(path);
        }
    }
}

/// Adds the paths cel's tree reads to `fields`, and names each of `calls` by
/// what cel resolves it to. A call the tree has and the tokens don't is added.
/// A macro has no call in the tree and keeps the tokens' reading.
#[cfg(feature = "expr-cel")]
fn from_tree<'a>(
    read: super::fallback::Reads,
    tokens: &[Token<'a>],
    fields: &mut Fields,
    mut calls: Vec<Call<'a>>,
) -> Vec<Call<'a>> {
    for keys in read.fields {
        fields.add(keys);
    }
    // Each listed call by where its name starts.
    let mut listed: HashMap<usize, usize, ahash::RandomState> = calls
        .iter()
        .enumerate()
        .map(|(k, c)| (c.span.start, k))
        .collect();
    for call in read.calls {
        // The name is the token before the call's `(`.
        let Some(name) = tokens
            .binary_search_by_key(&call.open, |t| t.span.start)
            .ok()
            .and_then(|open| open.checked_sub(1))
            .map(|at| &tokens[at])
        else {
            continue;
        };
        if let Some(&at) = listed.get(&name.span.start) {
            calls[at].function = call.function;
            calls[at].method = call.method;
        } else if let Tok::Ident(w) | Tok::Quoted(w) = name.tok {
            listed.insert(name.span.start, calls.len());
            calls.push(Call {
                name: w,
                function: call.function,
                span: name.span.clone(),
                method: call.method,
            });
        }
    }
    calls.sort_by_key(|c| c.span.start);
    calls
}

/// The variables the comprehensions around a name bind.
#[derive(Default)]
struct Bound<'a> {
    /// Each variable with the bracket depth inside its call, the deepest last.
    stack: Vec<(&'a str, usize)>,
    /// How many of `stack` bind each name.
    count: HashMap<&'a str, usize>,
}

impl<'a> Bound<'a> {
    fn bind(&mut self, name: &'a str, depth: usize) {
        self.stack.push((name, depth));
        *self.count.entry(name).or_default() += 1;
    }

    /// Drops the variables of the call that closes at `depth`: they are the
    /// last bound, as no call closes before the calls inside it.
    fn close(&mut self, depth: usize) {
        while let Some(&(name, d)) = self.stack.last()
            && d == depth
        {
            self.stack.pop();
            if let Some(n) = self.count.get_mut(name) {
                *n -= 1;
            }
        }
    }

    fn has(&self, name: &str) -> bool {
        self.count.get(name).is_some_and(|&n| n > 0)
    }
}

/// The calls `text`'s tokens make, named as written, and the fields they read,
/// added to `fields` when there is one.
fn scan<'a>(text: &'a str, tokens: &[Token<'a>], mut fields: Option<&mut Fields>) -> Vec<Call<'a>> {
    let mut calls = Vec::new();
    let mut bound = Bound::default();
    let mut depth = 0;
    let mut counts = None;
    let mut braces = Braces::default();
    // The roots before this token are in a run of names with no message after.
    let mut plain_until = 0;
    let mut i = 0;
    while let Some(token) = tokens.get(i) {
        braces.note(tokens, text, i);
        match &token.tok {
            // A field label of a message literal is a name cel reads as one
            // of the message's, never a field.
            Tok::Ident(_) | Tok::Quoted(_) if braces.labels(tokens, text, i) => {}
            Tok::LParen => depth += 1,
            Tok::RParen => {
                bound.close(depth);
                depth = depth.saturating_sub(1);
            }
            // A backtick-quoted name before `(` is listed too, though cel
            // refuses it there, so a caller blocking a call still sees it.
            Tok::Ident(w) | Tok::Quoted(w)
                if is_tok(tokens, i + 1, &Tok::LParen) && is_name(&token.tok) =>
            {
                let method = member(tokens, text, i);
                calls.push(Call {
                    name: w,
                    function: (*w).to_owned(),
                    span: token.span.clone(),
                    method,
                });
                if method {
                    for v in binders(tokens, text, i, w, &mut counts) {
                        bound.bind(v, depth + 1);
                    }
                }
            }
            // A name after a dot on a value is read with the path before it.
            // After a dot on none, as in `.a`, it's cel's absolute name, a
            // field whatever a comprehension binds.
            tok if is_name(tok) && !member(tokens, text, i) => {
                // A message's type name, `a.b` of `a.b{}`, is no field, a reserved
                // word in it or not. A run found plain holds no message from
                // any root in it, so it is looked at once.
                if let Tok::Ident(_) = tok
                    && i >= plain_until
                {
                    let run = dotted_run(tokens, i, text.as_bytes());
                    if run.message {
                        i = run.end;
                        continue;
                    }
                    plain_until = run.end;
                }
                let absolute = i > 0 && tokens[i - 1].tok == Tok::Dot;
                let bound = if absolute { None } else { Some(&bound) };
                i = field(tokens, i, bound, fields.as_deref_mut());
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    calls
}

fn is_tok(tokens: &[Token<'_>], i: usize, tok: &Tok<'_>) -> bool {
    tokens.get(i).is_some_and(|t| t.tok == *tok)
}

/// Whether the token at `i` ends a value a `.` can select from: a name, a
/// literal, or a closing bracket. `in` is an operator.
fn ends_value(tokens: &[Token<'_>], text: &str, i: usize) -> bool {
    tokens.get(i).is_some_and(|t| match t.tok {
        Tok::Ident(w) => w != "in",
        Tok::Quoted(_)
        | Tok::Str(_)
        | Tok::Bytes
        | Tok::Int(_)
        | Tok::Uint(_)
        | Tok::Double(_)
        | Tok::RParen
        | Tok::RBracket => true,
        Tok::Other => text.as_bytes().get(t.span.start) == Some(&b'}'),
        _ => false,
    })
}

/// Whether the name at `i` is selected from a value, as `b` in `a.b`.
fn member(tokens: &[Token<'_>], text: &str, i: usize) -> bool {
    i.checked_sub(1).is_some_and(|d| {
        tokens[d].tok == Tok::Dot
            && d.checked_sub(1)
                .is_some_and(|v| ends_value(tokens, text, v))
    })
}

/// The variables the method call `name` at `i` binds, when cel's parser
/// expands it as a macro: each a name followed by a comma.
fn binders<'a>(
    tokens: &[Token<'a>],
    text: &str,
    i: usize,
    name: &str,
    counts: &mut Option<Vec<usize>>,
) -> Vec<&'a str> {
    // A call that names no macro skips the argument counts.
    if !MACROS.iter().any(|&(m, _, _)| m == name) {
        return Vec::new();
    }
    let args = counts.get_or_insert_with(|| argument_counts(tokens, text))[i + 1];
    let Some(&(_, _, vars)) = MACROS.iter().find(|&&(m, n, _)| m == name && n == args) else {
        return Vec::new();
    };
    (0..vars)
        .map_while(
            |k| match (tokens.get(i + 2 + 2 * k), tokens.get(i + 3 + 2 * k)) {
                (
                    Some(Token {
                        tok: Tok::Ident(v), ..
                    }),
                    Some(Token {
                        tok: Tok::Comma, ..
                    }),
                ) => Some(*v),
                _ => None,
            },
        )
        .collect()
}

/// How many arguments each call passes, at the index of its `(`, in one pass.
/// A closing bracket of any kind ends the last open one, and a comma counts
/// for the bracket directly around it.
fn argument_counts(tokens: &[Token<'_>], text: &str) -> Vec<usize> {
    let byte = |t: &Token<'_>| text.as_bytes().get(t.span.start).copied();
    let mut counts = vec![0; tokens.len()];
    // Each open bracket, with the commas directly inside it.
    let mut open: Vec<(usize, usize)> = Vec::new();
    let mut finish = |(at, commas): (usize, usize)| {
        if tokens[at].tok == Tok::LParen {
            counts[at] = if is_tok(tokens, at + 1, &Tok::RParen) {
                0
            } else {
                commas + 1
            };
        }
    };
    for (at, t) in tokens.iter().enumerate() {
        match t.tok {
            Tok::LParen | Tok::LBracket => open.push((at, 0)),
            Tok::RParen | Tok::RBracket => open.pop().into_iter().for_each(&mut finish),
            Tok::Comma => {
                if let Some(top) = open.last_mut() {
                    top.1 += 1;
                }
            }
            Tok::Other => match byte(t) {
                Some(b'{') => open.push((at, 0)),
                Some(b'}') => open.pop().into_iter().for_each(&mut finish),
                _ => {}
            },
            _ => {}
        }
    }
    open.into_iter().for_each(finish);
    counts
}

/// Reads the field path whose root is the identifier at `i`, as the subset
/// parser reads one, and adds it unless its root is bound. Returns the index
/// after the path: a method name that ends it is read next, as a call.
fn field(
    tokens: &[Token<'_>],
    i: usize,
    bound: Option<&Bound>,
    fields: Option<&mut Fields>,
) -> usize {
    let tok = |j: usize| tokens.get(j).map(|t| &t.tok);
    let Some(Tok::Ident(root) | Tok::Quoted(root)) = tok(i) else {
        return i + 1;
    };
    // The keys are read only for a caller that lists them.
    let mut keys: Option<Vec<String>> = fields.is_some().then(|| vec![(*root).to_owned()]);
    let mut j = i + 1;
    loop {
        match (tok(j), tok(j + 1), tok(j + 2)) {
            (Some(Tok::Dot), Some(Tok::Ident(_) | Tok::Quoted(_)), Some(Tok::LParen)) => break,
            (Some(Tok::Dot), Some(tok @ (Tok::Ident(w) | Tok::Quoted(w))), _) if is_name(tok) => {
                if let Some(keys) = keys.as_mut() {
                    keys.push((*w).to_owned());
                }
                j += 2;
            }
            (Some(Tok::LBracket), Some(Tok::Str(s)), Some(Tok::RBracket)) => {
                if let Some(keys) = keys.as_mut() {
                    keys.push(s.to_string());
                }
                j += 3;
            }
            _ => break,
        }
    }
    if let (Some(fields), Some(keys)) = (fields, keys)
        && !bound.is_some_and(|b| b.has(root))
    {
        fields.add(keys);
    }
    j
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each field as written, and each call's function and whether it's a
    /// method.
    type Read = (Vec<String>, Vec<(String, bool)>);

    fn read(text: &str) -> Read {
        let n = names(text).unwrap();
        let fields = n.fields.iter().map(ToString::to_string).collect();
        let calls = n
            .calls
            .iter()
            .map(|c| (c.function.clone(), c.method))
            .collect();
        (fields, calls)
    }

    type Row<'a> = (&'a str, &'a [&'a str], &'a [(&'a str, bool)]);

    fn check(rows: &[Row<'_>]) {
        for &(text, fields, calls) in rows {
            let (got_fields, got_calls) = read(text);
            let calls: Vec<(String, bool)> =
                calls.iter().map(|&(f, m)| (f.to_owned(), m)).collect();
            assert_eq!(got_fields, fields, "{text:?}");
            assert_eq!(got_calls, calls, "{text:?}");
        }
    }

    #[test]
    fn fields_and_calls_read_from_tokens() {
        let rows: &[Row<'_>] = &[
            (
                r#"tags == owner && source != "internal""#,
                &["tags", "owner", "source"],
                &[],
            ),
            (r#"'"' == host || port > 1"#, &["host", "port"], &[]),
            (
                r#"r"severity" == name && b'x' != tag"#,
                &["name", "tag"],
                &[],
            ),
            (
                "level > 1 // and source\n || other",
                &["level", "other"],
                &[],
            ),
            (
                r#"msg.contains("x") && a.b.startsWith("y")"#,
                &["msg", "a.b"],
                &[("contains", true), ("startsWith", true)],
            ),
            (
                "has(a.b) && size(c) > 1",
                &["a.b", "c"],
                &[("has", false), ("size", false)],
            ),
            (
                r#"labels["app.kind"] == "x""#,
                &[r#"labels["app.kind"]"#],
                &[],
            ),
            (
                r#"tags.exists(t, t == "x") && t > 1"#,
                &["tags", "t"],
                &[("exists", true)],
            ),
            ("xs.map(v, v.n + k)", &["xs", "k"], &[("map", true)]),
            ("f(x).y == z", &["x", "z"], &[("f", false)]),
            ("x in [1, 2] && true != null", &["x"], &[]),
            ("x ? `a.b` : c", &["x", r#"["a.b"]"#, "c"], &[]),
            ("a == a && a.b == a", &["a", "a.b"], &[]),
            // A leading dot makes a name absolute, a field's or a function's.
            (
                ".a == 2 && size(.x.b) > 0",
                &["a", "x.b"],
                &[("size", false)],
            ),
            (r#".matches(x, "a")"#, &["x"], &[("matches", false)]),
            (
                r#""abc".size() == (x).size()"#,
                &["x"],
                &[("size", true), ("size", true)],
            ),
            // A macro binds its variables only with its own argument count,
            // and a two-variable comprehension binds both.
            ("xs.map(v, v > 0, v * w)", &["xs", "w"], &[("map", true)]),
            ("xs.exists(v, a, b)", &["xs", "b"], &[("exists", true)]),
            (
                "x.transformList(i, v, v)",
                &["x"],
                &[("transformList", true)],
            ),
            ("x.all(k, v, v > 0)", &["x"], &[("all", true)]),
            (
                "{'a': 1}.all(k, v, v > 0 && k != y)",
                &["y"],
                &[("all", true)],
            ),
            (
                "x.exists(v, {v: 1}.size() > 0)",
                &["x"],
                &[("exists", true), ("size", true)],
            ),
            // An absolute name is a field, whatever a macro binds, and so is
            // one after `in`.
            ("x in .a && .b in x", &["x", "a", "b"], &[]),
            ("x in [.a, b]", &["x", "a", "b"], &[]),
            ("xs.exists(a, .a == a)", &["xs", "a"], &[("exists", true)]),
            (
                "xs.exists(v, v.all(w, w == .v))",
                &["xs", "v"],
                &[("exists", true), ("all", true)],
            ),
        ];
        check(rows);
    }

    /// A message literal's type name and field labels are no fields, quoted
    /// or not, and its values and a map's keys are.
    #[test]
    fn a_message_literals_labels_are_no_reads() {
        check(&[
            ("pkg.Msg{a: 1}", &[], &[]),
            ("Msg{a: 1}", &[], &[]),
            ("pkg.Msg{`a-b`: 1}", &[], &[]),
            (".pkg.Msg{`a-b`: 1}", &[], &[]),
            ("a.b.c{x: y}", &["y"], &[]),
            ("pkg.Msg{a: b, c: d}", &["b", "d"], &[]),
            ("pkg.Msg{a: 1, `b-c`: 2}", &[], &[]),
            ("pkg.Msg{a: x ? 1 : 2, `b-c`: 3}", &["x"], &[]),
            ("pkg.Msg{`a-b`: pkg.Msg{`c-d`: x}}", &["x"], &[]),
            ("pkg.Msg{`a-b`: `c-d`}", &["c-d"], &[]),
            ("[pkg.Msg{`a-b`: 1}, `c-d`]", &["c-d"], &[]),
            ("pkg.Msg{`a-b`: {`c-d`: 1}}", &["c-d"], &[]),
            ("pkg.Msg{a: size(x)}", &["x"], &[("size", false)]),
            ("{a: 1}", &["a"], &[]),
            ("x in {a: 1}", &["x", "a"], &[]),
            ("x in {`c-d`: 1}", &["x", "c-d"], &[]),
            // Text cel's parser refuses is read from its tokens.
            ("pkg.Msg{`a-b`: x} +", &["x"], &[]),
            ("pkg.Msg{a: 1, c: y} ==", &["y"], &[]),
            // A reserved word in a type name ends no message type.
            ("pkg.as.Msg{a: x} +", &["x"], &[]),
            ("pkg.in.Msg{`a-b`: x} +", &["x"], &[]),
            ("a.true.b{c: d} ==", &["d"], &[]),
            // A type name that ends in `in` opens a message. The operator
            // opens a map.
            ("pkg.in{label: value} +", &["value"], &[]),
            ("pkg.in{`a-b`: x} +", &["x"], &[]),
            ("x in {label: value}", &["x", "label", "value"], &[]),
            ("x in {label: value} +", &["x", "label", "value"], &[]),
        ]);
    }

    /// One pass over the brackets counts what a scan from each `(` to the
    /// bracket that closes it counts, on every text of up to six brackets,
    /// commas and names, balanced or not.
    #[test]
    fn argument_counts_match_a_scan_from_each_paren() {
        fn scanned(tokens: &[Token<'_>], text: &str, open: usize) -> usize {
            let byte = |t: &Token<'_>| text.as_bytes().get(t.span.start).copied();
            let (mut depth, mut commas) = (0_usize, 0);
            for t in tokens.iter().skip(open) {
                match t.tok {
                    Tok::LParen | Tok::LBracket => depth += 1,
                    Tok::Other if byte(t) == Some(b'{') => depth += 1,
                    Tok::RParen | Tok::RBracket => depth = depth.saturating_sub(1),
                    Tok::Other if byte(t) == Some(b'}') => depth = depth.saturating_sub(1),
                    Tok::Comma if depth == 1 => commas += 1,
                    _ => {}
                }
                if depth == 0 {
                    break;
                }
            }
            if is_tok(tokens, open + 1, &Tok::RParen) {
                0
            } else {
                commas + 1
            }
        }

        let alphabet = ['(', ')', '[', ']', '{', '}', ',', 'a'];
        let mut compared = 0;
        for len in 1..=6_u32 {
            for k in 0..alphabet.len().pow(len) {
                let text: String = (0..len)
                    .map(|d| alphabet[k / alphabet.len().pow(d) % alphabet.len()])
                    .collect();
                let tokens = lex::tokens(&text).unwrap();
                let counts = argument_counts(&tokens, &text);
                for (at, t) in tokens.iter().enumerate() {
                    if t.tok == Tok::LParen {
                        compared += 1;
                        assert_eq!(counts[at], scanned(&tokens, &text, at), "{text:?} at {at}");
                    }
                }
            }
        }
        assert!(compared > 100_000, "{compared} calls compared");
    }

    /// The fallback's walk finds a field it read before whether it keeps few
    /// variables or many, so each of 40 fields is one variable, read in order.
    #[cfg(feature = "expr-cel")]
    #[test]
    fn the_walk_keeps_each_of_many_fields_once() {
        let tests: Vec<String> = (0..40).map(|k| format!("x{k} == 1")).collect();
        let text = format!("{} && x3 == 2 && x39 == 2 && x0 == 2", tests.join(" && "));
        let read = crate::sub::expr::expr::fallback::reads(&text, true).expect("cel parses it");
        let want: Vec<Vec<String>> = (0..40).map(|k| vec![format!("x{k}")]).collect();
        assert_eq!(read.fields, want);
    }

    /// A list of fields has each path once, in the order first added,
    /// compared one by one or through the index, with keys that look alike
    /// as a path's text and keys added again after the index is built.
    #[test]
    fn fields_hold_each_path_once_in_either_mode() {
        let tricky: [&[&str]; 12] = [
            &["a"],
            &["a", "b"],
            &["a.b"],
            &["a[\"b\"]"],
            &[""],
            &["", "b"],
            &["a", ""],
            &["a\u{1}"],
            &["a\\u0001"],
            &["a\"", "b"],
            &["[0]"],
            &["a]", "[b"],
        ];
        let mut lists: Vec<Vec<String>> = tricky
            .iter()
            .map(|k| k.iter().map(|s| (*s).to_owned()).collect())
            .collect();
        lists.extend((0..60).map(|k| vec![format!("x{k}"), "y".to_owned()]));
        // Each again, so every one is added once before and once after the index.
        let again = lists.clone();
        lists.extend(again.into_iter().rev());
        lists.extend(
            tricky
                .iter()
                .map(|k| k.iter().map(|s| (*s).to_owned()).collect()),
        );

        let mut fields = Fields::default();
        let mut naive: Vec<Path> = Vec::new();
        for keys in lists {
            let path = Path::from_keys(keys.clone()).unwrap();
            if !naive.contains(&path) {
                naive.push(path);
            }
            fields.add(keys);
        }
        assert!(fields.paths.len() > INDEXED, "the index was never built");
        assert_eq!(fields.paths, naive);
    }

    /// A call by a qualified name cel registers resolves to that name, and
    /// its namespace is no field.
    #[cfg(feature = "expr-cel")]
    #[test]
    fn a_qualified_function_is_named_whole() {
        check(&[
            ("optional.of(1)", &[], &[("optional.of", false)]),
            (".optional.of(1)", &[], &[("optional.of", false)]),
            ("(optional).of(1)", &[], &[("optional.of", false)]),
            ("((optional)).of(x)", &["x"], &[("optional.of", false)]),
            (
                "optional.of(x).hasValue()",
                &["x"],
                &[("optional.of", false), ("hasValue", true)],
            ),
            ("x.of(1)", &["x"], &[("of", true)]),
            ("a.optional.of(1)", &["a.optional"], &[("of", true)]),
            (r#"x["optional"].of(1)"#, &["x.optional"], &[("of", true)]),
        ]);
    }

    /// A call written past a literal or with a gap before its bracket is
    /// found, and a name inside a literal or comment is not.
    #[test]
    fn calls_past_literals_and_gaps() {
        for text in [
            "x.matches (\"a\")",
            "x.matches\t(\"a\")",
            "x.matches // note\n(\"a\")",
            r#"r"\" == "x" || x.matches("a")"#,
            r#"'"' == x || y.matches("a")"#,
            r#""""a"b""" == x || [1].map(v, v) == [1]"#,
        ] {
            let calls = read(text).1;
            assert!(
                calls
                    .iter()
                    .any(|(f, m)| *m && (f == "matches" || f == "map")),
                "{text}"
            );
        }
        for text in [
            r#"r"x.matches(" == y || z > 1"#,
            "'''map(v, v)''' == y || z > 1",
            "x > 1 // y.matches(\"a\")",
        ] {
            assert_eq!(read(text).1, [], "{text}");
        }
    }

    /// Text cel's lexer rejects is an error, as neither engine compiles it.
    #[test]
    fn text_the_lexer_rejects_is_an_error() {
        for text in [
            "x.matches\x0b(\"a\")",
            "x.matches\u{a0}(\"a\")",
            "x.matches\0(\"a\")",
            "x.matches(\"a\") # note",
            "x = 1 || x.matches(\"a\")",
            // A prefix opens a literal only as a whole name before the quote.
            r#"rb"\" == "x" || x.matches("a")"#,
            r#"r "\" == "x" || x.matches("a")"#,
            // A one-line literal ends at its line break.
            "\"abc\nx.matches(\"a\")",
            "x == \"open",
            r"x == '\q' || x.matches('a')",
            "` x.matches(\"a\")",
        ] {
            let refusal = names(text).expect_err(text);
            assert_eq!(refusal.class(), ErrorClass::Malformed, "{text:?}");
        }
        let rows: &[Row<'_>] = &[
            // A form feed is whitespace, as cel reads it.
            ("x.matches\x0c(\"a\")", &["x"], &[("matches", true)]),
            // An unclosed triple quote is an empty literal, then a new one.
            (r#""""a" || x.matches("a")"#, &["x"], &[("matches", true)]),
            (
                r#"br"\" == "x" || x.matches("a")"#,
                &["x"],
                &[("matches", true)],
            ),
            (
                "x.`a//b` == 1 || x.matches(\"a\")",
                &["x.a//b", "x"],
                &[("matches", true)],
            ),
            // cel refuses a quoted name as a call, and it's listed as one.
            ("x.`matches`(\"a\")", &["x"], &[("matches", true)]),
            ("`matches`(x, \"a\")", &["x"], &[("matches", false)]),
        ];
        check(rows);
    }

    /// Each ASCII character, and spaces past ASCII, put between a call's
    /// parts. Where an engine runs the text as `matches()`, `names` lists the
    /// call, and where `names` errs, no engine compiles the text.
    #[test]
    fn names_lists_every_call_either_engine_runs() {
        use crate::sub::expr::expr::{
            Fallback, Options, Outcome, Program, ProgramSet, Value, ValueProgram,
        };

        let records: [&[u8]; 2] = [br#"{"x":"a"}"#, br#"{"x":"b"}"#];
        let mut options = Vec::new();
        for fallback in [Fallback::Refuse, Fallback::Cel] {
            for allow_regex in [false, true] {
                options.push(Options {
                    allow_regex,
                    fallback,
                    ..Options::default()
                });
            }
        }
        let gaps = (0..=0x7f_u8)
            .map(char::from)
            .chain(['\u{a0}', '\u{2028}', '\u{3000}', '\u{feff}']);
        let mut ran = 0;
        for gap in gaps {
            for text in [
                format!("x.matches{gap}(\"a\")"),
                format!("matches{gap}(x, \"a\")"),
                format!("x{gap}.matches(\"a\")"),
            ] {
                let listed = names(&text).map(|n| n.calls.iter().any(|c| c.name == "matches"));
                for o in &options {
                    let program = Program::compile_with(&text, o).ok();
                    let value = ValueProgram::compile_with(&text, o).ok();
                    let set = ProgramSet::compile(&[&text], o)
                        .ok()
                        .filter(|s| s.refused().is_empty());
                    let compiles = program.is_some() || value.is_some() || set.is_some();
                    let runs = program.is_some_and(|p| {
                        records.map(|r| p.eval(r)) == [Outcome::True, Outcome::False]
                    }) || value.is_some_and(|p| {
                        records.map(|r| p.eval(r).ok())
                            == [Some(Value::Bool(true)), Some(Value::Bool(false))]
                    }) || set.is_some_and(|s| {
                        records.map(|r| {
                            let mut hit = Vec::new();
                            s.matching(r, &mut hit);
                            hit
                        }) == [vec![0], vec![]]
                    });
                    ran += usize::from(runs);
                    match listed {
                        Ok(listed) => assert!(listed || !runs, "{text:?} runs, unlisted"),
                        Err(_) => assert!(!compiles, "{text:?} compiles, names errs"),
                    }
                }
            }
        }
        assert!(ran > 0, "no text ran as matches()");
    }

    /// Text each engine's reads are held against.
    const AGREEMENT: &[&str] = &[
        r#"msg.contains("x") && a.b["c-d"] in [1, 2]"#,
        r#"!(x.startsWith("a")) || int(n) > 1 || has(c)"#,
        "x.size() > 1 ? y + z : w",
        "optional.of(1)",
        ".optional.of(1)",
        "optional.none()",
        "optional.of(x).hasValue()",
        "optional.ofNonZeroValue(x)",
        "x.of(1)",
        "a.optional.of(1)",
        r#"x["optional"].of(1)"#,
        ".a == 2",
        ".x.a == 2",
        "size(.y) > 0",
        r#".matches(x, "a")"#,
        r#"matches(x, "a")"#,
        r#"x.matches("a") || x.y.contains("b")"#,
        "has(a.b)",
        "has(a)",
        "has(.a.b)",
        "has(`a.b`) && `c`.d == 1",
        "tags.exists(t, t == x)",
        "tags.all(t, t.size() > n)",
        "tags.exists_one(t, t == 1)",
        "tags.existsOne(t, t == 1)",
        "xs.map(v, v.n + k)",
        "xs.map(v, v > 0, v * w)",
        "xs.filter(v, v != u)",
        "t == 1 && xs.exists(t, t > 1)",
        "xs.exists(v, v.exists(w, w == v + q))",
        "xs.exists(v, a, b)",
        "x.transformList(i, v, v)",
        "m.all(k, v, k == v)",
        r#"string(x) == "a" && int(y) > 1 && double(z) > 0.5"#,
        "type(x) == int && dyn(y) == 1",
        "x.size() > 0 && size(y) > 0",
        r#"x["k"].y == 1 && x[0].z == 1"#,
        r#""s".size() == (x).size()"#,
        "[x, y][0] == 1",
        r#"{"k": v}.k == 1"#,
        "a.b.c.d == 1 && a.`b-c` == 1",
        "x ? y : z",
        "f(x).y == z",
        "string == 'a' && int == 1",
        // Grouping, which cel drops from its tree.
        "(optional).of(1)",
        "((optional)).of(x)",
        r#"(x).matches("a") || (.a).b == 1"#,
        // Absolute names where a macro binds the same name.
        "xs.exists(a, .a == 1)",
        "xs.map(v, .v + v)",
        "m.all(k, v, .k == v)",
        "xs.exists(a, has(.a.b))",
        // Membership operands.
        "x in .a",
        ".a in x",
        "x in [.a, b]",
        "a in xs.map(v, .a)",
        // Nested macros.
        "xs.exists(v, v.all(w, w == .v))",
        "xs.exists(v, ys.exists(w, w == v))",
        "xs.map(v, xs.filter(w, w > v))",
        "xs.exists(v, v.exists(w, has(w.a) && .w))",
        // A line break in a triple-quoted literal, which cel reads as LF.
        "x[\"\"\"a\r\nb\"\"\"] == 1",
        "x['''a\rb'''] == 1",
        "x[\"\"\"a\nb\"\"\"] == 1",
        "x[r\"\"\"a\r\nb\"\"\"] == 1",
        "x[R'''a\rb'''] == y",
        "x[\"\"\"a\r\nb\\t\"\"\"] == 1",
        "x[b\"\"\"a\r\nb\"\"\"] == 1",
        "y == \"\"\"a\r\nb\"\"\" || z.startsWith('''a\r''')",
    ];

    /// Whether `field` is the path `keys` names or one it sits below.
    fn covers(field: &Path, keys: &[String]) -> bool {
        (1..=keys.len()).any(|k| Path::from_keys(&keys[..k]).is_ok_and(|p| p == *field))
    }

    /// Each field the subset parser reads is listed, or a field it sits
    /// below is.
    #[test]
    fn names_lists_every_field_the_subset_parser_reads() {
        let mut lowered = 0;
        for text in AGREEMENT {
            let n = names(text).unwrap_or_else(|e| panic!("{text}: {e}"));
            let read = crate::sub::expr::expr::parse::paths(text);
            lowered += usize::from(!read.is_empty());
            for path in &read {
                let listed = n.fields.iter().any(|f| covers(f, &path.0));
                assert!(listed, "{text}: {:?} lowered, unlisted", path.0);
            }
        }
        assert!(lowered > 3, "the subset parser read too few of the texts");
    }

    /// Under each mix of options a text compiles with, each field the
    /// fallback reads is listed, or a field it sits below is, each call
    /// cel's tree has is listed by the function it resolves to, and no other
    /// field listed is a name a comprehension binds.
    #[cfg(feature = "expr-cel")]
    #[test]
    fn names_agrees_with_what_the_fallback_reads_and_calls() {
        use crate::sub::expr::expr::fallback::reads;
        use crate::sub::expr::expr::{Fallback, Options, Program, ValueProgram};

        let mut options = Vec::new();
        for mix in 0..16_u8 {
            options.push(Options {
                allow_regex: mix & 1 != 0,
                root_presence: mix & 2 != 0,
                missing_parent_false: mix & 4 != 0,
                dotted_root_keys: mix & 8 != 0,
                fallback: Fallback::Cel,
                ..Options::default()
            });
        }
        let mut compared = 0;
        for text in AGREEMENT {
            let n = names(text).unwrap_or_else(|e| panic!("{text}: {e}"));
            for o in &options {
                let compiles = Program::compile_with(text, o).is_ok()
                    || ValueProgram::compile_with(text, o).is_ok();
                let Some(read) = reads(text, o.root_presence).filter(|_| compiles) else {
                    continue;
                };
                compared += 1;
                for keys in &read.fields {
                    let listed = n.fields.iter().any(|f| covers(f, keys));
                    assert!(listed, "{text}: {keys:?} read, unlisted");
                }
                for call in &read.calls {
                    let listed = n.calls.iter().any(|c| {
                        c.function == call.function
                            && c.method == call.method
                            && text
                                .get(c.span.end..call.open)
                                .is_some_and(|gap| gap.trim().is_empty())
                    });
                    assert!(listed, "{text}: {call:?} unlisted in {:?}", n.calls);
                }
                for f in &n.fields {
                    let read_here = read.fields.iter().any(|keys| covers(f, keys));
                    let root = f.to_string();
                    let root = root.split(['.', '[']).next().unwrap_or_default();
                    assert!(
                        read_here || !read.bound.iter().any(|b| b == root),
                        "{text}: {f} is a bound variable"
                    );
                }
            }
        }
        assert!(compared > 16 * AGREEMENT.len() / 2, "cel compiled too few");
    }
}
