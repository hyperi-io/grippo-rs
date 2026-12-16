// Project:   grippo
// File:      crates/grippo-macros/src/codegen.rs
// Purpose:   A grok spec's ops written as a Rust function
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The code `grok!` writes, shared with the generator of grippo's compiled
//! stock library (`examples/grok_stock.rs`).

use grippo::__private::{Class, Gate, MAX_PASSES, Op, STEP};
use proc_macro2::TokenStream as Tokens;
use quote::quote;
use syn::{Ident, Lifetime};

thread_local! {
    /// The helper functions written so far for one steps function.
    static HELPERS: std::cell::RefCell<Vec<Tokens>> = const { std::cell::RefCell::new(Vec::new()) };
    /// Helper names used so far.
    static NAMES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// `fn name(h: &[u8], caps: &mut [(usize, usize)]) -> Steps` for `ops`.
pub fn steps_fn(name: &Ident, ops: &[Op]) -> Tokens {
    NAMES.set(0);
    HELPERS.with_borrow_mut(Vec::clear);
    let body = seq_code(ops, &done());
    let size = size(ops);
    let helpers = HELPERS.with_borrow_mut(std::mem::take);
    quote! {
        #[allow(unused_mut, unused_variables, unused_assignments, unused_imports, unreachable_code, clippy::all)]
        fn #name(h: &[u8], caps: &mut [(usize, usize)]) -> ::grippo::__private::Steps {
            use ::grippo::__private::Steps;
            #(#helpers)*
            fn whole(
                h: &[u8],
                mut i: usize,
                caps: &mut [(usize, usize)],
                mut forced: bool,
                w: &mut ::grippo::__private::Walk,
            ) -> Steps {
                let i0 = i;
                #body
            }
            // A miss is the regex's answer once the bytes read are UTF-8.
            let mut w = ::grippo::__private::Walk {
                far: 0,
                fuel: ::grippo::__private::fuel(h.len(), #size),
            };
            match whole(h, 0, caps, true, &mut w) {
                Steps::NoMatch if ::core::str::from_utf8(&h[..w.far]).is_err() => Steps::Unsure,
                other => other,
            }
        }
    }
}

/// How many ops `ops` hold, groups and branches included: what a first try's
/// work cap grows with.
fn size(ops: &[Op]) -> usize {
    ops.iter()
        .map(|op| match op {
            Op::Optional(inner) | Op::Loop { body: inner, .. } | Op::Repeat { body: inner, .. } => {
                1 + size(inner)
            }
            Op::Choice(branches) | Op::Switch(branches) => {
                1 + branches.iter().map(|b| size(b)).sum::<usize>()
            }
            _ => 1,
        })
        .sum()
}

/// What a function that fails has cost, off the line's work budget, or the
/// line to the regex when the budget is short. A first pass over the line is
/// linear, and work only repeats after a failure, so a function pays when it
/// fails: [`STEP`] for the try and a unit for each byte it moved over from
/// where it began. The budget is the steps' own units.
fn pay() -> Tokens {
    charge(&quote! { i.saturating_sub(i0) + #STEP })
}

/// The bytes from `from` to `i`, paid when the work since `from` missed: a
/// pass or branch the code steps back from, or a function whose rest missed.
fn moved(from: &Tokens) -> Tokens {
    charge(&quote! { i.saturating_sub(#from) })
}

/// Take `n` units off the line's work budget, or give the line to the regex
/// when the budget is short.
fn charge(n: &Tokens) -> Tokens {
    quote! {
        {
            let n: usize = #n;
            if w.fuel < n { return Steps::Spent; }
            w.fuel -= n;
        }
    }
}

/// A call whose `NoMatch` ends this function: the bytes this function moved
/// over are paid first, as its caller may try it again from elsewhere.
fn tail_call(call: &Tokens) -> Tokens {
    let moved = moved(&quote! { i0 });
    quote! {
        match #call {
            Steps::NoMatch => { #moved return Steps::NoMatch; }
            other => return other,
        }
    }
}

/// The end of the pattern: a match, once the line is known to be UTF-8.
fn done() -> Tokens {
    quote! {
        return if ::core::str::from_utf8(h).is_ok() { Steps::Matched } else { Steps::Unsure };
    }
}

/// A helper function running `body` from `i`, with the captures so far.
fn helper(base: &str, body: &Tokens) -> Ident {
    let n = NAMES.get();
    NAMES.set(n + 1);
    let name = quote::format_ident!("{base}{n}");
    HELPERS.with_borrow_mut(|h| {
        h.push(quote! {
            #[allow(unused_mut, unused_variables, unused_assignments, unused_imports, unreachable_code, clippy::all)]
            fn #name(
                h: &[u8],
                mut i: usize,
                caps: &mut [(usize, usize)],
                mut forced: bool,
                w: &mut ::grippo::__private::Walk,
            ) -> ::grippo::__private::Steps {
                use ::grippo::__private::Steps;
                let i0 = i;
                #body
            }
        });
    });
    name
}

/// A miss: the regex's answer while every op so far had one end, else the
/// regex's to give. Bytes past the furthest failure can't change the answer,
/// so it's kept for the one UTF-8 check on a miss.
fn fail() -> Tokens {
    let pay = pay();
    quote! {
        #pay
        return if forced {
            w.far = w.far.max(i);
            Steps::NoMatch
        } else {
            Steps::Unsure
        }
    }
}

/// Write capture `c` from `s` to `i`.
fn capture(c: Option<usize>) -> Tokens {
    c.map_or_else(Tokens::new, |c| quote! { caps[#c] = (s, i); })
}

/// `ops` in order, then `tail`, which ends the function. A choice, an
/// optional group or a run that can give characters back calls the rest of
/// the sequence from each place it could end, as the regex backtracks.
fn seq_code(ops: &[Op], tail: &Tokens) -> Tokens {
    let fail = fail();
    let mut out = Vec::with_capacity(ops.len() + 1);
    for (k, op) in ops.iter().enumerate() {
        let rest = &ops[k + 1..];
        let branches = match op {
            Op::GiveBack {
                capture: c,
                class,
                min,
                max,
                lazy,
                gate,
            } => {
                let next = cont(rest, tail);
                let run = Run {
                    c: *c,
                    class: *class,
                    min: *min,
                    max: *max,
                    lazy: *lazy,
                    gate: *gate,
                };
                out.push(give_back_code(&run, rest, &next, &fail));
                return quote! { #(#out)* };
            }
            Op::Loop {
                body,
                min,
                max,
                lazy,
            } => {
                let next = cont(rest, tail);
                let name = loop_helper(body, *min, *max, *lazy, rest, &next);
                out.push(tail_call(&quote! { #name(h, i, caps, forced, w, 0) }));
                return quote! { #(#out)* };
            }
            Op::Until {
                capture: c,
                class,
                min,
                literal,
            } => {
                let next = cont(rest, tail);
                out.push(until_each_code(
                    *c, *class, *min, literal, rest, &next, &fail,
                ));
                return quote! { #(#out)* };
            }
            Op::Choice(branches) => branches.clone(),
            Op::Optional(inner) => vec![inner.clone(), Vec::new()],
            _ => {
                out.push(op_code(op, &fail));
                continue;
            }
        };
        let next = cont(rest, tail);
        out.push(choice_code(&branches, rest, &next, &fail));
        return quote! { #(#out)* };
    }
    out.push(tail.clone());
    quote! { #(#out)* }
}

/// The rest of a sequence as a helper, and the call that runs it from `i`.
fn cont(rest: &[Op], tail: &Tokens) -> Tokens {
    let name = helper("rest", &seq_code(rest, tail));
    quote! { #name(h, i, caps, forced, w) }
}

/// A loop as a helper that takes its pass count: one more pass of `body`
/// first, or the rest first when lazy, each tried as the regex would.
fn loop_helper(
    body: &[Op],
    min: usize,
    max: Option<usize>,
    lazy: bool,
    rest: &[Op],
    next: &Tokens,
) -> Ident {
    let n = NAMES.get();
    NAMES.set(n + 1);
    let name = quote::format_ident!("loop{n}");
    let block = Lifetime::new(&format!("'pass{n}"), proc_macro2::Span::call_site());
    // A lazy run in the pass clears `forced`, and a miss after it is one the
    // regex retries with the run taken to its next literal.
    let miss = quote! {
        {
            w.far = w.far.max(i);
            break #block if forced { Steps::NoMatch } else { Steps::Unsure };
        }
    };
    let pass: Vec<Tokens> = body.iter().map(|o| op_code(o, &miss)).collect();
    let unset_all = unset(&[body, rest]);
    let fail = fail();
    let missed = moved(&quote! { save });
    let max_passes = MAX_PASSES;
    let more = max.map_or_else(|| quote! { true }, |m| quote! { count < #m });
    let enough = if min == 0 {
        quote! { true }
    } else {
        quote! { count >= #min }
    };
    let again = quote! {
        let tried: Steps = #block: {
            let start = i;
            let outer = forced;
            let mut forced = true;
            #(#pass)*
            // A pass that matched nothing ends the loop, as in the regex.
            if i == start {
                break #block Steps::NoMatch;
            }
            #name(h, i, caps, outer && forced, w, count + 1)
        };
    };
    let order = if lazy {
        quote! {
            if #enough {
                match #next {
                    Steps::NoMatch => { #unset_all }
                    other => return other,
                }
            }
            if #more {
                #again
                match tried {
                    Steps::NoMatch => { #missed i = save; #unset_all }
                    other => return other,
                }
            }
        }
    } else {
        quote! {
            if #more {
                #again
                match tried {
                    Steps::NoMatch => { #missed i = save; #unset_all }
                    other => return other,
                }
            }
            if #enough {
                return #next;
            }
        }
    };
    HELPERS.with_borrow_mut(|h| {
        h.push(quote! {
            #[allow(unused_mut, unused_variables, unused_assignments, unused_imports, unreachable_code, clippy::all)]
            fn #name(
                h: &[u8],
                mut i: usize,
                caps: &mut [(usize, usize)],
                mut forced: bool,
                w: &mut ::grippo::__private::Walk,
                count: usize,
            ) -> ::grippo::__private::Steps {
                use ::grippo::__private::Steps;
                // Each pass calls the next, so the stack is as deep as the
                // passes: past the cap the regex decides.
                if count == #max_passes { return Steps::Unsure; }
                let i0 = i;
                let save = i;
                #order
                #fail;
            }
        });
    });
    name
}

/// Unset every capture `ops` write, for the next alternative.
fn unset(groups: &[&[Op]]) -> Tokens {
    let mut written = Vec::new();
    for ops in groups {
        captures_in(ops, &mut written);
    }
    written.sort_unstable();
    written.dedup();
    quote! { #(caps[#written] = ::grippo::__private::UNSET;)* }
}

/// A run the rest can start inside.
struct Run {
    c: Option<usize>,
    class: Class,
    min: usize,
    max: Option<usize>,
    lazy: bool,
    gate: Gate,
}

/// A run the rest can start inside: the rest tried from its longest end
/// down, or from its shortest up when lazy, as the regex backtracks.
fn give_back_code(run: &Run, rest: &[Op], next: &Tokens, fail: &Tokens) -> Tokens {
    let Run {
        c,
        class,
        min,
        max,
        lazy,
        gate,
    } = *run;
    let scan = if class.line {
        quote! {
            i += ::grippo::__private::memchr(b'\n', &h[i..]).unwrap_or(h.len() - i);
        }
    } else {
        let stop = max.map_or_else(Tokens::new, |m| quote! { if i - s == #m { break; } });
        let other = class.other;
        let has = member(class);
        quote! {
            loop {
                #stop
                match h.get(i) {
                    Some(&b) if b < 0x80 => {
                        if !(#has) { break; }
                        i += 1;
                    }
                    Some(_) => {
                        if #other { return Steps::Unsure; }
                        break;
                    }
                    None => break,
                }
            }
        }
    };
    let write = capture(c);
    let unset_rest = unset(&[rest]);
    let admits = admits(&gate);
    let short = if min == 0 {
        Tokens::new()
    } else {
        quote! { if i - s < #min { #fail; } }
    };
    if lazy {
        let first = if min == 0 {
            Tokens::new()
        } else {
            quote! {
                end += 1;
                while end < last && h[end] & 0xC0 == 0x80 {
                    end += 1;
                }
            }
        };
        return quote! {
            let s = i;
            #scan
            #short
            let last = i;
            let mut end = s;
            #first
            loop {
                if #admits {
                    i = end;
                    #write
                    match #next {
                        Steps::NoMatch => { #unset_rest }
                        other => return other,
                    }
                }
                if end >= last { i = last; #fail; }
                end += 1;
                while end < last && h[end] & 0xC0 == 0x80 {
                    end += 1;
                }
            }
        };
    }
    quote! {
        let s = i;
        #scan
        #short
        let top = i;
        let mut end = i;
        loop {
            if #admits {
                i = end;
                #write
                match #next {
                    Steps::NoMatch => { #unset_rest }
                    other => return other,
                }
            }
            if end == s + #min { i = top; #fail; }
            end -= 1;
            while end > s && h[end] & 0xC0 == 0x80 {
                end -= 1;
            }
            if end < s + #min { i = top; #fail; }
        }
    }
}

/// Whether the rest can start at `end`.
fn admits(gate: &Gate) -> Tokens {
    if gate.open {
        return quote! { true };
    }
    let ascii = gate.first.ascii;
    let other = gate.first.other;
    let eoi = gate.eoi;
    quote! {
        match h.get(end) {
            Some(&b) if b < 0x80 => (#ascii >> b) & 1 == 1,
            Some(_) => #other,
            None => #eoi,
        }
    }
}

/// `true` when byte `b` is an ASCII member of `class`.
fn member(class: Class) -> Tokens {
    let ascii = class.ascii;
    quote! { (#ascii >> b) & 1 == 1 }
}

fn op_code(op: &Op, fail: &Tokens) -> Tokens {
    match op {
        Op::Literal(l) => {
            let bytes = proc_macro2::Literal::byte_string(l);
            let len = l.len();
            quote! {
                if !h[i..].starts_with(#bytes) { #fail; }
                i += #len;
            }
        }
        Op::Alt {
            capture: c,
            literals,
        } => {
            let arms = literals.iter().map(|l| {
                let bytes = proc_macro2::Literal::byte_string(l);
                let len = l.len();
                quote! { if h[i..].starts_with(#bytes) { i += #len; } else }
            });
            let write = capture(*c);
            quote! {
                let s = i;
                #(#arms)* { #fail; }
                #write
            }
        }
        Op::Field {
            index,
            capture: c,
            alphabet,
            then_end,
            rest_nullable,
        } => {
            let check = if *then_end {
                quote! { if i != h.len() { return Steps::Unsure; } }
            } else if *rest_nullable {
                Tokens::new()
            } else {
                let other = alphabet.other;
                let has = member(*alphabet);
                quote! {
                    if let Some(&b) = h.get(i) {
                        if b >= 0x80 {
                            if #other { return Steps::Unsure; }
                        } else if #has {
                            return Steps::Unsure;
                        }
                    }
                }
            };
            let write = capture(*c);
            let (a_ascii, a_other, a_line) = (alphabet.ascii, alphabet.other, alphabet.line);
            quote! {
                let s = i;
                let alphabet = ::grippo::__private::Class { ascii: #a_ascii, other: #a_other, line: #a_line };
                match ::grippo::__private::scan(#index, h, i, alphabet) {
                    ::grippo::__private::Scan::Match(e) => i = e,
                    ::grippo::__private::Scan::NoMatch => {
                        // A miss pays for what the scanner read.
                        if !::grippo::__private::pay_read(h, i, alphabet, &mut w.fuel) {
                            return Steps::Spent;
                        }
                        #fail;
                    }
                    _ => return Steps::Unsure,
                }
                #check
                #write
            }
        }
        Op::Settle {
            index,
            capture: c,
            alphabet,
            follow,
            eoi,
            open,
            unique,
        } => {
            let (ascii, other, line) = (follow.ascii, follow.other, follow.line);
            let (a_ascii, a_other, a_line) = (alphabet.ascii, alphabet.other, alphabet.line);
            let write = capture(*c);
            quote! {
                let s = i;
                let alphabet = ::grippo::__private::Class { ascii: #a_ascii, other: #a_other, line: #a_line };
                let follow = ::grippo::__private::Class { ascii: #ascii, other: #other, line: #line };
                match ::grippo::__private::settle(#index, h, i, alphabet, follow, #eoi, #open, #unique, &mut w.fuel) {
                    Some(Ok(e)) => i = e,
                    Some(Err(())) => { #fail; }
                    None if w.fuel == 0 => return Steps::Spent,
                    None => return Steps::Unsure,
                }
                #write
            }
        }
        Op::Span {
            capture: c,
            class,
            min,
            max,
        } => span_code(*c, *class, *min, *max, fail),
        Op::Until {
            capture: c,
            class,
            min,
            literal,
        } => until_code(*c, *class, *min, literal, fail),
        Op::End => quote! { if i != h.len() { #fail; } },
        Op::Repeat { body, min, max } => repeat_code(body, *min, *max, fail),
        Op::Switch(branches) => switch_code(branches, fail),
        Op::Optional(_) | Op::Choice(_) | Op::GiveBack { .. } | Op::Loop { .. } => {
            unreachable!("invariant: seq_code writes groups, choices and give-back runs")
        }
        Op::Open(c) => quote! { caps[#c].0 = i; },
        Op::Close(c) => quote! { caps[#c].1 = i; },
        _ => syn::Error::new(
            proc_macro2::Span::call_site(),
            "grippo: an op this macro doesn't know",
        )
        .to_compile_error(),
    }
}

/// A label for a block in the code, unique within one steps function.
fn label(base: &str) -> Lifetime {
    let n = NAMES.get();
    NAMES.set(n + 1);
    Lifetime::new(&format!("'{base}{n}"), proc_macro2::Span::call_site())
}

/// A held loop: passes run until one misses or `max` is reached, and the
/// count is checked once, as no other count could let the rest match.
fn repeat_code(body: &[Op], min: usize, max: Option<usize>, fail: &Tokens) -> Tokens {
    let pass = label("held");
    let miss = quote! { { w.far = w.far.max(i); break #pass false } };
    let ops: Vec<Tokens> = body.iter().map(|o| op_code(o, &miss)).collect();
    let stop = max.map_or_else(Tokens::new, |m| quote! { if count == #m { break; } });
    let short = if min == 0 {
        Tokens::new()
    } else {
        quote! { if count < #min { #fail; } }
    };
    let missed = moved(&quote! { start });
    quote! {
        {
            let mut count: usize = 0;
            loop {
                #stop
                let start = i;
                let passed: bool = #pass: {
                    #(#ops)*
                    break #pass true;
                };
                if !passed || i == start {
                    #missed
                    i = start;
                    break;
                }
                count += 1;
            }
            #short
        }
    }
}

/// Branches that start with different characters, tried in turn from one
/// place: the first that matches is the only one that could.
fn switch_code(branches: &[Vec<Op>], fail: &Tokens) -> Tokens {
    let done = label("switch");
    let missed = moved(&quote! { at });
    let tries: Vec<Tokens> = branches
        .iter()
        .map(|ops| {
            let branch = label("branch");
            let miss = quote! { { w.far = w.far.max(i); break #branch } };
            let code: Vec<Tokens> = ops.iter().map(|o| op_code(o, &miss)).collect();
            quote! {
                #branch: {
                    #(#code)*
                    break #done;
                }
                #missed
                i = at;
            }
        })
        .collect();
    quote! {
        #done: {
            let at = i;
            #(#tries)*
            #fail;
        }
    }
}

/// A greedy run that what follows can't start with: its end is where the
/// class stops.
fn span_code(
    c: Option<usize>,
    class: Class,
    min: usize,
    max: Option<usize>,
    fail: &Tokens,
) -> Tokens {
    let write = capture(c);
    // A run that may be empty has no shortfall to check.
    let short = if min == 0 {
        Tokens::new()
    } else {
        quote! { if i - s < #min { #fail; } }
    };
    if class.line {
        return quote! {
            let s = i;
            i += ::grippo::__private::memchr(b'\n', &h[i..]).unwrap_or(h.len() - i);
            #short
            #write
        };
    }
    let stop = max.map_or_else(Tokens::new, |m| quote! { if i - s == #m { break; } });
    let other = class.other;
    let has = member(class);
    quote! {
        let s = i;
        loop {
            #stop
            match h.get(i) {
                Some(&b) if b < 0x80 => {
                    if !(#has) { break; }
                    i += 1;
                }
                Some(_) => {
                    if #other { return Steps::Unsure; }
                    break;
                }
                None => break,
            }
        }
        #short
        #write
    }
}

/// A lazy run up to the first `literal` it can reach.
fn until_code(c: Option<usize>, class: Class, min: usize, literal: &[u8], fail: &Tokens) -> Tokens {
    let bytes = proc_macro2::Literal::byte_string(literal);
    let set = c.map_or_else(Tokens::new, |c| quote! { caps[#c] = (s, p); });
    let first = if min == 1 {
        let other = class.other;
        let has = member(class);
        quote! {
            match h.get(p) {
                Some(&b) if b < 0x80 && #has => p += 1,
                Some(&b) if b >= 0x80 && #other => return Steps::Unsure,
                _ => { #fail; }
            }
        }
    } else {
        Tokens::new()
    };
    if class.line {
        return quote! {
            let s = i;
            let last = i + ::grippo::__private::memchr(b'\n', &h[i..]).unwrap_or(h.len() - i);
            let mut p = i;
            #first
            let Some(p) = ::grippo::__private::find(h, p, last, #bytes) else { i = last; #fail; };
            #set
            i = p;
            forced = false;
        };
    }
    let other = class.other;
    let has = member(class);
    quote! {
        let s = i;
        let mut p = i;
        #first
        while !h[p..].starts_with(#bytes) {
            match h.get(p) {
                Some(&b) if b < 0x80 => {
                    if !(#has) { i = p; #fail; }
                    p += 1;
                }
                Some(_) => {
                    if #other { return Steps::Unsure; }
                    i = p;
                    #fail;
                }
                None => { i = p; #fail; }
            }
        }
        #set
        i = p;
        forced = false;
    }
}

/// A lazy run up to each `literal` it can reach in turn, the rest of the
/// sequence tried at each, as the regex extends a lazy run.
fn until_each_code(
    c: Option<usize>,
    class: Class,
    min: usize,
    literal: &[u8],
    rest: &[Op],
    next: &Tokens,
    fail: &Tokens,
) -> Tokens {
    let bytes = proc_macro2::Literal::byte_string(literal);
    let set = c.map_or_else(Tokens::new, |c| quote! { caps[#c] = (s, p); });
    let unset_rest = unset(&[rest]);
    let other = class.other;
    let has = member(class);
    let first = if min == 1 {
        quote! {
            match h.get(p) {
                Some(&b) if b < 0x80 && #has => p += 1,
                Some(&b) if b >= 0x80 && #other => return Steps::Unsure,
                _ => { #fail; }
            }
        }
    } else {
        Tokens::new()
    };
    let attempt = quote! {
        i = p;
        #set
        match #next {
            Steps::NoMatch => { #unset_rest }
            other => return other,
        }
    };
    if class.line {
        return quote! {
            let s = i;
            let last = i + ::grippo::__private::memchr(b'\n', &h[i..]).unwrap_or(h.len() - i);
            let mut p = i;
            #first
            while let Some(at) = ::grippo::__private::find(h, p, last, #bytes) {
                p = at;
                #attempt
                p += 1;
            }
            i = last;
            #fail;
        };
    }
    quote! {
        let s = i;
        let mut p = i;
        #first
        loop {
            if h[p..].starts_with(#bytes) {
                #attempt
            }
            match h.get(p) {
                Some(&b) if b < 0x80 => {
                    if !(#has) { i = p; #fail; }
                    p += 1;
                }
                Some(_) => {
                    if #other { return Steps::Unsure; }
                    i = p;
                    #fail;
                }
                None => { i = p; #fail; }
            }
        }
    }
}

/// Every capture `ops` write, nested groups included.
fn captures_in(ops: &[Op], out: &mut Vec<usize>) {
    for op in ops {
        match op {
            Op::Alt { capture, .. }
            | Op::Field { capture, .. }
            | Op::Settle { capture, .. }
            | Op::Span { capture, .. }
            | Op::GiveBack { capture, .. }
            | Op::Until { capture, .. } => out.extend(*capture),
            Op::Open(c) => out.push(*c),
            Op::Optional(inner) | Op::Loop { body: inner, .. } | Op::Repeat { body: inner, .. } => {
                captures_in(inner, out);
            }
            Op::Choice(branches) | Op::Switch(branches) => {
                for b in branches {
                    captures_in(b, out);
                }
            }
            _ => {}
        }
    }
}

/// Branches tried in order, each with the rest of the sequence after it: the
/// first whose rest matches wins, and a branch whose rest misses gives way to
/// the next, as the regex backtracks.
fn choice_code(branches: &[Vec<Op>], rest: &[Op], next: &Tokens, fail: &Tokens) -> Tokens {
    let mut groups: Vec<&[Op]> = branches.iter().map(Vec::as_slice).collect();
    groups.push(rest);
    let unset_all = unset(&groups);
    let tail = tail_call(next);
    let tries: Vec<Tokens> = branches
        .iter()
        .map(|ops| {
            let branch = helper("branch", &seq_code(ops, &tail));
            quote! {
                match #branch(h, i, caps, forced, w) {
                    Steps::NoMatch => { #unset_all }
                    other => return other,
                }
            }
        })
        .collect();
    quote! {
        #(#tries)*
        #fail;
    }
}
