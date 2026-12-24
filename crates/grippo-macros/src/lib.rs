// Project:   grippo
// File:      crates/grippo-macros/src/lib.rs
// Purpose:   pattern!, glob! and grok!: a fixed pattern checked or compiled
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Compile-time checks for fixed grippo patterns, and grok compiled to code.
//!
//! `grok!("^...")` writes a grok pattern as Rust while your crate compiles:
//! each literal, field scanner and run becomes a straight line of code, with
//! no step interpreter and no regex pass for a line the code settles. The
//! regex stays behind it for a line the code can't. A pattern outside the
//! compiled subset is a compile error that says why. It needs `grippo`'s
//! `grok` feature.
//!
//! `pattern!("...")` and `glob!("...")` classify the pattern with grippo's
//! own classifier while your crate compiles. A pattern that doesn't parse is
//! a compile error. One that falls through to the regex engine raises a
//! deprecation warning at the call site, carrying the reason and a hint.
//! `pattern!(regex_ok, "...")` accepts the fall-through and silences it.
//!
//! Each call site holds its matcher in a static, built on first use, and
//! returns `&'static`. Keep `grippo` and `grippo-macros` on the same version,
//! so the classifier that checked the pattern is the one that runs it. The
//! code the macros write names `::grippo`, so this example runs in grippo's
//! `tests/macros_doc.rs`, not here.
//!
//! ```ignore
//! let tokens = grippo_macros::pattern!("AKIA|ghp_|sk_live_");
//! assert!(tokens.is_match(b"key ghp_abc"));
//!
//! let logs = grippo_macros::glob!("*.log");
//! assert!(logs.is_match(b"app.log"));
//!
//! let words = grippo_macros::pattern!(regex_ok, r"\bfoo\b");
//! assert!(words.is_match(b"a foo b"));
//! ```

use grippo::__private::{Compiled, Steps, ops};
use grippo::Tier;
use grippo::strmatch::{GlobMatcher, StrMatcher};
use proc_macro::TokenStream;
use proc_macro2::TokenStream as Tokens;
use quote::{quote, quote_spanned};
use syn::parse::{Parse, ParseStream};
use syn::{Ident, LitStr, Token};

mod codegen;

/// A regex, checked at compile time. Expands to `&'static StrMatcher`.
#[proc_macro]
pub fn pattern(input: TokenStream) -> TokenStream {
    expand(input, Kind::Regex).into()
}

/// A glob, checked at compile time. Expands to `&'static GlobMatcher`.
#[proc_macro]
pub fn glob(input: TokenStream) -> TokenStream {
    expand(input, Kind::Glob).into()
}

/// A grok pattern compiled to Rust. Expands to
/// `&'static grippo::grok::Compiled`, a `Parser`.
#[proc_macro]
pub fn grok(input: TokenStream) -> TokenStream {
    expand_grok(input).into()
}

#[derive(Clone, Copy)]
enum Kind {
    Regex,
    Glob,
}

impl Kind {
    const fn name(self) -> &'static str {
        match self {
            Self::Regex => "pattern",
            Self::Glob => "glob",
        }
    }
}

/// `"..."` or `regex_ok, "..."`.
struct Input {
    regex_ok: bool,
    lit: LitStr,
}

impl Parse for Input {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.peek(Ident) {
            let flag: Ident = input.parse()?;
            if flag != "regex_ok" {
                return Err(syn::Error::new(
                    flag.span(),
                    "expected `regex_ok` or a string literal",
                ));
            }
            input.parse::<Token![,]>()?;
            return Ok(Self {
                regex_ok: true,
                lit: input.parse()?,
            });
        }
        Ok(Self {
            regex_ok: false,
            lit: input.parse()?,
        })
    }
}

fn expand(input: TokenStream, kind: Kind) -> Tokens {
    let Input { regex_ok, lit } = match syn::parse::<Input>(input) {
        Ok(input) => input,
        Err(e) => return e.to_compile_error(),
    };
    let text = lit.value();
    let checked = match kind {
        Kind::Regex => StrMatcher::new(&text).map(|m| (m.tier(), m.reason(), m.hint())),
        Kind::Glob => GlobMatcher::new(&text).map(|m| (m.tier(), m.reason(), m.hint())),
    };
    let (tier, reason, hint) = match checked {
        Ok(found) => found,
        Err(e) => {
            // The message is one line, so the engine's own words follow it.
            let mut message = e.to_string();
            if let Some(source) = std::error::Error::source(&e) {
                message.push_str("\n  reason: ");
                message.push_str(&source.to_string());
            }
            return syn::Error::new(lit.span(), message).to_compile_error();
        }
    };

    let warning = if tier.rank() <= Tier::Regex.rank() && !regex_ok {
        let hint = if hint.is_empty() {
            String::new()
        } else {
            format!(" Hint: {hint}.")
        };
        let macro_name = kind.name();
        let note = format!(
            "grippo: {macro_name} {text:?} runs on the regex engine ({reason}).{hint} \
             Rewrite it for a native tier, or write `{macro_name}!(regex_ok, ...)` to accept it."
        );
        let name = Ident::new("__grippo_runs_on_regex", lit.span());
        quote_spanned! {lit.span()=>
            #[deprecated(note = #note)]
            #[allow(non_upper_case_globals)]
            const #name: () = ();
            const _: () = #name;
        }
    } else {
        Tokens::new()
    };

    let ty = match kind {
        Kind::Regex => quote!(::grippo::__private::StrMatcher),
        Kind::Glob => quote!(::grippo::__private::GlobMatcher),
    };
    let site = site(&lit, &ty, &quote!(new(#lit)), &Tokens::new());
    quote! {{
        #warning
        #site
    }}
}

/// The static that `call` on `ty` fills on first use, with `items` beside it.
///
/// They sit in a module, which sees none of the caller's names: a constant `b`
/// in scope would make each binding `b` here a test against its value.
fn site(lit: &LitStr, ty: &Tokens, call: &Tokens, items: &Tokens) -> Tokens {
    quote! {{
        mod __grippo {
            #items
            pub(super) fn site() -> &'static #ty {
                static SITE: ::std::sync::OnceLock<#ty> = ::std::sync::OnceLock::new();
                SITE.get_or_init(|| match #ty::#call {
                    ::core::result::Result::Ok(built) => built,
                    ::core::result::Result::Err(e) => {
                        ::core::unreachable!("grippo: {:?} was checked at compile time: {}", #lit, e)
                    }
                })
            }
        }
        __grippo::site()
    }}
}

fn expand_grok(input: TokenStream) -> Tokens {
    let lit = match syn::parse::<LitStr>(input) {
        Ok(lit) => lit,
        Err(e) => return e.to_compile_error(),
    };
    let text = lit.value();
    let ops = match ops(&text) {
        Ok((ops, _)) => ops,
        Err(why) => {
            let note = format!(
                "grippo: grok!({text:?}) doesn't compile to code: {why}. Build it at run time with Grok::builder"
            );
            return syn::Error::new(lit.span(), note).to_compile_error();
        }
    };
    // The parser the call site builds on first use, built here so a pattern
    // the regex refuses fails the build, not the first line.
    if let Err(e) = Compiled::new("grok", &text, |_, _| Steps::Unsure) {
        let mut note = format!("grippo: grok!({text:?}) doesn't build: {e}");
        // The regex's own words are the last error in the chain.
        let causes = std::iter::successors(std::error::Error::source(&e), |c| c.source());
        if let Some(root) = causes.last() {
            note.push_str("\n  reason: ");
            note.push_str(&root.to_string());
        }
        return syn::Error::new(lit.span(), note).to_compile_error();
    }
    let steps = codegen::steps_fn(&Ident::new("steps", lit.span()), &ops);
    let ty = quote!(::grippo::__private::Compiled);
    site(&lit, &ty, &quote!(new("grok", #lit, steps)), &steps)
}
