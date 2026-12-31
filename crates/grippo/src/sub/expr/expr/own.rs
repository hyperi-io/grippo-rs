// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/own.rs
// Purpose:   A developer's CEL functions, bound to the one program that calls them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Text that calls a developer's function runs on cel, in an environment
//! built for that program, and is never lowered: the lowering would run
//! grippo's own function of the name. Each call is renamed to one cel's
//! standard library can't declare, so a replacement never meets the function
//! it replaces.

use std::borrow::Cow;
use std::fmt;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use cel::common::decls::OverloadDecl;
use cel::common::types::{CelString, DYN_TYPE, Kind, Type};
use cel::common::value::CowVal;
use cel::{Env, ExecutionError};
use thiserror::Error;

use crate::sub::core::{Brief, Classify, CustomPart, ErrorClass, Value};

use super::fallback;
use super::lex::{self, Lexed, Tok};
use super::names::{is_macro, names};
use super::parse::{RefusalError, is_name};
use super::program::Options;
use super::value::EvalError;

/// Why a CEL function of your own gave no value.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CallError {
    /// An argument of a type it doesn't take, or too many or too few:
    /// [`EvalError::TypeMismatch`].
    #[error("arguments the function doesn't take")]
    Type,
    /// An argument past what it takes: [`EvalError::OutOfRange`].
    #[error("an argument out of range")]
    Range,
    /// Any other failure: [`EvalError::Function`].
    #[error("the function failed")]
    Failed,
}

impl Classify for CallError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Type => ErrorClass::Type,
            Self::Range => ErrorClass::Range,
            Self::Failed => ErrorClass::Malformed,
        }
    }
}

/// Why [`Options::add_function`] or [`Options::replace_function`] refused a name.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum FunctionError {
    /// The name to add has a function.
    #[error("a CEL function named {:?} is there already: replace_function puts yours in its place", Brief(.0))]
    Taken(String),
    /// The name to replace has none.
    #[error("no CEL function is named {:?}", Brief(.0))]
    Missing(String),
    /// CEL never reads the name as a function's: a reserved word, a macro such
    /// as `has`, or no identifier.
    #[error("{:?} is no name CEL can call a function by", Brief(.0))]
    Reserved(String),
    /// The function to replace takes only what a [`Value`] can't hold: a
    /// timestamp, a duration, bytes, an optional or a version.
    #[error("cel's {:?} takes a value grippo has no form for", Brief(.0))]
    Argument(String),
}

impl Classify for FunctionError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Missing(_) => ErrorClass::Missing,
            Self::Taken(_) | Self::Reserved(_) | Self::Argument(_) => ErrorClass::Refused,
        }
    }
}

type Call = dyn Fn(&[Value<'_>]) -> Result<Value<'static>, CallError> + Send + Sync;

struct Function {
    name: Box<str>,
    // A panic leaves grippo's own state whole, and a function's is its own.
    call: AssertUnwindSafe<Box<Call>>,
}

impl fmt::Debug for Function {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

/// The developer's functions, in the order added. One word, as every program's
/// options are copied.
#[derive(Debug, Clone, Default)]
pub(in crate::sub::expr) struct Functions(Option<Arc<Vec<Arc<Function>>>>);

impl Options {
    /// Gives the programs compiled with these options, and no other, a CEL
    /// function of your own.
    ///
    /// `f(x, y)` and `x.f(y)` both call it with `x` and `y`. Text that calls it
    /// runs only on cel, so it's refused without [`Fallback::Cel`](super::Fallback::Cel), and
    /// [`custom_parts`](super::Program::custom_parts) lists it. Text that
    /// calls none of yours compiles as it does without them. The
    /// function is trusted code and may be called more than once a record, so
    /// it needs no side effects. A panic in it is the caller's, and it may use
    /// grippo itself. A list it returns has to hold a JSON array and a map a
    /// JSON object.
    ///
    /// ```
    /// use grippo::Value;
    /// use grippo::expr::{CallError, Engine, Fallback, Options, ValueProgram};
    ///
    /// let mut options = Options::default().with_fallback(Fallback::Cel);
    /// options.add_function("twice", |args: &[Value<'_>]| match args {
    ///     [Value::Int(n)] => n.checked_mul(2).map(Value::Int).ok_or(CallError::Range),
    ///     _ => Err(CallError::Type),
    /// })?;
    /// let p = ValueProgram::compile_with("twice(bytes)", &options)?;
    /// assert_eq!(p.eval(br#"{"bytes":21}"#), Ok(Value::Int(42)));
    /// assert_eq!(p.engine(), Engine::Cel);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`FunctionError::Taken`] when CEL or
    /// an earlier call holds the name, and
    /// [`Reserved`](FunctionError::Reserved) for one CEL can't call.
    pub fn add_function(
        &mut self,
        name: &str,
        f: impl Fn(&[Value<'_>]) -> Result<Value<'static>, CallError> + Send + Sync + 'static,
    ) -> Result<(), FunctionError> {
        self.functions.put(name, Box::new(f), false)
    }

    /// Puts a CEL function of your own in place of cel's or an earlier one of
    /// yours, as [`Options::add_function`] adds one.
    ///
    /// # Errors
    ///
    /// [`FunctionError::Missing`] when no
    /// function has the name,
    /// [`Reserved`](FunctionError::Reserved) for one CEL can't call, and
    /// [`Argument`](FunctionError::Argument) for one such as `getFullYear`,
    /// which takes a timestamp.
    pub fn replace_function(
        &mut self,
        name: &str,
        f: impl Fn(&[Value<'_>]) -> Result<Value<'static>, CallError> + Send + Sync + 'static,
    ) -> Result<(), FunctionError> {
        self.functions.put(name, Box::new(f), true)
    }
}

impl Functions {
    fn put(&mut self, name: &str, call: Box<Call>, replace: bool) -> Result<(), FunctionError> {
        let word = matches!(name, "has" | "type") || is_macro(name);
        let callable = lex::tokens(name).is_ok_and(|tokens| match &*tokens {
            [t] => matches!(t.tok, Tok::Ident(w) if w == name) && is_name(&t.tok),
            _ => false,
        });
        if word || !callable {
            return Err(FunctionError::Reserved(name.to_owned()));
        }
        let stock = fallback::env().function(name);
        match (stock.is_some() || self.at(name).is_some(), replace) {
            (true, false) => return Err(FunctionError::Taken(name.to_owned())),
            (false, true) => return Err(FunctionError::Missing(name.to_owned())),
            _ => {}
        }
        // An optional is the one opaque type, and a version the one unspecified.
        let foreign = [Kind::Timestamp, Kind::Duration, Kind::Bytes, Kind::Opaque];
        let held = |kind| kind != Kind::Unspecified && !foreign.contains(&kind);
        let ours = |o: &OverloadDecl| o.arg_types().all(|t| held(t.kind()));
        if stock.is_some_and(|f| !f.overloads().any(ours)) {
            return Err(FunctionError::Argument(name.to_owned()));
        }
        let mut functions = self.list().to_vec();
        let held = self.at(name);
        let (name, call) = (name.into(), AssertUnwindSafe(call));
        let function = Arc::new(Function { name, call });
        match held {
            Some(at) => functions[at] = function,
            None => functions.push(function),
        }
        self.0 = Some(Arc::new(functions));
        Ok(())
    }

    fn list(&self) -> &[Arc<Function>] {
        self.0.as_deref().map_or(&[], Vec::as_slice)
    }

    pub(super) fn at(&self, name: &str) -> Option<usize> {
        self.list().iter().position(|f| *f.name == *name)
    }
}

/// Keeps `lexed` from the lowering, which would run grippo's own function of
/// the name, when it calls one of a developer's. `optional.of(1)` calls cel's
/// function and none named `of`.
pub(super) fn lowers(lexed: &Lexed<'_>, options: &Options) -> Result<(), RefusalError> {
    let own = |name: &str| options.functions.at(name).is_some();
    if options.functions.0.is_some()
        && (lexed.tokens.iter()).any(|t| matches!(t.tok, Tok::Ident(name) if own(name)))
        && let Ok(names) = names(lexed.text)
        && let Some(call) = names.calls.into_iter().find(|c| own(&c.function))
    {
        let why = Cow::Borrowed("a function of your own, which runs only under Fallback::Cel");
        return Err(RefusalError::new(call.span, why, ErrorClass::Refused));
    }
    Ok(())
}

/// A call of a function: its name in the program's environment, the function's
/// place, how many arguments it has, and whether the last is its receiver.
pub(super) type Called = (String, usize, usize, bool);

pub(super) struct Bound {
    // No run writes to it, so a panic can't leave it half made.
    pub(super) env: AssertUnwindSafe<Arc<Env>>,
    pub(super) parts: Box<[CustomPart]>,
}

impl fmt::Debug for Bound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.parts.fmt(f)
    }
}

impl Bound {
    pub(super) fn new(functions: &Functions, called: &[Called]) -> Self {
        let (mut env, all) = (Env::stdlib(), functions.list());
        for &(ref name, at, arity, method) in called {
            let any: Vec<Type> = (0..arity).map(|_| DYN_TYPE).collect();
            let function = Arc::clone(&all[at]);
            // Refused only for a call made twice, which is declared already.
            let _ = env.add_overload_with(name, name, any, move |mut args| {
                // The function takes its receiver first.
                args.rotate_right(usize::from(method));
                function.run(&args)
            });
        }
        let named = all.iter().enumerate();
        let named = named.filter(|f| called.iter().any(|c| c.1 == f.0));
        let stock = |name: &str| fallback::env().function(name).is_some();
        let parts = named
            .map(|(_, f)| (f.name.to_string(), stock(&f.name)))
            .map(|(name, replaced)| CustomPart { name, replaced })
            .collect();
        let env = AssertUnwindSafe(fallback::build(env).0);
        Self { env, parts }
    }
}

impl Function {
    fn run<'b, 'v>(&self, args: &[CowVal<'b, 'v>]) -> Result<CowVal<'b, 'v>, ExecutionError> {
        // The errors the fallback reads as the ones named here.
        let failed = |kind: EvalError| match kind {
            // Converting an argument gives `Malformed` for an optional at any depth.
            EvalError::TypeMismatch | EvalError::Malformed => {
                ExecutionError::MissingArgumentOrTarget
            }
            EvalError::OutOfRange => ExecutionError::IndexOutOfBounds(cel::Value::Null),
            EvalError::DuplicateKey => ExecutionError::DuplicateKey(cel::Value::Null),
            _ => ExecutionError::function_error("function", "failed"),
        };
        let mut stacked = [const { Value::Null }; 4];
        let mut heaped;
        let given = if args.len() <= stacked.len() {
            &mut stacked[..args.len()]
        } else {
            heaped = vec![Value::Null; args.len()];
            &mut *heaped
        };
        for (value, arg) in given.iter_mut().zip(args) {
            *value = match arg.downcast_ref::<CelString>() {
                Some(text) => Value::Str(text.inner().into()),
                None => fallback::from_cel(cel::Value::try_from(&**arg)?).map_err(failed)?,
            };
        }
        let value = (self.call.0)(given).map_err(|e| match e {
            CallError::Type => failed(EvalError::TypeMismatch),
            CallError::Range => failed(EvalError::OutOfRange),
            CallError::Failed => failed(EvalError::Function),
        })?;
        let value = fallback::to_cel(value).map_err(|_| failed(EvalError::Function))?;
        Ok(CowVal::Owned(value.try_into()?))
    }
}
