// Project:   grippo
// File:      crates/grippo/src/sub/check/function.rs
// Purpose:   Hold a CEL function to its examples, alone and in a filter
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::{mem::discriminant, slice};

use super::{Report, caught};
use crate::sub::core::Value;
use crate::sub::expr::expr::{CallError, Fallback, Options, Program};

/// Checks a CEL function of your own against `examples`, each a list of
/// arguments it takes.
///
/// Each example has to give a value, the same one twice, and the same one in
/// a filter that calls the function. Then each argument becomes one of every
/// type, no text and 8 KB of it among them, one more is added and the last is
/// taken away. None may panic or change its answer, and a call unlike every
/// example, by a type or by how many arguments it has, has to be an error.
/// So give an example of each type the function takes. One whose answer is NaN
/// fails, as a NaN equals nothing in a filter.
///
/// ```
/// use grippo::Value;
/// use grippo::check;
/// use grippo::expr::CallError;
///
/// fn internal(args: &[Value<'_>]) -> Result<Value<'static>, CallError> {
///     match args {
///         [Value::Str(host)] => Ok(Value::Bool(host.ends_with(".corp"))),
///         _ => Err(CallError::Type),
///     }
/// }
/// check::function("internal", internal, &[&[Value::Str("db1.corp".into())]]).require();
/// ```
pub fn function(
    name: &str,
    f: impl Fn(&[Value<'_>]) -> Result<Value<'static>, CallError> + Clone + Send + Sync + 'static,
    examples: &[&[Value<'_>]],
) -> Report {
    let mut report = Report::new(name);
    let mut options = Options::default().with_fallback(Fallback::Cel);
    let put = (options.add_function(name, f.clone()))
        .or_else(|_| options.replace_function(name, f.clone()));
    if let Err(why) = put {
        let why = why.to_string();
        report.broke("CEL can't call it by its name", name, 0, "a name", &why);
    }
    if examples.is_empty() {
        report.broke("you gave no example", name, 0, "a call", "nothing to check");
    }
    let values = [
        Value::Null,
        Value::Bool(true),
        Value::Int(i64::MIN),
        Value::Int(i64::MAX),
        Value::UInt(0),
        Value::UInt(u64::MAX),
        Value::Float(f64::NAN),
        Value::Str("".into()),
        Value::Str("a ".repeat(4096).into()),
        Value::List("[]".into()),
        Value::Map("{}".into()),
    ];
    let made = examples.iter().flat_map(|&example| {
        let swaps = (0..example.len()).flat_map(|at| values.iter().map(move |v| (at, v)));
        let swap = |(at, v)| [&example[..at], slice::from_ref(v), &example[at + 1..]].concat();
        let less = example.split_last().map(|(_, rest)| rest.to_vec());
        let more = [example, &[Value::Null]].concat();
        swaps.map(swap).chain([more]).chain(less)
    });
    let alike = |a: &[_], b: &[_]| a.iter().map(discriminant).eq(b.iter().map(discriminant));
    let calls = examples.iter().map(|e| e.to_vec()).chain(made);
    for (i, args) in calls.enumerate() {
        let call = format!("{name}{args:?}");
        let answers = caught(|| (f(&args), f(&args)));
        // A NaN isn't equal to itself, so answers are compared as they print.
        match answers.map(|(first, again)| (format!("{first:?}"), format!("{again:?}"), first)) {
            Err(why) => report.broke("it panicked", &call, 0, "a value or an error", &why),
            Ok((got, again, _)) if got != again => {
                report.broke("the same call gave two answers", &call, 0, &got, &again);
            }
            Ok((got, _, Ok(_))) if !examples.iter().any(|e| alike(e, &args)) => {
                report.broke("it took a call like no example", &call, 0, "an error", &got);
            }
            Ok((got, _, Err(_))) if i < examples.len() => {
                report.broke("it refused an example", &call, 0, "a value", &got);
            }
            Ok((_, _, Ok(value))) if i < examples.len() => {
                let mut record = Vec::new();
                let args: Vec<String> = (args.iter().enumerate())
                    .map(|(at, arg)| literal(arg, &format!("a{at}"), &mut record))
                    .collect();
                let want = literal(&value, "want", &mut record);
                let text = format!("{name}({}) == {want}", args.join(", "));
                let record = format!("{{{}}}", record.join(","));
                let used = caught(|| {
                    let used = Program::compile_with(&text, &options);
                    let used = used.map(|p| p.eval(record.as_bytes()));
                    used.map_or_else(|why| why.to_string(), |used| format!("{used:?}"))
                });
                let used = used.unwrap_or_else(|why| format!("it panicked: {why}"));
                if used != "True" {
                    let call = format!("{text} on {record}");
                    report.broke("a filter with it disagrees", &call, 0, "True", &used);
                }
            }
            Ok(_) => {}
        }
    }
    report
}

/// `value` as a filter spells it. A list or a map goes into `record` under
/// `field`, so the filter reads it as grippo reads any record.
fn literal(value: &Value<'_>, field: &str, record: &mut Vec<String>) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Int(n) => n.to_string(),
        Value::UInt(n) => format!("{n}u"),
        Value::Float(n) if n.is_nan() => "(0.0 / 0.0)".to_owned(),
        Value::Float(n) if n.is_infinite() => format!("({:?} / 0.0)", n.signum()),
        Value::Float(n) => format!("{n:?}"),
        Value::Str(text) => serde_json::Value::from(&**text).to_string(),
        Value::List(text) | Value::Map(text) => {
            record.push(format!("\"{field}\":{text}"));
            field.to_owned()
        }
    }
}
