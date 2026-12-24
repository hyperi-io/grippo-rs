// Project:   grippo
// File:      crates/grippo/examples/extend.rs
// Purpose:   Add a field, replace one of grippo's and add a CEL function
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A parser that reads an asset number, and takes an address only when it is
//! on the office network, then a filter that checks the check digit no regex
//! can.
//!
//! ```sh
//! cargo run --example extend --features grok,expr-cel
//! ```

use std::error::Error;

use grippo::Value;
use grippo::expr::{CallError, Fallback, Options, Program};
use grippo::field::{Field, Scan, field};
use grippo::grok::{Grok, Library};
use grippo::parse::{Fields, Parsed, Parser};

static ASSET: Field = Field::new("ASSET", "[A-Z]{2}[0-9]{4}", asset);

fn asset(line: &[u8], at: usize) -> Scan {
    let Some((letters, digits)) = line.get(at..at + 6).map(|text| text.split_at(2)) else {
        return Scan::NoMatch;
    };
    if letters.iter().all(u8::is_ascii_uppercase) && digits.iter().all(u8::is_ascii_digit) {
        Scan::Match(at + 6)
    } else {
        Scan::NoMatch
    }
}

/// grippo's `IPV4`, kept to the office network, 10.0.0.0/8.
static OFFICE: Field = Field::new(
    "IPV4",
    r"(?<![0-9])10(?:\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]{1,2})){3}(?![0-9])",
    office,
);

fn office(line: &[u8], at: usize) -> Scan {
    let starts = line.get(at..).is_some_and(|rest| rest.starts_with(b"10."));
    match field("IPV4") {
        Some(stock) if starts => (stock.scan)(line, at),
        _ => Scan::NoMatch,
    }
}

/// Whether an order is `SO` and seven digits, the last the sum of the others
/// modulo ten.
fn valid_order(args: &[Value<'_>]) -> Result<Value<'static>, CallError> {
    let [Value::Str(order)] = args else {
        return Err(CallError::Type);
    };
    let digits: Option<Vec<u32>> = order
        .strip_prefix("SO")
        .and_then(|n| n.chars().map(|c| c.to_digit(10)).collect());
    let valid = match digits.as_deref() {
        Some([sum @ .., check]) if sum.len() == 6 => sum.iter().sum::<u32>() % 10 == *check,
        _ => false,
    };
    Ok(Value::Bool(valid))
}

/// The lines the parser and the filter keep, as `order from address on asset`.
///
/// # Errors
///
/// A name that is taken or missing, or a pattern or filter that doesn't build.
#[allow(
    clippy::literal_string_with_formatting_args,
    reason = "a grok reference, not a format string"
)]
pub fn office_orders(lines: &[&str]) -> Result<Vec<String>, Box<dyn Error>> {
    let mut library = Library::default();
    library.add_field(&ASSET)?;
    library.replace_field(&OFFICE)?;
    let grok = Grok::builder("grok:orders")
        .library(library)
        .pattern("%{NOTSPACE:order} from %{IPV4:client} asset %{ASSET:asset}$")
        .build()?;

    let mut options = Options::default().with_fallback(Fallback::Cel);
    options.add_function("valid_order", valid_order)?;
    let valid = Program::compile_with("valid_order(order)", &options)?;
    for part in grok.custom_parts().iter().chain(valid.custom_parts()) {
        println!("{part:?}");
    }

    let mut kept = Vec::new();
    let mut fields = Fields::new();
    for line in lines {
        fields.clear();
        if grok.parse(line.as_bytes(), &mut fields)? == Parsed::NoMatch {
            continue;
        }
        let text = |name| {
            let value = fields.get(name).map(|f| f.bytes.into_owned());
            String::from_utf8_lossy(&value.unwrap_or_default()).into_owned()
        };
        let order = text("order");
        if valid.matches(format!(r#"{{"order":"{order}"}}"#).as_bytes()) {
            kept.push(format!(
                "{order} from {} on {}",
                text("client"),
                text("asset")
            ));
        }
    }
    Ok(kept)
}

fn main() -> Result<(), Box<dyn Error>> {
    let kept = office_orders(&[
        "SO1234561 from 10.1.2.3 asset AB1234",
        "SO1234562 from 10.1.2.3 asset AB1234",
        "SO1234561 from 8.8.8.8 asset AB1234",
    ])?;
    println!("{kept:?}");
    Ok(())
}
