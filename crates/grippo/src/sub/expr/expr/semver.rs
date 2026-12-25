// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/semver.rs
// Purpose:   Kubernetes' CEL functions for semantic versions, on the semver crate
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `semver()`, `isSemver()` and a version's methods, named and answering as
//! [Kubernetes' CEL library](https://pkg.go.dev/k8s.io/apiserver/pkg/cel/library#SemverLib)
//! has them. Two versions that differ only in their build are equal.

#![expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "cel's macros pass an argument by reference"
)]

use std::any::Any;
use std::borrow::Cow;

use cel::common::types::{CelBool, CelInt, CelString, Type};
use cel::common::value::{StaticVal, Val};
use cel::{DeclarationError, Env, ExecutionError, Value, add_member_overload, add_overload};

static SEMVER_TYPE: Type = Type::new_unspecified_type("kubernetes.Semver");

#[derive(Debug, Clone)]
struct Semver(semver::Version);

impl Val for Semver {
    fn get_type(&self) -> &Type {
        &SEMVER_TYPE
    }

    fn cel_type() -> &'static Type {
        &SEMVER_TYPE
    }

    fn equals(&self, other: &dyn Val) -> bool {
        other
            .downcast_ref::<Self>()
            .is_some_and(|o| self.0.cmp_precedence(&o.0).is_eq())
    }

    fn clone_as_boxed<'v>(&self) -> Box<dyn Val + 'v> {
        Box::new(self.clone())
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

impl StaticVal for Semver {}

/// Declares the type and its functions on `env`.
///
/// # Errors
///
/// A [`DeclarationError`] when `env` already declares one of them.
pub(super) fn register(env: &mut Env) -> Result<(), DeclarationError> {
    env.add_type(SEMVER_TYPE.to_owned())?;
    add_overload!(env, fn semver: (CelString) -> Result<Semver>)?;
    add_overload!(env, fn semver_of: (CelString, CelBool) -> Result<Semver>, name = "semver")?;
    add_overload!(env, fn is_semver: (CelString) -> CelBool)?;
    add_overload!(env, fn is_semver_of: (CelString, CelBool) -> CelBool, name = "isSemver")?;
    add_member_overload!(env, fn compare_to: (Semver, Semver) -> CelInt)?;
    add_member_overload!(env, fn is_less_than: (Semver, Semver) -> CelBool)?;
    add_member_overload!(env, fn is_greater_than: (Semver, Semver) -> CelBool)?;
    add_member_overload!(env, fn major: (Semver) -> Result<CelInt>)?;
    add_member_overload!(env, fn minor: (Semver) -> Result<CelInt>)?;
    add_member_overload!(env, fn patch: (Semver) -> Result<CelInt>)
}

/// The version, `None` too where a number of the pre-release is past `u64`,
/// which the crate reads and Kubernetes rejects.
fn read(text: &CelString<'_>, normalize: bool) -> Option<Semver> {
    let text = if normalize {
        normalized(text.inner())
    } else {
        Cow::Borrowed(text.inner())
    };
    let version = semver::Version::parse(&text).ok()?;
    let digits = |id: &str| id.bytes().all(|b| b.is_ascii_digit());
    let past = |id: &str| id.len() > 19 && digits(id) && id.parse::<u64>().is_err();
    (!version.pre.split('.').any(past)).then_some(Semver(version))
}

/// `text` as Kubernetes normalises it: no `v` in front, no zeros in front of a
/// number and `.0` for each number left out. A pre-release or build behind
/// fewer than three numbers gets none, so it doesn't read.
fn normalized(text: &str) -> Cow<'_, str> {
    let text = text.strip_prefix('v').unwrap_or(text);
    let short = !text.contains(['-', '+']);
    let normal = |part: &str| match part.as_bytes() {
        [] | [b'1'..=b'9', ..] => true,
        [b'0', rest @ ..] => !rest.first().is_some_and(u8::is_ascii_digit),
        _ => false,
    };
    let count = text.splitn(3, '.').count();
    if (count == 3 || !short) && text.splitn(3, '.').all(normal) {
        return Cow::Borrowed(text);
    }
    // At most a `0` in front of each number, or two `.0` behind one.
    let mut out = String::with_capacity(text.len() + 5);
    for (i, part) in text.splitn(3, '.').enumerate() {
        if i > 0 {
            out.push('.');
        }
        let rest = part.trim_start_matches('0');
        if !part.is_empty() && !rest.starts_with(|c: char| c.is_ascii_digit()) {
            out.push('0');
        }
        out.push_str(rest);
    }
    if short {
        (count..3).for_each(|_| out.push_str(".0"));
    }
    Cow::Owned(out)
}

fn semver(text: &CelString<'_>) -> Result<Semver, ExecutionError> {
    semver_of(text, &CelBool::from(false))
}

fn semver_of(text: &CelString<'_>, normalize: &CelBool) -> Result<Semver, ExecutionError> {
    read(text, *normalize.inner())
        .ok_or_else(|| ExecutionError::function_error("semver", "not a semantic version"))
}

fn is_semver(text: &CelString<'_>) -> CelBool {
    is_semver_of(text, &CelBool::from(false))
}

fn is_semver_of(text: &CelString<'_>, normalize: &CelBool) -> CelBool {
    CelBool::from(read(text, *normalize.inner()).is_some())
}

fn compare_to(this: &Semver, other: &Semver) -> CelInt {
    CelInt::from(this.0.cmp_precedence(&other.0) as i64)
}

fn is_less_than(this: &Semver, other: &Semver) -> CelBool {
    CelBool::from(this.0.cmp_precedence(&other.0).is_lt())
}

fn is_greater_than(this: &Semver, other: &Semver) -> CelBool {
    CelBool::from(this.0.cmp_precedence(&other.0).is_gt())
}

fn major(this: &Semver) -> Result<CelInt, ExecutionError> {
    int(this.0.major)
}

fn minor(this: &Semver) -> Result<CelInt, ExecutionError> {
    int(this.0.minor)
}

fn patch(this: &Semver) -> Result<CelInt, ExecutionError> {
    int(this.0.patch)
}

fn int(number: u64) -> Result<CelInt, ExecutionError> {
    let past = |_| ExecutionError::Overflow("int", Value::Null, Value::Null);
    i64::try_from(number).map(CelInt::from).map_err(past)
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::normalized;

    #[test]
    fn a_version_is_written_in_normal_form_and_borrowed_where_it_is() {
        for (text, want, borrowed) in [
            ("1.2.3", "1.2.3", true),
            ("v1.2.3", "1.2.3", true),
            ("0.0.0", "0.0.0", true),
            ("1.2.3-rc.1", "1.2.3-rc.1", true),
            ("1-rc", "1-rc", true),
            ("01.002.3", "1.2.3", false),
            ("00.1.0", "0.1.0", false),
            ("1", "1.0.0", false),
            ("1.2", "1.2.0", false),
            ("1.x", "1.0x.0", false),
        ] {
            let got = normalized(text);
            assert_eq!(got, want, "{text}");
            assert_eq!(matches!(got, Cow::Borrowed(_)), borrowed, "{text}");
        }
    }
}
