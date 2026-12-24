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
    let mut text = Cow::Borrowed(text.inner());
    if normalize {
        text = Cow::Owned(normalized(&text));
    }
    let version = semver::Version::parse(&text).ok()?;
    let digits = |id: &str| id.bytes().all(|b| b.is_ascii_digit());
    let past = |id: &str| id.len() > 19 && digits(id) && id.parse::<u64>().is_err();
    (!version.pre.split('.').any(past)).then_some(Semver(version))
}

/// `text` as Kubernetes normalises it: no `v` in front, no zeros in front of a
/// number and `.0` for each number left out. A pre-release or build behind
/// fewer than three numbers gets none, so it doesn't read.
fn normalized(text: &str) -> String {
    let text = text.strip_prefix('v').unwrap_or(text);
    let number = |part: &str| {
        let rest = part.trim_start_matches('0');
        let kept = part.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit());
        format!("{}{rest}", if kept { "" } else { "0" })
    };
    let mut parts: Vec<String> = text.splitn(3, '.').map(number).collect();
    if !text.contains(['-', '+']) {
        parts.resize(3, "0".to_owned());
    }
    parts.join(".")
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
