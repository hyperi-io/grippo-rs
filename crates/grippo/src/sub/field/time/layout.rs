// Project:   grippo
// File:      crates/grippo/src/sub/field/time/layout.rs
// Purpose:   Strptime and strftime formats, built once from their text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fmt;

use super::kernel::Kernel;
use crate::sub::field::steps::{self, Step};

/// A strptime format in jiff's dialect, from [`TimeFormat::strptime`], which
/// checks each directive once. It holds the text it reads by.
///
/// It is built only through [`TimeFormat::strptime`], so a format that can't
/// read fails at load:
///
/// ```compile_fail
/// use grippo::time::TimeFormat;
///
/// let unchecked = TimeFormat::Strptime("%Y %?".into());
/// ```
///
/// [`TimeFormat::strptime`]: super::TimeFormat::strptime
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StrptimeFormat {
    text: Box<str>,
    kernel: Option<Kernel>,
    /// The text compiled to steps, or none where jiff writes a directive and can't read it.
    steps: Option<Box<[Step]>>,
}

/// A strftime format in jiff's dialect, from [`RenderFormat::strftime`],
/// which writes one instant with it first. It holds the text it writes by.
///
/// [`RenderFormat::strftime`]: super::RenderFormat::strftime
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StrftimeFormat {
    text: Box<str>,
}

impl StrptimeFormat {
    pub(super) fn new(text: String) -> Self {
        Self {
            kernel: Kernel::for_strptime(&text),
            steps: steps::compile(&text),
            text: text.into_boxed_str(),
        }
    }

    /// The steps the format compiled to.
    pub(super) fn steps(&self) -> Option<&[Step]> {
        self.steps.as_deref()
    }

    /// The fixed layout the format reads as, where it is one.
    pub(super) const fn kernel(&self) -> Option<Kernel> {
        self.kernel
    }

    /// The format in jiff's dialect, after any translation from another.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl StrftimeFormat {
    pub(super) fn new(text: String) -> Self {
        Self {
            text: text.into_boxed_str(),
        }
    }

    /// The format in jiff's dialect, after any translation from another.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for StrptimeFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl fmt::Display for StrftimeFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}
