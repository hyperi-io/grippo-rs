// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/target.rs
// Purpose:   One pair of entry points over every record a scrubber scrubs whole
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`Scrubber::scrub_in_place_with`] and [`Scrubber::scrub_with`] over any
//! [`Scrub`] record that can't fail: a serde `Value`, parser `Fields`, or raw
//! bytes named by format with [`TextBytes`], `JsonBytes`, `XmlBytes` or
//! `LayeredBytes`. A record of your own that can fail goes through
//! [`Scrubber::try_scrub_in_place_with`] and [`Scrubber::try_scrub_with`].

use std::borrow::Cow;
use std::convert::Infallible;

use super::{Report, ScrubScratch, Scrubber};

/// A record a [`Scrubber`] scrubs whole.
///
/// Each method counts what it finds into `report`, adding to what's there,
/// and may have counted part of a record it returns an error for. Call them
/// through the [`Scrubber`] methods, which count only a record that scrubs.
pub trait Scrub: Clone {
    /// Why the record couldn't be scrubbed. Every record grippo implements
    /// this for has [`Infallible`]: one that doesn't read fails closed,
    /// masked and counted as `malformed`, and goes through
    /// [`Scrubber::scrub_in_place_with`] and [`Scrubber::scrub_with`]. A
    /// record of your own with another error goes through
    /// [`Scrubber::try_scrub_in_place_with`] and [`Scrubber::try_scrub_with`].
    type Error;

    /// Rewrite the record. `true` when anything changed.
    ///
    /// # Errors
    ///
    /// [`Scrub::Error`] when the record doesn't read, or can't be written
    /// back as it reads. A record that errs isn't scrubbed, so mask it
    /// rather than pass it on.
    fn scrub_in_place(
        &mut self,
        scrubber: &Scrubber,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<bool, Self::Error>;

    /// The rewritten record, `None` when nothing changed.
    ///
    /// # Errors
    ///
    /// As [`Scrub::scrub_in_place`].
    fn scrubbed(
        &self,
        scrubber: &Scrubber,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<Option<Self>, Self::Error>;
}

/// Free text, scrubbed as [`Scrubber::scrub_text_with`] scrubs it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextBytes(pub Vec<u8>);

impl Scrub for TextBytes {
    type Error = Infallible;

    fn scrub_in_place(
        &mut self,
        scrubber: &Scrubber,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<bool, Infallible> {
        let Some(out) = scrubber.scrub_text_with(&self.0, scratch, report) else {
            return Ok(false);
        };
        self.0.clear();
        self.0.extend_from_slice(&out);
        Ok(true)
    }

    fn scrubbed(
        &self,
        scrubber: &Scrubber,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<Option<Self>, Infallible> {
        Ok(scrubber.scrub_text_with(&self.0, scratch, report).map(Self))
    }
}

impl Scrubber {
    /// Scrub `target` in place, counting into `report`. `true` when anything
    /// changed.
    ///
    /// A clean record is left as it was: raw bytes aren't copied and their
    /// buffer isn't touched. A changed one is rewritten in its own buffer,
    /// whose allocation is kept where it's big enough. A record that doesn't
    /// read comes back masked and counted as `malformed`, and under
    /// [`Redaction::Observe`](super::Redaction::Observe) it's counted and
    /// left as it was.
    ///
    /// ```
    /// use grippo::scrub::{FIELD_RULE, FindKind, JsonBytes, RuleConfig, Scrubber};
    ///
    /// let scrubber = Scrubber::new(&RuleConfig::default()).unwrap();
    /// let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    /// let mut line = JsonBytes(br#"{"msg":"login","password":"hunter2"}"#.to_vec());
    /// assert!(scrubber.scrub_in_place_with(&mut line, &mut scratch, &mut report));
    /// assert_eq!(line.0, br#"{"msg":"login","password":"[CREDENTIAL_FIELD_REDACTED]"}"#);
    /// assert_eq!(report.count(FIELD_RULE, FindKind::Redacted), 1);
    /// ```
    pub fn scrub_in_place_with<T: Scrub<Error = Infallible>>(
        &self,
        target: &mut T,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> bool {
        let Ok(changed) = self.try_scrub_in_place_with(target, scratch, report);
        changed
    }

    /// Scrub `target`, counting into `report`: [`Cow::Borrowed`] `target`
    /// when nothing changed, else [`Cow::Owned`], a new copy. A record that
    /// doesn't read is as [`Scrubber::scrub_in_place_with`] says.
    pub fn scrub_with<'t, T: Scrub<Error = Infallible>>(
        &self,
        target: &'t T,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Cow<'t, T> {
        let Ok(copy) = self.try_scrub_with(target, scratch, report);
        copy
    }

    /// As [`Scrubber::scrub_in_place_with`], for a record of your own that
    /// can fail.
    ///
    /// # Errors
    ///
    /// [`Scrub::Error`] when `target` doesn't scrub, and then `report`
    /// counts nothing for it. The record isn't scrubbed, so mask it rather
    /// than pass it on.
    pub fn try_scrub_in_place_with<T: Scrub>(
        &self,
        target: &mut T,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<bool, T::Error> {
        self.counted(scratch, report, |s, r| target.scrub_in_place(self, s, r))
    }

    /// As [`Scrubber::scrub_with`], for a record of your own that can fail.
    ///
    /// # Errors
    ///
    /// As [`Scrubber::try_scrub_in_place_with`].
    pub fn try_scrub_with<'t, T: Scrub>(
        &self,
        target: &'t T,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<Cow<'t, T>, T::Error> {
        let copy = self.counted(scratch, report, |s, r| target.scrubbed(self, s, r))?;
        Ok(copy.map_or(Cow::Borrowed(target), Cow::Owned))
    }

    /// Run `scrub` counting into a report of the scratch's, and add those
    /// counts to `report` only when it returns `Ok`.
    pub(super) fn counted<R, E>(
        &self,
        scratch: &mut ScrubScratch,
        report: &mut Report,
        scrub: impl FnOnce(&mut ScrubScratch, &mut Report) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut pending = scratch.pending.pop().unwrap_or_else(|| self.report());
        self.own(&mut pending);
        pending.clear();
        let done = scrub(scratch, &mut pending);
        if done.is_ok() {
            self.own(report);
            report.absorb(&pending);
        }
        scratch.pending.push(pending);
        done
    }
}
