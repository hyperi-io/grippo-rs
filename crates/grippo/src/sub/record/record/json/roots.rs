// Project:   grippo
// File:      crates/grippo/src/sub/record/record/json/roots.rs
// Purpose:   A read plan's root keys, and which of them a record spells nowhere
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A root key is ruled out of a record when its quoted spelling `"key"` is
//! nowhere in the record's bytes and the record holds no `\u` escape, which a
//! name may be spelled with. [`Roots::absent`] scans the record for each key.

use std::cell::Cell;
use std::ops::Deref;

use super::{has_unicode_escape, plain, quote, same_bytes};
use crate::sub::core::lease::Lease;

/// A root key's quoted spelling and its finder.
#[derive(Debug)]
pub(super) struct RootKey {
    quoted: memchr::memmem::Finder<'static>,
    /// The key may be ruled out by its spelling: [`plain`].
    pub(super) plain: bool,
}

impl RootKey {
    fn new(key: &str) -> Self {
        Self {
            quoted: memchr::memmem::Finder::new(&quote(key)).into_owned(),
            plain: plain(key.as_bytes()),
        }
    }

    /// Where the key's quoted spelling first sits in `json`. A record that
    /// opens `{"` has its first member's name at 1, so a name there that
    /// matches is the first match, found with no search.
    #[inline]
    pub(super) fn find(&self, json: &[u8]) -> Option<usize> {
        let needle = self.quoted.needle();
        if json.first() == Some(&b'{')
            && json
                .get(1..=needle.len())
                .is_some_and(|head| same_bytes(head, needle))
        {
            return Some(1);
        }
        self.quoted.find(json)
    }
}

/// A plan's root keys.
#[derive(Debug, Default)]
pub(super) struct Roots {
    keys: Box<[RootKey]>,
}

impl Deref for Roots {
    type Target = [RootKey];

    fn deref(&self) -> &[RootKey] {
        &self.keys
    }
}

impl Roots {
    /// The roots named `names`, in order.
    pub(super) fn new(names: &[&str]) -> Self {
        Self {
            keys: names.iter().map(|name| RootKey::new(name)).collect(),
        }
    }

    /// The roots `json` rules out: every plain key whose quoted spelling is
    /// nowhere in it, none where it holds a `\u` escape. The first
    /// [`KEPT_HITS`] keep where their spelling first sits.
    #[inline]
    pub(super) fn absent(&self, json: &[u8]) -> Absent {
        let mut absent = Absent::default();
        let mut escape = None;
        for (r, key) in self.keys.iter().enumerate() {
            if !key.plain {
                continue;
            }
            match key.find(json) {
                Some(at) => absent.keep_hit(r, at),
                None if !has_unicode_escape(json, &mut escape) => absent.rule_out(r),
                None => {}
            }
        }
        absent
    }
}

thread_local! {
    /// The thread's flags of the roots from 128 on, lent to [`Absent`].
    static HIGH: Cell<Vec<bool>> = const { Cell::new(Vec::new()) };
}

/// The roots whose first hit [`Absent`] keeps.
const KEPT_HITS: usize = 4;

/// The root keys ruled out unread, the first 128 as bits of a word and any
/// more as flags in a thread-local buffer, so a set of any size reads as
/// `find` reads it. The first [`KEPT_HITS`] roots keep where their quoted
/// spelling first sits, one more than the offset and 0 for none.
#[derive(Debug, Default)]
pub(super) struct Absent {
    pub(super) low: u128,
    high: Option<Lease<Vec<bool>>>,
    hits: [u32; KEPT_HITS],
}

impl Absent {
    /// Notes that root `r`'s quoted spelling first sits at `at`.
    fn keep_hit(&mut self, r: usize, at: usize) {
        if let Some(slot) = self.hits.get_mut(r) {
            *slot = u32::try_from(at + 1).unwrap_or(0);
        }
    }

    /// Where root `r`'s quoted spelling first sits, if noted.
    pub(super) fn hit(&self, r: usize) -> Option<usize> {
        let kept = *self.hits.get(r)?;
        (kept != 0).then(|| kept as usize - 1)
    }

    /// Notes that root `r` is ruled out.
    fn rule_out(&mut self, r: usize) {
        match r.checked_sub(128) {
            None => self.low |= 1 << r,
            Some(at) => {
                let flags = self.high.get_or_insert_with(|| Lease::take(&HIGH));
                if flags.len() <= at {
                    flags.resize(at + 1, false);
                }
                flags[at] = true;
            }
        }
    }

    /// Whether root `r` is ruled out, `false` for no root.
    pub(super) fn has(&self, r: usize) -> bool {
        r.checked_sub(128).map_or_else(
            || self.low >> r & 1 == 1,
            |at| {
                self.high
                    .as_ref()
                    .and_then(|flags| flags.get(at))
                    .copied()
                    .unwrap_or(false)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::{plain, root_absent};
    use super::Roots;

    /// The keys a record of `json` has anywhere, and keys it lacks or spells
    /// in ways a spelling test mustn't rule out.
    fn names_of(json: &[u8]) -> Vec<String> {
        fn keys(value: &serde_json::Value, out: &mut Vec<String>) {
            match value {
                serde_json::Value::Object(map) => {
                    for (key, below) in map {
                        out.push(key.clone());
                        keys(below, out);
                    }
                }
                serde_json::Value::Array(items) => items.iter().for_each(|v| keys(v, out)),
                _ => {}
            }
        }
        let mut names = vec!["no_such_key".to_owned(), String::new(), "a/b".to_owned()];
        names.extend(["q\"q", "b\\b", "tab\t", "\u{e9}"].map(str::to_owned));
        names.push("L".repeat(130));
        if let Ok(value) = serde_json::from_slice(json) {
            keys(&value, &mut names);
        }
        names.sort();
        names.dedup();
        names
    }

    /// Whether the plan rules each of `names` out as a scan of `json` for the
    /// key alone does, which is how `find` rules a root out.
    fn agrees(json: &[u8], names: &[String]) {
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let absent = Roots::new(&refs).absent(json);
        for (r, name) in names.iter().enumerate() {
            let key = name.as_bytes();
            let want = plain(key)
                && root_absent(json, key, memchr::memmem::find_iter(json, key), &mut None);
            assert_eq!(
                absent.has(r),
                want,
                "{name:?} in {:?}",
                String::from_utf8_lossy(json)
            );
        }
    }

    /// The scan rules out the roots a scan for each key alone does, on
    /// spellings in a value, below the root, behind an escape and in a record
    /// cut short.
    #[test]
    fn a_plan_rules_out_what_a_scan_for_each_key_does() {
        let cases: Vec<Vec<u8>> = [
            r#"{"a":1,"b":2}"#,
            r#"{"x":{"b":1}}"#,
            r#"{"x":"b"}"#,
            r#"{"x":"y"b"z"}"#,
            r#"{"x":"\"b\""}"#,
            r#"{"ab":1}"#,
            r#"{"x":"\\u"}"#,
            r#"\u{"b":1}"#,
            "{\"q\"q\":1,\"tab\t\":2,\"\u{e9}\":3}",
            r#"{"b\b":1,"a/b":2,"":3}"#,
            "{}",
            "",
            "\"",
        ]
        .into_iter()
        .map(|case| case.as_bytes().to_vec())
        .chain([b"{\"\xff\":1,\"b\":2}".to_vec(), b"\xff\"b\"\xfe".to_vec()])
        .collect();
        for case in &cases {
            agrees(case, &names_of(case));
        }
    }

    /// The roots from 128 on rule out as the first 128 do.
    #[test]
    fn a_plan_rules_out_roots_past_128() {
        let mut names: Vec<String> = (0..130).map(|i| format!("a/{i}")).collect();
        names.extend(["x", "y", "z"].map(str::to_owned));
        for json in [
            &br#"{"x":1}"#[..],
            br#"{"y":1,"z":2}"#,
            br#"{"w":1}"#,
            br#"{"a/1":"\u0078"}"#,
            br#"{"x":1,"y":2,"z":3}"#,
            b"",
        ] {
            agrees(json, &names);
        }
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let absent = Roots::new(&refs).absent(br#"{"x":1}"#);
        assert!(!absent.has(130) && absent.has(131) && absent.has(132));
    }

    /// Each key of each corpus record, cut at 16 places, is ruled out as a
    /// scan for it alone rules it out.
    #[test]
    fn a_plan_rules_out_what_a_scan_for_each_key_does_on_the_corpus() {
        grippo_testkit::corpus::for_each_record_of(
            &["json", "ndjson", "json-suite", "naughty"],
            |r| {
                let names = names_of(r.bytes);
                let step = r.bytes.len().div_ceil(16).max(1);
                for cut in (0..=r.bytes.len()).step_by(step) {
                    agrees(&r.bytes[..cut], &names);
                }
            },
        );
    }
}
