// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/field/mod.rs
// Purpose:   Decide which field names hold credentials and mask them in text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Credential-name matching and text masking.
//!
//! A field name holds a credential when its last words spell a term,
//! case-insensitively, with separators and case changes splitting the words. So
//! `db_password`, `x-api-key`, `secretAccessKey` and `AWS_SECRET_ACCESS_KEY`
//! match, and `TokenElevationType`, `tokens_used` and `mapping` don't. A term of
//! six letters or more also ends a last word part-way, as in `PGPASSWORD`.
//! `password`, `passwd`, `passphrase`, `pw`, `authorization` and
//! `authorisation` count as any whole word of a name, as in
//! `password_confirmation`, unless a word after it says the name is about the
//! credential, as in `PasswordLastSet`.
//! Letters and digits are those of any script, in a structured field's name
//! and in a key in free text alike.
//!
//! [`mask_text`] applies that rule to free text: every URL password, every
//! signed URL query parameter such as `&sig=`, every header value an error
//! quotes as refused, such as `Illegal header value`, every bearer token, and the value
//! after every `key: value`, `key=value` or `--key value` whose key names a
//! credential. A key is read as the field path reads a name: `user[password]`
//! and its `%5B`-encoded form compare `password`, `\"password\"` inside a JSON
//! string compares `password`, and `API Key:` compares `api_key`. A `key:`
//! that is an everyday English word, `pass`, `auth`, `token`, `email` or
//! `phone`, is prose after an ordinary word, so `Did not pass:
//! quality` keeps its value. After a key
//! naming an authorization header, an unquoted value is the scheme and the
//! credentials after it, so `Authorization: Basic ...` masks whole, and after
//! any other credential key so is one opening with an authentication scheme,
//! as in `x-api-key: Token ...`. After `Cookie:` or `Set-Cookie:` the value
//! runs to the end of its line. Any other value ends where its pair does, so
//! `Server=db;Password=x;Database=app` keeps `;Database=app`, and a closed
//! quote stays around its mask, so `password="x"` becomes `password="[MASK]"`
//! and a JSON or key-value line still parses.

#![allow(
    clippy::option_if_let_else,
    reason = "a match over multi-field struct literals reads clearer than map_or_else"
)]

use std::borrow::Cow;
use std::ops::Range;
use std::sync::LazyLock;

use super::redact::untokened;
use super::written::Written;
use super::{Role, ScrubError};
use crate::sub::core::escape::backslash_run;
use crate::sub::core::fold::ends_with_fold;
use crate::sub::core::hex::pair;
use crate::sub::core::space::{json_space, skip_space};
use crate::sub::core::terminal::stripped;
use crate::sub::kernel::kernel::ByteClass;
use crate::sub::kernel::kernel::word::{TOPS, equal};
use crate::sub::strmatch::strmatch::scan::Walker;
use crate::sub::text::names::{Digits, next_word};
pub(super) use shadow::{before_quote, blanked, code_len, is_mark, may_shadow, restore};

mod shadow;

/// Terms that make a field name a credential when its last words spell one.
pub const SENSITIVE_FIELDS: &[&str] = &[
    // Passwords
    "password",
    "passwd",
    "pwd",
    "pw",
    "pass",
    "passphrase",
    "passcode",
    "pgpass",
    // Tokens
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "session_token",
    "api_token",
    "bearer",
    "bearer_token",
    // API keys
    "api_key",
    "apikey",
    "api-key",
    "api_secret",
    // Secrets
    "secret",
    "client_secret",
    "secret_key",
    "private_key",
    "privatekey",
    "secret_access_key",
    "aws_secret_access_key",
    "aws_secret",
    "access_key",
    "access_key_id",
    // Keys a qualifying word makes a credential, where `routing_key` is not one
    "account_key",
    "azure_key",
    "client_key",
    "encryption_key",
    "gcp_key",
    "hmac_key",
    "integration_key",
    "jwt_key",
    "licence_key",
    "license_key",
    "master_key",
    "sasl_key",
    "shared_key",
    "signing_key",
    "ssh_key",
    "ssl_key",
    "tls_key",
    // Auth
    "authorization",
    "authorisation",
    "authentication",
    "auth",
    "jaas_config",
    "header_value",
    "headers_value",
    // Session
    "session_id",
    "session_key",
    "sessionid",
    "cookie",
    "csrf",
    // Certificates
    "certificate",
    "cert",
    "ssl_cert",
    // Credentials
    "credential",
    "credentials",
    "creds",
    // Database
    "db_password",
    "database_password",
    "connection_string",
    // Names products give credentials whole, with no credential term at their end
    "SecretString",
    "dbpass",
    "rootpass",
    "adminpwd",
    "userpw",
    "authtoken",
    "x-csrftoken",
    "PHPSESSID",
    "laravel_session",
    "SECRET_KEY_BASE",
    "x-functions-key",
    "otp",
    "recovery_code",
    // Personal data
    "ssn",
    "credit_card",
    "creditcard",
    "card_number",
    "cvv",
    "cvv2",
    "cvc",
    "cvc2",
    "csc",
    "security_code",
    "card_code",
    "pin",
    "email",
    "phone",
];

/// Names that say nothing until their parent qualifies them, as `tls` does `key`.
const BARE_NAMES: [&str; 4] = ["key", "keys", "value", "values"];

/// Whether a plain `name` can spell one of [`BARE_NAMES`]: its letters and
/// digits, lower-cased, are one of them.
fn may_be_bare(name: &str) -> bool {
    let mut letters = name
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|b| b.to_ascii_lowercase());
    let first = letters.next();
    BARE_NAMES
        .iter()
        .any(|bare| first == bare.bytes().next() && letters.clone().eq(bare.bytes().skip(1)))
}

/// The longest `Name(...)` value read as one value, in bytes. One that does not close within it is masked to the end of the text, and the bound keeps a line of unclosed parentheses linear.
const MAX_WRAPPER_LEN: usize = 4096;

/// HTTP authentication schemes: the IANA registry, then unregistered ones
/// products use.
const AUTH_SCHEMES: [&str; 23] = [
    "basic",
    "bearer",
    "concealed",
    "digest",
    "dpop",
    "gnap",
    "hoba",
    "mutual",
    "negotiate",
    "oauth",
    "privatetoken",
    "scram-sha-1",
    "scram-sha-256",
    "vapid",
    "apikey",
    "aws4-hmac-sha256",
    "ntlm",
    "sharedaccesssignature",
    "sharedkey",
    "sharedkeylite",
    "splunk",
    "ssws",
    "token",
];

/// The matcher over [`SENSITIVE_FIELDS`].
static DEFAULT_MATCHER: LazyLock<CredentialMatcher> = LazyLock::new(|| {
    let mut buf = String::new();
    CredentialMatcher::from_spelled(SENSITIVE_FIELDS.iter().map(|term| spelled(term, &mut buf)))
});

/// Last words that say how a credential is held, not what it is, so
/// `api_token_value`, `password_hash`, `ssl.key.pem` and `auth.header` read
/// without them.
const QUALIFIERS: [&str; 14] = [
    "value",
    "values",
    "header",
    "headers",
    "pem",
    "hash",
    "b64",
    "base64",
    "enc",
    "encrypted",
    "raw",
    "data",
    "primary",
    "secondary",
];

/// Terms that make a name a credential wherever they stand in it as a whole
/// word, as in `password_confirmation`, `passwordConfirm`, `user_pw_new` and
/// `AuthorizationHeader`.
const ANYWHERE: [&str; 6] = [
    "password",
    "passwd",
    "passphrase",
    "pw",
    "authorization",
    "authorisation",
];

/// Names in [`SENSITIVE_FIELDS`] a product gives a credential whole, which a
/// shorter name never abbreviates, so `user` isn't read as `userpw`.
const WHOLE: [&str; 13] = [
    "SecretString",
    "dbpass",
    "rootpass",
    "adminpwd",
    "userpw",
    "authtoken",
    "x-csrftoken",
    "PHPSESSID",
    "laravel_session",
    "SECRET_KEY_BASE",
    "x-functions-key",
    "otp",
    "recovery_code",
];

/// Words that, after one of [`ANYWHERE`], say a name is about the credential
/// rather than the credential itself, as in `PasswordLastSet`,
/// `password_min_length` and `authorization_endpoint`.
const ABOUT_TERM: [&str; 59] = [
    // What a masked secret said is not known, so it may have been about it.
    "\u{a78f}",
    "age",
    "algorithm",
    "attempt",
    "attempts",
    "change",
    "changed",
    "changes",
    "command",
    "complexity",
    "count",
    "created",
    "date",
    "decision",
    "disabled",
    "enabled",
    "endpoint",
    "env",
    "expiration",
    "expire",
    "expired",
    "expires",
    "expiry",
    "failed",
    "failure",
    "failures",
    "field",
    "file",
    "format",
    "history",
    "id",
    "info",
    "label",
    "last",
    "len",
    "length",
    "max",
    "method",
    "min",
    "mode",
    "path",
    "policy",
    "prompt",
    "protected",
    "reason",
    "required",
    "result",
    "rule",
    "rules",
    "scope",
    "scopes",
    "set",
    "source",
    "sources",
    "status",
    "strength",
    "type",
    "uri",
    "url",
];

/// Names that end in a term and hold no credential: the number of a Windows
/// desktop session, and whether AWS wants a token of its metadata service.
const KEPT: [&str; 2] = ["terminal_session_id", "metadata_http_tokens"];

/// A term this long also counts at the end of a name's last word, as
/// `password` does in `PGPASSWORD`, and with a plural `s`, as in `passwords`.
/// Shorter ones, such as `pass` in `bypass` and `token` in `tokens`, don't.
const SUFFIX_MIN: usize = 6;

/// Decides whether a field name holds a credential.
#[derive(Debug, Clone)]
pub struct CredentialMatcher {
    /// Each term's words, lower-cased and joined with nothing between them.
    terms: Vec<String>,
    /// The terms that end in each byte, so a name is compared only with the
    /// terms it could end in.
    by_last: Vec<Vec<usize>>,
    /// The terms, to rule a name out before it's spelled. `None` when the
    /// DFA refuses them.
    any_term: Option<Walker>,
    /// The terms among [`ANYWHERE`], which count as any whole word of a name.
    anywhere: Vec<String>,
    /// The terms among [`WHOLE`], which no shorter name abbreviates.
    whole: Vec<String>,
}

impl CredentialMatcher {
    /// Build a matcher over `terms`, each read word by word, so `api_key`,
    /// `apikey` and `api-key` are one term.
    ///
    /// # Errors
    ///
    /// [`ScrubError::CredentialTerm`] for a term with no letter or digit in
    /// it, which no name could spell.
    pub fn new<I, S>(terms: I) -> Result<Self, ScrubError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut buf = String::new();
        let mut spelt = Vec::new();
        for term in terms {
            let words = spelled(term.as_ref(), &mut buf);
            if words.is_empty() {
                return Err(ScrubError::CredentialTerm {
                    term: term.as_ref().to_owned(),
                });
            }
            spelt.push(words);
        }
        Ok(Self::from_spelled(spelt))
    }

    /// A matcher over terms already spelled by [`spelled`], none empty.
    fn from_spelled(terms: impl IntoIterator<Item = String>) -> Self {
        let mut terms: Vec<String> = terms.into_iter().collect();
        terms.sort_unstable();
        terms.dedup();
        let mut by_last = vec![Vec::new(); 256];
        for (i, term) in terms.iter().enumerate() {
            if let Some(&last) = term.as_bytes().last() {
                by_last[usize::from(last)].push(i);
            }
        }
        let any_term = Walker::words(&terms);
        let anywhere = terms
            .iter()
            .filter(|term| ANYWHERE.contains(&term.as_str()))
            .cloned()
            .collect();
        let mut buf = String::new();
        let whole: Vec<String> = WHOLE
            .iter()
            .map(|name| spelled(name, &mut buf))
            .filter(|name| terms.contains(name))
            .collect();
        Self {
            terms,
            by_last,
            any_term,
            anywhere,
            whole,
        }
    }

    /// Whether a name spelled `spelled` ends in one of [`KEPT`] that is no
    /// term of the caller's.
    fn keeps(&self, spelled: &str) -> bool {
        let kept = KEPT.iter().find(|name| spelled.ends_with(*name));
        kept.is_some_and(|name| !self.terms.contains(&name.replace('_', "")))
    }

    /// Whether a name spelled `spelled` holds one of [`ANYWHERE`] as a whole
    /// word with no word of [`ABOUT_TERM`] after it.
    fn holds_anywhere(&self, spelled: &str) -> bool {
        if !self
            .anywhere
            .iter()
            .any(|term| spelled.contains(term.as_str()))
        {
            return false;
        }
        let mut about = false;
        for word in spelled.rsplit('_') {
            if ABOUT_TERM.contains(&word) {
                about = true;
            } else if !about && self.anywhere.iter().any(|term| term == word) {
                return true;
            }
        }
        false
    }

    /// `false` only when no name in `text` can spell a term.
    ///
    /// `plain` says the caller knows `text` is [`is_plain`]. A name is ruled out
    /// unless the letters and digits of `text` hold a whole term, lower-cased.
    fn may_name_in(&self, text: &str, plain: bool) -> bool {
        let any_term = self.any_term.as_ref();
        any_term.is_none_or(|terms| terms.any_in(text, plain || text.is_ascii()))
    }

    /// [`CredentialMatcher::may_name_in`] for the text layer, which reads a
    /// key's `%5B` and `%5D` as brackets, so text with one is always read.
    fn may_name_in_text(&self, text: &str, plain: bool) -> bool {
        self.may_name_in(text, plain) || has_encoded_bracket(text.as_bytes())
    }

    /// The terms that end in the last letter or digit of `name`.
    fn ending_like(&self, name: &[u8]) -> impl Iterator<Item = &[u8]> {
        let last = name.iter().rev().find(|&&b| b != b'_');
        last.map_or(&[][..], |&b| &self.by_last[usize::from(b)])
            .iter()
            .map(|&i| self.terms[i].as_bytes())
    }

    /// The matcher over the default terms.
    pub fn default_terms() -> &'static Self {
        &DEFAULT_MATCHER
    }

    /// `true` when the matcher has no terms, so nothing is a credential.
    pub const fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    /// Whether `name`, held under `parent`, carries a term.
    ///
    /// `parent` counts only for a bare `key`, `keys`, `value` or `values`.
    pub fn matches(&self, name: &str, parent: &str) -> bool {
        self.matches_with(name, parent, &mut Spellings::default())
    }

    /// As [`CredentialMatcher::matches`], spelling the name into `buf`, so a
    /// caller that keeps one allocates nothing once it has grown.
    pub fn matches_with(&self, name: &str, parent: &str, buf: &mut Spellings) -> bool {
        self.field_name_match(name, parent, buf) != NameMatch::None
    }

    /// [`CredentialMatcher::name_match`] for a name that may be form-encoded,
    /// so `user%5Bpassword%5D` reads as `user[password]`.
    fn field_name_match(&self, name: &str, parent: &str, buf: &mut Spellings) -> NameMatch {
        let found = self.name_match(name, parent, buf);
        if found == NameMatch::None && has_encoded_bracket(name.as_bytes()) {
            return self.name_match(&with_brackets(name), parent, buf);
        }
        found
    }

    /// As [`CredentialMatcher::matches_with`], given the value too: a name that
    /// is only a short term's plural, such as `max_tokens`, can be a count, so
    /// it doesn't match a value that is a number.
    pub fn matches_value(
        &self,
        name: &str,
        parent: &str,
        value: &[u8],
        buf: &mut Spellings,
    ) -> bool {
        match self.field_name_match(name, parent, buf) {
            NameMatch::None => false,
            NameMatch::Term => true,
            NameMatch::Plural => !is_number(value),
        }
    }

    /// The term `name`, a command's parameter less its dashes, starts when it
    /// isn't one itself: its first 4 letters or more of a term of 6 or more,
    /// as PowerShell takes a parameter's unique prefix for it, so `Passw` is
    /// `password`.
    pub fn parameter_term(&self, name: &str) -> Option<&str> {
        if self.matches(name, "") {
            return None;
        }
        self.prefix_term(name)
    }

    /// [`Self::parameter_term`] for a `name` already known to match no term.
    pub(super) fn prefix_term(&self, name: &str) -> Option<&str> {
        let spelled;
        // ASCII letters alone spell their own lower case, so they need no reading.
        let prefix = if name.bytes().all(|b| b.is_ascii_alphabetic()) {
            name.as_bytes()
        } else {
            spelled = joined_words(name).replace('_', "");
            spelled.as_bytes()
        };
        (prefix.len() >= 4)
            .then(|| {
                self.terms.iter().find(|t| {
                    t.len() >= SUFFIX_MIN
                        && t.len() > prefix.len()
                        && t.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix)
                        && !self.whole.contains(t)
                })
            })
            .flatten()
            .map(String::as_str)
    }

    pub(crate) fn name_match(&self, name: &str, parent: &str, buf: &mut Spellings) -> NameMatch {
        let found = self.term_match(name, parent, buf);
        if found != NameMatch::None && self.keeps(&buf.joined) {
            return NameMatch::None;
        }
        found
    }

    /// [`CredentialMatcher::name_match`], a name of [`KEPT`] included.
    fn term_match(&self, name: &str, parent: &str, buf: &mut Spellings) -> NameMatch {
        // A name spells a term from its own letters alone, and a parent counts
        // only under a bare name, which a plain name can rule out by its letters.
        let plain = buf.plain() || is_plain(name.as_bytes());
        let read = (!plain).then(|| uncoded(name));
        if !self.may_name_in(read.as_deref().unwrap_or(name), plain)
            && (parent.is_empty() || plain && !may_be_bare(name))
        {
            return NameMatch::None;
        }
        buf.spell(name);
        if !parent.is_empty() && BARE_NAMES.contains(&buf.joined.as_str()) {
            // A bare name under a credential, as `key` under `client_auth`.
            if self.field_name_match(parent, "", buf) == NameMatch::Term {
                return NameMatch::Term;
            }
            let mut qualified = std::mem::take(&mut buf.qualified);
            qualified.clear();
            qualified.push_str(&with_brackets(parent));
            qualified.push('_');
            qualified.push_str(name);
            buf.spell(&qualified);
            buf.qualified = qualified;
        }
        let mut found = NameMatch::None;
        let mut stem = buf.joined.as_str();
        for _ in 0..MAX_STRIPPED {
            let bytes = stem.as_bytes();
            if self
                .ending_like(bytes)
                .any(|term| ends_with_term(bytes, term, term.len() >= SUFFIX_MIN))
            {
                return NameMatch::Term;
            }
            if let Some(singular) = bytes.strip_suffix(b"s") {
                for term in self.ending_like(singular) {
                    let long = term.len() >= SUFFIX_MIN;
                    if ends_with_term(singular, term, long) {
                        if long {
                            return NameMatch::Term;
                        }
                        found = NameMatch::Plural;
                    }
                }
            }
            match strip_last_word(stem) {
                Some(shorter) => stem = shorter,
                None => break,
            }
        }
        if found == NameMatch::None && self.holds_anywhere(&buf.joined) {
            return NameMatch::Term;
        }
        found
    }
}

/// How many trailing qualifier and version words a name may shed.
const MAX_STRIPPED: usize = 4;

/// How a name matched a term.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameMatch {
    /// It doesn't.
    None,
    /// It ends in a term.
    Term,
    /// It ends only in a short term's plural, as `tokens` or `max_tokens` do.
    Plural,
}

/// `name` without its last word when that word is a qualifier, or a version
/// or number such as `v2`, `2` or `01`.
fn strip_last_word(name: &str) -> Option<&str> {
    let (rest, last) = name.rsplit_once('_')?;
    // A certificate's hash is its public thumbprint, never the certificate.
    if last == "hash" && (rest.ends_with("certificate") || rest.ends_with("cert")) {
        return None;
    }
    if QUALIFIERS.contains(&last) {
        return Some(rest);
    }
    if !last.chars().all(char::is_numeric) {
        return None;
    }
    // `v2` splits into `v` and `2`: both go.
    Some(rest.strip_suffix("_v").unwrap_or(rest)).filter(|s| *s != "v")
}

/// `true` when `value`, less spaces and quotes, is a decimal number, its
/// digits from any script.
fn is_number(value: &[u8]) -> bool {
    let v = value.trim_ascii();
    let v = v
        .strip_prefix(b"\"")
        .and_then(|v| v.strip_suffix(b"\""))
        .unwrap_or(v);
    let v = v.strip_prefix(b"-").unwrap_or(v);
    let (whole, fraction) = v.split_at(v.iter().position(|&b| b == b'.').unwrap_or(v.len()));
    let digits = |d: &[u8]| {
        !d.is_empty()
            && (d.iter().all(u8::is_ascii_digit)
                || std::str::from_utf8(d)
                    .is_ok_and(|s| s.chars().all(|c| super::pii::decimal(c).is_some())))
    };
    digits(whole) && (fraction.is_empty() || (fraction.len() > 1 && digits(&fraction[1..])))
}

/// `true` when the words at the end of `name`, joined by `_`, spell `term`
/// with the `_` left out. With `in_last_word`, `term` may also end the last
/// word part-way through it.
const fn ends_with_term(name: &[u8], term: &[u8], in_last_word: bool) -> bool {
    let mut i = name.len();
    let mut j = term.len();
    let mut crossed = false;
    while j > 0 {
        let Some(at) = i.checked_sub(1) else {
            return false;
        };
        i = at;
        if name[i] == b'_' {
            crossed = true;
            continue;
        }
        j -= 1;
        if name[i] != term[j] {
            return false;
        }
    }
    i == 0 || name[i - 1] == b'_' || (in_last_word && !crossed)
}

/// Buffers for [`CredentialMatcher::matches_with`].
#[derive(Debug, Default, Clone)]
pub struct Spellings {
    joined: String,
    qualified: String,
    /// Every text the scrub in progress reads is plain: see [`is_plain`].
    plain: bool,
    /// What is open in the text being read.
    pub(super) open: Open,
}

impl Spellings {
    /// Whether every text the scrub in progress reads is [`is_plain`].
    pub(crate) const fn plain(&self) -> bool {
        self.plain
    }

    /// Say whether every text the scrub in progress reads is [`is_plain`].
    pub(crate) const fn set_plain(&mut self, plain: bool) {
        self.plain = plain;
    }

    /// Drops each buffer's room past [`crate::sub::core::lease::KEEP_BYTES`].
    pub(crate) fn trim(&mut self) {
        crate::sub::core::lease::trim(&mut self.joined);
        crate::sub::core::lease::trim(&mut self.qualified);
        crate::sub::core::lease::trim(&mut self.open.changes);
    }

    #[cfg(test)]
    pub(crate) fn reserve(&mut self, bytes: usize) {
        self.joined.reserve(bytes);
        self.qualified.reserve(bytes);
    }

    /// `name` as its words joined by `_`: `secretAccessKey`, `x-api-key` and
    /// `ssl.key.pem` read as `secret_access_key`, `x_api_key` and `ssl_key_pem`.
    fn spell(&mut self, name: &str) {
        joined_words_into(name, &mut self.joined);
    }

    /// The words of the name a match last found a term in, joined by `_`.
    fn spelled(&self) -> &str {
        &self.joined
    }
}

impl crate::sub::core::lease::Scratch for Spellings {
    /// Empties each buffer and keeps whether the scrub reads plain text.
    fn clear(&mut self) {
        self.joined.clear();
        self.qualified.clear();
        self.open.restart();
    }

    fn room(&self) -> usize {
        self.joined.capacity()
            + self.qualified.capacity()
            + crate::sub::core::lease::Scratch::room(&self.open.changes)
    }
}

/// The words of `name`, lower-cased and joined by `_`.
pub(super) fn joined_words(name: &str) -> String {
    let mut out = String::new();
    joined_words_into(name, &mut out);
    out
}

/// Write the words of `name` into `out`, lower-cased and joined by `_`.
///
/// This is the one word model of credential names, read the same from a
/// structured field's name and from a key in free text. A word is an
/// acronym, a capitalised or lower-case run, or a run of digits, so
/// `HTTPServer` is `http_server`. Letters and digits are those of any script,
/// and a letter with no case, such as a CJK ideograph, joins a lower-case run.
/// Anything else separates words, so a name is never normalised: `cafe` and
/// `cafe` with a combining acute are different names, and a zero-width
/// character splits the word it sits in.
pub(super) fn joined_words_into(name: &str, out: &mut String) {
    // Lower-case ASCII words set apart by single `_`, `-` or `.` need no
    // reading: each separator becomes `_`.
    let b = name.as_bytes();
    let sep = |c: &u8| matches!(c, b'_' | b'-' | b'.');
    let plain = b.first().is_some_and(u8::is_ascii_lowercase)
        && b.last().is_some_and(u8::is_ascii_lowercase)
        && b.iter().all(|c| c.is_ascii_lowercase() || sep(c))
        && !b.windows(2).any(|w| sep(&w[0]) && sep(&w[1]));
    if plain {
        out.clear();
        out.extend(b.iter().map(|&c| if sep(&c) { '_' } else { char::from(c) }));
        return;
    }
    let name = untokened(uncoded(name));
    out.clear();
    let mut at = 0;
    while let Some(word) = next_word(&name, at, Digits::Apart) {
        if !out.is_empty() {
            out.push('_');
        }
        at = word.end;
        out.extend(name[word].chars().flat_map(char::to_lowercase));
    }
}

/// `name` less its whole terminal codes.
fn uncoded(name: &str) -> Cow<'_, str> {
    let kept = stripped(name.as_bytes()).and_then(|kept| String::from_utf8(kept).ok());
    kept.map_or(Cow::Borrowed(name), Cow::Owned)
}

/// The words of `term`, as [`joined_words_into`] reads them, with the `_` between them left out.
fn spelled(term: &str, buf: &mut String) -> String {
    joined_words_into(term, buf);
    buf.replace('_', "")
}

/// Whether a field called `name` holds a credential.
///
/// A name is a credential when its last words spell one of the
/// [`SENSITIVE_FIELDS`], case-insensitively, so `db_password`, `PGPASSWORD`,
/// `x-api-key` and `secretAccessKey` match and `PasswordLastSet` doesn't.
///
/// `parent` is the name of the object or array holding the field. It counts only
/// for a bare `key`, `keys`, `value` or `values`, so a `key` under `tls` is a
/// credential and one under `kafka` is not. Pass `""` for a field with no parent.
///
/// # Examples
///
/// ```
/// use grippo::scrub::field::is_credential_name;
///
/// assert!(is_credential_name("secretAccessKey", ""));
/// assert!(is_credential_name("key", "tls"));
/// assert!(!is_credential_name("key", "kafka"));
/// assert!(!is_credential_name("routing_key", ""));
/// ```
#[must_use]
pub fn is_credential_name(name: &str, parent: &str) -> bool {
    CredentialMatcher::default_terms().matches(name, parent)
}

/// White space as the masking rules read it: Unicode white space and the ASCII separators U+001C to U+001F.
fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Blanks as the masking rules read them: [`is_space`] less `\n` and `\r`, so
/// a key and its value, or a scheme and its credentials, may be set apart by
/// a space, a tab, U+00A0, U+0085, U+2028, U+3000 and the rest, never by a
/// line end of a log.
fn is_blank(c: char) -> bool {
    is_space(c) && !matches!(c, '\n' | '\r')
}

/// Characters that print nothing: the soft hyphen, the zero-width and bidi
/// marks, the word joiner and invisible operators, variation selectors, the
/// byte order mark and tag characters.
pub(super) const fn is_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'
            | '\u{1160}'
            | '\u{17b4}'
            | '\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// What may sit between a key and its separator, or between a separator and
/// its value, on one line: a blank or a character that prints nothing.
fn is_gap(c: char) -> bool {
    is_blank(c) || is_ignorable(c)
}

/// As [`is_gap`] where a separator may also be followed by a line end, as `:` is.
fn is_colon_gap(c: char) -> bool {
    is_space(c) || is_ignorable(c)
}

/// What a pass writes in place of a credential: one mask, or a token keyed
/// to the value it replaces, `[<STEM>_<32 hex>]`, as hash redaction writes.
#[derive(Clone, Copy)]
pub(crate) struct Mask<'m> {
    /// The mask, or one keyed token, every token being as long.
    text: &'m str,
    /// Writes the token for a value, for keyed tokens.
    keyed: Option<&'m dyn Fn(&str, &mut String)>,
}

impl<'m> Mask<'m> {
    /// `text` in place of every credential.
    pub(crate) const fn plain(text: &'m str) -> Self {
        Self { text, keyed: None }
    }

    /// The token `write` makes of each value, as long as `sample` and the
    /// same but for its 32 hex digits.
    pub(crate) const fn keyed(sample: &'m str, write: &'m dyn Fn(&str, &mut String)) -> Self {
        Self {
            text: sample,
            keyed: Some(write),
        }
    }

    /// The bytes one token takes.
    const fn len(self) -> usize {
        self.text.len()
    }

    /// Write the token for `value`, read as the field layer reads a value:
    /// without the quotes around it and a double-quoted one's escapes.
    fn write(self, value: &str, out: &mut String) {
        let Some(write) = self.keyed else {
            return out.push_str(self.text);
        };
        let mut value = unquoted(undoubled(value));
        let mut from = 0;
        while let Some(at) = find_bearer(&value, from) {
            from = at + 6;
            // `Bearer` before a token gives the one keyed token in any case.
            let next = value[from..].trim_start_matches(|c| is_space(c) || matches!(c, '"' | '\''));
            if self.token_at(next).is_some() {
                value.to_mut()[at..from].make_ascii_lowercase();
            }
        }
        write(scheme_secret(&value), out);
    }

    /// The length of the token `text` starts with. An empty mask stands for
    /// nothing, so it is never found.
    fn token_at(self, text: &str) -> Option<usize> {
        let len = self.text.len();
        if len == 0 {
            return None;
        }
        if text.starts_with(self.text) {
            return Some(len);
        }
        let hex = len.checked_sub(33)?;
        let b = text.as_bytes();
        (self.keyed.is_some()
            && b.get(..hex) == Some(&self.text.as_bytes()[..hex])
            && b.get(hex..len - 1)
                .is_some_and(|h| h.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
            && b.get(len - 1) == Some(&b']'))
        .then_some(len)
    }

    /// Whether `value` is one token an earlier pass wrote.
    fn is(self, value: &str) -> bool {
        self.token_at(value) == Some(value.len())
    }

    /// How many tokens `text` holds.
    pub(crate) fn count_in(self, text: &str) -> usize {
        let Some(&first) = self.text.as_bytes().first() else {
            return 0;
        };
        let mut n = 0;
        let mut at = 0;
        while let Some(found) = memchr::memchr(first, &text.as_bytes()[at..]) {
            let start = at + found;
            match text.get(start..).and_then(|rest| self.token_at(rest)) {
                Some(len) => {
                    n += 1;
                    at = start + len;
                }
                None => at = start + 1,
            }
        }
        n
    }
}

/// `value` without the doubled quotes a CSV cell writes around it, plain or
/// as `\"\"`, the closing pair optional.
fn undoubled(value: &str) -> &str {
    for quote in ["\"\"", "\\\"\\\""] {
        if let Some(inner) = value.strip_prefix(quote) {
            return inner.strip_suffix(quote).unwrap_or(inner);
        }
    }
    value
}

/// `value` without one pair of quotes around it, a double-quoted one's JSON
/// escapes read.
fn unquoted(value: &str) -> Cow<'_, str> {
    let quoted = |q: char| value.strip_prefix(q).and_then(|v| v.strip_suffix(q));
    if let Some(inner) = quoted('"') {
        if !inner.contains('\\') {
            return Cow::Borrowed(inner);
        }
        let mut out = Vec::with_capacity(inner.len());
        return match crate::sub::scrub::path::unescape(inner.as_bytes(), |b| {
            out.extend_from_slice(b);
        }) {
            Ok(()) => Cow::Owned(String::from_utf8_lossy(&out).into_owned()),
            Err(_) => Cow::Borrowed(inner),
        };
    }
    Cow::Borrowed(quoted('\'').unwrap_or(value))
}

/// Whether `value`, bare or in one pair of quotes, is a boolean literal in
/// any case. It holds one bit, so a credential pair's is never masked, as in
/// `TrustServerCertificate=no`.
fn is_boolean(value: &str) -> bool {
    is_one_of(
        value,
        &["true", "false", "yes", "no", "on", "off", "0", "1"],
    )
}

/// Whether `value`, bare or in one pair of quotes, is one of `words` in any case.
fn is_one_of(value: &str, words: &[&str]) -> bool {
    let value = unquoted(value);
    words.iter().any(|word| value.eq_ignore_ascii_case(word))
}

/// Whether `value`, bare or in one pair of quotes, is an outcome word in any
/// case, as in `Authentication: FAILED`.
fn is_outcome(value: &str) -> bool {
    const OUTCOMES: [&str; 10] = [
        "succeeded",
        "success",
        "successful",
        "failed",
        "failure",
        "denied",
        "granted",
        "accepted",
        "rejected",
        "ok",
    ];
    is_one_of(value, &OUTCOMES)
}

/// Whether a name spelled `spelled` holds an `auth` word and no other
/// credential word, so its value may report an outcome, as in
/// `Authentication: FAILED`. `auth_password` and `auth_key` hold one.
fn reports_outcome(matcher: &CredentialMatcher, spelled: &str) -> bool {
    let (auth, rest): (Vec<&str>, Vec<&str>) = spelled
        .split('_')
        .partition(|word| word.starts_with("auth"));
    if auth.is_empty() || rest.iter().any(|word| matches!(*word, "key" | "keys")) {
        return false;
    }
    rest.is_empty()
        || matcher.name_match(&rest.join("_"), "", &mut Spellings::default()) == NameMatch::None
}

/// Whether `value`, a whole value as the credential reader ends it, is a
/// token an earlier pass wrote: bare, or in quotes, as it is or escaped for
/// them.
fn masked_already(value: &str, mask: Mask<'_>) -> bool {
    let covers = [
        Cover::Mask,
        Cover::QuotedMask,
        Cover::EscapedQuotedMask,
        Cover::SingleQuotedMask,
    ];
    covers.into_iter().any(|cover| {
        let quote = cover.quote();
        value
            .strip_prefix(quote)
            .and_then(|v| v.strip_suffix(quote))
            .is_some_and(|v| mask.is(v) || (!v.is_empty() && v == cover.token(mask)))
    })
}

/// The end of a token an earlier pass wrote as the value at `at`: bare,
/// escaped as `cover` does, or in one pair of `"`, `'` or `\"` quotes. It
/// counts only where `word_end`, the flag pass's end of a shell word, stops
/// right after it, so a value that only starts with it, as `"[MASK]"x` does,
/// is masked whole, and a mask holding a space is one value.
fn mask_end(
    text: &str,
    at: usize,
    mask: Mask<'_>,
    cover: Cover,
    mut word_end: impl FnMut(usize) -> usize,
) -> Option<usize> {
    let rest = text.get(at..)?;
    let mut within = |quote: &str, cover: Cover| {
        let inner = rest.strip_prefix(quote)?;
        let after = &inner[cover.token_at(mask, inner)?..];
        let end = text.len() - after.strip_prefix(quote)?.len();
        (word_end(end) == end).then_some(end)
    };
    // A custom mask may open with a quote of its own.
    let mut quotes = ["\\\"", "\"", "'"].into_iter();
    within("", cover).or_else(|| quotes.find_map(|quote| within(quote, Cover::Mask)))
}

/// The end of a bare token an earlier pass wrote as the value of the key at
/// `head`.
///
/// What follows must close a `\"` the key opens or the string holding it, or end
/// any value after `separator` (white space, the text's end, `,` or `}` after a
/// colon, a `&` before the next pair's key after an equals sign, or what `enclosed`
/// says closes the pair), or be what
/// a `Name(...)` value leaves behind: punctuation up to white space, as in
/// `[MASK]: unknown user`, or `,` or `;` before the next pair's key, as in
/// `[MASK],user=bob`. Punctuation and then more, as in `[MASK]!x`, carries
/// the value on, so it's no end.
fn bare_mask_end(
    values: &mut Values<'_>,
    head: &Head,
    mask: Mask<'_>,
    separator: Separator,
    enclosed: Enclosed,
) -> Option<usize> {
    let text = values.text;
    let rest = text.get(head.end..)?;
    let cover = Cover::Mask.inside(enclosed.quote);
    let after = &rest[cover.token_at(mask, rest)?..];
    let ends = after.chars().next().is_none_or(|c| {
        enclosed.closes(c)
            || (after.starts_with("\\\"") && text[..head.start].ends_with("\\\""))
            || values.close(head.end) == Some(text.len() - after.len())
            || match separator {
                Separator::Colon => ends_colon_value(c),
                Separator::Equals => ends_equals_value(after),
            }
    });
    (ends || left_behind(after)).then(|| text.len() - after.len())
}

/// Whether `after`, the text after a token, is what a value read past its
/// closing quote or parenthesis leaves: punctuation up to white space, the
/// end, or a `,` or `;` before the next pair's key.
fn left_behind(after: &str) -> bool {
    let rest =
        after.trim_start_matches(|c: char| c.is_ascii_punctuation() && !matches!(c, ',' | ';'));
    if rest.len() < after.len() && rest.chars().next().is_none_or(is_space) {
        return true;
    }
    rest.strip_prefix([',', ';'])
        .is_some_and(|next| next.chars().next().is_none_or(is_space) || key_follows(next))
}

/// Whether the next pair's key and separator start `after`, past any gap, as
/// [`next_head`] reads them: a key of any script, quoted or not, with any
/// bracketed names after it, as `user[name]` and `user%5Bname%5D` have, then
/// `:` or `=` in any of their spellings.
fn key_follows(after: &str) -> bool {
    let start = scan_until(after, 0, |c| !is_gap(c));
    let quote = after[start..]
        .chars()
        .next()
        .filter(|&c| is_closing_quote(c))
        .map_or(0, char::len_utf8);
    let key_start = start + quote;
    let key_end_from = |at: usize| scan_until(after, at, |c| !is_key_char(c));
    let mut key_end = key_end_from(key_start);
    let bracket = |at: usize, plain: char, escaped: &str| {
        let rest = &after[at..];
        if rest.starts_with(plain) {
            Some(at + 1)
        } else {
            rest.get(..3)
                .filter(|s| s.eq_ignore_ascii_case(escaped))
                .map(|_| at + 3)
        }
    };
    while key_end > key_start
        && let Some(open) = bracket(key_end, '[', "%5b")
        && let Some(close) = bracket(key_end_from(open), ']', "%5d")
    {
        key_end = close;
    }
    key_end > key_start
        && [Separator::Colon, Separator::Equals]
            .into_iter()
            .any(|separator| separator_end(after, key_start, key_end, separator).is_some())
}

/// The byte offset of the first char at or after `from` for which `stop` holds, or the text's length.
fn scan_until(text: &str, from: usize, mut stop: impl FnMut(char) -> bool) -> usize {
    text[from..]
        .char_indices()
        .find(|&(_, c)| stop(c))
        .map_or(text.len(), |(i, _)| from + i)
}

/// The line break at or after `from`, or `limit`. It reads no further, so a list of short strings
/// on one line takes linear time.
fn line_break(text: &str, from: usize, limit: usize) -> usize {
    memchr::memchr2(b'\n', b'\r', &text.as_bytes()[from..limit]).map_or(limit, |i| from + i)
}

/// `text` with the password of every `scheme://user:password@host` in it replaced by `mask`.
///
/// The password runs to the last `@` a host follows, so one holding `@`, `/`,
/// `?` or `#` is masked whole. Nothing tells such a password from an `@` later
/// in the path or query, so `https://u:p@host/x?to=ops@example.com` is masked
/// through to `example.com`, and `https://host:8443/@scope/pkg` loses its port.
/// A URL with no `:` in its userinfo, such as `ssh://git@host`, is left alone.
/// The scan stops at white space and at the next `://`, so a long line costs
/// linear time.
///
/// `keep_user` keeps the user, so the text still says whose credential it was.
/// `false` replaces the whole `user:password`. `mask` is inserted as written.
///
/// # Examples
///
/// ```
/// use grippo::scrub::field::mask_url_userinfo;
///
/// let line = "connecting to postgres://svc:p@ss/word@db:5432/app";
/// assert_eq!(
///     mask_url_userinfo(line, "***", true),
///     "connecting to postgres://svc:***@db:5432/app"
/// );
/// assert_eq!(
///     mask_url_userinfo(line, "***", false),
///     "connecting to postgres://***@db:5432/app"
/// );
/// ```
#[must_use]
pub fn mask_url_userinfo<'a>(text: &'a str, mask: &str, keep_user: bool) -> Cow<'a, str> {
    let (mask, mut n, mut open) = (Mask::plain(mask), Written::default(), Open::default());
    pass(
        text.into(),
        (mask, CredentialMatcher::default_terms()),
        &mut n,
        &mut open,
        |out| {
            mask_url_passwords(out, keep_user);
        },
    )
}

/// The masked copy of one text, built as a pass finds what to cover.
struct Masked<'t, 'm> {
    text: &'t str,
    mask: Mask<'m>,
    matcher: &'m CredentialMatcher,
    /// Where each mask is recorded.
    n: &'m mut Written,
    /// The copy so far, `None` until something is covered.
    out: Option<String>,
    /// How far `text` has been copied or covered.
    copied: usize,
    open: &'m mut Open,
}

impl Masked<'_, '_> {
    /// The double-quoted string open at `at`.
    fn quote(&mut self, at: usize) -> InQuote {
        self.open.at(self.text.as_bytes(), at).quote
    }

    /// The cover for a mask written at `at`. One JSON leaves as it is skips reading the text.
    fn cover(&mut self, at: usize) -> Cover {
        if Cover::JsonMask.len(self.mask) == self.mask.len() {
            return Cover::Mask;
        }
        Cover::Mask.inside(self.quote(at))
    }

    /// Where the outermost string holding `at` closes, or the end of the text.
    fn close(&mut self, at: usize) -> usize {
        let text = self.text.as_bytes();
        self.open.close(text, at).unwrap_or(text.len())
    }

    /// Covers `value`, unless it is a token already.
    fn hide(&mut self, value: Range<usize>) {
        let cover = self.cover(value.start);
        let bare = before_quote(self.text.as_bytes(), value.clone());
        // A custom mask may end in backslashes of its own.
        let is = |value: &Range<usize>| cover.is(self.mask, &self.text[value.clone()]);
        if !is(&value) && !is(&bare) {
            self.write(bare.clone(), bare, cover, "");
        }
    }

    /// Replaces `from` with `cover` of `value` and the `close` after it, as one mask.
    fn write(&mut self, from: Range<usize>, value: Range<usize>, cover: Cover, close: &str) {
        let (text, mask) = (self.text, self.mask);
        let out = self.up_to(from.start);
        let to = out.len();
        cover.write(out, mask, &text[value]);
        out.push_str(close);
        let to = to..out.len();
        self.copied = from.end;
        if cover == Cover::Cut {
            self.n.cut(from, to.start);
        } else {
            self.n.wrote(from, to);
        }
    }

    /// The copy, with the text up to `at` in it.
    fn up_to(&mut self, at: usize) -> &mut String {
        let text = self.text;
        let out = self
            .out
            .get_or_insert_with(|| String::with_capacity(text.len()));
        out.push_str(&text[self.copied..at]);
        self.copied = at;
        out
    }
}

/// `text` with what `find` covers in it, the same text when that is nothing,
/// and `n`'s spans moved to where they sit in it. `open` reads `text`, and
/// starts again on a text that changed.
fn pass<'a>(
    text: Cow<'a, str>,
    (mask, matcher): (Mask<'_>, &CredentialMatcher),
    n: &mut Written,
    open: &mut Open,
    find: impl FnOnce(&mut Masked<'_, '_>),
) -> Cow<'a, str> {
    let mut out = Masked {
        text: &text,
        mask,
        matcher,
        n,
        out: None,
        copied: 0,
        open,
    };
    find(&mut out);
    out.n.settle();
    if out.out.is_some() {
        out.up_to(text.len());
        out.open.restart();
    }
    match out.out {
        Some(masked) => Cow::Owned(masked),
        None => text,
    }
}

/// Masks the password in every URL, and the user before it too unless `keep_user`.
fn mask_url_passwords(out: &mut Masked<'_, '_>, keep_user: bool) {
    for (head, colon, at) in url_userinfo(out.text) {
        let password = colon + 1..at;
        let cover = out.cover(head);
        if (keep_user && password.is_empty()) || cover.is(out.mask, &out.text[password.clone()]) {
            continue;
        }
        let from = if keep_user { colon + 1 } else { head + 3 };
        out.write(from..at, password, cover, "");
    }
}

/// Every non-empty URL password in `text`, in order, as [`mask_url_userinfo`] masks them.
///
/// Both read the text with one scanner, so a password listed here is exactly
/// one the masker replaces. Code that checks or refuses a URL password needs
/// no pattern of its own.
///
/// A user with no password isn't listed here: [`url_userinfos`] lists it.
///
/// # Examples
///
/// ```
/// use grippo::scrub::field::url_passwords;
///
/// let line = "a://u:p@ss/w@db/app b://v:@h c://git@h";
/// assert_eq!(url_passwords(line), ["p@ss/w"]);
/// ```
#[must_use]
pub fn url_passwords(text: &str) -> Vec<&str> {
    url_userinfo(text)
        .filter(|&(_, colon, at)| at > colon + 1)
        .map(|(_, colon, at)| &text[colon + 1..at])
        .collect()
}

/// Every URL userinfo in `text`, in order, as written: `user:password`, or `user` alone as in
/// `scheme://user@host`.
///
/// A URL's userinfo sits in its authority, the text after `://` up to the first `/`, `?` or `#`,
/// and runs to the last `@` there. So `https://h/a@b`, `https://h/?to=a@b` and `https://h/#a@b`
/// have none, and neither has text with no `://`, as `mailto:u@h` and `u:p@h`.
///
/// A guard on one value can rely on it. White space doesn't end an authority, so
/// `https://user :password@host` lists `user :password`, and an empty userinfo is listed, so
/// `https://@host` gives `""`. A non-empty result means some `://` is followed by an `@` before
/// its first `/`, `?` or `#`. In free text the authority runs past a space into the next word,
/// so an `@` in prose after a bare `://` is listed.
///
/// [`url_passwords`] also reads further the other way. Its password runs to the last `@` a host
/// follows, past `/`, `?` and `#`, so a secret holding them is masked whole. This reads the
/// authority as a URL parser does, so `https://host:8443/@scope/pkg` has no userinfo, where a
/// masker has to read one.
///
/// # Examples
///
/// ```
/// use grippo::scrub::field::url_userinfos;
///
/// let line = "a://u:p@ss@h1/x b://git@h2:22/repo c://h3/a@b d://@h4/ e://h5?to=u@h";
/// assert_eq!(url_userinfos(line), ["u:p@ss", "git", ""]);
/// assert_eq!(url_userinfos("https://user :password@host"), ["user :password"]);
/// ```
#[must_use]
pub fn url_userinfos(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(head) = text[from..].find("://") {
        let start = from + head + 3;
        let end = text[start..]
            .find(['/', '?', '#'])
            .map_or(text.len(), |n| start + n);
        if let Some(at) = text[start..end].rfind('@') {
            found.push(&text[start..start + at]);
        }
        from = end;
    }
    found
}

/// Where the `://`, the `:` ending the user, and the `@` ending the password sit, for each URL in `text`.
///
/// The password runs from the user's `:` to the last `@` a host follows,
/// never past white space or the next `://`. The next URL is looked for from
/// that `@`.
fn url_userinfo(text: &str) -> impl Iterator<Item = (usize, usize, usize)> + '_ {
    let bytes = text.as_bytes();
    let mut from = 0;
    std::iter::from_fn(move || {
        while let Some(head) = next_scheme_end(bytes, from) {
            let colon = scan_until(text, head + 3, |c| {
                is_space(c) || matches!(c, ':' | '/' | '@')
            });
            if bytes.get(colon) != Some(&b':') {
                from = head + 1;
                continue;
            }
            let run_end = password_run_end(text, colon + 1);
            let Some(at) = last_host_at(text, colon + 1, run_end) else {
                from = head + 1;
                continue;
            };
            from = at;
            return Some((head, colon, at));
        }
        None
    })
}

/// The next `://` at or after `from`, found from its colon.
fn next_scheme_end(bytes: &[u8], from: usize) -> Option<usize> {
    memchr::memchr_iter(b':', bytes.get(from..)?)
        .map(|found| from + found)
        .find(|&at| bytes[at..].starts_with(b"://"))
}

/// Where the run that may hold a password ends: the next white space, or the next `://`.
fn password_run_end(text: &str, from: usize) -> usize {
    text[from..]
        .char_indices()
        .find(|&(i, c)| is_space(c) || text[from + i..].starts_with("://"))
        .map_or(text.len(), |(i, _)| from + i)
}

/// The last `@` in `from..to` that a host follows.
fn last_host_at(text: &str, from: usize, to: usize) -> Option<usize> {
    text[from..to]
        .rmatch_indices('@')
        .map(|(i, _)| from + i)
        .find(|&at| host_follows(text, at))
}

/// Whether a host follows the `@` at `at`: no `@` in it, ending at `/`, `?`, `#`, white space or the end.
fn host_follows(text: &str, at: usize) -> bool {
    let end = scan_until(text, at + 1, |c| {
        is_space(c) || matches!(c, '@' | '/' | '?' | '#')
    });
    text[end..]
        .chars()
        .next()
        .is_none_or(|c| is_space(c) || matches!(c, '/' | '?' | '#'))
}

/// Query parameters whose value is a signature or a session token, named in any case.
const SIGNATURE_PARAMS: [&str; 5] = [
    "sig",
    "signature",
    "x-amz-signature",
    "x-amz-security-token",
    "x-goog-signature",
];

/// Masks the value of every [`SIGNATURE_PARAMS`] parameter named right after `?` or `&`.
///
/// The value runs to the next `&`, white space, quote or the end of the text.
fn mask_query_signatures(out: &mut Masked<'_, '_>) {
    let text = out.text;
    let mut from = 0;
    while let Some(found) = memchr::memchr2(b'?', b'&', &text.as_bytes()[from..]) {
        let name_start = from + found + 1;
        from = name_start;
        let value_start = SIGNATURE_PARAMS.iter().find_map(|name| {
            let name_end = name_start + name.len();
            let named = text
                .get(name_start..name_end)
                .is_some_and(|written| written.eq_ignore_ascii_case(name));
            let len = separator_len(text.as_bytes(), name_end, Separator::Equals);
            len.filter(|_| named).map(|len| name_end + len)
        });
        let Some(value_start) = value_start else {
            continue;
        };
        from = bare_value_end(text, value_start, out.quote(value_start), |c| {
            is_space(c) || matches!(c, '&' | '\'')
        });
        out.hide(value_start..from);
    }
}

/// The words before a header value an HTTP client's error quotes because it refused it, the
/// shortest first. Some releases of requests write `returncharacter(s)`.
const REFUSED_HEADERS: [&str; 6] = [
    "illegal header value ",
    "invalid header value ",
    "invalid header field value ",
    "invalid http header value ",
    "return character(s) in header value: ",
    "returncharacter(s) in header value: ",
];

/// Masks every quoted value after one of [`REFUSED_HEADERS`], auth scheme and all.
///
/// The value opens with `'` or `"`, after an optional `b`, and runs past escapes to its closing
/// quote, else to the end of its line or of the JSON string holding it. A quote with a word
/// character after it, or after another head, closes nothing. The head and both quotes stay, so an
/// unclosed value gains its closing quote.
fn mask_refused_headers(out: &mut Masked<'_, '_>) {
    let text = out.text;
    let bytes = text.as_bytes();
    let json = json_shaped(text);
    let mut from = 0;
    while let Some(mut open) = find_refused_header(text, from) {
        from = open;
        open += usize::from(matches!(bytes.get(open), Some(b'b' | b'B')));
        let escapes = bytes[open..].iter().take_while(|&&b| b == b'\\').count();
        let start = open + escapes + 1;
        // How many `\` each one in the value is written as, doubled by each string around it.
        let each = match (bytes.get(start - 1), escapes) {
            // An unescaped `"` ends the JSON string holding the head.
            (Some(b'"'), 0) if json && out.quote(open) != InQuote::Outside => continue,
            (Some(b'"'), _) => escapes + 1,
            (Some(b'\''), 0) => match out.quote(open) {
                InQuote::Outside => 1,
                InQuote::Plain => 2,
                InQuote::Escaped => 4,
            },
            (Some(b'\''), _) => 2 * escapes,
            _ => continue,
        };
        if !each.is_power_of_two() {
            continue;
        }
        let (quote, mark) = (bytes[start - 1], &text[open..start]);
        let (cover, value) = (out.cover(start), &text[start..]);
        if let Some(token) = cover.token_at(out.mask, value)
            && let Some(after) = value[token..].strip_prefix(mark)
            && !after.starts_with(is_word_char)
        {
            from = text.len() - after.len();
            continue;
        }
        let (end, close) = memchr::memchr3_iter(quote, b'"', b'\n', &bytes[start..])
            .find_map(|found| {
                let at = start + found;
                let run = backslash_run(&bytes[start..at]);
                let ends = match bytes[at] {
                    b'\n' => true,
                    b => json && b == b'"' && each > 1 && run.is_multiple_of(2),
                };
                if ends {
                    return Some((at, at));
                }
                let before = text.get(..at - escapes).unwrap_or_default();
                let closes = bytes[at] == quote
                    && run % (2 * each) == escapes
                    && !text[at + 1..].starts_with(is_word_char)
                    && !ends_in_head(before.strip_suffix(['b', 'B']).unwrap_or(before));
                closes.then(|| (at - escapes, at + 1))
            })
            .unwrap_or((text.len(), text.len()));
        from = close;
        out.write(start..close, start..end, cover, mark);
    }
}

/// Where the next of [`REFUSED_HEADERS`] after `from` ends. The search is for `v`, the rarest
/// letter of `value` in text.
fn find_refused_header(text: &str, from: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    memchr::memchr2_iter(b'v', b'V', &bytes[from..])
        .map(|found| from + found)
        .filter(|&word| {
            bytes[word..].len() > 5 && bytes[word..word + 5].eq_ignore_ascii_case(b"value")
        })
        .map(|word| word + 6 + usize::from(bytes[word + 5] == b':'))
        .find(|&end| text.get(..end).is_some_and(ends_in_head))
}

/// Whether `read` ends in one of [`REFUSED_HEADERS`], in any case, with no word character before it.
fn ends_in_head(read: &str) -> bool {
    REFUSED_HEADERS.iter().any(|head| {
        let start = read.len().checked_sub(head.len());
        start.is_some_and(|start| {
            read.as_bytes()[start..].eq_ignore_ascii_case(head.as_bytes())
                && !read[..start].ends_with(is_word_char)
        })
    })
}

/// Whether `c` is a letter, a digit or `_`.
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Past the quote at `at`, read as its string's `close` or as the close of the `\"` string in it,
/// where it opens a value instead, as in `"... "p4ss" x"`. That value's end is unclear.
fn reopens(text: &str, at: usize, close: usize, quote: InQuote) -> Option<usize> {
    let (len, limit) = match quote {
        _ if at == close => (1, text.len()),
        InQuote::Escaped if text[at..].starts_with("\\\"") => (2, close),
        _ => return None,
    };
    let rest = text.get(at + len..limit)?;
    let ends = |c: char| is_space(c) || ",;:.)]}>&|".contains(c);
    let (before, next) = (text[..at].chars().next_back()?, rest.chars().next()?);
    let opens = match before {
        // A JSON line break after a here-string's `@\"` reads as two blanks.
        '@' if len == 2 && rest.starts_with("  ") => true,
        // `'"'"'` is one quote a shell hands on, and `it's` holds none.
        '\'' if next == '\'' => true,
        _ if next.is_alphanumeric() => !(before.is_alphanumeric() && text.as_bytes()[at] == b'\''),
        ':' | '=' | '(' | '@' | '+' | ',' | '`' => !ends(next),
        _ => is_space(before) && !ends(next),
    };
    opens.then_some(at + len)
}

/// Where more of a value read to `end` begins past a quote there, as in `b"x"`, `"a"x` and
/// `'... 'x''`. A pair straight after a quote that ends the value or its string is the next one.
fn more_from(
    text: &str,
    end: usize,
    (close, quote): (usize, InQuote),
    next_pair: fn(&str) -> bool,
) -> Option<usize> {
    let rest = text[end..].trim_start_matches(is_quote_mark);
    let from = text.len() - rest.len();
    let marked = text[..from].ends_with(['"', '\'', '`']);
    if !marked || !rest.starts_with(|c: char| c.is_alphanumeric() || "$_@".contains(c)) {
        return reopens(text, end, close, quote);
    }
    let ended = from == end || (end == close && from == end + 1);
    (!ended || !next_pair(rest)).then_some(from)
}

/// What tells the next pair after a value under `header`: none does after a cookie's, a pair itself.
fn next_pair(header: Header) -> fn(&str) -> bool {
    match header {
        Header::Cookie => |_| false,
        _ => pair_follows,
    }
}

/// Whether `rest` starts with a pair. An `=` before a quote that holds nothing pads base64.
fn pair_follows(rest: &str) -> bool {
    let value = rest.trim_start_matches(is_key_char).strip_prefix('=');
    let pads = value.is_some_and(|value| {
        let inner = value.trim_start_matches(is_quote_mark);
        inner.len() < value.len() && !inner.starts_with(|c| is_space(c) || is_word_char(c))
    });
    !pads && key_follows(rest)
}

/// Whether `run` ends in a credential's name and what may open its value, as `password=[` does.
fn ends_in_name(run: &str, matcher: &CredentialMatcher) -> bool {
    let opens = |c: char| is_quote_mark(c) || is_space(c) || "[{(|>".contains(c);
    let mut head = run.trim_end_matches(opens);
    while let Some(key) = head.strip_suffix([':', '=']) {
        let key = key.trim_end_matches(opens);
        let before = key.trim_end_matches(is_key_char);
        if matcher.matches(&key[before.len()..], "") {
            return true;
        }
        head = before.trim_end_matches(opens);
    }
    false
}

/// Whether `run` leaves the value of a credential it names to the lines after it, as one ending in
/// `password=[` or `password: "a` does.
fn leaves_value(run: &str, matcher: &CredentialMatcher) -> bool {
    ends_in_name(run, matcher)
        || (run.rfind('"')).is_some_and(|open| ends_in_name(&run[..open], matcher))
}

/// Whether the value of `head` read to `end` is the bracket that opens it in a string written with
/// escapes, or goes past a quote to another credential's name, as in `a"password = b`.
fn holds_next(text: &str, head: &Head, end: usize, matcher: &CredentialMatcher) -> bool {
    let (value, after) = (&text[head.end..end], &text[end..]);
    if matches!(value.trim_end_matches("\\r"), "[" | "{") {
        return after.starts_with('\\');
    }
    let past = scan_until(text, end, |c| !is_blank(c) && !matches!(c, ':' | '='));
    after.starts_with(is_blank)
        && (value.trim_start_matches(is_quote_mark)).contains(is_quote_mark)
        && !value.ends_with(is_quote_mark)
        && ends_in_name(&text[head.end..past], matcher)
}

/// Whether `line` opens with a credential's whole name and separator. A digit may be a secret's.
fn opens_pair(line: &str, by: &CredentialMatcher) -> bool {
    let name = &line[..scan_until(line, 0, |c| !is_key_char(c))];
    let spelled = joined_words(name);
    let whole = |term: &[u8]| ends_with_term(spelled.as_bytes(), term, false);
    !name.contains(char::is_numeric)
        && !by.keeps(&spelled)
        && by.ending_like(spelled.as_bytes()).any(whole)
        && key_follows(line)
}

/// The first blank line after `at`, or the end of `text`.
fn paragraph_end(text: &[u8], at: usize) -> usize {
    memchr::memchr_iter(b'\n', &text[at..])
        .map(|line| at + line)
        .find(|&line| matches!(text[line + 1..], [b'\n', ..] | [b'\r', b'\n', ..]))
        .map_or(text.len(), |line| {
            line - usize::from(text[at..line].ends_with(b"\r"))
        })
}

/// The line break after the last place asked about, so a line of values is read once.
struct LineBreak<'m> {
    matcher: &'m CredentialMatcher,
    at: usize,
    /// How far a value cut off at the break is masked.
    end: usize,
}

impl<'m> LineBreak<'m> {
    const fn new(matcher: &'m CredentialMatcher) -> Self {
        Self {
            matcher,
            at: 0,
            end: 0,
        }
    }

    /// How far `value` is masked where [`more_from`] finds more of it past its end.
    fn runs_on(
        &mut self,
        text: &str,
        value: Range<usize>,
        string: (usize, InQuote),
        next_pair: fn(&str) -> bool,
    ) -> Option<usize> {
        let from = more_from(text, value.end, string, next_pair)?;
        Some(self.unclear(text, value.start..from, string))
    }

    /// Where `value`, whose end is unclear, is masked to: the close of its string, or the line's
    /// end where that has text straight after it. A line that ends in the name of another
    /// credential takes the lines after it too, up to a blank one.
    fn unclear(&mut self, text: &str, value: Range<usize>, string: (usize, InQuote)) -> usize {
        let (close, _) = string;
        if value.end > self.end {
            self.at = line_break(text, value.end, text.len());
            let leaves = leaves_value(&text[value.start..self.at], self.matcher);
            self.end = if leaves {
                paragraph_end(text.as_bytes(), self.at)
            } else {
                self.at
            };
        }
        let held = value.end <= close && close < self.at;
        let closed = held && more_from(text, close, string, |_| false).is_none();
        if closed { close } else { self.end }
    }
}

/// Whether `value` is cut off at its string's `close` or its line's end after a quote in it.
fn ran_on(text: &[u8], value: Range<usize>, close: usize) -> bool {
    let cut = value.end == close || matches!(text.get(value.end), Some(b'\n' | b'\r'));
    cut && text.get(value).is_some_and(|value| {
        memchr::memchr3(b'"', b'\'', b'`', value).is_some()
            && !value.ends_with(b"\"")
            && !value.ends_with(b"'")
            && !value.ends_with(b"`")
    })
}

/// Where a command's password that [`ran_on`] to its line's end is masked to, as
/// [`LineBreak::unclear`] has it.
pub(super) fn past_line(text: &[u8], value: Range<usize>, matcher: &CredentialMatcher) -> usize {
    let end = value.end;
    let leaves = ran_on(text, value.clone(), text.len())
        && std::str::from_utf8(&text[value]).is_ok_and(|run| leaves_value(run, matcher));
    if leaves {
        paragraph_end(text, end)
    } else {
        end
    }
}

/// The cmdlet whose `-String` argument, or first argument with no parameter
/// name, is plain text it makes a `SecureString` of: a password.
const SECURE_STRING: &str = "convertto-securestring";

/// Where its one `v` sits in [`SECURE_STRING`], the search's anchor, since
/// `v` is its rarest letter in text.
const SECURE_STRING_V: usize = 3;

/// The literal in the quotes straight before the `|` that feeds a command at `to`, where `from`
/// is on the same line. A doubled quote is one in the literal, and both its ends have as many
/// backslashes.
fn piped(text: &str, from: usize, to: usize) -> Option<Range<usize>> {
    let fed = text.get(from..to)?.trim_end_matches(is_blank);
    let fed = fed.strip_suffix('|')?.trim_end_matches(is_blank);
    let close = fed.chars().next_back().filter(|&c| is_closing_quote(c))?;
    let body = &fed[..fed.len() - close.len_utf8()];
    let opens = |c: char| c == close || typographic_closers(c).contains(&close);
    let run = backslash_run(body.as_bytes());
    let (body, mark) = fed.split_at(body.len() - run);
    let odd = |text: &str, rest: &str| (text.len() - rest.len()) / mark.len() % 2 == 1;
    // An even run of quotes is doubled ones, and one after a backtick is in the literal.
    let closed = odd(fed, fed.trim_end_matches(mark));
    let clear = |&(i, quote): &(usize, &str)| {
        let (before, after) = (&body[..i - run], &body[i + quote.len()..]);
        let past = after.trim_start_matches(mark);
        let opens = if closed {
            !past.is_empty() && !before.ends_with('`') && odd(&body[i - run..], past)
        } else {
            past.len() == after.len()
        };
        opens && !before.ends_with(mark)
    };
    let same = |&(i, _): &(usize, &str)| backslash_run(&body.as_bytes()[..i]) == run;
    let mut quotes = body.rmatch_indices(opens).take(64).filter(same);
    // Where none is clear, the last one with text after it.
    let last = |&(i, quote): &(usize, &str)| {
        closed && !body[i + quote.len()..].trim_start_matches(mark).is_empty()
    };
    let (open, quote) = quotes.clone().find(clear).or_else(|| quotes.find(last))?;
    let start = open + quote.len();
    (start < body.len()).then_some(from + start..from + body.len())
}

/// Masks the plain text given to each `ConvertTo-SecureString`,
/// quotes and all: every word up to a line break, `;`, `|` or `)` but a
/// parameter's name, a `-Key` list and a variable, each ending where [`flag_value_end`]
/// says, and a quoted literal piped in. An expression in parentheses, a backtick and quotes that touch mask to the end of the line.
fn mask_secure_strings(out: &mut Masked<'_, '_>) {
    let text = out.text;
    let bytes = text.as_bytes();
    let mut from = 0;
    let mut line = LineBreak::new(out.matcher);
    let find = |from: usize| {
        memchr::memchr2_iter(b'v', b'V', bytes.get(from + SECURE_STRING_V..)?)
            .map(|found| from + found)
            .find(|&i| {
                text.get(i..i + SECURE_STRING.len())
                    .is_some_and(|w| w.eq_ignore_ascii_case(SECURE_STRING))
            })
    };
    // A backtick that ends the line carries the command on, past the mask.
    let unticked = |start: usize, to: usize| {
        let ticked = text[..to].ends_with('`') && text[to..].starts_with(['\r', '\n']);
        to - usize::from(ticked && to > start + 1)
    };
    // The start of the line, kept between commands so each byte is searched once for it.
    let (mut line_start, mut seen) = (0, 0);
    while let Some(found) = find(from) {
        from = found + SECURE_STRING.len();
        if let Some(last) = memchr::memrchr(b'\n', &bytes[seen..found]) {
            line_start = seen + last + 1;
        }
        seen = found;
        if let Some(literal) = piped(text, out.copied.max(line_start), found) {
            out.hide(literal);
        }
        let mut end = out.close(from);
        loop {
            let start = scan_until(text, from, |c| !is_space(c) || c == '\n');
            // A backtick carries the command on to the next line.
            let carried = ["`\r\n", "`\n"];
            if let Some(carry) = carried.iter().find(|c| text[start..].starts_with(**c)) {
                from = start + carry.len();
                continue;
            }
            // A here-string runs to the line its closing quote starts, which stays.
            let here = ["\n\"@", "\n'@"].into_iter().find(|close| {
                let body = text[start..].strip_prefix('@');
                body.and_then(|body| body.strip_prefix(&close[1..2]))
                    .is_some_and(|b| b.trim_start_matches(is_blank).starts_with(['\r', '\n']))
            });
            if let Some(close) = here {
                from = (text[start..].find(close)).map_or(text.len(), |at| start + at);
                out.hide(start..from);
                break;
            }
            let quote = out.quote(start);
            if let Some(past) = reopens(text, start, end, quote) {
                let to = line.unclear(text, found..past, (end, quote));
                let to = if past > end { to } else { to.min(end) };
                from = unticked(start, to);
                out.hide(start..from);
                if from == to {
                    break;
                }
                end = out.close(from);
                continue;
            }
            let Some(first) = text.get(start..end).and_then(|t| t.chars().next()) else {
                break;
            };
            let ends = |c: char| is_space(c) || matches!(c, ';' | '|' | ')');
            // A `${my pw}` name holds no brace, so an open one is read no further than the next.
            let braced = text[start..].strip_prefix("${").and_then(|name| {
                let close = name.find(['{', '}', '\n'])?;
                name[close..].starts_with('}').then_some(start + 3 + close)
            });
            match first {
                '\n' | ';' | '|' | ')' => break,
                '-' | '\u{2013}' | '\u{2014}' | '\u{2015}' => {
                    let name_end = scan_until(&text[..end], start, |c| ends(c) || c == ':');
                    from = name_end + usize::from(bytes.get(name_end) == Some(&b':'));
                    // `-Key` takes the bytes of a key as a list, and never the plain text.
                    let list = scan_until(text, from, |c| !is_space(c));
                    if text[start + first.len_utf8()..name_end].eq_ignore_ascii_case("key")
                        && bytes.get(list) == Some(&b'(')
                    {
                        let within = &text[..end.max(list)];
                        let mut depth = 0;
                        let close = scan_until(within, list, |c| {
                            depth += i32::from(c == '(') - i32::from(c == ')');
                            depth == 0 || c == '\n'
                        });
                        from = close + usize::from(bytes.get(close) == Some(&b')'));
                    }
                    continue;
                }
                '$' => {
                    let opens = |c: char| matches!(c, '"' | '\'' | '(');
                    let word_end =
                        braced.unwrap_or_else(|| scan_until(text, start, |c| ends(c) || opens(c)));
                    let name = &text[start..word_end];
                    if !name.contains(opens)
                        && (braced.is_some() || !text[word_end..].starts_with(opens))
                    {
                        from = word_end;
                        continue;
                    }
                }
                _ => {}
            }
            from = flag_value_end(text, start, quote, end, &mut out.open.ahead);
            // Quotes that touch are one word, as in `'a''b'`.
            let quotes = ['"', '\''];
            let touches = text[..from].ends_with(quotes)
                && (text[from..end].trim_start_matches('\\')).starts_with(quotes);
            if from == start || touches || text[start..from].contains(['(', '`']) {
                from = unclear_end(text, start, quote, end).max(from);
            }
            let string = (end, quote);
            let to = match line.runs_on(text, found..from, string, pair_follows) {
                Some(to) => to,
                None if ran_on(bytes, start..from, end) => line.unclear(text, found..from, string),
                None => from,
            };
            from = unticked(start, to);
            if from == start {
                break;
            }
            if from > end {
                end = out.close(from);
            }
            out.hide(start..from);
        }
    }
}

/// Masks every bearer token after the word `bearer`.
fn mask_bearer(out: &mut Masked<'_, '_>) {
    let text = out.text;
    // `line_end` is kept between tokens, so a long line is searched for its end once.
    let (mut from, mut line, mut line_end) = (0, LineBreak::new(out.matcher), 0);
    while let Some(found) = find_bearer(text, from) {
        let gap_end = scan_until(text, found + 6, |c| !is_space(c));
        from = found + 1;
        if gap_end == found + 6 {
            continue;
        }
        let held = out.quote(gap_end);
        let mut token_end = bare_value_end(text, gap_end, held, is_space);
        // Outside a string a `"` on the word's line may open the token, as in `Bearer "x"`,
        // `Bearer Some("x")` and `Bearer token="x"`, and three in a row close at the next three.
        // One that doesn't close leaves its end unclear.
        let read = &text[gap_end..token_end];
        let prefix = |c: char| c.is_ascii_alphabetic();
        let wrapper = read.strip_suffix(prefix).unwrap_or(read);
        if held == InQuote::Outside
            && text[token_end..].starts_with('"')
            && (wrapper.is_empty() || wrapper.ends_with(['(', '=']))
            && !text[found..gap_end].contains(['\n', '\r'])
        {
            let tripled = text[token_end..].starts_with("\"\"\"");
            let mut close = if tripled {
                None
            } else {
                quoted_value_end(text, token_end, false, &mut out.open.ahead)
            };
            if close.is_none() && line_end < token_end {
                line_end = line_break(text, token_end, text.len());
            }
            if tripled && let Some(rest) = text.get(token_end + 3..line_end) {
                close = rest.find("\"\"\"").map(|at| token_end + 6 + at);
            }
            let end = close.map_or(line_end, |close| scan_until(text, close, is_space));
            if text[token_end..end].contains(char::is_alphanumeric) {
                token_end = end;
            }
        }
        // A `'` that opened before the word closes after the token, as in `b'Bearer abc')`. A
        // letter or digit after either quote's close leaves the token's end unclear.
        let opened = text[..found].chars().next_back();
        if let Some(quote) = opened.filter(|c| matches!(c, '"' | '\''))
            && let Some((token, marks)) = text[gap_end..token_end].rsplit_once(quote)
        {
            if marks.contains(char::is_alphanumeric) {
                let string = (out.close(gap_end), out.quote(gap_end));
                token_end = line.unclear(text, gap_end..token_end, string);
            } else if quote == '\'' {
                token_end = gap_end + token.trim_end_matches('\\').len();
            }
        }
        let token = gap_end..token_end;
        let read = &text[token.clone()];
        // A separator on its own makes a pair, whose value its own pass masks.
        if matches!(read, "" | "=" | ":" | "=>" | ":=") {
            continue;
        }
        from = token_end;
        out.hide(token);
    }
}

/// Masks the credential after a scheme that opens any header's value,
/// as in `X-Upstream: Basic dXNl...`. The scheme stays.
fn mask_header_schemes(out: &mut Masked<'_, '_>) {
    let text = out.text;
    let bytes = text.as_bytes();
    for colon in memchr::memchr_iter(b':', bytes) {
        let keyed = colon
            .checked_sub(1)
            .is_some_and(|i| bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_'));
        if colon < out.copied || !keyed {
            continue;
        }
        let mut from = colon + 1;
        while matches!(bytes.get(from), Some(b' ' | b'\t')) {
            from += 1;
        }
        match bytes.get(from) {
            // A blank past ASCII, such as U+00A0, may come before the scheme too.
            Some(&b) if !b.is_ascii() => from = scan_until(text, from, |c| !is_blank(c)),
            Some(&b) if opens_scheme(b) => {}
            _ => continue,
        }
        if let Some((start, end)) = scheme_credential(text, from) {
            out.hide(start..end);
        }
    }
}

/// Where the credential after one of the [`AUTH_SCHEMES`] at `from` starts
/// and ends, on the scheme's line and inside any quotes.
///
/// The credential is a token68 of 8 bytes or more, ended by white space,
/// punctuation or the text's end, with two of lower case, upper case and
/// digits in it after its first byte, so `Basic tier`, `Token required` and
/// `Basic Enterprise` hold none.
fn scheme_credential(text: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'-';
    let scheme_end = from + bytes.get(from..)?.iter().take_while(|b| word(b)).count();
    if scheme_end == from || !is_auth_scheme(&text[from..scheme_end]) {
        return None;
    }
    let gap = scan_until(text, scheme_end, |c| !is_blank(c));
    let start = scan_until(text, gap, |c| !matches!(c, '"' | '\'' | '\\'));
    let token68 = |b: &u8| b.is_ascii_alphanumeric() || b"-._~+/".contains(b);
    let mut end = start + bytes[start..].iter().take_while(|b| token68(b)).count();
    let held = bytes.get(start + 1..end).unwrap_or_default();
    let held = held.iter().fold(0_u8, |held, b| match b {
        b'a'..=b'z' => held | 1,
        b'A'..=b'Z' => held | 2,
        b'0'..=b'9' => held | 4,
        _ => held,
    });
    let len = end - start;
    while bytes.get(end) == Some(&b'=') {
        end += 1;
    }
    // A `\"` closes a string held inside a JSON string.
    let ended = text[end..].starts_with("\\\"")
        || text[end..].chars().next().is_none_or(|c| {
            c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')' | ']' | '}')
        });
    (gap > scheme_end && ended && len >= 8 && held.count_ones() >= 2).then_some((start, end))
}

/// The credential of a `value` that, less the ASCII space around it, is one of
/// the [`AUTH_SCHEMES`] and a credential as [`scheme_credential`] reads one, and
/// nothing more.
fn whole_credential(value: &[u8]) -> Option<&str> {
    let value = value.trim_ascii();
    // A scheme, a blank and 8 bytes of credential at the least.
    if value.len() < SCHEME_SHAPE.1 + 9 || !opens_scheme(value[0]) {
        return None;
    }
    // The first word is checked alone first, so most values cost a few bytes.
    let scheme = value
        .iter()
        .take(32)
        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'-')
        .count();
    if !std::str::from_utf8(&value[..scheme]).is_ok_and(is_auth_scheme) {
        return None;
    }
    let value = std::str::from_utf8(value).ok()?;
    let (start, end) = scheme_credential(value, 0)?;
    matches!(&value[end..], "" | "\"" | "'").then(|| &value[start..end])
}

/// Whether `value` is one [`whole_credential`] reads.
pub(crate) fn is_scheme_credential(value: &[u8]) -> bool {
    whole_credential(value).is_some()
}

/// The credential [`whole_credential`] reads in `value`, else `value`: what a
/// keyed token hashes, so `Basic dXNl...` hashes as `dXNl...` does in every
/// layer.
fn scheme_secret(value: &str) -> &str {
    whole_credential(value.as_bytes()).unwrap_or(value)
}

/// [`scheme_secret`] for bytes, kept out of line of the FIELD layer.
#[inline(never)]
pub(crate) fn scheme_secret_bytes(value: &[u8]) -> &[u8] {
    whole_credential(value).map_or(value, str::as_bytes)
}

/// The next `bearer`, in any case, at or after `from` with no word character
/// before it.
fn find_bearer(text: &str, from: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    memchr::memchr2_iter(b'b', b'B', bytes.get(from..)?)
        .map(|found| from + found)
        .find(|&i| {
            text.get(i..i + 6)
                .is_some_and(|w| w.eq_ignore_ascii_case("bearer"))
                && !text[..i].ends_with(is_word_char)
        })
}

/// Where the name of the next command-line flag at or after `from` starts:
/// one or two `-`, or one of PowerShell's dashes U+2013, U+2014 and U+2015,
/// at the start of the text or after white space, a quote, `(` or `[`, then
/// a letter.
fn next_flag(bytes: &[u8], from: usize) -> Option<usize> {
    memchr::memchr2_iter(b'-', 0xE2, bytes.get(from..)?)
        .map(|found| from + found)
        .find_map(|dash| {
            // The byte test runs first, so a curly quote's 0xE2 costs no decode.
            let name = flag_name_start(bytes, dash)?;
            let opens = dash.checked_sub(1).is_none_or(|i| {
                b" \t\r\n\"'([".contains(&bytes[i])
                    || (bytes[i] >= 0x80 && wide_blank_before(bytes, dash))
            });
            opens.then_some(name)
        })
}

/// The verdict on a flag's `name`: the credential rules' own, else theirs on
/// the `pass` term it is a prefix of, as PowerShell reads `-Passw` as
/// `-Password`, else on the `pass` or `pw` it ends with. Free text has no
/// command around a flag, so other prefixes, as `-conn` of `connection_string`
/// in `openssl s_client -connect host:443`, name nothing here.
fn flag_verdict(matcher: &CredentialMatcher, name: &str, spellings: &mut Spellings) -> NameMatch {
    let found = matcher.name_match(name, "", spellings);
    if found != NameMatch::None {
        return found;
    }
    let term = matcher
        .prefix_term(name)
        .filter(|term| term.starts_with("pass"));
    match term.or_else(|| super::pass_suffix(name)) {
        Some(end) => matcher.name_match(end, "", spellings),
        None => found,
    }
}

/// The span of the string after a flag that is a whole `"`-quoted element of
/// a JSON array, as `secret` is in `["mysql","--password","secret"]`: a `[`
/// or `,` before the flag's string, and a `,` or `]` after the value's, with
/// JSON white space between. `None` anywhere else, as in an object.
fn listed_value(bytes: &[u8], name_start: usize, name_end: usize) -> Option<(usize, usize)> {
    let open = name_start
        - bytes[..name_start]
            .iter()
            .rev()
            .take_while(|&&b| b == b'-')
            .count();
    let before = bytes[..open.checked_sub(1)?]
        .iter()
        .rev()
        .find(|&&b| !json_space(b));
    if bytes.get(open.checked_sub(1)?) != Some(&b'"')
        || !matches!(before, Some(b'[' | b','))
        || bytes.get(name_end) != Some(&b'"')
    {
        return None;
    }
    let mut at = skip_space(bytes, name_end + 1);
    if bytes.get(at) != Some(&b',') {
        return None;
    }
    at = skip_space(bytes, at + 1);
    if bytes.get(at) != Some(&b'"') {
        return None;
    }
    let start = at + 1;
    let mut end = start;
    loop {
        match *bytes.get(end)? {
            b'"' => break,
            b'\\' => end += 2,
            b'\n' | b'\r' => return None,
            _ => end += 1,
        }
    }
    let after = bytes.get(skip_space(bytes, end + 1));
    (end > start && matches!(after, Some(b',' | b']'))).then_some((start, end))
}

/// Whether the character ending at `at` is a blank past ASCII, as a no-break
/// space is, which the value guard in [`mask_flags`] steps over too.
fn wide_blank_before(bytes: &[u8], at: usize) -> bool {
    (at.saturating_sub(4)..at)
        .find(|&i| bytes[i] & 0xC0 != 0x80)
        .and_then(|i| std::str::from_utf8(&bytes[i..at]).ok())
        .and_then(|s| s.chars().next_back())
        .is_some_and(is_blank)
}

/// Where the name of a flag whose dash starts at `dash` starts: past one or
/// two `-` or one PowerShell dash, at a letter. `None` when no flag starts
/// there, as at `-123`.
fn flag_name_start(bytes: &[u8], dash: usize) -> Option<usize> {
    let name = match bytes.get(dash)? {
        b'-' => dash + 1 + usize::from(bytes.get(dash + 1) == Some(&b'-')),
        _ if is_flag_dash(bytes, dash) => dash + 3,
        _ => return None,
    };
    let letter = bytes
        .get(name)
        .is_some_and(|&b| b.is_ascii_alphabetic() || b >= 0x80);
    letter.then_some(name)
}

/// Whether a flag dash starts at `at`: `-`, or U+2013, U+2014 or U+2015,
/// which PowerShell reads as `-`.
fn is_flag_dash(bytes: &[u8], at: usize) -> bool {
    matches!(
        bytes.get(at..),
        Some([b'-', ..] | [0xE2, 0x80, 0x93..=0x95, ..])
    )
}

/// Where a secret ending at `end` ends once a stray quote glued to it is
/// taken, with the word it joins on, as in `Zq0b1cde"Zq00a0a0`. The word is
/// letters, digits, `_`, `.` and `-`, opening with a letter or digit, up to a
/// blank, the end of the text, or the close of a `"` string holding a stray
/// `'`. The secret ends at `end` where the quote closes a string open before
/// it on its line, which starts at `line`, as `open` reads the text or as the
/// same quote just before `start` opens, where the word starts a pair or is a
/// scheme or `bearer`, and where a word without both letters and digits is
/// not the last in its string or line, since another pass may read a
/// credential after it.
pub(super) fn stray_quote_end(
    text: &[u8],
    open: &mut Open,
    line: usize,
    start: usize,
    end: usize,
) -> usize {
    let Some(&quote) = text.get(end).filter(|&&b| matches!(b, b'"' | b'\'')) else {
        return end;
    };
    let from = end + 1;
    if !text.get(from).is_some_and(u8::is_ascii_alphanumeric) {
        return end;
    }
    let before = text[line.min(start)..start].trim_ascii_end();
    if before.last() == Some(&quote) {
        return end;
    }
    let held_in = open.at(text, end).string;
    if held_in == Some(quote) {
        return end;
    }
    let word = text[from..]
        .iter()
        .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        .count();
    let after = from + word;
    let ends_word = |b: u8| json_space(b) || (b == b'"' && held_in == Some(b'"'));
    if text.get(after).is_some_and(|&b| !ends_word(b)) {
        return end;
    }
    let rest = &text[after..];
    let blank = rest
        .iter()
        .take_while(|&&b| b != b'\n' && b.is_ascii_whitespace());
    let next = rest.get(blank.count());
    let word = &text[from..after];
    let token = word.iter().any(u8::is_ascii_digit) && word.iter().any(u8::is_ascii_alphabetic);
    let last = next.is_none_or(|&b| b == b'\n' || held_in == Some(b));
    // The word's bytes are ASCII. A separator sits near it, so a long line is read once.
    let named = std::str::from_utf8(word)
        .is_ok_and(|w| is_auth_scheme(w) || w.eq_ignore_ascii_case("bearer"));
    let near = &text[from..text.len().min(after + QUOTED_KEY_MAX)];
    let near = near.split(|&b| b == b'\n').next().unwrap_or(near);
    let pair = near
        .utf8_chunks()
        .next()
        .is_some_and(|c| key_follows(c.valid()));
    if (token || last) && !pair && !named {
        after
    } else {
        end
    }
}

/// Where a value at `from` whose own end is unclear is masked to: the end of
/// its line, the close of the string `quote` says holds it, or `limit`.
fn unclear_end(text: &str, from: usize, quote: InQuote, limit: usize) -> usize {
    let bytes = text.as_bytes();
    let close = close_in(bytes, from..limit, quote);
    line_break(text, from, close.unwrap_or(limit).max(from))
}

/// The end of a flag's value at `from`, in a string closing at `limit`: its
/// closed quote or its bare word, and the end of the line where a quote in it
/// leaves the value's end unclear.
fn flag_value_end(
    text: &str,
    from: usize,
    quote: InQuote,
    limit: usize,
    ahead: &mut Ahead,
) -> usize {
    if from >= limit {
        return limit;
    }
    if ahead.spent(text.len()) {
        return unclear_end(text, from, quote, limit);
    }
    let bytes = text.as_bytes();
    let outside = quote == InQuote::Outside;
    let opens = |mark| text[from..].starts_with(mark);
    let smart = text[from..].starts_with(['\u{201d}', '\u{2019}', '\u{201b}']);
    let end = if smart || opens_typographic_quote(text, from) {
        closed_end(&text[..limit], from, ahead)
    } else if opens("'") || (outside && opens("\"")) {
        quoted_value_end(text, from, false, ahead)
    } else if quote != InQuote::Escaped && opens("\\\"") {
        quoted_end(text, from + 2, InQuote::Escaped, false, ahead)
    } else {
        let end = bare_value_end(text, from, quote, |c| is_space(c) || c == '\'');
        let stop = bytes.get(end).filter(|_| end > from && end < limit);
        let stray = outside && matches!(stop, Some(b'"' | b'\''));
        (!stray && !bytes[from..end].contains(&b'"')).then_some(end)
    };
    end.filter(|&end| end >= limit || end == from || !glued(&text[end..limit]))
        .unwrap_or_else(|| unclear_end(text, from, quote, limit))
        .min(limit)
}

/// Whether `after` a quote is more of the same value, past the quote that may
/// close what holds it.
fn glued(after: &str) -> bool {
    /// `text` less the backslashes of a quote it opens on.
    fn unescaped(text: &str) -> &str {
        let quote = text.trim_start_matches('\\');
        if quote.starts_with(['"', '\'']) {
            quote
        } else {
            text
        }
    }
    let rest = unescaped(after);
    let rest = unescaped(rest.strip_prefix(['"', '\'']).unwrap_or(rest));
    let ends = |c: char| is_space(c) || (c.is_ascii_punctuation() && !"\"'$+-/@%=_".contains(c));
    !rest.chars().next().is_none_or(ends)
}

/// The end of a bare value at `from` in the string `quote` says holds it: a
/// character `stop` takes, or the `"` closing that string. A `\"` inside a
/// `"` string is a quote in the value, and an unescaped `"` always ends it,
/// even where `quote` read a lone `\"` as opening a string. Outside any
/// string a `"` ends it, before the `\` that escapes it, unless
/// [`shell_escaped`] reads that `\"` as a shell's escaped quote in the value,
/// as in `abc\"hunter2`.
fn bare_value_end(text: &str, from: usize, quote: InQuote, stop: impl Fn(char) -> bool) -> usize {
    let bytes = text.as_bytes();
    let mut at = from;
    loop {
        let end = scan_until(text, at, |c| stop(c) || c == '"');
        if bytes.get(end) != Some(&b'"') {
            return end;
        }
        let run = backslash_run(&bytes[from..end]);
        match quote {
            InQuote::Outside if run % 2 == 1 && shell_escaped(&text[end + 1..]) => at = end + 1,
            InQuote::Outside => return end - usize::from(run > 0),
            InQuote::Plain | InQuote::Escaped if run.is_multiple_of(2) => return end,
            InQuote::Escaped if closes_inner_string(run) => return end - 1,
            InQuote::Plain | InQuote::Escaped => at = end + 1,
        }
    }
}

/// Whether a `\"` outside any string, `rest` after it, is a shell's escaped
/// quote: a letter or digit follows, which an escaped-JSON string's close
/// never has after it. A shell word with `\"` then punctuation in it ends
/// at that `\"`.
fn shell_escaped(rest: &str) -> bool {
    rest.chars().next().is_some_and(char::is_alphanumeric)
}

/// Masks the value after every command-line flag whose name `matcher` names a
/// credential, as in `--password hunter2` and `-api-key hunter2`.
///
/// The value is the next word after blanks, quoted, `\"` quoted or bare,
/// unless it is a flag itself, and ends where [`flag_value_end`] says. It ends
/// by the close of a string holding the flag, as [`Open::close`] finds it. After a
/// flag naming an authorization
/// header, or a value that is an authentication scheme, the next word is
/// masked too. Any other flag's argument is read on as text. A flag joined
/// to its value by `=` is a pair, masked as one.
fn mask_flags(out: &mut Masked<'_, '_>, matcher: &CredentialMatcher, spellings: &mut Spellings) {
    let (text, mask) = (out.text, out.mask);
    let bytes = text.as_bytes();
    let mut line = LineBreak::new(matcher);
    let mut from = 0;
    while let Some(name_start) = next_flag(bytes, from) {
        // Another flag's argument, as in `--cmd "--password x"`, is read as text.
        from = name_start;
        let name_end = scan_until(text, name_start, |c| !is_key_char(c));
        let value_start = scan_until(text, name_end, |c| !is_blank(c));
        // A flag that is a whole string of a list names the next string.
        if value_start == name_end
            && let Some((start, end)) = listed_value(bytes, name_start, name_end)
            && flag_name_start(bytes, start).is_none()
        {
            if flag_verdict(matcher, &text[name_start..name_end], spellings) == NameMatch::None {
                continue;
            }
            let cover = out.cover(start);
            from = end;
            if mask_end(text, start, mask, cover, |at| at) != Some(end) {
                out.write(start..end, start..end, cover, "");
            }
            continue;
        }
        if value_start == name_end
            || matches!(bytes.get(value_start), None | Some(b'\n' | b'\r'))
            || flag_name_start(bytes, value_start).is_some()
        {
            continue;
        }
        let limit = out.close(value_start);
        let cover = out.cover(value_start);
        let quote = out.quote(value_start);
        let cookie = ends_with_fold(&bytes[name_start..name_end], b"cookie");
        let next = next_pair(if cookie {
            Header::Cookie
        } else {
            Header::Plain
        });
        let mut word_end = |at: usize| {
            let end = flag_value_end(text, at, quote, limit, &mut out.open.ahead);
            let string = (limit, quote);
            if ran_on(bytes, at..end, limit) {
                return line.unclear(text, at..end, string);
            }
            let end = line.runs_on(text, at..end, string, next).unwrap_or(end);
            before_quote(bytes, at..end).end
        };
        if let Some(masked) = mask_end(text, value_start, mask, cover, &mut word_end) {
            from = masked;
            continue;
        }
        let found = flag_verdict(matcher, &text[name_start..name_end], spellings);
        if found == NameMatch::None {
            continue;
        }
        // A mask holding a space, with more of the value after it, is read whole.
        let past_mask = mask
            .token_at(&text[value_start..])
            .map_or(value_start, |len| (value_start + len).min(limit));
        let mut value_end = word_end(past_mask).max(past_mask);
        if value_end <= value_start
            || (found == NameMatch::Plural && is_number(&bytes[value_start..value_end]))
        {
            continue;
        }
        // A scheme, as after `--authorization`, takes the credentials after it.
        if header_of(spellings.spelled()) == Header::Authorization
            || is_auth_scheme(&text[value_start..value_end])
        {
            let next = scan_until(text, value_end, |c| !is_blank(c));
            if next > value_end && flag_name_start(bytes, next).is_none() {
                value_end = word_end(next).max(value_end);
            }
        }
        from = value_end;
        out.write(value_start..from, value_start..from, cover, "");
    }
}

/// The separator between a key and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Separator {
    /// `key: value` (JSON, YAML, headers, Python and Rust `Debug`).
    Colon,
    /// `key=value` (env, form data, TOML, INI, `tracing` text fields).
    Equals,
}

/// One `key<separator>` found in text.
#[derive(Debug, Clone, Copy)]
struct Head {
    /// Where the key starts.
    start: usize,
    /// Where the key ends.
    key_end: usize,
    /// Where the value starts, past the separator and the space around it.
    end: usize,
    /// Where the name compared with the terms sits: the whole key, or in
    /// `user[password]` the name in its last brackets.
    name: (usize, usize),
    /// Where the string a quoted key is read from starts, past its opening
    /// quote, when the key's own characters stop short of it, as `word` of
    /// `"pass!word":` does. Else `start`.
    quoted: usize,
    /// The key closes with `\"`, inside a JSON string.
    escaped: bool,
}

/// Where the quote opening the key at `head` starts, as the `"` of
/// `"password":` or the `\"` of `\"password\":` does, so what is open there
/// is what the pair sits in. The key's start for a key with no quotes of its
/// own, as in `msg="password: x"`.
fn key_open(text: &str, head: &Head) -> usize {
    let bytes = text.as_bytes();
    let Some(quote) = head.start.checked_sub(1).filter(|&at| bytes[at] == b'"') else {
        return head.start;
    };
    let run = backslash_run(&bytes[..quote]);
    let own = if head.escaped {
        !run.is_multiple_of(2)
    } else {
        run.is_multiple_of(2) && matches!(bytes.get(head.key_end), Some(b'"' | b'`'))
    };
    if own { quote - run } else { head.start }
}

/// What covers a list or object value after the key at `head`, its opening
/// quote at `open`: the mask in the quotes the key has, as the field path
/// writes the token, so `{"password":["x"]}` becomes
/// `{"password":"[MASK]"}` and a JSON line stays JSON.
fn key_cover(text: &str, head: &Head, open: usize) -> Cover {
    let single =
        text.as_bytes().get(head.key_end) == Some(&b'\'') && text[..head.start].ends_with('\'');
    match (head.escaped, open < head.start) {
        (true, true) => Cover::EscapedQuotedMask,
        (false, true) => Cover::QuotedMask,
        _ if single => Cover::SingleQuotedMask,
        _ => Cover::Mask,
    }
}

/// A character that can be part of a key in text: a letter or digit of any
/// script, a combining mark, a character that prints nothing, one of `_`, `.`
/// and `-`, or what an invalid UTF-8 sequence reads as, U+FFFD or a plane 15
/// private-use character.
fn is_key_char(c: char) -> bool {
    c.is_alphanumeric()
        || matches!(c, '_' | '.' | '-')
        || (!c.is_ascii()
            && (is_ignorable(c)
                || is_mark(c)
                || matches!(c, '\u{fffd}' | '\u{f0000}'..='\u{ffffd}')))
}

/// Each typographic quote that opens a string, and those that close it.
const TYPOGRAPHIC: [(char, &[char]); 13] = [
    ('\u{201c}', &['\u{201d}']),
    ('\u{2018}', &['\u{2019}']),
    ('\u{201e}', &['\u{201c}', '\u{201d}']),
    ('\u{201a}', &['\u{2018}', '\u{2019}']),
    ('\u{ab}', &['\u{bb}']),
    ('\u{bb}', &['\u{ab}']),
    ('\u{2039}', &['\u{203a}']),
    ('\u{203a}', &['\u{2039}']),
    ('\u{300c}', &['\u{300d}']),
    ('\u{300e}', &['\u{300f}']),
    // These open the value of a flag alone, as PowerShell reads them.
    ('\u{201d}', &['\u{201d}']),
    ('\u{2019}', &['\u{2019}']),
    ('\u{201b}', &['\u{2019}']),
];

/// The quotes that close a value opened with the typographic quote `open`.
fn typographic_closers(open: char) -> &'static [char] {
    let mut rows = TYPOGRAPHIC.iter().filter(|_| !open.is_ascii());
    rows.find(|row| row.0 == open).map_or(&[], |row| row.1)
}

/// Whether a run of quotes holds `c`, a backslash or a backtick that escapes one included.
const fn is_quote_mark(c: char) -> bool {
    matches!(c, '"' | '\'' | '`' | '\\')
}

/// A quote that may close a key or a value.
fn is_closing_quote(c: char) -> bool {
    matches!(c, '"' | '\'')
        || (!c.is_ascii() && TYPOGRAPHIC.iter().any(|(_, closers)| closers.contains(&c)))
}

/// Whether `open` opens a key that the closing quote `close` closes: the same
/// quote, or one [`TYPOGRAPHIC`] pairs with it.
fn pairs(open: char, close: char) -> bool {
    open == close || typographic_closers(open).contains(&close)
}

/// Whether the character at `from` opens a typographic-quoted value.
fn opens_typographic_quote(text: &str, from: usize) -> bool {
    text[from..].chars().next().is_some_and(|c| {
        !typographic_closers(c).is_empty() && !matches!(c, '\u{201d}' | '\u{2019}' | '\u{201b}')
    })
}

/// The end of the value the typographic quote at `from` opens and one of its
/// closers closes on the line.
fn closed_end(text: &str, from: usize, ahead: &mut Ahead) -> Option<usize> {
    let open = text[from..].chars().next()?;
    let body = from + open.len_utf8();
    let closers = typographic_closers(open);
    let found = text[body..].find(|c| c == '\n' || closers.contains(&c));
    ahead.read(found.unwrap_or(text.len() - body));
    let at = body + found?;
    let close = text[at..].chars().next().filter(|&c| c != '\n')?;
    Some(at + close.len_utf8())
}

/// How an unquoted value after a credential key reads on past its first word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header {
    /// It doesn't, unless it opens with an authentication scheme.
    Plain,
    /// It is a scheme and the credentials after it.
    Authorization,
    /// After a colon, it runs to the end of its line, cookie after cookie.
    Cookie,
}

/// How the value after a key spelled `spelled`, its words joined by `_` as
/// [`Spellings`] spells them, reads.
///
/// A name holding `authorization` or `authorisation` reads as an authorization header, and so
/// does `X-Auth` or `Proxy-Authentication`, a word joined to a last word
/// `auth` or `authentication`, or such a word before `header`, as in
/// `auth.header`. A bare `auth` reads as any other key, as it so often names
/// a method or an outcome. `Cookie`, `Cookies`, `Set-Cookie` and
/// `HTTP_COOKIE` read as a cookie header.
fn header_of(spelled: &str) -> Header {
    let (rest, last) = spelled.rsplit_once('_').unwrap_or(("", spelled));
    if matches!(last, "header" | "headers") {
        let named = rest.rsplit('_').next().unwrap_or(rest);
        if matches!(named, "auth" | "authentication") {
            return Header::Authorization;
        }
    }
    let cookie = spelled.strip_prefix("http_").unwrap_or(spelled);
    if matches!(cookie, "cookie" | "cookies" | "set_cookie" | "set_cookie_2") {
        return Header::Cookie;
    }
    // `AUTHORIZATIONheader` spells `authorizatio_nheader`, so the words are read joined.
    let holds = |joined: &str| joined.contains("authorization") || joined.contains("authorisation");
    let holds_authorization =
        holds(spelled) || (spelled.contains('_') && holds(&spelled.replace('_', "")));
    let auth_header = !rest.is_empty() && matches!(last, "auth" | "authentication");
    if holds_authorization || auth_header {
        Header::Authorization
    } else {
        Header::Plain
    }
}

/// The first letters of the [`AUTH_SCHEMES`], a bit each from `a`, and their
/// shortest and longest lengths, so most words are ruled out before a compare.
const SCHEME_SHAPE: (u32, usize, usize) = {
    let (mut initials, mut shortest, mut longest) = (0, usize::MAX, 0);
    let mut i = 0;
    while i < AUTH_SCHEMES.len() {
        let scheme = AUTH_SCHEMES[i].as_bytes();
        initials |= 1 << (scheme[0] - b'a');
        if scheme.len() < shortest {
            shortest = scheme.len();
        }
        if scheme.len() > longest {
            longest = scheme.len();
        }
        i += 1;
    }
    (initials, shortest, longest)
};

/// Whether `byte` is the first letter of one of the [`AUTH_SCHEMES`], in any case.
const fn opens_scheme(byte: u8) -> bool {
    let lower = byte.to_ascii_lowercase();
    lower.is_ascii_lowercase() && SCHEME_SHAPE.0 >> (lower - b'a') & 1 == 1
}

/// Whether `word` is one of the [`AUTH_SCHEMES`], in any case.
fn is_auth_scheme(word: &str) -> bool {
    let (_, shortest, longest) = SCHEME_SHAPE;
    (shortest..=longest).contains(&word.len())
        && opens_scheme(word.as_bytes()[0])
        && AUTH_SCHEMES
            .iter()
            .any(|scheme| word.eq_ignore_ascii_case(scheme))
}

/// The next key followed by `separator` that starts at or after `from`.
///
/// It finds each separator and reads the key back from it, the same key
/// [`separator_end`] reads forward to that separator.
fn next_head(text: &str, from: usize, separator: Separator) -> Option<Head> {
    let bytes = text.as_bytes();
    let byte = match separator {
        Separator::Colon => b':',
        Separator::Equals => b'=',
    };
    let mut search = from;
    // The other starts are the lead byte of a full-width form and the `%` of an escape.
    while let Some(found) = memchr::memchr3(byte, 0xEF, b'%', &bytes[search..]) {
        let at = search + found;
        search = at + 1;
        let Some(separator_bytes) = separator_len(bytes, at, separator) else {
            continue;
        };
        let before = &text[from..at];
        let spaced = match separator {
            Separator::Colon => before.trim_end_matches(is_colon_gap),
            Separator::Equals => before.trim_end_matches(is_gap),
        };
        let quote = spaced.chars().next_back().filter(|&c| is_closing_quote(c));
        let mut key_end = from + spaced.len() - quote.map_or(0, char::len_utf8);
        // `\"` closes a key in a JSON string held inside another, and `\\"` one at the top.
        let ascii = quote.filter(char::is_ascii);
        let escaped = ascii.map_or(0, |_| backslash_run(&bytes[from..key_end]));
        let escaped = Some(escaped).filter(|run| run % 2 == 1);
        let repeated = ascii.and_then(|_| repeated_close(&text[..from + spaced.len()]));
        key_end = match repeated.filter(|&run| run <= spaced.len()) {
            Some(run) => from + spaced.len() - run,
            None => {
                key_end - escaped.map_or(0, |run| if closes_inner_string(run) { run } else { 1 })
            }
        };
        // `%5D` reads back as the key `5D`, so brackets are tried first.
        let (start, name, quoted) =
            if let Some((start, name)) = bracketed(text, from, key_end, separator) {
                (start, name, start)
            } else {
                let start = key_end - key_len(text, from, key_end);
                let run = escaped.unwrap_or(0);
                let quoted = quote
                    .and_then(|quote| string_start(text, from, start, key_end, quote, run))
                    .unwrap_or(start);
                let (start, quoted) = if start == key_end && quoted == start {
                    let Some(start) = marked_key_start(text, from, start) else {
                        continue;
                    };
                    (start, start)
                } else {
                    (start, quoted)
                };
                (start, (start, key_end), quoted)
            };
        // A key cut off at `from` is the tail of a word, which is no key.
        if text[..start].chars().next_back().is_some_and(is_key_char)
            && !break_before(&text[..start])
        {
            continue;
        }
        if let Some(end) = separator_end(text, start, key_end, separator) {
            // Only a quote after the separator and its blanks can close a string the key sits in.
            let after = at + separator_bytes;
            let after = after
                + bytes[after..]
                    .iter()
                    .take_while(|&&b| matches!(b, b' ' | b'\t'))
                    .count();
            if quote.is_none()
                && may_be_quote(bytes.get(after))
                && in_quoted_key(text, from, start, after)
            {
                continue;
            }
            return Some(Head {
                start,
                key_end,
                end,
                name,
                quoted,
                escaped: escaped.is_some(),
            });
        }
    }
    None
}

/// The length of the quotes ending `text`, where they are more than one and the same ones open the
/// key they close, as in `""password""`.
fn repeated_close(text: &str) -> Option<usize> {
    let key = text.trim_end_matches(is_quote_mark);
    let run = &text[key.len()..];
    let more = run.contains('`') || run.matches(['"', '\'']).count() > 1;
    let opening = || key.trim_end_matches(|c| !is_quote_mark(c) && c != '\n');
    (more && opening().ends_with(run)).then_some(run.len())
}

/// Whether `byte`, straight after a separator, is a quote, the `\` of an
/// escaped one, or a byte past ASCII that may lead a typographic one.
const fn may_be_quote(byte: Option<&u8>) -> bool {
    matches!(byte, Some(&(b'"' | b'\'' | b'\\' | 0x80..)))
}

/// Whether the quote at `after`, straight after the separator of a key read
/// back to `start` with no quote of its own, closes a string opening before the
/// key, and a separator follows it, as the `"` after `password:` in
/// `"password:":` does. That string is the key, and the separator after the key
/// read is part of it. An opening `\"` has as many backslashes as the closing
/// one, else an opening quote has an even run.
#[cold]
#[inline(never)]
fn in_quoted_key(text: &str, from: usize, start: usize, after: usize) -> bool {
    let bytes = text.as_bytes();
    let close = after + bytes[after..].iter().take_while(|&&b| b == b'\\').count();
    let Some(quote) = text[close..]
        .chars()
        .next()
        .filter(|&c| is_closing_quote(c))
    else {
        return false;
    };
    let next = scan_until(text, close + quote.len_utf8(), |c| !is_gap(c));
    if separator_len(bytes, next, Separator::Colon)
        .or_else(|| separator_len(bytes, next, Separator::Equals))
        .is_none()
    {
        return false;
    }
    string_start(text, from, start, close, quote, close - after).is_some()
}

/// Whether `bytes` holds a `%5B` or `%5D`, which [`with_brackets`] reads as a bracket.
fn has_encoded_bracket(bytes: &[u8]) -> bool {
    memchr::memchr_iter(b'%', bytes).any(|at| {
        matches!(
            bytes.get(at + 1..at + 3),
            Some([b'5', b'b' | b'B' | b'd' | b'D'])
        )
    })
}

/// `name` with each `%5B` and `%5D` as the bracket it encodes.
fn with_brackets(name: &str) -> Cow<'_, str> {
    if !has_encoded_bracket(name.as_bytes()) {
        return Cow::Borrowed(name);
    }
    let codes = [("%5B", "["), ("%5b", "["), ("%5D", "]"), ("%5d", "]")];
    let decoded = |name: String, (code, bracket)| name.replace(code, bracket);
    Cow::Owned(codes.into_iter().fold(name.to_owned(), decoded))
}

/// The key ending in brackets at `key_end`, read back no further than `from`:
/// where it starts, and where the name compared with the terms sits.
///
/// `user[password]`, `user%5Bpassword%5D`, `params['password']` and
/// `[password]` compare `password`, the last bracketed name with a letter in
/// it, and `password[]` and `password[0]` compare the name before the
/// brackets, before `=` only: before a colon, as in syslog's `sshd[812]:`,
/// that is a program and its process. `None` when no brackets end the key.
fn bracketed(
    text: &str,
    from: usize,
    key_end: usize,
    separator: Separator,
) -> Option<(usize, (usize, usize))> {
    let before = |end: usize| &text[from..end];
    let mut end = key_end;
    let mut name = None;
    loop {
        let close = if before(end).ends_with(']') {
            1
        } else if ends_with_fold(before(end).as_bytes(), b"%5d") {
            3
        } else {
            break;
        };
        let inner_end = end - close;
        let quote = before(inner_end)
            .chars()
            .next_back()
            .filter(|&c| matches!(c, '\'' | '"'));
        let name_end = inner_end - quote.map_or(0, char::len_utf8);
        let mut name_start = name_end - key_len(text, from, name_end);
        // An encoded `%5B` reads back as a name starting `5B`.
        if text[name_start..name_end].len() >= 2
            && text.as_bytes()[name_start..name_start + 2].eq_ignore_ascii_case(b"5b")
            && before(name_start).ends_with('%')
        {
            name_start += 2;
        }
        let mut open_end = name_start;
        if let Some(quote) = quote {
            if !before(open_end).ends_with(quote) {
                return None;
            }
            open_end -= quote.len_utf8();
        }
        let open = if before(open_end).ends_with('[') {
            1
        } else if ends_with_fold(before(open_end).as_bytes(), b"%5b") {
            3
        } else {
            return None;
        };
        if name.is_none() && text[name_start..name_end].chars().any(char::is_alphabetic) {
            name = Some((name_start, name_end));
        }
        end = open_end - open;
    }
    if end == key_end || (name.is_none() && separator == Separator::Colon) {
        return None;
    }
    let start = end - key_len(text, from, end);
    let name = name.or_else(|| (start < end).then_some((start, end)))?;
    Some((start, name))
}

/// The end of a cookie header's pairs at `from`: the end of the line, the
/// close `limit` of a string holding the header, a `\"` that closes a
/// string inside a JSON string, before its `\`, or a [`written_break`].
///
/// A `"` or `\"` after a pair's `=` and any spaces or tabs opens a quoted
/// value, read to its close, or to the end of the line or `limit` when it
/// doesn't close first. `enclosed` is what the header is in.
fn cookie_end(
    text: &str,
    from: usize,
    limit: usize,
    enclosed: Enclosed,
    ahead: &mut Ahead,
) -> usize {
    static STOPS: ByteClass = ByteClass::new(1 << b'"' | 1 << b'\n' | 1 << b'\r' | 1 << b'\\');
    let bytes = &text.as_bytes()[..limit];
    let held = enclosed.quote;
    let mut at = from;
    loop {
        let quote = at + STOPS.until(&bytes[at..]);
        match bytes.get(quote) {
            None => return limit,
            Some(b'"') => {}
            Some(b'\\') => {
                at = quote + bytes[quote..].iter().take_while(|&&b| b == b'\\').count();
                if matches!(bytes.get(at), Some(b'n' | b'r' | b't'))
                    && let Some(broke) = written_break(text, from, at, enclosed)
                {
                    return broke;
                }
                continue;
            }
            Some(_) => return quote,
        }
        let run = backslash_run(&bytes[from..quote]);
        let after_equals = bytes[from..quote - run]
            .iter()
            .rev()
            .find(|b| !matches!(b, b' ' | b'\t'))
            == Some(&b'=');
        let close = match run {
            0 if after_equals => quoted_value_end(text, quote, false, ahead),
            1 if after_equals => quoted_end(text, quote + 1, InQuote::Escaped, false, ahead),
            _ if run > 0 && after_equals => None,
            // In a `"` string no `\"` string is open, so this one is the cookie's own.
            _ if held != InQuote::Plain && closes_inner_string(run) => return quote - 1,
            _ => Some(quote + 1),
        };
        match close.filter(|&close| close <= limit) {
            Some(close) => at = close,
            None => return line_break(text, quote, limit),
        }
    }
}

/// Where a bare value from `from`, in a string, is cut at the `n`, `r` or `t` at `at`: the start
/// of its escape, when the next pair follows it. Base64 padding is no pair.
fn written_break(text: &str, from: usize, at: usize, enclosed: Enclosed) -> Option<usize> {
    let run = backslash_run(&text.as_bytes()[from..at]);
    let twice = enclosed.inner() && escaped_when_decoded(run);
    if !enclosed.quoted() || (run.is_multiple_of(2) && !twice) {
        return None;
    }
    let next = &text[at + 1..];
    let after = next.trim_start_matches(is_key_char);
    (!matches!(after.as_bytes(), [b'='] | [b'=', b'"' | b'\\', ..]) && key_follows(next))
        .then(|| at - 1 - usize::from(run.is_multiple_of(2)))
}

/// Where the value starts when `separator` follows the key at `start..key_end`.
fn separator_end(text: &str, start: usize, key_end: usize, separator: Separator) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = key_end;
    let marks = bytes[at..]
        .iter()
        .take_while(|&&b| is_quote_mark(char::from(b)));
    let quotes = &text[at..at + marks.count()];
    // A value that is itself a key reads as an empty one at its close.
    if quotes.ends_with(['"', '\''])
        && (start == key_end || repeated_close(&text[..at + quotes.len()]).is_some())
    {
        at += quotes.len();
    } else if let Some(quote) = escaped_quote(&bytes[at..]) {
        at += quote;
    } else if let Some(quote) = text[at..].chars().next().filter(|&c| is_closing_quote(c)) {
        at += quote.len_utf8();
    }
    match separator {
        Separator::Colon => {
            at = scan_until(text, at, |c| !is_colon_gap(c));
            let len = separator_len(bytes, at, separator)?;
            // A key after `::` ends a path, such as the log target `app::auth:`, and is never a key.
            if start >= 2 && &bytes[start - 2..start] == b"::" {
                return None;
            }
            let mut after = at + len;
            // `key::value` separates with both colons, `key := value` with `:=` and BNF's `key ::= value` with `::=`.
            if len == 1 && bytes[after..].starts_with(b":=") {
                after += 2;
            } else if len == 1 && matches!(bytes.get(after), Some(b':' | b'=')) {
                after += 1;
            }
            Some(scan_until(text, after, |c| !is_colon_gap(c)))
        }
        Separator::Equals => {
            at = scan_until(text, at, |c| !is_gap(c));
            let len = separator_len(bytes, at, separator)?;
            let mut after = at + len;
            if len == 1 {
                // `==` compares. `=>` separates a key from its value as a hash rocket does,
                // unless the key is a quoted value an earlier `=>` points at.
                match bytes.get(after) {
                    Some(b'=') => return None,
                    Some(b'>') if follows_rocket(&text[..start]) => return None,
                    Some(b'>') => after += 1,
                    _ => {}
                }
            }
            Some(scan_until(text, after, |c| !is_gap(c)))
        }
    }
}

/// Whether `before` ends in a quote, and before that, past blanks and
/// quotes, in `=>`. A bare word after `=>` is a key, so a junk `x=>` before
/// `passwd => p4ss` doesn't hide the pair.
fn follows_rocket(before: &str) -> bool {
    before.strip_suffix(is_closing_quote).is_some_and(|before| {
        before
            .trim_end_matches(|c| is_gap(c) || is_closing_quote(c))
            .ends_with("=>")
    })
}

/// How many bytes the `separator` starting at `at` takes, or `None` when none starts there.
///
/// Besides ASCII `:` and `=`, a separator may be written full-width (U+FF1A,
/// U+FF1D) or URL-encoded once or twice (`%3A`, `%253D`).
fn separator_len(bytes: &[u8], at: usize, separator: Separator) -> Option<usize> {
    let rest = bytes.get(at..)?;
    match separator {
        Separator::Colon => match rest {
            [b':', ..] => Some(1),
            [0xEF, 0xBC, 0x9A, ..] | [b'%', b'3', b'A' | b'a', ..] => Some(3),
            [b'%', b'2', b'5', b'3', b'A' | b'a', ..] => Some(5),
            _ => None,
        },
        Separator::Equals => match rest {
            [b'=', ..] => Some(1),
            [0xEF, 0xBC, 0x9D, ..] | [b'%', b'3', b'D' | b'd', ..] => Some(3),
            [b'%', b'2', b'5', b'3', b'D' | b'd', ..] => Some(5),
            _ => None,
        },
    }
}

/// The bytes of the key that ends `text[from..end]`: key characters, read from
/// the end, stopping after an escape of a character no key holds.
fn key_len(text: &str, from: usize, end: usize) -> usize {
    let before = &text[from..end];
    let mut start = end;
    for c in before.chars().rev() {
        if !is_key_char(c) || break_before(&text[..start]) {
            break;
        }
        start -= c.len_utf8();
    }
    end - start
}

/// The most ASCII marks [`marked_key_start`] reads at the end of a bare key.
const KEY_MARKS_MAX: usize = 4;

/// Where a key starts that ends at `end` in ASCII punctuation, as `password!`
/// of `password!=` and `password !` of `password != x` do, or `None` when no
/// key character comes before the marks. A quote, `,`, `;`, `&`, `/`, a bracket
/// and a separator are no marks, so the argument `auth` of `pam_unix(sshd:auth):`,
/// the process of `sshd[812]:` and the path `/api/token/:` are no keys. Nor is a
/// word before a `\` that ends the marks, as `C:\secret\:` has.
fn marked_key_start(text: &str, from: usize, end: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if end > from && bytes[end - 1] == b'\\' {
        return None;
    }
    let marks = bytes[from..end]
        .iter()
        .rev()
        .take(KEY_MARKS_MAX)
        .take_while(|&&b| {
            b.is_ascii_punctuation()
                && !matches!(
                    b,
                    b'"' | b'\''
                        | b'`'
                        | b','
                        | b';'
                        | b'&'
                        | b'/'
                        | b'('
                        | b')'
                        | b'['
                        | b']'
                        | b'{'
                        | b'}'
                        | b'<'
                        | b'>'
                        | b':'
                        | b'='
                )
        })
        .count();
    if marks == 0 {
        return None;
    }
    let word_end = from + text[from..end - marks].trim_end_matches(is_gap).len();
    let word = key_len(text, from, word_end);
    (word > 0).then_some(word_end - word)
}

/// The longest quoted key [`string_start`] reads back, in bytes.
const QUOTED_KEY_MAX: usize = 256;

/// Where the string that `quote` closes at `close`, after `run` backslashes,
/// starts, past its opening quote, read back from `end` on its line.
///
/// An opening `\"` has as many backslashes as an odd `run`, else an opening
/// quote has an even run, so `\"` inside the string is skipped. A typographic
/// quote opens with one [`pairs`] closes with it.
fn string_start(
    text: &str,
    from: usize,
    end: usize,
    close: usize,
    quote: char,
    run: usize,
) -> Option<usize> {
    let floor = text.ceil_char_boundary(from.max(close.saturating_sub(QUOTED_KEY_MAX)));
    let before = text.get(floor..end)?;
    if !quote.is_ascii() {
        let opens = |c| pairs(c, quote);
        let (i, c) = before
            .char_indices()
            .rfind(|&(_, c)| matches!(c, '\n' | '\r') || opens(c))?;
        return opens(c).then_some(floor + i + c.len_utf8());
    }
    let quote = u8::try_from(quote).ok()?;
    let mut before = before.as_bytes();
    // Most keys start straight after their opening quote.
    if run == 0 && matches!(before, [.., slash, last] if *last == quote && *slash != b'\\') {
        return Some(end);
    }
    while let Some(at) = memchr::memrchr3(quote, b'\n', b'\r', before)
        && before[at] == quote
    {
        let open = backslash_run(&text.as_bytes()[from..floor + at]);
        if open == run || (run.is_multiple_of(2) && open.is_multiple_of(2)) {
            return Some(floor + at + 1);
        }
        before = &before[..at];
    }
    None
}

/// Whether `text` ends with the escape of a character no key holds, such as the
/// `%3A` of `cfg%3Apassword`, a `\x0a` or a `\u000a`, so a key starts after it.
fn break_before(text: &str) -> bool {
    let [rest @ .., hi, lo] = text.as_bytes() else {
        return false;
    };
    let escaped = match rest.last() {
        Some(b'%') => true,
        Some(b'5') => rest.ends_with(b"%25"),
        Some(b'x') => rest.ends_with(b"\\x"),
        Some(b'0') => rest.ends_with(b"\\u00"),
        _ => false,
    };
    escaped && pair(&[*hi, *lo]).is_some_and(|b| b.is_ascii() && !is_key_char(char::from(b)))
}

/// Whether the letter at `at` is the one of a `\b`, `\f`, `\n`, `\r` or `\t`.
fn is_escape_letter(text: &str, at: usize) -> bool {
    matches!(
        text.as_bytes().get(..=at),
        Some([.., b'\\', b'b' | b'f' | b'n' | b'r' | b't'])
    )
}

/// What after a doubled or ticked quote may start the next pair or close a container.
const RUN_OUT_STOPS: &[u8] = b"=:,;}]";

/// Where a value whose quote at `first` may be doubled or escaped ends when
/// reading on runs out at `at`, a line break, the end of the text or the
/// close of the string holding it: at `at`, short of a `\r` before it, unless
/// what lies between them may start the next pair or close a container,
/// which keeps `first`.
fn run_out_end(text: &str, first: usize, at: usize) -> usize {
    let bytes = text.as_bytes();
    if bytes[first..at].iter().any(|b| RUN_OUT_STOPS.contains(b)) {
        return first;
    }
    at - usize::from(at > first && bytes[at - 1] == b'\r')
}

/// Whether the character at `at` can follow a value's closing quote: the end
/// of the text, a space, or a character that ends a value or a string.
fn ends_value(text: &str, at: usize) -> bool {
    let mut rest = text.get(at..).unwrap_or_default().chars();
    rest.next().is_none_or(|c| {
        is_space(c)
            || matches!(
                c,
                ',' | ';' | ')' | '}' | ']' | '&' | '|' | '>' | '"' | '\''
            )
            || (c == '\\' && matches!(rest.next(), Some('"' | 'n' | 'r' | 't')))
    })
}

/// Whether the quote at `at` follows `=`, `:`, `,` or `;`, blanks aside, so
/// it opens a value rather than closing one.
fn opens_value(text: &str, at: usize) -> bool {
    text.as_bytes()[..at]
        .iter()
        .rev()
        .find(|&&b| !matches!(b, b' ' | b'\t'))
        .is_some_and(|b| matches!(b, b'=' | b':' | b',' | b';'))
}

/// Whether a blank is just before `at`, as before a quote that opens the next
/// argument of a command line.
fn after_blank(text: &str, at: usize) -> bool {
    matches!(text.as_bytes()[..at].last(), Some(b' ' | b'\t'))
}

/// The end of the quoted value opening at `from`: its first quote no `\` escapes, else its next quote.
///
/// The fallback keeps a value whose escape swallows its closing quote, as in
/// `"abc\"`, from masking less than a reading that ignores escapes. `None` when
/// no quote follows, or when `multiline` is false and a line ends first.
fn quoted_value_end(text: &str, from: usize, multiline: bool, ahead: &mut Ahead) -> Option<usize> {
    quoted_end(text, from + 1, InQuote::Plain, multiline, ahead).or_else(|| {
        let (bytes, body) = (text.as_bytes(), from + 1);
        let line = if multiline { bytes[from] } else { b'\n' };
        let close = body + memchr::memchr2(bytes[from], line, &bytes[body..])?;
        (bytes[close] == bytes[from]).then_some(close + 1)
    })
}

/// Whether the character after `run` backslashes in a JSON string is escaped
/// once the string is decoded: every `\\` decodes to one `\`, so `\\&` is the
/// escaped `\&` and `\\\\&` a `\` and a bare `&`.
const fn escaped_when_decoded(run: usize) -> bool {
    (run / 2) % 2 == 1
}

/// Whether a `"` after `run` backslashes closes a string inside a JSON
/// string. Read inside the outer string, `\"` closes it and `\\\"` is a quote
/// inside it, so the runs that close number 1, 5, 9 and so on.
const fn closes_inner_string(run: usize) -> bool {
    run % 2 == 1 && !escaped_when_decoded(run)
}

/// The length of the `\"` or `\'` at the start of `bytes`, its backslashes as
/// [`closes_inner_string`] reads them.
fn escaped_quote(bytes: &[u8]) -> Option<usize> {
    let run = bytes.iter().take_while(|&&b| b == b'\\').count();
    (closes_inner_string(run) && matches!(bytes.get(run), Some(b'"' | b'\''))).then_some(run + 1)
}

/// Whether the character at `at`, not a `"`, a `\` or a line break, is escaped once
/// the string `enclosed` says the pair sits in is decoded, so it ends no
/// value, as the `&` of `password=abc\\&x` inside a JSON string doesn't.
fn escaped_in_string(text: &str, at: usize, enclosed: Enclosed) -> bool {
    let bytes = text.as_bytes();
    enclosed.quoted()
        && matches!(bytes.get(at), Some(&b) if !matches!(b, b'"' | b'\\' | b'\n' | b'\r'))
        && escaped_when_decoded(backslash_run(&bytes[..at]))
}

/// How a `'` after a letter or digit reads in a wrapped value.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AfterWord {
    /// It opens a string, as in `(v1'pass)word')`.
    Quote,
    /// It opens none, as in `Some(it's)`.
    Apostrophe,
}

/// Where a value ends at the first `"` in `range` that closes the string
/// `quote` names or the one it sits in: at that quote, or at the `\` of a
/// `\"` closing a `\"` string. `None` outside any string.
fn close_in(bytes: &[u8], range: Range<usize>, quote: InQuote) -> Option<usize> {
    if quote == InQuote::Outside {
        return None;
    }
    let mut quotes = memchr::memchr_iter(b'"', &bytes[range.clone()]);
    quotes.find_map(|i| {
        let run = backslash_run(&bytes[..range.start + i]);
        let inner = quote == InQuote::Escaped && closes_inner_string(run);
        (inner || run.is_multiple_of(2)).then(|| range.start + i - run % 2)
    })
}

/// The end of the quoted string whose characters start at `start`, its quote
/// read as `form` writes one: a `"` or `'`, or the `\"` of a string inside a
/// JSON string. A closing quote written twice inside the value, or a `"` after
/// a backtick no `\` escapes, is a quote inside the string, unless reading on
/// reaches a quote that opens the next value, by [`closed_or_first`]. Reading
/// on to a line break, the end of the text or the close of the string holding
/// this one takes the value there, as [`run_out_end`] says.
///
/// `None` when it never closes, or when `multiline` is false and a line ends first.
fn quoted_end(
    text: &str,
    start: usize,
    form: InQuote,
    multiline: bool,
    ahead: &mut Ahead,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let mark = bytes[start - 1];
    let escape = usize::from(form == InQuote::Escaped);
    let (mut at, mut first) = (start, None);
    while let Some(found) = memchr::memchr2(mark, b'\n', &bytes[at..]) {
        let quote = at + found;
        ahead.read(found + 1);
        at = quote + 1;
        if bytes[quote] == b'\n' {
            if multiline && first.is_none() {
                continue;
            }
            return first.map(|first| run_out_end(text, first, quote));
        }
        let run = backslash_run(&bytes[start..quote]);
        if !form.closes(run) {
            if let Some(first) = first
                && let Some(close) = close_in(bytes, quote..at, InQuote::Plain)
            {
                return Some(run_out_end(text, first, close));
            }
            continue;
        }
        let opener = quote - run * escape;
        let second = at + bytes[at..].iter().take_while(|&&b| b == b'\\').count();
        let doubled = opener > start && second == at + escape && bytes.get(second) == Some(&mark);
        let ticked = opener > start
            && mark == b'"'
            && bytes[opener - 1] == b'`'
            && backslash_run(&bytes[start..opener - 1]).is_multiple_of(2);
        if !doubled && !ticked {
            return Some(closed_or_first(text, first, opener, at));
        }
        first.get_or_insert(at);
        if !ticked {
            at = second + 1;
        }
    }
    ahead.read(text.len() - at);
    first.map(|first| run_out_end(text, first, text.len()))
}

/// The end of a value a quote at `opener` closes, ending at `end`, or `first`,
/// the end of an earlier quote read as one inside it, where this one opens
/// the next value.
fn closed_or_first(text: &str, first: Option<usize>, opener: usize, end: usize) -> usize {
    let opens = opens_value(text, opener) || after_blank(text, opener) || !ends_value(text, end);
    first.filter(|_| opens).unwrap_or(end)
}

/// The last `quote` in `text` that no backslash escapes, so a string can close at it.
fn last_closable(text: &str, quote: u8) -> Option<usize> {
    let bytes = text.as_bytes();
    memchr::memrchr_iter(quote, bytes).find(|&at| backslash_run(&bytes[..at]).is_multiple_of(2))
}

/// The end of the digit groups after `from`, as in `+61 412 345 678`, each a blank, an optional `(` or `+`, a digit, then characters up to where `stop` holds of the text from there.
///
/// A digit is any [`char::is_numeric`] character, so groups of Arabic-Indic or
/// full-width digits run on as ASCII ones do. Returns the last end `takes`
/// holds for, the first asked about being `from` itself.
fn digit_groups_end(
    text: &str,
    from: usize,
    mut stop: impl FnMut(&str) -> bool,
    takes: impl Fn(usize) -> bool,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut end = Some(from).filter(|&at| takes(at));
    let mut at = from;
    while let Some(blank) = text[at..].chars().next().filter(|&c| is_blank(c)) {
        let mut next = at + blank.len_utf8();
        if matches!(bytes.get(next), Some(b'(' | b'+')) {
            next += 1;
        }
        let Some(digit) = text[next..].chars().next().filter(|c| c.is_numeric()) else {
            break;
        };
        let start = next + digit.len_utf8();
        at = text[start..]
            .char_indices()
            .find(|&(i, _)| stop(&text[start + i..]))
            .map_or(text.len(), |(i, _)| start + i);
        end = Some(at).filter(|&at| takes(at)).or(end);
    }
    end
}

/// Whether the escaped character at `at` is a `"` that closes the `\"` string
/// `enclosed` says the pair sits in, as the second `\"` of
/// `msg=\"bad password: x\"` inside a JSON string does, by
/// [`closes_inner_string`]. Any other `\"`, `\\\"` included, is part of the
/// value.
fn escaped_close(text: &str, at: usize, enclosed: Enclosed) -> bool {
    let bytes = text.as_bytes();
    matches!(enclosed.quote, InQuote::Escaped)
        && bytes.get(at) == Some(&b'"')
        && closes_inner_string(backslash_run(&bytes[..at]))
}

/// A character that ends an unquoted value after a colon.
fn ends_colon_value(c: char) -> bool {
    is_space(c) || matches!(c, ',' | '}')
}

/// Whether an unquoted value after an equals sign ends at the start of
/// `rest`: white space, or a `&` before the next pair's key, as in a URL
/// query.
fn ends_equals_value(rest: &str) -> bool {
    rest.strip_prefix('&')
        .map_or_else(|| rest.starts_with(is_space), key_follows_ampersand)
}

/// Whether the next pair's key follows a `&`, `rest` being the text after
/// it, past the `amp;` of an HTML `&amp;`.
fn key_follows_ampersand(rest: &str) -> bool {
    key_follows(rest.strip_prefix("amp;").unwrap_or(rest))
}

/// The end of the unquoted value after a colon at `from`, which must end at
/// white space, the end of the text, or, outside anything the value opened
/// ([`Nesting`]), `,`, `}` or what `enclosed` says closes the pair.
///
/// A `"` ends a value only where it closes a string around its pair, as in
/// `msg="bad password: x"`, so `password: ab"cd` is one value. A `\"` ends
/// one only where it closes a `\"` string around the pair, as
/// [`escaped_close`] says, and its `\` stays outside the value. A `,` before
/// white space ends a value its brackets keep open, as in `pin: x[1, 2]`. A
/// value a `[` or `{` opens is read whole by [`Values::container`] instead.
/// The reading stops where `cut` says to, asked of each place in turn.
fn unquoted_colon_end(
    text: &str,
    from: usize,
    enclosed: Enclosed,
    mut cut: impl FnMut(usize) -> bool,
) -> Option<usize> {
    let ends = |c: char| ends_colon_value(c) || enclosed.closes(c);
    let closes_string = |c: char| c == '"' && enclosed.quoted();
    let mut nesting = Nesting::default();
    let mut run_end = text[from..]
        .char_indices()
        .find(|&(i, c)| {
            cut(from + i)
                || match nesting.read(c, &['\'']) {
                    Within::Escaped => escaped_close(text, from + i, enclosed),
                    _ if escaped_in_string(text, from + i, enclosed) => false,
                    _ if is_space(c) || closes_string(c) => true,
                    Within::Bare => matches!(c, ',' | '}') || enclosed.closes(c),
                    Within::Nested => false,
                }
        })
        .map_or(text.len(), |(i, _)| from + i);
    if text[run_end..].starts_with(is_space)
        && text[from..run_end].ends_with(',')
        && !text[from..run_end - 1].ends_with('\\')
    {
        run_end -= 1;
    }
    let clean_end = |at: usize| text[at..].chars().next().is_none_or(ends);
    let escape = |end: usize| end - usize::from(escaped_close(text, end, enclosed));
    let group_ends = |rest: &str| rest.starts_with(|c| ends_colon_value(c) || closes_string(c));
    (run_end > from)
        .then(|| {
            let stops = |rest: &str| cut(text.len() - rest.len()) || group_ends(rest);
            digit_groups_end(text, run_end, stops, clean_end)
        })
        .flatten()
        .map(escape)
        .filter(|&end| end > from)
}

/// The end of the unquoted value after an equals sign at `from`, which may be empty.
///
/// It ends at white space, the `"` closing a string around the pair, or,
/// outside anything the value opened ([`Nesting`]), what `enclosed` says
/// closes the pair or a `,`, `;` or `&` before the next pair's key, as in
/// `Server=db;Password=x;Database=app` and `password=x&user=y`, so
/// `password=ab&cd` is one value. A character a backslash escapes ends
/// nothing, but for a `\"` that [`escaped_close`] says closes a `\"` string
/// around the pair, which ends the value before its `\`. The reading stops
/// where `cut` says to, asked of each place in turn.
fn unquoted_equals_end(
    text: &str,
    from: usize,
    enclosed: Enclosed,
    mut cut: impl FnMut(usize) -> bool,
) -> usize {
    let quotes: &[char] = if enclosed.quoted() {
        &['\'']
    } else {
        &['"', '\'']
    };
    let mut nesting = Nesting::default();
    let mut escaped = false;
    let run_end = text[from..]
        .char_indices()
        .find(|&(i, c)| {
            cut(from + i)
                || match nesting.read(c, quotes) {
                    Within::Escaped => {
                        escaped = escaped_close(text, from + i, enclosed);
                        escaped
                    }
                    _ if escaped_in_string(text, from + i, enclosed) => false,
                    _ if is_space(c) || (c == '"' && enclosed.quoted()) => true,
                    Within::Bare => {
                        enclosed.closes(c)
                            || match c {
                                ',' | ';' => key_follows(&text[from + i + 1..]),
                                '&' => key_follows_ampersand(&text[from + i + 1..]),
                                _ => false,
                            }
                    }
                    Within::Nested => false,
                }
        })
        .map_or(text.len(), |(i, _)| from + i - usize::from(escaped));
    let stops = |rest: &str| cut(text.len() - rest.len()) || ends_equals_value(rest);
    digit_groups_end(text, run_end, stops, |_| true).unwrap_or(run_end)
}

/// What replaces a span of text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cover {
    /// The mask.
    Mask,
    /// The mask escaped as inside a JSON string, for a bare value in a
    /// double-quoted string.
    JsonMask,
    /// The mask escaped twice, for a bare value in a `\"` string inside a
    /// double-quoted one.
    TwiceJsonMask,
    /// The mask inside double quotes, so a JSON line stays valid JSON.
    QuotedMask,
    /// The mask inside `\"` quotes, escaped twice, so a JSON string held
    /// inside another stays valid JSON.
    EscapedQuotedMask,
    /// The mask inside single quotes.
    SingleQuotedMask,
    /// Nothing, for a run straight after a mask that already stands for it.
    Cut,
}

impl Cover {
    /// This cover for a value in a pair inside `quote`, where a bare mask is
    /// escaped as that string's content.
    const fn inside(self, quote: InQuote) -> Self {
        match (self, quote) {
            (Self::Mask, InQuote::Plain) => Self::JsonMask,
            (Self::Mask, InQuote::Escaped) => Self::TwiceJsonMask,
            _ => self,
        }
    }

    /// The quotes this cover writes.
    const fn quote(self) -> &'static str {
        match self {
            Self::QuotedMask => "\"",
            Self::EscapedQuotedMask => "\\\"",
            Self::SingleQuotedMask => "'",
            _ => "",
        }
    }

    /// The mask as it stands between those quotes.
    fn token(self, mask: Mask<'_>) -> Cow<'_, str> {
        let text = Cow::Borrowed(mask.text);
        match self {
            Self::Mask => text,
            Self::JsonMask | Self::QuotedMask => escaped(text, b'"'),
            Self::TwiceJsonMask | Self::EscapedQuotedMask => escaped(escaped(text, b'"'), b'"'),
            Self::SingleQuotedMask => escaped(text, b'\''),
            Self::Cut => Cow::Borrowed(""),
        }
    }

    /// The length of the token `rest` starts with, as this cover writes it or
    /// as it is.
    fn token_at(self, mask: Mask<'_>, rest: &str) -> Option<usize> {
        let token = self.token(mask);
        (token.len() > mask.len() && rest.starts_with(&*token))
            .then_some(token.len())
            .or_else(|| mask.token_at(rest))
    }

    /// Whether `value` is one whole token an earlier pass wrote here.
    fn is(self, mask: Mask<'_>, value: &str) -> bool {
        self.token_at(mask, value) == Some(value.len())
    }

    /// How many bytes this cover writes in place of a span.
    fn len(self, mask: Mask<'_>) -> usize {
        2 * self.quote().len() + self.token(mask).len()
    }

    /// Write this cover of `value`, the span it replaces, into `out`.
    fn write(self, out: &mut String, mask: Mask<'_>, value: &str) {
        out.push_str(self.quote());
        if mask.keyed.is_none() || self == Self::Cut {
            out.push_str(&self.token(mask));
        } else {
            let inner = value
                .strip_prefix("\\\"")
                .and_then(|v| v.strip_suffix("\\\""))
                .filter(|_| self == Self::EscapedQuotedMask);
            mask.write(inner.unwrap_or(value), out);
        }
        out.push_str(self.quote());
    }
}

/// `mask` as the inside of a JSON string, or of one in `'` as `quote` says, so
/// a custom mask can't end the string or break the line.
fn escaped(mask: Cow<'_, str>, quote: u8) -> Cow<'_, str> {
    if !mask.bytes().any(|b| b == quote || b == b'\\' || b < b' ') {
        return mask;
    }
    let json = super::held::quoted(mask.as_bytes());
    let inner = &json[1..json.len() - 1];
    Cow::Owned(match quote {
        b'"' => inner.to_owned(),
        _ => inner.replace("\\\"", "\"").replace('\'', "\\'"),
    })
}

/// A span of text and what replaces it.
#[derive(Debug, Clone, Copy)]
struct Span {
    start: usize,
    end: usize,
    cover: Cover,
}

/// A value as a pass reads it.
#[derive(Debug, Clone, Copy)]
struct Read {
    /// Where the pass ends the value, or `None` when it replaces nothing.
    end: Option<usize>,
    /// What replaces the value, and the run past it when the pass replaces nothing.
    cover: Cover,
    /// How far the value runs, never short of `end`.
    reach: usize,
}

impl Read {
    /// A value the pass replaces whole, up to `end`.
    const fn whole(end: usize, cover: Cover) -> Self {
        Self {
            end: Some(end),
            cover,
            reach: end,
        }
    }

    /// This reading, or the mask up to `end` where this one ends short of it.
    fn through(self, end: usize) -> Self {
        if self.end.is_some_and(|own| own >= end) {
            return self;
        }
        Self {
            end: Some(end),
            cover: Cover::Mask,
            reach: self.reach.max(end),
        }
    }
}

/// Reads the value after each key in one text, keys taken in rising order of position.
///
/// A quoted value that never closes runs to the end of its line, or, when its
/// reading may cross lines, as a double-quoted value after `:` and a
/// `Name(...)` value may, to the end of the text short of a line break that
/// ends it. A `Name(...)` value runs to its close, or to the end of the text
/// when it does not close within [`MAX_WRAPPER_LEN`] bytes. An unquoted value
/// read as an authorization header's runs on past its scheme through the
/// credentials after it, and so does one whose first word is an
/// authentication scheme.
struct Values<'a> {
    text: &'a str,
    /// Where the line holding the last value read on one line ends.
    line_end: Option<usize>,
    /// The last byte of that line that isn't blank.
    line_last: u8,
    /// The last string close asked about, and whether JSON goes on after it.
    closed: (usize, bool),
    /// The last quote of each kind, `"` then `'`, that no backslash escapes, found on first need.
    closable: Option<[Option<usize>; 2]>,
    /// What the pair and the value after it sit inside.
    open: &'a mut Open,
    /// Whether `text` is shaped as a JSON record, so a string it opens can
    /// end a value left open inside it.
    json: bool,
    /// How far an unquoted value after `=` is read.
    bound: usize,
}

/// Whether `text`, blanks aside, opens with `{` or `[` and ends with the
/// bracket that closes it, as a JSON record does.
const fn json_shaped(text: &str) -> bool {
    matches!(
        text.as_bytes().trim_ascii(),
        [b'{', .., b'}'] | [b'[', .., b']']
    )
}

impl<'a> Values<'a> {
    const fn new(text: &'a str, open: &'a mut Open) -> Self {
        Self {
            text,
            line_end: None,
            line_last: 0,
            closed: (0, false),
            closable: None,
            open,
            json: json_shaped(text),
            bound: text.len(),
        }
    }

    /// The end of the value after an equals sign at `from`, where it ends
    /// before `bound`.
    fn equals_before(&mut self, from: usize, bound: usize, enclosed: Enclosed) -> Option<Read> {
        self.bound = self.text.floor_char_boundary(bound);
        let read = self.equals(from, Header::Plain, enclosed);
        let bound = std::mem::replace(&mut self.bound, self.text.len());
        (bound == self.text.len() || read.end.is_none_or(|end| end < bound)).then_some(read)
    }

    /// [`unquoted_equals_end`] within `limit` and the bound.
    fn equals_end(&self, from: usize, limit: usize, enclosed: Enclosed) -> usize {
        unquoted_equals_end(&self.text[..limit.min(self.bound)], from, enclosed, |_| {
            false
        })
    }

    /// Where the value at `at` ends when the quote there closes the string the
    /// key at `key` opens, or straight after the separator the one `enclosed`
    /// says it sits in, with another pair after it. That string opens after `=`
    /// or `:`, and a key with a quote of its own before the separator closes
    /// none. Straight after the separator, as in `msg="enter password:" a="x"`,
    /// the value is empty. After a blank, as in `msg="password: " a="x"`, what
    /// the quotes after it open is unclear, so it ends at the end of its line.
    fn closes_key(&mut self, key: usize, at: usize, enclosed: Enclosed) -> Option<usize> {
        let (before, rest) = (&self.text[..key], &self.text[at..]);
        let straight = self.text[..at].ends_with(['=', ':']);
        let inside = match enclosed.quote {
            InQuote::Escaped if straight => Some("\\\""),
            InQuote::Plain if straight => Some("\""),
            _ => None,
        };
        let quotes = ["\\\"", "\"", "'"];
        let opening = quotes.into_iter().find(|&q| before.ends_with(q));
        let quote = opening.or(inside)?;
        // The quote at `at` is read first, so a line of keys is searched back once.
        let after = rest.strip_prefix(quote)?;
        let open = before.rfind(quote)?;
        self.open.ahead.read(key - open);
        let opens = before[..open].trim_end_matches([' ', '\t']);
        let name = after.trim_start_matches(is_blank);
        let end = scan_until(name, 0, |c| !is_key_char(c));
        let paired = name.len() < after.len() && end > 0 && name[end..].starts_with(['=', ':']);
        let bare = !self.text[key..at].contains(['"', '\'']);
        (bare && paired && opens.ends_with(['=', ':']))
            .then(|| if straight { at } else { self.line(at) })
    }

    /// The value at `from` when it opens with `\"`, a string inside a JSON
    /// string: to its `\"` close, else to the close of the string holding it,
    /// else to the end of its line.
    fn escaped(&mut self, from: usize) -> Option<Read> {
        let start = from + escaped_quote(&self.text.as_bytes()[from..])?;
        let limit = self.close(from);
        let ahead = &mut self.open.ahead;
        let close = quoted_end(self.text, start, InQuote::Escaped, false, ahead)
            .filter(|&end| limit.is_none_or(|limit| end <= limit));
        Some(match close {
            Some(end) if self.text[..end].ends_with('\'') => Read::whole(end, Cover::Mask),
            Some(end) => Read::whole(end, Cover::EscapedQuotedMask),
            None => Read::whole(limit.unwrap_or_else(|| self.line(from)), Cover::Mask),
        })
    }

    /// Where a `[` or `{` value at `from` ends: past its balanced close, read
    /// within [`MAX_WRAPPER_LEN`] bytes with its strings skipped. In a pair
    /// `enclosed` puts in a double-quoted string, the value's strings are `\"`
    /// ones, and a `"` closing the string holding the pair or a line break
    /// ends the reading. Elsewhere a `"`, or a `'` with no letter or digit
    /// before it, opens a string, and the value may span lines, as a
    /// pretty-printed list does. A value that doesn't close runs to the close
    /// of the string holding it, else to the end of its line. Outside a string,
    /// a value whose first line ends in `,`, `[` or `{` is read with no limit,
    /// and one that doesn't close runs to the end of the text. `None` when no
    /// `[` or `{` opens the value.
    fn container(&mut self, from: usize, enclosed: Enclosed) -> Option<usize> {
        let bytes = self.text.as_bytes();
        if !matches!(bytes.get(from), Some(b'[' | b'{')) {
            return None;
        }
        self.line(from);
        let spread = !enclosed.quoted() && matches!(self.line_last, b',' | b'[' | b'{');
        let limit = if spread {
            bytes.len()
        } else {
            bytes.len().min(from + MAX_WRAPPER_LEN)
        };
        let mut depth = 0usize;
        let mut string = None;
        let mut run = 0usize;
        let mut at = from;
        while at < limit {
            self.open.ahead.read(1);
            let b = bytes[at];
            let before = run;
            run = if b == b'\\' { run + 1 } else { 0 };
            if enclosed.quoted() {
                match b {
                    b'\n' | b'\r' => break,
                    b'"' if before.is_multiple_of(2) => break,
                    b'"' if closes_inner_string(before) => {
                        if enclosed.quote == InQuote::Escaped {
                            break;
                        }
                        string = string.xor(Some(b'"'));
                    }
                    _ => {}
                }
            } else if let Some(quote) = string {
                if b == b'\\' {
                    at += 1;
                } else if b == quote || b == b'\n' {
                    string = None;
                }
                at += 1;
                continue;
            } else if b == b'"' || (b == b'\'' && !bytes[at - 1].is_ascii_alphanumeric()) {
                string = Some(b);
            }
            if string.is_none() {
                match b {
                    b'[' | b'{' => depth += 1,
                    b']' | b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(at + 1);
                        }
                    }
                    _ => {}
                }
            }
            at += 1;
        }
        if spread {
            return Some(self.text_end());
        }
        Some(self.close(from).unwrap_or_else(|| self.line(from)))
    }

    /// The end of a value opening with a doubled quote, as a CSV cell writes a
    /// quote: past the next doubled quote, else before a lone quote, which
    /// closes the string holding the pair, else at the end of the line. A
    /// quote a `\` escapes is part of the value. In a `\"` string, or a
    /// string that holds `\"\"`, the quote is `\"` and the reading stops at
    /// the close of the JSON string holding it.
    ///
    /// After a blank the opening pair is an empty value unless a doubled quote
    /// closes the value, and a pair's own empty `""` doesn't close one.
    /// Outside any string a value with no close is read as an unquoted one.
    /// `None` for an empty value.
    fn doubled_quoted_end(
        &mut self,
        from: usize,
        enclosed: Enclosed,
        separator: Separator,
    ) -> Option<usize> {
        let text = self.text;
        let escaped = match enclosed.quote {
            InQuote::Escaped => true,
            InQuote::Plain => text.get(from..)?.starts_with("\\\"\\\""),
            InQuote::Outside => false,
        };
        let (form, quote) = if escaped {
            (InQuote::Escaped, "\\\"")
        } else {
            (InQuote::Plain, "\"")
        };
        let start = from + 2 * quote.len();
        let opens = text.get(from..)?.strip_prefix(quote)?.starts_with(quote);
        let blank = text.get(start..)?.chars().next().is_some_and(is_blank);
        if !opens || (!blank && ends_value(text, start)) {
            return None;
        }
        let outside = enclosed.quote == InQuote::Outside;
        // Outside a string, or as `\"\"` in a plain one, a key glued on after
        // the pair opens the next pair, so the pair held an empty value.
        let read_empty = outside || (escaped && enclosed.quote == InQuote::Plain);
        let limit = self.close(from).filter(|_| escaped);
        let end = limit.unwrap_or_else(|| self.line(from));
        // Unless the first doubled quote after it closes the value, as in
        // `password=""user=x""`, rather than opening the next pair's.
        if read_empty
            && key_follows(&text[start..])
            && text.get(start..end).is_none_or(|reach| {
                reach
                    .find(&quote.repeat(2))
                    .is_none_or(|i| reach[..i].trim_end().ends_with(['=', ':']))
            })
        {
            return None;
        }
        let reach = text.get(start..end)?;
        let found = reach
            .match_indices('"')
            .map(|(at, _)| at)
            .find(|&at| form.closes(backslash_run(&reach.as_bytes()[..at])))
            .map(|at| at + 1 - quote.len());
        let read = found.unwrap_or(reach.len());
        self.open.ahead.read(read);
        let strict = blank || outside;
        let unclosed = || {
            if blank || !outside {
                return None;
            }
            match separator {
                Separator::Colon => unquoted_colon_end(text, from, enclosed, |_| false),
                Separator::Equals => Some(self.equals_end(from, text.len(), enclosed)),
            }
        };
        if let Some(cr) = reach[..read].find('\r') {
            return if strict { unclosed() } else { Some(start + cr) };
        }
        let Some(found) = found else {
            return if strict { unclosed() } else { Some(end) };
        };
        let close = start + found;
        let after = close + quote.len();
        let keyed = text[start..close].trim_end().ends_with(['=', ':']);
        if text[after..].starts_with(quote) {
            return (!(strict && keyed)).then_some(after + quote.len());
        }
        // A lone quote after `=` or `:` with a blank or other text after it
        // opens the next pair's value, so the doubled quote held an empty
        // value.
        let pair = keyed && (!ends_value(text, after) || text[after..].starts_with(is_blank));
        match (strict, pair) {
            (_, true) => None,
            (true, false) => unclosed(),
            (false, false) => Some(close),
        }
    }

    /// Whether the `"` at `from` closes the string holding it, a punctuation
    /// mark or the end of the line after it, so the value there is empty, as
    /// after `password=` in `{"cmd":"run --password=","x":1}`.
    fn closes_at(&mut self, from: usize) -> bool {
        let bytes = self.text.as_bytes();
        if bytes.get(from) != Some(&b'"') {
            return false;
        }
        let next = scan_until(self.text, from + 1, |c| !is_blank(c));
        matches!(
            bytes.get(next),
            None | Some(b',' | b'}' | b']' | b'\n' | b'\r')
        ) && self.close(from) == Some(from)
    }

    /// Read the value at `from` that opens with `"`, `'` or a typographic
    /// quote: to its close, else to the close of the JSON string holding it,
    /// else as an unquoted value after `separator` reads, within its line. A
    /// close past that JSON string's close belongs to a later field.
    fn quoted_value(&mut self, from: usize, enclosed: Enclosed, separator: Separator) -> Read {
        let text = self.text;
        let limit = self.string_close(from, enclosed);
        // Read within the string holding the pair, which ends what runs on.
        let within = &text[..limit.unwrap_or(text.len())];
        let ahead = &mut self.open.ahead;
        let (closed, cover) = match text.as_bytes()[from] {
            b'"' => (
                quoted_value_end(within, from, false, ahead),
                Cover::QuotedMask,
            ),
            b'\'' => (
                quoted_value_end(within, from, false, ahead),
                Cover::SingleQuotedMask,
            ),
            _ => (closed_end(text, from, ahead), Cover::Mask),
        };
        let closed = closed.filter(|&end| limit.is_none_or(|limit| end <= limit));
        let pair_close = closed
            .is_none()
            .then(|| self.pair_close(from, enclosed))
            .flatten();
        // A value left open in a `\"` string stops at that string's close.
        let limit = match pair_close {
            Some(close) if enclosed.quote == InQuote::Escaped => Some(close),
            _ => limit,
        };
        match (closed, limit) {
            (Some(end), _) => Read::whole(end, cover),
            (_, Some(limit)) => Read::whole(limit, Cover::Mask),
            _ => Read {
                end: {
                    // An unclosed quote's value ends as an unquoted one does,
                    // but at no bracket around the pair.
                    let enclosed = Enclosed {
                        quote: enclosed.quote,
                        ..Enclosed::default()
                    };
                    match separator {
                        Separator::Colon => unquoted_colon_end(text, from, enclosed, |_| false),
                        Separator::Equals if pair_close.is_some() => {
                            Some(self.equals_end(from, text.len(), enclosed))
                        }
                        Separator::Equals => {
                            Some(self.equals_end(from, text.len(), Enclosed::default()))
                        }
                    }
                },
                cover: Cover::Mask,
                reach: pair_close.unwrap_or_else(|| self.line(from)),
            },
        }
    }

    /// The close of the string holding the pair at `from`, as
    /// [`Values::enclosing_close`] reads it, where a pair or the end of the
    /// line follows it, so a value left open with a bare word after the close
    /// runs on over that word.
    fn pair_close(&mut self, from: usize, enclosed: Enclosed) -> Option<usize> {
        let close = self
            .enclosing_close(from, enclosed)
            .filter(|&close| close > from)?;
        let after = close
            + if enclosed.quote == InQuote::Escaped {
                2
            } else {
                1
            };
        let rest = &self.text[after.min(self.line(from))..self.line(from)];
        (rest.trim().is_empty() || key_follows(rest)).then_some(close)
    }

    /// Read the value after a colon at `from`, as `header` says a value after
    /// its key reads, in a pair `enclosed` as given. A closed ASCII quote
    /// stays around the mask.
    fn colon(&mut self, from: usize, header: Header, enclosed: Enclosed) -> Read {
        let text = self.text;
        if matches!(text.as_bytes().get(from), Some(b'|' | b'>' | b'!' | b'&'))
            && let Some(read) = self.yaml(from, header, enclosed)
        {
            return read;
        }
        if let Some(end) = self.doubled_quoted_end(from, enclosed, Separator::Colon) {
            return Read::whole(end, Cover::Mask);
        }
        if let Some(read) = self.escaped(from) {
            return read;
        }
        match text.as_bytes().get(from) {
            Some(b'"') if self.closes_at(from) => Read {
                end: None,
                cover: Cover::Mask,
                reach: from,
            },
            Some(b'"') => match quoted_value_end(text, from, true, &mut self.open.ahead) {
                Some(end) => Read::whole(end, Cover::QuotedMask),
                None => Read {
                    end: None,
                    cover: Cover::QuotedMask,
                    reach: self.text_end(),
                },
            },
            Some(b'\'') => self.quoted_value(from, enclosed, Separator::Colon),
            _ if opens_typographic_quote(text, from) => {
                self.quoted_value(from, enclosed, Separator::Colon)
            }
            _ => self.unquoted(from, header, Separator::Colon, enclosed),
        }
    }

    /// The YAML value at `from` that `!tag` and `&anchor` properties or a `|`
    /// or `>` block header start. A property is masked with the value after it
    /// on its line, or with the lines after it indented past the key when it
    /// ends its line, and a block runs over those lines after its header.
    fn yaml(&mut self, from: usize, header: Header, enclosed: Enclosed) -> Option<Read> {
        let bytes = self.text.as_bytes();
        let line_end = self.line(from);
        let end = line_end - usize::from(bytes[from..line_end].ends_with(b"\r"));
        let blanks = |at: usize| {
            bytes[at..end]
                .iter()
                .take_while(|&&b| matches!(b, b' ' | b'\t'))
                .count()
        };
        let mut at = from;
        // A value has one tag and one anchor at most.
        let mut properties = 0;
        while at < end && matches!(bytes[at], b'!' | b'&') {
            properties += 1;
            let name = bytes[at + 1..end]
                .iter()
                .take_while(|&&b| !b.is_ascii_whitespace() && b != b'"')
                .count();
            let past = at + 1 + name;
            self.open.ahead.read(past - at);
            let named = name > 0 && (bytes[at] == b'!' || bytes[at + 1].is_ascii_alphanumeric());
            if !named || properties > 2 || (past < end && blanks(past) == 0) {
                return None;
            }
            at = past + blanks(past);
        }
        let block = at < end && matches!(bytes[at], b'|' | b'>');
        if (block && !self.block(at, end)) || (!block && at == from) {
            return None;
        }
        if block || at >= end {
            let end = self.indented_end(at, line_end, enclosed.quote)?;
            return Some(Read::whole(end, Cover::Mask));
        }
        // A quote left open runs as it would straight after the colon, the properties with it.
        let read = self.colon(at, header, enclosed);
        Some(Read {
            cover: Cover::Mask,
            ..read
        })
    }

    /// Whether the `|` or `>` block header at `from`, its line ending at
    /// `end`, holds only its indicators and a comment.
    fn block(&self, from: usize, end: usize) -> bool {
        let indicators = self.text.as_bytes()[from + 1..end]
            .iter()
            .take_while(|&&b| matches!(b, b'+' | b'-' | b'1'..=b'9'))
            .count();
        let rest = self.text[from + 1 + indicators..end].trim_start();
        indicators <= 2 && (rest.is_empty() || rest.starts_with('#'))
    }

    /// The end of the lines after the one holding `from`, which ends at
    /// `line_end`, indented past its key, blank lines between them included.
    /// A sequence entry's `- ` stands before the key. The lines stop at the
    /// close of the string `quote` says the pair sits in. `None` when no line
    /// follows indented.
    fn indented_end(&mut self, from: usize, line_end: usize, quote: InQuote) -> Option<usize> {
        let bytes = self.text.as_bytes();
        let indent = |line: &[u8]| line.iter().take_while(|&&b| b == b' ').count();
        let line_start = memchr::memrchr(b'\n', &bytes[..from]).map_or(0, |i| i + 1);
        self.open.ahead.read(from - line_start);
        let mut key = line_start + indent(&bytes[line_start..from]);
        while bytes[key..from].starts_with(b"- ") {
            key += 1 + indent(&bytes[key + 1..from]);
        }
        let key_indent = key - line_start;
        let (mut at, mut end) = (line_end, None);
        while at < bytes.len() {
            let next = at + 1;
            let next_end = memchr::memchr(b'\n', &bytes[next..]).map_or(bytes.len(), |i| next + i);
            self.open.ahead.read(next_end - at);
            let line = &bytes[next..next_end];
            if !line.trim_ascii().is_empty() {
                if indent(line) <= key_indent {
                    break;
                }
                if let Some(close) = close_in(bytes, next..next_end, quote) {
                    return Some(close);
                }
                end = Some(next_end - usize::from(line.ends_with(b"\r")));
            }
            at = next_end;
        }
        end
    }

    /// Read the value after an equals sign at `from`, as `header` says a
    /// value after its key reads, in a pair `enclosed` as given. A closed
    /// ASCII quote stays around the mask.
    fn equals(&mut self, from: usize, header: Header, enclosed: Enclosed) -> Read {
        let text = self.text;
        if let Some(end) = self.doubled_quoted_end(from, enclosed, Separator::Equals) {
            return Read::whole(end, Cover::Mask);
        }
        if let Some(read) = self.escaped(from) {
            return read;
        }
        // An empty value masks as `password=` at the end of a line does.
        if self.closes_at(from) {
            return Read::whole(from, Cover::Mask);
        }
        if matches!(text.as_bytes().get(from), Some(b'"' | b'\''))
            || opens_typographic_quote(text, from)
        {
            return self.quoted_value(from, enclosed, Separator::Equals);
        }
        self.unquoted(from, header, Separator::Equals, enclosed)
    }

    /// Read the unquoted value at `from`, or further when a `Name(...)` value starts there.
    ///
    /// With no `Name(...)` value there, a cookie header's value after a colon,
    /// its first word a `name=value` pair, runs to [`cookie_end`]. Otherwise
    /// the value ending at `end` is a scheme when `header` names an
    /// authorization header or it is one of the [`AUTH_SCHEMES`], and then the
    /// credentials after it are read too, as the `separator` before them reads
    /// them. Either way the value stops at the close of a string holding it.
    fn unquoted(
        &mut self,
        from: usize,
        header: Header,
        separator: Separator,
        enclosed: Enclosed,
    ) -> Read {
        let (wrapped, reach) = self.wrapper(from, enclosed);
        // A value inside a string, as in `-e "token=x"`, is read no further than its close.
        let limit = self
            .close(from)
            .filter(|_| reach.is_none())
            .unwrap_or(self.text.len());
        let (text, bytes) = (self.text, self.text.as_bytes());
        let cookie = reach.is_none() && header == Header::Cookie && separator == Separator::Colon;
        // The walk goes no further than where the value is cut, or the next keys read on from the
        // cut again: at a written line break in a string, and outside one at a cookie's end.
        let (mut broke, mut cut) = (None, None);
        let ahead = &mut self.open.ahead;
        let mut stop = |at: usize| {
            if reach.is_none() && enclosed.quoted() {
                if matches!(bytes.get(at), Some(b'n' | b'r' | b't')) {
                    broke = written_break(text, from, at, enclosed);
                }
                return broke.is_some();
            }
            if cookie && cut.is_none() && bytes.get(at) == Some(&b'=') {
                cut = Some(cookie_end(text, from, limit, enclosed, ahead));
            }
            cut.is_some_and(|cut| cut > from && at >= cut)
        };
        let end = match separator {
            Separator::Colon => unquoted_colon_end(&text[..limit], from, enclosed, &mut stop),
            Separator::Equals => Some(unquoted_equals_end(
                &text[..limit.min(self.bound)],
                from,
                enclosed,
                &mut stop,
            )),
        };
        if let Some(at) = broke {
            return Read {
                end: Some(at),
                cover: Cover::Mask,
                reach: at,
            };
        }
        let mut end = end.max(wrapped);
        // A cookie header's first word is a `name=value` pair.
        let cookies =
            cookie && (cut.is_some() || end.is_some_and(|end| text[from..end].contains('=')));
        if reach.is_none() {
            if cookies {
                let ahead = &mut self.open.ahead;
                let cut = cut.unwrap_or_else(|| cookie_end(text, from, limit, enclosed, ahead));
                end = if cut > from { Some(cut) } else { end };
            } else if let Some(scheme_end) = end.filter(|&scheme_end| scheme_end > from)
                && (header == Header::Authorization || is_auth_scheme(&self.text[from..scheme_end]))
            {
                end = Some(self.credentials(scheme_end, separator));
            }
            end = end.map(|end| self.written_line_end(from, end.min(limit), enclosed));
        }
        // Only the backslashes of a quote written more than one string deep, as `repr` writes
        // JSON held in JSON, so where the value closes is unclear.
        if let Some(end) = end.filter(|&end| end > from && self.text[end..].starts_with('"'))
            && self.text[from..end].bytes().all(|b| b == b'\\')
        {
            return Read::whole(self.line(from), Cover::Mask);
        }
        let low = end.unwrap_or(from);
        Read {
            end,
            cover: Cover::Mask,
            reach: reach.map_or(low, |reach| reach.max(low)),
        }
    }

    /// Where `from..end`, a bare value in a string, meets a `\n`, `\r` or `\t`
    /// with the next pair after it, else `end`. Base64 padding is no pair.
    fn written_line_end(&self, from: usize, end: usize, enclosed: Enclosed) -> usize {
        if !enclosed.quoted() {
            return end;
        }
        memchr::memchr3_iter(b'n', b'r', b't', &self.text.as_bytes()[from..end])
            .find_map(|i| written_break(self.text, from, from + i, enclosed))
            .unwrap_or(end)
    }

    /// Where a pass ends the `Name(...)` value at `from`, and how far the value runs.
    ///
    /// The name is letters and digits of any script and `_`, or none, as in
    /// `(a, b)`, which reads as text when it doesn't close. Parentheses nest, and a
    /// string inside, single or double quoted, may span lines. It closes at its
    /// first quote no backslash escapes or, when the text holds no such quote
    /// after it, at its next quote. A pass ends the value at its close only when
    /// no digit starts the name, every string in it closes at a
    /// quote no backslash escapes, and it closes within [`MAX_WRAPPER_LEN`]
    /// bytes. Otherwise the first is `None`. The value runs to its close, or to
    /// the end of the text when it does not close within the window. Both are
    /// `None` when no `Name(` starts at `from`. In a pair `enclosed` puts in a
    /// string, the window ends at that string's close, a value that doesn't
    /// close runs to it, and the value's strings are `\"` ones. In a `\"`
    /// string a value holding a string doesn't close. A `'` after a
    /// letter or digit opens a string where that reading closes the value, and
    /// otherwise opens none, as in `it's`. The window is walked at most twice.
    fn wrapper(&mut self, from: usize, enclosed: Enclosed) -> (Option<usize>, Option<usize>) {
        let text = self.text;
        let bytes = text.as_bytes();
        let name_end = scan_until(text, from, |c| !is_word_char(c));
        if bytes.get(name_end) != Some(&b'(') {
            return (None, None);
        }
        let close = self.enclosing_close(from, enclosed);
        let mut limit = text.len().min(from + MAX_WRAPPER_LEN);
        while !text.is_char_boundary(limit) {
            limit -= 1;
        }
        limit = close.map_or(limit, |close| close.min(limit));
        let walked = self
            .wrapper_close(name_end, limit, enclosed, AfterWord::Quote)
            .or_else(|| self.wrapper_close(name_end, limit, enclosed, AfterWord::Apostrophe));
        let Some((end, escaped)) = walked else {
            // A bare `(...)` that doesn't close reads as text.
            if name_end == from && !self.open.ahead.spent(text.len()) {
                return (None, None);
            }
            return (None, Some(close.unwrap_or_else(|| self.text_end())));
        };
        let digit = text[from..].chars().next().is_some_and(char::is_numeric);
        ((!(escaped || digit)).then_some(end), Some(end))
    }

    /// Past the `)` closing the `(` at `open`, read up to `limit`, and whether
    /// a string in it closed at a quote a backslash escapes, reading a `'`
    /// after a letter or digit as `after_word` says. `None` when it doesn't
    /// close.
    fn wrapper_close(
        &mut self,
        open: usize,
        limit: usize,
        enclosed: Enclosed,
        after_word: AfterWord,
    ) -> Option<(usize, bool)> {
        let text = self.text;
        let window = &text[..limit];
        let bytes = window.as_bytes();
        let mut escaped = false;
        let mut depth = 0usize;
        let mut at = open;
        while at < limit {
            self.open.ahead.read(1);
            if self.open.ahead.spent(text.len()) {
                return None;
            }
            match bytes[at] {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((at + 1, escaped));
                    }
                }
                b'\''
                    if after_word == AfterWord::Apostrophe
                        && bytes[at - 1].is_ascii_alphanumeric() => {}
                b'"' if enclosed.quote == InQuote::Escaped => return None,
                b'"' if enclosed.quoted() => {
                    let ahead = &mut self.open.ahead;
                    at = quoted_end(window, at + 1, InQuote::Escaped, false, ahead)? - 1;
                }
                quote @ (b'"' | b'\'') => {
                    let close = if self.closes_after(at) {
                        quoted_end(window, at + 1, InQuote::Plain, true, &mut self.open.ahead)
                    } else {
                        escaped = true;
                        window[at + 1..]
                            .find(char::from(quote))
                            .map(|i| at + 1 + i + 1)
                    };
                    at = close? - 1;
                }
                _ => {}
            }
            at += 1;
        }
        None
    }

    /// Where the credentials after a scheme ending at `scheme_end` end, or `scheme_end` when none follow.
    ///
    /// Spaces or tabs separate the scheme from its credentials, which are items
    /// separated by commas, as in `Digest username="u", response="r"`. They
    /// never cross a line.
    fn credentials(&mut self, scheme_end: usize, separator: Separator) -> usize {
        let text = self.text;
        let blanks_end = |from: usize| scan_until(text, from, |c| !is_blank(c));
        let mut at = blanks_end(scheme_end);
        if at == scheme_end {
            return scheme_end;
        }
        let mut end = scheme_end;
        loop {
            let item_end = self.credential_item(at, separator);
            if item_end == at {
                return end;
            }
            end = item_end;
            let comma = blanks_end(end);
            if text.as_bytes().get(comma) != Some(&b',') {
                return end;
            }
            at = blanks_end(comma + 1);
        }
    }

    /// Where the credential item at `from` ends, or `from` when none starts there.
    ///
    /// An item runs to white space, `,`, `}` or `"`, and after `=` also to
    /// `&`, which separates form fields there. A quoted string opens at the
    /// item's start or after `=`, and one that does not close on its line
    /// takes the item to the end of the line.
    fn credential_item(&mut self, from: usize, separator: Separator) -> usize {
        let text = self.text;
        let bytes = text.as_bytes();
        let ends_at_ampersand = separator == Separator::Equals;
        let mut at = from;
        while let Some(c) = text[at..].chars().next() {
            if c == '"' && (at == from || bytes[at - 1] == b'=') {
                match quoted_value_end(text, at, false, &mut self.open.ahead) {
                    Some(close) => at = close,
                    None => return self.line(at),
                }
            } else if is_space(c) || matches!(c, ',' | '}' | '"') || (c == '&' && ends_at_ampersand)
            {
                break;
            } else {
                at += c.len_utf8();
            }
        }
        at
    }

    /// The close of the JSON string `enclosed` puts a pair in, where it lies
    /// past the value's opening quote at `from`: a quote left open there ends
    /// at it. Only in a JSON record, and only at a quote that a `,`, `:`, `}`
    /// or `]` follows, so a lone `"` in free text never ends a value.
    fn string_close(&mut self, from: usize, enclosed: Enclosed) -> Option<usize> {
        let bytes = self.text.as_bytes();
        let json = self.json && enclosed.quoted();
        let close = json.then(|| self.close(from)).flatten()?;
        if self.closed.0 != close {
            let after = bytes[close + 1..].trim_ascii_start();
            self.closed = (close, matches!(after, [b',' | b':' | b'}' | b']', ..]));
        }
        (close > from && bytes[close] == b'"' && self.closed.1).then_some(close)
    }

    /// The close of the string `enclosed` puts the pair at `from` in: the `"`
    /// of a `"` string, or the `\` of the `\"` closing a `\"` one, read
    /// within the `"` string holding it. `None` outside any string, or where
    /// the string doesn't close on its line.
    fn enclosing_close(&mut self, from: usize, enclosed: Enclosed) -> Option<usize> {
        let outer = self.close(from);
        if !enclosed.inner() {
            return outer.filter(|_| enclosed.quoted());
        }
        let limit = outer.unwrap_or_else(|| self.line(from));
        let bytes = self.text.as_bytes();
        // A bare `"` ends both strings, so only a `\` before it is the inner one's close.
        let end = self.open.end(bytes, from, true);
        (end < limit && bytes[..end].ends_with(b"\\")).then(|| end - 1)
    }

    /// The close of the outermost string holding `at`, as [`Open::close`] reads it.
    fn close(&mut self, at: usize) -> Option<usize> {
        self.open.close(self.text.as_bytes(), at)
    }

    /// Whether a quote like the one at `at` that no backslash escapes lies anywhere after it.
    fn closes_after(&mut self, at: usize) -> bool {
        let text = self.text;
        let closable = *self
            .closable
            .get_or_insert_with(|| [last_closable(text, b'"'), last_closable(text, b'\'')]);
        let kind = usize::from(text.as_bytes()[at] == b'\'');
        closable[kind].is_some_and(|last| last > at)
    }

    /// Where a value whose reading may cross lines runs to: the end of the text, short of a line break that ends it.
    fn text_end(&self) -> usize {
        self.text
            .strip_suffix('\n')
            .map_or(self.text.len(), str::len)
    }

    /// Where the line holding `from` ends: its line break, or the end of the text.
    fn line(&mut self, from: usize) -> usize {
        if let Some(end) = self.line_end
            && from <= end
        {
            return end;
        }
        let end = self.text[from..]
            .find('\n')
            .map_or(self.text.len(), |i| from + i);
        let line = self.text[from..end].trim_ascii_end();
        (self.line_end, self.line_last) = (Some(end), line.bytes().last().unwrap_or(0));
        end
    }
}

/// How many words a header-style name may hold before its last, as `AWS Secret Access Key` does.
const MAX_SPACED_WORDS: usize = 3;

/// Where the header-style name ending in the key at `start` starts, each of
/// its words capitalised and set apart by a single space, none of them before
/// `floor`. `None` when no word precedes the key that way, so prose such as
/// `Incorrect authentication data:` is no name.
fn spaced_start(text: &str, floor: usize, start: usize) -> Option<usize> {
    let capital = |at: usize| text[at..].chars().next().is_some_and(char::is_uppercase);
    if !capital(start) {
        return None;
    }
    let mut at = start;
    for _ in 0..MAX_SPACED_WORDS {
        let Some(space) = at
            .checked_sub(1)
            .filter(|&s| s > floor && text.as_bytes()[s] == b' ')
        else {
            break;
        };
        let word = key_len(text, floor, space);
        let word_start = space - word;
        let word_start = word_start + usize::from(is_escape_letter(text, word_start));
        // A word cut off at `floor` is no word of the name.
        let cut = word_start == floor && text[..floor].chars().next_back().is_some_and(is_key_char);
        if word == 0 || cut || !capital(word_start) {
            break;
        }
        at = word_start;
    }
    (at < start).then_some(at)
}

/// What a pair sits inside on its line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Enclosed {
    paren: bool,
    bracket: bool,
    quote: InQuote,
    /// Whether the `"` string is a JSON value, where `\n` is a line break, and
    /// whether the `\"` string in it is one of the JSON it holds.
    pub(super) json: [bool; 2],
    /// The quote of the outermost string, where a `'` with no letter or digit
    /// before it opens one too and hides each `"` in it.
    string: Option<u8>,
}

/// The double-quoted string a pair sits in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum InQuote {
    /// None.
    #[default]
    Outside,
    /// A `"` string.
    Plain,
    /// A `\"` string inside a `"` one, as in a JSON string.
    Escaped,
}

impl InQuote {
    /// Whether a quote after `run` backslashes closes a string written this way.
    const fn closes(self, run: usize) -> bool {
        match self {
            Self::Escaped => closes_inner_string(run),
            Self::Outside | Self::Plain => run.is_multiple_of(2),
        }
    }
}

impl Enclosed {
    /// A bit for each thing that may be open: `(`, `[`, a `"` string, the `\"` one in it, whether each
    /// is JSON, and whether the outermost string is a `"` or a `'` one.
    const PAREN: u8 = 1;
    const BRACKET: u8 = 2;
    const QUOTED: u8 = 4;
    const INNER: u8 = 8;
    const JSON: u8 = 16;
    const INNER_JSON: u8 = 32;
    const DOUBLE: u8 = 64;
    const SINGLE: u8 = 128;

    /// What the bits of `open` say is.
    const fn of(open: u8) -> Self {
        Self {
            paren: open & Self::PAREN != 0,
            bracket: open & Self::BRACKET != 0,
            quote: match open & (Self::QUOTED | Self::INNER) {
                0 => InQuote::Outside,
                Self::QUOTED => InQuote::Plain,
                _ => InQuote::Escaped,
            },
            json: [open & Self::JSON != 0, open & Self::INNER_JSON != 0],
            string: match open & (Self::DOUBLE | Self::SINGLE) {
                0 => None,
                Self::DOUBLE => Some(b'"'),
                _ => Some(b'\''),
            },
        }
    }

    /// Whether the pair sits in a double-quoted string.
    pub(super) const fn quoted(self) -> bool {
        !matches!(self.quote, InQuote::Outside)
    }

    /// Whether the pair sits in a `\"` string inside a `"` one.
    pub(super) const fn inner(self) -> bool {
        matches!(self.quote, InQuote::Escaped)
    }

    /// Whether `c` closes what the pair sits inside, ending its value.
    const fn closes(self, c: char) -> bool {
        (c == ')' && self.paren) || (c == ']' && self.bracket) || (c == '"' && self.quoted())
    }
}

/// Whether a string opening after `before` is a name or a value of JSON. One
/// after a `,` is only where `listed` says a `[` is open, so a CSV cell isn't.
fn in_json(before: &[u8], listed: impl FnOnce() -> bool) -> bool {
    match before.trim_ascii_end() {
        [.., b'{' | b'['] => true,
        [key @ .., b':'] => matches!(key.trim_ascii_end(), [.., b'"']),
        [.., b','] => listed(),
        _ => false,
    }
}

/// The bytes that open anything.
const OPENS: u128 = 1 << b'"' | 1 << b'\'' | 1 << b'(' | 1 << b'[';
/// The bytes that open or close anything, where nothing is open, in a `"` string and elsewhere.
static OPENERS: [ByteClass; 3] = {
    let any = OPENS | 1 << b'\n' | 1 << b')' | 1 << b']';
    let quoted = ByteClass::new(any & !(1 << b'\''));
    [ByteClass::new(OPENS), quoted, ByteClass::new(any)]
};

/// What is open at each place in one text, read once from left to right
/// however many places are asked about, in any order.
///
/// A `(` or `[` counts only where it was opened: inside the double-quoted
/// string open at a pair, or outside any string. A byte a backslash escapes
/// opens and closes nothing, except that a `\"` that [`closes_inner_string`]
/// takes for a delimiter opens and closes a string inside a double-quoted one,
/// and any `"` outside a string opens [`Enclosed::string`].
#[derive(Debug, Clone, Default)]
pub(super) struct Open {
    /// How far the text has been read.
    at: usize,
    /// What is open there, as [`Enclosed::of`] reads it.
    now: u8,
    /// Each change of what is open, and the place it holds from.
    changes: Vec<(usize, u8)>,
    /// Open `(` and `[`, outside a double-quoted string and inside one.
    depth: [[usize; 2]; 2],
    /// Whether a `{` opened a name on the line, and in the string open there, so one after a `,` is one.
    names: [bool; 2],
    /// Each `[` still open outside a string on the lines above.
    above: usize,
    /// The run last read of an outermost string, then of a `\"` one, its end included.
    runs: [Range<usize>; 2],
    ahead: Ahead,
    /// Where the text [`Open::keep`] names sits.
    kept: Option<(usize, usize)>,
}

impl Open {
    /// Starts on another text.
    pub(super) fn restart(&mut self) {
        let mut changes = std::mem::take(&mut self.changes);
        changes.clear();
        *self = Self {
            changes,
            ..Self::default()
        };
    }

    /// Lets each layer that reads `text` go on from the last. Only for a text borrowed until
    /// [`Open::restart`], so no other sits in its place.
    pub(super) fn keep(&mut self, text: &[u8]) {
        self.kept = Some((text.as_ptr().addr(), text.len()));
    }

    /// Starts on `text`, or goes on when it's the one kept.
    pub(super) fn on(&mut self, text: &[u8]) {
        if self.kept != Some((text.as_ptr().addr(), text.len())) {
            self.restart();
        }
    }

    /// Reads on to `to`, or past the `next` change alone, and whether it met one.
    fn read(&mut self, text: &[u8], to: usize, next: bool) -> bool {
        use Enclosed as E;
        let (mut now, held) = (self.now, self.changes.len());
        while self.at < to && !(next && self.changes.len() > held) {
            let was = now;
            let (quoted, bracket) = (was & E::QUOTED != 0, was & E::BRACKET != 0);
            let openers = if was & E::DOUBLE != 0 {
                &OPENERS[1]
            } else {
                &OPENERS[usize::from(was != 0 || self.above > 0 || self.names[0]) * 2]
            };
            let i = self.at + openers.until(&text[self.at..to]);
            self.at = to.min(i + 1);
            if i == to {
                break;
            }
            let (b, before) = (text[i], &text[..i]);
            let run = backslash_run(before);
            let escaped = run % 2 == 1;
            let mut string = was & (E::DOUBLE | E::SINGLE);
            let (opens, closes) = match b {
                b'"' => (E::DOUBLE, E::DOUBLE),
                b'\'' if before.last().is_some_and(u8::is_ascii_alphanumeric) => (0, E::SINGLE),
                b'\'' => (E::SINGLE, E::SINGLE),
                b'\n' => (0, E::DOUBLE | E::SINGLE),
                _ => (0, 0),
            };
            if string == 0 {
                string = opens;
            } else if !escaped {
                string &= !closes;
            }
            match b {
                b'\n' => {
                    self.above += self.depth[0][1];
                    self.names[0] = self.names[0]
                        && matches!(
                            before[i.saturating_sub(32)..].trim_ascii_end(),
                            [.., b',' | b'{' | b'[']
                        );
                    (now, self.depth) = Default::default();
                }
                b'"' if quoted && closes_inner_string(run) => {
                    let before = before[..i - run].trim_ascii_end();
                    self.names[1] |= before.ends_with(b"{");
                    now &= !(E::INNER | E::INNER_JSON);
                    if was & E::INNER == 0 {
                        let json = in_json(before, || bracket || self.names[1]);
                        now |= E::INNER | if json { E::INNER_JSON } else { 0 };
                    }
                }
                b'\'' => {}
                _ if escaped => {}
                b'"' => {
                    let before = before.trim_ascii_end();
                    let object = before.ends_with(b"{");
                    let word = |&b: &u8| b.is_ascii_alphabetic() || b == b'\\';
                    // A `"` a word left open before a JSON object is no string's.
                    let again =
                        object && quoted && was & E::JSON == 0 && text.get(i + 1).is_some_and(word);
                    if again {
                        string = E::DOUBLE;
                    }
                    let opens = !quoted || again;
                    self.names = [self.names[0] || opens && object, false];
                    // Past a `,` a name has a `:` after it, where a CSV cell has none.
                    let named = |n| text[i + n + 2..].trim_ascii_start().starts_with(b":");
                    let named = |rest| memchr::memchr(b'"', rest).is_some_and(named);
                    let listed =
                        || bracket || self.above > 0 || self.names[0] && named(&text[i + 1..]);
                    now = match opens {
                        true if in_json(before, listed) => E::QUOTED | E::JSON,
                        true => E::QUOTED,
                        false => 0,
                    };
                    self.depth[1] = [0; 2];
                }
                _ => {
                    let kind = usize::from(matches!(b, b'[' | b']'));
                    let depth = &mut self.depth[usize::from(quoted)][kind];
                    if b == b']' && !quoted && *depth == 0 {
                        self.above = self.above.saturating_sub(1);
                    }
                    *depth = match b {
                        b'(' | b'[' => *depth + 1,
                        _ => depth.saturating_sub(1),
                    };
                }
            }
            let depth = self.depth[usize::from(now & E::QUOTED != 0)];
            now &= !(E::PAREN | E::BRACKET | E::DOUBLE | E::SINGLE);
            now |= string | u8::from(depth[0] > 0) | u8::from(depth[1] > 0) << 1;
            if now != was {
                if self.changes.capacity() == 0 {
                    self.changes.reserve(32);
                }
                self.changes.push((self.at, now));
                // Past the close of a JSON string with nothing else to read in it, all is as before it.
                if now & E::JSON != 0 && now & E::DOUBLE != 0 && !quoted {
                    let close = self.at + OPENERS[1].until(&text[self.at..to]);
                    if close < to && text[close] == b'"' && text[close - 1] != b'\\' {
                        self.at = close + 1;
                        self.changes.push((self.at, was));
                        now = was;
                    }
                }
            }
        }
        self.now = now;
        self.changes.len() > held
    }

    /// The place in `changes` of the first one past `at`.
    fn after(&self, at: usize) -> usize {
        self.changes.partition_point(|&(from, _)| from <= at)
    }

    /// What is open at `at`.
    pub(super) fn at(&mut self, text: &[u8], at: usize) -> Enclosed {
        self.read(text, at, false);
        if at == self.at {
            return Enclosed::of(self.now);
        }
        let last = self.after(at).checked_sub(1);
        Enclosed::of(last.map_or(0, |i| self.changes[i].1))
    }

    /// The next byte past `at` that opens or closes an outermost string, or a
    /// `\"` one when `inner`, or the end of `text`.
    fn end(&mut self, text: &[u8], at: usize, inner: bool) -> usize {
        let kind = usize::from(inner);
        if !self.runs[kind].contains(&at) {
            let held = |open: Enclosed| (open.inner() && inner, open.string.filter(|_| !inner));
            let here = held(self.at(text, at));
            let mut next = self.after(at);
            let end = loop {
                match self.changes.get(next).copied() {
                    Some((_, now)) if held(Enclosed::of(now)) == here => next += 1,
                    Some((from, _)) => break from - 1,
                    None if self.read(text, text.len(), true) => {}
                    None => break text.len(),
                }
            };
            self.runs[kind] = at..end + 1;
        }
        self.runs[kind].end - 1
    }

    /// The closing quote of the outermost string holding `at`, or `None` when
    /// no string holds it or that string doesn't close on its line.
    fn close(&mut self, text: &[u8], at: usize) -> Option<usize> {
        let quote = self.at(text, at).string?;
        let end = self.end(text, at, false);
        (text.get(end) == Some(&quote)).then_some(end)
    }
}

/// The bytes read to find where each value of a text ends, some of them once a value.
#[derive(Debug, Clone, Default)]
struct Ahead(usize);

impl Ahead {
    const fn read(&mut self, bytes: usize) {
        self.0 = self.0.saturating_add(bytes);
    }

    /// Whether a text of `len` bytes had more than 16 times that and 4,096 read, so its other
    /// values mask unread. A count no `usize` holds is always more.
    const fn spent(&self, len: usize) -> bool {
        self.0 >= len.saturating_mul(16).saturating_add(4097)
    }
}

/// Where a character of an unquoted value sits, as [`Nesting`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Within {
    /// A backslash escapes it.
    Escaped,
    /// Inside a quote, `(`, `[` or `{` the value opened, or one of those
    /// opening or closing.
    Nested,
    /// Outside anything the value opened.
    Bare,
}

/// What an unquoted value has opened so far, read one character at a time:
/// a `\` escape, a quoted run, and `(`, `[` and `{` depth. Only a bare
/// character can close the pair around the value, so a `)` inside the
/// credential never ends it early.
#[derive(Default)]
struct Nesting {
    escaped: bool,
    quote: Option<char>,
    /// Open `(`, `[` and `{`.
    depth: [usize; 3],
}

impl Nesting {
    /// Reads `c`, the next character of the value, where any of `quotes`
    /// opens a quoted run. A line break is bare even after a `\`, so a value
    /// never runs onto the next line.
    fn read(&mut self, c: char, quotes: &[char]) -> Within {
        if std::mem::take(&mut self.escaped) && !matches!(c, '\n' | '\r') {
            return Within::Escaped;
        }
        if matches!(c, '\n' | '\r') {
            return Within::Bare;
        }
        if c == '\\' {
            self.escaped = true;
        }
        if let Some(open) = self.quote {
            if c == open {
                self.quote = None;
            }
            return Within::Nested;
        }
        let kind = match c {
            '(' | ')' => 0,
            '[' | ']' => 1,
            '{' | '}' => 2,
            _ if quotes.contains(&c) => {
                self.quote = Some(c);
                return Within::Nested;
            }
            _ if self.depth == [0; 3] => return Within::Bare,
            _ => return Within::Nested,
        };
        if matches!(c, '(' | '[' | '{') {
            self.depth[kind] += 1;
            return Within::Nested;
        }
        if self.depth[kind] > 0 {
            self.depth[kind] -= 1;
            return Within::Nested;
        }
        if self.depth == [0; 3] {
            Within::Bare
        } else {
            Within::Nested
        }
    }
}

/// Whether the key at `head` is a role word of `role`: `name`, `key`,
/// `field` or `header` for a name, `value` or `val` for a value.
fn has_role(text: &str, head: &Head, role: Role) -> bool {
    let key = &text[head.start..head.key_end];
    super::is_role_word(key) && super::role_of(key) == role
}

/// Whether `gap`, between a name's value and the next key, holds only blanks
/// and at most one `;`, `,` or `&`.
fn pairs_across(gap: &str) -> bool {
    let gap = gap.trim_start_matches(is_blank);
    let gap = gap.strip_prefix([';', ',', '&']).unwrap_or(gap);
    gap.trim_start_matches(is_blank).is_empty()
}

/// A value as read, without the `\"` or the one pair of quotes around it.
fn without_quotes(value: &str) -> Cow<'_, str> {
    let inner = value.strip_prefix("\\\"");
    unquoted(inner.and_then(|v| v.strip_suffix("\\\"")).unwrap_or(value))
}

/// What the key at `head` names: its own name, a header name of words set
/// apart by single spaces as `API Key:`, or a credential word before its last
/// name as `user[password][confirm]`.
fn key_names(
    text: &str,
    head: &Head,
    copied: usize,
    separator: Separator,
    matcher: &CredentialMatcher,
    spellings: &mut Spellings,
) -> NameMatch {
    let (name_start, name_end) = head.name;
    let mut found = matcher.name_match(&text[name_start..name_end], "", spellings);
    if found == NameMatch::None
        && separator == Separator::Colon
        && name_start == head.start
        && let Some(spaced) = spaced_start(text, copied, head.start)
    {
        found = matcher.name_match(&text[spaced..name_end], "", spellings);
    }
    if found == NameMatch::None && head.name != (head.start, head.key_end) {
        let key = &text[head.start..head.key_end];
        found = matcher.field_name_match(key, "", spellings);
    }
    found
}

/// Terms that are everyday English words, so a `term:` set in a sentence is
/// prose. `pin` and `otp` stay out: a short code after them has no other layer.
const PROSE_TERMS: [&str; 5] = ["pass", "auth", "token", "email", "phone"];

/// The most bytes an ordinary word takes.
const LONGEST_WORD: usize = 128;

/// Whether the `key:` at `head` is one of [`PROSE_TERMS`], or its plural, after
/// an ordinary word, as in `Did not pass: quality`, so its value stays.
///
/// The word before it is no ordinary one where it holds `=` or `:`, follows a
/// `key:`, names a credential, or spells a longer term with this one, as
/// `API token:` does.
fn in_prose(text: &str, head: &Head, matcher: &CredentialMatcher) -> bool {
    let mark = |c: char| c.is_ascii_punctuation() && !matches!(c, '_' | '.' | '-');
    let key = text[head.start..head.key_end].trim_end();
    let key = key.trim_end_matches(mark).trim_end();
    let Some(term) = PROSE_TERMS.iter().find(|term| {
        let tail = key.get(term.len()..);
        matches!(tail, Some("" | "s" | "S")) && key[..term.len()].eq_ignore_ascii_case(term)
    }) else {
        return false;
    };
    let said = text[..head.start].trim_end_matches(' ');
    if head.name != (head.start, head.key_end)
        || said.len() == head.start
        || !said.ends_with(char::is_alphanumeric)
    {
        return false;
    }
    let at = said
        .rfind([' ', '\t', '\n', '\r'])
        .map_or(0, |space| space + 1);
    let word = &said[at..];
    if word.len() > LONGEST_WORD
        || word.contains(['=', ':'])
        || said[..at].trim_end().ends_with(':')
        || matcher.matches(word, "")
    {
        return false;
    }
    let mut spelled = String::new();
    joined_words_into(&format!("{word} {term}"), &mut spelled);
    let spelled = spelled.as_bytes();
    let mut terms = matcher.ending_like(spelled);
    !terms.any(|longer| longer.len() > term.len() && ends_with_term(spelled, longer, false))
}

/// The value of the `name=` just before the `value=` at `head`, as
/// `name="AdminPassword"; value="x"` writes a credential's value.
fn paired<'t>(
    text: &'t str,
    head: &Head,
    before: Option<Head>,
    separator: Separator,
    values: &mut Values<'_>,
) -> Option<Cow<'t, str>> {
    let name = before.filter(|name| {
        separator == Separator::Equals
            && has_role(text, head, Role::Value)
            && has_role(text, name, Role::Name)
    })?;
    let enclosed = values.open.at(text.as_bytes(), key_open(text, &name));
    let end = values
        .equals_before(name.end, head.end, enclosed)?
        .end
        .filter(|&end| end <= head.start && pairs_across(&text[end..head.start]))?;
    Some(without_quotes(&text[name.end..end]))
}

/// The `value=` just before the `name=` at `head`, its value's span and cover, and the name the
/// `name=` gives it, as `value="x"; name="AdminPassword"` writes a credential's name last.
fn paired_after<'t>(
    text: &'t str,
    head: &Head,
    before: Option<Head>,
    separator: Separator,
    values: &mut Values<'_>,
) -> Option<(Span, Cow<'t, str>)> {
    let value = before.filter(|value| {
        separator == Separator::Equals
            && has_role(text, head, Role::Name)
            && has_role(text, value, Role::Value)
    })?;
    let enclosed = values.open.at(text.as_bytes(), key_open(text, &value));
    let read = values.equals_before(value.end, head.end, enclosed)?;
    let end = read
        .end
        .filter(|&end| end <= head.start && pairs_across(&text[end..head.start]))?;
    let name_end = values
        .equals_before(head.end, head.end + QUOTED_KEY_MAX, enclosed)?
        .end?;
    let span = Span {
        start: value.end,
        end,
        cover: read.cover.inside(enclosed.quote),
    };
    Some((span, without_quotes(&text[head.end..name_end])))
}

/// The value after every `separator` key that `matcher` names a credential, and the run past each one.
///
/// Only a credential key's value is consumed, so a key inside another pair's
/// value, as in `config:password:x`, is still checked.
#[allow(
    clippy::too_many_lines,
    reason = "one pass over the keys, each step a guard on the value it reads"
)]
fn pair_spans(
    text: &str,
    separator: Separator,
    matcher: &CredentialMatcher,
    mask: Mask<'_>,
    spellings: &mut Spellings,
    open: &mut Open,
) -> (Vec<Span>, Vec<Span>) {
    let mut values = Values::new(text, open);
    let mut spans = Vec::new();
    let mut runs = Vec::new();
    let mut copied = 0;
    let mut from = 0;
    let mut previous: Option<Head> = None;
    let mut keyed: Option<(Head, Separator)> = None;
    let mut line = LineBreak::new(matcher);
    while let Some((mut head, separator)) = keyed
        .take()
        .or_else(|| next_head(text, from, separator).map(|head| (head, separator)))
    {
        from = head.end;
        if values.open.ahead.spent(text.len()) {
            runs.push(Span {
                start: from,
                end: values.text_end().max(from),
                cover: Cover::Mask,
            });
            break;
        }
        let before = previous.take();
        if head.start < copied {
            continue;
        }
        let mut found = key_names(text, &head, copied, separator, matcher, spellings);
        // A quoted key its own characters read only in part names what its whole string does.
        if found == NameMatch::None && copied <= head.quoted && head.quoted < head.start {
            found = matcher.field_name_match(&text[head.quoted..head.key_end], "", spellings);
            if found != NameMatch::None {
                head.start = head.quoted;
                head.name = (head.quoted, head.key_end);
            }
        }
        // The letter of `\ntoken=` is no part of the name, unless they name one
        // together, as in `C:\token=`.
        if found == NameMatch::None
            && head.start + 1 < head.key_end
            && is_escape_letter(text, head.start)
        {
            head.start += 1;
            head.name.0 = head.name.0.max(head.start);
            found = key_names(text, &head, copied, separator, matcher, spellings);
        }
        previous = super::is_role_word(&text[head.start..head.key_end]).then_some(head);
        let (name_start, name_end) = head.name;
        // A pair keeps its value from pairing with the `name=` after it. A credential's
        // `name=` still pairs with the `value=` after it, so a later value always masks.
        if found == NameMatch::None
            && let Some(name) = paired(text, &head, before, separator, &mut values)
        {
            previous = None;
            found = matcher.field_name_match(&name, "", spellings);
        }
        if found == NameMatch::None
            && let Some((span, name)) = paired_after(text, &head, before, separator, &mut values)
        {
            let value = &text[span.start..span.end];
            let named = matcher.field_name_match(&name, "", spellings);
            if named == NameMatch::None {
                previous = None;
            }
            // As after a name first: a boolean, or a number named by a plural, holds no secret.
            if named != NameMatch::None
                && !(named == NameMatch::Plural && is_number(value.as_bytes()))
                && !is_boolean(value)
                && span.start >= copied
                && !masked_already(value, mask)
            {
                spans.push(span);
                copied = span.end;
            }
            continue;
        }
        if found == NameMatch::None
            || (separator == Separator::Colon && in_prose(text, &head, matcher))
            || text[head.key_end..head.end].contains(['\n', '\r'])
                && opens_pair(&text[head.end..], matcher)
        {
            continue;
        }
        let open = key_open(text, &head);
        let enclosed = values.open.at(text.as_bytes(), open);
        if let Some(end) = bare_mask_end(&mut values, &head, mask, separator, enclosed) {
            from = end;
            continue;
        }
        // Inside a JSON string, a bare `"` after the key ends that string, so no value follows.
        if head.escaped && text.as_bytes().get(head.end) == Some(&b'"') {
            continue;
        }
        let mut header = header_of(spellings.spelled());
        // `Proxy Authentication:`, matched on its last word, reads as all its words name.
        if header == Header::Plain
            && separator == Separator::Colon
            && name_start == head.start
            && let Some(spaced) = spaced_start(text, copied, head.start)
        {
            header = header_of(&joined_words(&text[spaced..name_end]));
        }
        let value_at = |values: &mut Values<'_>, at: usize| match separator {
            Separator::Colon => values.colon(at, header, enclosed),
            Separator::Equals => values.equals(at, header, enclosed),
        };
        // A list or object stops at its close where a value would, else the
        // value runs on from there, so `[MASK]x` reads as one value.
        let read = match values.closes_key(head.start, head.end, enclosed) {
            Some(close) if close == head.end => continue,
            Some(close) => Read::whole(close, Cover::Mask),
            None => match values.container(head.end, enclosed) {
                Some(end) => {
                    let rest = &text[end..];
                    let stops = rest.chars().next().is_none_or(|c| {
                        enclosed.closes(c)
                            || match separator {
                                Separator::Colon => ends_colon_value(c),
                                // `}` closes a hash, as in `{"password"=>[x]}`.
                                Separator::Equals => {
                                    c == '}'
                                        || ends_equals_value(rest)
                                        || (matches!(c, ',' | ';') && key_follows(&rest[1..]))
                                }
                            }
                    });
                    if stops {
                        Read::whole(end, key_cover(text, &head, open))
                    } else {
                        value_at(&mut values, end).through(end)
                    }
                }
                None => value_at(&mut values, head.end),
            },
        };
        // Most values end by no quote, and need no string's close found.
        let quoted =
            |end| text[..end].ends_with(is_quote_mark) || text[end..].starts_with(is_quote_mark);
        let further = read.end.and_then(|end| {
            let unclear = header == Header::Plain && holds_next(text, &head, end, matcher);
            if !unclear && !quoted(end) {
                return None;
            }
            let close = values.close(head.end).unwrap_or(text.len());
            let (value, string) = (head.end..end, (close, enclosed.quote));
            if unclear {
                return Some(line.unclear(text, value, string));
            }
            line.runs_on(text, value, string, next_pair(header))
        });
        let read = Read {
            reach: read.reach.max(further.unwrap_or(0)),
            ..read
        };
        keyed = read
            .end
            .and_then(|end| keyed_by(text, (&head, enclosed), end));
        // After a quoted key, a JSON null holds no secret and a JSON number
        // takes the mask in the key's quotes, so JSON stays JSON.
        let scalar = read
            .end
            .filter(|&end| {
                separator == Separator::Colon
                    && open < head.start
                    && read.cover == Cover::Mask
                    && read.reach <= end
            })
            .map(|end| &text[head.end..end]);
        if scalar == Some("null") {
            continue;
        }
        let read = Read {
            cover: if scalar.is_some_and(|s| crate::sub::core::number::is_json_number(s.as_bytes()))
            {
                key_cover(text, &head, open)
            } else {
                read.cover.inside(enclosed.quote)
            },
            ..read
        };
        // A flag joined to nothing, as `--password=` ending its line, has no value to mask.
        if read.end == Some(head.end)
            && read.reach <= head.end
            && next_flag(&text.as_bytes()[..head.end], head.start)
                .is_some_and(|name| name <= head.start + 2)
        {
            continue;
        }
        if let Some(end) = read.end
            && read.reach <= end
            && masked_already(&text[head.end..end], mask)
        {
            from = end;
            continue;
        }
        if found == NameMatch::Plural
            && read
                .end
                .is_some_and(|end| read.reach <= end && is_number(&text.as_bytes()[head.end..end]))
        {
            continue;
        }
        if read.end.is_some_and(|end| {
            let value = &text[head.end..end];
            read.reach <= end
                && (is_boolean(value)
                    || (is_outcome(value) && reports_outcome(matcher, spellings.spelled())))
        }) {
            continue;
        }
        let low = read.end.unwrap_or(head.end);
        if let Some(end) = read.end {
            spans.push(Span {
                start: head.end,
                end,
                cover: read.cover,
            });
            copied = end;
        }
        if read.reach > low {
            let cover = if read.end.is_some() {
                Cover::Cut
            } else {
                read.cover
            };
            runs.push(Span {
                start: low,
                end: read.reach,
                cover,
            });
        }
    }
    (spans, runs)
}

/// The key a value ending at `end` closes, as `word` does in `"pass=word"=x`,
/// named as the value's own key at `head` is, and the separator after it.
fn keyed_by(
    text: &str,
    (head, enclosed): (&Head, Enclosed),
    end: usize,
) -> Option<(Head, Separator)> {
    let escaped = text[end..].starts_with("\\\"");
    let close = end + usize::from(escaped);
    let quote = text[close..].chars().next().filter(|&quote| match quote {
        '"' => enclosed.quoted(),
        quote => quote == '\'' && text[..head.start].ends_with(quote),
    })?;
    let start = close + quote.len_utf8();
    let both = [Separator::Colon, Separator::Equals];
    both.into_iter().find_map(|separator| {
        let head = Head {
            start,
            key_end: start,
            end: separator_end(text, start, start, separator)?,
            quoted: start,
            escaped,
            ..*head
        };
        Some((head, separator))
    })
}

/// Replaces each span by its cover.
///
/// Spans that overlap or touch merge, and the first of them decides the cover,
/// so a value and the run past it come out as one mask.
fn mask_spans(out: &mut Masked<'_, '_>, mut spans: Vec<Span>) {
    spans.sort_by_key(|span| (span.start, span.cover == Cover::Cut));
    let mut spans = spans.into_iter().peekable();
    while let Some(first) = spans.next() {
        let mut end = first.end;
        while let Some(next) = spans.next_if(|next| next.start <= end) {
            end = end.max(next.end);
        }
        out.write(first.start..end, first.start..first.end, first.cover, "");
    }
}

/// Where the names a pair may read in `text` end: past the last separator of a plain one, only
/// the value of a `name=` is one.
fn names_end(text: &[u8], plain: bool) -> usize {
    if !plain || text.len() <= SHORT {
        return text.len();
    }
    let mut from = 0;
    let named = |at: usize| {
        // Read back to the `=` before it, so each byte is read once.
        let key = &text[std::mem::replace(&mut from, at + 1)..at];
        let end = key.iter().rposition(u8::is_ascii_alphanumeric);
        let key = &key[..end.map_or(0, |last| last + 1)];
        let mut words = super::NAME_WORDS.iter();
        text[at] == b'%' || words.any(|word| ends_with_fold(key, word))
    };
    memchr::memrchr3(b':', b'=', b'%', text)
        .filter(|&at| text.len() - at > SHORT)
        .filter(|_| !memchr::memchr2_iter(b'=', b'%', text).any(named))
        .unwrap_or(text.len())
}

/// `text` with the value after every `key: value`, then every `key=value`, whose key `matcher` names a credential replaced by `mask`.
///
/// Each pass replaces a value only as far as its first reading goes, and the
/// equals pass reads the colon pass's output. The run past a value that never
/// closes, or past a `Name(...)` value that first reading does not take
/// whole, is masked after both passes, so a key inside a run is still read
/// and its value still masked.
fn mask_pairs<'a>(
    text: Cow<'a, str>,
    matcher: &CredentialMatcher,
    mask: Mask<'_>,
    spellings: &mut Spellings,
    n: &mut Written,
    open: &mut Open,
) -> Cow<'a, str> {
    let (bytes, by) = (text.as_bytes(), (mask, matcher));
    let plain = spellings.plain();
    let separated = memchr::memchr3(b':', b'=', b'%', bytes).is_some()
        || (!plain && memchr::memchr(0xEF, bytes).is_some());
    if !separated || !matcher.may_name_in_text(&text[..names_end(bytes, plain)], plain) {
        return text;
    }
    let (spans, mut runs) = pair_spans(&text, Separator::Colon, matcher, mask, spellings, open);
    let text = pass(text, by, n, open, |out| {
        mask_spans(out, spans);
        for run in &mut runs {
            (run.start, run.end) = (out.n.placed(run.start), out.n.placed(run.end));
        }
    });
    let (mut spans, more) = pair_spans(&text, Separator::Equals, matcher, mask, spellings, open);
    spans.extend(more);
    spans.extend(runs);
    pass(text, by, n, open, |out| mask_spans(out, spans))
}

/// `text` with every credential in it replaced by `mask`.
///
/// Masks, in order: URL passwords, signed URL query parameters such as
/// `?sig=` and `&X-Amz-Signature=`, the quoted value after `Illegal header
/// value`, bearer tokens, the plain text given to `ConvertTo-SecureString`,
/// the value after a `--key value` flag, the `value=` after a
/// `name=` that names a credential, the value after `key: value`
/// or `key::value` and the value after `key=value`, where `matcher` names the
/// key a credential. After an authorization header key the value is the scheme
/// and its credentials, so `Authorization: Basic ...` masks whole, and so is a
/// value opening with an authentication scheme after any credential key. After
/// a cookie header key the value runs to the end of its line. A `[` or `{`
/// value masks whole, to its balanced close. Last, after any
/// other `key:`, a scheme's credential is masked and the scheme stays, as in
/// `X-Upstream: Basic [MASK]`.
pub fn mask_text<'a>(text: &'a str, matcher: &CredentialMatcher, mask: &str) -> Cow<'a, str> {
    mask_text_with(text, matcher, mask, &mut Spellings::default()).0
}

/// As [`mask_text`], with the number of masks written, spelling keys into
/// `spellings` so a caller that keeps one allocates nothing for a key once it
/// has grown.
pub fn mask_text_with<'a>(
    text: &'a str,
    matcher: &CredentialMatcher,
    mask: &str,
    spellings: &mut Spellings,
) -> (Cow<'a, str>, usize) {
    let (mut n, mask) = (Written::default(), Mask::plain(mask));
    spellings.open.restart();
    let is_break = |c| matches!(c, '\n' | '\r' | '\t');
    let shadow = memchr::memchr2(0x1b, b'\\', text.as_bytes())
        // A line break in the mask would end the mask's own token.
        .filter(|&first| !mask.text.contains(is_break) && may_shadow(&text.as_bytes()[first..]))
        .and_then(|_| blanked(text.as_bytes(), &mut spellings.open, |_| false))
        // A code and a blank are ASCII, so the shadow is as valid as the text.
        .and_then(|(shadow, codes)| Some((String::from_utf8(shadow).ok()?, codes)));
    let Some((shadow, codes)) = shadow else {
        let text = mask_text_written(text, matcher, mask, spellings, &mut n);
        return (text, n.count);
    };
    n.codes = codes;
    let Cow::Owned(out) = mask_text_written(&shadow, matcher, mask, spellings, &mut n) else {
        return (Cow::Borrowed(text), 0);
    };
    let out = restore(out.as_bytes(), text.as_bytes(), &n.codes);
    let out = String::from_utf8(out).unwrap_or_else(|_| mask.text.to_owned());
    (Cow::Owned(out), n.count)
}

/// As [`mask_text_with`], each credential replaced by the token `mask`
/// writes for it, and each token written counted and placed in `n`, whose
/// spans name the tokens already in `text` and, on return, those in the text
/// returned. `spellings.open` has read `text` or nothing.
pub(super) fn mask_text_written<'a>(
    text: &'a str,
    matcher: &CredentialMatcher,
    mask: Mask<'_>,
    spellings: &mut Spellings,
    n: &mut Written,
) -> Cow<'a, str> {
    let (mut open, by) = (std::mem::take(&mut spellings.open), (mask, matcher));
    let text = pass(text.into(), by, n, &mut open, |out| {
        mask_url_passwords(out, true);
    });
    let text = pass(text, by, n, &mut open, mask_query_signatures);
    let text = pass(text, by, n, &mut open, mask_refused_headers);
    let text = pass(text, by, n, &mut open, mask_bearer);
    let text = pass(text, by, n, &mut open, mask_secure_strings);
    let text = pass(text, by, n, &mut open, |out| {
        mask_flags(out, matcher, spellings);
    });
    let text = mask_pairs(text, matcher, mask, spellings, n, &mut open);
    let text = pass(text, by, n, &mut open, mask_header_schemes);
    spellings.open = open;
    text
}

/// `false` only when [`mask_text`] leaves `text` as it is: every pass needs
/// one of these bytes, `:` or `=` before a value, or the `%` of an encoded one,
/// or the lead byte `0xEF` of a full-width one, `?` or `&` before a signed
/// parameter, the `b` of `bearer` and a token after it, the `v` of
/// one of [`REFUSED_HEADERS`] and a quote after it, or of [`SECURE_STRING`], or the
/// `-` of a command-line flag.
pub(crate) fn may_mask(text: &[u8], plain: bool) -> bool {
    if text.len() < TINY {
        let held = TinyBytes::of(text);
        return ("bearer ".len() < text.len() && held.has(TinyBytes::B))
            || held.has(TinyBytes::PAIR)
            || (!plain && held.has(TinyBytes::FULL_WIDTH))
            || (held.has(TinyBytes::DASH) && next_flag(text, 0).is_some());
    }
    let bearer = "bearer ".len() < text.len() && memchr::memchr2(b'b', b'B', text).is_some();
    let refused =
        REFUSED_HEADERS[0].len() < text.len() && memchr::memchr2(b'v', b'V', text).is_some();
    bearer
        || refused
        || memchr::memchr3(b':', b'=', b'?', text).is_some()
        || if plain {
            memchr::memchr2(b'&', b'%', text).is_some()
        } else {
            memchr::memchr3(b'&', b'%', 0xEF, text).is_some()
        }
        || next_flag(text, 0).is_some()
}

#[cfg(test)]
thread_local! {
    static PLAIN_OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether a test has forced every text to read as not plain, so each takes the general paths.
#[cfg(test)]
pub(crate) fn plain_forced_off() -> bool {
    PLAIN_OFF.get()
}

/// Run `run` with every text read as not plain, which is how the general paths are held to the fast ones.
#[cfg(test)]
pub(crate) fn with_plain_off<T>(run: impl FnOnce() -> T) -> T {
    /// Puts the switch back, whether `run` returns or panics.
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            PLAIN_OFF.set(false);
        }
    }
    let _restore = Restore;
    PLAIN_OFF.set(true);
    run()
}

/// Texts shorter than this are read byte by byte, where a vector scan's set-up
/// costs more than the bytes it saves.
const SHORT: usize = 64;

/// Texts shorter than this, as a key mostly is, are read once for every
/// gate's bytes, where memchr reads them a byte at a time for each call.
pub(crate) const TINY: usize = 16;

/// The bytes a gate asks about that a tiny text holds, read from one table.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TinyBytes {
    classes: u8,
    digits: usize,
}

impl TinyBytes {
    /// `:`, `=`, `?`, `&` or `%`, as [`may_mask`] reads them.
    const PAIR: u8 = 1;
    /// `0xEF`, a full-width form's lead byte.
    const FULL_WIDTH: u8 = 2;
    /// `b` or `B`.
    const B: u8 = 4;
    /// `@` or `%`.
    pub(crate) const MAIL: u8 = 16;
    /// A byte past ASCII.
    pub(crate) const WIDE: u8 = 32;
    const DIGIT: u8 = 64;
    /// `-`, or `0xE2`, the lead byte of a PowerShell dash, either of which may open a command-line flag.
    const DASH: u8 = 128;

    const TABLE: [u8; 256] = {
        let mut table = [0; 256];
        let mut b = 0_u8;
        loop {
            table[b as usize] = match b {
                b'-' => Self::DASH,
                b':' | b'=' | b'?' | b'&' => Self::PAIR,
                b'%' => Self::PAIR | Self::MAIL,
                b'@' => Self::MAIL,
                0xEF => Self::FULL_WIDTH | Self::WIDE,
                0xE2 => Self::DASH | Self::WIDE,
                b'b' | b'B' => Self::B,
                b'0'..=b'9' => Self::DIGIT,
                0x80.. => Self::WIDE,
                _ => 0,
            };
            if b == u8::MAX {
                break table;
            }
            b += 1;
        }
    };

    pub(crate) fn of(text: &[u8]) -> Self {
        let mut held = Self {
            classes: 0,
            digits: 0,
        };
        for &b in text {
            let class = Self::TABLE[usize::from(b)];
            held.classes |= class;
            held.digits += usize::from(class & Self::DIGIT != 0);
        }
        held
    }

    pub(crate) const fn has(self, class: u8) -> bool {
        self.classes & class != 0
    }

    /// The ASCII digits held.
    pub(crate) const fn digits(self) -> usize {
        self.digits
    }
}

/// Whether `text` is plain: ASCII with no `\` and no ESC byte, so no escape,
/// terminal code or character of another script can read in it. Plain text
/// takes none of the paths those need.
pub(crate) fn is_plain(text: &[u8]) -> bool {
    #[cfg(test)]
    if plain_forced_off() {
        return false;
    }
    if text.len() >= SHORT {
        return plain_and_escape(text).0;
    }
    let (chunks, rest) = text.as_chunks::<8>();
    let whole = chunks
        .iter()
        .all(|&chunk| plain_word(u64::from_le_bytes(chunk)));
    let mut tail = [b' '; 8];
    tail[..rest.len()].copy_from_slice(rest);
    whole && plain_word(u64::from_le_bytes(tail))
}

/// [`is_plain`], and where the first `\` or ESC of a text that isn't sits, from
/// one search, so a text with one is never searched for it again.
pub(crate) fn plain_and_escape(text: &[u8]) -> (bool, Option<usize>) {
    if text.len() < SHORT && is_plain(text) {
        return (true, None);
    }
    let escape = memchr::memchr2(b'\\', 0x1b, text);
    #[cfg(test)]
    if plain_forced_off() {
        return (false, escape);
    }
    (escape.is_none() && text.is_ascii(), escape)
}

/// Whether none of the eight bytes of `word` is past ASCII, `\` or ESC.
const fn plain_word(word: u64) -> bool {
    word & TOPS == 0 && equal(word, b'\\') | equal(word, 0x1b) == 0
}

#[cfg(test)]
mod tests;
