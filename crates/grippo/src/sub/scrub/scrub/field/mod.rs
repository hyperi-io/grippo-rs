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
//! quotes after `Illegal header value`, every bearer token, and the value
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
use std::fmt::Write as _;
use std::ops::Range;
use std::sync::LazyLock;

use super::prefix::{Fold, Prefixes};
use super::written::Written;
use super::{Role, ScrubError};
use crate::sub::core::space::{json_space, skip_space};
use crate::sub::core::terminal::{is_final, is_intermediate, is_param, sequence_len};
use crate::sub::kernel::kernel::lower::{FOLD_BYTES, lower_part};
pub(super) use skeleton::{
    BlankCache, Codes, Form, Shadowed, into_shadow, is_mark, out_of_shadow, shadows,
    skeleton as key_skeleton,
};
use skeleton::{
    code_before, code_len, code_unit, escape_before, escape_len, escapes, is_joiner, may_escape,
    skeleton,
};

mod skeleton;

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
const ABOUT_TERM: [&str; 58] = [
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
    /// The terms, to rule a name out before it's spelled.
    starts: Prefixes,
    /// The terms among [`ANYWHERE`], which count as any whole word of a name.
    anywhere: Vec<String>,
    /// The terms among [`WHOLE`], which no shorter name abbreviates.
    whole: Vec<String>,
}

impl CredentialMatcher {
    /// Build a matcher over `terms`, each read word by word, so `api_key`,
    /// `apikey` and `api-key` are one term. A term is compared as a name is,
    /// through its skeleton, so a combining mark in it reads as the letter it
    /// sits on.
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
        let starts = Prefixes::exact(terms.iter().map(String::as_bytes));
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
            starts,
            anywhere,
            whole,
        }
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
    /// `plain` says the caller knows `text` is [`is_plain`]. Plain text rules a
    /// name out unless its letters and digits hold a whole term, lower-cased,
    /// and so does ASCII with a `\"` or `\\`. A `\u` escape may spell any letter,
    /// so it rules nothing out. A `\b`, `\f`, `\n`, `\r` or `\t` splits a name,
    /// and text past ASCII reads through its skeleton, so both are asked for a
    /// term's first three bytes, as written and with each escape decoded.
    fn may_name_in(&self, text: &str, plain: bool) -> bool {
        let bytes = text.as_bytes();
        if plain || is_plain(bytes) {
            return self.starts.may_hold_whole_folded(bytes, Fold::Alnum);
        }
        self.may_name_in_unplain(text)
    }

    /// [`CredentialMatcher::may_name_in`] for text with an escape, a terminal
    /// code or a character past ASCII in it.
    fn may_name_in_unplain(&self, text: &str) -> bool {
        if may_escape(text) {
            return true;
        }
        // ASCII with no `\u` is its own skeleton and folds in place. A `\t` or `\r` decodes to a
        // separator inside a quoted name, so the letter shows in the fold and not in the name.
        if text.is_ascii() {
            let bytes = text.as_bytes();
            return if has_letter_escape(bytes) {
                self.starts.may_hold_folded(bytes, Fold::Alnum)
                    || self.may_hold_decoded(text, has_encoded_bracket(bytes), true)
            } else {
                self.starts.may_hold_whole_folded(bytes, Fold::Alnum)
            };
        }
        let bytes = text.as_bytes();
        self.starts.may_hold(folded_letters(text).bytes())
            || self.may_hold_decoded(text, has_encoded_bracket(bytes), has_letter_escape(bytes))
    }

    /// Whether `text`, with the `%5B`, `%5D`, `\b`, `\f`, `\n`, `\r` or `\t` in it read as the
    /// bracket or separator each decodes to, may spell a term's first three bytes.
    ///
    /// `brackets` and `escapes` say which kinds the text holds. Each kind is read decoded and as
    /// written, so a text where only one kind decodes is held to the same answer.
    fn may_hold_decoded(&self, text: &str, brackets: bool, escapes: bool) -> bool {
        let bytes = text.as_bytes();
        let readings: &[Decoding] = match (brackets, escapes) {
            (false, false) => return false,
            (true, false) => &[Decoding::Brackets],
            (false, true) => &[Decoding::Escapes],
            (true, true) => &[Decoding::Brackets, Decoding::Escapes, Decoding::Both],
        };
        readings.iter().any(|&reading| {
            if text.is_ascii() {
                near_encodings(&self.starts, bytes, reading)
            } else {
                self.starts
                    .may_hold(folded_letters(&without_encodings(text, reading)).bytes())
            }
        })
    }

    /// [`CredentialMatcher::may_name_in`] for the text layer, which reads a
    /// key's `%5B` and `%5D` as the brackets they encode, so the bytes of
    /// `api%5Bkey%5D` spell `api_key` from letters that don't sit together in
    /// the text's. Text with one is read as a term's first three bytes, as
    /// it is where it is no plain ASCII. Text with a `%XX` escape of a letter
    /// is also read decoded, so `%70assword` spells `password`, and so is text
    /// with a `\xHH` escape, so `pa\x73sword` does.
    fn may_name_in_text(&self, text: &str, plain: bool) -> bool {
        let bytes = text.as_bytes();
        if self.may_name_in(text, plain) {
            return true;
        }
        if !plain && has_hex_escape(bytes) && self.may_name_in(&decoded_key(text), false) {
            return true;
        }
        // Both readings below need a `%`, so one search rules both out.
        let Some(first) = memchr::memchr(b'%', bytes) else {
            return false;
        };
        let escaped = &bytes[first..];
        (has_encoded_bracket(escaped)
            && (self.starts.may_hold_folded(bytes, Fold::Alnum)
                || self.may_hold_decoded(text, true, has_letter_escape(bytes))))
            || (has_key_percent(escaped) && self.may_name_in(&decoded_key(text), false))
    }

    /// The terms that end in the last letter or digit of `name`.
    fn ending_like(&self, name: &[u8]) -> impl Iterator<Item = &[u8]> {
        let last = name.iter().rev().find(|&&b| b != b'_');
        last.map_or(&[][..], |&b| &self.by_last[usize::from(b)])
            .iter()
            .map(|&i| self.terms[i].as_bytes())
    }

    /// Whether `spelled`, a name's words joined by `_`, ends in a term longer than `len` bytes.
    fn ends_in_term_over(&self, spelled: &[u8], len: usize) -> bool {
        self.ending_like(spelled)
            .any(|term| term.len() > len && ends_with_term(spelled, term, false))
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

    /// [`CredentialMatcher::name_match`] for a field's name, which reads a name
    /// holding a `%` or `\` decoded where it matches nothing as written, so the
    /// members `%70assword` and `pa\x73sword` are `password`.
    fn field_name_match(&self, name: &str, parent: &str, buf: &mut Spellings) -> NameMatch {
        let mut found = self.name_match(name, parent, buf);
        if found == NameMatch::None && memchr::memchr2(b'%', b'\\', name.as_bytes()).is_some() {
            found = decoded_name_match(self, name, parent, buf);
        }
        if found == NameMatch::None && memchr::memchr2(b':', b'=', name.as_bytes()).is_some() {
            let decoded = decoded_key(name);
            // Terminal codes in a name draw nothing, so the words either side of one join.
            let uncoded = crate::sub::core::terminal::stripped(decoded.as_bytes())
                .and_then(|bytes| String::from_utf8(bytes).ok());
            let name = uncoded.as_deref().unwrap_or(&decoded);
            let plain = buf.plain();
            buf.set_plain(plain && matches!(decoded, Cow::Borrowed(_)) && uncoded.is_none());
            found = self.separated_name_match(name, buf);
            buf.set_plain(plain);
        }
        found
    }

    /// Whether `lead`, the text before the prose word `term` in a name, ends in an ordinary
    /// word and spaces, as [`in_prose`] reads a sentence.
    fn after_a_word(&self, lead: &str, term: &str) -> bool {
        let word = lead.trim_end_matches(' ');
        if word.len() == lead.len() || !word.ends_with(char::is_alphanumeric) {
            return false;
        }
        let word = word.rsplit([' ', '\t']).next().unwrap_or(word);
        ordinary(word, term, self)
    }

    /// What a credential word before a `:` or `=` in `name` names, as the text layer reads
    /// `"passcode=word":` as one key: the text since the last separator, or its last word, read
    /// once each. A prose word after a word and before `: `, as in `Did not pass: quality`, names
    /// nothing.
    fn separated_name_match(&self, name: &str, buf: &mut Spellings) -> NameMatch {
        let mut floor = 0;
        for at in memchr::memchr2_iter(b':', b'=', name.as_bytes()) {
            let before = name[floor..at].trim_end_matches(is_gap);
            let key = before.len()
                - before
                    .chars()
                    .rev()
                    .take_while(|&c| is_key_char(c))
                    .map(char::len_utf8)
                    .sum::<usize>();
            let (lead, key) = before.split_at(key);
            floor = at + 1;
            let spaced =
                name.as_bytes()[at] == b':' && name[at + 1..].starts_with(|c: char| is_blank(c));
            let segment = before.trim_start_matches(is_gap);
            if segment.is_empty()
                || (spaced && !key.is_empty() && is_prose_term(key) && self.after_a_word(lead, key))
            {
                continue;
            }
            // The whole run since the last separator names the key, as `API Key` of
            // `API Key:prod` and `'passcode'` of `'passcode':prod` do, and its last word alone,
            // as `password` of `my.password=` does.
            let found = match self.name_match(segment, "", buf) {
                NameMatch::None if !key.is_empty() => self.name_match(key, "", buf),
                found => found,
            };
            if found != NameMatch::None {
                return found;
            }
        }
        NameMatch::None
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
        // A name spells a term from its own letters alone, and a parent counts
        // only under a bare name, which a plain name can rule out by its letters.
        let plain = buf.plain() || is_plain(name.as_bytes());
        if !self.may_name_in(name, plain) && (parent.is_empty() || plain && !may_be_bare(name)) {
            return NameMatch::None;
        }
        buf.spell(name);
        if !parent.is_empty() && BARE_NAMES.contains(&buf.joined.as_str()) {
            // A bare name under a credential, as `key` under `client_auth` or `client%5Fauth`.
            if self.field_name_match(parent, "", buf) == NameMatch::Term {
                return NameMatch::Term;
            }
            let mut qualified = std::mem::take(&mut buf.qualified);
            qualified.clear();
            qualified.push_str(&decoded_key(parent));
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

    /// Drops each spelling's room past [`crate::sub::core::lease::KEEP_BYTES`].
    pub(crate) fn trim(&mut self) {
        crate::sub::core::lease::trim(&mut self.joined);
        crate::sub::core::lease::trim(&mut self.qualified);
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
    /// Empties both spellings and keeps whether the scrub reads plain text.
    fn clear(&mut self) {
        self.joined.clear();
        self.qualified.clear();
    }

    fn room(&self) -> usize {
        self.joined.capacity() + self.qualified.capacity()
    }
}

/// The words of `name`, lower-cased and joined by `_`.
pub(super) fn joined_words(name: &str) -> String {
    let mut out = String::new();
    joined_words_into(name, &mut out);
    out
}

/// Write the words of `name`'s skeleton into `out`, lower-cased and joined by `_`.
///
/// This is the one word model of credential names, read the same from a
/// structured field's name and from a key in free text. A name is read
/// through its [`skeleton`], so a look-alike letter, a full-width form and a
/// zero-width character spell what they imitate. A word is an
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
    spell_words(&skeleton(name), out);
}

/// The words of `term`, as [`joined_words_into`] reads them, with the `_` between them left out.
fn spelled(term: &str, buf: &mut String) -> String {
    joined_words_into(term, buf);
    buf.replace('_', "")
}

/// [`joined_words_into`] without the skeleton: the words of `name` as written.
fn spell_words(name: &str, out: &mut String) {
    out.clear();
    if name.is_ascii() {
        spell_ascii_words(name.as_bytes(), out);
    } else {
        spell_any_words(name, out);
    }
}

/// [`spell_words`] a character at a time, `out` empty.
fn spell_any_words(name: &str, out: &mut String) {
    let mut start = 0;
    while start < name.len() {
        let end = word_end(name, start);
        if end == start {
            start += name[start..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if !out.is_empty() {
            out.push('_');
        }
        out.extend(name[start..end].chars().flat_map(char::to_lowercase));
        start = end;
    }
}

/// [`spell_words`] over ASCII, a byte at a time, its words split as
/// [`word_end`] splits them.
fn spell_ascii_words(b: &[u8], out: &mut String) {
    let glyph = |c: u8| match c {
        b'A'..=b'Z' => Glyph::Upper,
        b'a'..=b'z' => Glyph::Lower,
        b'0'..=b'9' => Glyph::Digit,
        _ => Glyph::Other,
    };
    let run = |from: usize, class: Glyph| {
        from + b[from..].iter().take_while(|&&c| glyph(c) == class).count()
    };
    let mut start = 0;
    while start < b.len() {
        let end = match glyph(b[start]) {
            Glyph::Upper => {
                let upper_end = run(start, Glyph::Upper);
                let lower_follows = b.get(upper_end).is_some_and(|&c| glyph(c) == Glyph::Lower);
                match upper_end - start {
                    _ if !lower_follows => upper_end,
                    // An acronym gives its last capital to the word after it.
                    1 => run(upper_end, Glyph::Lower),
                    _ => upper_end - 1,
                }
            }
            class @ (Glyph::Lower | Glyph::Digit) => run(start, class),
            Glyph::Other => {
                start += 1;
                continue;
            }
        };
        if !out.is_empty() {
            out.push('_');
        }
        out.extend(
            b[start..end]
                .iter()
                .map(|&c| char::from(c.to_ascii_lowercase())),
        );
        start = end;
    }
}

/// What a character is to a word.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Glyph {
    Upper,
    Lower,
    Digit,
    Other,
}

fn glyph(c: char) -> Glyph {
    if c.is_uppercase() {
        Glyph::Upper
    } else if c.is_lowercase() || c.is_alphabetic() {
        Glyph::Lower
    } else if c.is_numeric() {
        Glyph::Digit
    } else {
        Glyph::Other
    }
}

/// Where the word starting at `start` ends, or `start` when no word starts there.
fn word_end(text: &str, start: usize) -> usize {
    let run = |from: usize, class: Glyph| {
        from + text[from..]
            .chars()
            .take_while(|&c| glyph(c) == class)
            .map(char::len_utf8)
            .sum::<usize>()
    };
    let Some(first) = text[start..].chars().next() else {
        return start;
    };
    match glyph(first) {
        Glyph::Upper => {
            let upper_end = run(start, Glyph::Upper);
            let lower_follows = text[upper_end..]
                .chars()
                .next()
                .is_some_and(|c| glyph(c) == Glyph::Lower);
            if !lower_follows {
                return upper_end;
            }
            // An acronym gives its last capital to the capitalised word after it.
            let last = text[start..upper_end]
                .chars()
                .next_back()
                .map_or(0, char::len_utf8);
            if upper_end - start > last {
                return upper_end - last;
            }
            run(upper_end, Glyph::Lower)
        }
        class @ (Glyph::Lower | Glyph::Digit) => run(start, class),
        Glyph::Other => start,
    }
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
        match self.keyed {
            Some(write) => write(scheme_secret(&unquoted(undoubled(value))), out),
            None => out.push_str(self.text),
        }
    }

    /// As [`Mask::write`], escaped for the inside of a JSON string.
    fn write_json(self, value: &str, out: &mut String) {
        match self.keyed {
            Some(_) => self.write(value, out),
            None => out.push_str(&json_escaped(self.text)),
        }
    }

    /// As [`Mask::write`], escaped for the inside of a single-quoted string.
    fn write_single(self, value: &str, out: &mut String) {
        match self.keyed {
            Some(_) => self.write(value, out),
            None => out.push_str(&single_escaped(self.text)),
        }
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
    const BOOLEANS: [&str; 8] = ["true", "false", "yes", "no", "on", "off", "0", "1"];
    let value = unquoted(value);
    BOOLEANS.iter().any(|b| value.eq_ignore_ascii_case(b))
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
    let value = unquoted(value);
    OUTCOMES.iter().any(|o| value.eq_ignore_ascii_case(o))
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
/// token an earlier pass wrote: bare, inside one pair of quotes, JSON
/// escaped inside double quotes, or escaped twice inside `\"` quotes.
fn masked_already(value: &str, mask: Mask<'_>) -> bool {
    let quoted = |q: char| value.strip_prefix(q).and_then(|v| v.strip_suffix(q));
    let escaped = value
        .strip_prefix("\\\"")
        .and_then(|v| v.strip_suffix("\\\""));
    mask.is(value)
        || escaped.is_some_and(|v| {
            mask.is(v) || (!v.is_empty() && v == json_escaped(&json_escaped(mask.text)))
        })
        || quoted('\'')
            .is_some_and(|v| mask.is(v) || (!v.is_empty() && v == single_escaped(mask.text)))
        || quoted('"')
            .is_some_and(|v| mask.is(v) || (!v.is_empty() && v == json_escaped(mask.text)))
}

/// The end of a token an earlier pass wrote as the value at `at`: bare,
/// escaped as `cover` writes it, inside one pair of quotes or inside `\"`
/// quotes, or `None`. It counts only where `word_end`, the flag pass's end of
/// a shell word, stops right after it, so a value that only starts with it,
/// as `"[MASK]"x` does, is masked whole, and a mask holding a space is one
/// value.
fn mask_end(
    text: &str,
    at: usize,
    mask: Mask<'_>,
    cover: Cover,
    word_end: impl Fn(usize) -> usize,
) -> Option<usize> {
    let rest = text.get(at..)?;
    let end = if let Some(len) = cover.escaped_at(mask, rest) {
        at + len
    } else {
        let quote = match rest.as_bytes() {
            [b'\\', b'"', ..] => "\\\"",
            [b'"', ..] => "\"",
            [b'\'', ..] => "'",
            _ => "",
        };
        let inner = &rest[quote.len()..];
        let after = &inner[mask.token_at(inner)?..];
        text.len() - after.strip_prefix(quote)?.len()
    };
    (word_end(end) == end).then_some(end)
}

/// The end of a bare token an earlier pass wrote as the value at `at`.
///
/// What follows must end any value after `separator` (white space, the
/// text's end, `,` or `}` after a colon, a `&` before the next pair's key
/// after an equals sign, or what `enclosed` says closes the pair), or be what
/// a `Name(...)` value leaves behind: punctuation up to white space, as in
/// `[MASK]: unknown user`, or `,` or `;` before the next pair's key, as in
/// `[MASK],user=bob`. Punctuation and then more, as in `[MASK]!x`, carries
/// the value on, so it's no end.
fn bare_mask_end(
    text: &str,
    at: usize,
    mask: Mask<'_>,
    separator: Separator,
    enclosed: Enclosed,
) -> Option<usize> {
    let rest = text.get(at..)?;
    let escaped = Cover::Mask.inside(enclosed.quote).escaped_at(mask, rest);
    let mut after = &rest[escaped.or_else(|| mask.token_at(rest))?..];
    // A terminal code after the token, as a coloured value's closing one, is no part of it.
    while let code @ 1.. = held_code_len(after.as_bytes()) {
        after = &after[code..];
    }
    let ends = after.chars().next().is_none_or(|c| {
        enclosed.closes(c)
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

/// Where the quoted key whose characters start at `from` closes, at the ASCII quote before it
/// that no `\\` escapes, within [`QUOTED_KEY_MAX`] bytes on its line, or `None`.
fn quoted_key_close(text: &str, from: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let quote = *bytes.get(from.checked_sub(1)?)?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    let end = bytes.len().min(from + QUOTED_KEY_MAX);
    let mut at = from;
    while let Some(i) = memchr::memchr3(quote, b'\\', b'\n', &bytes[at..end]) {
        match bytes[at + i] {
            b'\\' if bytes.get(at + i + 1) == Some(&b'\n') => return None,
            b'\\' => at = (at + i + 2).min(end),
            b'\n' => return None,
            _ => return Some(at + i),
        }
    }
    None
}

/// Whether the next pair's key and separator start `after`, past any gap, as
/// [`next_head`] reads them: a key of any script, quoted or not, with any
/// bracketed names after it, as `user[name]` and `user%5Bname%5D` have, then
/// `:` or `=` in any of their spellings.
fn key_follows(after: &str) -> bool {
    let start = skip_gap(after, 0, is_gap);
    let quote = after[start..]
        .chars()
        .next()
        .filter(|&c| is_closing_quote(c))
        .map_or(0, char::len_utf8);
    let key_start = start + quote;
    // A quoted key runs to its closing quote, blanks and escaped quotes in it included.
    if quote > 0
        && let Some(close) = quoted_key_close(after, key_start)
    {
        return [Separator::Colon, Separator::Equals]
            .into_iter()
            .any(|separator| separator_end(after, key_start, close, separator).is_some());
    }
    let mut key_end = key_end_from(after, key_start);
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
        && let Some(close) = bracket(key_end_from(after, open), ']', "%5d")
    {
        key_end = close;
    }
    key_end > key_start
        && [Separator::Colon, Separator::Equals]
            .into_iter()
            .any(|separator| separator_end(after, key_start, key_end, separator).is_some())
}

/// Where the key starting at `from` ends, read forward as [`key_len`] reads
/// one back: key characters, `\uXXXX` escapes and terminal codes.
fn key_end_from(text: &str, from: usize) -> usize {
    let mut at = from;
    loop {
        let rest = &text[at..];
        let escape = escape_len(rest).max(code_len(rest.as_bytes()));
        if escape > 0 {
            at += escape;
        } else if let Some(c) = rest.chars().next().filter(|&c| is_key_char(c)) {
            at += c.len_utf8();
        } else {
            return at;
        }
    }
}

/// The byte offset of the first char at or after `from` for which `stop` holds, or the text's length.
fn scan_until(text: &str, from: usize, stop: impl Fn(char) -> bool) -> usize {
    text[from..]
        .char_indices()
        .find(|&(_, c)| stop(c))
        .map_or(text.len(), |(i, _)| from + i)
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
    url_masked(text, Mask::plain(mask), keep_user, &mut Written::default())
}

/// [`mask_url_userinfo`], recording each mask written in `n`.
fn url_masked<'a>(text: &'a str, mask: Mask<'_>, keep_user: bool, n: &mut Written) -> Cow<'a, str> {
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut writes = Writes::default();
    for (head, colon, at) in url_userinfo(text) {
        let password = &text[colon + 1..at];
        let cover = writes.cover(mask, text, head);
        if mask.is(password) || cover.escapes(mask, password) {
            continue;
        }
        if keep_user && at > colon + 1 {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[copied..=colon]);
            let to = buf.len();
            cover.write(buf, mask, password);
            n.wrote(colon + 1..at, to..buf.len());
            copied = at;
        } else if !keep_user {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[copied..head]);
            let to = buf.len();
            buf.push_str("://");
            cover.write(buf, mask, password);
            n.wrote(head..at, to..buf.len());
            copied = at;
        }
    }
    finish(text, out, copied, n)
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

/// `text` with the value of every [`SIGNATURE_PARAMS`] parameter named right after `?` or `&` replaced by `mask`.
///
/// The value runs to the next `&`, white space, quote or the end of the text.
fn mask_query_signatures<'a>(text: &'a str, mask: Mask<'_>, n: &mut Written) -> Cow<'a, str> {
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut from = 0;
    let mut writes = Writes::default();
    while let Some(found) = memchr::memchr2(b'?', b'&', &text.as_bytes()[from..]) {
        let name_start = from + found + 1;
        from = name_start;
        let value_start = SIGNATURE_PARAMS.iter().find_map(|name| {
            let name_end = name_start + name.len();
            let named = text
                .get(name_start..name_end)
                .is_some_and(|written| written.eq_ignore_ascii_case(name));
            (named && text.as_bytes().get(name_end) == Some(&b'=')).then_some(name_end + 1)
        });
        let Some(value_start) = value_start else {
            continue;
        };
        let quote = writes.quote(text, value_start);
        let value_end = bare_value_end(text, value_start, quote, |c| {
            is_space(c) || matches!(c, '&' | '\'')
        });
        from = value_end;
        let value = &text[value_start..value_end];
        let cover = writes.cover(mask, text, value_start);
        if mask.is(value) || cover.escapes(mask, value) {
            continue;
        }
        let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
        buf.push_str(&text[copied..value_start]);
        let to = buf.len();
        cover.write(buf, mask, value);
        n.wrote(value_start..value_end, to..buf.len());
        copied = value_end;
    }
    finish(text, out, copied, n)
}

/// The words before a header value an HTTP client's error quotes because it refused it.
const REFUSED_HEADER: &str = "illegal header value ";

/// `text` with every quoted value after [`REFUSED_HEADER`] replaced by `mask`, auth scheme and all.
///
/// The value opens with `'` or `"`, after an optional `b`, and runs past `\`
/// escapes to its closing quote, else to the end of its line. The head and
/// both quotes stay, so an unclosed value gains its closing quote.
fn mask_refused_headers<'a>(text: &'a str, mask: Mask<'_>, n: &mut Written) -> Cow<'a, str> {
    let bytes = text.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut from = 0;
    let mut writes = Writes::default();
    while let Some(head) = find_refused_header(text, from) {
        from = head + 1;
        let mut open = head + REFUSED_HEADER.len();
        if matches!(bytes.get(open), Some(b'b' | b'B')) {
            open += 1;
        }
        let Some(&quote @ (b'\'' | b'"')) = bytes.get(open) else {
            continue;
        };
        let mut end = open + 1;
        let close = loop {
            match bytes.get(end) {
                None | Some(b'\n') => break end,
                Some(&b) if b == quote => break end + 1,
                Some(b'\\') if !matches!(bytes.get(end + 1), None | Some(b'\n')) => end += 2,
                Some(b'\\') => break end,
                Some(_) => end += 1,
            }
        };
        from = close;
        let value = &text[open + 1..end];
        let cover = writes.cover(mask, text, open + 1);
        if close == end + 1 && (mask.is(value) || cover.escapes(mask, value)) {
            continue;
        }
        let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
        buf.push_str(&text[copied..=open]);
        let to = buf.len();
        cover.write(buf, mask, value);
        buf.push(char::from(quote));
        n.wrote(open + 1..close, to..buf.len());
        copied = close;
    }
    finish(text, out, copied, n)
}

/// Where the `v` of `value` sits in [`REFUSED_HEADER`], the search's anchor, since `v` is its rarest letter in text.
const REFUSED_HEADER_V: usize = 15;

/// The next [`REFUSED_HEADER`], in any case, at or after `from` with no word character before it.
fn find_refused_header(text: &str, from: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    memchr::memchr2_iter(b'v', b'V', bytes.get(from + REFUSED_HEADER_V..)?)
        .map(|found| from + found)
        .find(|&head| {
            bytes
                .get(head..head + REFUSED_HEADER.len())
                .is_some_and(|w| w.eq_ignore_ascii_case(REFUSED_HEADER.as_bytes()))
                && text[..head]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
        })
}

/// The cmdlet whose `-String` argument, or first argument with no parameter
/// name, is plain text it makes a `SecureString` of: a password.
const SECURE_STRING: &str = "convertto-securestring";

/// Where its one `v` sits in [`SECURE_STRING`], the search's anchor, since
/// `v` is its rarest letter in text.
const SECURE_STRING_V: usize = 3;

/// Whether `c` opens a PowerShell string: `Some(true)` for a single quote,
/// `Some(false)` for a double one, as its tokenizer reads them.
const fn ps_quote(c: char) -> Option<bool> {
    match c {
        '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}' => Some(true),
        '"' | '\u{201c}' | '\u{201d}' | '\u{201e}' => Some(false),
        _ => None,
    }
}

/// The end of the PowerShell string opening at `from`, past its closing
/// quote, else the end of `text`. A quote doubled is one quote inside it, and
/// in a double-quoted string a backtick escapes the next character.
fn ps_string_end(text: &str, from: usize, single: bool) -> usize {
    let mut chars = text[from..].char_indices().skip(1).peekable();
    while let Some((i, c)) = chars.next() {
        if !single && c == '`' {
            chars.next();
            continue;
        }
        if ps_quote(c) == Some(single) {
            if chars
                .next_if(|&(_, d)| ps_quote(d) == Some(single))
                .is_some()
            {
                continue;
            }
            return from + i + c.len_utf8();
        }
    }
    text.len()
}

/// The end of the PowerShell word at `start`: a string past its closing
/// quote, else a bare word at white space, `;` or `|`, a backtick escaping
/// the character after it, a parenthesised expression and a `${name}`
/// running to their close, and a string after a `:` running to its own end.
fn ps_word_end(text: &str, start: usize) -> usize {
    if let Some(single) = text[start..].chars().next().and_then(ps_quote) {
        return ps_string_end(text, start, single);
    }
    let mut at = start;
    while let Some(c) = text[at..].chars().next() {
        if is_space(c) || matches!(c, ';' | '|') {
            return at;
        }
        at += c.len_utf8();
        match c {
            '`' => at += text[at..].chars().next().map_or(0, char::len_utf8),
            '(' => at = ps_paren_end(text, at),
            '$' if text[at..].starts_with('{') => {
                at = text[at..].find('}').map_or(text.len(), |i| at + i + 1);
            }
            ':' => {
                if let Some(single) = text[at..].chars().next().and_then(ps_quote) {
                    return ps_string_end(text, at, single);
                }
            }
            _ => {}
        }
    }
    text.len()
}

/// The end of the parenthesised PowerShell expression whose `(` ends at
/// `from`: past its `)`, strings and nested parentheses read through, else
/// the end of its line.
fn ps_paren_end(text: &str, from: usize) -> usize {
    let mut depth = 1usize;
    let mut at = from;
    while let Some(c) = text[at..].chars().next() {
        if let Some(single) = ps_quote(c) {
            at = ps_string_end(text, at, single);
            continue;
        }
        if c == '\n' {
            return at;
        }
        at += c.len_utf8();
        match c {
            '`' => at += text[at..].chars().next().map_or(0, char::len_utf8),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return at;
                }
            }
            _ => {}
        }
    }
    text.len()
}

/// Whether `value` is a plain PowerShell variable, `$name`, `${name}` or
/// `$scope:name` such as `$env:PW`, which writes no literal.
fn ps_variable(value: &str) -> bool {
    let Some(rest) = value.strip_prefix('$') else {
        return false;
    };
    if let Some(braced) = rest.strip_prefix('{') {
        return braced
            .strip_suffix('}')
            .is_some_and(|name| !name.is_empty() && !name.contains(['{', '}']));
    }
    let name = match rest.split_once(':') {
        Some((scope, name))
            if !scope.is_empty() && scope.bytes().all(|b| b.is_ascii_alphabetic()) =>
        {
            name
        }
        Some(_) => return false,
        None => rest,
    };
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The length of the backtick and line break at the start of `text` that
/// continue a PowerShell command on the next line, else 0.
fn ps_continued(text: &str) -> usize {
    text.strip_prefix('`')
        .and_then(|rest| {
            rest.strip_prefix("\r\n")
                .or_else(|| rest.strip_prefix('\n'))
        })
        .map_or(0, |rest| text.len() - rest.len())
}

/// `ConvertTo-SecureString`'s parameters and the common ones, each with
/// whether it takes a value.
const PS_PARAMETERS: [(&str, bool); 16] = [
    ("string", true),
    ("asplaintext", false),
    ("force", false),
    ("securekey", true),
    ("key", true),
    ("verbose", false),
    ("debug", false),
    ("erroraction", true),
    ("warningaction", true),
    ("informationaction", true),
    ("progressaction", true),
    ("errorvariable", true),
    ("warningvariable", true),
    ("informationvariable", true),
    ("outvariable", true),
    ("pipelinevariable", true),
];

/// What a `ConvertTo-SecureString` parameter, without its dash, binds the
/// word after it to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Binds {
    /// Nothing: a switch.
    Nothing,
    /// A value that isn't the plain text.
    Other,
    /// The plain text, or a value that may be: a parameter PowerShell would
    /// read as `-String` or that no single parameter starts.
    PlainText,
}

/// What the parameter `name` binds: an exact name, else the one parameter
/// it is a prefix of, as PowerShell reads a unique prefix.
fn ps_binds(name: &str) -> Binds {
    let mut buf = [0_u8; FOLD_BYTES];
    let (name, _) = lower_part(name, &mut buf);
    let exact = PS_PARAMETERS.iter().find(|(p, _)| *p == name);
    let mut starts = PS_PARAMETERS.iter().filter(|(p, _)| p.starts_with(&*name));
    let ((Some(one), ..) | (None, Some(one), None)) = (exact, starts.next(), starts.next()) else {
        return Binds::PlainText;
    };
    match one {
        ("string", _) => Binds::PlainText,
        (_, true) => Binds::Other,
        (_, false) => Binds::Nothing,
    }
}

/// `text` with the plain text given to each `ConvertTo-SecureString` masked,
/// quotes and all: the value of `-String`, every word bound by position, and
/// the value of a parameter PowerShell can't bind to one name. Only a plain
/// variable is left, so an expression built from literals is masked whole.
/// The command ends at a line break, `;` or `|` outside a string.
fn mask_secure_strings<'a>(text: &'a str, mask: Mask<'_>, n: &mut Written) -> Cow<'a, str> {
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut from = 0;
    let mut writes = Writes::default();
    let find = |from: usize| {
        memchr::memchr2_iter(b'v', b'V', text.as_bytes().get(from + SECURE_STRING_V..)?)
            .map(|found| from + found)
            .find(|&i| {
                text.get(i..i + SECURE_STRING.len())
                    .is_some_and(|w| w.eq_ignore_ascii_case(SECURE_STRING))
            })
    };
    while let Some(found) = find(from) {
        let start = found + SECURE_STRING.len();
        // The words up to the command's end, then each bound to a parameter.
        let mut words = Vec::new();
        let mut at = start;
        loop {
            at = scan_until(text, at, |c| !is_space(c) || c == '\n');
            let continued = ps_continued(&text[at..]);
            if continued > 0 {
                at += continued;
                continue;
            }
            if text[at..]
                .chars()
                .next()
                .is_none_or(|c| matches!(c, '\n' | ';' | '|'))
            {
                break;
            }
            let end = ps_word_end(text, at);
            words.push(at..end);
            at = end;
        }
        from = at.max(start);
        let mut bound = Binds::PlainText;
        for word in words {
            let raw = &text[word.clone()];
            let dashed = raw
                .strip_prefix(['-', '\u{2013}', '\u{2014}', '\u{2015}'])
                .filter(|name| name.starts_with(|c: char| c.is_ascii_alphabetic()));
            let value = if let Some(name) = dashed {
                let Some((name, value)) = name.split_once(':') else {
                    bound = ps_binds(name);
                    continue;
                };
                let binds = ps_binds(name);
                // `-Name: value` binds the next word, a switch's included.
                if value.is_empty() {
                    bound = if binds == Binds::Nothing {
                        Binds::Other
                    } else {
                        binds
                    };
                    continue;
                }
                bound = Binds::PlainText;
                if binds != Binds::PlainText {
                    continue;
                }
                word.end - value.len()..word.end
            } else {
                let positional = bound != Binds::Other;
                bound = Binds::PlainText;
                if !positional {
                    continue;
                }
                word
            };
            let cover = writes.cover(mask, text, value.start);
            if !ps_variable(&text[value.clone()]) && !cover.escapes(mask, &text[value.clone()]) {
                let o = out.get_or_insert_with(|| String::with_capacity(text.len()));
                o.push_str(&text[copied..value.start]);
                let to = o.len();
                cover.write(o, mask, &text[value.clone()]);
                n.wrote(value.clone(), to..o.len());
                copied = value.end;
            }
        }
    }
    finish(text, out, copied, n)
}

/// `text` with every bearer token after the word `bearer` replaced by `mask`.
fn mask_bearer<'a>(text: &'a str, mask: Mask<'_>, n: &mut Written) -> Cow<'a, str> {
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut from = 0;
    let mut writes = Writes::default();
    while let Some(found) = find_bearer(text, from) {
        let Some(gap_end) = spaced_gap(text, found + 6, is_space) else {
            from = found + 1;
            continue;
        };
        let value_end = bare_value_end(text, gap_end, writes.quote(text, gap_end), is_space);
        let token_end = before_codes(text, gap_end, value_end);
        // A separator after the word, as in `bearer = "x"`, makes it a pair's key, which the
        // pair rules read.
        let separated = [Separator::Equals, Separator::Colon]
            .into_iter()
            .any(|separator| separator_len(text.as_bytes(), gap_end, separator).is_some());
        if token_end == gap_end || separated {
            from = found + 1;
            continue;
        }
        from = token_end;
        let token = &text[gap_end..token_end];
        let cover = writes.cover(mask, text, gap_end);
        if mask.is(token) || cover.escapes(mask, token) {
            continue;
        }
        let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
        buf.push_str(&text[copied..found]);
        buf.push_str("bearer");
        // A gap holding a terminal code is kept whole, so the colours around the token stay.
        let gap = &text[found + 6..gap_end];
        let coded = gap.contains(['\x1b', '\\']);
        buf.push_str(if coded { gap } else { " " });
        let to = buf.len();
        cover.write(buf, mask, token);
        n.wrote(found..token_end, to..buf.len());
        copied = token_end;
    }
    finish(text, out, copied, n)
}

/// `text` with the credential after a scheme that opens any header's value
/// replaced by `mask`, as in `X-Upstream: Basic dXNl...`. The scheme stays.
fn mask_header_schemes<'a>(text: &'a str, mask: Mask<'_>, n: &mut Written) -> Cow<'a, str> {
    let bytes = text.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut writes = Writes::default();
    for colon in memchr::memchr_iter(b':', bytes) {
        let keyed = colon
            .checked_sub(1)
            .is_some_and(|i| bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_'));
        if colon < copied || !keyed {
            continue;
        }
        let mut from = colon + 1;
        while matches!(bytes.get(from), Some(b' ' | b'\t')) {
            from += 1;
        }
        match bytes.get(from) {
            // A blank past ASCII, such as U+00A0, and a terminal code may come before the scheme too.
            Some(&b)
                if !b.is_ascii() || (matches!(b, 0x1b | b'\\') && code_len(&bytes[from..]) > 0) =>
            {
                from = skip_gap(text, from, is_blank);
            }
            Some(&b) if opens_scheme(b) => {}
            _ => continue,
        }
        let Some((start, end)) = scheme_credential(text, from) else {
            continue;
        };
        let cover = writes.cover(mask, text, start);
        if mask.is(&text[start..end]) || cover.escapes(mask, &text[start..end]) {
            continue;
        }
        let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
        buf.push_str(&text[copied..start]);
        let to = buf.len();
        cover.write(buf, mask, &text[start..end]);
        n.wrote(start..end, to..buf.len());
        copied = end;
    }
    finish(text, out, copied, n)
}

/// Where the credential after one of the [`AUTH_SCHEMES`] at `from` starts
/// and ends, on the scheme's line.
///
/// The credential is a token68 of 8 bytes or more, ended by white space,
/// punctuation, a terminal code or the text's end, with two of lower
/// case, upper case and digits in it after its first byte, so `Basic tier`,
/// `Token required` and `Basic Enterprise` hold none. Colour sequences may
/// sit among the blanks before it and inside it, but don't count towards it.
fn scheme_credential(text: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'-';
    let scheme_end = from + bytes.get(from..)?.iter().take_while(|b| word(b)).count();
    if scheme_end == from || !is_auth_scheme(&text[from..scheme_end]) {
        return None;
    }
    let start = spaced_gap(text, scheme_end, is_blank)?;
    let token68 = |b: &u8| b.is_ascii_alphanumeric() || b"-._~+/".contains(b);
    let run_end = |at: usize| at + bytes[at..].iter().take_while(|b| token68(b)).count();
    let classes = |run: &[u8]| {
        run.iter().fold(0_u8, |held, b| match b {
            b'a'..=b'z' => held | 1,
            b'A'..=b'Z' => held | 2,
            b'0'..=b'9' => held | 4,
            _ => held,
        })
    };
    let mut end = run_end(start);
    let mut len = end - start;
    let mut held = classes(bytes.get(start + 1..end).unwrap_or_default());
    while let code @ 1.. = code_len(&bytes[end..])
        && let next = run_end(end + code)
        && next > end + code
    {
        held |= classes(&bytes[end + code..next]);
        len += next - end - code;
        end = next;
    }
    while bytes.get(end) == Some(&b'=') {
        end += 1;
    }
    // A `\"` closes a string held inside a JSON string.
    let ended = text[end..].starts_with("\\\"")
        || code_len(&bytes[end..]) > 0
        || text[end..].chars().next().is_none_or(|c| {
            c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')' | ']' | '}')
        });
    (ended && len >= 8 && held.count_ones() >= 2).then_some((start, end))
}

/// Whether `value`, less the ASCII space around it, is one of the
/// [`AUTH_SCHEMES`] and a credential as [`scheme_credential`] reads one, and
/// nothing more.
pub(crate) fn is_scheme_credential(value: &[u8]) -> bool {
    let value = value.trim_ascii();
    // A scheme, a blank and 8 bytes of credential at the least.
    if value.len() < SCHEME_SHAPE.1 + 9 || !opens_scheme(value[0]) {
        return false;
    }
    // The first word is checked alone first, so most values cost a few bytes.
    let scheme = value
        .iter()
        .take(32)
        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'-')
        .count();
    std::str::from_utf8(&value[..scheme]).is_ok_and(is_auth_scheme)
        && std::str::from_utf8(value).is_ok_and(|value| {
            scheme_credential(value, 0).is_some_and(|(_, end)| end == value.len())
        })
}

/// The credential of a `value` [`is_scheme_credential`] holds, else `value`:
/// what a keyed token hashes, so `Basic dXNl...` hashes as `dXNl...` does in
/// every layer.
pub(crate) fn scheme_secret(value: &str) -> &str {
    if !is_scheme_credential(value.as_bytes()) {
        return value;
    }
    let value = value.trim_ascii();
    scheme_credential(value, 0).map_or(value, |(start, end)| &value[start..end])
}

/// [`scheme_secret`] for bytes, kept out of line of the FIELD layer.
#[inline(never)]
pub(crate) fn scheme_secret_bytes(value: &[u8]) -> &[u8] {
    std::str::from_utf8(value).map_or(value, |text| scheme_secret(text).as_bytes())
}

/// The next `bearer`, in any case, at or after `from` with no word character
/// before it or before the terminal codes that open it.
fn find_bearer(text: &str, from: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    memchr::memchr2_iter(b'b', b'B', bytes.get(from..)?)
        .map(|found| from + found)
        .find(|&i| {
            text.get(i..i + 6)
                .is_some_and(|w| w.eq_ignore_ascii_case("bearer"))
                && text[..before_codes(text, 0, i)]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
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
                matches!(bytes[i], b' ' | b'\t' | b'\n' | b'"' | b'\'' | b'(' | b'[')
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

/// The quoted strings of one text, read forward, to say where the string
/// holding a value closes, so a value read inside it stops there.
///
/// A `"` opens a string, and so does a `'` with no letter or digit before it,
/// so the `'` of `it's` opens none. A `\` escapes the byte after it, and a
/// string closes at its next unescaped quote of the same kind or at the end
/// of its line. Each byte is read once however many values ask, so a text
/// costs one pass.
#[derive(Clone)]
struct Strings<'a> {
    bytes: &'a [u8],
    /// The first byte not yet read.
    at: usize,
    /// The quote of the string open at `at`, if any.
    quote: Option<u8>,
    /// Where that string opened.
    opened: usize,
    /// Where that string closes.
    close: Close,
}

/// Where the string open in [`Strings`] closes.
#[derive(Debug, Clone, Copy)]
enum Close {
    /// Not asked yet.
    Unasked,
    /// At this quote.
    At(usize),
    /// Its line ends first.
    Never,
}

impl<'a> Strings<'a> {
    const fn new(text: &'a str) -> Self {
        Self::of(text.as_bytes())
    }

    const fn of(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            at: 0,
            quote: None,
            opened: 0,
            close: Close::Unasked,
        }
    }

    /// The closing quote of the string holding `pos`, or `None` when no string
    /// holds it or that string doesn't close on its line.
    fn close_after(&mut self, pos: usize) -> Option<usize> {
        if pos < self.at {
            *self = Self::of(self.bytes);
        }
        while self.at < pos {
            let b = self.bytes[self.at];
            match self.quote {
                None if b == b'"'
                    || (b == b'\''
                        && self
                            .at
                            .checked_sub(1)
                            .is_none_or(|i| !self.bytes[i].is_ascii_alphanumeric())) =>
                {
                    self.quote = Some(b);
                    self.opened = self.at;
                    self.close = Close::Unasked;
                }
                Some(_) if b == b'\\' => self.at += 1,
                Some(quote) if b == quote || b == b'\n' => self.quote = None,
                _ => {}
            }
            self.at += 1;
        }
        let quote = self.quote?;
        match self.close {
            Close::At(close) => return (close >= pos).then_some(close),
            Close::Never => return None,
            Close::Unasked => {}
        }
        let mut at = pos;
        let close = loop {
            match self.bytes.get(at) {
                None | Some(b'\n') => break None,
                Some(b'\\') => at += 2,
                Some(&b) if b == quote => break Some(at),
                Some(_) => at += 1,
            }
        };
        self.close = close.map_or(Close::Never, Close::At);
        close
    }
}

/// Where a secret ending at `end` ends once a stray quote glued to it is
/// taken, with the word it joins on, as in `Zq0b1cde"Zq00a0a0`. The word is
/// letters, digits, `_`, `.` and `-`, opening with a letter or digit, up to a
/// blank, the end of the text, or the close of a `"` string holding a stray
/// `'`. The secret ends at `end` where the quote closes a string open before
/// it on the line starting at `line`, as [`Strings`] reads them or as the
/// same quote just before `start` opens, where the word starts a pair or is a
/// scheme or `bearer`, and where a word without both letters and digits is
/// not the last in its string or line, since another pass may read a
/// credential after it.
pub(crate) fn stray_quote_end(text: &[u8], line: usize, start: usize, end: usize) -> usize {
    let Some(&quote) = text.get(end).filter(|&&b| matches!(b, b'"' | b'\'')) else {
        return end;
    };
    let from = end + 1;
    if !text.get(from).is_some_and(u8::is_ascii_alphanumeric) {
        return end;
    }
    let mut strings = Strings::of(&text[line..]);
    strings.close_after(end - line);
    let held_in = strings.quote;
    let opened = text[line.min(start)..start]
        .trim_ascii_end()
        .last()
        .is_some_and(|&b| b == quote);
    if held_in == Some(quote) || opened {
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
    let line_end = memchr::memchr(b'\n', &text[from..]).map_or(text.len(), |i| from + i);
    let close = held_in
        .and_then(|q| memchr::memchr(q, &text[after..line_end]))
        .map_or(line_end, |i| after + i);
    let word = &text[from..after];
    let token = word.iter().any(u8::is_ascii_digit) && word.iter().any(u8::is_ascii_alphabetic);
    let last = text[after..close].trim_ascii().is_empty();
    // The word's bytes are ASCII.
    let named = std::str::from_utf8(word)
        .is_ok_and(|w| is_auth_scheme(w) || w.eq_ignore_ascii_case("bearer"));
    let pair = std::str::from_utf8(&text[from..line_end]).map_or(true, key_follows);
    if (token || last) && !pair && !named {
        after
    } else {
        end
    }
}

/// The end of the shell word at `at`: bare runs `word_end` ends and quoted
/// pieces with no blank between them, one argument as a shell joins them, so
/// `"abc""hunter2"` and `abc"hunter2"` are one value. A piece is `'...'`, or
/// `"..."` as the string holding it writes it, by [`InQuote::holds_quote`]. A
/// bare run ends where a piece opens, and a quote that never closes by
/// `limit` reads on as bare text, so `don't` is one value.
fn joined_end(
    text: &str,
    at: usize,
    quote: InQuote,
    limit: usize,
    word_end: impl Fn(usize) -> usize,
) -> usize {
    let bytes = text.as_bytes();
    let mut end = at;
    loop {
        // The byte at `limit` closes the string holding the flag.
        let (open, close) = match bytes.get(end).filter(|_| end < limit) {
            Some(b'"') if quote == InQuote::Outside => (1, quoted_value_end(text, end, false)),
            Some(b'\'') => (1, quoted_value_end(text, end, false)),
            Some(b'\\') => {
                let run = bytes[end..].iter().take_while(|&&b| b == b'\\').count();
                if bytes.get(end + run) == Some(&b'"') && quote.holds_quote(run) {
                    let close = quote_end_after(text, end + run + 1, quote);
                    (run + 1, close)
                } else {
                    (0, None)
                }
            }
            _ => (0, None),
        };
        let next = if let Some(close) = close.filter(|&close| close <= limit) {
            close
        } else {
            let run = word_end(end + open);
            piece_at(bytes, end + open, run, quote).unwrap_or(run)
        };
        if next <= end {
            return end;
        }
        end = next;
    }
}

/// Where the first quote in `bytes[from..to]` that [`InQuote::holds_quote`]
/// takes starts, backslashes included.
fn piece_at(bytes: &[u8], from: usize, to: usize, quote: InQuote) -> Option<usize> {
    memchr::memchr_iter(b'"', bytes.get(from..to)?).find_map(|i| {
        let run = backslash_run(&bytes[from..from + i]);
        quote.holds_quote(run).then(|| from + i - run)
    })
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

/// `text` with the value after every command-line flag whose name `matcher`
/// names a credential replaced by `mask`, as in `--password hunter2` and
/// `-api-key hunter2`.
///
/// The value is the next shell word after blanks, quoted, `\"` quoted, bare
/// or pieces of each joined, unless it is a flag itself. A value opening a
/// typographic quote, as PowerShell reads `“hunter 2”`, runs to its closer
/// on the line. It ends by the close of a string holding the
/// flag, as [`Strings`] finds it, and a bare value also at a `\"`, which
/// closes a string inside a JSON string. After a flag naming an authorization
/// header, or a value that is an authentication scheme, the next word is
/// masked too. Any other flag's argument is read on as text. A flag joined
/// to its value by `=` is a pair, masked as one.
fn mask_flags<'a>(
    text: &'a str,
    matcher: &CredentialMatcher,
    mask: Mask<'_>,
    spellings: &mut Spellings,
    n: &mut Written,
) -> Cow<'a, str> {
    let bytes = text.as_bytes();
    let mut strings = Strings::new(text);
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut from = 0;
    let mut writes = Writes::default();
    let mut unclosed = Unclosed::default();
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
            let cover = writes.cover(mask, text, start);
            from = end;
            if mask_end(text, start, mask, cover, |at| at) == Some(end) {
                continue;
            }
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[copied..start]);
            let to = buf.len();
            cover.write(buf, mask, &text[start..end]);
            n.wrote(start..end, to..buf.len());
            copied = end;
            continue;
        }
        if value_start == name_end
            || matches!(bytes.get(value_start), None | Some(b'\n' | b'\r'))
            || flag_name_start(bytes, value_start).is_some()
        {
            continue;
        }
        let cover = writes.cover(mask, text, value_start);
        let limit = strings.close_after(value_start).unwrap_or(text.len());
        let quote = writes.quote(text, value_start);
        let word_end =
            |at: usize| bare_value_end(text, at, quote, |c| is_space(c) || c == '\'').min(limit);
        let shell_word_end = move |at: usize| joined_end(text, at, quote, limit, word_end);
        if let Some(masked) = mask_end(text, value_start, mask, cover, shell_word_end) {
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
        // A typographic-quoted value, as in `-Password “hunter 2”`, runs to its closer.
        let opens = past_mask == value_start
            && text[value_start..]
                .chars()
                .next()
                .is_some_and(|c| !flag_closers(c).is_empty());
        // An unclosed one masks to the end of the text holding it.
        let quoted = opens.then(|| {
            unclosed
                .end_in(text, value_start, flag_closers)
                .filter(|&end| end <= limit)
                .unwrap_or(limit)
        });
        let mut value_end = quoted.unwrap_or_else(|| shell_word_end(past_mask).max(past_mask));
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
            let end = shell_word_end(next);
            if next > value_end && end > next && flag_name_start(bytes, next).is_none() {
                value_end = end;
            }
        }
        from = value_end;
        let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
        buf.push_str(&text[copied..value_start]);
        let to = buf.len();
        cover.write(buf, mask, &text[value_start..value_end]);
        n.wrote(value_start..value_end, to..buf.len());
        copied = value_end;
    }
    finish(text, out, copied, n)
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
        run.is_multiple_of(2) && bytes.get(head.key_end) == Some(&b'"')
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
/// script, a combining mark or a character that prints nothing, which the
/// skeleton of a name drops, one of `_`, `.` and `-` or a dash or connector
/// past ASCII, or what an invalid UTF-8 sequence reads as, U+FFFD or a plane
/// 15 private-use character, each of which separates words as `_` does.
fn is_key_char(c: char) -> bool {
    c.is_alphanumeric()
        || matches!(c, '_' | '.' | '-')
        || (!c.is_ascii()
            && (is_ignorable(c)
                || is_mark(c)
                || is_joiner(c)
                || matches!(c, '\u{fffd}' | '\u{f0000}'..='\u{ffffd}')))
}

/// Whether `open` opens a string that `close` closes: the same ASCII quote, or
/// typographic quotes in an order a language writes them, as U+201C and
/// U+201D, U+201E and U+201C, guillemets either way round, and corner brackets.
const fn pairs(open: char, close: char) -> bool {
    matches!(
        (open, close),
        ('"', '"')
            | ('\'', '\'')
            | ('\u{201c}' | '\u{201d}' | '\u{201e}', '\u{201d}')
            | ('\u{201c}' | '\u{201e}', '\u{201c}')
            | ('\u{2018}' | '\u{2019}' | '\u{201a}', '\u{2019}')
            | ('\u{ab}' | '\u{bb}', '\u{ab}' | '\u{bb}')
            | ('\u{2039}' | '\u{203a}', '\u{2039}' | '\u{203a}')
            | ('\u{300c}', '\u{300d}')
            | ('\u{300e}', '\u{300f}')
    )
}

/// A quote that may close a key or a value.
const fn is_closing_quote(c: char) -> bool {
    matches!(
        c,
        '"' | '\''
            | '\u{201d}'
            | '\u{2019}'
            | '\u{201c}'
            | '\u{bb}'
            | '\u{ab}'
            | '\u{203a}'
            | '\u{2039}'
            | '\u{300d}'
            | '\u{300f}'
    )
}

/// The quotes that close a value opened with the typographic quote `open`.
const fn typographic_closers(open: char) -> &'static [char] {
    match open {
        '\u{201c}' => &['\u{201d}'],
        '\u{2018}' => &['\u{2019}'],
        '\u{201e}' => &['\u{201c}', '\u{201d}'],
        '\u{201a}' => &['\u{2018}', '\u{2019}'],
        '\u{ab}' => &['\u{bb}'],
        '\u{bb}' => &['\u{ab}'],
        '\u{2039}' => &['\u{203a}'],
        '\u{203a}' => &['\u{2039}'],
        '\u{300c}' => &['\u{300d}'],
        '\u{300e}' => &['\u{300f}'],
        _ => &[],
    }
}

/// Whether the character at `from` opens a typographic-quoted value.
fn opens_typographic_quote(text: &str, from: usize) -> bool {
    text[from..]
        .chars()
        .next()
        .is_some_and(|c| !typographic_closers(c).is_empty())
}

/// The quotes PowerShell closes a string opening with `open` on: any double
/// quote for a double one, any single quote for a single one, else
/// [`typographic_closers`].
const fn flag_closers(open: char) -> &'static [char] {
    match open {
        '\u{201c}' | '\u{201d}' | '\u{201e}' => &['"', '\u{201c}', '\u{201d}', '\u{201e}'],
        '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}' => {
            &['\'', '\u{2018}', '\u{2019}', '\u{201a}', '\u{201b}']
        }
        _ => typographic_closers(open),
    }
}

/// The quotes closing the typographic quote `item` opens and leaves open, as
/// `“hunter` does, by PowerShell's sets.
pub(super) fn unclosed_quote(item: &str) -> Option<&'static [char]> {
    let closers = flag_closers(item.chars().next()?);
    (!closers.is_empty() && closed_end(item, 0, closers).is_none()).then_some(closers)
}

/// The end of the value opening at `from` and closed, on its line, by one of
/// `closers`.
fn closed_end(text: &str, from: usize, closers: &[char]) -> Option<usize> {
    let open = text[from..].chars().next()?;
    if closers.is_empty() {
        return None;
    }
    let body = from + open.len_utf8();
    closer_end(&text[body..], closers).map(|end| body + end)
}

/// The end of the first of `closers` in `text`. A set holding `"` or `'` is
/// PowerShell's, whose strings span lines, where two closers in a row are one
/// literal quote, and in double quotes a backtick escapes the character after
/// it. Any other set stops at a line break.
pub(super) fn closer_end(text: &str, closers: &[char]) -> Option<usize> {
    let tick = closers.contains(&'"');
    let doubled = powershell_quotes(closers);
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '\n' if !doubled => return None,
            '`' if tick => {
                chars.next();
            }
            c if closers.contains(&c) => {
                if doubled && chars.next_if(|&(_, n)| closers.contains(&n)).is_some() {
                    continue;
                }
                return Some(i + c.len_utf8());
            }
            _ => {}
        }
    }
    None
}

/// Whether `closers` is one of PowerShell's quote sets, which hold `"` or `'`.
fn powershell_quotes(closers: &[char]) -> bool {
    closers.contains(&'"') || closers.contains(&'\'')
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
/// [`separator_end`] reads forward to that separator. `enclosure` reads the
/// strings open before each key.
fn next_head(
    text: &str,
    from: usize,
    separator: Separator,
    enclosure: &mut Enclosure,
) -> Option<Head> {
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
        if separator_len(bytes, at, separator).is_none() {
            continue;
        }
        let before = &text[from..at];
        let spaced = match separator {
            Separator::Colon => trim_gap_end(before, is_colon_gap),
            Separator::Equals => trim_gap_end(before, is_gap),
        };
        let quote = spaced.chars().next_back().filter(|&c| is_closing_quote(c));
        let mut key_end = from + spaced.len() - quote.map_or(0, char::len_utf8);
        // `\"` closes a key in a JSON string held inside another, and `\\"` one at the top.
        let escaped = quote == Some('"') && escapes(&bytes[from..key_end]);
        key_end -= usize::from(escaped);
        // `%5D` reads back as the key `5D`, so brackets are tried first.
        let (start, name, quoted) =
            if let Some((start, name)) = bracketed(text, from, key_end, separator) {
                (start, name, start)
            } else {
                let in_quote = if escaped {
                    InQuote::Escaped
                } else {
                    InQuote::Outside
                };
                let tail = escaped_tail(&bytes[from..key_end], in_quote);
                let key = key_len(text, from, key_end - tail, in_quote);
                let start = key_end - tail - key;
                let quoted = quote
                    .and_then(|q| quoted_key_start(text, from, start, key_end, q, escaped))
                    .unwrap_or(start);
                let (start, quoted) = if key == 0 && quoted == start {
                    let Some(start) = marked_key_start(text, from, start, in_quote, byte) else {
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
            && !url_break_before(&text[..start])
            && !doubled_code_ends(&bytes[..start])
        {
            continue;
        }
        if let Some(end) = separator_end(text, start, key_end, separator) {
            // Only a quote after the separator and its gap can close a string the key sits in. A
            // key in quotes of its own closes its own string, so the quote opens its value.
            if may_be_quote(bytes.get(end))
                && !own_quotes(text, start, quoted, quote, end, enclosure)
                && in_quoted_key(text, from, start, end)
            {
                continue;
            }
            return Some(Head {
                start,
                key_end,
                end,
                name,
                quoted,
                escaped,
            });
        }
    }
    None
}

/// Whether `byte`, straight after a separator, is a quote, the `\` of an
/// escaped one, or a byte past ASCII that may lead a typographic one.
const fn may_be_quote(byte: Option<&u8>) -> bool {
    matches!(byte, Some(&(b'"' | b'\'' | b'\\' | 0x80..)))
}

/// Whether the quote at `after`, after the separator of a key read back to
/// `start` with no quote of its own, closes a string opening before the key, and
/// a separator follows it, as the `"` after `password:` in `"password:":` does.
/// That string is the key, and the separator after the key read is part of it.
#[cold]
#[inline(never)]
fn in_quoted_key(text: &str, from: usize, start: usize, after: usize) -> bool {
    quoted_key_open(text, from, start, after).is_some()
}

/// Whether a key read back to `start` sits in quotes of its own that `quote` closes, opening
/// before `quoted`, so the quote at `after` past any `\` opens its value. A quote of another
/// kind there may close a string around the key, but only where one is open before it.
fn own_quotes(
    text: &str,
    start: usize,
    quoted: usize,
    quote: Option<char>,
    after: usize,
    enclosure: &mut Enclosure,
) -> bool {
    let next = text[after..].trim_start_matches('\\').chars().next();
    match (quote, text[..quoted].chars().next_back()) {
        (Some(quote), Some(open)) => {
            (quoted != start || pairs(open, quote))
                && (next == Some(quote) || !enclosure.at(text, quoted - open.len_utf8()).quoted())
        }
        _ => false,
    }
}

/// Where the string [`in_quoted_key`] finds starts, past its opening quote. An
/// opening `\"` has as many backslashes as the closing one, else an opening
/// quote has an even run.
fn quoted_key_open(text: &str, from: usize, start: usize, after: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let close = after + bytes[after..].iter().take_while(|&&b| b == b'\\').count();
    let quote = text[close..]
        .chars()
        .next()
        .filter(|&c| is_closing_quote(c))?;
    let next = close + quote.len_utf8();
    // A key character there is no gap, so no separator follows the quote.
    if bytes.get(next).is_some_and(u8::is_ascii_alphanumeric) {
        return None;
    }
    let next = skip_gap(text, next, is_gap);
    separator_len(bytes, next, Separator::Colon)
        .or_else(|| separator_len(bytes, next, Separator::Equals))?;
    let floor = quote_floor(bytes, from, close);
    if !quote.is_ascii() {
        let floor = text.ceil_char_boundary(floor);
        let (i, c) = text
            .get(floor..start)?
            .char_indices()
            .rev()
            .find(|&(_, c)| c == '\n' || pairs(c, quote))?;
        return (c != '\n').then_some(floor + i + c.len_utf8());
    }
    let quote = u8::try_from(quote).ok()?;
    let run = backslash_run(&bytes[from..close]);
    let opens = |at: usize| {
        let open = backslash_run(&bytes[from..at]);
        if run.is_multiple_of(2) {
            open.is_multiple_of(2)
        } else {
            open == run
        }
    };
    let mut end = start;
    while end > floor
        && let Some(found) = memchr::memrchr2(quote, b'\n', &bytes[floor..end])
    {
        let at = floor + found;
        if bytes[at] == b'\n' {
            return None;
        }
        if opens(at) {
            return Some(at + 1);
        }
        end = at;
    }
    None
}

/// The pair whose key is the quoted string the credential key at `head` starts
/// in, when the separator after that key sits inside the string, as the `:` of
/// `{"pass:word":"x"}` does, and the separator that follows the string.
///
/// The string opens at a quote before the key on its line, the nearest of up to
/// [`QUOTED_KEY_OPENERS`] whose pair closes within [`QUOTED_KEY_MAX`] bytes past the
/// key's separator with a separator after it, so an apostrophe or an escaped quote
/// in the key is passed over. Any other character is part of the key: another kind
/// of quote, an escaped quote, `\t` or `=`. A `"` closes after an even run of `\` at
/// the top, else after the opening's own run. A quote of another kind closes before
/// the string the key sits in does.
#[cold]
#[inline(never)]
fn whole_quoted_key(
    text: &str,
    head: &Head,
    separator: Separator,
    enclosure: &mut Enclosure,
) -> Option<(Head, Separator)> {
    let bytes = text.as_bytes();
    let within = enclosure.at(text, head.start).quote;
    // A key closing its own string has no separator inside it, but one in quotes of another kind
    // inside a string may sit in that string's key, as `'passcode'` does in `"'passcode':prod":`.
    match bytes.get(head.key_end) {
        Some(b'\'' | 0x80..) if within == InQuote::Plain => {}
        Some(b'"' | b'\'' | b'\\' | 0x80..) => return None,
        _ => {}
    }
    let floor = text.ceil_char_boundary(quote_floor(bytes, 0, head.start));
    // In a string a `"` no `\\` escapes opens it, so no opening before it is tried. Outside one,
    // a `"` before the key closes a string the key's own quotes hold.
    let mut bounded = false;
    text[floor..head.start]
        .char_indices()
        .rev()
        .take_while(|&(_, c)| !matches!(c, '\n' | '\r'))
        .filter(|&(_, c)| opens_quote(c))
        .take(QUOTED_KEY_OPENERS)
        .take_while(|&(i, c)| {
            let stop = bounded;
            bounded |= within == InQuote::Plain
                && c == '"'
                && backslash_run(&bytes[floor..floor + i]).is_multiple_of(2);
            !stop
        })
        .find_map(|(i, opener)| {
            quoted_key_from(text, head, separator, floor, floor + i, opener, within)
        })
}

/// The most quotes before a key [`whole_quoted_key`] tries as its string's opening.
const QUOTED_KEY_OPENERS: usize = 8;

/// The pair [`whole_quoted_key`] reads when the key's string opens with `opener` at `open`,
/// the key sitting `within` a double-quoted string or none.
fn quoted_key_from(
    text: &str,
    head: &Head,
    separator: Separator,
    floor: usize,
    open: usize,
    opener: char,
    within: InQuote,
) -> Option<(Head, Separator)> {
    let bytes = text.as_bytes();
    let ceiling = text.floor_char_boundary(bytes.len().min(head.end + QUOTED_KEY_MAX));
    let mut line =
        memchr::memchr2(b'\n', b'\r', &bytes[head.end..ceiling]).map_or(ceiling, |i| head.end + i);
    // Another kind of quote closes before the string the key sits in does.
    if opener != '"' && within != InQuote::Outside {
        let closes = |run: usize| match within {
            InQuote::Plain => run.is_multiple_of(2),
            _ => run.is_multiple_of(2) || closes_inner_string(run),
        };
        if let Some(close) = memchr::memchr_iter(b'"', &bytes[head.end..line])
            .map(|i| head.end + i)
            .find(|&at| closes(backslash_run(&bytes[head.end..at])))
        {
            line = close;
        }
    }
    let window = &text[head.end..line];
    let (close, key_end) = match opener {
        '"' | '\'' => {
            let quote = u8::try_from(opener).ok()?;
            let opening = backslash_run(&bytes[floor..open]);
            // A `\"` string closes with its own run.
            let closes = |run: usize| match (quote, opening) {
                (b'\'', _) | (_, 0) => run.is_multiple_of(2),
                (_, level) => run == level,
            };
            let close = memchr::memchr_iter(quote, window.as_bytes())
                .map(|i| head.end + i)
                .find(|&at| closes(backslash_run(&bytes[head.end..at])))?;
            let run = backslash_run(&bytes[head.end..close]);
            let quoted = match run {
                _ if quote != b'"' || run.is_multiple_of(2) => 0,
                _ if opening > 1 && run >= opening => opening,
                _ => 1,
            };
            (close, close - quoted)
        }
        _ => {
            let (i, _) = window.char_indices().find(|&(_, c)| pairs(opener, c))?;
            (head.end + i, head.end + i)
        }
    };
    let start = open + opener.len_utf8();
    let other = match separator {
        Separator::Colon => Separator::Equals,
        Separator::Equals => Separator::Colon,
    };
    let pair = |key_end: usize| {
        separator_end(text, start, key_end, separator)
            .map(|end| (end, separator))
            .or_else(|| separator_end(text, start, key_end, other).map(|end| (end, other)))
    };
    // A doubled quote, as `"pass:word"":`, closes at its second.
    let (key_end, close) = match pair(key_end) {
        None if key_end == close && bytes.get(close + 1) == Some(&bytes[close]) => {
            (close + 1, close + 1)
        }
        _ => (key_end, close),
    };
    let (end, matched) = pair(key_end)?;
    Some((
        Head {
            start,
            key_end,
            end,
            name: (start, key_end),
            quoted: start,
            escaped: key_end < close,
        },
        matched,
    ))
}

/// Whether the text before `at` ends in a blank, a character that prints
/// nothing or a terminal code, a gap [`separator_end`] skips after a `:`.
fn gap_before(text: &str, at: usize) -> bool {
    text[..at].chars().next_back().is_some_and(is_colon_gap)
        || code_before(&text.as_bytes()[..at], InQuote::Outside) > 0
}

/// A quote that may open a key or a value, as [`pairs`] pairs them.
const fn opens_quote(c: char) -> bool {
    matches!(
        c,
        '"' | '\''
            | '\u{201c}'
            | '\u{201d}'
            | '\u{201e}'
            | '\u{2018}'
            | '\u{2019}'
            | '\u{201a}'
            | '\u{ab}'
            | '\u{bb}'
            | '\u{2039}'
            | '\u{203a}'
            | '\u{300c}'
            | '\u{300e}'
    )
}

/// The text of a value at `at` that opens with a run of two or more `\` and a
/// `"`, as `\\"x\\"` does in text that escapes JSON held in a string twice and
/// `\\\"x\\\"` does in JSON held in a string held in another: from past
/// that `"` to the run that closes it on its line, the opening's run after any
/// escaped `\`. Where a quote with a shorter run comes first, it closes a
/// string around this one, and an unclosed value runs to it. `None` for any
/// other value, for one its line ends in, and where JSON's own syntax follows
/// the opening, as the `, ` after `"a=\\"` does in `"a=\\", "b":"c"`, where
/// `\\` is an escaped `\` before the string's close.
fn doubled_quoted_value(text: &str, at: usize) -> Option<Range<usize>> {
    let bytes = text.as_bytes();
    let run = bytes[at..].iter().take_while(|&&b| b == b'\\').count();
    if run < 2 || bytes.get(at + run) != Some(&b'"') {
        return None;
    }
    // Past an even run an escaped `\` adds `\\` per level. Past an odd run, the quote of JSON held
    // a level deeper, an escaped `\` of its level adds one more `\` than the run, twice over, and an
    // even run closes the outer JSON string.
    let odd = !run.is_multiple_of(2);
    let escaped = if odd { 2 * (run + 1) } else { 2 * run };
    let open = at + run + 1;
    // The byte past the blanks at `at`, `None` at the line's end.
    let next_on_line = |at: usize| {
        bytes[at..]
            .iter()
            .find(|&&b| !matches!(b, b' ' | b'\t'))
            .filter(|&&b| !matches!(b, b'\n' | b'\r'))
    };
    let mut from = open;
    // Each read stops at the first quote or line break, so the reads of a line take one pass.
    while let Some(i) = memchr::memchr3(b'"', b'\n', b'\r', &bytes[from..]) {
        let quote = from + i;
        if bytes[quote] != b'"' {
            return None;
        }
        let closing = backslash_run(&bytes[open..quote]);
        if closing < run || (odd && closing.is_multiple_of(2)) {
            // That quote closes a string around this one only where the string's syntax follows
            // it, or the close of a string a level out, else the opening was an escaped `\` and
            // the close of a string the pair sat in.
            let closes = match next_on_line(quote + 1) {
                None | Some(b',' | b'}' | b']' | b':' | b'\\') => true,
                Some(b'"') => closing > 0,
                Some(_) => false,
            };
            let follows = next_on_line(open);
            return (closes && !matches!(follows, None | Some(b',' | b'}' | b']' | b':')))
                .then(|| open..quote - closing);
        }
        if (closing - run).is_multiple_of(escaped) {
            return Some(open..quote - run);
        }
        from = quote + 1;
    }
    None
}

/// Whether `bytes` hold a `"`, `'` or `\`, or the lead byte of a typographic quote.
fn may_quote(bytes: &[u8]) -> bool {
    memchr::memchr3(b'"', b'\'', b'\\', bytes).is_some()
        || memchr::memchr3(0xC2, 0xE2, 0xE3, bytes).is_some()
}

/// Whether `text` ends in `suffix`, ASCII case ignored.
fn ends_with_ignoring_case(text: &str, suffix: &str) -> bool {
    text.len() >= suffix.len()
        && text.as_bytes()[text.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// Which of a name's encodings a reading of it decodes.
#[derive(Debug, Clone, Copy)]
enum Decoding {
    /// Each `%5B` and `%5D`, as the brackets they encode.
    Brackets,
    /// Each `\b`, `\f`, `\n`, `\r` and `\t`, as the control characters they stand for.
    Escapes,
    /// Both.
    Both,
}

impl Decoding {
    /// Where the next byte an encoding this reading decodes starts with is in `bytes`.
    fn next_lead(self, bytes: &[u8]) -> Option<usize> {
        match self {
            Self::Escapes => memchr::memchr(b'\\', bytes),
            Self::Brackets => memchr::memchr(b'%', bytes),
            Self::Both => memchr::memchr2(b'\\', b'%', bytes),
        }
    }

    /// The length of the encoding this reading decodes that `bytes` starts with, or 0.
    const fn encoded_len(self, bytes: &[u8]) -> usize {
        match bytes {
            [b'\\', b'b' | b'f' | b'n' | b'r' | b't', ..]
                if matches!(self, Self::Escapes | Self::Both) =>
            {
                2
            }
            [b'%', b'5', b'b' | b'B' | b'd' | b'D', ..]
                if matches!(self, Self::Brackets | Self::Both) =>
            {
                3
            }
            _ => 0,
        }
    }
}

/// How many bytes either side of an encoding [`near_encodings`] reads for the letters around it.
const NEAR: usize = 48;

/// Whether the letters and digits beside an encoding `reading` decodes in ASCII `bytes` may start a
/// term of `starts`, read decoded as a term's first three bytes.
///
/// A text with no term start in its letters as written can hold one only across an encoding, which
/// joins the two letters before it to the two after. Where [`NEAR`] bytes hold too few to say, the
/// answer is `true`.
fn near_encodings(starts: &Prefixes, bytes: &[u8], reading: Decoding) -> bool {
    let mut at = 0;
    while let Some(found) = reading.next_lead(&bytes[at..]) {
        let site = at + found;
        let len = reading.encoded_len(&bytes[site..]);
        at = site + len.max(1);
        if len == 0 {
            continue;
        }
        let (Some((before, n_before)), Some((after, n_after))) = (
            letters_before(bytes, site, reading),
            letters_after(bytes, site + len, reading),
        ) else {
            return true;
        };
        let mut near = [0_u8; 4];
        let letters = before[..n_before].iter().rev().chain(&after[..n_after]);
        for (slot, &b) in near.iter_mut().zip(letters) {
            *slot = b;
        }
        if starts.may_hold(near[..n_before + n_after].iter().copied()) {
            return true;
        }
    }
    false
}

/// Up to two lower-cased letters or digits before `at` with each encoding `reading` decodes left
/// out, nearest first, and how many. `None` where [`NEAR`] bytes hold fewer and the text goes on.
fn letters_before(bytes: &[u8], at: usize, reading: Decoding) -> Option<([u8; 2], usize)> {
    let floor = at.saturating_sub(NEAR);
    let (mut found, mut n, mut j) = ([0_u8; 2], 0, at);
    while n < 2 && j > floor {
        let b = bytes[j - 1];
        if b.is_ascii_alphanumeric() {
            // Every encoding ends in a letter or digit and starts with its own lead byte.
            let encoded = [(3, b'%'), (2, b'\\')]
                .into_iter()
                .find(|&(l, lead)| {
                    j >= l && bytes[j - l] == lead && reading.encoded_len(&bytes[j - l..j]) == l
                })
                .map(|(l, _)| l);
            if let Some(l) = encoded {
                j -= l;
                continue;
            }
            found[n] = b.to_ascii_lowercase();
            n += 1;
        }
        j -= 1;
    }
    (n == 2 || j == 0).then_some((found, n))
}

/// Up to two lower-cased letters or digits from `from` on with each encoding `reading` decodes
/// left out, in order, and how many. `None` where [`NEAR`] bytes hold fewer and the text goes on.
fn letters_after(bytes: &[u8], from: usize, reading: Decoding) -> Option<([u8; 2], usize)> {
    let ceil = bytes.len().min(from + NEAR);
    let (mut found, mut n, mut k) = ([0_u8; 2], 0, from);
    while n < 2 && k < ceil {
        let b = bytes[k];
        if b.is_ascii_alphanumeric() {
            found[n] = b.to_ascii_lowercase();
            n += 1;
        } else if matches!(b, b'\\' | b'%') {
            let len = reading.encoded_len(&bytes[k..]);
            if len > 0 {
                k += len;
                continue;
            }
        }
        k += 1;
    }
    (n == 2 || k >= bytes.len()).then_some((found, n))
}

/// `text` with each encoding `reading` decodes left out.
fn without_encodings(text: &str, reading: Decoding) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(c) = text[at..].chars().next() {
        let encoded = reading.encoded_len(&text.as_bytes()[at..]);
        if encoded == 0 {
            out.push(c);
        }
        at += encoded.max(c.len_utf8());
    }
    out
}

/// The skeleton of `text`'s letters and digits of any script, lower-cased.
fn folded_letters(text: &str) -> String {
    skeleton(text)
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Whether `bytes` holds a `\` before a letter the JSON decoder turns into a control character:
/// `\b`, `\f`, `\n`, `\r` or `\t`. That letter shows in a folded read and not in the decoded name.
fn has_letter_escape(bytes: &[u8]) -> bool {
    memchr::memchr_iter(b'\\', bytes)
        .any(|at| matches!(bytes.get(at + 1), Some(b'b' | b'f' | b'n' | b'r' | b't')))
}

/// Whether `bytes` holds a `%5B` or `%5D`, which [`decoded_key`] reads as a bracket.
fn has_encoded_bracket(bytes: &[u8]) -> bool {
    memchr::memchr_iter(b'%', bytes).any(|at| {
        matches!(
            bytes.get(at + 1..at + 3),
            Some([b'5', b'b' | b'B' | b'd' | b'D'])
        )
    })
}

/// The byte the `%XX` URL escape at the start of `bytes` encodes.
fn percent_byte(bytes: &[u8]) -> Option<u8> {
    let [b'%', hi, lo, ..] = *bytes else {
        return None;
    };
    let hex = |d: u8| char::from(d).to_digit(16);
    let (hi, lo) = (hex(hi)?, hex(lo)?);
    u8::try_from(hi * 16 + lo).ok()
}

/// The control character a JSON escape letter stands for, as `t` does a tab.
const fn escaped_control(letter: u8) -> Option<u8> {
    match letter {
        b'b' => Some(0x08),
        b'f' => Some(0x0c),
        b'n' => Some(b'\n'),
        b'r' => Some(b'\r'),
        b't' => Some(b'\t'),
        _ => None,
    }
}

/// The byte the C or Python `\xHH` escape after a backslash at the start of `bytes` encodes: `x`
/// and two hex digits.
fn hex_byte(bytes: &[u8]) -> Option<u8> {
    let [b'x', hi, lo, ..] = *bytes else {
        return None;
    };
    let hex = |d: u8| char::from(d).to_digit(16);
    u8::try_from(hex(hi)? * 16 + hex(lo)?).ok()
}

/// Whether `bytes` holds a `\xHH` escape, which [`decoded_key`] reads as its byte.
fn has_hex_escape(bytes: &[u8]) -> bool {
    memchr::memchr_iter(b'\\', bytes).any(|at| hex_byte(&bytes[at + 1..]).is_some())
}

/// A key name as its escapes spell it: each `%XX` URL escape as the byte it encodes, each
/// `\b`, `\f`, `\n`, `\r` or `\t` as its control character, each `\xHH` as its byte, each
/// `\uXXXX` as its character and a backslash before ASCII punctuation as that character, after
/// the run of backslashes a JSON string inside another doubles. So `user%5Bpassword%5D` splits
/// as `user[password]` does, `%70assword`, `pa\x73sword` and `pa\\u0073sword` read `password`,
/// `api\_key` reads `api_key` and `sec\\tret`
/// reads `sec` and `ret`. `pa\ssword` keeps its backslash, as no C or Python string escapes `s`.
fn decoded_key(key: &str) -> Cow<'_, str> {
    let bytes = key.as_bytes();
    if memchr::memchr2(b'%', b'\\', bytes).is_none() {
        return Cow::Borrowed(key);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if let Some(byte) = percent_byte(&bytes[at..]) {
            out.push(byte);
            at += 3;
            continue;
        }
        let run = bytes[at..].iter().take_while(|&&b| b == b'\\').count();
        if run == 0 {
            out.push(bytes[at]);
            at += 1;
        } else if let Some(control) = bytes.get(at + run).and_then(|&b| escaped_control(b)) {
            out.push(control);
            at += run + 1;
        } else if let Some(byte) = hex_byte(&bytes[at + run..]) {
            out.push(byte);
            at += run + 3;
        } else if let Some(unit) = code_unit(&key[at + run - 1..]) {
            let c = char::from_u32(u32::from(unit)).unwrap_or('\u{fffd}');
            out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            at += run + 5;
        } else if let Some(&mark) = bytes.get(at + run).filter(|b| b.is_ascii_punctuation()) {
            out.push(mark);
            at += run + 1;
        } else {
            out.extend_from_slice(&bytes[at..at + run]);
            at += run;
        }
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

/// Whether `bytes` holds a `%XX` escape of a byte a key name may hold: an ASCII letter, digit,
/// `_`, `.` or `-`, or a byte of a character past ASCII.
fn has_key_percent(bytes: &[u8]) -> bool {
    memchr::memchr_iter(b'%', bytes).any(|at| {
        percent_byte(&bytes[at..]).is_some_and(|b| {
            b >= 0x80 || b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
        })
    })
}

/// Where the key whose name starts at `start` starts once the `%XX`, `\t`-style, `\xHH` and
/// backslash-punctuation escapes [`key_len`] stops at are read as part of it, read back no
/// further than `from`.
/// In a key in a string, as `quote` says, a tab, backspace or form feed is part of it too, as a
/// JSON string decoded once writes `"sec<TAB>ret":`. In a `\"` string inside another, so is a
/// `\uXXXX` after the `\\` the outer string doubles, as in `\"\\u0070assword\":`.
fn escaped_key_start(text: &str, from: usize, mut start: usize, quote: InQuote) -> usize {
    let bytes = text.as_bytes();
    loop {
        let lead = if start <= from {
            0
        } else if (bytes[start - 1] == b'%' && percent_byte(&bytes[start - 1..]).is_some())
            || (quote != InQuote::Outside && matches!(bytes[start - 1], 0x08 | b'\t' | 0x0c))
        {
            1
        } else if bytes[start - 1] == b'\\' {
            let run = backslash_run(&bytes[from..start]);
            let decodes = bytes
                .get(start)
                .is_some_and(|&b| escaped_control(b).is_some() || b.is_ascii_punctuation())
                || hex_byte(&bytes[start..]).is_some()
                || (quote == InQuote::Escaped
                    && escaped_when_decoded(run)
                    && escape_len(&text[start - 1..]) > 0);
            if decodes { run } else { 0 }
        } else {
            0
        };
        if lead == 0 {
            return start;
        }
        let at = start - lead;
        start = at - key_len(text, from, at, quote);
    }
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
        } else if ends_with_ignoring_case(before(end), "%5d") {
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
        let mut name_start = name_end - key_len(text, from, name_end, InQuote::Outside);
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
        } else if ends_with_ignoring_case(before(open_end), "%5b") {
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
    let start = end - key_len(text, from, end, InQuote::Outside);
    let name = name.or_else(|| (start < end).then_some((start, end)))?;
    Some((start, name))
}

/// The end of a cookie header's pairs at `from`: the end of the line, the
/// close `limit` of a string holding the header, or a `\"` that closes a
/// string inside a JSON string, before its `\`.
///
/// A `"` or `\"` after a pair's `=` and any spaces or tabs opens a quoted
/// value, read to its close, or to the end of the line or `limit` when it
/// doesn't close first.
fn cookie_end(text: &str, from: usize, limit: usize) -> usize {
    let bytes = &text.as_bytes()[..limit];
    let line_end = |at: usize| scan_until(text, at, |c| matches!(c, '\n' | '\r')).min(limit);
    let mut at = from;
    while let Some(found) = memchr::memchr3(b'"', b'\n', b'\r', &bytes[at..]) {
        let quote = at + found;
        if bytes[quote] != b'"' {
            return quote;
        }
        let escaped = quote > from && bytes[quote - 1] == b'\\';
        let after_equals = bytes[from..quote - usize::from(escaped)]
            .iter()
            .rev()
            .find(|b| !matches!(b, b' ' | b'\t'))
            == Some(&b'=');
        let close = match (escaped, after_equals) {
            (true, true) => escaped_quoted_end(text, quote + 1),
            (true, false) => return quote - 1,
            (false, true) => quoted_value_end(text, quote, false),
            (false, false) => Some(quote + 1),
        };
        match close.filter(|&close| close <= limit) {
            Some(close) => at = close,
            None => return line_end(quote),
        }
    }
    limit
}

/// Where the value starts when `separator` follows the key at `start..key_end`.
fn separator_end(text: &str, start: usize, key_end: usize, separator: Separator) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = key_end;
    // `\"` closes a key in a JSON string, and `\\\"` one in JSON held in a string twice.
    let run = bytes[at..].iter().take_while(|&&b| b == b'\\').count();
    if !run.is_multiple_of(2) && bytes.get(at + run) == Some(&b'"') {
        at += run + 1;
    } else if let Some(quote) = text[at..].chars().next().filter(|&c| is_closing_quote(c)) {
        at += quote.len_utf8();
    }
    match separator {
        Separator::Colon => {
            at = skip_separator_gap(text, at, is_colon_gap);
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
            Some(skip_separator_gap(text, after, is_colon_gap))
        }
        Separator::Equals => {
            at = skip_separator_gap(text, at, is_gap);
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
            Some(skip_separator_gap(text, after, is_gap))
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
/// U+FF1D), small (U+FE55, U+FE13, U+FE66) or URL-encoded once or twice
/// (`%3A`, `%3D`, `%253A`, `%253D`).
fn separator_len(bytes: &[u8], at: usize, separator: Separator) -> Option<usize> {
    let rest = bytes.get(at..)?;
    match separator {
        Separator::Colon => match rest {
            [b':', ..] => Some(1),
            [0xEF, 0xBC, 0x9A, ..]
            | [0xEF, 0xB9, 0x95, ..]
            | [0xEF, 0xB8, 0x93, ..]
            | [b'%', b'3', b'A' | b'a', ..] => Some(3),
            [b'%', b'2', b'5', b'3', b'A' | b'a', ..] => Some(5),
            _ => None,
        },
        Separator::Equals => match rest {
            [b'=', ..] => Some(1),
            [0xEF, 0xBC, 0x9D, ..] | [0xEF, 0xB9, 0xA6, ..] | [b'%', b'3', b'D' | b'd', ..] => {
                Some(3)
            }
            [b'%', b'2', b'5', b'3', b'D' | b'd', ..] => Some(5),
            _ => None,
        },
    }
}

/// Where the separator ending `name` past its gap and terminal codes starts, when one does, as
/// in `password= `, so no value follows it.
pub(crate) fn bare_separator_start(name: &str) -> Option<usize> {
    let bare = trim_gap_end(name, is_gap).as_bytes();
    [1, 3, 5].into_iter().find_map(|len| {
        let at = bare.len().checked_sub(len)?;
        [Separator::Equals, Separator::Colon]
            .into_iter()
            .any(|separator| separator_len(bare, at, separator) == Some(len))
            .then_some(at)
    })
}

/// `text` without the blanks, characters that print nothing and terminal codes at its end, a
/// `\\u001b[` code that JSON held in a string writes included.
fn trim_gap_end(text: &str, gap: fn(char) -> bool) -> &str {
    let mut rest = text;
    loop {
        let trimmed = rest.trim_end_matches(gap);
        let bytes = trimmed.as_bytes();
        let sgr = code_before(bytes, InQuote::Outside).max(doubled_code_before(bytes));
        if sgr == 0 {
            return trimmed;
        }
        rest = &trimmed[..trimmed.len() - sgr];
    }
}

/// The longest code [`doubled_code_before`] reads back, its `\\` aside, in bytes: room for a
/// 24-bit colour pair's parameters.
const DOUBLED_CODE_MAX: usize = 64;

/// Whether `before` and `last` can end a control sequence: a final byte after a parameter or
/// intermediate byte or the `[` that opens it.
const fn may_end_code(before: u8, last: u8) -> bool {
    is_final(last) && (is_param(before) || is_intermediate(before) || before == b'[')
}

/// The length of a `\u001b[` code ending `bytes` that JSON held in a string writes with 2, 4 or
/// 8 `\`, as one beside a key, all of them included, or 0. The code reads as
/// [`sequence_len`] reads any.
fn doubled_code_before(bytes: &[u8]) -> usize {
    let [.., before, last] = *bytes else {
        return 0;
    };
    if !may_end_code(before, last) {
        return 0;
    }
    // No parameter is a `[`, so the last one opens the code.
    let floor = bytes.len().saturating_sub(DOUBLED_CODE_MAX);
    let Some(open) = memchr::memrchr(b'[', &bytes[floor..bytes.len() - 1]).map(|i| floor + i)
    else {
        return 0;
    };
    if sequence_len(&bytes[open + 1..]) != bytes.len() - open - 1 {
        return 0;
    }
    let Some(escape) = open
        .checked_sub(5)
        .filter(|&at| matches!(&bytes[at..open], b"u001b" | b"u001B"))
    else {
        return 0;
    };
    let run = bytes[..escape]
        .iter()
        .rev()
        .take(9)
        .take_while(|&&b| b == b'\\')
        .count();
    if matches!(run, 2 | 4 | 8) {
        bytes.len() - escape + run
    } else {
        0
    }
}

/// [`doubled_code_before`] behind the check [`doubled_code_ends`] makes in line.
#[inline]
fn held_code_before(bytes: &[u8]) -> usize {
    if doubled_code_ends(bytes) {
        doubled_code_before(bytes)
    } else {
        0
    }
}

/// Whether a code [`doubled_code_before`] reads ends `bytes`, which ends a key read back to it.
#[inline]
fn doubled_code_ends(bytes: &[u8]) -> bool {
    // Checked in line, as a key read back runs it on every character.
    matches!(*bytes, [.., before, last] if may_end_code(before, last))
        && doubled_code_before(bytes) > 0
}

/// Where a key ending at `start` starts read back through the `\\u001b[` codes before it and
/// the key characters between them, not before `floor`, or `None` when no such code ends
/// `text[floor..start]`.
fn key_through_doubled_codes(text: &str, floor: usize, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = start;
    while doubled_code_ends(&bytes[floor..at]) {
        let code = doubled_code_before(&bytes[floor..at]);
        if code == 0 {
            break;
        }
        at -= code;
        at -= key_len(text, floor, at, InQuote::Outside);
        // The letter of a `\\t`, `\\n` or `\\r` escape there is a blank.
        if matches!(bytes[at], b't' | b'n' | b'r')
            && escaped_when_decoded(backslash_run(&bytes[floor..at]))
        {
            at += 1;
            break;
        }
    }
    (at < start).then_some(at)
}

/// As [`skip_gap`] around a separator, where a `\\u001b[` code that JSON held in a string writes
/// is a code too.
fn skip_separator_gap(text: &str, from: usize, gap: fn(char) -> bool) -> usize {
    let mut at = skip_gap(text, from, gap);
    while text.as_bytes().get(at) == Some(&b'\\')
        && let code @ 1.. = held_code_len(&text.as_bytes()[at..])
    {
        at = skip_gap(text, at + code, gap);
    }
    at
}

/// The length of the terminal code at the start of `bytes`, the 2, 4 or 8 `\` of a `\\u001b[`
/// code that JSON held in a string writes included, or 0.
fn held_code_len(bytes: &[u8]) -> usize {
    let run = bytes.iter().take(9).take_while(|&&b| b == b'\\').count();
    match run {
        2 | 4 | 8 => match code_len(&bytes[run - 1..]) {
            0 => 0,
            code => run - 1 + code,
        },
        _ => code_len(bytes),
    }
}

/// Where `text[from..end]` ends without the terminal codes at its end.
fn before_codes(text: &str, from: usize, mut end: usize) -> usize {
    while let code @ 1.. = code_before(&text.as_bytes()[from..end], InQuote::Outside) {
        end -= code;
    }
    end
}

/// The first byte at or after `from` that is no blank, character that prints nothing or terminal code.
fn skip_gap(text: &str, from: usize, gap: fn(char) -> bool) -> usize {
    let mut at = from;
    loop {
        at = scan_until(text, at, |c| !gap(c));
        let code = code_len(&text.as_bytes()[at..]);
        if code == 0 {
            return at;
        }
        at += code;
    }
}

/// As [`skip_gap`], `None` when the gap holds nothing but terminal codes,
/// which print no space between the words either side of it.
fn spaced_gap(text: &str, from: usize, gap: fn(char) -> bool) -> Option<usize> {
    let end = skip_gap(text, from, gap);
    let mut coded = from;
    while let code @ 1.. = code_len(&text.as_bytes()[coded..]) {
        coded += code;
    }
    (end > coded).then_some(end)
}

/// The bytes of the key that ends `text[from..end]`: key characters, `\uXXXX`
/// escapes and terminal codes, as [`code_before`] reads them in the string
/// `quote` names, read from the end, stopping after a URL escape of a
/// character no key holds, wherever it starts.
fn key_len(text: &str, from: usize, end: usize, quote: InQuote) -> usize {
    let before = &text[from..end];
    let mut rest = before;
    loop {
        if url_break_before(&text[..from + rest.len()]) {
            return before.len() - rest.len();
        }
        let escape = escape_before(rest).max(code_before(rest.as_bytes(), quote));
        if escape > 0 {
            rest = &rest[..rest.len() - escape];
        } else if let doubled @ 1.. = held_code_before(rest.as_bytes()) {
            // In a quoted key the code is part of the key, before a bare one it ends the key.
            if quote == InQuote::Outside {
                return before.len() - rest.len();
            }
            rest = &rest[..rest.len() - doubled];
        } else if let Some(c) = rest.chars().next_back().filter(|&c| is_key_char(c)) {
            rest = &rest[..rest.len() - c.len_utf8()];
        } else {
            return before.len() - rest.len();
        }
    }
}

/// The most ASCII marks [`marked_key_start`] reads at the end of a bare key.
const KEY_MARKS_MAX: usize = 4;

/// Where the value `text[from..end]` ends without the terminal codes ending it, and
/// without a `,` or `;` that follows a code there, as `x\x1b[0m,` has.
fn codes_off_end(text: &str, from: usize, mut end: usize) -> usize {
    let bytes = text.as_bytes();
    loop {
        let before = before_codes(text, from, end);
        if before < end {
            end = before;
        } else if end > from
            && matches!(bytes[end - 1], b',' | b';')
            && code_before(&bytes[from..end - 1], InQuote::Outside) > 0
        {
            end -= 1;
        } else {
            return end;
        }
    }
}

/// Whether a key character ends `text[floor..at]`, past any terminal codes there. The
/// letter of a JSON `\t`, `\n` or `\r` escape, held in a string or not, is a blank.
fn word_before(text: &str, floor: usize, at: usize) -> bool {
    let bytes = text.as_bytes();
    let end = before_codes(text, floor, at);
    let run = backslash_run(&bytes[floor..end.saturating_sub(1).max(floor)]);
    let escape = end >= floor + 2
        && matches!(bytes[end - 1], b't' | b'n' | b'r')
        && (!run.is_multiple_of(2) || escaped_when_decoded(run));
    !escape
        && end > floor
        && !doubled_code_ends(&bytes[floor..end])
        && text[..end].chars().next_back().is_some_and(is_key_char)
}

/// Where a key starts that ends at `end` in ASCII punctuation, as `password!`
/// of `password!=` and `password !` of `password != x` do, or `None` when no
/// key character comes before the marks. A quote, `,`, `;`, `&`, `/`, an
/// opening bracket and a separator are no marks, so the path `/api/token/:` is
/// no key. Nor is a word before a `\` that ends the marks, as `C:\secret\:` has.
///
/// When `sep`, the separator's byte, is `=`, a closing `)`, `]` or `}` is a
/// mark, so `password)=x` masks. Before `:` one is a mark where its line holds
/// no opening bracket before the key, or holds it just before the key with no
/// key character before that, as `password): x` and `(password): x` do. A `>`
/// needs its `<` so. So the argument `auth` of `pam_unix(sshd:auth):`, the
/// process of `sshd[812]:` and the `password>` of `password>=8` are no keys.
fn marked_key_start(text: &str, from: usize, end: usize, quote: InQuote, sep: u8) -> Option<usize> {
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
                        | b'['
                        | b'{'
                        | b'<'
                        | b':'
                        | b'='
                )
        })
        .count();
    if marks == 0 {
        return None;
    }
    let word_end = from + trim_gap_end(&text[from..end - marks], is_gap).len();
    let word = key_len(text, from, word_end, quote);
    let start = word_end - word;
    // Every closing bracket among the marks passes, so `auth])` reads no key.
    let mut openers = bytes[end - marks..end]
        .iter()
        .filter_map(|&b| match (b, sep) {
            (b'>', _) => Some(b'<'),
            (b')', b':') => Some(b'('),
            (b']', b':') => Some(b'['),
            (b'}', b':') => Some(b'{'),
            _ => None,
        });
    let wrapped = openers.all(|open| {
        // Past `from`, which may sit inside the brackets, as after `sshd:` of `(sshd:auth):`.
        let floor = start.saturating_sub(QUOTED_KEY_MAX);
        let line = memchr::memrchr2(open, b'\n', &bytes[floor..start]).map(|at| floor + at);
        match line {
            // A `)` before `:` with no `(` on its line opens nothing it could name.
            None => open != b'<',
            Some(at) if bytes[at] == b'\n' => open != b'<',
            Some(at) => at + 1 == start && !word_before(text, floor, at),
        }
    });
    (word > 0 && wrapped).then_some(start)
}

/// The longest quoted key [`quoted_key_start`] reads back, in bytes.
const QUOTED_KEY_MAX: usize = 256;

/// Where a read back from `at` for the quote opening a key stops: [`QUOTED_KEY_MAX`] bytes
/// back, or before a run of `\` that holds no quote and that bound would cut, not before `from`.
fn quote_floor(bytes: &[u8], from: usize, at: usize) -> usize {
    let floor = from.max(at.saturating_sub(QUOTED_KEY_MAX));
    match backslash_run(&bytes[from..floor]) {
        0 => floor,
        run => (floor - run).saturating_sub(1).max(from),
    }
}

/// Where the string holding a key that `quote` closes at `key_end` starts,
/// past its opening quote, when that sits before `start`, where the key's own
/// characters stop: as JSON reads a key, any character but the quote ends it.
///
/// An opening `\"` has as many backslashes as the closing one when `escaped`,
/// else an opening quote has an even run, so `\"` inside the key is skipped.
/// A typographic quote opens with one [`pairs`] closes with it. `None` for any
/// other quote, or when a line break or [`QUOTED_KEY_MAX`] bytes come first.
fn quoted_key_start(
    text: &str,
    from: usize,
    start: usize,
    key_end: usize,
    quote: char,
    escaped: bool,
) -> Option<usize> {
    if !quote.is_ascii() {
        let floor = text.ceil_char_boundary(from.max(key_end.saturating_sub(QUOTED_KEY_MAX)));
        let (i, c) = text
            .get(floor..start)?
            .char_indices()
            .rev()
            .find(|&(_, c)| matches!(c, '\n' | '\r') || pairs(c, quote))?;
        return pairs(c, quote).then_some(floor + i + c.len_utf8());
    }
    let bytes = text.as_bytes();
    let Ok(quote @ (b'"' | b'\'')) = u8::try_from(quote) else {
        return None;
    };
    let close = escaped.then(|| backslash_run(&bytes[from..=key_end]));
    let opens = |at: usize| {
        let run = backslash_run(&bytes[from..at]);
        close.map_or_else(|| run.is_multiple_of(2), |close| run == close)
    };
    if start > from && bytes[start - 1] == quote && opens(start - 1) {
        return None;
    }
    let floor = quote_floor(bytes, from, key_end);
    let mut end = start;
    while end > floor
        && let Some(found) = memchr::memrchr3(quote, b'\n', b'\r', &bytes[floor..end])
    {
        let at = floor + found;
        if bytes[at] != quote {
            return None;
        }
        if opens(at) {
            return Some(at + 1);
        }
        end = at;
    }
    None
}

/// The length of the `\`-escaped ASCII punctuation ending `bytes`, as the `\!`
/// of `password\!` or the `\\` of `pass\\`, which [`key_len`] stops at. In a
/// `\"` string inside another, as `quote` says, so is a `\\!`, the `\!` the
/// outer string doubles.
fn escaped_tail(bytes: &[u8], quote: InQuote) -> usize {
    let mut rest = bytes;
    while let [head @ .., b'\\', mark] = rest
        && mark.is_ascii_punctuation()
    {
        // A run of `\` ending the key is read once, as pairs from its end.
        if *mark == b'\\' {
            let all = backslash_run(rest);
            let held = quote == InQuote::Escaped && escaped_when_decoded(all - 1);
            if !all.is_multiple_of(2) && !held {
                break;
            }
            rest = &rest[..rest.len() - all];
            continue;
        }
        let run = backslash_run(head) + 1;
        let escape = if !run.is_multiple_of(2) {
            2
        } else if quote == InQuote::Escaped && escaped_when_decoded(run) {
            run + 1
        } else {
            break;
        };
        rest = &rest[..rest.len() - escape];
    }
    bytes.len() - rest.len()
}

/// Whether `text` ends with a URL escape of a character no key holds, such
/// as the `%3A` of `cfg%3Apassword`, so a key starts after it.
fn url_break_before(text: &str) -> bool {
    let b = text.as_bytes();
    let [.., b'%', hi, lo] = b else {
        return false;
    };
    let hex = |d: u8| char::from(d).to_digit(16);
    hex(*hi)
        .zip(hex(*lo))
        .and_then(|(hi, lo)| char::from_u32(hi * 16 + lo))
        .is_some_and(|c| c.is_ascii() && !is_key_char(c))
}

/// The end of the quoted string opening at `from`, honouring `\` escapes, a
/// doubled quote inside the value and, in double quotes, a backtick escaping
/// any character but `\`, even after a `\`, which PowerShell reads as is.
/// When reading a quote as doubled or ticked runs on to a quote that opens the
/// next value, by [`opens_value`] or with no [`ends_value`] byte after it, the
/// first of those quotes closes the string instead. Reading on to a line break
/// or the end of the text takes the value there, as either reading holds it,
/// as [`run_out_end`] says.
///
/// `None` when it never closes, or when `multiline` is false and a line ends first.
fn quoted_end(text: &str, from: usize, multiline: bool) -> Option<usize> {
    let quote = char::from(text.as_bytes()[from]);
    let mut chars = text[from + 1..].char_indices().peekable();
    let mut first = None;
    let ran_out = |first: Option<usize>, at: usize| first.map(|first| run_out_end(text, first, at));
    while let Some((i, c)) = chars.next() {
        let stop = !multiline || first.is_some();
        match c {
            '\\' => match chars.next() {
                Some((j, '\n')) if stop => return ran_out(first, from + 1 + j),
                Some((_, '`'))
                    if quote == '"' && chars.peek().is_some_and(|&(_, n)| n == quote) =>
                {
                    if let Some((j, _)) = chars.next() {
                        first.get_or_insert(from + 1 + j + 1);
                    }
                }
                Some(_) => {}
                None => return ran_out(first, text.len()),
            },
            '`' if quote == '"' && chars.peek().is_none_or(|&(_, n)| n != '\\') => {
                match chars.next() {
                    Some((j, '\n')) if stop => return ran_out(first, from + 1 + j),
                    Some((j, c)) => {
                        if c == quote {
                            first.get_or_insert(from + 1 + j + 1);
                        }
                    }
                    None => return ran_out(first, text.len()),
                }
            }
            '\n' if stop => return ran_out(first, from + 1 + i),
            c if c == quote => {
                let end = from + 1 + i + 1;
                if i > 0 && chars.next_if(|&(_, n)| n == quote).is_some() {
                    first.get_or_insert(end);
                } else {
                    let opens = opens_value(text, end - 1)
                        || after_blank(text, end - 1)
                        || !ends_value(text, end);
                    return Some(first.filter(|_| opens).unwrap_or(end));
                }
            }
            _ => {}
        }
    }
    ran_out(first, text.len())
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

/// The end of the quoted string opening at `from` at its next quote, escaped or not.
///
/// `None` when no quote follows, or when `multiline` is false and a line ends first.
fn plain_quoted_end(text: &str, from: usize, multiline: bool) -> Option<usize> {
    let quote = char::from(text.as_bytes()[from]);
    let rest = &text[from + 1..];
    let close = if multiline {
        rest.find(quote)
    } else {
        rest.find([quote, '\n'])
    }?;
    (rest.as_bytes()[close] != b'\n').then_some(from + 1 + close + 1)
}

/// The end of the quoted value opening at `from`: its first quote no `\` escapes, else its next quote.
///
/// The fallback keeps a value whose escape swallows its closing quote, as in
/// `"abc\"`, from masking less than a reading that ignores escapes.
fn quoted_value_end(text: &str, from: usize, multiline: bool) -> Option<usize> {
    quoted_end(text, from, multiline).or_else(|| plain_quoted_end(text, from, multiline))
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

/// Whether the character at `at`, not a `"` or a line break, is escaped once
/// the string `enclosed` says the pair sits in is decoded, so it ends no
/// value, as the `&` of `password=abc\\&x` inside a JSON string doesn't.
fn escaped_in_string(text: &str, at: usize, enclosed: Enclosed) -> bool {
    let bytes = text.as_bytes();
    enclosed.quoted()
        && matches!(bytes.get(at), Some(&b) if !matches!(b, b'"' | b'\n' | b'\r'))
        && escaped_when_decoded(backslash_run(&bytes[..at]))
}

/// How many backslashes end `bytes`.
pub(super) fn backslash_run(bytes: &[u8]) -> usize {
    bytes.iter().rev().take_while(|&&b| b == b'\\').count()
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
    memchr::memchr_iter(b'"', &bytes[range.clone()])
        .map(|i| range.start + i)
        .find_map(|q| {
            let run = backslash_run(&bytes[..q]);
            quote.ends_enclosing(run).then(|| q - run % 2)
        })
}

/// The end of the `\"` that closes a string inside a JSON string whose
/// characters start at `from`, as [`closes_inner_string`] reads it, or `None`
/// when a line ends first.
fn escaped_quoted_end(text: &str, from: usize) -> Option<usize> {
    quote_end_after(text, from, InQuote::Plain)
}

/// The end of the first `"` after `from` whose backslash run, counted from
/// `from`, decodes to a bare quote in `inside`, or `None` when a line ends
/// first. A closing quote written twice inside the value, or after a
/// backtick, is a quote inside the string, unless reading on reaches a quote
/// that opens the next value, as in [`quoted_end`]. Reading on to a line
/// break, the end of the text or the close of the string holding this one
/// takes the value there.
fn quote_end_after(text: &str, from: usize, inside: InQuote) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = from;
    let mut first = None;
    while let Some(found) = memchr::memchr2(b'"', b'\n', &bytes[at..]) {
        let quote = at + found;
        if bytes[quote] == b'\n' {
            return first.map(|first| run_out_end(text, first, quote));
        }
        let run = backslash_run(&bytes[from..quote]);
        if inside.holds_quote(run) {
            let opener = quote - run;
            let ticks = bytes[from..opener]
                .iter()
                .rev()
                .take_while(|&&b| b == b'`')
                .count();
            // Decoded, the first backtick is bare or after whole `\`s, and
            // none sits between it and the quote.
            let ticked = ticks % 2 == 1
                && run < inside.bare_run()
                && backslash_run(&bytes[from..opener - ticks])
                    .is_multiple_of(inside.bare_run() / 2);
            let again = &bytes[quote + 1..];
            let second = again.iter().take_while(|&&b| b == b'\\').count();
            let doubled = opener > from
                && second < inside.bare_run()
                && inside.holds_quote(second)
                && again.get(second) == Some(&b'"');
            if ticked {
                first.get_or_insert(quote + 1);
                at = quote + 1;
            } else if doubled {
                first.get_or_insert(quote + 1);
                at = quote + 1 + second + 1;
            } else {
                let opens = opens_value(text, opener)
                    || after_blank(text, opener)
                    || !ends_value(text, quote + 1);
                return Some(first.filter(|_| opens).unwrap_or(quote + 1));
            }
            continue;
        }
        if let Some(first) = first
            && inside.ends_enclosing(run)
        {
            return Some(run_out_end(text, first, quote - run % 2));
        }
        at = quote + 1;
    }
    first.map(|first| run_out_end(text, first, text.len()))
}

/// The last `quote` in `text` that no backslash escapes, so a string can close at it.
fn last_closable(text: &str, quote: u8) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut end = bytes.len();
    while let Some(at) = bytes[..end].iter().rposition(|&b| b == quote) {
        let escapes = bytes[..at]
            .iter()
            .rev()
            .take_while(|&&b| b == b'\\')
            .count();
        if escapes.is_multiple_of(2) {
            return Some(at);
        }
        end = at;
    }
    None
}

/// The end of the digit groups after `from`, as in `+61 412 345 678`, each a blank, an optional `(` or `+`, a digit, then characters up to where `stop` holds of the text from there.
///
/// A digit is any [`char::is_numeric`] character, so groups of Arabic-Indic or
/// full-width digits run on as ASCII ones do. Returns every end in turn, the
/// first being `from` itself.
fn digit_group_ends(text: &str, from: usize, stop: impl Fn(&str) -> bool) -> Vec<usize> {
    let bytes = text.as_bytes();
    let mut ends = vec![from];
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
        ends.push(at);
    }
    ends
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
fn unquoted_colon_end(text: &str, from: usize, enclosed: Enclosed) -> Option<usize> {
    let ends = |c: char| ends_colon_value(c) || enclosed.closes(c);
    let closes_string = |c: char| c == '"' && enclosed.quoted();
    let mut nesting = Nesting::default();
    let mut run_end = text[from..]
        .char_indices()
        .find(|&(i, c)| match nesting.read(c, &['\'']) {
            Within::Escaped => escaped_close(text, from + i, enclosed),
            _ if escaped_in_string(text, from + i, enclosed) => false,
            _ if is_space(c) || closes_string(c) => true,
            // A `,` ends a pair inside brackets, else only before the next key.
            Within::Bare if c == ',' => {
                enclosed.paren || enclosed.bracket || key_follows(&text[from + i + 1..])
            }
            Within::Bare => c == '}' || enclosed.closes(c),
            Within::Nested => false,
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
            digit_group_ends(text, run_end, group_ends)
                .into_iter()
                .rev()
                .find(|&end| clean_end(end))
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
/// around the pair, which ends the value before its `\`.
fn unquoted_equals_end(text: &str, from: usize, enclosed: Enclosed) -> usize {
    let quotes: &[char] = if enclosed.quoted() {
        &['\'']
    } else {
        &['"', '\'']
    };
    let mut nesting = Nesting::default();
    let mut escaped = false;
    let run_end = text[from..]
        .char_indices()
        .find(|&(i, c)| match nesting.read(c, quotes) {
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
        })
        .map_or(text.len(), |(i, _)| from + i - usize::from(escaped));
    digit_group_ends(text, run_end, ends_equals_value)
        .last()
        .copied()
        .unwrap_or(run_end)
}

/// `mask` as the inside of a JSON string: `"`, `\` and control characters
/// escaped, so a custom mask can't end the string or break the line.
fn json_escaped(mask: &str) -> Cow<'_, str> {
    if !mask.chars().any(|c| matches!(c, '"' | '\\') || c < ' ') {
        return Cow::Borrowed(mask);
    }
    let mut out = String::with_capacity(mask.len() + 8);
    for c in mask.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// `mask` as the inside of a single-quoted string: `'` and `\` escaped with
/// a `\`, and line breaks as `\n` and `\r`, so a custom mask can't end the
/// string or break the line.
fn single_escaped(mask: &str) -> Cow<'_, str> {
    if !mask.contains(['\'', '\\', '\n', '\r']) {
        return Cow::Borrowed(mask);
    }
    let mut out = String::with_capacity(mask.len() + 4);
    for c in mask.chars() {
        match c {
            '\'' => out.push_str("\\'"),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    Cow::Owned(out)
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
    /// The mask inside single quotes, escaped as [`single_escaped`] does.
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

    /// The length of the escaped token this cover writes, where `rest`
    /// starts with it. `None` for a cover that writes the mask as it is,
    /// which [`Mask::token_at`] finds.
    fn escaped_at(self, mask: Mask<'_>, rest: &str) -> Option<usize> {
        let once = match self {
            Self::JsonMask | Self::TwiceJsonMask => json_escaped(mask.text),
            _ => return None,
        };
        let twice;
        let token: &str = if self == Self::TwiceJsonMask {
            twice = json_escaped(&once);
            &twice
        } else {
            &once
        };
        (token.len() > mask.len() && rest.starts_with(token)).then_some(token.len())
    }

    /// Whether `value` is the whole escaped token this cover writes: a
    /// value that only starts with it is still a secret.
    fn escapes(self, mask: Mask<'_>, value: &str) -> bool {
        self.escaped_at(mask, value) == Some(value.len())
    }

    /// How many bytes this cover writes in place of a span.
    fn len(self, mask: Mask<'_>) -> usize {
        match self {
            Self::Mask => mask.len(),
            Self::JsonMask => json_escaped(mask.text).len(),
            Self::TwiceJsonMask => json_escaped(&json_escaped(mask.text)).len(),
            Self::QuotedMask => json_escaped(mask.text).len() + 2,
            Self::EscapedQuotedMask => json_escaped(&json_escaped(mask.text)).len() + 4,
            Self::SingleQuotedMask => single_escaped(mask.text).len() + 2,
            Self::Cut => 0,
        }
    }

    /// Write this cover of `value`, the span it replaces, into `out`.
    fn write(self, out: &mut String, mask: Mask<'_>, value: &str) {
        match self {
            Self::Mask => mask.write(value, out),
            Self::JsonMask => mask.write_json(value, out),
            Self::TwiceJsonMask => match mask.keyed {
                Some(_) => mask.write(value, out),
                None => out.push_str(&json_escaped(&json_escaped(mask.text))),
            },
            Self::QuotedMask => {
                out.push('"');
                mask.write_json(value, out);
                out.push('"');
            }
            Self::EscapedQuotedMask => {
                out.push_str("\\\"");
                let inner = value
                    .strip_prefix("\\\"")
                    .and_then(|v| v.strip_suffix("\\\""))
                    .unwrap_or(value);
                match mask.keyed {
                    Some(_) => mask.write(inner, out),
                    None => out.push_str(&json_escaped(&json_escaped(mask.text))),
                }
                out.push_str("\\\"");
            }
            Self::SingleQuotedMask => {
                out.push('\'');
                mask.write_single(value, out);
                out.push('\'');
            }
            Self::Cut => {}
        }
    }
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
    /// The last quote of each kind, `"` then `'`, that no backslash escapes, found on first need.
    closable: Option<[Option<usize>; 2]>,
    /// The strings an unquoted value stops at the close of.
    strings: Strings<'a>,
    unclosed: Unclosed,
    /// Whether `text` is shaped as a JSON record, so a string it opens can
    /// end a value left open inside it.
    json: bool,
    /// A place, the end of its line and the quote of the string open there.
    line_open: Option<(usize, usize, Option<u8>)>,
    /// A JSON string's close, a start in it, and the `\"` strings' quotes from there to the close.
    inner: Option<(usize, usize, usize)>,
    /// A JSON string's close and every `\"` string quote in it.
    inner_total: Option<(usize, usize)>,
}

/// Each set of typographic closers found missing from a run of a line, so a
/// later value opening in that run reads no further and a line of unclosed
/// quotes reads in linear time.
#[derive(Default)]
struct Unclosed(Vec<(&'static [char], Range<usize>)>);

impl Unclosed {
    /// The end of the typographic-quoted value at `from`, closed on its
    /// line by a quote [`typographic_closers`] gives for its opening one.
    fn end(&mut self, text: &str, from: usize) -> Option<usize> {
        self.end_in(text, from, typographic_closers)
    }

    /// The end of the quoted value at `from`, closed by a quote
    /// `closers_of` gives for its opening one.
    fn end_in(
        &mut self,
        text: &str,
        from: usize,
        closers_of: fn(char) -> &'static [char],
    ) -> Option<usize> {
        let closers = closers_of(text[from..].chars().next()?);
        if closers.is_empty()
            || self
                .0
                .iter()
                .any(|(c, run)| *c == closers && run.contains(&from))
        {
            return None;
        }
        let end = closed_end(text, from, closers);
        if end.is_none() {
            let line = text[from..]
                .find('\n')
                .filter(|_| !powershell_quotes(closers))
                .map_or(text.len(), |i| from + i);
            self.0.retain(|(c, _)| *c != closers);
            self.0.push((closers, from..line));
        }
        end
    }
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
    const fn new(text: &'a str) -> Self {
        Self {
            text,
            line_end: None,
            closable: None,
            strings: Strings::new(text),
            unclosed: Unclosed(Vec::new()),
            json: json_shaped(text),
            line_open: None,
            inner: None,
            inner_total: None,
        }
    }

    /// What the quote at `at` says of the value there when it closes the
    /// string the key at `key` opens, after `=` or `:` and any blanks, with
    /// another pair after it. With no string of its quote open at the line's
    /// end the value is empty, as after `password: ` in `msg="password: "
    /// other="visible"`. A `\"` key quote counts as one only after an even
    /// count of them in its JSON string, and a `\"` string left open after it
    /// masks to the close of that JSON string.
    fn closes_before_pair(&mut self, key: usize, at: usize) -> KeyQuote {
        let text = self.text;
        let bytes = text.as_bytes();
        let Some(q) = key
            .checked_sub(1)
            .filter(|&q| matches!(bytes[q], b'"' | b'\''))
        else {
            return KeyQuote::Value;
        };
        let escaped = bytes[q] == b'"' && closes_inner_string(backslash_run(&bytes[..q]));
        let open = q - usize::from(escaped);
        let quote = &bytes[open..key];
        let before = bytes[..open]
            .iter()
            .rposition(|&b| !matches!(b, b' ' | b'\t'));
        if !before.is_some_and(|i| matches!(bytes[i], b'=' | b':'))
            || !bytes[at..].starts_with(quote)
        {
            return KeyQuote::Value;
        }
        let next = at + quote.len();
        let name = scan_until(text, next, |c| !is_blank(c));
        let end = scan_until(text, name, |c| !is_key_char(c));
        if !(name > next && end > name && matches!(bytes.get(end), Some(b'=' | b':'))) {
            return KeyQuote::Value;
        }
        if escaped {
            // A string the key's own `\"` opens holds nothing before it.
            let held = self
                .strings
                .close_after(at)
                .filter(|_| self.strings.opened < open);
            let start = if held.is_some() {
                self.strings.opened + 1
            } else {
                memchr::memrchr(b'\n', &bytes[..at]).map_or(0, |n| n + 1)
            };
            // Quotes count on one line or in one string, so a key quote before it closes nothing.
            if open < start {
                return KeyQuote::Value;
            }
            let close = held.unwrap_or_else(|| self.line(at));
            // The key's `\"` opens a string only after an even count of them in the JSON string.
            let total = match self.inner_total {
                Some((c, n)) if c == close => n,
                _ => {
                    let n = self.inner_quotes(start, close);
                    self.inner_total = Some((close, n));
                    n
                }
            };
            if !(total - self.inner_quotes(open, close)).is_multiple_of(2) {
                return KeyQuote::Value;
            }
            return if self.inner_quotes(next, close).is_multiple_of(2) {
                KeyQuote::Empty
            } else {
                KeyQuote::Open(close)
            };
        }
        let close = self.strings.close_after(at);
        // A `'` string inside a `"` one closes at its next `'`.
        let closes = if quote[0] == b'\'' && self.strings.quote == Some(b'"') {
            !bytes[open + 1..at].contains(&b'\'')
        } else {
            close == Some(at)
        };
        if closes && self.open_at_line_end(at) != Some(quote[0]) {
            KeyQuote::Empty
        } else {
            KeyQuote::Value
        }
    }

    /// The quotes of the `\"` strings from `from` to `close`, the close of the
    /// JSON string holding them, counted on from the last count in that string.
    fn inner_quotes(&mut self, from: usize, close: usize) -> usize {
        let text = self.text;
        let bytes = text.as_bytes();
        let count = |range: Range<usize>| {
            memchr::memchr_iter(b'"', &bytes[range.clone()])
                .filter(|&i| closes_inner_string(backslash_run(&bytes[..range.start + i])))
                .count()
        };
        let n = match self.inner {
            Some((c, f, n)) if c == close && f <= from => n - count(f..from),
            _ => count(from..close),
        };
        self.inner = Some((close, from, n));
        n
    }

    /// The quote of the string open at the end of the line holding `at`.
    fn open_at_line_end(&mut self, at: usize) -> Option<u8> {
        // No line break sits between the place last asked about and its line's end.
        if let Some((from, end, open)) = self.line_open
            && (from..=end).contains(&at)
        {
            return open;
        }
        let text = self.text;
        let end = memchr::memchr(b'\n', &text.as_bytes()[at..]).map_or(text.len(), |n| at + n);
        let mut ahead = self.strings.clone();
        ahead.close_after(end);
        let open = ahead.quote;
        self.line_open = Some((at, end, open));
        open
    }

    /// The value at `from` when it opens with `\"`, a string inside a JSON
    /// string: to its `\"` close, else to the close of the string holding it,
    /// else to the end of its line.
    fn escaped(&mut self, from: usize) -> Option<Read> {
        if !self.text[from..].starts_with("\\\"") {
            return None;
        }
        let limit = self.strings.close_after(from);
        let close = escaped_quoted_end(self.text, from + 2)
            .filter(|&end| limit.is_none_or(|limit| end <= limit));
        Some(match close {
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
    /// a `[` or `{` ending its line opens a pretty-printed value, read with no
    /// limit, and one that doesn't close runs to the end of the text. `None`
    /// when no `[` or `{` opens the value.
    fn container(&mut self, from: usize, enclosed: Enclosed) -> Option<usize> {
        let bytes = self.text.as_bytes();
        if !matches!(bytes.get(from), Some(b'[' | b'{')) {
            return None;
        }
        let rest = &bytes[from + 1..];
        let blank = rest.iter().position(|&b| b != b' ' && b != b'\t');
        let spread = !enclosed.quoted() && blank.is_some_and(|i| matches!(rest[i], b'\n' | b'\r'));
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
        Some(
            self.strings
                .close_after(from)
                .unwrap_or_else(|| self.line(from)),
        )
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
        let quote = if escaped { "\\\"" } else { "\"" };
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
        let limit = if escaped {
            self.strings.close_after(from)
        } else {
            None
        };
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
        let strict = blank || outside;
        let unclosed = || {
            if blank || !outside {
                return None;
            }
            match separator {
                Separator::Colon => unquoted_colon_end(text, from, enclosed),
                Separator::Equals => Some(unquoted_equals_end(text, from, enclosed)),
            }
        };
        let reach = text.get(start..end)?;
        let found = reach
            .match_indices('"')
            .map(|(at, _)| at)
            .find(|&at| {
                let run = reach.as_bytes()[..at]
                    .iter()
                    .rev()
                    .take_while(|&&b| b == b'\\')
                    .count();
                if escaped {
                    closes_inner_string(run)
                } else {
                    run % 2 == 0
                }
            })
            .map(|at| at + 1 - quote.len());
        if let Some(cr) = reach[..found.unwrap_or(reach.len())].find('\r') {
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
        ) && self.strings.close_after(from) == Some(from)
    }

    /// The end of the typographic-quoted value at `from`, as
    /// [`Unclosed::end`] reads it.
    fn typographic(&mut self, from: usize) -> Option<usize> {
        self.unclosed.end(self.text, from)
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
        let (closed, cover) = match text.as_bytes()[from] {
            b'"' => (quoted_value_end(within, from, false), Cover::QuotedMask),
            b'\'' => (
                quoted_value_end(within, from, false),
                Cover::SingleQuotedMask,
            ),
            _ => (self.typographic(from), Cover::Mask),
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
                        Separator::Colon => unquoted_colon_end(text, from, enclosed),
                        Separator::Equals if pair_close.is_some() => {
                            Some(unquoted_equals_end(text, from, enclosed))
                        }
                        Separator::Equals => {
                            Some(unquoted_equals_end(text, from, Enclosed::default()))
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
            Some(b'"') => match quoted_value_end(text, from, true) {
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
            _ => self.unquoted(
                from,
                unquoted_colon_end(text, from, enclosed),
                header,
                Separator::Colon,
                enclosed,
            ),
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
        // The properties end at the close of a string holding them, as any value does.
        let close = self.strings.close_after(from).filter(|&close| close < end);
        let end = close.unwrap_or(end);
        let blanks = |at: usize| {
            bytes[at..end]
                .iter()
                .take_while(|&&b| matches!(b, b' ' | b'\t'))
                .count()
        };
        let mut at = from;
        while at < end && matches!(bytes[at], b'!' | b'&') {
            let name = bytes[at + 1..end]
                .iter()
                .take_while(|&&b| !b.is_ascii_whitespace() && b != b'"')
                .count();
            let past = at + 1 + name;
            let named = name > 0 && (bytes[at] == b'!' || bytes[at + 1].is_ascii_alphanumeric());
            if !named || (past < end && blanks(past) == 0) {
                return None;
            }
            at = past + blanks(past);
        }
        // In a string that closes on its line, no line after it belongs to the value.
        let indented = |at: usize| match close {
            Some(close) => Some(Read::whole(close, Cover::Mask)),
            None => self
                .indented_end(at, line_end, enclosed.quote)
                .map(|end| Read::whole(end, Cover::Mask)),
        };
        if at < end && matches!(bytes[at], b'|' | b'>') {
            return self.block(at, end).then(|| indented(at)).flatten();
        }
        if at == from {
            return None;
        }
        if at >= end {
            return indented(at);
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
        let rest = self.text[from + 1 + indicators..end].trim();
        indicators <= 2 && (rest.is_empty() || rest.starts_with('#'))
    }

    /// The end of the lines after the one holding `from`, which ends at
    /// `line_end`, indented past its key, blank lines between them included.
    /// A sequence entry's `- ` stands before the key. The lines stop at the
    /// close of the string `quote` says the pair sits in. `None` when no line
    /// follows indented.
    fn indented_end(&self, from: usize, line_end: usize, quote: InQuote) -> Option<usize> {
        let bytes = self.text.as_bytes();
        let indent = |line: &[u8]| line.iter().take_while(|&&b| b == b' ').count();
        let line_start = memchr::memrchr(b'\n', &bytes[..from]).map_or(0, |i| i + 1);
        let mut key = line_start + indent(&bytes[line_start..from]);
        while bytes[key..from].starts_with(b"- ") {
            key += 1 + indent(&bytes[key + 1..from]);
        }
        let key_indent = key - line_start;
        let (mut at, mut end) = (line_end, None);
        while at < bytes.len() {
            let next = at + 1;
            let next_end = memchr::memchr(b'\n', &bytes[next..]).map_or(bytes.len(), |i| next + i);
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
        self.unquoted(
            from,
            Some(unquoted_equals_end(text, from, enclosed)),
            header,
            Separator::Equals,
            enclosed,
        )
    }

    /// Read an unquoted value ending at `end`, or further when a `Name(...)` value starts at `from`.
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
        end: Option<usize>,
        header: Header,
        separator: Separator,
        enclosed: Enclosed,
    ) -> Read {
        let (wrapped, reach) = self.wrapper(from, enclosed);
        let mut end = end.max(wrapped);
        // A cookie header's first word is a `name=value` pair.
        let cookies = reach.is_none()
            && header == Header::Cookie
            && separator == Separator::Colon
            && end.is_some_and(|end| self.text[from..end].contains('='));
        if reach.is_none() {
            let limit = self.strings.close_after(from).unwrap_or(self.text.len());
            if cookies {
                let cookie = cookie_end(self.text, from, limit);
                end = if cookie > from { Some(cookie) } else { end };
            } else if let Some(scheme_end) = end.filter(|&scheme_end| scheme_end > from)
                && (header == Header::Authorization
                    || is_auth_scheme(&self.text[from..before_codes(self.text, from, scheme_end)]))
            {
                end = Some(self.credentials(scheme_end, separator));
            }
            // A value inside a string, as in `-e "token=x"`, stops at its close.
            if end.is_some_and(|end| limit < end) {
                end = (limit > from).then_some(limit);
            }
        }
        // A terminal code closing the value stays in the text, as in `x=\x1b[31my\x1b[0m`.
        let end = end.map(|end| before_codes(self.text, from, end));
        let low = end.unwrap_or(from);
        Read {
            end,
            cover: Cover::Mask,
            reach: reach.map_or(low, |reach| reach.max(low)),
        }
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
    /// close runs to it, and the value's strings are `\"` ones. A `'` after a
    /// letter or digit opens a string where that reading closes the value, and
    /// otherwise opens none, as in `it's`. The window is walked at most twice.
    fn wrapper(&mut self, from: usize, enclosed: Enclosed) -> (Option<usize>, Option<usize>) {
        let text = self.text;
        let bytes = text.as_bytes();
        let name_end = from
            + text[from..]
                .chars()
                .take_while(|&c| c.is_alphanumeric() || c == '_')
                .map(char::len_utf8)
                .sum::<usize>();
        if bytes.get(name_end) != Some(&b'(') {
            return (None, None);
        }
        let close = self.enclosing_close(from, enclosed);
        // A bare `(...)` that doesn't close reads as text.
        let never = if name_end == from {
            (None, None)
        } else {
            (None, Some(close.unwrap_or_else(|| self.text_end())))
        };
        let mut limit = text.len().min(from + MAX_WRAPPER_LEN);
        while !text.is_char_boundary(limit) {
            limit -= 1;
        }
        limit = close.map_or(limit, |close| close.min(limit));
        let walked = self
            .wrapper_close(name_end, limit, enclosed, AfterWord::Quote)
            .or_else(|| self.wrapper_close(name_end, limit, enclosed, AfterWord::Apostrophe));
        let Some((end, escaped)) = walked else {
            return never;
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
                b'"' if enclosed.quoted() => {
                    at = quote_end_after(window, at + 1, enclosed.quote)? - 1;
                }
                quote @ (b'"' | b'\'') => {
                    let close = if self.closes_after(at) {
                        quoted_end(window, at, true)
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
                match quoted_value_end(text, at, false) {
                    Some(close) => at = close,
                    None => return self.line(at),
                }
            } else if is_space(c) || matches!(c, ',' | '}' | '"') || (c == '&' && ends_at_ampersand)
            {
                // The `\` of an escaped quote stays with its quote.
                if c == '"' && escapes(&bytes[from..at]) {
                    at -= 1;
                }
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
        (self.json && enclosed.quoted())
            .then(|| self.strings.close_after(from))
            .flatten()
            .filter(|&close| {
                close > from
                    && bytes[close] == b'"'
                    && bytes[close + 1..]
                        .iter()
                        .find(|b| !b.is_ascii_whitespace())
                        .is_some_and(|b| matches!(b, b',' | b':' | b'}' | b']'))
            })
    }

    /// The close of the string `enclosed` puts the pair at `from` in: the `"`
    /// of a `"` string, or the `\` of the `\"` closing a `\"` one, read
    /// within the `"` string holding it. `None` outside any string, or where
    /// the string doesn't close on its line.
    fn enclosing_close(&mut self, from: usize, enclosed: Enclosed) -> Option<usize> {
        let outer = self.strings.close_after(from);
        if enclosed.quote != InQuote::Escaped {
            return outer.filter(|_| enclosed.quoted());
        }
        let bytes = self.text.as_bytes();
        let end = outer.unwrap_or_else(|| self.line(from));
        memchr::memchr_iter(b'"', &bytes[from..end])
            .map(|i| from + i)
            .find(|&q| closes_inner_string(backslash_run(&bytes[..q])))
            .map(|q| q - 1)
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
        self.line_end = Some(end);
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
        let word = key_len(text, floor, space, InQuote::Outside);
        let word_start = space - word;
        // A word cut off at `floor` is no word of the name.
        let cut = word_start == floor && text[..floor].chars().next_back().is_some_and(is_key_char);
        if word == 0 || cut || !capital(word_start) {
            break;
        }
        at = word_start;
    }
    (at < start).then_some(at)
}

/// What a pair sits inside on its line: an open `(` or `[`, and a
/// double-quoted string.
#[derive(Debug, Clone, Copy, Default)]
struct Enclosed {
    paren: bool,
    bracket: bool,
    quote: InQuote,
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
    /// Whether a `"` after `run` backslashes in this string decodes to a bare
    /// `"` of the text it holds: `\"` in a `"` string, and `\\\"`, decoded
    /// twice, in a `\"` one. Outside any string a bare `"` is read as is.
    const fn holds_quote(self, run: usize) -> bool {
        match self {
            Self::Outside => false,
            Self::Plain => closes_inner_string(run),
            Self::Escaped => run % 8 == 3,
        }
    }

    /// Whether a `"` after `run` backslashes closes this string or the one it
    /// sits in.
    const fn ends_enclosing(self, run: usize) -> bool {
        match self {
            Self::Outside => false,
            Self::Plain => run.is_multiple_of(2),
            Self::Escaped => run.is_multiple_of(2) || closes_inner_string(run),
        }
    }

    /// The backslash runs, multiples of this, that decode to no `\\` escaping
    /// the character after them in this string.
    const fn bare_run(self) -> usize {
        match self {
            Self::Outside => 2,
            Self::Plain => 4,
            Self::Escaped => 8,
        }
    }
}

impl Enclosed {
    /// Whether the pair sits in a double-quoted string.
    const fn quoted(self) -> bool {
        !matches!(self.quote, InQuote::Outside)
    }

    /// Whether `c` closes what the pair sits inside, ending its value.
    const fn closes(self, c: char) -> bool {
        (c == ')' && self.paren) || (c == ']' && self.bracket) || (c == '"' && self.quoted())
    }
}

/// The parentheses, brackets and double quotes open on a line, read once
/// from left to right. A `(` or `[` counts only where it was opened: inside
/// the double-quoted string open at a pair, or outside any string. A byte a
/// backslash escapes opens and closes nothing, except that a `\"` that
/// [`closes_inner_string`] takes for a delimiter opens and closes a string
/// inside a double-quoted one.
#[derive(Default)]
struct Enclosure {
    /// What is open as far as the text has been read.
    now: Reading,
    /// What was open at places already read, at least [`MARK_GAP`] bytes apart, so a place
    /// before [`Enclosure::now`] reads on from the nearest before it.
    marks: Vec<Reading>,
}

/// The fewest bytes between two of an [`Enclosure`]'s marks.
const MARK_GAP: usize = 64;

/// What is open at one place of a line.
#[derive(Default, Clone, Copy)]
struct Reading {
    /// The place.
    at: usize,
    /// Open `(` and `[` outside a double-quoted string.
    outside: [usize; 2],
    /// Open `(` and `[` inside the double-quoted string open now.
    inside: [usize; 2],
    quoted: bool,
    /// A `\"` string is open inside the double-quoted one.
    inner: bool,
    /// The backslashes just read.
    run: usize,
    /// Where the last `(` and `[` counted open sit.
    opened: [Option<usize>; 2],
}

/// Where one pass writes masks in its text: each escaped for the
/// double-quoted string, if any, that holds its place.
#[derive(Default)]
struct Writes {
    enclosure: Enclosure,
}

impl Writes {
    /// The string open at `at`, a place at or past the last one asked about.
    fn quote(&mut self, text: &str, at: usize) -> InQuote {
        self.enclosure.at(text, at).quote
    }

    /// The cover for a mask written at `at`, a place at or past the last one
    /// asked about. A mask JSON leaves as it is skips reading the text.
    fn cover(&mut self, mask: Mask<'_>, text: &str, at: usize) -> Cover {
        let plain = !mask
            .text
            .bytes()
            .any(|b| matches!(b, b'"' | b'\\') || b < b' ');
        if mask.keyed.is_some() || plain {
            return Cover::Mask;
        }
        Cover::Mask.inside(self.enclosure.at(text, at).quote)
    }
}

impl Reading {
    /// Reads on from here to `to`, a place no earlier.
    fn read(&mut self, bytes: &[u8], to: usize) {
        for (i, &b) in (self.at..).zip(&bytes[self.at..to]) {
            let run = std::mem::take(&mut self.run);
            let escaped = run % 2 == 1;
            match b {
                b'\n' => {
                    (self.outside, self.inside, self.quoted, self.inner) =
                        ([0; 2], [0; 2], false, false);
                }
                b'\\' => self.run = run + 1,
                b'"' if escaped => {
                    if closes_inner_string(run) {
                        self.inner = self.quoted && !self.inner;
                    }
                }
                _ if escaped => {}
                b'"' => (self.quoted, self.inside, self.inner) = (!self.quoted, [0; 2], false),
                // The `[` opening a terminal code opens no bracket.
                b'[' if [&b"\x1b"[..], b"u001b", b"u001B"]
                    .iter()
                    .any(|code| bytes[..i].ends_with(code)) => {}
                b'(' | b')' | b'[' | b']' => {
                    let open = if self.quoted {
                        &mut self.inside
                    } else {
                        &mut self.outside
                    };
                    let kind = usize::from(matches!(b, b'[' | b']'));
                    open[kind] = if matches!(b, b'(' | b'[') {
                        self.opened[kind] = Some(i);
                        open[kind] + 1
                    } else {
                        open[kind].saturating_sub(1)
                    };
                }
                _ => {}
            }
        }
        self.at = to;
    }

    /// The `(` and `[` open here.
    const fn open(&self) -> [usize; 2] {
        if self.quoted {
            self.inside
        } else {
            self.outside
        }
    }

    const fn enclosed(&self) -> Enclosed {
        let open = self.open();
        Enclosed {
            paren: open[0] > 0,
            bracket: open[1] > 0,
            quote: match (self.quoted, self.inner) {
                (false, _) => InQuote::Outside,
                (true, false) => InQuote::Plain,
                (true, true) => InQuote::Escaped,
            },
        }
    }
}

impl Enclosure {
    /// What is open at `to`.
    fn at(&mut self, text: &str, to: usize) -> Enclosed {
        self.reading(text, to).enclosed()
    }

    /// What is open at `to`, read on from the furthest place read, else from the nearest mark
    /// before `to`, so each byte is read about once however the places asked about go.
    fn reading(&mut self, text: &str, to: usize) -> Reading {
        let bytes = text.as_bytes();
        if to >= self.now.at {
            // The text's start needs no mark: a place before every mark reads from it.
            let last = self.marks.last().map_or(0, |mark| mark.at);
            if self.now.at >= last + MARK_GAP {
                self.marks.push(self.now);
            }
            self.now.read(bytes, to);
            return self.now;
        }
        let nearest = self.marks.partition_point(|mark| mark.at <= to);
        let mut past = nearest
            .checked_sub(1)
            .map_or_else(Reading::default, |i| self.marks[i]);
        past.read(bytes, to);
        past
    }

    /// What is open at `to` but the `wrapper`, a `(` or `[` just before `to`, so a key in
    /// brackets of its own reads what is open around them without reading back. An escaped
    /// wrapper, or one opening a terminal code, opened nothing to leave out.
    fn at_outside(&mut self, text: &str, to: usize, wrapper: u8) -> Enclosed {
        let reading = self.reading(text, to);
        let mut enclosed = reading.enclosed();
        let kind = usize::from(wrapper == b'[');
        let opened = usize::from(reading.opened[kind] == to.checked_sub(1));
        let others = reading.open()[kind].saturating_sub(opened);
        match wrapper {
            b'(' => enclosed.paren = others > 0,
            _ => enclosed.bracket = others > 0,
        }
        enclosed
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

/// A value as read, without the `\"` or the one pair of quotes around it,
/// its escapes decoded.
fn without_quotes(value: &str) -> Cow<'_, str> {
    let Some(inner) = value
        .strip_prefix("\\\"")
        .and_then(|inner| inner.strip_suffix("\\\""))
    else {
        return unquoted(value);
    };
    if !inner.contains('\\') {
        return Cow::Borrowed(inner);
    }
    // Inside a JSON string: decode that string's escapes, then the value's own.
    let mut decoded = Vec::with_capacity(inner.len() + 2);
    decoded.push(b'"');
    match crate::sub::scrub::path::unescape(inner.as_bytes(), |b| decoded.extend_from_slice(b)) {
        Ok(()) => {
            decoded.push(b'"');
            Cow::Owned(unquoted(&String::from_utf8_lossy(&decoded)).into_owned())
        }
        Err(_) => Cow::Borrowed(inner),
    }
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
        found = if key.contains(['%', '\\']) {
            decoded_name_match(matcher, key, "", spellings)
        } else {
            matcher.name_match(key, "", spellings)
        };
    }
    // A name `key_len` cut at an escape, as `%70assword` and `sec\\tret` are, reads decoded.
    if found == NameMatch::None {
        let quote = if head.escaped {
            InQuote::Escaped
        } else if text[head.key_end..].starts_with(is_closing_quote) {
            InQuote::Plain
        } else {
            InQuote::Outside
        };
        let start = escaped_key_start(text, copied, name_start, quote);
        if start < name_start {
            found = decoded_name_match(matcher, &text[start..name_end], "", spellings);
        }
    }
    found
}

/// Terms that are everyday English words, so a `term:` set in a sentence is
/// prose. `pin` and `otp` stay out: a short code after them has no other layer.
const PROSE_TERMS: [&str; 5] = ["pass", "auth", "token", "email", "phone"];

/// Whether `key` is one of [`PROSE_TERMS`], or its plural, in any case.
fn is_prose_term(key: &str) -> bool {
    let single = key.strip_suffix(['s', 'S']).unwrap_or(key);
    PROSE_TERMS
        .iter()
        .any(|term| key.eq_ignore_ascii_case(term) || single.eq_ignore_ascii_case(term))
}

/// How far back from a key [`in_prose`] reads for the word before it, in bytes.
const PROSE_LOOKBACK: usize = 128;

/// Whether the `key:` at `head` is one of [`PROSE_TERMS`] set in a sentence,
/// as in `Did not pass: quality`, so its value stays.
///
/// The key is the term alone, or with a plural `s`, after a word and spaces,
/// the marks [`marked_key_start`] reads after it aside, as in `Did you pass?:`.
/// It still reads as a key, and masks, where that word holds `=` or `:`,
/// follows a `key:`, names a credential, or spells a longer term with it, as
/// `API token:` does. After anything but a word, such as a line start, a
/// delimiter, a quote or a `- ` list item, it is a key.
fn in_prose(text: &str, head: &Head, matcher: &CredentialMatcher) -> bool {
    let key = text.as_bytes()[head.start..head.key_end].trim_ascii_end();
    let marks = key
        .iter()
        .rev()
        .take_while(|&&b| b.is_ascii_punctuation() && !matches!(b, b'_' | b'.' | b'-'))
        .count();
    let key = key[..key.len() - marks].trim_ascii_end();
    let Some(term) = PROSE_TERMS.iter().find(|term| {
        key.len() >= term.len()
            && key[..term.len()].eq_ignore_ascii_case(term.as_bytes())
            && matches!(&key[term.len()..], b"" | b"s" | b"S")
    }) else {
        return false;
    };
    if head.name != (head.start, head.key_end) {
        return false;
    }
    let from = text.floor_char_boundary(head.start.saturating_sub(PROSE_LOOKBACK));
    let before = text[from..head.start].trim_end_matches(' ');
    if before.len() == head.start - from || !before.ends_with(char::is_alphanumeric) {
        return false;
    }
    // A word running past the lookback is read as a key's, so its value masks.
    let Some(space) = before.rfind([' ', '\t', '\n', '\r']) else {
        return from == 0 && ordinary(before, term, matcher);
    };
    ordinary(&before[space + 1..], term, matcher)
        && !before[..space].trim_end_matches(' ').ends_with(':')
}

/// Whether `word`, before `term` in a sentence, leaves `term` an ordinary word:
/// it holds no `=` or `:`, names no credential, and spells no longer term with
/// `term`, as `API token` spells `api_token`.
fn ordinary(word: &str, term: &str, matcher: &CredentialMatcher) -> bool {
    if word.contains(['=', ':']) || matcher.matches(word, "") {
        return false;
    }
    let mut spelled = String::new();
    joined_words_into(&format!("{word} {term}"), &mut spelled);
    !matcher.ends_in_term_over(spelled.as_bytes(), term.len())
}

/// The value of the `name=` just before the `value=` at `head`, as
/// `name="AdminPassword"; value="x"` writes a credential's value.
fn paired<'t>(
    text: &'t str,
    head: &Head,
    before: Option<Head>,
    separator: Separator,
    values: &mut Values<'_>,
    enclosure: &mut Enclosure,
) -> Option<Cow<'t, str>> {
    let name = before.filter(|name| {
        separator == Separator::Equals
            && has_role(text, head, Role::Value)
            && has_role(text, name, Role::Name)
    })?;
    let enclosed = enclosure.at(text, key_open(text, &name));
    let end = values
        .equals(name.end, Header::Plain, enclosed)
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
    enclosure: &mut Enclosure,
) -> Option<(Span, Cow<'t, str>)> {
    let value = before.filter(|value| {
        separator == Separator::Equals
            && has_role(text, head, Role::Name)
            && has_role(text, value, Role::Value)
    })?;
    let enclosed = enclosure.at(text, key_open(text, &value));
    let read = values.equals(value.end, Header::Plain, enclosed);
    let end = read
        .end
        .filter(|&end| end <= head.start && pairs_across(&text[end..head.start]))?;
    let name_end = values.equals(head.end, Header::Plain, enclosed).end?;
    let span = Span {
        start: value.end,
        end,
        cover: read.cover.inside(enclosed.quote),
    };
    Some((span, without_quotes(&text[head.end..name_end])))
}

/// What `matcher` reads in a pair's `name`, as written, else with its escapes decoded.
fn quoted_name_match(
    matcher: &CredentialMatcher,
    name: &str,
    spellings: &mut Spellings,
) -> NameMatch {
    let found = matcher.name_match(name, "", spellings);
    // A single-quoted name keeps its escapes, as `name='sec\tret'` does.
    if found == NameMatch::None && name.contains(['%', '\\']) {
        return decoded_name_match(matcher, name, "", spellings);
    }
    found
}

/// What `matcher` reads in `name`, under `parent`, with its escapes decoded. A decoded name may
/// hold what plain text can't, a byte past ASCII, so it is never read as plain.
fn decoded_name_match(
    matcher: &CredentialMatcher,
    name: &str,
    parent: &str,
    spellings: &mut Spellings,
) -> NameMatch {
    let plain = spellings.plain();
    spellings.set_plain(false);
    let found = matcher.name_match(&decoded_key(name), parent, spellings);
    spellings.set_plain(plain);
    found
}

/// What a quote straight after a quoted key's separator says of its value.
enum KeyQuote {
    /// Nothing: the value reads as any does.
    Value,
    /// It closes the key's string, so the value is empty.
    Empty,
    /// A string after it stays open, so the value masks to here.
    Open(usize),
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
) -> (Vec<Span>, Vec<Span>) {
    let mut values = Values::new(text);
    let mut enclosure = Enclosure::default();
    let mut spans = Vec::new();
    let mut runs = Vec::new();
    let mut copied = 0;
    let mut from = 0;
    let mut previous: Option<Head> = None;
    // Whether the text may hold a quote [`whole_quoted_key`] reads, read at the first credential.
    let mut quoted_text = None;
    while let Some(mut head) = next_head(text, from, separator, &mut enclosure) {
        from = head.end;
        let before = previous.take();
        if head.start < copied {
            continue;
        }
        let mut found = key_names(text, &head, copied, separator, matcher, spellings);
        // A quoted key its own characters read only in part names what its whole string does.
        if found == NameMatch::None && copied <= head.quoted && head.quoted < head.start {
            found = quoted_name_match(matcher, &text[head.quoted..head.key_end], spellings);
            if found != NameMatch::None {
                head.start = head.quoted;
                head.name = (head.quoted, head.key_end);
            }
        }
        // In a JSON string a `\\u001b[` code is a code, so the key reads on back through it.
        if found == NameMatch::None
            && let Some(start) = key_through_doubled_codes(text, copied, head.start)
            && enclosure.at(text, start).quote != InQuote::Outside
        {
            found = quoted_name_match(matcher, &text[start..head.key_end], spellings);
            if found != NameMatch::None {
                head.start = start;
                head.name = (start, head.key_end);
            }
        }
        previous = Some(head);
        // A pair keeps its value from pairing with the `name=` after it. A credential's
        // `name=` still pairs with the `value=` after it, so a later value always masks.
        if found == NameMatch::None
            && let Some(name) = paired(text, &head, before, separator, &mut values, &mut enclosure)
        {
            previous = None;
            found = quoted_name_match(matcher, &name, spellings);
        }
        if found == NameMatch::None
            && let Some((span, name)) =
                paired_after(text, &head, before, separator, &mut values, &mut enclosure)
        {
            let value = &text[span.start..span.end];
            let named = quoted_name_match(matcher, &name, spellings);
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
        // A credential word before a separator inside a quoted key names the whole key,
        // unless the word is prose with a gap after its `:`, as in `"Did not pass: x"`.
        // The pair is then read by the separator after the whole key.
        let mut sep = separator;
        if found != NameMatch::None
            && *quoted_text.get_or_insert_with(|| may_quote(text.as_bytes()))
            && let Some((whole, after)) = whole_quoted_key(text, &head, separator, &mut enclosure)
            && !(separator == Separator::Colon
                && gap_before(text, head.end)
                && in_prose(text, &head, matcher))
        {
            // A pair with more words after it inside the key, as `password=x more`, masks its
            // value, as the JSON layer reads that name. A value running to the key's close is
            // part of the name.
            let inner = enclosure.at(text, key_open(text, &head));
            let read = match separator {
                Separator::Colon => values.colon(head.end, Header::Plain, inner),
                Separator::Equals => values.equals(head.end, Header::Plain, inner),
            };
            if let Some(end) = read
                .end
                .filter(|&end| end > head.end && end < whole.key_end)
                && text[end..whole.key_end].starts_with(|c: char| is_blank(c))
                && !text[end..whole.key_end].trim().is_empty()
                && head.end >= copied
                && !is_boolean(&text[head.end..end])
                && !(found == NameMatch::Plural && is_number(&text.as_bytes()[head.end..end]))
                && !masked_already(&text[head.end..end], mask)
            {
                spans.push(Span {
                    start: head.end,
                    end,
                    cover: Cover::Mask.inside(inner.quote),
                });
                copied = end;
            }
            head = whole;
            sep = after;
            from = head.end;
            let named = quoted_name_match(matcher, &text[head.start..head.key_end], spellings);
            if named != NameMatch::None {
                found = named;
            }
        }
        if found == NameMatch::None || (sep == Separator::Colon && in_prose(text, &head, matcher)) {
            continue;
        }
        let (name_start, name_end) = head.name;
        let open = key_open(text, &head);
        // A key in brackets of its own, as `(password):`, sits in what is open before them.
        let wrapper = (open == head.start && head.start > 0)
            .then(|| text.as_bytes()[head.start - 1])
            .filter(|&b| match b {
                b'(' => text[head.start..head.end].contains(')'),
                b'[' => text[head.start..head.end].contains(']'),
                _ => false,
            });
        let enclosed = match wrapper {
            Some(wrapper) => enclosure.at_outside(text, open, wrapper),
            None => enclosure.at(text, open),
        };
        // A value in `\\"` quotes reads from past them, as any other value does after its key.
        let doubled = doubled_quoted_value(text, head.end);
        if let Some(value) = &doubled {
            head.end = value.start;
        }
        if let Some(end) = bare_mask_end(text, head.end, mask, sep, enclosed) {
            from = end;
            continue;
        }
        // Inside a JSON string, a bare `"` after the key ends that string, so no value follows.
        // So does the close of a JSON member name the key sits in.
        if text.as_bytes().get(head.end) == Some(&b'"')
            && (head.escaped
                || (values.json
                    && text
                        .as_bytes()
                        .get(skip_space(text.as_bytes(), head.end + 1))
                        == Some(&b':')
                    && values.strings.close_after(head.start) == Some(head.end)))
        {
            continue;
        }
        let mut header = header_of(spellings.spelled());
        // `Proxy Authentication:`, matched on its last word, reads as all its words name.
        if header == Header::Plain
            && sep == Separator::Colon
            && name_start == head.start
            && let Some(spaced) = spaced_start(text, copied, head.start)
        {
            header = header_of(&joined_words(&text[spaced..name_end]));
        }
        let value_at = |values: &mut Values<'_>, at: usize| match sep {
            Separator::Colon => values.colon(at, header, enclosed),
            Separator::Equals => values.equals(at, header, enclosed),
        };
        // A list or object stops at its close where a value would, else the
        // value runs on from there, so `[MASK]x` reads as one value.
        let read = match doubled.as_ref().map(|value| value.end) {
            Some(end) => Read::whole(end, Cover::Mask),
            None => match values.closes_before_pair(head.start, head.end) {
                KeyQuote::Empty => continue,
                KeyQuote::Open(close) => Read::whole(close, Cover::Mask),
                KeyQuote::Value => match values.container(head.end, enclosed) {
                    Some(end) => {
                        let rest = &text[end..];
                        let stops = rest.chars().next().is_none_or(|c| {
                            enclosed.closes(c)
                                || match sep {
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
            },
        };
        // After a quoted key, a JSON null holds no secret and a JSON number
        // takes the mask in the key's quotes, so JSON stays JSON.
        let scalar = read
            .end
            .filter(|&end| {
                sep == Separator::Colon
                    && doubled.is_none()
                    && open < head.start
                    && read.cover == Cover::Mask
                    && read.reach <= end
            })
            .map(|end| &text[head.end..end]);
        if scalar == Some("null") {
            continue;
        }
        let read = Read {
            cover: if scalar.is_some_and(crate::sub::record::record::is_json_number) {
                key_cover(text, &head, open)
            } else {
                read.cover.inside(enclosed.quote)
            },
            ..read
        };
        // Terminal codes ending a value, and a `,` or `;` beside them, stay outside its mask.
        let read = match read.end {
            Some(end) => {
                let trimmed = codes_off_end(text, head.end, end);
                Read {
                    end: Some(trimmed),
                    reach: if read.reach == end {
                        trimmed
                    } else {
                        read.reach
                    },
                    ..read
                }
            }
            None => read,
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
            && masked_already(&text[head.end..end], mask)
        {
            from = end;
            continue;
        }
        if found == NameMatch::Plural
            && read
                .end
                .is_some_and(|end| is_number(&text.as_bytes()[head.end..end]))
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

/// `runs`, placed in the text `spans` were read from, as they sit once each span is replaced by its cover.
///
/// A run ending inside a span ends after that span's cover.
fn placed_after(runs: Vec<Span>, spans: &[Span], mask: Mask<'_>) -> Vec<Span> {
    let mut cover_ends = Vec::with_capacity(spans.len());
    let mut written = 0;
    let mut copied = 0;
    for span in spans {
        written += span.start - copied + span.cover.len(mask);
        cover_ends.push(written);
        copied = span.end;
    }
    let place = |at: usize| {
        let Some(index) = spans
            .partition_point(|span| span.start <= at)
            .checked_sub(1)
        else {
            return at;
        };
        let span = spans[index];
        if at >= span.end {
            cover_ends[index] + (at - span.end)
        } else if at > span.start {
            cover_ends[index]
        } else {
            cover_ends[index] - span.cover.len(mask)
        }
    };
    runs.into_iter()
        .map(|run| Span {
            start: place(run.start),
            end: place(run.end),
            cover: run.cover,
        })
        .collect()
}

/// `text` with each span replaced by its cover, still borrowed when there are none.
///
/// Spans that overlap or touch merge, and the first of them decides the cover,
/// so a value and the run past it come out as one mask.
fn apply<'a>(text: &'a str, mut spans: Vec<Span>, mask: Mask<'_>, n: &mut Written) -> Cow<'a, str> {
    if spans.is_empty() {
        return Cow::Borrowed(text);
    }
    spans.sort_by_key(|span| (span.start, span.cover == Cover::Cut));
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut spans = spans.into_iter().peekable();
    while let Some(first) = spans.next() {
        let mut end = first.end;
        while let Some(next) = spans.next_if(|next| next.start <= end) {
            end = end.max(next.end);
        }
        out.push_str(&text[copied..first.start]);
        let to = out.len();
        first
            .cover
            .write(&mut out, mask, &text[first.start..first.end]);
        if first.cover == Cover::Cut {
            n.cut(first.start..end, to);
        } else {
            n.wrote(first.start..end, to..out.len());
        }
        copied = end;
    }
    out.push_str(&text[copied..]);
    n.settle();
    Cow::Owned(out)
}

/// `text` with the value after every `key: value`, then every `key=value`, whose key `matcher` names a credential replaced by `mask`.
///
/// Each pass replaces a value only as far as its first reading goes, and the
/// equals pass reads the colon pass's output. The run past a value that never
/// closes, or past a `Name(...)` value that first reading does not take
/// whole, is masked after both passes, so a key inside a run is still read
/// and its value still masked.
fn mask_pairs<'a>(
    text: &'a str,
    matcher: &CredentialMatcher,
    mask: Mask<'_>,
    spellings: &mut Spellings,
    n: &mut Written,
) -> Cow<'a, str> {
    let bytes = text.as_bytes();
    let separated = memchr::memchr3(b':', b'=', b'%', bytes).is_some()
        || (!spellings.plain() && memchr::memchr(0xEF, bytes).is_some());
    if !separated || !matcher.may_name_in_text(text, spellings.plain()) {
        return Cow::Borrowed(text);
    }
    let (spans, runs) = pair_spans(text, Separator::Colon, matcher, mask, spellings);
    let runs = placed_after(runs, &spans, mask);
    let colon_masked = apply(text, spans, mask, n);
    let (mut spans, more) = pair_spans(&colon_masked, Separator::Equals, matcher, mask, spellings);
    spans.extend(more);
    spans.extend(runs);
    then(colon_masked, |t| apply(t, spans, mask, n))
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
    let mut n = Written::default();
    let text = mask_text_written(text, matcher, Mask::plain(mask), spellings, &mut n);
    (text, n.count)
}

/// As [`mask_text_with`], each credential replaced by the token `mask`
/// writes for it, and each token written counted and placed in `n`, whose
/// spans name the tokens already in `text` and, on return, those in the text
/// returned.
pub(super) fn mask_text_written<'a>(
    text: &'a str,
    matcher: &CredentialMatcher,
    mask: Mask<'_>,
    spellings: &mut Spellings,
    n: &mut Written,
) -> Cow<'a, str> {
    let text = url_masked(text, mask, true, n);
    let text = then(text, |t| mask_query_signatures(t, mask, n));
    let text = then(text, |t| mask_refused_headers(t, mask, n));
    let text = then(text, |t| mask_bearer(t, mask, n));
    let text = then(text, |t| mask_secure_strings(t, mask, n));
    let text = then(text, |t| mask_flags(t, matcher, mask, spellings, n));
    let text = then(text, |t| mask_pairs(t, matcher, mask, spellings, n));
    then(text, |t| mask_header_schemes(t, mask, n))
}

/// `false` only when [`mask_text`] leaves `text` as it is: every pass needs
/// one of these bytes, `:` or `=` before a value, or the `%` of an encoded one,
/// or the lead byte `0xEF` of a full-width one, `?` or `&` before a signed
/// parameter, the `b` of `bearer` and a token after it, the `v` of
/// [`REFUSED_HEADER`] and a quote after it, or of [`SECURE_STRING`], or the
/// `-` of a command-line flag.
pub(crate) fn may_mask(text: &[u8], plain: bool) -> bool {
    if text.len() < TINY {
        let held = TinyBytes::of(text);
        return ("bearer ".len() < text.len() && held.has(TinyBytes::B))
            || (REFUSED_HEADER.len() < text.len() && held.has(TinyBytes::V))
            || held.has(TinyBytes::PAIR)
            || (!plain && held.has(TinyBytes::FULL_WIDTH))
            || (held.has(TinyBytes::DASH) && next_flag(text, 0).is_some());
    }
    let bearer = "bearer ".len() < text.len() && memchr::memchr2(b'b', b'B', text).is_some();
    let refused = REFUSED_HEADER.len() < text.len() && memchr::memchr2(b'v', b'V', text).is_some();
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
    /// `v` or `V`.
    const V: u8 = 8;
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
                b'v' | b'V' => Self::V,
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
        return text.is_ascii() && memchr::memchr2(b'\\', 0x1b, text).is_none();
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
    if text.len() < SHORT {
        let plain = is_plain(text);
        let escape = if plain {
            None
        } else {
            memchr::memchr2(b'\\', 0x1b, text)
        };
        return (plain, escape);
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
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGH: u64 = 0x8080_8080_8080_8080;
    // The bytes of `word` set against a byte that is zero where they match it.
    const fn none_equal(word: u64, byte: u8) -> bool {
        let x = word ^ (ONES * byte as u64);
        x.wrapping_sub(ONES) & !x & HIGH == 0
    }
    word & HIGH == 0 && none_equal(word, b'\\') && none_equal(word, 0x1b)
}

/// `text` after `step`, still borrowed when neither changed it.
fn then(text: Cow<'_, str>, step: impl FnOnce(&str) -> Cow<'_, str>) -> Cow<'_, str> {
    let changed = match step(&text) {
        Cow::Borrowed(_) => None,
        Cow::Owned(masked) => Some(masked),
    };
    changed.map_or(text, Cow::Owned)
}

/// The text built in `out` with the rest of `text` from `copied`, or `text`
/// itself when nothing was built, with `n`'s spans moved to where they sit
/// in it.
fn finish<'a>(text: &'a str, out: Option<String>, copied: usize, n: &mut Written) -> Cow<'a, str> {
    n.settle();
    match out {
        None => Cow::Borrowed(text),
        Some(mut buf) => {
            buf.push_str(&text[copied..]);
            Cow::Owned(buf)
        }
    }
}

#[cfg(test)]
mod tests;
