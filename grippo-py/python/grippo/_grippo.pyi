#  Project:   grippo
#  File:      grippo-py/python/grippo/_grippo.pyi
#  Purpose:   Types for the compiled binding
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Types for the compiled binding."""

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from typing import Literal, Self, TypeAlias, final

from grippo._errors import Refusal
from grippo._paths import Found
from grippo._rows import Count, RuleId, Skipped, StandIn, Stats

__all__ = [
    "FIELD_NAMES",
    "FIELD_RULE",
    "HASH_ALGORITHM",
    "MASK_VALUE",
    "PII_REGIONS",
    "PII_RULES",
    "SENSITIVE_FIELDS",
    "Call",
    "Field",
    "LiteralSet",
    "Names",
    "Node",
    "Outcome",
    "PathSet",
    "Program",
    "ProgramSet",
    "Report",
    "ScrubRules",
    "Scrubber",
    "StrMatcher",
    "ValueProgram",
    "check",
    "is_credential_name",
    "known_rules",
    "mask_text",
    "mask_url_userinfo",
    "names",
    "normalised_number",
    "parse",
    "read_path",
    "rule_token",
    "url_passwords",
    "url_userinfos",
]

FIELD_NAMES: tuple[str, ...]
FIELD_RULE: str
HASH_ALGORITHM: str
MASK_VALUE: str
PII_REGIONS: tuple[str, ...]
PII_RULES: tuple[str, ...]
SENSITIVE_FIELDS: frozenset[str]

_Json: TypeAlias = dict[str, _Json] | list[_Json] | str | int | float | bool | None
_Record: TypeAlias = bytes | str | Mapping[str, object]
_Allowlist: TypeAlias = Mapping[str, str | Sequence[str]]
_Layer: TypeAlias = Literal["secret", "field", "text", "pii"]
_LogFpName: TypeAlias = Literal[
    "epoch",
    "epoch_ms",
    "epoch_us",
    "epoch_ns",
    "digest",
    "ssh_algo",
    "digit_columns",
    "uuid_tail",
    "int64",
    "win_sid",
    "date8",
]

@final
class Report:
    """What one scrub found, never a matched value."""

    @property
    def changed(self) -> bool:
        """Return True when the scrub rewrote anything."""

    def counts(self) -> list[Count]:
        """Return a `Count(rule, layer, kind, count)` for every rule that fired."""

    def stand_ins(self) -> list[StandIn]:
        """Return a `StandIn(kind, count)` for each placeholder `scrub_value` left.

        A placeholder a rule then masked, as under a credential key, isn't
        counted, so the counts match the output. A placeholder under a key the
        scrub renames isn't counted either. `kind` is `max_strings` or `max_nodes` for a container a budget elided,
        `max_depth`, `cycle`, `unprintable` or `duplicate_keys`. A kind it never
        wrote is left out, so a whole read returns an empty list.
        """

@final
class Scrubber:
    """A scrubber built once and shared across threads."""

    def __new__(
        cls,
        config: str | None = None,
        *,
        redaction: Literal["mask", "hash", "observe"] = "mask",
        hash_key: bytes | None = None,
        layers: Sequence[_Layer] | None = None,
        except_fields: Sequence[str] | None = None,
        only_fields: Sequence[str] | None = None,
        credential_terms: Sequence[str] | None = None,
        observe_rules: Sequence[str] | None = None,
        allow: Sequence[_Allowlist] | None = None,
        allow_rules: Sequence[tuple[Sequence[str], _Allowlist]] | None = None,
        allow_marker: Literal["ignore", "honour"] = "ignore",
        strict: bool = True,
        only_rules: Sequence[str] | None = None,
        without_rules: Sequence[str] | None = None,
        regions: Sequence[str] | None = None,
        short_hash_key: bool = False,
        log_fp: Sequence[_LogFpName] | Literal["all"] | None = None,
        skip_log_fp: Sequence[_LogFpName] | Literal["all"] | None = None,
    ) -> Self:
        """Build from a gitleaks TOML config, grippo's bundled rules by default.

        A rule or field path that can't run raises `ValueError`, and
        `strict=False` leaves it out and lists it in `skipped()` instead. A
        rule gated on a file path, which text never has, is listed either way.

        `hash_key` keys `redaction="hash"` and is at least 16 bytes.
        `short_hash_key=True` takes a shorter one, which can be found by
        trying keys against a token, and with it a hashed card number or short
        id recovered by trying every value. An empty key is refused either way.
        `only_rules` builds just those config rules. `without_rules` leaves
        rules out by id, a PII check or the credential-field rule included.
        `regions` adds a region's PII checks: `["au"]` adds `au-abn`,
        `au-acn`, `au-medicare` and `au-tfn`.

        `only_fields` scrubs only those field paths and below. `observe_rules`
        counts those rules' finds and leaves their bytes. `allow` adds an
        allowlist for every check and `allow_rules` one for the rule ids
        given, each a dict with gitleaks' keys: `regexes`, `stopwords`,
        `regexTarget`, `condition`. `allow_marker="honour"` lets
        `gitleaks:allow` on a line skip its secrets.

        `log_fp` checks LogFP members, log values a check would wrongly take
        for PII or a secret, as any other value: names such as `["epoch_ms"]`,
        or `"all"`. Every member but `digit_columns` is left alone by default
        and counted as `log_fp`. `skip_log_fp` leaves the members it names
        alone, after `log_fp`: `digit_columns` is checked by default, as a
        row's widths can't prove a card isn't one, and it names that one to
        leave a fan-speed row. A key or word that anchors a check beats every
        member, so `card=1748503543012` masks though it reads as an epoch
        timestamp. A number written with spaces, dashes or dots is checked
        either way. The names: `epoch`, `epoch_ms`, `epoch_us`, `epoch_ns`,
        `digest`, `ssh_algo`, `digit_columns`, `uuid_tail`, `int64`,
        `win_sid`, `date8`.

        Raises:
            ValueError: For a config that doesn't parse, a rule or field path
                that can't run unless `strict=False`, a setting grippo lacks,
                a `hash_key` without `redaction="hash"`, a `hash_key` under 16
                bytes without `short_hash_key`, an empty `hash_key`, an id in
                `only_rules` or `without_rules` that no rule has, a region
                no PII check names, a
                `credential_terms` entry with no letter or digit in it, or a
                `log_fp` or `skip_log_fp` name no member has.
        """

    def scrub_text(self, text: str) -> tuple[str, Report]:
        """Return `text` with every finding replaced, and what was found.

        A value runs on through a lone surrogate and is masked whole. A
        surrogate outside a masked value comes back as it went in.
        """

    def scrub_text_or_none(self, text: str) -> str | None:
        """Return `text` with every finding replaced, or None when nothing changes."""

    def scrub_value(
        self,
        value: object,
        *,
        default: Callable[[object], object] | None = None,
        max_depth: int = 32,
        max_strings: int | None = ...,
        max_nodes: int | None = ...,
    ) -> tuple[_Json, Report]:
        """Return a copy of `value` with every finding replaced, and what was found.

        It is read as a log record's fields are. A dict's own keys and string
        values are always read. Inside a container, `max_strings` (64 by default)
        caps the keys and strings read, and `max_nodes` (100,000 by default) the
        values, a list reached twice counted twice, so a value that shares its
        parts can't grow the work or the copy past it. A list or dict either cuts
        partway reads `["<elided: N more items>"]` or `{"<elided>": "N more entries"}`,
        N its length, and so does each holding it below the record, so a value
        never goes out without the keys beside it. A container `max_depth` containers deep reads
        `<depth limit>`, one inside itself `<cycle>`, and a dict with two
        keys that read alike, as `1` and `"1"` do, `<duplicate keys>`. NaN and the
        infinities read by name. Any other value goes through `default`, `str`
        when None, and one that raises an `Exception` reads
        `<unprintable TYPE>`. `Report.stand_ins()` counts each by kind. A `MemoryError`, or an error that is no
        `Exception` such as `KeyboardInterrupt`, ends the call and is raised. A tuple, or
        a two-item list inside a list, whose first item names a credential
        keeps the name and masks the value. An int past 64 bits reads as its
        decimal text, and None or an empty string under a credential name is
        kept. A lone surrogate in a string reads as U+FFFD and is returned so
        where nothing masks it, since the record is JSON and JSON holds none.
        `scrub_text` returns one as it went in.

        Raises:
            ValueError: For `max_depth` over 1000.
        """

    def skipped(self) -> list[Skipped]:
        """Return a `Skipped(name, kind, reason)` for each rule or field path left out.

        `kind` is `rule` or `field_path`.
        """

    def rules(self) -> list[RuleId]:
        """Return a `RuleId(rule, layer)` for each rule the scrubber runs.

        The credential-field rule is listed under both `field` and `text`.
        """

@final
class ScrubRules:
    """A compiled rule set that `Scrubber` policies share.

    Building one compiles every regex. `policy` then builds a `Scrubber` over it
    with no regex compile, and every policy shares the buffers of a call.
    """

    def __new__(
        cls,
        config: str | None = None,
        *,
        layers: Sequence[_Layer] | None = None,
        strict: bool = True,
        only_rules: Sequence[str] | None = None,
        without_rules: Sequence[str] | None = None,
        regions: Sequence[str] | None = None,
    ) -> Self:
        """Compile a gitleaks TOML config, grippo's bundled rules by default.

        `layers` are the layers to compile, all by default, and a policy runs
        these or fewer. `only_rules` compiles just those config rules.
        `without_rules` leaves rules out by id, a PII check or the
        credential-field rule included. `regions` adds a region's PII checks,
        as `Scrubber` takes it. `strict` is as `Scrubber` takes it.

        Raises:
            ValueError: For a config that doesn't parse, a rule that can't run
                unless `strict=False`, a layer grippo lacks, a region no PII
                check names, or an id in `only_rules` or `without_rules` that
                no rule has.
        """

    def policy(
        self,
        *,
        redaction: Literal["mask", "hash", "observe"] = "mask",
        hash_key: bytes | None = None,
        layers: Sequence[_Layer] | None = None,
        except_fields: Sequence[str] | None = None,
        only_fields: Sequence[str] | None = None,
        credential_terms: Sequence[str] | None = None,
        observe_rules: Sequence[str] | None = None,
        allow: Sequence[_Allowlist] | None = None,
        allow_rules: Sequence[tuple[Sequence[str], _Allowlist]] | None = None,
        allow_marker: Literal["ignore", "honour"] = "ignore",
        strict: bool | None = None,
        short_hash_key: bool = False,
        log_fp: Sequence[_LogFpName] | Literal["all"] | None = None,
        skip_log_fp: Sequence[_LogFpName] | Literal["all"] | None = None,
    ) -> Scrubber:
        """Return a `Scrubber` over these rules, compiling nothing.

        `layers` are a subset of those compiled, all of them by default.
        `strict` is the rules' own strictness when None. The rest are as
        `Scrubber` takes them.

        Raises:
            ValueError: For a setting grippo lacks, a `hash_key` without
                `redaction="hash"`, a `hash_key` under 16 bytes without
                `short_hash_key`, an empty `hash_key`, a layer the rules
                weren't compiled with, or a `credential_terms` entry with no
                letter or digit in it.
        """

    def skipped(self) -> list[Skipped]:
        """Return a `Skipped(name, kind, reason)` for each rule left out, `kind` being `rule`."""

    def rules(self) -> list[RuleId]:
        """Return a `RuleId(rule, layer)` for each rule compiled."""

    def __len__(self) -> int:
        """Return the number of checks compiled, a row each in `rules()`."""

def is_credential_name(
    name: str, parent: str | None = None, *, extra: Iterable[str] | None = None
) -> bool:
    """Return True when a field called `name`, under `parent`, holds a credential.

    `extra` adds terms to `SENSITIVE_FIELDS` for this call.

    Raises:
        ValueError: For an `extra` term with no letter or digit in it.
    """

def mask_text(text: str, mask: str = ..., *, extra: Iterable[str] | None = None) -> str:
    """Return `text` with every credential value masked as `mask` (`MASK_VALUE` by default).

    `extra` adds terms to `SENSITIVE_FIELDS` for this call.

    Raises:
        ValueError: For an `extra` term with no letter or digit in it.
    """

def mask_url_userinfo(text: str, mask: str = ..., *, keep_user: bool = True) -> str:
    """Return `text` with every URL password masked as `mask` (`MASK_VALUE` by default).

    The user is masked too unless `keep_user`.
    """

def url_passwords(text: str) -> list[str]:
    """Return every URL password in `text`, as written."""

def read_path(record: str | bytes, segments: Sequence[str]) -> Found:
    """Return what the JSON `record` holds at the path of keys `segments`.

    A step reads into objects only, never an array. The result is the field's
    text, or one of three markers: `MISSING` when a key is absent or a step
    reads into a value that isn't an object, `NULL` for JSON null, and
    `COMPOSITE` for an object or an array. A string is its decoded text, a
    bool `true` or `false`, and a number a `NumberText` as `normalised_number`
    prints it.

    Raises:
        TypeError: For a `record` that is neither `str` nor `bytes`, or
            `segments` that is one `str` or holds a non-`str`.
        ValueError: For no segments, a record nested past 64 levels, one that
            is malformed where the path was read, or a key on the path that its
            object holds more than once. `json.loads` keeps the last of those
            and grippo's lookups the first, so neither is read. The message
            names the key's dotted path and never a value.
    """

def normalised_number(text: str) -> str:
    """Return JSON number text as `serde_json` prints it.

    `1.50` reads `1.5`, `1e2` reads `100.0`, `-0` reads `-0.0`, and a whole
    number that fits 64 bits is as written. Text that is no JSON number, or
    reads past an `f64`, comes back unchanged.
    """

def url_userinfos(text: str) -> list[str]:
    """Return every URL userinfo in `text`, as written.

    Each is `user:password`, or `user` alone as in `scheme://user@host`. The
    userinfo is read from the URL's authority, the text after `://` up to the
    first `/`, `?` or `#`, to the last `@` in it. So `https://h/a@b` and
    `https://host:8443/@scope/pkg` have none. White space doesn't end an
    authority, so `https://user :password@host` lists `user :password`, and an
    empty userinfo is listed, so `https://@host` gives `""`. A guard on one
    value can refuse it when the list isn't empty. `url_passwords` reads
    further, past `/`, `?` and `#`, so that a password holding them is masked
    whole.
    """

_ERROR_NAMES: tuple[str, ...]
"""Every name `Outcome.error` gives, in order. Private: a test holds the list fixed."""

def _detached_calls() -> int:
    """Return how many calls have released the GIL since the module loaded.

    Private: the tests read it before and after a call.
    """

def rule_token(rule: str) -> str:
    """Return the stem of the token a rule writes: `[<stem>_REDACTED]`."""

def known_rules(config: str | None = None) -> list[RuleId]:
    """Return a `RuleId(rule, layer)` for every rule id a `Scrubber` from `config` accepts.

    The config is grippo's bundled rules by default. Nothing is built.

    Raises:
        ValueError: For a config that doesn't parse.
    """

@final
class Field:
    """One of grippo's field parsers, by the grok pattern it reads, in `FIELD_NAMES`.

    Each reads exactly as its regex, leftmost first. Indices are `str` indices,
    and a lone surrogate reads as U+FFFD.
    """

    def __new__(cls, name: str, *, validate: bool = False) -> Self:
        """Look up the field `name`, such as `IPV4`, `MAC`, `UUID` or `EMAILADDRESS`.

        `validate` reads the field as grok's `validate` option does: an
        `IPV6` address taken whole and standing alone, and a `PORT` that fits
        16 bits. Each `IPV4` octet is 255 or less either way.

        Raises:
            ValueError: For a name grippo has no field for.
        """

    @property
    def name(self) -> str:
        """Return the grok pattern name."""

    @property
    def regex(self) -> str:
        """Return the regex the field reads exactly as."""

    def fullmatch(self, text: str) -> bool:
        """Return True when the field, read from the start of `text`, takes all of it."""

    def scan(self, text: str, at: int = 0) -> int | None:
        """Return where the field read from `at` ends, or None where it doesn't match."""

    def find_all(self, text: str) -> list[tuple[int, int]]:
        """Return `(start, end)` of each match, leftmost first, none overlapping or empty.

        Turning the result into Python objects holds the GIL for time in
        proportion to the number of matches.
        """

@final
class LiteralSet:
    """Literal strings found in one pass over a text."""

    def __new__(
        cls,
        literals: Iterable[str],
        *,
        boundary: bool = False,
        ascii_case_insensitive: bool = False,
    ) -> Self:
        """Build the set. With `boundary`, a match has no ASCII letter or digit beside it.

        With `ascii_case_insensitive`, `A-Z` and `a-z` match each other and no
        other letter folds, as `re.IGNORECASE | re.ASCII` reads it.

        Raises:
            TypeError: For one `str` in place of an iterable, or a literal that
                isn't a `str`.
            ValueError: For an empty literal.
        """

    def __len__(self) -> int:
        """Return the number of literals."""

    def find_all(self, text: str) -> list[tuple[int, int, int]]:
        """Return `(start, end, index)` of each literal found, `index` its place in the set.

        Leftmost first, the longest at one start, none overlapping. A
        boundary is checked against the text around the match, so a literal
        that fails it gives way to a shorter one at the same start. Of two
        literals that match the same text, the first in the set is reported.
        Turning the result into Python objects holds the GIL for time in
        proportion to the number of matches.
        """

@final
class StrMatcher:
    """A regex read as Rust's regex reads it, run on the cheapest check that agrees.

    `$` matches only at the very end, never before a final newline, and
    lookaround and backreferences don't build. A lone surrogate reads as U+FFFD.
    """

    def __new__(cls, pattern: str) -> Self:
        """Build the matcher.

        Raises:
            ValueError: For an empty pattern, which would match everywhere, or
                one the regex parser rejects.
        """

    @property
    def pattern(self) -> str:
        """Return the pattern as given."""

    @property
    def tier(self) -> str:
        """Return the check a match runs: `Byte`, `Literal`, `LiteralSet` or `Regex`."""

    @property
    def hint(self) -> str:
        """Return what to change to reach a faster tier, empty when nothing would."""

    def is_match(self, text: str) -> bool:
        """Return True when the pattern matches anywhere in `text`."""

@final
class Outcome:
    """What a filter gives for one record: true, false, or the error cel would raise.

    Its truth is True for a match alone, so an error reads as no match in an
    `if`. Two outcomes are equal when both match, both don't, or both name
    one error.
    """

    @property
    def error(self) -> str | None:
        """Return the name of the error cel would raise, None for true or false.

        The names are `missing_root`, `missing_field`, `type_mismatch`,
        `malformed`, `overflow`, `conversion`, `out_of_range`, `duplicate_key`,
        `undeclared`, `function` and `other`.
        """

    def __bool__(self) -> bool:
        """Return True only when the filter holds."""

@final
class Program:
    """A CEL filter run as grippo's own checks over raw JSON, or on cel-rust with `fallback`."""

    @staticmethod
    def compile(
        text: str,
        *,
        allow_regex: bool = False,
        root_presence: bool = False,
        missing_parent_false: bool = False,
        dotted_root_keys: bool = False,
        fallback: bool = False,
    ) -> Program:
        """Return the lowered filter.

        `matches()` lowers only with `allow_regex`, and runs on `StrMatcher`.
        `root_presence` reads `has(name)` on a bare name as "the record has
        this root field", where cel refuses `has()` without a member.
        `missing_parent_false` reads `has(a.b)` as False when `a` is absent,
        where cel raises `missing_root`. `dotted_root_keys` reads `a.b` as
        the root key `a.b` when the record has one, as cel does. `fallback`
        runs text outside the lowered subset on cel-rust 0.16.1.

        Raises:
            Refusal: Naming the first form grippo doesn't lower. With
                `fallback`, cel can't compile the text either, or it calls
                `matches()` without `allow_regex`.
        """

    @property
    def engine(self) -> str:
        """Return `lowered` for grippo's own checks, `cel` for the fallback."""

    def reads(self) -> list[list[str]]:
        """Return each field path the expression reads, as its keys, once each.

        Paths come in the order the text first reads them. `has(a.b)` reads
        `["a", "b"]`. A computed index ends the path before it, so `a[x]`
        reads `["a"]` and `["x"]`. Keys stay apart because a key can hold a dot.
        """

    def eval(self, record: _Record) -> Outcome:
        """Return the filter's `Outcome` on the record.

        The record is JSON as `bytes` or `str`, or a parsed `Mapping`. A
        `Mapping` is written as JSON with each value read as
        `PathSet.read_mapping` reads it, nested no deeper than 64 levels: an
        `int` past 64 bits is the number `read_path` gives for its digits,
        and a value of a type that is no JSON is an object with no members. A
        `float` that isn't finite is the string `PathSet.read_mapping` gives
        for it (`"inf"`, `"-inf"`, `"nan"`), so a filter that compares that
        field errors or is false and every other field still reads. The whole
        `Mapping` is written first, so a key that isn't a `str` raises where no
        field reads it.

        Raises:
            TypeError: For a record that is none of those, or a `Mapping` with
                a key that isn't a `str`.
            ValueError: For a `Mapping` nested past 64 levels, or holding an
                `int` of more digits than Python converts.
        """

    def matches(self, record: _Record) -> bool:
        """Return True only when the filter holds on the record, as `eval` takes it."""

    def explain(self) -> str:
        """Return one line naming each check the filter runs."""

@final
class ValueProgram:
    """A CEL expression that gives a value, lowered or run on cel-rust with `fallback`."""

    @staticmethod
    def compile(
        text: str,
        *,
        allow_regex: bool = False,
        root_presence: bool = False,
        missing_parent_false: bool = False,
        dotted_root_keys: bool = False,
        fallback: bool = False,
    ) -> ValueProgram:
        """Return the compiled expression.

        Lowered, `text` is a ternary over a filter, `+` over fields and
        literals, a field or a literal. The keywords are `Program.compile`'s,
        and `fallback` runs any other text on cel-rust 0.16.1.

        Raises:
            Refusal: Naming the first form it can't run.
        """

    @property
    def engine(self) -> str:
        """Return `lowered` for grippo's own checks, `cel` for the fallback."""

    def reads(self) -> list[list[str]]:
        """Return each field path the expression reads, as its keys, once each.

        Paths come in the order the text first reads them. `has(a.b)` reads
        `["a", "b"]`. A computed index ends the path before it, so `a[x]`
        reads `["a"]` and `["x"]`. Keys stay apart because a key can hold a dot.
        """

    def eval(self, record: _Record) -> _Json:
        """Return the expression's value on the record, as `Program.eval` takes it.

        A string is a `str`, an int or uint an `int` (a uint past 2**63 too),
        a double a `float` (NaN and infinities included), a bool a `bool`,
        null `None`, and an array or object a `list` or `dict`, the first of
        two equal keys kept and a number past 64 bits a `float`, as grippo
        reads a record. On the cel fallback a NaN or an infinity in an array
        or object is the error `out_of_range`, bytes are `type_mismatch`, and
        a map whose keys spell one JSON key, such as `1` and `"1"`, is
        `duplicate_key`.

        Raises:
            ValueError: With the name of the error cel would raise, one of
                the names `Outcome.error` gives, or a message naming a value
                of a kind the binding can't convert.
            TypeError: For a record `Program.eval` doesn't take.
        """

@final
class ProgramSet:
    """Many CEL filters lowered together, each field they read found once a record.

    Every `field == "literal"` on one field is one hash lookup.
    """

    @staticmethod
    def compile(
        texts: Sequence[str],
        *,
        allow_regex: bool = False,
        root_presence: bool = False,
        missing_parent_false: bool = False,
        dotted_root_keys: bool = False,
        fallback: bool = False,
    ) -> ProgramSet:
        """Return `texts` lowered into one set, with the keywords `Program.compile` takes.

        A text that refuses is left out and listed by `refused()`. With
        `fallback`, cel runs it instead, and only a text cel can't compile is
        listed.

        Raises:
            Refusal: For the text that needs a field path past the 64 one
                set holds, prefixes included. Its `index` is that text's
                place, and its span is in that text. Any other refusal lists
                the text instead.
            TypeError: For one `str` in place of a sequence.
        """

    def refused(self) -> list[tuple[int, Refusal]]:
        """Return `(index, refusal)` for each text left out, by its place in the texts."""

    def matching(self, record: _Record) -> list[int]:
        """Return the place of every filter true on the record, in order.

        The record is as `Program.eval` takes it. A refused filter is never
        listed, and an error counts as false.

        Raises:
            TypeError: For a record `Program.eval` doesn't take.
            ValueError: For a `Mapping` `Program.eval` raises it for.
        """

@final
class Call:
    """A function or method call in a CEL text."""

    @property
    def name(self) -> str:
        """Return the name called as written, such as `size`, or `of` in `optional.of(1)`."""

    @property
    def function(self) -> str:
        """Return the function the call resolves to, such as `optional.of`."""

    @property
    def span(self) -> tuple[int, int]:
        """Return `(start, end)` of the name in the text, as `str` indices."""

    @property
    def method(self) -> bool:
        """Return True for `x.name(...)`, False for a function such as `name(...)`."""

@final
class Names:
    """What a CEL text reads and calls."""

    @property
    def fields(self) -> list[str]:
        """Return each field path read, once, in the order first read.

        A method's receiver counts, so `msg.contains("x")` reads `msg`.
        """

    @property
    def calls(self) -> list[Call]:
        """Return each call in text order, repeats included."""

def names(text: str) -> Names:
    """Return the field paths `text` reads and the calls it makes.

    Text cel parses is read from the tree the fallback runs, other text
    from its tokens, so a form `Program` refuses reads as well. A variable
    a comprehension binds, the `t` of `tags.exists(t, t == "x")`, is no
    field.

    Raises:
        Refusal: For text cel's lexer can't read, which neither engine
            compiles.
    """

@final
class Node:
    """One node of the syntax tree of a CEL text, frozen.

    The tree is cel's after its macros expand, so `!!a` reads as `a` and
    `xs.all(x, x > 0)` is one `comprehension`.
    """

    @property
    def kind(self) -> str:
        """Return the kind's name.

        One of `ident`, `select`, `index`, `call`, `literal`, `list`, `map`,
        `struct`, `unary`, `binary`, `ternary`, `comprehension` and `has`.
        `struct` is `Type{field: v}`, which CEL has no other kind for. Its
        children are each field's name as a `string` literal and then its
        value, as a `map`'s are.
        """

    @property
    def op(self) -> str | None:
        """Return the operator of a `unary`, `binary` or `ternary` node, as CEL writes it.

        One of `!`, `-`, `||`, `&&`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `+`,
        `*`, `/`, `%`, `in` and `?:`. None for any other kind.
        """

    @property
    def name(self) -> str | None:
        """Return the name a node holds, None for a kind with none.

        That is the ident, the selected field, the called function, the
        struct's type or the loop variable. A backtick-quoted name is its text
        without the backticks.
        """

    @property
    def method(self) -> bool:
        """Return True for a `call` written `target.fn(...)`."""

    @property
    def value(self) -> None | bool | int | float | str | bytes:
        """Return the value of a `literal`, None for any other kind and for `null`."""

    @property
    def literal_type(self) -> str | None:
        """Return `int`, `uint`, `double`, `string`, `bytes`, `bool` or `null` for a `literal`, else None."""

    @property
    def path_segments(self) -> tuple[str, ...] | None:
        """Return the keys of the name an `ident` or a chain of `select`s on one spells.

        ``a.`b.c` `` is `("a", "b.c")`. It is syntactic: a comprehension's
        variable or a namespace reads as a path too, and the caller decides
        what it binds. A leading dot is left out. None for any other node.
        """

    @property
    def path(self) -> str | None:
        """Return `path_segments` in grippo's path grammar, such as `a["b.c"]`, else None."""

    @property
    def children(self) -> tuple[Node, ...]:
        """Return the operands, the target first for a `select`, `index` and method `call`.

        A `map`'s entries are children in key, value order. A `comprehension`'s
        are its range, the accumulator's start, the loop condition, the step
        and the result, the last four being cel's own pieces of the loop. A
        `has` has the `select` of `a.b` as its one child.
        """

    @property
    def span(self) -> tuple[int, int]:
        """Return `(start, end)` of the node in the text, as `str` indices.

        A parenthesis that groups the node is outside the span. The nodes cel
        makes for a macro's expansion span the whole call.
        """

    def walk(self) -> Iterator[Node]:
        """Return this node and every node below it, each before its children."""

def parse(
    text: str,
    *,
    allow_regex: bool = False,
    dotted_root_keys: bool = False,
) -> Node:
    """Return the syntax tree of the CEL `text`, read as the fallback reads it.

    `allow_regex` and `dotted_root_keys` are as `Program.compile` takes them.
    A form outside what grippo lowers has a tree all the same. A backtick-quoted
    root that grippo rewrites to a temporary name for cel's parser is restored
    in `name`, `path_segments` and `path`.

    Raises:
        Refusal: For text `Program.compile` refuses with `fallback`: text cel
            doesn't parse, `matches()` without `allow_regex`, and text nested
            past a limit.
    """

def check(
    text: str,
    *,
    allow_regex: bool = False,
    root_presence: bool = False,
    missing_parent_false: bool = False,
    dotted_root_keys: bool = False,
    fallback: bool = False,
) -> Stats:
    """Return what cel's tree of `text` weighs when `Program.compile` takes it with the same keywords.

    Raises:
        Refusal: When it doesn't. `Refusal.diags` has a `Diag(span, line, col,
            msg)` for each error cel made of the text, or one for the form
            `Program.compile` refuses.
    """

@final
class PathSet:
    """Field paths parsed once, read from a record as `read_path` reads one.

    A path is grippo's grammar: `a.b` steps through two keys, `a["b.c"]` is
    one key holding a dot, and `a[0]` is the first element of the array at
    `a`. Every read returns what `read_path` returns for the path: the text,
    a `NumberText`, `NULL`, `COMPOSITE` or `MISSING`.
    """

    def __new__(cls, paths: Iterable[str], *, dots_only: bool = False) -> Self:
        """Parse `paths`, in the order given and with repeats kept.

        With `dots_only` a path is split at each `.` and an empty segment is
        refused, exactly as `parse_path` does, so `c[0]` is one key.

        Raises:
            ValueError: For a path that doesn't parse.
            TypeError: For one `str` in place of a sequence, or a path that
                isn't a `str`.
        """

    def __len__(self) -> int:
        """Return the number of paths."""

    def steps(self, i: int) -> tuple[str | int, ...]:
        """Return the steps of path `i`: a key as a `str`, a position in an array as an `int`.

        Raises:
            IndexError: For an `i` outside the paths.
        """

    def read(self, record: bytes | str) -> list[Found]:
        """Return what the JSON `record` holds at each path, from one parse of it.

        Raises:
            TypeError: For a record that is neither `bytes` nor `str`.
            ValueError: As `read_path` does: a record nested past 64 levels, one
                malformed where a path was read, or a key on a path that its
                object holds more than once.
        """

    def read_mapping(self, record: Mapping[str, object]) -> list[Found]:
        """Return what the parsed `record` holds at each path, with no `json.dumps`.

        Each level is looked up with the `get` of its `Mapping`, so a `dict`,
        `MappingProxyType` and `ChainMap` read alike, a `defaultdict` gains no
        key and no `__missing__` runs, and a `ChainMap` is read layer by layer.
        What another `Mapping`'s own `get` does for an absent key is its own. A
        key that is absent, a parent that isn't a `Mapping` or a list or tuple,
        and a position past the end read as `MISSING`. A `str` is its text and
        a `bool` `true` or `false`. An `int` or `float` is the `NumberText`
        that `read` gives for its JSON number: an `int` is its decimal digits
        to 64 bits and `normalised_number`'s text past that, so `2**70` is
        `1.1805916207174113e+21`. A `float` that isn't finite is `inf`, `-inf`
        or `nan`. `None` is `NULL`, and a list, tuple, `Mapping` or value of
        any other type is `COMPOSITE`.

        Reading a JSON text keeps what this loses or changes: `-0` and `1e400`
        decode to `0` and `inf` before grippo reads them.

        Raises:
            TypeError: For a record that isn't a `Mapping`.
            ValueError: For an `int` of more digits than Python converts.
        """
