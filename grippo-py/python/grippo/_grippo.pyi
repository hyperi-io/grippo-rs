#  Project:   grippo
#  File:      grippo-py/python/grippo/_grippo.pyi
#  Purpose:   Types for the compiled binding
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Types for the compiled binding."""

import datetime
import zoneinfo
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from ipaddress import IPv4Address, IPv6Address
from typing import (
    Any,
    ClassVar,
    Literal,
    Protocol,
    Self,
    TypeAlias,
    TypeVar,
    final,
    overload,
)

from grippo._errors import Refusal
from grippo._formats import ParseError, TraceStep
from grippo._grok import Expanded
from grippo._paths import Found
from grippo._regex import TierCounts
from grippo._rows import (
    Count,
    Finding,
    Member,
    PrometheusSample,
    RepeatedKey,
    RuleId,
    Skipped,
    StandIn,
    Stats,
    _FieldValue,
)
from grippo._text_types import (
    Arg,
    Client,
    Device,
    DomainSplit,
    IpText,
    JavaParts,
    Os,
    UriRef,
    UserAgent,
)

__all__ = [
    "BUNDLED_CONFIG",
    "DECODE_MAX_BYTES",
    "FIELDS",
    "FIELD_NAMES",
    "FIELD_RULE",
    "GITLEAKS_CONFIG",
    "GROK_MAX_CAPTURES",
    "HASH_ALGORITHM",
    "JSON_MAX_DEPTH",
    "MASK_VALUE",
    "MAX_FIELDS",
    "MAX_SET_FIELDS",
    "MIN_HASH_KEY",
    "NO_THRESHOLD",
    "PATH_MAX_DOTTED_PARTS",
    "PII_REGIONS",
    "PII_RULES",
    "RECORD_MAX_LAYERS",
    "REFERENCE_BYTES",
    "SCORE_FLOOR",
    "SCORE_PASS",
    "SENSITIVE_FIELDS",
    "SYSLOG_FACILITIES",
    "SYSLOG_MAX_PRI",
    "SYSLOG_SEVERITIES",
    "Call",
    "Chars",
    "Charset",
    "Cost",
    "CredentialMatcher",
    "CsvReader",
    "CutFrame",
    "Decoder",
    "Edit",
    "Field",
    "FormatParser",
    "Formats",
    "FpEstimate",
    "Frame",
    "FrameState",
    "Frames",
    "FramingPlan",
    "GlobMatcher",
    "Grok",
    "IpNetwork",
    "IpSet",
    "LayerPlan",
    "Library",
    "Line",
    "Linear",
    "LiteralRowSet",
    "LiteralSet",
    "MalformedFrame",
    "Match",
    "Names",
    "Node",
    "Outcome",
    "OversizeFrame",
    "ParsePlan",
    "ParseResult",
    "Part",
    "Path",
    "PathSet",
    "Program",
    "ProgramSet",
    "PrometheusReader",
    "RenderFormat",
    "Report",
    "Scanner",
    "Score",
    "ScrubRules",
    "Scrubber",
    "Signature",
    "SignatureSet",
    "Stamp",
    "StrMatcher",
    "StrMatcherSet",
    "TimeFormat",
    "TimeReader",
    "Transcoder",
    "UaParser",
    "ValueProgram",
    "W3cReader",
    "WhatwgUri",
    "Writer",
    "XmlConfig",
    "XmlPathSet",
    "XmlRecords",
    "Zone",
    "ZoneNames",
    "access_apache",
    "access_nginx",
    "check",
    "chrono_date_pattern",
    "compose_end",
    "compose_field",
    "compose_literal",
    "compose_one_of",
    "compose_run",
    "compose_start",
    "compose_until",
    "compose_until_next",
    "convert_java_format_double",
    "convert_java_trim",
    "convert_narrow",
    "convert_parse_bool",
    "convert_parse_bool_words",
    "convert_parse_float",
    "convert_parse_int",
    "convert_parse_ip",
    "convert_to_bool",
    "convert_to_float",
    "convert_to_int",
    "convert_to_ip",
    "convert_truncate",
    "cost_of",
    "cost_primitives",
    "date_pattern",
    "domain_split",
    "domain_split_with",
    "expand",
    "format_parser",
    "fp_all",
    "fp_definition_hash",
    "fp_of",
    "fp_of_in",
    "frames",
    "html_strip_html",
    "http_body_format",
    "is_credential_name",
    "is_xml_media_type",
    "json_depth_within",
    "json_edit_keys",
    "json_is_closed",
    "json_is_valid",
    "json_read_keys",
    "json_repeated_key",
    "json_unwrap_strings",
    "json_without_bom",
    "known_rules",
    "kv_pairs",
    "mask_text",
    "mask_url_userinfo",
    "missing_feature",
    "msgpack_looks_like",
    "names",
    "normalised_number",
    "number_from_hint",
    "number_read",
    "number_value",
    "parse",
    "path_after_key",
    "path_below",
    "path_canonical",
    "path_first_key",
    "path_key_part",
    "path_keys",
    "path_needs_quotes",
    "path_push_key",
    "read_path",
    "rule_token",
    "score_all",
    "score_of",
    "syslog_facility_code",
    "syslog_facility_name",
    "syslog_join_pri",
    "syslog_severity_code",
    "syslog_severity_name",
    "syslog_severity_word",
    "syslog_split_pri",
    "text_collapse_whitespace",
    "text_escape_line_breaks",
    "text_expand_vars",
    "text_name_words",
    "text_to_camel_case",
    "text_to_kebab_case",
    "text_to_pascal_case",
    "text_to_snake_case",
    "time_parse",
    "time_parse_any",
    "time_parse_value",
    "time_render",
    "time_render_parts",
    "uri_extension",
    "uri_java_parts",
    "uri_percent_decode",
    "uri_split",
    "uri_whatwg_parse",
    "url_passwords",
    "url_userinfos",
    "valid_parser_name",
    "windows_argv",
    "windows_normalized",
    "windows_powershell_args",
    "windows_powershell_normalized",
    "write_frames",
    "xml_to_json",
    "xml_to_records",
]

BUNDLED_CONFIG: str
"""grippo's bundled rules, the gitleaks TOML `Scrubber` reads when given no config."""
FIELDS: dict[str, Field]
"""Each field by its grok name, as `Field(name)` builds it."""
FIELD_NAMES: tuple[str, ...]
FIELD_RULE: str
GITLEAKS_CONFIG: str
"""The gitleaks rules the bundled config extends, as TOML."""
HASH_ALGORITHM: str
MASK_VALUE: str
MAX_FIELDS: int
"""The most field paths one `Program` reads."""
MAX_SET_FIELDS: int
"""The most field paths one `ProgramSet` reads, prefixes included."""
MIN_HASH_KEY: int
"""The shortest `hash_key` a `Scrubber` takes without `short_hash_key`."""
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
        `au-acn`, `au-medicare` and `au-tfn`. A `[[pii.add]]` table in
        `config` adds a check of your own.

        `only_fields` scrubs only those field paths and below. `observe_rules`
        counts those rules' finds and leaves their bytes. `allow` adds an
        allowlist for every check and `allow_rules` one for the rule ids
        given, each a dict with gitleaks' keys: `regexes`, `stopwords`,
        `regexTarget`, `condition`. `allow_marker="honour"` lets
        `gitleaks:allow` on a line skip its secrets.

        `log_fp` checks LogFP members, log values a check would wrongly take
        for PII or a secret, as any other value: names such as `["ssh_algo"]`,
        or `"all"`. Every member but `digit_columns` is left alone by default,
        and one a check had confirmed is counted as `log_fp`. `skip_log_fp`
        leaves the members it names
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

    @overload
    def scrub_text(self, text: str) -> tuple[str, Report]:
        """Return `text` with every finding replaced, and what was found.

        A `bytes` text is read as UTF-8 and answered as `bytes`. A value runs
        on through a lone surrogate and is masked whole. A surrogate outside a
        masked value comes back as it went in.

        Raises:
            TypeError: For text that is neither `str` nor `bytes`.
        """
    @overload
    def scrub_text(self, text: bytes) -> tuple[bytes, Report]: ...
    @overload
    def scrub_text_or_none(self, text: str) -> str | None:
        """Return `text` with every finding replaced, or None when nothing changes."""
    @overload
    def scrub_text_or_none(self, text: bytes) -> bytes | None: ...
    @overload
    def scrub_json(self, json: str) -> tuple[str, Report]:
        """Return a raw JSON record with every finding replaced, and what was found.

        Each replaced value is written as a JSON string at its place and every
        other byte stays as it was, so the record keeps its layout. The record
        itself comes back when nothing changed. A record that doesn't parse,
        has a key that holds a secret, or has two keys that would read the same
        once masked fails closed: every value and key becomes the mask, each
        key after the first numbered, or the whole record becomes one masked
        value of its kind, and each mask is counted as `malformed` on the
        credential-field rule. Under `observe` the count is made and the bytes
        are left alone.

        Raises:
            TypeError: For a record that is neither `str` nor `bytes`.
        """
    @overload
    def scrub_json(self, json: bytes) -> tuple[bytes, Report]: ...
    @overload
    def scrub_xml(self, xml: str) -> tuple[str, Report]:
        """Return a raw XML document with every finding replaced, and what was found.

        Each replaced value is written as escaped text at its place and every
        other byte stays as it was. A document that isn't UTF-8 well-formed XML,
        or has an element or attribute name that masks, becomes
        `<redacted>M</redacted>`, `M` the mask, counted once as `malformed`.

        Raises:
            TypeError: For a document that is neither `str` nor `bytes`.
        """
    @overload
    def scrub_xml(self, xml: bytes) -> tuple[bytes, Report]: ...
    @overload
    def scrub_layered(self, plan: LayerPlan, record: str) -> tuple[str, Report]:
        """Return a record read through the layers of `plan` with every finding replaced, and what was found.

        Each replaced value is written back into the layer that holds it,
        innermost first, and its path from the record's root names it to the
        field rules. A value a layer can't hold with a token's brackets, such as
        a syslog hostname, is written without them. A record that doesn't read
        fails closed as `scrub_json` does.

        Raises:
            TypeError: For a record that is neither `str` nor `bytes`.
        """
    @overload
    def scrub_layered(self, plan: LayerPlan, record: bytes) -> tuple[bytes, Report]: ...
    def scrub_fields(
        self, fields: Mapping[str, object] | Iterable[tuple[str, object]]
    ) -> tuple[dict[str, object] | list[tuple[str, object]], Report]:
        """Return the fields a parser chain wrote with every finding replaced, and what was found.

        `fields` is a `Mapping`, answered as a `dict`, or an iterable of
        `(name, value)` pairs such as `ParseResult.items()`, answered as a list
        of pairs, which a name written twice needs. A replaced value becomes a
        `str`. A list or dict under a credential name becomes one `str` under
        that name, and a value inside a dict or list is replaced in place. A
        name holding a secret, or fields that can't be written back, are masked
        as `scrub_json` masks a record that doesn't read. A `None` value stays.

        Raises:
            TypeError: For fields that are neither a `Mapping` nor an iterable of pairs.
        """
    @overload
    def scrub_field(self, path: Sequence[str], value: str) -> tuple[str, Report]:
        """Return one field's `value` scrubbed as the field `path` names, and what was found.

        `path` holds the keys from the record's root. A path outside
        `only_fields` is left alone and not counted. An excepted path is left
        alone with its findings counted as `excepted_field`. A credential name,
        the last key or any key above it, redacts the whole value as the
        credential-field rule. Anything else is scrubbed as text.

        Raises:
            TypeError: For a value that is neither `str` nor `bytes`.
        """
    @overload
    def scrub_field(
        self, path: Sequence[str], value: bytes
    ) -> tuple[bytes, Report]: ...
    @overload
    def scrub_argument(self, flag: str | None, value: str) -> tuple[str, Report]:
        """Return one command-line argument scrubbed as the value of `flag`, and what was found.

        `flag` is the argument before it, or None. `--key=value` and
        `-key:value` read as that pair, so a credential name masks the whole
        value. After `-u`, `--user`, `-U` or `--proxy-user`, as curl takes
        them, a `user:password` has its password masked alone. Anything else is
        scrubbed as text.

        Raises:
            TypeError: For a value that is neither `str` nor `bytes`.
        """
    @overload
    def scrub_argument(
        self, flag: str | None, value: bytes
    ) -> tuple[bytes, Report]: ...
    @overload
    def find(self, text: str) -> list[Finding]:
        """Return a `Finding(rule, matched, secret)` for every secret the rules find in `text`.

        Rule by rule, so one value can appear under two rules. Spans are `str`
        indices for a `str` and byte offsets for `bytes`. Nothing is counted and
        nothing changes.

        Raises:
            TypeError: For text that is neither `str` nor `bytes`.
        """
    @overload
    def find(self, text: bytes) -> list[Finding]: ...
    def layers(self) -> list[str]:
        """Return the layers the scrubber runs: `secret`, `field`, `pii` and `text`, in that order."""

    def __len__(self) -> int:
        """Return the number of checks the scrubber runs, a row each in `rules()`."""

    def memory_usage(self) -> int:
        """Return the heap bytes held by the compiled regexes and this policy's allowlists.

        The regexes are shared with every policy over the same rules.
        """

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

_RePattern: type[Any]
_ReMatch: type[Any]
_RegexPattern: type[Any]
_RegexMatch: type[Any]

def _brief_message(part: object) -> str:
    """Return `part` as an error shows it, a long name in it cut."""

def _re_compile(pattern: Any, flags: Any) -> Any:
    """Return `pattern` compiled, by grippo where `grippo.re` takes it and by `re` elsewhere."""

@final
class _PygrokMatcher:
    """A pattern of `grippo.pygrok` on grippo's grok."""

    def __new__(cls, text: str, names: Sequence[str]) -> Self:
        """Compile `text`, whose groups `g0000`, `g0001` and on stand for `names`.

        Raises:
            ValueError: For a pattern grippo doesn't take.
        """

    def groupdict(self, text: str) -> Any:
        """Return the first match's groups, `None` for no match, or `NotImplemented`."""

    def __reduce__(self) -> tuple[type[Self], tuple[str, list[str]]]:
        """Return what a pickle builds the matcher from."""

def _pygrok_patterns() -> list[tuple[str, str]]:
    """Return the grok crate's default patterns, by name."""

def _regex_compile(pattern: Any, flags: Any) -> Any:
    """Return `pattern` compiled by grippo, or `None` where `regex` compiles it."""

def _regex_own(ours: Any) -> Any:
    """Return `regex`'s own pattern or match for one of `grippo.regex`'s."""

def _detached_calls() -> int:
    """Return how many calls have released the GIL since the module loaded.

    Private: the tests read it before and after a call.
    """

def _counted_characters() -> int:
    """Return how many characters this thread has counted to find the byte of an index.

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

    @property
    def hint(self) -> str:
        """Return how a captured value reads: `text`, `int`, `float`, `bool`, `ip`, `timestamp` or `json`."""

    @property
    def edges(self) -> list[str]:
        """Return the lookarounds the regex writes beside a match, in the order they appear.

        Each is regex text such as `(?<![0-9])`. The field's scan checks them
        itself, so a linear engine can run the regex with them left out.
        """

    @property
    def score(self) -> Score | None:
        """Return the score of the job the field does, three marks out of 10."""

    def fp_estimate(self) -> FpEstimate | None:
        """Return how often the field is wrong when it takes a value, on grippo's corpus.

        None when the table has no figure for the field. A `validate` variant
        takes its default's figure, which overstates it.
        """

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

_Text: TypeAlias = str | bytes

@final
class Match:
    """One match of a pattern: where it and its groups sit, and the text they sit in.

    Offsets are `str` indices for a `str` text and byte offsets for `bytes`.
    """

    @property
    def string(self) -> _Text:
        """Return the text searched."""

    def group(self, *groups: int | str) -> Any:
        """Return the text of each group named, group 0 where none is.

        One group gives its text, several give a tuple, and a group that
        took no part gives None.

        Raises:
            IndexError: For a group the pattern lacks.
        """

    def __getitem__(self, key: int | str, /) -> Any:
        """Return the text of group `key`."""

    def groups(self, default: Any = None) -> tuple[Any, ...]:
        """Return the text of each group after group 0, `default` for one that took no part."""

    def groupdict(self, default: Any = None) -> dict[str, Any]:
        """Return each named group's text by its name."""

    def start(self, group: int | str | None = None) -> int:
        """Return where group `group` starts, -1 where it took no part."""

    def end(self, group: int | str | None = None) -> int:
        """Return where group `group` ends, -1 where it took no part."""

    def span(self, group: int | str | None = None) -> tuple[int, int]:
        """Return `(start, end)` of group `group`, `(-1, -1)` where it took no part."""

@final
class StrMatcher:
    """A regex read in a dialect, run on the cheapest check that agrees.

    Names follow `re`. The default dialect reads the pattern as Rust's regex
    does: `$` matches only at the very end, never before a final newline, and
    lookaround and backreferences build only with `backtracking`.
    `dialect="python"` reads it as CPython does. A lone surrogate reads as U+FFFD.
    """

    def __new__(
        cls,
        pattern: str,
        *,
        dialect: str = "rust",
        ignore_case: bool = False,
        ascii_classes: bool | None = None,
        java_line_end: bool | None = None,
        java_dot: bool | None = None,
        java_empty_matches: bool | None = None,
        crlf: bool = False,
        backtracking: bool = False,
        min_tier: str | None = None,
        on_below_min: str = "allow",
    ) -> Self:
        """Build the matcher.

        `dialect` is `rust`, `java`, `oniguruma`, `javascript`, `python` or
        `pcre`. `ignore_case` folds `A-Z` and `a-z` and nothing else.
        `min_tier` names a tier, and `on_below_min` (`allow`, `warn` or
        `reject`) says what a pattern below it does.

        Raises:
            ValueError: For an empty pattern, which would match everywhere, one
                the regex parser rejects, or an option that isn't one of its names.
        """

    @property
    def pattern(self) -> str:
        """Return the pattern as given."""

    @property
    def tier(self) -> str:
        """Return the check a match runs: `Byte`, `Literal`, `LiteralSet`, `Regex` or `Backtracking`."""

    @property
    def hint(self) -> str:
        """Return what to change to reach a faster tier, empty when nothing would."""

    @property
    def reason(self) -> str:
        """Return why the pattern landed on its tier."""

    @property
    def dialect(self) -> str:
        """Return the dialect the pattern was read in."""

    @property
    def groups(self) -> int:
        """Return the number of groups, not counting group 0."""

    @property
    def groupindex(self) -> dict[str, int]:
        """Return each named group's number."""

    @property
    def never_empty(self) -> bool:
        """Return True when every match is at least one byte long."""

    @property
    def match_overhead(self) -> int | None:
        """Return the most bytes past a match a literal search may read, None for a regex engine."""

    @property
    def cost(self) -> dict[str, tuple[float, float]] | None:
        """Return `{"hit": (fixed_ns, ns_per_byte), "miss": ...}`, or None where no row is measured."""

    def is_match(self, text: _Text) -> bool:
        """Return True when the pattern matches anywhere in `text`.

        Raises:
            BacktrackLimitError: Where a backtracking search didn't finish.
        """

    def search(
        self, text: _Text, pos: int = 0, endpos: int | None = None
    ) -> Match | None:
        """Return the first match in `text` from index `pos`, or None.

        As `re` reads them, `^` and `\\b` still see the text before `pos`, and
        `endpos` makes the text end there.

        Raises:
            BacktrackLimitError: Where a backtracking search passes its limit.
        """

    def match(self, text: _Text) -> Match | None:
        """Return the match that starts at the start of `text`, or None."""

    def fullmatch(self, text: _Text) -> Match | None:
        """Return the match that spans all of `text`, or None."""

    def finditer(
        self, text: _Text, pos: int = 0, endpos: int | None = None
    ) -> Iterator[Match]:
        """Return each match from `pos` to `endpos`, leftmost first, none overlapping."""

    def findall(self, text: _Text) -> list[Any]:
        """Return the text of each match, or of its group or groups where the pattern has any."""

    def sub(
        self,
        repl: _Text | Callable[[Match], _Text],
        text: _Text,
        count: int = 0,
        *,
        syntax: str = "python",
    ) -> _Text:
        """Return `text` with each match, or the first `count` where `count` isn't 0, replaced.

        A negative `count` replaces none, as in `re`.

        `repl` is a template read in `syntax` (`literal`, `rust`, `java`,
        `javascript`, `python` or `sed`), or a callable that takes a `Match`.

        Raises:
            ValueError: For a template the syntax rejects.
            TypeError: For a template whose type isn't the text's.
        """

    def subn(
        self,
        repl: _Text | Callable[[Match], _Text],
        text: _Text,
        count: int = 0,
        *,
        syntax: str = "python",
    ) -> tuple[_Text, int]:
        """Return `sub`'s text and how many matches it replaced."""

    def split(self, text: _Text, maxsplit: int = 0) -> list[Any]:
        """Return the pieces of `text` between matches, with each group's text after a match.

        A negative `maxsplit` splits nowhere, as in `re`.
        """

@final
class StrMatcherSet:
    """Patterns searched together, in one pass where they allow it."""

    def __new__(
        cls,
        patterns: Iterable[str],
        *,
        dialect: str = "rust",
        ignore_case: bool = False,
        ascii_classes: bool | None = None,
        java_line_end: bool | None = None,
        java_dot: bool | None = None,
        java_empty_matches: bool | None = None,
        crlf: bool = False,
        backtracking: bool = False,
        min_tier: str | None = None,
        on_below_min: str = "allow",
    ) -> Self:
        """Build each pattern as `StrMatcher` does.

        Raises:
            TypeError: For one `str` in place of an iterable.
            ValueError: For a pattern `StrMatcher` rejects.
        """

    def __len__(self) -> int:
        """Return the number of patterns."""

    def is_match(self, text: _Text) -> bool:
        """Return True when any pattern matches anywhere in `text`."""

    def find(self, text: _Text) -> tuple[int, int, int] | None:
        """Return `(start, end, index)` of the earliest match, `index` the pattern's place."""

    def findall(self, text: _Text) -> list[tuple[int, int, int]]:
        """Return `(start, end, index)` of each match, leftmost first.

        Those of one pattern never overlap, and those of two may.
        """

    def tier_counts(self) -> TierCounts:
        """Return how many patterns run on each tier, fastest first."""

@final
class GlobMatcher:
    """A glob that matches a whole text."""

    def __new__(
        cls,
        glob: str,
        *,
        literal_separator: bool = False,
        ignore_case: bool = False,
        literal_leading_dot: bool = False,
        backslash_literal: bool = False,
        either_separator: bool = False,
    ) -> Self:
        """Build the matcher.

        `literal_separator` stops `*` and `?` at `/`. `ignore_case` folds
        `A-Z` and `a-z`.

        Raises:
            ValueError: For a glob that doesn't parse.
        """

    @property
    def pattern(self) -> str:
        """Return the glob as given."""

    @property
    def tier(self) -> str:
        """Return the check a match runs."""

    @property
    def reason(self) -> str:
        """Return why the glob landed on its tier."""

    @property
    def hint(self) -> str:
        """Return what to change to reach a faster tier, empty when nothing would."""

    def is_match(self, text: _Text) -> bool:
        """Return True when the whole of `text` matches the glob."""

@final
class Signature:
    """The literals a text must meet, as one parser's test."""

    def __new__(
        cls,
        *,
        anchored: Iterable[_Text] | None = None,
        all_of: Iterable[_Text] | None = None,
        json_keys: Iterable[_Text] | None = None,
        any_of: Iterable[_Text] | None = None,
        within: int | None = None,
        ignore_case: bool = False,
        specificity: str = "specific",
        priority: int = 0,
    ) -> Self:
        """Build the signature.

        `anchored`: one of these starts the text. `all_of`: all appear.
        `json_keys`: each is an object key somewhere in it. `any_of`: one
        appears. `within` bounds where `all_of` and `any_of` look, in bytes.
        `specificity` (`specific` or `generic`) and `priority` pick the winner
        between signatures that fire.

        Raises:
            TypeError: For one `str` in place of an iterable.
            ValueError: For an empty literal, more than 64 `all_of` literals, or
                a specificity that isn't one of its two names.
        """

    @property
    def literal_free(self) -> bool:
        """Return True when the signature needs no literal and fires on any text."""

    @property
    def anchored(self) -> bool:
        """Return True when the signature has an anchored literal."""

    @property
    def priority(self) -> int:
        """Return the signature's priority."""

    def may_match(self, text: _Text) -> bool:
        """Return True when `text` meets the signature's literals."""

@final
class SignatureSet:
    """Many signatures, searched together in one pass."""

    def __new__(cls, signatures: Iterable[Signature]) -> Self:
        """Build the set, indexed in the order given.

        Raises:
            ValueError: Where the literals are over the automaton's size limit.
        """

    def __len__(self) -> int:
        """Return the number of signatures."""

    def could_fire(self, text: _Text) -> bool:
        """Return False only when no signature can fire on `text`."""

    def best(self, text: _Text) -> tuple[int, int] | None:
        """Return `(index, at)` of the winning signature, or None.

        `at` is where its triggering `any_of` literal starts, 0 with none.
        Specific beats generic, then the higher priority, then the earlier index.
        """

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
        whole_record: bool = False,
    ) -> Program:
        """Return the lowered filter.

        `matches()` lowers only with `allow_regex`, and runs on `StrMatcher`.
        `root_presence` reads `has(name)` on a bare name as "the record has
        this root field", where cel refuses `has()` without a member.
        `missing_parent_false` reads `has(a.b)` as False when `a` is absent,
        where cel raises `missing_root`. `dotted_root_keys` reads `a.b` as
        the root key `a.b` when the record has one, as cel does. `fallback`
        runs text outside the lowered subset on cel-rust 0.16.1.
        `whole_record` checks that a record is one whole JSON value
        before it is read, so a stray comma or any fault after the value is
        the error `malformed`. It costs 3 to 4 times a read of one key, so it
        is off by default and a record cut short that ends in an inner `}`
        reads as it is.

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

        The record is JSON as `bytes` or `str`, or a parsed `Mapping`. Of a
        `Mapping` only the fields the filter names are looked up, as
        `PathSet.read_mapping` looks them up, and each answers as its JSON
        does: an `int` past 64 bits is the number `read_path` gives for its
        digits, and a value of a type that is no JSON is an object with no
        members. A `float` that isn't finite is the string
        `PathSet.read_mapping` gives for it (`"inf"`, `"-inf"`, `"nan"`).

        A program `engine` calls `"cel"`, a set with one that cel runs and one
        compiled with `whole_record` read the whole `Mapping` as JSON.

        Raises:
            TypeError: For a record that is none of those, or a value read
                whole that holds a key that isn't a `str`.
            ValueError: For a value read whole that ends deeper than 64
                levels into the record, or an `int` read that has more digits
                than Python converts.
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
        whole_record: bool = False,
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
        whole_record: bool = False,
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

    def outcomes(self, record: _Record) -> list[Outcome | None]:
        """Return each filter's `Outcome` on the record, by place.

        The record is as `Program.eval` takes it. A filter the set runs gives
        what `Program.eval` gives for its text alone. A refused filter gives
        None, for the caller to run itself.

        Raises:
            TypeError: For a record `Program.eval` doesn't take.
            ValueError: For a `Mapping` `Program.eval` raises it for.
        """

    def first(self, record: _Record) -> int | None:
        """Return the place of the first filter true on the record, None when none is.

        It is what `matching` lists first, and stops once no later filter can
        come first. A refused filter is never first.

        Raises:
            TypeError: For a record `Program.eval` doesn't take.
            ValueError: For a `Mapping` `Program.eval` raises it for.
        """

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
    whole_record: bool = False,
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

    def __new__(cls, paths: Iterable[str | Path], *, dots_only: bool = False) -> Self:
        """Parse `paths`, in the order given and with repeats kept.

        A `grippo.path.Path` is taken as it is, when it has one list of steps.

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

    def read_some(
        self, record: bytes | str, wanted: Iterable[int]
    ) -> list[Found | None]:
        """Return what the JSON `record` holds at the paths `wanted` names, and `None` elsewhere.

        The read enters no key that leads to no wanted path, and a key a wanted
        path repeats in its object is looked for on those paths alone.

        Raises:
            IndexError: For a position outside the paths.
            TypeError: For one `str` in place of a sequence of positions.
            ValueError: As `read` does.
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

def convert_parse_int(
    text: str,
    *,
    syntax: Literal[
        "hex_or_decimal", "auto_radix", "decimal", "java", "java_decode"
    ] = "hex_or_decimal",
) -> int:
    """Return `text` as an `int`.

    `hex_or_decimal` reads `0x` hex or decimal after trimming white space.
    `auto_radix` reads the base from a `0b`, `0o` or `0x` prefix, or a leading
    `0` as octal. `decimal` reads an optional sign and decimal digits. `java`
    reads the `0x` and `-0x` forms of `Long.decode` and the rest as
    `Long.parseLong`. `java_decode` reads `Long.decode` whole: a sign before
    `0x`, `0X` or `#` for hex or a leading `0` for octal. Only
    `hex_or_decimal` trims.

    Raises:
        ConvertError: `out_of_range` for a number past 64 bits, `not_integer`
            for any other text.
        ValueError: For a `syntax` that isn't listed.
    """

def convert_parse_float(
    text: str, *, width: int = 64, syntax: Literal["rust", "java"] = "rust"
) -> float:
    """Return `text` as a `float` held at `width` bits, 32 or 64.

    The Rust reading trims white space and takes `1e3`, `.5`, `inf` and `NaN`.
    The Java reading takes `NaN` and `Infinity`, and an `f`, `F`, `d` or `D` suffix.

    Raises:
        ConvertError: `not_float` for text that isn't a number.
        ValueError: For a `width` other than 32 or 64, or an unlisted `syntax`.
    """

def convert_parse_bool(text: str, *, syntax: Literal["rust", "java"] = "rust") -> bool:
    """Return `text` as a `bool`: `true` or `false` in any ASCII case.

    The Rust reading trims white space and the Java reading doesn't.

    Raises:
        ConvertError: `not_boolean` for any other text.
    """

def convert_parse_bool_words(text: str) -> bool:
    """Return `text` as a `bool`, by the words `configparser` reads.

    `true`, `yes`, `on` and `1` are True, and `false`, `no`, `off` and `0` are
    False, in any ASCII case. White space around the word is trimmed.

    Raises:
        ConvertError: `not_boolean` for any other text.
    """

def convert_parse_ip(text: str, *, syntax: Literal["rust", "java"] = "rust") -> IpText:
    """Return `text` as an IP address, with the text it was read from.

    The Rust reading trims white space. The Java reading keeps a zone after
    an IPv6 address's `%` in `text` and leaves it out of `addr`.

    Raises:
        ConvertError: `not_ip` for text that isn't an address.
    """

def convert_to_int(value: object) -> int:
    """Return `value` as an `int`: an `int`, or a `str` read as `parse_int` reads it.

    A `float` is never whole here, so use `truncate`.

    Raises:
        ConvertError: `not_integer` for a `float`, `bool`, `None`, list, tuple,
            dict or `str` that isn't an integer, and `out_of_range` for an
            `int` past 64 bits.
        TypeError: For a value of any other type.
    """

def convert_to_float(value: object, *, width: int = 64) -> float:
    """Return `value` as a `float` held at `width` bits: a number, or a `str` read as `parse_float` reads it.

    Raises:
        ConvertError: `not_float` for a `bool`, `None`, list, tuple, dict or
            `str` that isn't a number, and `out_of_range` for an `int` too large
            for a `float`.
        TypeError: For a value of any other type.
    """

def convert_to_bool(value: object) -> bool:
    """Return `value` as a `bool`: a `bool`, or a `str` read as `parse_bool` reads it.

    Raises:
        ConvertError: `not_boolean` for anything else, a number included.
        TypeError: For a value of any other type.
    """

def convert_to_ip(value: object) -> IpText:
    """Return `value`, a `str`, as an IP address.

    Raises:
        ConvertError: `not_ip` for anything else.
        TypeError: For a value of a type that isn't `None`, `bool`, `int`,
            `float`, `str`, list, tuple or dict.
    """

def convert_truncate(value: float) -> int:
    """Return `value` cut toward zero to an `int`.

    Raises:
        ConvertError: `out_of_range` outside 64 bits, an infinity included,
            and `not_integer` for `nan`.
    """

def convert_java_format_double(value: float) -> str:
    """Return `value` as Java's `Double.toString` writes it.

    The shortest decimal that reads back as `value`, plain from `0.001` up to
    `10000000.0` and as `1.0E7` or `1.234E-5` outside it. `nan` is `NaN` and
    the infinities are `Infinity` and `-Infinity`.
    """

def convert_java_trim(text: str) -> str:
    """Return `text` without the characters up to U+0020 at both ends, as Java's `String.trim` does.

    A no-break space stays, where `str.strip` drops it.
    """

def convert_narrow(value: float, *, width: int = 64) -> float:
    """Return `value` held at `width` bits.

    At 32, the `float` nearest the shortest decimal of the nearest single, so
    `0.1` stays `0.1`.
    """

def domain_split(
    name: str, *, case: Literal["fold", "as_given"] = "fold"
) -> DomainSplit | None:
    """Return `name` split at its public suffix, or None.

    `fold` folds ASCII letters for the lookup, so the spans keep the case written.
    `as_given` looks the bytes up as written, so `UK` reads as an unlisted suffix.
    None for an empty name, one past 253 bytes or one that starts with a dot.
    One trailing dot is dropped and left out of every part.
    """

def domain_split_with(
    name: str,
    *,
    name_is_suffix: Literal["suffix_only", "whole", "error"] = "suffix_only",
    trailing_dot: Literal["strip", "keep", "error"] = "strip",
) -> DomainSplit | None:
    """Return `name` split under rules, ASCII letters folded for the lookup, or None.

    `name_is_suffix` is what a name that is itself a suffix gives: the suffix
    alone, the whole name as both parts, or None. `trailing_dot` is what one
    trailing dot does: dropped, kept on the suffix and registrable domain, or
    None.
    """

def html_strip_html(text: str) -> str:
    """Return `text` with its markup removed and its character references decoded.

    Read as a search index's HTML character filter reads it: a newline for each
    block element tag, nothing for an inline one, and `script` and `style`
    dropped. Text with no `<` or no `>` keeps its markup.
    """

def uri_split(uri: str) -> UriRef:
    """Return `uri` split into its parts per RFC 3986's generic syntax.

    Any text splits, and nothing is checked or normalised.
    """

def uri_extension(path: str) -> str | None:
    """Return the text after the last `.` that follows `path`'s last `/`, or None.

    A path with no `/` has none, and nor does a segment that ends in a `.`.
    """

def uri_percent_decode(
    text: str,
    mode: Literal["form", "uri", "lenient"] = "lenient",
    *,
    plus: Literal["space", "literal"] | None = None,
    bad_escape: Literal["error", "keep"] | None = None,
    utf8: Literal["error", "replace"] | None = None,
) -> str:
    """Return `text` with its `%XX` escapes decoded.

    `form` reads `+` as a space and raises on a bad escape. `uri` leaves `+`
    and raises. `lenient` leaves `+`, keeps a bad escape and never raises.
    Bad UTF-8 becomes U+FFFD. `plus`, `bad_escape` and `utf8` each override one
    part of the mode.

    Raises:
        PercentError: For a `%` without two hex digits after it under
            `bad_escape="error"`, and for decoded bytes that aren't UTF-8 under
            `utf8="error"`.
    """

def uri_java_parts(text: str) -> JavaParts | None:
    """Return `text`'s parts as `java.net.URI` reads them, or `java.net.URL` where `URI` throws.

    None where both throw or the text is empty.
    """

@final
class WhatwgUri:
    """An absolute URL parsed and normalised per the WHATWG URL Standard."""

    @property
    def href(self) -> str:
        """Return the normalised URL."""

    @property
    def scheme(self) -> str:
        """Return the scheme, lower-cased, without its `:`."""

    @property
    def username(self) -> str:
        """Return the username, still percent-encoded, empty where there's none."""

    @property
    def password(self) -> str:
        """Return the password, still percent-encoded, empty where there's none."""

    @property
    def host(self) -> str | None:
        """Return the host as serialised: ASCII, dotted decimal or bracketed IPv6."""

    @property
    def port(self) -> int | None:
        """Return the written port, None where omitted or the scheme's default."""

    @property
    def port_or_known(self) -> int | None:
        """Return the written port, else the default of a scheme the standard knows one for."""

    @property
    def path(self) -> str:
        """Return the path, still percent-encoded."""

    @property
    def query(self) -> str | None:
        """Return the text after the `?`, still percent-encoded."""

    @property
    def fragment(self) -> str | None:
        """Return the text after the `#`, still percent-encoded."""

    def query_pairs(self) -> list[tuple[str, str]]:
        """Return the query as decoded `application/x-www-form-urlencoded` pairs.

        In written order, with repeated names kept.
        """

def uri_whatwg_parse(text: str) -> WhatwgUri | None:
    """Return `text` parsed as an absolute URL, or None where the standard fails it.

    A relative reference fails.
    """

def windows_argv(
    line: str, *, rule: Literal["crt", "pair_closes"] = "crt"
) -> list[tuple[int, int]]:
    """Return the `(start, end)` span of each argument of `line`, the program name first.

    Read as the Microsoft C runtime reads them, spans in `str` indices. `rule`
    is what `""` inside a quoted run reads as: `crt` is one literal quote with
    the run staying open, `pair_closes` is one literal quote and the run closing.
    """

def windows_normalized(
    line: str, *, rule: Literal["crt", "pair_closes"] = "crt"
) -> list[Arg]:
    """Return an `Arg(span, value)` for each argument of `line`, read by `rule`.

    The value is the text the program receives. Case isn't folded.
    """

def windows_powershell_args(text: str) -> list[tuple[int, int]]:
    """Return the `(start, end)` span of each word of the PowerShell command `text`."""

def windows_powershell_normalized(text: str) -> list[Arg]:
    """Return an `Arg(span, value)` for each word of `text`, with PowerShell's reading.

    A Unicode dash starts a parameter as `-` does, smart quotes quote, and a
    backtick escapes.
    """

@final
class UaParser:
    """A user agent rule table built once, safe to share between threads."""

    def __new__(cls, rules: Mapping[str, object] | str | bytes) -> Self:
        """Build every rule of `rules`.

        `rules` is a `dict` laid out as uap-core's `regexes.yaml`
        (`user_agent_parsers`, `os_parsers` and `device_parsers` lists), or its
        JSON text.

        Raises:
            UaError: For a rule whose regex doesn't build.
            ValueError: For `rules` that isn't a rule table.
        """

    def parse(self, ua: str) -> Client:
        """Return the browser, operating system and device `ua` names, each None where no rule matched."""

    def user_agent(self, ua: str) -> UserAgent | None:
        """Return the browser `ua` names, or None."""

    def os(self, ua: str) -> Os | None:
        """Return the operating system `ua` names, or None."""

    def device(self, ua: str) -> Device | None:
        """Return the device `ua` names, or None."""

    def tier_counts(self, domain: Literal["user_agent", "os", "device"]) -> TierCounts:
        """Return how many of a rule list's rules run on each tier, as `{tier: count}`."""

@final
class IpNetwork:
    """An IPv4 or IPv6 network: an address and a prefix length.

    The address keeps its host bits as written, so `192.168.0.1/24` and
    `192.168.0.0/24` are two values that hold the same addresses. `masked`
    clears them.
    """

    def __new__(cls, addr: str | IPv4Address | IPv6Address, prefix_len: int) -> Self:
        """Build the network of `addr` and its first `prefix_len` bits.

        Raises:
            IpNetworkError: For a prefix past the family's width.
            ValueError: For text that isn't an address, or a prefix outside 0 to 255.
        """

    @staticmethod
    def parse(text: str | bytes) -> IpNetwork:
        """Return the network `text` writes: an address, a `/` and a length.

        Raises:
            IpNetworkError: For text that isn't a network in CIDR notation.
        """

    @property
    def addr(self) -> str:
        """Return the address as written, host bits and all."""

    @property
    def prefix_len(self) -> int:
        """Return the prefix length."""

    def masked(self) -> IpNetwork:
        """Return the network with its host bits cleared."""

    def contains(self, ip: str | IPv4Address | IPv6Address) -> bool:
        """Return True when `ip` is in the network.

        An address of the other family never is, an IPv4-mapped IPv6 address
        against an IPv4 network included.

        Raises:
            ValueError: For text that isn't an address.
        """

    def contains_network(self, other: IpNetwork) -> bool:
        """Return True when every address of `other` is in this network."""

    def __contains__(self, ip: str | IPv4Address | IPv6Address, /) -> bool: ...
    def __hash__(self) -> int: ...

@final
class IpSet:
    """The addresses a list of networks, addresses and range names holds.

    Compiled once, so `contains` is one binary search. The range names are
    `loopback`, `unspecified`, `multicast`, `link_local_unicast`,
    `link_local_multicast`, `interface_local_multicast`, `private`, `unicast`,
    `global_unicast` and `public`.
    """

    def __new__(
        cls, entries: Iterable[str], *, families: Literal["mapped", "apart"] = "mapped"
    ) -> Self:
        """Build the set `entries` hold.

        With `mapped`, an IPv4 address and its IPv4-mapped IPv6 form are one
        address, as Elasticsearch reads them. With `apart`, they are two
        address spaces.

        Raises:
            IpSetError: For the first entry that is none of a range name, an
                address or a network, and for a prefix length on an IPv4-mapped
                address under `mapped`.
            TypeError: For one `str` in place of an iterable.
        """

    def contains(self, ip: str | IPv4Address | IPv6Address) -> bool:
        """Return True when any entry holds `ip`.

        Raises:
            ValueError: For text that isn't an address.
        """

    def __contains__(self, ip: str | IPv4Address | IPv6Address, /) -> bool: ...

REFERENCE_BYTES: int
NO_THRESHOLD: int

_IsoProfileName: TypeAlias = Literal["grok", "java_strict", "strict"]
_EpochUnitName: TypeAlias = Literal[
    "seconds",
    "millis",
    "micros",
    "nanos",
    "auto",
    "filetime",
    "dotnet_ticks",
    "webkit",
    "cocoa",
    "hfs_plus",
    "excel1904",
    "julian_day",
    "modified_julian_day",
    "ole_date",
]
_DialectName: TypeAlias = Literal[
    "jiff", "percent_l", "ctime", "percent_n", "java", "java_strict", "chrono"
]
_ZoneLike: TypeAlias = str | bytes | Zone | zoneinfo.ZoneInfo | datetime.timezone
_InstantLike: TypeAlias = Stamp | datetime.datetime | int
_TimeValue: TypeAlias = str | bytes | int | float
_YearRuleName: TypeAlias = Literal["nearest", "this_year"]

@final
class Zone:
    """A time zone: a database zone, a fixed offset or a POSIX rule."""

    def __new__(cls, text: _ZoneLike, *, names: ZoneNames | None = None) -> Self:
        """Read `text` as `names` reads a zone setting.

        An alias comes first, then `UTC` or an offset such as `+10:00`, a
        database id such as `Australia/Sydney`, and a POSIX TZ string. The
        database is the one bundled with grippo, so every host reads the same.

        Raises:
            ZoneError: For text that names no zone.
            TypeError: For an object that isn't a zone.
        """

    @property
    def name(self) -> str | None:
        """Return the database id, or None for a fixed offset or a POSIX rule."""

    def offset_at(self, at: _InstantLike) -> datetime.timedelta:
        """Return the offset in force at `at`.

        Raises:
            ValueError: For a naive `datetime`.
        """

@final
class ZoneNames:
    """How zone text reads: aliases ahead of the built-in names, and Windows zone names."""

    def __new__(
        cls, *, aliases: Mapping[str, _ZoneLike] | None = None, windows: bool = False
    ) -> Self:
        """Build the names, `aliases` read in any ASCII case.

        With `windows`, a Windows zone name such as `AUS Eastern Standard Time`
        reads as the zone CLDR gives it.
        """

    def zone(self, text: _ZoneLike) -> Zone:
        """Return the zone a setting or a record field names.

        `EDT` and `PST` fail unless an alias names them.

        Raises:
            ZoneError: For text that names no zone.
        """

    def abbreviation(self, text: _ZoneLike) -> Zone:
        """Return the zone text inside a stamp names.

        `CET` is the fixed +01:00 that was in force when the stamp was written.

        Raises:
            ZoneError: For an unknown name, or an ambiguous one such as `IST`.
        """

@final
class TimeFormat:
    """How a timestamp is written."""

    __hash__: ClassVar[None]  # type: ignore[assignment]

    @staticmethod
    def iso(
        profile: _IsoProfileName = "grok",
        *,
        loose_separator: bool | None = None,
        seconds_optional: bool | None = None,
        leap_second: bool | None = None,
        any_fraction_mark: bool | None = None,
        lower_z: bool | None = None,
        spaced_offset: bool | None = None,
        one_digit_second: bool | None = None,
        time_optional: bool | None = None,
    ) -> TimeFormat:
        """Return an ISO 8601 date and time, read as `profile` says.

        `grok` reads what grok's `TIMESTAMP_ISO8601` matches, `java_strict`
        what the Java reference's `ISO8601` reads, and `strict` seconds and a
        `.` fraction only. A keyword turns one rule of the profile on or off.
        """

    @staticmethod
    def http_date() -> TimeFormat:
        """Return what grok's `HTTPDATE` matches: `26/Nov/2026:11:22:33 +1100`."""

    @staticmethod
    def syslog() -> TimeFormat:
        """Return what grok's `SYSLOGTIMESTAMP` matches, the year from `year` or `now`."""

    @staticmethod
    def epoch(unit: _EpochUnitName = "auto") -> TimeFormat:
        """Return a number since 1970-01-01 UTC, or a Windows tick count, in `unit`.

        Raises:
            ValueError: For a unit that isn't one of the names.
        """

    @staticmethod
    def ms_json_date() -> TimeFormat:
        """Return the JSON date of .NET's `JavaScriptSerializer`: `/Date(ms)/`."""

    @staticmethod
    def rfc2822() -> TimeFormat:
        """Return RFC 2822, as mail and HTTP headers write it."""

    @staticmethod
    def tai64n() -> TimeFormat:
        """Return a TAI64N label, `@` and 24 hex digits."""

    @staticmethod
    def strptime(format: str, dialect: _DialectName = "jiff") -> TimeFormat:
        """Return a strptime-style `format` written in `dialect`.

        Raises:
            FormatError: For a directive jiff can't read, or a Java-style
                pattern that doesn't build.
            ValueError: For a dialect that isn't one of the names.
        """

    @staticmethod
    def java(pattern: str, *, strict: bool = False) -> TimeFormat:
        """Return a Java-style date pattern such as `yyyy-MM-dd'T'HH:mm:ss.SSSXXX`.

        With `strict`, each `S` run reads exactly that many digits.

        Raises:
            FormatError: For a pattern that doesn't build.
        """

    @staticmethod
    def chrono(format: str) -> TimeFormat:
        """Return a strftime `format` read as chrono reads it, quirks included.

        Raises:
            FormatError: For a specifier chrono has no item for.
        """

    @property
    def kind(self) -> str:
        """Return `iso`, `http_date`, `syslog`, `epoch`, `ms_json_date`, `rfc2822`, `strptime`, `java`, `chrono` or `tai64n`."""

    @property
    def text(self) -> str | None:
        """Return the format text of a `strptime`, `java` or `chrono` format, else None."""

@final
class RenderFormat:
    """How an instant is written."""

    __hash__: ClassVar[None]  # type: ignore[assignment]

    @staticmethod
    def rfc3339(fraction: str = "trimmed:0") -> RenderFormat:
        """Return RFC 3339 in the zone's offset, `Z` where it is zero.

        `fraction` is `digits:N` (exactly N digits, cut), `trimmed:N`
        (trailing zeros dropped, N kept at least) or `groups:N` (0, 3, 6 or 9
        digits, N at least), N from 0 to 9.

        Raises:
            ValueError: For a fraction that isn't one of the three forms.
        """

    @staticmethod
    def epoch_seconds() -> RenderFormat:
        """Return seconds since 1970-01-01 UTC with the fraction the instant has."""

    @staticmethod
    def epoch_millis() -> RenderFormat:
        """Return whole milliseconds since 1970, rounded down."""

    @staticmethod
    def epoch_micros() -> RenderFormat:
        """Return whole microseconds since 1970, rounded down."""

    @staticmethod
    def epoch_nanos() -> RenderFormat:
        """Return nanoseconds since 1970."""

    @staticmethod
    def date() -> RenderFormat:
        """Return the date in the zone: `2026-11-30`."""

    @staticmethod
    def strftime(format: str, dialect: _DialectName = "jiff") -> RenderFormat:
        """Return a strftime `format` written in `dialect`.

        Raises:
            FormatError: For a directive that can't be written, and for the
                `chrono` dialect, which only reads.
        """

    @staticmethod
    def java(pattern: str) -> RenderFormat:
        """Return a Java-style date pattern such as `yyyy-MM-dd'T'HH:mm:ss.SSSXXX`, printed as Java prints it.

        Raises:
            FormatError: For a pattern that doesn't build.
        """

    @property
    def kind(self) -> str:
        """Return `rfc3339`, `epoch_seconds`, `epoch_millis`, `epoch_micros`, `epoch_nanos`, `date`, `strftime` or `java`."""

@final
class Stamp:
    """An instant read from a timestamp, the offset its text named, and the offset that placed it."""

    @property
    def ns(self) -> int:
        """Return the instant as nanoseconds since 1970-01-01 UTC."""

    @property
    def timestamp(self) -> datetime.datetime:
        """Return the instant as an aware UTC `datetime`, its microseconds cut.

        Raises:
            ValueError: For an instant outside the years 1 to 9999 Python holds.
        """

    @property
    def offset(self) -> datetime.timedelta | None:
        """Return the offset the text gave, None where the zone placed it."""

    @property
    def effective(self) -> datetime.timedelta:
        """Return the offset in force at the instant, whichever zone placed it."""

    @property
    def zone_from(self) -> str:
        """Return where the zone came from: `text`, `format`, `record`, `batch`, `reader` or `fallback`."""

    @property
    def resolution(self) -> str:
        """Return how a local time in a daylight saving gap or fold resolved: `unique`, `fold` or `gap`."""

@final
class TimeReader:
    """A list of formats read under one chain of zones.

    A stamp takes the zone its text names, else the record's, the batch's, the
    reader's and last the fallback's. A count, a TAI64N label and a FILETIME are
    UTC and skip the chain.
    """

    def __new__(
        cls,
        formats: Iterable[TimeFormat],
        *,
        zone: _ZoneLike | None = None,
        fallback: Literal["utc", "system"] = "utc",
        now: _InstantLike | None = None,
        year_rule: _YearRuleName = "nearest",
        dst: Literal["compatible", "earlier", "later", "reject"] = "compatible",
        names: ZoneNames | None = None,
    ) -> Self:
        """Build a reader of `formats`, the first that reads a text winning.

        `now` and `year_rule` give a year to a stamp with none. `dst` says how a
        local time in a gap or fold picks its instant: `compatible` is the
        earlier instant of a fold and the clock run on past a gap, and `reject`
        raises.

        Raises:
            ZoneError: For a zone that names none, or `system` with no host zone.
            ValueError: For an option that isn't one of its names.
        """

    def read(
        self,
        value: _TimeValue,
        *,
        zone: _ZoneLike | None = None,
        year: int | None = None,
        date: datetime.date | None = None,
    ) -> Stamp:
        """Return `value` read under the record's own context.

        An `int` or `float` is a count for an epoch format, and under any other
        format it is read as the digits it prints. `zone` places a text that
        names none, ahead of the reader's, and text that names no zone is an
        error. `year` and `date` fill a stamp with no year and a time of day
        with no date.

        Raises:
            TimeError: For a value no format reads, with the first format's
                zone, daylight saving or year error where its reading fit and
                a rule then rejected it.
            TypeError: For a value that isn't a `str`, `bytes`, `int` or `float`.
        """

    def read_many(
        self,
        values: Iterable[_TimeValue],
        *,
        zone: _ZoneLike | None = None,
        now: _InstantLike | None = None,
        year: int | None = None,
        date: datetime.date | None = None,
    ) -> list[Stamp | None]:
        """Return each of `values` read in one batch, None for one no format reads.

        The batch shares `zone`, `now`, `year` and `date`. The GIL is released
        while a batch of 4096 bytes or more is read.
        """

def text_collapse_whitespace(text: str) -> str:
    """Return `text` with each run of white space as one space and none at either end.

    White space is Unicode's White_Space. `str.split` takes U+001C to U+001F as
    well, which stay here. Returns `text` itself where nothing in it changes.
    """

def text_name_words(name: str) -> list[str]:
    """Return the words of a code name, as written.

    A word ends at any character that isn't a letter or a digit, between a small
    letter and a capital, and before the last capital of a run with a small
    letter behind it: `HTTPServer2Go` is `HTTP`, `Server2` and `Go`.
    """

def text_to_camel_case(name: str) -> str:
    """Return `name` in `camelCase`, `name` itself where it already is."""

def text_to_kebab_case(name: str) -> str:
    """Return `name` in `kebab-case`, `name` itself where it already is."""

def text_to_pascal_case(name: str) -> str:
    """Return `name` in `PascalCase`, `name` itself where it already is."""

def text_to_snake_case(name: str) -> str:
    """Return `name` in `snake_case`, `name` itself where it already is.

    `HTTPServerError` is `http_server_error`. A `_` at either end is dropped.
    """

def text_expand_vars(text: str, value: Callable[[str], str | None]) -> str:
    """Return `text` with each `$NAME` and `${NAME}` replaced by `value(name)`, and `$$` by `$`.

    A bare name is `[A-Za-z_][A-Za-z0-9_]*`. A braced one is any text with no
    `$`, `{` or `}` in it. A reference `value` returns None for stays as
    written, so `os.environ.get` and a dict's `get` serve.

    Raises:
        TypeError: When `value` returns neither `str` nor None.
    """

@overload
def text_escape_line_breaks(line: str) -> str:
    """Return `line` with each C1 control and each U+2028 or U+2029 as a `\\uXXXX` escape.

    JSON allows these characters raw in a string, but a terminal, a log viewer
    or a JavaScript parser can end a line on them. Inside a JSON string the
    escape reads back as the same character. A `bytes` line is answered as
    `bytes`. Returns `line` itself where it holds none.

    Raises:
        TypeError: For a line that is neither `str` nor `bytes`.
    """

@overload
def text_escape_line_breaks(line: bytes) -> bytes: ...
def time_parse(
    format: TimeFormat,
    text: _TimeValue,
    *,
    zone: _ZoneLike | None = None,
    year: int | None = None,
    now: _InstantLike | None = None,
    year_rule: _YearRuleName = "nearest",
) -> Stamp:
    """Return `text` read in `format`, with the offset it named.

    `zone` places a text with no offset, UTC by default. `year` and `now` give
    the year of one with none, as `year_rule` says.

    Raises:
        TimeError: For a text the format doesn't read, with `kind` and `detail`.
    """

def time_parse_any(
    formats: Iterable[TimeFormat],
    text: _TimeValue,
    *,
    zone: _ZoneLike | None = None,
    year: int | None = None,
    now: _InstantLike | None = None,
    year_rule: _YearRuleName = "nearest",
) -> Stamp:
    """Return `text` read with the first of `formats` that reads it.

    A format the text doesn't fit passes to the next. A zone, daylight saving
    or year error stops the list, and with no format reading it the last
    format's error is raised.

    Raises:
        TimeError: For a text no format reads, and for an empty list.
    """

def time_parse_value(
    format: TimeFormat,
    value: _TimeValue,
    *,
    zone: _ZoneLike | None = None,
    year: int | None = None,
    now: _InstantLike | None = None,
    year_rule: _YearRuleName = "nearest",
) -> Stamp:
    """Return `value` read in `format`, an `int` or `float` as the digits it prints."""

def time_render(
    at: _InstantLike, format: RenderFormat, zone: _ZoneLike | None = None
) -> str:
    """Return `at` written as `format` writes it, in `zone` (UTC by default).

    Raises:
        TimeError: For an instant a strftime directive can't write.
    """

def time_render_parts(
    secs: int, nanos: int, format: RenderFormat, zone: _ZoneLike | None = None
) -> str:
    """Return `secs` seconds and `nanos` nanoseconds after 1970 written as `format` writes it.

    A `nanos` of a second to under two, on the last second of a minute, is a
    leap second: `RenderFormat.rfc3339` writes it as second 60, such as
    `2016-12-31T23:59:60.5Z`. `zone` defaults to UTC.

    Raises:
        TimeError: For a `nanos` of a second or more that is not a leap second
            in an RFC 3339 format, and for a `secs` outside the instants
            grippo holds.
        OverflowError: For a `secs` past 64 bits or a `nanos` past 32.
    """

def number_read(
    text: str, reading: Literal["exact", "cel"] = "exact"
) -> int | float | None:
    """Return `text` as an `int` or `float`, None when it isn't a number in the form read.

    `exact` gives None for a whole number past 64 bits. `cel` reads it as the
    nearest double, as cel reads a JSON number.

    Raises:
        ValueError: For a reading that isn't `exact` or `cel`.
    """

def number_value(
    text: str, reading: Literal["exact", "cel"] = "exact"
) -> int | float | str | None:
    """Return `text` as `number_read` reads it, or `text` itself where `exact` has no value.

    Under `exact`, a whole number past 64 bits or a float past `f64` comes
    back as the `str` given, so the digits are kept. None when `text` isn't a
    number.
    """

def number_from_hint(
    text: str | bytes,
    hint: Literal["text", "int", "float", "bool", "ip", "timestamp", "json"],
) -> int | float | None:
    """Return the `int` or `float` a parser hint says `text` holds, read exactly.

    `int` reads a sign and digits, `float` digits with an optional point and
    exponent. None past either end, for text that isn't that number, and under
    any other hint, so the caller keeps the text.
    """

@final
class Linear:
    """A cost that grows with the input: ns fixed, and ns per byte."""

    __hash__: ClassVar[None]  # type: ignore[assignment]

    def __new__(cls, fixed_ns: float, ns_per_byte: float) -> Self:
        """Build a cost of `fixed_ns` and `ns_per_byte`, held as 32-bit floats."""

    @property
    def fixed_ns(self) -> float:
        """Return what is paid whatever the length."""

    @property
    def ns_per_byte(self) -> float:
        """Return what is paid per byte of input."""

    def ns(self, bytes: int) -> float:
        """Return the cost of an input `bytes` long, in ns."""

@final
class Cost:
    """What a primitive costs on an input it matches and on one it doesn't."""

    __hash__: ClassVar[None]  # type: ignore[assignment]

    def __new__(cls, hit: Linear, miss: Linear) -> Self:
        """Build the cost `hit` on a match and `miss` on none."""

    @property
    def hit(self) -> Linear:
        """Return the cost on an input it matches."""

    @property
    def miss(self) -> Linear:
        """Return the cost on an input it doesn't."""

    def label(self) -> float:
        """Return the cost in ns of a `REFERENCE_BYTES` line that matches."""

    def ns(self, bytes: int, hit_rate: float) -> float:
        """Return the cost in ns of a `bytes` line when `hit_rate` (0.0 to 1.0) of lines match."""

    def band(self) -> int:
        """Return the label's 2x band: 0 under 2 ns, 1 from 2 ns, 2 from 4 ns, and so on."""

def cost_of(name: str) -> Cost | None:
    """Return the measured cost of the primitive `name`, None for a name the table lacks."""

def cost_primitives() -> list[str]:
    """Return every primitive the cost table holds, sorted."""

@final
class FpEstimate:
    """How often one check is wrong when it accepts."""

    __hash__: ClassVar[None]  # type: ignore[assignment]

    @property
    def value(self) -> int:
        """Return, from 0 to 100, how many of 100 accepted things aren't what the check names."""

    @property
    def method(self) -> str:
        """Return how the figure was found: `labelled`, `reviewed`, `worked` or `judged`."""

    @property
    def basis(self) -> tuple[str, ...]:
        """Return what the check relies on, from `checksum`, `format`, `keyword` and `entropy`."""

    @property
    def wrong(self) -> int:
        """Return how many of `counted` were wrong."""

    @property
    def counted(self) -> int:
        """Return how many were counted."""

    @property
    def corpus(self) -> str:
        """Return the corpus it was counted on, empty for a worked or judged figure."""

    @property
    def date(self) -> str:
        """Return the date of the count, as `2026-12-06`."""

    @property
    def note(self) -> str:
        """Return the worst confusion, or the reason for a worked or judged figure."""

    def over_estimate(self, threshold: int) -> bool:
        """Return True when the estimate is higher than `threshold`."""

def fp_of(name: str) -> FpEstimate | None:
    """Return the estimate of the check `name`, a kind and a name such as `field.IPV4`."""

def fp_of_in(kind: str, name: str) -> FpEstimate | None:
    """Return the estimate of the check `name` of the kind `kind`."""

def fp_all() -> list[tuple[str, FpEstimate]]:
    """Return every check with its estimate: fields, then parsers."""

def fp_definition_hash(text: str) -> int:
    """Return the hash a table row keeps of the definition it was counted on."""

@final
class Score:
    """Three marks from 0 to 10 for the job a primitive does, None for one not counted."""

    __hash__: ClassVar[None]  # type: ignore[assignment]

    @property
    def common(self) -> int | None:
        """Return the mark for how many public projects that match text do the job."""

    @property
    def faster(self) -> int | None:
        """Return the mark for the work it saves against the fastest of what people use today."""

    @property
    def small(self) -> int | None:
        """Return the mark for how few lines the job adds."""

    @property
    def overall(self) -> int | None:
        """Return the average of the marks that were counted, to the nearest whole mark."""

    @property
    def passes(self) -> bool | None:
        """Return whether each mark reaches `FLOOR`'s and the overall `PASS`.

        None where a mark that isn't counted leaves it open.
        """

SCORE_FLOOR: Score
SCORE_PASS: int

def score_of(name: str) -> Score | None:
    """Return the score of the job the reader `name` does, None for a name grippo hasn't."""

def score_all() -> list[tuple[str, list[str], Score]]:
    """Return every job grippo does, with its readers and its score."""

JSON_MAX_DEPTH: int
PATH_MAX_DOTTED_PARTS: int
RECORD_MAX_LAYERS: int

_Segments: TypeAlias = Iterable[str]
_Compare: TypeAlias = Literal["text", "str", "number"]
_Scalar: TypeAlias = str | bool | int | float | None

@final
class Path:
    """One field path in grippo's grammar."""

    @staticmethod
    def parse(text: str) -> Path:
        """Return the path `text` spells.

        `a.b.c` is three keys, `["a.b"]` one key with a dot in it, `a[0]` the
        first element of the array at `a`, and `a["b.c"][2].d` mixes them.

        Raises:
            ValueError: For empty text, an empty name, a bracket that holds
                neither one JSON string nor an index, and text after a `]`
                that isn't `.` or `[`.
        """

    @staticmethod
    def from_keys(keys: Iterable[str]) -> Path:
        """Return the path of `keys`, one step each, with no reading of dots or brackets.

        Raises:
            TypeError: For one `str` in place of a sequence.
            ValueError: For no keys.
        """

    @staticmethod
    def from_pointer(text: str) -> Path:
        """Return the path of a JSON Pointer (RFC 6901).

        `/data/0/message` steps through `data`, `0` and `message`, with `~1`
        read as `/` and `~0` as `~`. A segment that is an index reads as a key
        of an object and as a position in an array, so such a path has no
        `steps`. `""` is the root.

        Raises:
            ValueError: For text that doesn't start with `/`, or a `~` not
                followed by `0` or `1`.
        """

    @staticmethod
    def whole_key_first(text: str) -> Path:
        """Return dotted text read whole key first.

        `a.b.c` is tried as the one key `a.b.c`, then with each dot from the
        left as a step. The first reading that finds a value wins. Such a path
        has no `steps`.

        Raises:
            ValueError: Past `MAX_DOTTED_PARTS` parts.
        """

    def steps(self) -> tuple[str | int, ...] | None:
        """Return the steps in order, a key as a `str` and a position as an `int`, or `None` with no one list."""

    def __str__(self) -> str:  # noqa: PYI029 -- documents the text
        """Return the path as `Path.parse` reads it: keys joined by `.`, a key that needs it quoted, an index as `[n]`."""

    def __eq__(self, value: object, /) -> bool:
        """Return True for a path of the same steps."""

    def __hash__(self) -> int:
        """Return a hash that agrees with `==`."""

def path_canonical(name: str) -> str:
    """Return `name` with every quoted key that needs no quotes written plain."""

def path_keys(name: str) -> list[str]:
    """Return every key of a field name a parser wrote, decoded."""

def path_first_key(name: str) -> tuple[str, str]:
    """Return the first key of a field name, decoded, and what follows it."""

def path_after_key(rest: str) -> str | None:
    """Return the text after a key's separator, or `None` when the name ends there."""

def path_below(rest: str) -> str | None:
    """Return the text of a key below a name's prefix, or `None` when `rest` starts no key."""

def path_needs_quotes(key: str) -> bool:
    """Return True when `key` is empty or holds `.`, `[`, `]` or `"`."""

def path_key_part(key: str) -> str:
    """Return `key` as one part of a field name: as it is, or `["..."]` when it needs quotes."""

def path_push_key(name: str, key: str) -> str:
    """Return the field name `name` with `key` added, after a `.` or quoted."""

def json_depth_within(record: bytes | str, limit: int = ...) -> bool:
    """Return True when `record` nests no deeper than `limit` levels, 64 by default.

    A hostile record is refused after the first blocks of `limit` levels,
    whatever its length.

    Raises:
        TypeError: For a record that is neither `bytes` nor `str`.
    """

def json_is_valid(record: bytes | str) -> bool:
    """Return True when `record` is one JSON value in UTF-8 after an optional byte order mark.

    Nothing but white space may follow it, and each number reads as a finite
    double, so `1e999` is refused.
    """

def json_is_closed(record: bytes | str) -> bool:
    """Return True when a record that opens as an object has the `}` last, ignoring white space.

    A record that doesn't open as an object is closed.
    """

_R = TypeVar("_R", bytes, str)

def json_without_bom(record: _R) -> _R:
    """Return `record` less a byte order mark at the start, or `record` itself."""

def json_repeated_key(record: bytes | str) -> RepeatedKey | None:
    """Return the first key an object of `record` holds twice, at any depth.

    Keys compare decoded, so a key and an escaped spelling of it are one key.
    The offset is where the second copy's opening quote sits, in bytes for
    `bytes` and as a `str` index for `str`. A path read takes a repeated key's
    first copy.

    Raises:
        ValueError: For a record that isn't JSON where it was read.
    """

def json_read_keys(record: bytes | str, *, check: bool = False) -> list[Member]:
    """Return each top-level member of the JSON object `record`, in record order.

    `Member.value` is what `read_path` returns. With `check` every value is
    checked in full, so the record reads with `json.loads` when the call
    returns.

    Raises:
        ValueError: For a record that isn't an object, malformed where a
            member was read, or holding a member whose value is.
    """

def json_edit_keys(record: _R, edits: Iterable[Edit]) -> _R:
    """Return `record` with `edits` made to its top-level members, on its bytes with no parse.

    Every member no edit names keeps its bytes, in order, and the white space
    around them. A stripped member goes with the comma before it, or after it
    when it was first. Edits that change nothing return `record` itself.

    Raises:
        TypeError: For an edit that isn't an `Edit`.
        ValueError: For a record that isn't an object or is malformed where it
            was read, and for two edits that name one key.
    """

def json_unwrap_strings(record: _R, depth: int) -> _R:
    """Return `record` with each string that holds a JSON object or array written as that value.

    A string qualifies when it is a member's value or an array's element and
    its text, decoded and less the white space around it, is one object or
    array read in full. A key, a scalar's text and an unfinished value stay
    strings. `depth` counts the containers a string may sit in, and an
    unwrapped value's own strings are unwrapped in turn to the same depth. Every
    other byte is copied as it came, so a number keeps its digits. A record with
    no such string returns `record` itself.

    Raises:
        ValueError: For a record that isn't JSON where it was read.
    """

@final
class Edit:
    """One change to the top-level members of a JSON object that a decoded name names."""

    @staticmethod
    def strip(name: str) -> Edit:
        """Return an edit that removes every member named `name`."""

    @staticmethod
    def set(
        name: str,
        value: str,
        *,
        raw: bool = False,
        park: str | None = None,
        if_changed: bool = False,
    ) -> Edit:
        """Return an edit that gives `name` the value `value`.

        The value takes the place of the first member of that name, every
        later one is removed, and it is added at the end when there is none.
        `value` is written as a JSON string, or with `raw` as one JSON value
        with no white space around it. With `park` each value replaced or
        removed is kept as a member named `name` and the suffix, or the first
        of `name`, the suffix, `_2`, `_3` and so on that the record and the
        edit don't hold. With `if_changed` a value equal to the new one is
        dropped instead.

        Raises:
            ValueError: For `raw` text that isn't one JSON value, and for
                `if_changed` with no `park`.
        """

    @property
    def name(self) -> str:
        """The decoded name of the members the edit changes."""

@final
class LiteralRowSet:
    """Rows of `path equals literal`, answered together on one record."""

    def __new__(
        cls,
        rows: Iterable[tuple[str | Path, str, _Compare]],
        *,
        dots_only: bool = False,
    ) -> Self:
        """Index `rows`, each `(path, literal, compare)`.

        A row's id is its position in `rows`, and rows with equal paths share
        one read. `compare` is `text` for the value's text as the record
        writes it (`"123"` matches `123` and `"123"`), `str` for a JSON string
        only, as CEL's `==` reads it, and `number` for a number read as
        `normalised_number` prints it (`"1.50"` matches `1.5` and `1.50`). With
        `dots_only` a `str` path is split at each `.` as `parse_path` does.

        Raises:
            TypeError: For a row that isn't three items.
            ValueError: For a path that doesn't parse, and a `compare` that
                isn't one of the three.
        """

    def __len__(self) -> int:
        """Return the number of rows."""

    def paths(self) -> list[Path]:
        """Return the distinct paths the rows read, in the order `matching_values` takes their values."""

    def matching(self, record: bytes | str | Mapping[str, object] | Line) -> list[int]:
        """Return the id of every row that holds on `record`, in order.

        A path that is missing, null, an object or an array, or malformed
        where it was read, matches no row, and a repeated key reads as its
        first copy. A `Mapping` is written as JSON and read whole, as under
        `whole_record`, and a `Line` has one field.

        Raises:
            TypeError: For a record of another type.
            ValueError: For a record nested past 64 levels.
        """

    def first(self, record: bytes | str | Mapping[str, object] | Line) -> int | None:
        """Return the first row that `matching` lists, or `None`."""

    def matching_values(self, values: Iterable[_Scalar]) -> list[int]:
        """Return `matching` on values the caller has read, one for each path of `paths()`.

        A `str` is a string, a `bool` a bool, and an `int` or `float` a number.
        `None`, and a value of any other type, is a path with no scalar and
        matches no row.
        """

    def first_value(self, values: Iterable[_Scalar]) -> int | None:
        """Return the first row that `matching_values` lists, or `None`."""

    def rows_for(self, path: int, value: _Scalar) -> list[int]:
        """Return the rows on path `path` of `paths()` that `value` matches, in row order.

        Raises:
            IndexError: For a `path` outside `paths()`.
        """

@final
class Line:
    """A text line, read as the record `{name: text}`."""

    def __new__(cls, text: bytes | str, name: str = "message") -> Self:
        """Return the line `text` as the record `{name: text}`."""

    @property
    def name(self) -> str:
        """The name of the line's one field."""

    @property
    def text(self) -> str:
        """The line as `str`.

        Raises:
            ValueError: For a line that isn't UTF-8.
        """

    def read(self, segments: _Segments) -> Found:
        """Return what the line holds at the path `segments`, a sequence of keys.

        The text is at `[name]` and every other path is `MISSING`.

        Raises:
            ValueError: For a line that isn't UTF-8.
        """

@final
class LayerPlan:
    """The layers a chain names, compiled once and shared across records."""

    def __new__(cls, chain: str, *, formats: Formats | None = None) -> Self:
        """Compile `chain`, as a parse chain reads it.

        `ndjson > field("doc"):ndjson` reads the record as JSON and its field
        `doc` as JSON, so `doc.a` is the key `a` of that document. A hop with
        no selector reads the body the parser before it handed on. `formats`
        is the registry the names resolve in, the stock formats of the
        features the build has by default.

        Raises:
            ValueError: For a chain that doesn't read, a format the build
                lacks, or a hop a record can't be read through.
        """

    @property
    def chain(self) -> str:
        """The chain as given."""

    def __len__(self) -> int:
        """Return how many layers there are, the record's own included."""

    def read(
        self, record: bytes | str, segments: _Segments, *, checked: bool = False
    ) -> Found:
        """Return what `record` holds at the path `segments`, a sequence of keys through its layers.

        A layer opens when a path reaches into it, and a value that isn't the
        layer's format reads as the plain value it is. With `checked` each JSON
        layer must also be one whole document, which costs a scan of it when it
        opens.

        Raises:
            TypeError: For a record that is neither `bytes` nor `str`.
            ValueError: For a record the first layer's format can't read, or
                one malformed where the path was read.
        """

    def read_many(
        self,
        record: bytes | str,
        paths: Iterable[_Segments],
        *,
        checked: bool = False,
    ) -> list[Found]:
        """Return what `record` holds at each of `paths`, with the layers opened once for all of them."""

GROK_MAX_CAPTURES: int

_GrokDialect: TypeAlias = Literal[
    "rust", "java", "oniguruma", "javascript", "python", "pcre"
]

@final
class Library:
    """Named grok definitions: the stock ones, or only what is added."""

    def __new__(cls) -> Self:
        """Return a library of the stock definitions, which `add` and `add_file` shadow."""

    @staticmethod
    def empty() -> Library:
        """Return a library with no definitions."""

    def add(self, name: str, definition: str) -> None:
        """Define `name`, replacing any definition it had."""

    def add_file(self, text: str) -> None:
        """Add every `NAME definition` line of a pattern file, skipping blank lines and `#` comments."""

    def add_json(self, text: str) -> None:
        """Add every `"NAME": "definition"` pair of a JSON object, a later pair of a name winning.

        Raises:
            GrokError: When `text` isn't an object of strings. Nothing is added then.
        """

    def get(self, name: str) -> str | None:
        """Return the definition of `name`, or None."""

    def names(self) -> list[str]:
        """Return every definition's name, in order."""

@final
class Grok:
    """A list of grok patterns run as one, built once.

    The match that starts earliest wins and a tie goes to the pattern listed
    first. Over `span="whole"` every match starts at the line's start, so the
    first pattern that matches wins.
    """

    def __new__(
        cls,
        name: str,
        patterns: str | Iterable[str],
        *,
        library: Library | None = None,
        aliases: Library | Mapping[str, str] | None = None,
        unknown: str | None = None,
        dialect: _GrokDialect = "rust",
        span: Literal["part", "whole"] = "part",
        strict: bool = False,
        validate: bool = False,
        wide_ipv6_zone: bool = False,
        atomic_number: bool = False,
        ascii_classes: bool | None = None,
        drop_empty: bool = False,
        lossy_utf8: bool = False,
        backtracking: Iterable[int] | None = None,
    ) -> Self:
        """Build the parser registered as `name`, such as `grok:firewall`.

        `library` replaces the stock definitions, and `aliases` adds definitions
        for these patterns alone. `unknown` is what a name nothing defines
        expands to, such as `.+?`, in place of a build error. `strict` refuses
        a pattern that can't run on native steps. `validate` reads an IPv6
        address whole, `wide_ipv6_zone` reads a zone as `%` and the rest of the
        line, and `atomic_number` reads `NUMBER` as an atomic group. Under
        `dialect="oniguruma"`, `ascii_classes=False` reads the digit, word and
        space classes as Oniguruma's default syntax does, as VRL's
        `parse_groks` does. `drop_empty` writes no field for a capture that
        matched nothing. `lossy_utf8` reads each invalid UTF-8 sequence of a
        line as one U+FFFD, as VRL's lossy decode does, so `.` and `GREEDYDATA`
        match it and a capture holds the U+FFFD. `backtracking` is the places
        in `patterns` of those that may run on fancy-regex where the linear
        engine refuses them, for lookaround and backreferences.

        Raises:
            ValueError: For a `dialect` or `span` grippo has no name for.
            TypeError: For `patterns` or `aliases` of the wrong type.
            GrokBuildError: For no pattern, a pattern that doesn't expand or
                one the engines can't run. The cause is a `GrokError` where a
                pattern didn't expand.
        """

    @staticmethod
    def from_config(name: str, config: Mapping[str, object]) -> Grok:
        """Build the parser a `dict` of grippo's grok config describes.

        The keys are `patterns`, `library` (definitions for these patterns
        alone), `dialect`, `strict`, `validate`, `span` and `drop_empty`, and
        a key it doesn't have is an error.

        Raises:
            ValueError: For a key or value the config doesn't take.
            GrokBuildError: As the constructor.
        """

    @property
    def name(self) -> str:
        """Return the registered name."""

    @property
    def tier(self) -> str:
        """Return the slowest tier any pattern runs on: `Field`, `Regex` or `Backtracking`."""

    @property
    def blocked(self) -> list[str | None]:
        """Return per pattern what kept it on the regex, None for one that lowered."""

    def explain(self) -> str:
        """Return each pattern's plan, one line apiece, then its expanded regex."""

    def cost(self) -> Cost | None:
        """Return what a line costs the parser, None for a list of patterns or one on the backtracking engine."""

    def signature(self) -> Signature:
        """Return the literals a line must meet for the parser to take it."""

    def parse(self, line: bytes | str) -> dict[str, object] | None:
        """Return the fields `line` holds, or None when no pattern matches.

        A capture typed `:int`, `:float` or `:boolean` is an `int`, `float` or
        `bool` where its text reads as one, and any other is a `str` with each
        invalid UTF-8 sequence as U+FFFD. A name captured twice is a `list` of
        its values. A nested name is written `a.b`, as grok's `[a][b]` is.

        Raises:
            TypeError: For a line that isn't `bytes` or `str`.
            GrokParseError: When a backtracking search passes its budget.
        """

    def parse_indexed(self, line: bytes | str) -> tuple[int, dict[str, object]] | None:
        """Return `(index, fields)` for the pattern that matched, or None."""

    def parse_many(
        self, lines: Iterable[bytes | str]
    ) -> list[dict[str, object] | None]:
        """Return `parse` of each line, in order."""

def expand(
    pattern: str,
    *,
    library: Library | None = None,
    dialect: _GrokDialect = "rust",
) -> Expanded:
    """Return `pattern` as a regex with one numbered group a capture.

    The regex is grok's exact reading: a field's lookarounds and a PCRE
    possessive repeat stay as written, so it runs on an engine that has them.
    Capture `i` is the group named `g{i}`.

    Raises:
        GrokError: For an unknown or self-referring name, a broken `%{...}`, or
            a pattern that expands past 1 MiB.
    """

def date_pattern(format: str) -> str:
    """Return the regex that matches the text a `strptime` layout reads.

    Raises:
        GrokError: For a directive with no matcher, such as `%c` or `%Z`.
    """

def chrono_date_pattern(format: str) -> str:
    """Return the regex that matches the text a chrono layout reads.

    Raises:
        GrokError: For a specifier chrono has no item for.
    """

@final
class Chars:
    """A set of characters for `run`."""

    @staticmethod
    def of(chars: str) -> Chars:
        """Return these characters."""

    @staticmethod
    def range(first: str, last: str) -> Chars:
        """Return every character from `first` to `last`, both included, each one character.

        Raises:
            ValueError: For a `first` or `last` that isn't one character.
        """

    @staticmethod
    def but(chars: str) -> Chars:
        """Return every character but these, a newline included unless it is listed."""

    def or_(self, other: Chars) -> Chars:
        """Return the characters in either set."""

@final
class Part:
    """One primitive, or primitives joined. `build` makes them a `Grok`."""

    def then(self, next: Part) -> Part:
        """Return this part, then `next`."""

    def or_(self, other: Part) -> Part:
        """Return this part, or else `other` where this one doesn't match."""

    def optional(self) -> Part:
        """Return this part where it matches, else nothing."""

    def named(self, name: str) -> Part:
        """Return this part writing what it matched as the field `name`.

        `a.b` is a nested name, as grok's `[a][b]` is.
        """

    def typed(self, hint: Literal["text", "int", "float", "bool"]) -> Part:
        """Return this part with its named field's value hinted as `hint`.

        Raises:
            ValueError: For a hint grippo has no name for. `ip`, `timestamp`
                and `json` name a hint too, and `build` refuses them.
        """

    def at_least(self, count: int) -> Part:
        """Return this `run` needing at least `count` characters."""

    def at_most(self, count: int) -> Part:
        """Return this `run` taking at most `count` characters."""

    def build(self, name: str) -> Grok:
        """Return the parser for these parts, registered as `name`, such as `compose:access`.

        Raises:
            ComposeError: For an unknown field scanner, a field name grok can't
                write, a part that matches nothing, or a method on a part it
                doesn't apply to.
            GrokBuildError: When the pattern the parts spell doesn't build.
        """

def compose_literal(text: str) -> Part:
    """Return the part that matches this text, exactly."""

def compose_field(name: str) -> Part:
    """Return the part that reads the field scanner `name`, such as `IPV4`."""

def compose_run(chars: Chars) -> Part:
    """Return the longest run of `chars`, one or more, after which the rest matches."""

def compose_until(literal: str) -> Part:
    """Return the shortest run of anything but a newline that ends at `literal`, then `literal`."""

def compose_until_next() -> Part:
    """Return the shortest run of anything but a newline after which the rest matches."""

def compose_one_of(literals: Iterable[str]) -> Part:
    """Return the part that matches the first of these literals that does, in order."""

def compose_start() -> Part:
    """Return the start of the input."""

def compose_end() -> Part:
    """Return the end of the input."""

@final
class CredentialMatcher:
    """Credential terms built once, to decide whether a field name holds a credential."""

    def __new__(cls, terms: Iterable[str] | None = None) -> Self:
        """Build a matcher over `terms` alone, or the default terms for None.

        Each term is read word by word, so `api_key`, `apikey` and `api-key`
        are one term.

        Raises:
            ValueError: For a term with no letter or digit in it.
            TypeError: For one `str` in place of an iterable.
        """

    def matches(self, name: str, parent: str | None = None) -> bool:
        """Return True when a field called `name`, held under `parent`, holds a credential.

        `parent` counts only for a bare `key`, `keys`, `value` or `values`.
        """

    def matches_value(
        self, name: str, value: str | bytes, parent: str | None = None
    ) -> bool:
        """Return `matches(name, parent)`, except that a name that is only a short term's plural doesn't match a number.

        `max_tokens` can be a count, so `max_tokens` with `5` is False.

        Raises:
            TypeError: For a value that is neither `str` nor `bytes`.
        """

    def parameter_term(self, name: str) -> str | None:
        """Return the term `name`, a command's parameter less its dashes, starts when it isn't one itself.

        PowerShell reads a parameter's unique prefix, so `Passw` is `password`.
        None when `name` is a term or starts none.
        """

    def mask_text(self, text: str, mask: str = ...) -> str:
        """Return `text` with every credential value masked as `mask`.

        `mask` is `MASK_VALUE` by default. A lone surrogate reads as U+FFFD.
        """

@final
class XmlConfig:
    """How an XML document becomes records, validated once.

    A `Mapping` of the settings, each key set over the defaults. The keys are
    `record` (`"auto"` or a slash path of local names such as `/feed/entry`),
    `arrays` (`"always"` or `"auto"`), `single` (a list of paths written as a
    value when the element occurs once), `namespaces` (`"strip"`, `"keep"` or
    `"expand"`), `carry` (a mapping of output key to the path it is copied
    from), `attr_prefix`, `text_key`, `trim_text`, `meta_key` (None leaves
    `_xml` out), `limits` (`max_record_bytes`, `max_depth`, `detect_bytes`
    and `max_attributes`), `dialects` (`"auto"` or `"off"`) and `envelopes`
    (a list of envelope specs, SOAP 1.1 and 1.2 by default).
    """

    def __new__(cls, config: Mapping[str, object] | None = None) -> Self:
        """Return the config `config` gives.

        Raises:
            ValueError: For a key the config has no field for, a value of the
                wrong type, or a setting `check` rejects: an empty
                `attr_prefix`, two `carry` entries where one is at or inside
                the other's element, two envelopes for one root, or an envelope
                path that is empty or has an empty step.
            TypeError: For a config that is not a `Mapping`.
        """

@final
class XmlRecords:
    """A document fed in chunks, its records taken out as JSON."""

    def __new__(cls, config: XmlConfig | Mapping[str, object] | None = None) -> Self:
        """Start a stream of records as `config` says, the defaults for None.

        Raises:
            ValueError: As `XmlConfig` does.
        """

    def feed(self, chunk: bytes | str) -> list[bytes]:
        """Read `chunk` and return each record it completes, as JSON `bytes`.

        The stream is unusable after an error, and every later call raises it
        again.

        Raises:
            XmlError: When the document is malformed or breaks a cap.
            SoapFault: For a SOAP Fault document.
            TypeError: For a chunk that is neither `bytes` nor `str`.
        """

    def finish(self) -> list[bytes]:
        """Say the document has ended and return the records still held.

        Raises:
            XmlError: As `feed` does, and when the document ends inside an
                element or holds none.
        """

@final
class XmlPathSet:
    """Many paths of an XML document, parsed once and read in one pass.

    `a.b.c` steps through three elements, each the first child of its parent
    with that name. `a.b@id` is the attribute `id` of `b`. `a.b[2]` is the
    third `b`, counted from 0, and `a.b[@Name="x"]` the first `b` whose
    attribute `Name` is `x`. A name with no prefix matches the local name in
    any namespace, and `e:b` matches `b` only in the namespace `prefixes` binds
    to `e`. The `xml` prefix is always bound.
    """

    def __new__(
        cls,
        paths: Iterable[str],
        *,
        prefixes: Mapping[str, str] | None = None,
        check_names: bool = False,
    ) -> Self:
        """Parse `paths`, in the order given, one slot each.

        `check_names` checks each skipped element's close tag names it, but
        for a child after the last one wanted, and refuses a name holding a
        quote, so a fault it finds is `XmlError` for every path read past it.

        Raises:
            ValueError: For a path that doesn't parse, or a prefix no
                namespace is bound to.
            TypeError: For one `str` in place of an iterable.
        """

    def __len__(self) -> int:
        """Return the number of paths."""

    def read(self, xml: bytes | str) -> list[Found]:
        """Return what the document holds at each path, from one pass over it.

        The text of an element or attribute is its entities decoded. An element
        with child elements is `COMPOSITE`, and a path with nothing at it
        `MISSING`.

        Raises:
            XmlError: When the document is malformed where a path was read.
            TypeError: For a document that is neither `bytes` nor `str`.
        """

def xml_to_json(
    fragment: bytes | str, config: XmlConfig | Mapping[str, object] | None = None
) -> bytes:
    """Return one element or fragment as one JSON object, never split.

    Raises:
        XmlError: When the fragment isn't one well-formed element or breaks a cap.
        SoapFault: For a SOAP Fault document.
        ValueError: As `XmlConfig` does.
        TypeError: For a fragment that is neither `bytes` nor `str`.
    """

def xml_to_records(
    doc: bytes | str, config: XmlConfig | Mapping[str, object] | None = None
) -> list[bytes]:
    """Return one whole document's records, each a JSON object as `bytes`.

    Every attribute is `"@name": "value"`, every child element a key whose
    value is an array of that child's values, and text `"#text"`. A document
    splits on its own at the children of the first element down the spine that
    holds a repeated name, and `record` overrides it. Each record carries
    `_xml`: its element, path and index.

    Raises:
        XmlError: When the document isn't well-formed or breaks a cap.
        SoapFault: For a SOAP Fault document.
        ValueError: As `XmlConfig` does.
        TypeError: For a document that is neither `bytes` nor `str`.
    """

def is_xml_media_type(content_type: str) -> bool:
    """Return True for `application/xml`, `text/xml` and any `+xml` type, parameters ignored."""

_Split: TypeAlias = Literal[
    "lf", "octet_counted", "nul", "json_concat", "json_seq", "json_array", "msgpack"
]
_Bytes: TypeAlias = bytes | bytearray | str
_Raw: TypeAlias = bytes
_StreamItem: TypeAlias = bytes | OversizeFrame | MalformedFrame | CutFrame

class _Reader(Protocol):
    def read(self, size: int, /) -> bytes | str: ...

class _Writer(Protocol):
    def write(self, data: bytes, /) -> int | None: ...
    def flush(self) -> object: ...

@final
class OversizeFrame:
    """A frame over `max_bytes`, left out and reported where it ends.

    Attributes:
        len: Its length in the stream, a counted frame's header and a line's
            delimiter included.
        cut: Whether the end of input came before the frame's own end.
        head: Its first `keep_head` bytes, None with `keep_head` at 0.
    """

    def __new__(cls, len: int, cut: bool, head: bytes | None = None) -> Self: ...
    @property
    def len(self) -> int: ...
    @property
    def cut(self) -> bool: ...
    @property
    def head(self) -> bytes | None: ...
    def __eq__(self, other: object, /) -> bool: ...
    def __hash__(self) -> int: ...

@final
class MalformedFrame:
    """Bytes a JSON or MessagePack split couldn't read.

    Attributes:
        offset: Where, as a stream offset.
        reason: What is wrong there.
    """

    def __new__(cls, offset: int, reason: str) -> Self: ...
    @property
    def offset(self) -> int: ...
    @property
    def reason(self) -> str: ...
    def __eq__(self, other: object, /) -> bool: ...
    def __hash__(self) -> int: ...

@final
class CutFrame:
    """The end of input inside a frame or an open JSON array.

    Attributes:
        len: The bytes seen of the frame that no earlier item reported.
    """

    def __new__(cls, len: int) -> Self: ...
    @property
    def len(self) -> int: ...
    def __eq__(self, other: object, /) -> bool: ...
    def __hash__(self) -> int: ...

@final
class Scanner:
    """Finds the frames of one stream in the chunks it is fed.

    `split` is `lf` (the default), `octet_counted` (RFC 6587 frames mixed with
    LF lines), `nul`, `json_concat`, `json_seq` (RFC 7464), `json_array` or
    `msgpack`. Every other setting is grippo's own default when None:
    `max_bytes` 1 MiB, `carriage_returns` `strip` or `keep`, `max_frame_bytes`
    16 MiB (octet counting), `strip_bom` True, `keep_head` 0. `max_depth` (64
    by default) and `max_values` (no bound) apply to `msgpack` alone: the most
    arrays and maps a value nests, and the most values it holds, itself and every
    item of every array and map in it, counted as each array or map opens. A
    value past either is malformed and the rest of the stream is dropped. A
    scanner reads UTF-8 only, so `encoding` other than `utf8` raises ValueError.
    """

    def __new__(
        cls,
        split: _Split | None = None,
        *,
        max_bytes: int | None = None,
        carriage_returns: Literal["strip", "keep"] | None = None,
        max_frame_bytes: int | None = None,
        strip_bom: bool | None = None,
        encoding: Literal["utf8"] | None = None,
        keep_head: int | None = None,
        max_depth: int | None = None,
        max_values: int | None = None,
    ) -> Self:
        """Build a scanner for one stream.

        Raises:
            ValueError: For a split, a setting or an encoding grippo lacks.
        """

    def feed(self, chunk: _Bytes, eof: bool = False) -> list[_StreamItem]:
        """Return the items `chunk`, the next bytes of the stream, finishes.

        A record is `bytes`. A frame over `max_bytes`, bytes that don't frame and
        the end of input inside a frame are an `OversizeFrame`, `MalformedFrame`
        and `CutFrame`. `eof` says no bytes follow, so a last record with no
        delimiter is returned.

        Raises:
            TypeError: For a chunk that is not bytes, bytearray or str.
        """

    @property
    def consumed(self) -> int:
        """Return the stream bytes dropped so far."""

    @property
    def held(self) -> int:
        """Return the bytes held of a frame whose end hasn't arrived."""

    @property
    def discarding(self) -> bool:
        """Return True while the scanner drops an oversize frame."""

@final
class Writer:
    """Frames records for one stream's split, the scanner's mirror.

    The settings are the scanner's. A record a scanner with the same settings
    wouldn't read back as itself is refused.
    """

    def __new__(
        cls,
        split: _Split | None = None,
        *,
        max_bytes: int | None = None,
        carriage_returns: Literal["strip", "keep"] | None = None,
        max_frame_bytes: int | None = None,
        strip_bom: bool | None = None,
        encoding: Literal["utf8"] | None = None,
        keep_head: int | None = None,
        max_depth: int | None = None,
        max_values: int | None = None,
    ) -> Self:
        """Build a writer.

        Raises:
            ValueError: For a split, a setting or an encoding grippo lacks.
        """

    def frame(self, record: _Bytes) -> bytes:
        """Return `record` framed, as the bytes to write.

        Raises:
            WriteError: For a record that wouldn't read back as itself.
            TypeError: For a record that is not bytes, bytearray or str.
        """

    def finish(self) -> bytes:
        """Return the bytes that end the stream, and ready the writer for a new one."""

@final
class Frames:
    """The frames of a file object, one at a time."""

    def __iter__(self) -> Self: ...
    def __next__(self) -> _StreamItem: ...
    def rest(self) -> list[_StreamItem]: ...

def frames(
    source: _Reader,
    split: _Split | None = None,
    *,
    max_bytes: int | None = None,
    carriage_returns: Literal["strip", "keep"] | None = None,
    max_frame_bytes: int | None = None,
    strip_bom: bool | None = None,
    encoding: Literal["utf8", "utf16le", "utf16be", "bom"] | None = None,
    keep_head: int | None = None,
    max_depth: int | None = None,
    max_values: int | None = None,
) -> Frames:
    """Return the frames of `source`, a file object read in 64 KiB chunks.

    The items are those of `Scanner.feed`. A non-UTF-8 `encoding` is decoded
    before the split, so offsets and lengths count the UTF-8 text. A source that
    raises from `read()` raises from the next item, and the next item reads again.

    Raises:
        ValueError: For a split or a setting grippo lacks.
        TypeError: For a source with no `read` method, or one that returns
            something other than `bytes` or `str`. A `str` needs a UTF-8 `encoding`.
        BlockingIOError: From an item, for a `read()` that gave `None`.
    """

def write_frames(
    records: Iterable[_Bytes],
    file: _Writer,
    split: _Split | None = None,
    *,
    max_bytes: int | None = None,
    carriage_returns: Literal["strip", "keep"] | None = None,
    max_frame_bytes: int | None = None,
    strip_bom: bool | None = None,
    encoding: Literal["utf8"] | None = None,
    keep_head: int | None = None,
    max_depth: int | None = None,
    max_values: int | None = None,
) -> None:
    """Write `records` to `file`, each framed for the split, then end the stream and flush.

    Raises:
        WriteError: For a record the split can't hold, with the records before it written.
    """

@final
class Frame:
    """One record a framer made, with what it sits inside.

    Attributes:
        bytes: The record's bytes.
        context: What the record sits inside, by name: an OTLP record's
            `resource` and `scope` as the bytes the framing read them as.
            Empty for every other framing.
    """

    def __new__(cls, bytes: _Raw, context: dict[str, _Raw] | None = None) -> Self: ...
    @property
    def bytes(self) -> _Raw: ...
    @property
    def context(self) -> dict[str, _Raw]: ...

@final
class FrameState:
    """What a framing plan keeps between one source's inputs."""

    def __new__(cls) -> Self: ...

@final
class FramingPlan:
    """A framing config built once and shared, with a `FrameState` for each source.

    `config` is a dict with a `kind`: `none` (with `trim_cr`), `json_array`,
    `otlp_json`, `auto`, `otlp_protobuf`, `w3c`, `multi_line` (`continuation`,
    `start`, `max_lines`, `max_bytes`, `timeout_ms`), `stream` (the `Scanner`
    settings, `encoding` included), `container` (`format`, `max_bytes`,
    `timeout_ms`) or `json_pointer` (`pointer`, and `require_array` to raise for a
    document with nothing at the pointer or a value there that isn't an array).
    """

    def __new__(
        cls,
        config: Mapping[str, object],
        *,
        max_records: int | None = None,
        max_groups: int | None = None,
    ) -> Self:
        """Build a plan.

        `max_records` bounds the records one input of a whole-document framing makes, and
        `max_groups` the OTLP resources and scopes one export holds.

        Raises:
            ValueError: For a config with an unknown key or kind, a bound set to 0, a
                multi-line `start` regex that doesn't build, or octet counting or
                MessagePack over an encoding other than `utf8`.
        """

    @property
    def config(self) -> dict[str, object]: ...
    @property
    def max_records(self) -> int: ...
    @property
    def max_groups(self) -> int: ...
    def frame(
        self,
        input: _Bytes,
        state: FrameState | None = None,
        *,
        now: float | None = None,
    ) -> list[Frame]:
        """Return the records `input` finishes.

        `state` is what the framing keeps between one source's inputs, and None
        frames the input alone. `now` is when the input arrived, in seconds on a
        clock that never goes back, such as `time.monotonic()`, None for the
        real time. Use one or the other for a state.

        Raises:
            FrameError: For input that doesn't fit the framing, a record over its
                cap, or a document of too many records. Its `frames` holds the
                records made, and a stream framing still frames the input past a
                bad record.
        """

    def frame_bytes(
        self,
        input: _Bytes,
        state: FrameState | None = None,
        *,
        now: float | None = None,
    ) -> list[bytes]:
        """Return `frame`'s records as `bytes`, with no context and no `Frame` for each.

        The error is the same `FrameError`, with `bytes` in its `frames`.
        """

    def flush(self, state: FrameState, *, now: float | None = None) -> list[Frame]:
        """Return the records held past their wait, when `now` is `timeout_ms` after their last line."""

    def finish(self, state: FrameState) -> list[Frame]:
        """Return every record the framing holds, at the end of a stream.

        `state` then starts a new stream.

        Raises:
            FrameError: For a stream that ended inside a frame, or a last record
                over `max_bytes`, with the records released on `frames`.
        """

@final
class Charset:
    """An encoding text can be read in, by the WHATWG Encoding Standard's name."""

    UTF_8: Charset
    UTF_16LE: Charset
    UTF_16BE: Charset

    @staticmethod
    def for_label(label: str) -> Charset | None:
        """Return the charset the standard gives `label`, or None.

        Case and surrounding ASCII whitespace are ignored, so `latin1` and
        `iso-8859-1` are `windows-1252`.
        """

    @staticmethod
    def for_bom(data: _Bytes) -> tuple[Charset, int] | None:
        """Return the charset a byte order mark names and the bytes it takes, or None."""

    @property
    def name(self) -> str:
        """Return the standard's name for it, such as `windows-1252` or `UTF-16LE`."""

    def __eq__(self, other: object, /) -> bool: ...
    def __hash__(self) -> int: ...

@final
class Transcoder:
    """A decoder fed one chunk at a time, holding what a chunk end cuts."""

    def __new__(
        cls,
        charset: Charset | str,
        *,
        on_malformed: Literal["replace", "reject"] = "replace",
    ) -> Self:
        """Build a transcoder for `charset`, a `Charset` or a label such as `windows-1252`.

        A byte order mark at the start that names `charset` is dropped. With
        `on_malformed="replace"` each bad sequence is U+FFFD, with `reject` it raises.

        Raises:
            ValueError: For a label the standard doesn't list.
        """

    @staticmethod
    def sniffing(
        *, on_malformed: Literal["replace", "reject"] = "replace"
    ) -> Transcoder:
        """Return a transcoder that reads UTF-8, or the charset a byte order mark names."""

    @property
    def charset(self) -> Charset:
        """Return the charset in use."""

    def push(self, chunk: _Bytes, last: bool = False) -> str:
        """Return `chunk` decoded to text, `last` marking the final chunk.

        Raises:
            TranscodeError: Under `reject` for bytes that aren't valid in the charset,
                and for a chunk pushed after the last or after an error. Its `partial`
                holds the text decoded before the bad bytes.
        """

@final
class Decoder:
    """A decoding layer, built once and shared."""

    def __new__(
        cls,
        name: str,
        *,
        max_bytes: int | None = None,
        skip_whitespace: bool | None = None,
        charset: str | None = None,
        prefix: str | None = None,
        escaped: Literal["controls", "controls_and_high"] | None = None,
    ) -> Self:
        """Build the decoder `name` registers.

        The names are `base64`, `base64url`, `hex`, `gzip`, `zlib`, `snappy`,
        `snappy_raw`, `utf8`, `utf16le`, `utf16be`, `rsyslog` and
        `charset:<label>`, such as `charset:windows-1252`. A name after a colon,
        such as `gzip:big`, labels the decoder. `max_bytes` caps the output
        (16 MiB when None). `skip_whitespace` is for base64 and `charset` for
        `charset`, and `prefix` (one ASCII character, `#` when None) and
        `escaped` for rsyslog.

        Raises:
            ValueError: For a name this build lacks, a setting for another codec, a
                charset label the standard doesn't list, or a `max_bytes` of 0.
        """

    @staticmethod
    def stock() -> list[Decoder]:
        """Return a decoder for each codec this build has, under its stock name."""

    def decode(self, data: _Bytes) -> bytes:
        """Return `data` decoded.

        Raises:
            DecodeError: For bytes that aren't the codec's, or that decode to more
                than `max_bytes`.
        """

    @property
    def name(self) -> str: ...
    @property
    def codec(self) -> str: ...
    @property
    def max_bytes(self) -> int: ...

DECODE_MAX_BYTES: int
SYSLOG_FACILITIES: tuple[str, ...]
SYSLOG_SEVERITIES: tuple[str, ...]
SYSLOG_MAX_PRI: int

_ParseStatus: TypeAlias = Literal[
    "parsed", "fallback", "depth_limit", "truncated", "rejected"
]

def missing_feature(name: str) -> str | None:
    """Return the grippo feature a build left out that format `name` needs, or `None`."""

def valid_parser_name(name: str) -> bool:
    """Return `True` for `format` or `format:instance`, each in lower case."""

def syslog_facility_name(code: int) -> str | None:
    """Return the facility name for a code, or `None` past 23."""

def syslog_severity_name(code: int) -> str | None:
    """Return the severity name for a code, or `None` past 7."""

def syslog_severity_word(code: int) -> str | None:
    """Return the long severity word for a code, such as `informational`, or `None`."""

def syslog_facility_code(name: str) -> int | None:
    """Return the code for a facility name, exact and lower case, or `None`."""

def syslog_severity_code(name: str) -> int | None:
    """Return the code for a severity name, exact and lower case, or `None`."""

def syslog_split_pri(pri: int) -> tuple[int, int]:
    """Return the `(facility, severity)` a PRI holds.

    Raises:
        ValueError: For a PRI past 191.
        OverflowError: For a value that isn't a 16-bit unsigned integer.
    """

def syslog_join_pri(facility: int, severity: int) -> int:
    """Return the PRI for a facility and a severity.

    Raises:
        ValueError: For a facility past 23 or a severity past 7.
    """

def access_nginx(format: str) -> FormatParser:
    """Return a parser for an nginx `log_format`.

    Raises:
        ValueError: For a format that doesn't translate.
    """

def access_apache(format: str) -> FormatParser:
    """Return a parser for an Apache `LogFormat`.

    Raises:
        ValueError: For a directive grippo doesn't read.
    """

def format_parser(
    name: str,
    settings: Mapping[str, object] | None = None,
    *,
    formats: Formats | None = None,
) -> FormatParser:
    """Return the parser `name` from `formats`, or the stock ones, built with `settings`.

    Raises:
        ResolveError: For a name the registry lacks or settings it rejects.
    """

@final
class Formats:
    """The parsers a `ParsePlan` resolves a chain's names to."""

    @staticmethod
    def stock() -> Formats:
        """Return every parser this build has, `auto` choosing from them in grippo's order."""

    @staticmethod
    def empty() -> Formats:
        """Return a registry with no parser."""

    def formats(self) -> list[str]:
        """Return every format name held, sorted."""

    def parser(
        self, name: str, settings: Mapping[str, object] | None = None
    ) -> FormatParser:
        """Return the parser `name`, built with `settings` when it takes any.

        Raises:
            ResolveError: For a name this registry lacks or settings it rejects.
        """

    def register(
        self,
        name: str,
        parse: Callable[[bytes], Mapping[str, object] | None],
        *,
        detect: Iterable[str | bytes] | None = None,
    ) -> None:
        """Add a parser written in Python under `name`, replacing what the name held.

        `parse` takes the record as `bytes` and returns a mapping of field name
        to `str`, `bytes`, `int`, `float`, `bool`, `list` or `dict`, or `None`
        where the record isn't its format. A `None` value writes no field, and
        an exception becomes a `ParseError` of kind `other`. `detect` lists the
        literals a record starts with: a record that opens with none is skipped
        without calling `parse`, and `auto` picks the parser by them. With none
        the parser runs only where a chain names it.

        Every call takes the GIL, so a chain that runs it is as slow as the
        callable and runs one record at a time. That cost is the caller's choice.

        Raises:
            ResolveError: For a bad name, or one `auto` detects that this parser
                can't replace.
            TypeError: For a `parse` that isn't callable.
        """

    def register_factory(
        self,
        format: str,
        factory: Callable[
            [dict[str, object] | None], Callable[[bytes], Mapping[str, object] | None]
        ],
    ) -> None:
        """Build every parser of `format` with `factory`, replacing what it held.

        `factory` takes the settings as a `dict`, or `None` for a name with no
        settings, and returns a callable as `register` takes. Every call of the
        parsers it builds takes the GIL.

        Raises:
            ResolveError: For a name that isn't a format.
            TypeError: For a `factory` that isn't callable.
        """

    def __contains__(self, name: str, /) -> bool: ...
    def __len__(self) -> int: ...

@final
class ParseResult:
    """What one record parsed to.

    A record no parser took is `status == "fallback"` with no `fields`, so a
    miss is a result and never an exception.
    """

    @property
    def status(self) -> _ParseStatus:
        """How the parse ended."""

    @property
    def fields(self) -> dict[str, _FieldValue]:
        """Every field by its full name, the first value of a name written twice.

        A value is typed by what the parser read it as: `int`, `float` and
        `bool` as such, a JSON value as the `list` or `dict` it is, and
        anything else `str`. A number out of range for its kind, a bool that
        isn't `true` or `false` and text that isn't UTF-8 stay as written
        (`str` or `bytes`).
        """

    @property
    def error(self) -> ParseError | None:
        """The parser error behind the status, or `None`."""

    @property
    def layers(self) -> int:
        """How many parsers took an input and kept their fields."""

    @property
    def rest(self) -> tuple[int, int] | None:
        """`(start, end)` in the record, as `str` indices for a `str`, of the input left unparsed."""

    @property
    def format(self) -> str | None:
        """The stock name of the parser that took the record, `cef` for one named `arcsight`."""

    @property
    def instance(self) -> str | None:
        """The name that parser was configured under in the plan."""

    @property
    def missed(self) -> bool:
        """`True` when no parser took the record and it was left as written."""

    def items(self) -> list[tuple[str, _FieldValue]]:
        """Return every field in write order, a repeated name once for each value."""

@final
class ParsePlan:
    """A chain of parsers compiled once, such as `syslog > cef > field("msg"):xml`."""

    def __new__(
        cls,
        chain: str,
        settings: Mapping[str, Mapping[str, object]] | None = None,
        *,
        formats: Formats | None = None,
        fallback: str | None = None,
        max_depth: int | None = None,
        max_invocations: int | None = None,
        detect_bodies: bool | None = None,
        name: str | None = None,
        candidates: Sequence[str] | None = None,
    ) -> Self:
        """Compile `chain`, with `settings` keyed by each parser's exact name.

        The keywords are grippo's `ParseConfig` keys, `None` leaving a key at
        its default: `fallback` is `raw`, `reject` or a parser name,
        `max_depth` is 1 to 64, `max_invocations` 1 to 65536 and `candidates`
        what `auto` detects.

        Raises:
            ChainError: For a string that isn't a chain.
            ResolveError: For a name `formats` lacks or settings it rejects.
            PlanError: For a chain that can't run as written.
        """

    @staticmethod
    def from_config(
        config: Mapping[str, object], *, formats: Formats | None = None
    ) -> ParsePlan:
        """Compile a `ParseConfig` held as a `dict`, framing keys included.

        Raises:
            PlanError: As the constructor, and for a key grippo doesn't know.
        """

    @property
    def detects(self) -> bool:
        """`True` when a hop detects its parser with `auto` or `auto*`."""

    def parse(self, data: bytes | str) -> ParseResult:
        """Parse one record.

        Releases the GIL for a record of 4 KiB or more.

        Raises:
            TypeError: For a record that is neither `bytes` nor `str`.
        """

    def parse_many(self, records: Iterable[bytes | str]) -> list[ParseResult]:
        """Parse each record, in order."""

    def parse_traced(self, data: bytes | str) -> tuple[ParseResult, list[TraceStep]]:
        """Parse one record and say what each hop did with it."""

    def frame(
        self,
        input: bytes | bytearray | str,
        state: FrameState | None = None,
        *,
        now: float | None = None,
    ) -> list[Frame]:
        """Return the records `input` finishes under the plan's framing, to hand to `parse`.

        `state` is what the framing keeps between one source's inputs, and None
        frames the input alone. `now` is when the input arrived, in seconds on a
        clock that never goes back, None for the real time.

        Raises:
            FrameError: For input the framing can't split, with the records made
                before it on `frames`.
        """

    def flush(self, state: FrameState, *, now: float | None = None) -> list[Frame]:
        """Return the records held past their wait, when `now` is `timeout_ms` after their last line."""

    def finish(self, state: FrameState) -> list[Frame]:
        """Return every record the framing holds, at the end of a stream.

        `state` then starts a new stream.

        Raises:
            FrameError: For a stream that ended inside a frame, with the records
                released on `frames`.
        """

    def parse_json(
        self, data: bytes | str, *, reading: Literal["exact", "cel"] = "exact"
    ) -> str:
        """Parse one record and return its fields as nested JSON text.

        A name with dots nests and a name written twice is a list. With
        `exact` a long integer keeps its digits and `-0` its spelling, and
        with `cel` a number is the double CEL reads.

        Raises:
            ValueError: For names that can't make one JSON record, or a bad `reading`.
        """

@final
class FormatParser:
    """One format parser, run on its own with no chain."""

    @property
    def name(self) -> str:
        """The parser's registry name, such as `syslog` or `kv:app`."""

    @property
    def tier(self) -> str:
        """The slowest tier anything in this parser runs on."""

    def parse(self, data: bytes | str) -> dict[str, _FieldValue] | None:
        """Return the fields of `data`, or `None` where it isn't this format.

        Raises:
            ParseError: For a record that is this format and broken.
            ValueError: For a decoder, which hands on bytes and writes no field.
        """

@final
class CsvReader:
    """One CSV stream fed in chunks, a record held across a chunk end."""

    def __new__(cls, config: Mapping[str, object] | None = None) -> Self:
        """Build a reader from grippo's `CsvConfig` as a `dict`, `None` for the defaults.

        Raises:
            ValueError: For a config that doesn't build.
        """

    def feed(self, chunk: bytes, *, last: bool = False) -> list[dict[str, _FieldValue]]:
        """Return the records `chunk` finishes, each named by the header.

        With `last` the record held at the stream's end is read too and the
        next chunk starts a new stream.

        Raises:
            ParseError: For a record over `max_bytes`, one that doesn't read,
                or a stream whose rows take more than 1 KiB of column names a
                byte of it, past the first MiB of names. The call's records are
                dropped.
        """

@final
class PrometheusReader:
    """One Prometheus text stream, which keeps the family its directives named."""

    def __new__(cls) -> Self: ...
    @property
    def family(self) -> dict[str, str | None] | None:
        """The family the last directive named, as `name`, `type`, `help` and `unit`."""

    def line(self, line: bytes | str) -> dict[str, _FieldValue] | None:
        """Return a sample's fields, or `None` for a comment or a directive.

        Raises:
            ParseError: For a broken line.
        """

    def sample(self, line: bytes | str) -> PrometheusSample | None:
        """Return a sample as a `PrometheusSample`, or `None` for a comment or a directive.

        The labels keep the line's order and a repeated label repeats.

        Raises:
            ParseError: For a broken line.
        """

def kv_pairs(
    line: str, settings: Mapping[str, object] | None = None
) -> list[tuple[str, str]]:
    """Return the pairs of `line` as `kv` reads it, each a key and a value.

    The quotes and escapes are undone, and a bare key under `standalone` has the
    value `true`. `settings` is grippo's `KvConfig` as a `dict`, `None` for the
    defaults. `{"reading": "elasticsearch", "pair": ",", "separator": "="}` reads
    as the Elasticsearch `kv` processor does, with no quotes. There `strip_brackets`
    takes brackets and quotes off a value's ends, and `pair_pattern` and
    `separator_pattern` take its Java regexes.

    Raises:
        ValueError: For settings that don't build.
        ParseError: For a line that doesn't read.
    """

def http_body_format(content_type: bytes | str) -> str | None:
    """Return the stock format that reads a body of media type `content_type`, or `None`.

    `application/json; charset=utf-8` is `ndjson`, and `+json` and `+xml` types read as JSON and XML.
    """

def msgpack_looks_like(data: bytes) -> bool:
    """Return whether `data` opens as a MessagePack map or array and isn't UTF-8 text.

    It is a sniff for choosing a decoder, and `auto` never picks `msgpack`. The first byte is 0x80
    to 0x9f or 0xdc to 0xdf, and a 0xdc to 0xdf lead is text when the bytes are UTF-8. The
    `msgpack` parser reads a map or an array, and an array's elements by index: `[0]`, `[1].k`.
    """

@final
class W3cReader:
    """One W3C extended log file, which keeps the names of its last `#Fields:` line."""

    def __new__(cls, names: Sequence[str] | None = None) -> Self:
        """Build a reader that reads by `names` until a `#Fields:` line replaces them.

        Names don't say IIS wrote a file, so a new reader of an IIS file takes its `#Software:`
        and `#Fields:` lines instead.
        """

    @property
    def names(self) -> list[str] | None:
        """The names the last `#Fields:` line gave, or `None` before one."""

    def line(self, line: bytes | str) -> dict[str, _FieldValue] | None:
        """Return a record's fields, or `None` for a directive.

        Raises:
            ParseError: For a record before any names or with the wrong number of values.
        """
