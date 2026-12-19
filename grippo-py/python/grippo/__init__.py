#  Project:   grippo
#  File:      grippo-py/python/grippo/__init__.py
#  Purpose:   Re-export the compiled binding and its exceptions
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Bring the fastest Rust Grok, regex, CEL and scrubbing to Python."""

import importlib.metadata as _metadata

from grippo import compose, convert, cost, domain, expr, fp, grok, html, ip, json, number, path, record, time, ua, uri, windows
from grippo._errors import GrippoError, PanicError, Refusal
from grippo._grippo import (
    FIELD_NAMES,
    FIELD_RULE,
    HASH_ALGORITHM,
    MASK_VALUE,
    PII_REGIONS,
    PII_RULES,
    SENSITIVE_FIELDS,
    Call,
    Field,
    LiteralSet,
    Names,
    Outcome,
    PathSet,
    Program,
    ProgramSet,
    Report,
    Scrubber,
    ScrubRules,
    StrMatcher,
    ValueProgram,
    _detached_calls,  # noqa: F401 -- private, read by the tests
    is_credential_name,
    known_rules,
    mask_text,
    mask_url_userinfo,
    names,
    normalised_number,
    read_path,
    rule_token,
    url_passwords,
    url_userinfos,
)
from grippo._paths import (
    COMPOSITE,
    MISSING,
    NULL,
    Found,
    Marker,
    NumberText,
    parse_path,
    present_text,
)
from grippo._rows import Count, RuleId, Skipped, StandIn

# Left out of `__all__`, so `from grippo import *` doesn't replace the
# importer's own.
__version__ = _metadata.version("grippo")

__all__ = [
    "COMPOSITE",
    "FIELD_NAMES",
    "FIELD_RULE",
    "HASH_ALGORITHM",
    "MASK_VALUE",
    "MISSING",
    "NULL",
    "PII_REGIONS",
    "PII_RULES",
    "SENSITIVE_FIELDS",
    "Call",
    "Count",
    "Field",
    "Found",
    "GrippoError",
    "LiteralSet",
    "Marker",
    "Names",
    "NumberText",
    "Outcome",
    "PanicError",
    "PathSet",
    "Program",
    "ProgramSet",
    "Refusal",
    "Report",
    "RuleId",
    "ScrubRules",
    "Scrubber",
    "Skipped",
    "StandIn",
    "StrMatcher",
    "ValueProgram",
    "convert",
    "domain",
    "expr",
    "html",
    "ip",
    "cost",
    "fp",
    "compose",
    "grok",
    "is_credential_name",
    "json",
    "known_rules",
    "mask_text",
    "mask_url_userinfo",
    "names",
    "normalised_number",
    "number",
    "parse_path",
    "path",
    "present_text",
    "read_path",
    "record",
    "rule_token",
    "ua",
    "uri",
    "time",
    "url_passwords",
    "url_userinfos",
    "windows",
]
