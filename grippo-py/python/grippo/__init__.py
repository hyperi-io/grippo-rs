#  Project:   grippo
#  File:      grippo-py/python/grippo/__init__.py
#  Purpose:   Re-export the compiled binding and its exceptions
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Grok, regex, CEL and scrubbing on typed primitives.

Up to 9 times faster than the stock Rust regex.
"""

import importlib.metadata as _metadata

from grippo._errors import GrippoError, PanicError, Refusal
from grippo._rows import Count, RuleId, Skipped, StandIn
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
    rule_token,
    url_passwords,
    url_userinfos,
)

# Left out of `__all__`, so `from grippo import *` doesn't replace the
# importer's own.
__version__ = _metadata.version("grippo")

__all__ = [
    "FIELD_NAMES",
    "FIELD_RULE",
    "HASH_ALGORITHM",
    "MASK_VALUE",
    "PII_REGIONS",
    "PII_RULES",
    "SENSITIVE_FIELDS",
    "Call",
    "Count",
    "Field",
    "GrippoError",
    "LiteralSet",
    "Names",
    "Outcome",
    "PanicError",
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
    "is_credential_name",
    "known_rules",
    "mask_text",
    "mask_url_userinfo",
    "names",
    "rule_token",
    "url_passwords",
    "url_userinfos",
]
