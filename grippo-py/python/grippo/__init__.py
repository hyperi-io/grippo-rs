#  Project:   grippo
#  File:      grippo-py/python/grippo/__init__.py
#  Purpose:   Re-export the compiled binding and its exceptions
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Bring the fastest Rust Grok, regex, CEL and scrubbing to Python."""

import sys

# A type checker reads this name as true, and `typing` costs a small import its time.
TYPE_CHECKING = False

if TYPE_CHECKING:
    from grippo import (
        charset,
        compose,
        convert,
        cost,
        decode,
        domain,
        expr,
        format,
        fp,
        framing,
        grok,
        html,
        ip,
        json,
        number,
        path,
        record,
        text,
        time,
        ua,
        uri,
        windows,
        xml,
    )
    from grippo import re as re
    from grippo import regex as regex
    from grippo import score as score
    from grippo._errors import BacktrackLimitError, GrippoError, PanicError, Refusal
    from grippo._formats import (
        ChainError,
        ParseError,
        PlanError,
        ResolveError,
        TraceStep,
    )
    from grippo._grippo import (
        BUNDLED_CONFIG,
        DECODE_MAX_BYTES,
        FIELD_NAMES,
        FIELD_RULE,
        FIELDS,
        GITLEAKS_CONFIG,
        HASH_ALGORITHM,
        MASK_VALUE,
        MAX_FIELDS,
        MAX_SET_FIELDS,
        MIN_HASH_KEY,
        PII_REGIONS,
        PII_RULES,
        SENSITIVE_FIELDS,
        Call,
        CredentialMatcher,
        Field,
        FormatParser,
        Formats,
        GlobMatcher,
        LiteralSet,
        Match,
        Names,
        Outcome,
        ParsePlan,
        ParseResult,
        PathSet,
        Program,
        ProgramSet,
        Report,
        Scrubber,
        ScrubRules,
        Signature,
        SignatureSet,
        StrMatcher,
        StrMatcherSet,
        ValueProgram,
        _detached_calls,  # noqa: F401 -- private, read by the tests
        is_credential_name,
        known_rules,
        mask_text,
        mask_url_userinfo,
        missing_feature,
        names,
        normalised_number,
        read_path,
        rule_token,
        url_passwords,
        url_userinfos,
        valid_parser_name,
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
    from grippo._regex import Dialect, Tier, TierCounts
    from grippo._rows import Count, Finding, RuleId, Skipped, StandIn

    __version__: str

__all__ = [
    "BUNDLED_CONFIG",
    "COMPOSITE",
    "DECODE_MAX_BYTES",
    "FIELDS",
    "FIELD_NAMES",
    "FIELD_RULE",
    "GITLEAKS_CONFIG",
    "HASH_ALGORITHM",
    "MASK_VALUE",
    "MAX_FIELDS",
    "MAX_SET_FIELDS",
    "MIN_HASH_KEY",
    "MISSING",
    "NULL",
    "PII_REGIONS",
    "PII_RULES",
    "SENSITIVE_FIELDS",
    "BacktrackLimitError",
    "Call",
    "ChainError",
    "Count",
    "CredentialMatcher",
    "Dialect",
    "Field",
    "Finding",
    "FormatParser",
    "Formats",
    "Found",
    "GlobMatcher",
    "GrippoError",
    "LiteralSet",
    "Marker",
    "Match",
    "Names",
    "NumberText",
    "Outcome",
    "PanicError",
    "ParseError",
    "ParsePlan",
    "ParseResult",
    "PathSet",
    "PlanError",
    "Program",
    "ProgramSet",
    "Refusal",
    "Report",
    "ResolveError",
    "RuleId",
    "ScrubRules",
    "Scrubber",
    "Signature",
    "SignatureSet",
    "Skipped",
    "StandIn",
    "StrMatcher",
    "StrMatcherSet",
    "Tier",
    "TierCounts",
    "TraceStep",
    "ValueProgram",
    "charset",
    "compose",
    "convert",
    "cost",
    "decode",
    "domain",
    "expr",
    "format",
    "fp",
    "framing",
    "grok",
    "html",
    "ip",
    "is_credential_name",
    "json",
    "known_rules",
    "mask_text",
    "mask_url_userinfo",
    "missing_feature",
    "names",
    "normalised_number",
    "number",
    "parse_path",
    "path",
    "present_text",
    "read_path",
    "record",
    "rule_token",
    "text",
    "time",
    "ua",
    "uri",
    "url_passwords",
    "url_userinfos",
    "valid_parser_name",
    "windows",
    "xml",
]


def _warn_without_avx2(features: str) -> None:
    """Say why the x86_64 Linux wheel is about to crash on a CPU without AVX2."""
    try:
        with open(features, encoding="ascii") as file:
            listed = file.read()
    except OSError:
        return
    # The kernel lists a CPU's features by number, and 0125 is AVX2.
    if ":x86," in listed and ",0125," not in listed:
        from warnings import warn

        warn(
            "grippo's x86_64 Linux wheel needs a CPU with AVX2 and this one has none, so a "
            "call can crash Python with an illegal instruction. On a virtual machine, choose "
            "a CPU model that has it, such as x86-64-v3.",
            RuntimeWarning,
            # Past this file, to the import of grippo.
            stacklevel=3,
        )


# The musl wheel is built for any x86_64 CPU, so only the glibc one needs AVX2.
if getattr(sys.implementation, "_multiarch", "") == "x86_64-linux-gnu":
    _warn_without_avx2("/sys/devices/system/cpu/modalias")

if not TYPE_CHECKING:
    # Where a name that isn't a module comes from, the first that has it.
    _HOMES = ("_grippo", "_errors", "_formats", "_paths", "_regex", "_rows")
    # Out of `__all__`, as `import *` would replace the caller's `re`, `regex` or `score`.
    _BY_NAME = ("re", "regex", "score")

    def __getattr__(name):
        """Import `name` the first time it is asked for, so one module costs only its own."""
        from importlib import import_module

        if name == "__version__":
            from importlib.metadata import version

            value = version("grippo")
        elif name in __all__ or name in _BY_NAME or name == "_detached_calls":
            try:
                value = import_module(f"grippo.{name}")
            except ModuleNotFoundError as error:
                if error.name != f"grippo.{name}":
                    raise
                homes = (import_module(f"grippo.{home}") for home in _HOMES)
                value = next(
                    getattr(home, name) for home in homes if hasattr(home, name)
                )
        else:
            raise AttributeError(f"module 'grippo' has no attribute {name!r}")
        globals()[name] = value
        return value

    def __dir__():
        from importlib.util import find_spec

        # `grippo.regex` imports nowhere the `regex` package isn't installed.
        absent = "regex" if find_spec("regex") is None else None
        named = [name for name in _BY_NAME if name != absent]
        return [*__all__, *named, "__version__"]
