#  Project:   grippo
#  File:      grippo-py/python/grippo/format/__init__.py
#  Purpose:   One format parser on its own, and the readers that keep a stream's state
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Each format grippo reads, run on its own with no chain.

`parse` reads one record as one format, `parser` builds that parser once, and
`grippo.ParsePlan` chains several. `syslog` and `access` hold what only they
have.
"""

from collections.abc import Mapping
from typing import TYPE_CHECKING

from grippo import _grippo
from grippo._grippo import (
    CsvReader,
    FormatParser,
    PrometheusReader,
    W3cReader,
    kv_pairs,
    msgpack_looks_like,
)
from grippo._rows import PrometheusSample
from grippo.format import access, http, syslog

if TYPE_CHECKING:
    from grippo._grippo import _FieldValue


def parse(
    name: str, data: bytes | str, settings: Mapping[str, object] | None = None
) -> "dict[str, _FieldValue] | None":
    """Return the fields of `data` read as the format `name`, or `None`.

    `None` means `data` isn't that format. The parser is built on each call,
    so build it once with `parser` to read many records.

    Raises:
        ResolveError: For a format this build lacks or settings it rejects.
        ParseError: For a record that is the format and broken.
        TypeError: For a record that is neither `bytes` nor `str`.
        ValueError: For a decoder such as `base64`, which writes no field.
    """
    return _grippo.format_parser(name, settings).parse(data)


def parser(name: str, settings: Mapping[str, object] | None = None) -> FormatParser:
    """Return the format parser `name`, built with `settings` when it takes any.

    Raises:
        ResolveError: For a format this build lacks or settings it rejects.
    """
    return _grippo.format_parser(name, settings)


__all__ = [
    "CsvReader",
    "FormatParser",
    "PrometheusReader",
    "PrometheusSample",
    "W3cReader",
    "access",
    "http",
    "kv_pairs",
    "msgpack_looks_like",
    "parse",
    "parser",
    "syslog",
]
