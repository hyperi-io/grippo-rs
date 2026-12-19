#  Project:   grippo
#  File:      grippo-py/python/grippo/format/syslog.py
#  Purpose:   Syslog's PRI, facility and severity tables
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Syslog's facility and severity codes (RFC 5424, Section 6.2.1) and the PRI they make."""

from collections.abc import Mapping

from grippo import _grippo
from grippo._grippo import (
    SYSLOG_FACILITIES as FACILITIES,
    SYSLOG_MAX_PRI as MAX_PRI,
    SYSLOG_SEVERITIES as SEVERITIES,
    syslog_facility_code as facility_code,
    syslog_facility_name as facility_name,
    syslog_join_pri as join_pri,
    syslog_severity_code as severity_code,
    syslog_severity_name as severity_name,
    syslog_severity_word as severity_word,
    syslog_split_pri as split_pri,
)


def parse(
    data: bytes | str, settings: Mapping[str, object] | None = None
) -> dict[str, object] | None:
    """Return the fields of a syslog line, or `None` where it isn't one.

    Raises:
        ParseError: For a line that opens as syslog and is broken.
    """
    return _grippo.format_parser("syslog", settings).parse(data)


__all__ = [
    "FACILITIES",
    "MAX_PRI",
    "SEVERITIES",
    "facility_code",
    "facility_name",
    "join_pri",
    "parse",
    "severity_code",
    "severity_name",
    "severity_word",
    "split_pri",
]
