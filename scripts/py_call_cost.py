#!/usr/bin/env python3
#  Project:   grippo
#  File:      scripts/py_call_cost.py
#  Purpose:   Count the instructions each public call of the Python binding takes
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Count the user instructions of one call to each public name in the Python binding.

    python scripts/py_call_cost.py > before.tsv
    python scripts/py_call_cost.py --against before.tsv

Each call reads a short record, so the binding's own work is most of the count.
The table keeps the lowest count of `--runs` interpreters, as where the heap
puts an object moves a count. With `--against` a row shows both counts, and the
exit code is 1 when a call takes over 1% and 10 instructions more than it did. A
public name with no row is an error. The interpreter needs grippo installed.
"""

import argparse
import ctypes
import datetime
import fcntl
import io
import itertools
import os
import platform
import struct
import subprocess
import sys
import types
import zoneinfo
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

# What a count may rise by before it is a loss.
MOST_RISE = 0.01
LEAST_RISE = 10

RECORD = '{"user":{"name":"ann","id":42},"ip":"10.1.2.3","ok":true,"n":1.50}'
LINE = "ann 10.1.2.3 GET /a/b?c=1 200"
SYSLOG = "<34>Oct 11 22:14:15 host app[42]: ann logged in from 10.1.2.3"
XML = "<r><a id='1'>one</a><b>two</b></r>"
CEL = 'user.name == "ann" && n > 1.0'
STAMP = "2026-11-30T11:22:33.456Z"
AGENT = "Firefox/120.1"
AGENTS = {
    "user_agent_parsers": [{"regex": r"(Firefox)/(\d+)\.(\d+)"}],
    "os_parsers": [{"regex": r"(Firefox)/(\d+)"}],
    "device_parsers": [{"regex": r"(Firefox)", "device_replacement": "$1"}],
}

Row = tuple[Any, ...]

EVENT = {
    "status": 503,
    "host": "web-1",
    "method": "GET",
    "path": "/api/items",
    "bytes": 5123,
    "user": {"name": "ann"},
}
WIDE_EVENT = {f"field_{i}": i if i % 2 else f"value {i}" for i in range(194)} | EVENT


def plain_one(d: dict[str, Any]) -> bool:
    """Return the filter on one field, as a developer writes it."""
    return d.get("status", 0) >= 500


def plain_two(d: dict[str, Any]) -> bool:
    """Return the filter on two fields."""
    return d.get("status", 0) >= 500 and d.get("host") == "web-1"


def plain_five(d: dict[str, Any]) -> bool:
    """Return the filter on five fields."""
    return (
        d.get("status", 0) >= 500
        and d.get("host") == "web-1"
        and d.get("method") == "GET"
        and d.get("path", "").startswith("/api/")
        and d.get("bytes", 0) > 1000
    )


def plain_nested(d: dict[str, Any]) -> bool:
    """Return the filter on a nested field and a root one."""
    return d.get("user", {}).get("name") == "ann" and d.get("bytes", 0) > 1000


# Each filter as CEL and as Python.
FILTERS = {
    "one": ("status >= 500", plain_one),
    "two": ('status >= 500 && host == "web-1"', plain_two),
    "five": (
        (
            'status >= 500 && host == "web-1" && method == "GET" '
            '&& path.startsWith("/api/") && bytes > 1000'
        ),
        plain_five,
    ),
    "nested": ('user.name == "ann" && bytes > 1000', plain_nested),
}


def plain_sixteen(d: dict[str, Any]) -> bool:
    """Return the filter on sixteen fields."""
    return (
        d.get("field_0") == "value 0"
        and d.get("field_1", 0) >= 1
        and d.get("field_2") == "value 2"
        and d.get("field_3", 0) >= 3
        and d.get("field_4") == "value 4"
        and d.get("field_5", 0) >= 5
        and d.get("field_6") == "value 6"
        and d.get("field_7", 0) >= 7
        and d.get("field_8") == "value 8"
        and d.get("field_9", 0) >= 9
        and d.get("field_10") == "value 10"
        and d.get("field_11", 0) >= 11
        and d.get("field_12") == "value 12"
        and d.get("field_13", 0) >= 13
        and d.get("field_14") == "value 14"
        and d.get("field_15", 0) >= 15
    )


# `plain_sixteen` as CEL.
SIXTEEN = " && ".join(
    f"field_{i} >= {i}" if i % 2 else f'field_{i} == "value {i}"' for i in range(16)
)


def plain_matching(d: dict[str, Any]) -> list[int]:
    """Return which of `FILTERS` hold."""
    return [i for i, (_, holds) in enumerate(FILTERS.values()) if holds(d)]


def plain_value(d: dict[str, Any]) -> str:
    """Return a value chosen by one field."""
    return "high" if d.get("status", 0) >= 500 else "low"


class Instructions:
    """The user instructions of this thread, from `perf_event_open`."""

    def __init__(self) -> None:
        number = {"x86_64": 298, "aarch64": 241}.get(platform.machine())
        if platform.system() != "Linux" or number is None:
            sys.exit("the counts need perf_event_open, on Linux x86_64 or arm64")
        libc = ctypes.CDLL(None, use_errno=True)
        # A host with two kinds of core has a counter for each, which reads nothing on the other.
        kinds = Path("/sys/bus/event_source/devices").glob("cpu_*/type")
        self.fds = []
        for kind in [int(k.read_text(encoding="utf-8")) for k in kinds] or [0]:
            event = kind << 32 | 1
            attr = struct.pack("IIQQQQQ", 0, 128, event, 0, 0, 0, 0b1100001)
            fd = libc.syscall(number, attr.ljust(128, b"\0"), 0, -1, -1, 0)
            if fd < 0:
                sys.exit(f"perf_event_open: {os.strerror(ctypes.get_errno())}")
            self.fds.append(fd)

    def of(self, loops: int, call: Callable[..., Any], *args: Any) -> float:
        """Return the instructions of one `call`, with an empty call's taken off."""
        # The interpreter fits a call site to the first types it sees, so each count has its own.
        call = types.FunctionType(
            call.__code__.replace(), call.__globals__, closure=call.__closure__
        )
        empty = self.count(loops, lambda *_: None, *args)
        return (self.count(loops, call, *args) - empty) / loops

    def count(self, loops: int, call: Callable[..., Any], *args: Any) -> int:
        """Return the fewest instructions three runs of `loops` calls took."""
        best = []
        for _ in range(3):
            steps = itertools.repeat(None, loops)
            for fd in self.fds:
                fcntl.ioctl(fd, 0x2403)
                fcntl.ioctl(fd, 0x2400)
            for _ in steps:
                call(*args)
            for fd in self.fds:
                fcntl.ioctl(fd, 0x2401)
            best.append(sum(struct.unpack("Q", os.read(fd, 8))[0] for fd in self.fds))
        return min(best)


def scrub_rows(g: Any) -> Iterator[Row]:
    """Yield the scrubber's calls."""
    scrubber = g.Scrubber()
    text = "password=hunter2secret mail ann@example.com"
    _, report = scrubber.scrub_text(text)
    layered = g.LayerPlan("ndjson")
    yield from getters(report)
    yield "Report.counts", report.counts
    yield "Report.stand_ins", report.stand_ins
    yield "Scrubber.scrub_text", scrubber.scrub_text, "nothing here"
    yield "Scrubber.scrub_text_or_none", scrubber.scrub_text_or_none, "nothing here"
    yield "Scrubber.scrub_json", scrubber.scrub_json, RECORD
    yield "Scrubber.scrub_xml", scrubber.scrub_xml, XML
    yield "Scrubber.scrub_layered", scrubber.scrub_layered, layered, RECORD
    yield "Scrubber.scrub_fields", scrubber.scrub_fields, {"a": "x", "b": 1}
    yield "Scrubber.scrub_field", scrubber.scrub_field, ["a", "b"], "x"
    yield "Scrubber.scrub_argument", scrubber.scrub_argument, "--user", "x"
    yield "Scrubber.scrub_value", scrubber.scrub_value, {"a": "x", "b": 1}
    yield "Scrubber.find", scrubber.find, text
    yield "Scrubber.layers", scrubber.layers
    yield "Scrubber.memory_usage", scrubber.memory_usage
    yield "Scrubber.skipped", scrubber.skipped
    yield "Scrubber.rules", scrubber.rules
    yield "Scrubber", g.Scrubber
    rules = g.ScrubRules()
    yield "ScrubRules", g.ScrubRules
    yield "ScrubRules.policy", rules.policy
    yield "ScrubRules.skipped", rules.skipped
    yield "ScrubRules.rules", rules.rules
    yield "known_rules", g.known_rules
    yield "rule_token", g.rule_token, "aws-key"
    yield "is_credential_name", g.is_credential_name, "password"
    yield "is_credential_name extra", extra_name(g), "nino"
    yield "mask_text", g.mask_text, text
    yield "mask_url_userinfo", g.mask_url_userinfo, "http://a:b@c/"
    yield "url_passwords", g.url_passwords, "http://a:b@c/"
    yield "url_userinfos", g.url_userinfos, "http://a:b@c/"
    held = g.CredentialMatcher()
    yield "CredentialMatcher", g.CredentialMatcher, ["pin", "password"]
    yield "CredentialMatcher.matches", held.matches, "password"
    yield "CredentialMatcher.matches_value", held.matches_value, "max_tokens", "42"
    yield "CredentialMatcher.parameter_term", held.parameter_term, "Passw"
    yield "CredentialMatcher.mask_text", held.mask_text, text


def extra_name(g: Any) -> Callable[[str], bool]:
    """Return `is_credential_name` with terms of the caller's own."""
    return lambda name: g.is_credential_name(name, extra=["nino", "ssn"])


def record_rows(g: Any) -> Iterator[Row]:
    """Yield the reads of a JSON or XML record."""
    paths = ["user.name", "user.id", "n", "gone"]
    held = g.PathSet(paths)
    parsed = {"user": {"name": "ann", "id": 42}, "n": 1.5, "ok": True}
    yield "read_path", g.read_path, RECORD, ("user", "name")
    yield "normalised_number", g.normalised_number, "1.50"
    yield "PathSet", g.PathSet, paths
    yield "PathSet.read", held.read, RECORD
    yield "PathSet.read_some", held.read_some, RECORD, [0, 2]
    yield "PathSet.read_mapping", held.read_mapping, parsed
    yield "PathSet.steps", held.steps, 0
    path = g.Path.parse("a.b[0]")
    yield "Path.parse", g.Path.parse, "a.b[0]"
    yield "Path.from_keys", g.Path.from_keys, ["a", "b"]
    yield "Path.from_pointer", g.Path.from_pointer, "/a/b"
    yield "Path.whole_key_first", g.Path.whole_key_first, "a.b"
    yield "Path.steps", path.steps
    yield "Path.__eq__", path.__eq__, g.Path.parse("a.b[1]")
    yield "path_canonical", g.path_canonical, "a.b"
    yield "path_keys", g.path_keys, "a.b"
    yield "path_first_key", g.path_first_key, "a.b"
    yield "path_after_key", g.path_after_key, ".b"
    yield "path_below", g.path_below, ".b"
    yield "path_needs_quotes", g.path_needs_quotes, "a.b"
    yield "path_key_part", g.path_key_part, "a.b"
    yield "path_push_key", g.path_push_key, "a", "b"
    yield "json_depth_within", g.json_depth_within, RECORD, 8
    yield "json_is_valid", g.json_is_valid, RECORD
    yield "json_is_closed", g.json_is_closed, RECORD
    yield "json_without_bom", g.json_without_bom, RECORD
    yield "json_repeated_key", g.json_repeated_key, '{"a":1,"a":2}'
    yield "json_read_keys", g.json_read_keys, RECORD
    edit = g.Edit.set("ok", "no")
    yield "Edit.strip", g.Edit.strip, "ok"
    yield "Edit.set", g.Edit.set, "ok", "no"
    yield from getters(edit)
    yield "json_edit_keys", g.json_edit_keys, RECORD, [edit]
    yield "json_unwrap_strings", g.json_unwrap_strings, '{"a":"[1]"}', 1
    rows = g.LiteralRowSet([("user.name", "ann", "str"), ("n", "1.5", "number")])
    yield "LiteralRowSet", g.LiteralRowSet, [("a.b", "x", "text")]
    yield "LiteralRowSet.paths", rows.paths
    yield "LiteralRowSet.matching", rows.matching, RECORD
    yield "LiteralRowSet.matching mapping", rows.matching, parsed
    yield "LiteralRowSet.first", rows.first, RECORD
    yield "LiteralRowSet.matching_values", rows.matching_values, ["ann", 1.5]
    yield "LiteralRowSet.first_value", rows.first_value, ["ann", 1.5]
    yield "LiteralRowSet.rows_for", rows.rows_for, 0, "ann"
    line = g.Line("one line")
    yield "Line", g.Line, "one line"
    yield from getters(line)
    yield "Line.read", line.read, ["message"]
    plan = g.LayerPlan("ndjson")
    yield "LayerPlan", g.LayerPlan, "ndjson"
    yield from getters(plan)
    yield "LayerPlan.read", plan.read, RECORD, ["user", "name"]
    yield "LayerPlan.read_many", plan.read_many, RECORD, [["user", "name"], ["n"]]
    records = g.XmlRecords()
    xml = g.XmlPathSet(["r/a", "r/a/@id"])
    yield "XmlConfig", g.XmlConfig, {"record": "/r/a"}
    yield "XmlRecords", g.XmlRecords
    yield "XmlRecords.feed", records.feed, ""
    yield "XmlRecords.finish", xml_finish(g)
    yield "XmlPathSet", g.XmlPathSet, ["r/a", "r/a/@id"]
    yield "XmlPathSet.read", xml.read, XML
    yield "xml_to_json", g.xml_to_json, XML
    yield "xml_to_records", g.xml_to_records, XML
    yield "is_xml_media_type", g.is_xml_media_type, "text/xml"


def xml_finish(g: Any) -> Callable[[], Any]:
    """Return a document fed whole and finished."""

    def finish() -> Any:
        records = g.XmlRecords()
        records.feed(XML)
        return records.finish()

    return finish


def step_through(search: Callable[..., Any], text: str) -> int:
    """Return the matches of `text`, each searched for from the end of the last."""
    at = count = 0
    while found := search(text, at):
        at, count = found.end(), count + 1
    return count


def match_rows(g: Any) -> Iterator[Row]:
    """Yield the text searches."""
    field = g.Field("IPV4")
    yield "Field", g.Field, "IPV4"
    yield from getters(field)
    yield "Field.fp_estimate", field.fp_estimate
    yield "Field.fullmatch", field.fullmatch, "10.1.2.3"
    yield "Field.scan", field.scan, LINE, 4
    wide = f"caf\u00e9 \u20ac9 {LINE}\n" * 100
    ip, get = (wide.index(text, len(wide) // 2) for text in ("10.1.2.3", "GET"))
    if field.scan(wide, ip) != ip + 8:
        sys.exit("the wide text holds no address where it is scanned")
    yield "Field.scan in a wide text", field.scan, wide, ip
    yield "Field.find_all", field.find_all, LINE
    words = g.LiteralSet(["GET", "POST"])
    yield "LiteralSet", g.LiteralSet, ["GET", "POST"]
    yield "LiteralSet.find_all", words.find_all, LINE
    plain, grouped = g.StrMatcher("GET|POST"), g.StrMatcher(r"(?P<m>[A-Z]+) (/\S*)")
    yield "StrMatcher", g.StrMatcher, "GET|POST"
    yield from getters(grouped)
    for kind, matcher in (("", plain), (" groups", grouped)):
        yield f"StrMatcher.is_match{kind}", matcher.is_match, LINE
        yield f"StrMatcher.search{kind}", matcher.search, LINE
        yield f"StrMatcher.search pos{kind}", matcher.search, LINE, 4
        if matcher.search(wide, get).start() != get:
            sys.exit("the wide text holds no match where it is searched")
        if step_through(matcher.search, wide) != 100:
            sys.exit("the wide text does not hold 100 matches")
        yield f"StrMatcher.search pos wide{kind}", matcher.search, wide, get
        yield f"StrMatcher.search steps wide{kind}", step_through, matcher.search, wide
        yield f"StrMatcher.match{kind}", matcher.match, "GET /a"
        yield f"StrMatcher.fullmatch{kind}", matcher.fullmatch, "GET /a"
        yield f"StrMatcher.finditer{kind}", matcher.finditer, LINE
        yield f"StrMatcher.findall{kind}", matcher.findall, LINE
        yield f"StrMatcher.sub{kind}", matcher.sub, "-", LINE
        yield f"StrMatcher.sub call{kind}", matcher.sub, dash, LINE
        yield f"StrMatcher.subn{kind}", matcher.subn, "-", LINE
        yield f"StrMatcher.split{kind}", matcher.split, LINE
    found = grouped.search(LINE)
    yield from getters(found)
    yield "Match.group", found.group
    yield "Match.group name", found.group, "m"
    yield "Match.group two", found.group, 1, 2
    yield "Match.__getitem__", found.__getitem__, 1
    yield "Match.groups", found.groups
    yield "Match.groupdict", found.groupdict
    yield "Match.start", found.start
    yield "Match.end", found.end
    yield "Match.span", found.span
    several = g.StrMatcherSet(["GET", "POST", "[0-9]+"])
    yield "StrMatcherSet", g.StrMatcherSet, ["GET", "POST"]
    yield "StrMatcherSet.is_match", several.is_match, LINE
    yield "StrMatcherSet.find", several.find, LINE
    yield "StrMatcherSet.findall", several.findall, LINE
    yield "StrMatcherSet.tier_counts", several.tier_counts
    glob = g.GlobMatcher("*.log")
    yield "GlobMatcher", g.GlobMatcher, "*.log"
    yield from getters(glob)
    yield "GlobMatcher.is_match", glob.is_match, "a.log"
    signature = g.Signature(any_of=["GET", "POST"])
    signatures = g.SignatureSet([signature])
    yield "Signature", signature_of(g)
    yield from getters(signature)
    yield "Signature.may_match", signature.may_match, LINE
    yield "SignatureSet", g.SignatureSet, [signature]
    yield "SignatureSet.could_fire", signatures.could_fire, LINE
    yield "SignatureSet.best", signatures.best, LINE


def dash(_match: Any) -> str:
    """Return what `sub` writes for a match."""
    return "-"


def signature_of(g: Any) -> Callable[[], Any]:
    """Return a `Signature` build with its literals given."""
    return lambda: g.Signature(any_of=["GET", "POST"])


def expr_rows(g: Any) -> Iterator[Row]:
    """Yield the CEL calls."""
    program = g.Program.compile(CEL)
    value = g.ValueProgram.compile("user.name")
    several = g.ProgramSet.compile([CEL, "n > 2.0", "1 +"])
    parsed = {"user": {"name": "ann"}, "n": 1.5}
    yield "Program.compile", g.Program.compile, CEL
    yield from getters(program)
    yield "Program.eval", program.eval, RECORD
    yield "Program.matches", program.matches, RECORD
    yield "Program.matches mapping", program.matches, parsed
    yield "Program.explain", program.explain
    yield "Program.reads", program.reads
    yield from getters(program.eval(RECORD))
    yield "ValueProgram.compile", g.ValueProgram.compile, "user.name"
    yield from getters(value)
    yield "ValueProgram.eval", value.eval, RECORD
    yield "ValueProgram.reads", value.reads
    yield "ProgramSet.compile", g.ProgramSet.compile, [CEL, "n > 2.0"]
    yield "ProgramSet.refused", several.refused
    yield "ProgramSet.outcomes", several.outcomes, RECORD
    yield "ProgramSet.first", several.first, RECORD
    yield "ProgramSet.matching", several.matching, RECORD
    names = g.names("size(a.b) > 1")
    yield "names", g.names, "size(a.b) > 1"
    yield from getters(names)
    yield from getters(names.calls[0])
    node = g.parse(CEL)
    yield "parse", g.parse, CEL
    yield from getters(node)
    yield "Node.walk", node.walk
    yield "check", g.check, CEL


def dict_rows(g: Any) -> Iterator[Row]:
    """Yield the CEL calls on a parsed record, each beside the same work in Python."""
    yield "python a call alone", lambda _: False, EVENT
    texts = [text for text, _ in FILTERS.values()]
    several = g.ProgramSet.compile(texts)
    value = g.ValueProgram.compile('status >= 500 ? "high" : "low"')
    for size, event in (("small", EVENT), ("wide", WIDE_EVENT)):
        miss = event | {"status": 200, "user": {"name": "bob"}}
        for end, record in (("hit", event), ("miss", miss)):
            for name, (text, plain) in FILTERS.items():
                program = g.Program.compile(text)
                if program.matches(record) != (end == "hit"):
                    sys.exit(f"{name} {size} {end} isn't a {end}")
                yield (
                    f"Program.matches dict {name} {size} {end}",
                    program.matches,
                    record,
                )
                yield f"python {name} {size} {end}", plain, record
        program = g.Program.compile(texts[1])
        yield f"Program.eval dict two {size}", program.eval, event
        yield f"ValueProgram.eval dict {size}", value.eval, event
        yield f"python value {size}", plain_value, event
        yield f"ProgramSet.matching dict {size}", several.matching, event
        yield f"python matching {size}", plain_matching, event
        yield f"ProgramSet.outcomes dict {size}", several.outcomes, event
        yield f"ProgramSet.first dict {size}", several.first, event
    program = g.Program.compile(SIXTEEN)
    yield "Program.matches dict sixteen wide hit", program.matches, WIDE_EVENT
    yield "python sixteen wide hit", plain_sixteen, WIDE_EVENT
    many = g.ProgramSet.compile(["has(user.name)"] * 10_000)
    yield "ProgramSet.matching dict one field 10,000 times", many.matching, EVENT


def text_rows(g: Any) -> Iterator[Row]:
    """Yield the conversions and the splits."""
    yield "convert_parse_int", g.convert_parse_int, "42"
    yield "convert_parse_float", g.convert_parse_float, "1.5"
    yield "convert_parse_bool", g.convert_parse_bool, "true"
    yield "convert_parse_bool_words", g.convert_parse_bool_words, "yes"
    yield "convert_parse_ip", g.convert_parse_ip, "10.1.2.3"
    yield "convert_to_int", g.convert_to_int, "42"
    yield "convert_to_float", g.convert_to_float, "1.5"
    yield "convert_to_bool", g.convert_to_bool, "true"
    yield "convert_to_ip", g.convert_to_ip, "10.1.2.3"
    yield "convert_truncate", g.convert_truncate, 1.5
    yield "convert_java_format_double", g.convert_java_format_double, 1.5
    yield "convert_java_trim", g.convert_java_trim, " a "
    yield "convert_narrow", g.convert_narrow, 1.5
    yield "domain_split", g.domain_split, "a.b.com"
    yield "domain_split_with", g.domain_split_with, "a.b.com"
    yield "html_strip_html", g.html_strip_html, "<b>one</b>"
    yield "uri_split", g.uri_split, "http://a:b@c:80/d?e#f"
    yield "uri_extension", g.uri_extension, "a/b.txt"
    yield "uri_percent_decode", g.uri_percent_decode, "a%20b"
    yield "uri_java_parts", g.uri_java_parts, "http://a/b?c"
    parsed = g.uri_whatwg_parse("http://a:b@c:81/d?e=1#f")
    yield "uri_whatwg_parse", g.uri_whatwg_parse, "http://a/b"
    yield from getters(parsed)
    yield "WhatwgUri.query_pairs", parsed.query_pairs
    command = "Get-Item -Path a"
    yield "windows_argv", g.windows_argv, 'a.exe "b c" d'
    yield "windows_normalized", g.windows_normalized, 'a.exe "b c" d'
    yield "windows_powershell_args", g.windows_powershell_args, command
    yield "windows_powershell_normalized", g.windows_powershell_normalized, command
    yield "text_escape_line_breaks", g.text_escape_line_breaks, "one\u2028two"
    yield "text_collapse_whitespace", g.text_collapse_whitespace, "one  two"
    yield "text_expand_vars", g.text_expand_vars, "a ${B}", {"B": "c"}.get
    yield "text_name_words", g.text_name_words, "oneTwo"
    for case in ("camel", "kebab", "pascal", "snake"):
        yield f"text_to_{case}_case", getattr(g, f"text_to_{case}_case"), "one two"
    agents = g.UaParser(AGENTS)
    yield "UaParser", g.UaParser, AGENTS
    yield "UaParser.parse", agents.parse, AGENT
    yield "UaParser.user_agent", agents.user_agent, AGENT
    yield "UaParser.os", agents.os, AGENT
    yield "UaParser.device", agents.device, AGENT
    yield "UaParser.tier_counts", agents.tier_counts, "os"
    network = g.IpNetwork.parse("10.0.0.0/8")
    yield "IpNetwork", g.IpNetwork, "10.0.0.0", 8
    yield "IpNetwork.parse", g.IpNetwork.parse, "10.0.0.0/8"
    yield from getters(network)
    yield "IpNetwork.masked", network.masked
    yield "IpNetwork.contains", network.contains, "10.1.2.3"
    yield "IpNetwork.contains_network", network.contains_network, network
    yield "IpNetwork.__contains__", network.__contains__, "10.1.2.3"
    addresses = g.IpSet(["private"])
    yield "IpSet", g.IpSet, ["private"]
    yield "IpSet.contains", addresses.contains, "10.1.2.3"
    yield "IpSet.__contains__", addresses.__contains__, "10.1.2.3"
    yield "number_read", g.number_read, "42"
    yield "number_value", g.number_value, "42"
    yield "number_from_hint", g.number_from_hint, "42", "int"
    linear = g.Linear(1.0, 2.0)
    cost = g.Cost(linear, linear)
    yield "Linear", g.Linear, 1.0, 2.0
    yield from getters(linear)
    yield "Linear.ns", linear.ns, 100
    yield "Cost", g.Cost, linear, linear
    yield from getters(cost)
    yield "Cost.label", cost.label
    yield "Cost.ns", cost.ns, 100, 0.5
    yield "Cost.band", cost.band
    yield "cost_of", g.cost_of, "IPV4"
    yield "cost_primitives", g.cost_primitives
    estimate = g.fp_of("field.IPV4")
    yield from getters(estimate)
    yield "FpEstimate.over_estimate", estimate.over_estimate, 50
    yield "fp_of", g.fp_of, "field.IPV4"
    yield "fp_of_in", g.fp_of_in, "field", "IPV4"
    yield "fp_all", g.fp_all
    yield "fp_definition_hash", g.fp_definition_hash, "abc"


def time_rows(g: Any) -> Iterator[Row]:
    """Yield the time calls."""
    iso, rfc = g.TimeFormat.iso(), g.RenderFormat.rfc3339()
    sydney = zoneinfo.ZoneInfo("Australia/Sydney")
    now = datetime.datetime(2026, 11, 30, tzinfo=datetime.UTC)
    zone = g.Zone("Australia/Sydney")
    yield "Zone", g.Zone, "Australia/Sydney"
    yield from getters(zone)
    yield "Zone.offset_at", zone.offset_at, now
    names = g.ZoneNames()
    yield "ZoneNames", g.ZoneNames
    yield "ZoneNames.zone", names.zone, sydney
    yield "ZoneNames.abbreviation", names.abbreviation, "CET"
    for name in ("iso", "http_date", "syslog", "epoch", "ms_json_date", "rfc2822"):
        yield f"TimeFormat.{name}", getattr(g.TimeFormat, name)
    yield "TimeFormat.tai64n", g.TimeFormat.tai64n
    yield "TimeFormat.strptime", g.TimeFormat.strptime, "%Y-%m-%d"
    yield "TimeFormat.java", g.TimeFormat.java, "yyyy-MM-dd"
    yield "TimeFormat.chrono", g.TimeFormat.chrono, "%Y-%m-%d"
    yield from getters(g.TimeFormat.java("yyyy-MM-dd"))
    yield "TimeFormat.__eq__", iso.__eq__, iso
    for name in ("rfc3339", "epoch_seconds", "epoch_millis", "epoch_micros"):
        yield f"RenderFormat.{name}", getattr(g.RenderFormat, name)
    yield "RenderFormat.epoch_nanos", g.RenderFormat.epoch_nanos
    yield "RenderFormat.date", g.RenderFormat.date
    yield "RenderFormat.strftime", g.RenderFormat.strftime, "%Y-%m-%d"
    yield "RenderFormat.java", g.RenderFormat.java, "yyyy-MM-dd"
    yield from getters(rfc)
    stamp = g.time_parse(iso, STAMP)
    yield from getters(stamp)
    yield "Stamp.__eq__", stamp.__eq__, stamp
    reader = g.TimeReader([iso])
    yield "TimeReader", g.TimeReader, [iso]
    yield "TimeReader.read", reader.read, STAMP
    yield "TimeReader.read zone", zoned(reader, sydney), "2026-11-30T11:22:33"
    yield "TimeReader.read_many", reader.read_many, [STAMP, STAMP]
    yield "time_parse", g.time_parse, iso, STAMP
    yield "time_parse_any", g.time_parse_any, [iso], STAMP
    yield "time_parse_value", g.time_parse_value, g.TimeFormat.epoch(), 1764501753
    yield "time_render", g.time_render, stamp, rfc
    yield "time_render datetime", g.time_render, now, rfc
    yield "time_render_parts", g.time_render_parts, 1764501753, 0, rfc


def zoned(reader: Any, zone: zoneinfo.ZoneInfo) -> Callable[[str], Any]:
    """Return a read under the record's own zone."""
    return lambda text: reader.read(text, zone=zone)


def grok_rows(g: Any) -> Iterator[Row]:
    """Yield the grok calls and the parts one is composed of."""
    pattern = "%{WORD:user} %{IPV4:ip} %{WORD:verb} %{NOTSPACE:path} %{INT:code:int}"
    grok = g.Grok("access", pattern)
    library = g.Library()
    yield "Library", g.Library
    yield "Library.empty", g.Library.empty
    yield "Library.add", library.add, "A", "a+"
    yield "Library.add_file", library.add_file, "A a+"
    yield "Library.add_json", library.add_json, '{"A":"a+"}'
    yield "Library.get", library.get, "WORD"
    yield "Library.names", library.names
    yield "Grok", g.Grok, "access", pattern
    yield "Grok.from_config", g.Grok.from_config, "access", {"patterns": [pattern]}
    yield from getters(grok)
    yield "Grok.explain", grok.explain
    yield "Grok.cost", grok.cost
    yield "Grok.signature", grok.signature
    yield "Grok.parse", grok.parse, LINE
    yield "Grok.parse_indexed", grok.parse_indexed, LINE
    yield "Grok.parse_many", grok.parse_many, [LINE, LINE]
    yield "expand", g.expand, "%{WORD:user} %{INT:code:int}"
    yield "date_pattern", g.date_pattern, "%Y-%m-%d"
    yield "chrono_date_pattern", g.chrono_date_pattern, "%Y-%m-%d"
    chars = g.Chars.range("a", "z")
    word = g.compose_run(chars)
    yield "Chars.of", g.Chars.of, "ab"
    yield "Chars.range", g.Chars.range, "a", "z"
    yield "Chars.but", g.Chars.but, "ab"
    yield "Chars.or_", chars.or_, chars
    yield "Part.then", word.then, word
    yield "Part.or_", word.or_, word
    yield "Part.optional", word.optional
    yield "Part.named", word.named, "user"
    yield "Part.typed", word.named("user").typed, "text"
    yield "Part.at_least", word.at_least, 2
    yield "Part.at_most", word.at_most, 2
    yield "Part.build", word.named("user").build, "compose:user"
    yield "compose_literal", g.compose_literal, "a"
    yield "compose_field", g.compose_field, "IPV4"
    yield "compose_run", g.compose_run, chars
    yield "compose_until", g.compose_until, ","
    yield "compose_until_next", g.compose_until_next
    yield "compose_one_of", g.compose_one_of, ["GET", "POST"]
    yield "compose_start", g.compose_start
    yield "compose_end", g.compose_end


def frame_rows(g: Any) -> Iterator[Row]:
    """Yield the framing, charset and decode calls."""
    data = b"one\ntwo\n"
    scanner, writer = g.Scanner("lf"), g.Writer("lf")
    yield "Scanner", g.Scanner, "lf"
    yield from getters(scanner)
    yield "Scanner.feed", scanner.feed, data
    yield "Writer", g.Writer, "lf"
    yield "Writer.frame", writer.frame, b"one"
    yield "Writer.finish", writer.finish
    yield "frames", lambda: list(g.frames(io.BytesIO(data), "lf"))
    yield "Frames.rest", lambda: g.frames(io.BytesIO(data), "lf").rest()
    yield "write_frames", lambda: g.write_frames([b"one", b"two"], io.BytesIO(), "lf")
    for made in (
        g.OversizeFrame(9, False, b"a"),
        g.MalformedFrame(1, "bad"),
        g.CutFrame(3),
        g.Frame(b"a", {"b": b"c"}),
    ):
        yield from getters(made)
    yield "OversizeFrame", g.OversizeFrame, 9, False, b"a"
    yield "MalformedFrame", g.MalformedFrame, 1, "bad"
    yield "CutFrame", g.CutFrame, 3
    yield "Frame", g.Frame, b"a"
    yield "FrameState", g.FrameState
    config = {"kind": "stream"}
    plan, state = g.FramingPlan(config), g.FrameState()
    yield "FramingPlan", g.FramingPlan, config
    yield from getters(plan)
    yield "FramingPlan.frame", plan.frame, data
    yield "FramingPlan.frame_bytes", plan.frame_bytes, data
    yield "FramingPlan.flush", plan.flush, state
    yield "FramingPlan.finish", plan.finish, state
    latin = g.Charset.for_label("windows-1252")
    coder = g.Transcoder(latin)
    yield "Charset.for_label", g.Charset.for_label, "windows-1252"
    yield "Charset.for_bom", g.Charset.for_bom, b"\xef\xbb\xbfa"
    yield from getters(latin)
    yield "Charset.__eq__", latin.__eq__, latin
    yield "Transcoder", g.Transcoder, "windows-1252"
    yield "Transcoder.sniffing", g.Transcoder.sniffing
    yield from getters(coder)
    yield "Transcoder.push", coder.push, b"caf\xe9"
    decoder = g.Decoder("base64")
    yield "Decoder", g.Decoder, "base64"
    yield "Decoder.stock", g.Decoder.stock
    yield from getters(decoder)
    yield "Decoder.decode", decoder.decode, b"b25l"


def format_rows(g: Any) -> Iterator[Row]:
    """Yield the format parsers and the plans over them."""
    plan, formats = g.ParsePlan("syslog"), g.Formats.stock()
    yield "ParsePlan", g.ParsePlan, "syslog"
    yield "ParsePlan.from_config", g.ParsePlan.from_config, {"chain": "syslog"}
    yield from getters(plan)
    yield "ParsePlan.parse", plan.parse, SYSLOG
    yield "ParsePlan.parse json", g.ParsePlan("ndjson").parse, RECORD
    yield "ParsePlan.parse miss", plan.parse, "nothing"
    yield "ParsePlan.parse_many", plan.parse_many, [SYSLOG, SYSLOG]
    yield "ParsePlan.parse_traced", plan.parse_traced, SYSLOG
    yield "ParsePlan.parse_json", plan.parse_json, SYSLOG
    config = {"kind": "stream"}
    framing = g.ParsePlan.from_config({"chain": "ndjson", "framing": config})
    state = g.FrameState()
    yield "ParsePlan.frame", framing.frame, f"{RECORD}\n"
    yield "ParsePlan.flush", framing.flush, state
    yield "ParsePlan.finish", framing.finish, state
    result = plan.parse(SYSLOG)
    yield from getters(result)
    yield "ParseResult.items", result.items
    yield "Formats.stock", g.Formats.stock
    yield "Formats.empty", g.Formats.empty
    yield "Formats.formats", formats.formats
    yield "Formats.parser", formats.parser, "syslog"
    yield "Formats.register", formats.register, "mine", str
    yield "Formats.register_factory", formats.register_factory, "ours", str
    yield "Formats.__contains__", formats.__contains__, "syslog"
    parser = g.format_parser("syslog")
    yield "format_parser", g.format_parser, "syslog"
    yield from getters(parser)
    yield "FormatParser.parse", parser.parse, SYSLOG
    yield "access_nginx", g.access_nginx, "$remote_addr $status"
    yield "access_apache", g.access_apache, "%h %>s"
    yield "kv_pairs", g.kv_pairs, "a=1 b=2"
    yield "http_body_format", g.http_body_format, "application/json"
    yield "msgpack_looks_like", g.msgpack_looks_like, b"\x81\xa1a\x01"
    yield "missing_feature", g.missing_feature, "syslog"
    yield "valid_parser_name", g.valid_parser_name, "syslog"
    yield "syslog_facility_name", g.syslog_facility_name, 4
    yield "syslog_severity_name", g.syslog_severity_name, 4
    yield "syslog_severity_word", g.syslog_severity_word, 4
    yield "syslog_facility_code", g.syslog_facility_code, "auth"
    yield "syslog_severity_code", g.syslog_severity_code, "err"
    yield "syslog_split_pri", g.syslog_split_pri, 34
    yield "syslog_join_pri", g.syslog_join_pri, 4, 2
    csv = g.CsvReader()
    csv.feed(b"a,b\n")
    yield "CsvReader", g.CsvReader
    yield "CsvReader.feed", csv.feed, b"1,2\n"
    prometheus = g.PrometheusReader()
    prometheus.line("# TYPE up gauge")
    yield "PrometheusReader", g.PrometheusReader
    yield from getters(prometheus)
    yield "PrometheusReader.line", prometheus.line, 'up{a="b"} 1'
    yield "PrometheusReader.sample", prometheus.sample, 'up{a="b"} 1'
    w3c = g.W3cReader(["a", "b"])
    yield "W3cReader", g.W3cReader, ["a", "b"]
    yield from getters(w3c)
    yield "W3cReader.line", w3c.line, "1 2"


def getters(held: Any) -> Iterator[Row]:
    """Yield each attribute of `held`."""
    kind = type(held)
    for name, value in vars(kind).items():
        if isinstance(value, types.GetSetDescriptorType):
            yield f"{kind.__name__}.{name}", getattr, held, name


def score_rows(g: Any) -> Iterator[Row]:
    """Yield the score of a job."""
    yield "score_of", g.score_of, "field.WORD"
    yield "score_all", g.score_all
    yield from getters(g.score_of("field.WORD"))


GROUPS = (
    scrub_rows,
    record_rows,
    match_rows,
    expr_rows,
    dict_rows,
    text_rows,
    time_rows,
    grok_rows,
    frame_rows,
    format_rows,
    score_rows,
)
# What the tests read, and `grippo.re`, which has its own table.
LEFT = {"_brief_message", "_detached_calls", "_counted_characters", "_panic"}
LEFT |= {"_RePattern", "_ReMatch", "_re_compile", "_PygrokMatcher", "_pygrok_patterns"}
LEFT |= {"_RegexPattern", "_RegexMatch", "_regex_compile", "_regex_own"}


def missing(g: Any, seen: set[str]) -> set[str]:
    """Return the public functions, methods and attributes of the binding with no row."""
    names = set()
    for name, value in vars(g).items():
        if name.startswith("__") or name in LEFT or not callable(value):
            continue
        if not isinstance(value, type):
            names.add(name)
            continue
        for member, held in vars(value).items():
            attribute = isinstance(held, types.GetSetDescriptorType)
            if not member.startswith("_") and (attribute or callable(held)):
                names.add(f"{name}.{member}")
    return names - {name.split(" ")[0] for name in seen}


def table_of(lines: str) -> dict[str, int]:
    """Return the counts of a printed table by name."""
    rows = (line.split("\t") for line in lines.splitlines())
    return {name: int(count) for name, count in rows}


def count_all(only: str, loops: int) -> int:
    """Print the count of each row, and return 1 where a public name has none."""
    from grippo import _grippo

    counter, seen = Instructions(), set()
    for group in GROUPS:
        for name, call, *given in group(_grippo):
            if name in seen:
                sys.exit(f"{name} has two rows")
            seen.add(name)
            if not name.startswith(only):
                continue
            call(*given)
            once = counter.count(1, lambda f, a: f(*a), call, given)
            # A build is long enough for a few calls to settle its count.
            most = max(5, min(loops, 40_000_000 // max(once, 1)))
            count = round(counter.of(most, lambda f, a: f(*a), call, given))
            print(name, count, sep="\t")
    none = sorted(missing(_grippo, seen))
    for name in none:
        print(f"{name} has no row", file=sys.stderr)
    return 1 if none else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--against", type=Path, help="a table an earlier run printed")
    parser.add_argument("--only", default="", help="count the rows this text starts")
    parser.add_argument("--loops", type=int, default=1000)
    parser.add_argument("--runs", type=int, default=12)
    parser.add_argument("--in-process", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if min(args.runs, args.loops) < 1:
        parser.error("--runs and --loops take 1 or more")
    if args.in_process:
        return count_all(args.only, args.loops)
    command = [sys.executable, __file__, "--in-process", "--only", args.only]
    command += ["--loops", str(args.loops)]
    counts: dict[str, int] = {}
    for seed in range(args.runs):
        done = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            check=True,
            env={**os.environ, "PYTHONHASHSEED": str(seed)},
        )
        for name, count in table_of(done.stdout).items():
            counts[name] = min(count, counts.get(name, count))
    old = table_of(args.against.read_text(encoding="utf-8")) if args.against else {}
    if not counts:
        sys.exit(f"no row starts {args.only!r}")
    if args.against and not counts.keys() & old.keys():
        sys.exit(f"{args.against} holds none of the rows counted")
    worse = 0
    for name, count in counts.items():
        if name not in old:
            print(name, count, sep="\t")
            continue
        before = old[name]
        slower = count > max(before * (1 + MOST_RISE), before + LEAST_RISE)
        worse += slower
        share = f"{count / before - 1:+.1%}" if before else "from 0"
        change = f"{share}{' slower' if slower else ''}"
        print(name, before, count, change, sep="\t")
    return 1 if worse else 0


if __name__ == "__main__":
    sys.exit(main())
