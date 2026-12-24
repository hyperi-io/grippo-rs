#  Project:   grippo
#  File:      grippo-py/benches/how_fast.py
#  Purpose:   Time grippo-py against the Python standard library, job by job
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Time each grippo call against the standard-library call a developer writes today.

Every row feeds the same real corpus records to both sides. Before anything is
timed, each record's two answers are compared and the digest of grippo's answers
is held to docs/data/bench-rows.tsv. A record the sides read differently, or one
that either raises on, stops the run and is named. Then the two sides take turns
over the records, `--reps` passes each, and each pair of passes gives a ratio. The
TSV holds the medians and the lowest and highest ratio. Both sides run the same
Python loop, so its cost is in both numbers. A scrub row has no standard-library side.

    uv build --wheel && uv venv && uv pip install dist/grippo-*.whl
    python benches/how_fast.py --pin --warm 45 > how-fast.log
    grep -P '^TSV\\t' how-fast.log | cut -f2- > benches/how-fast.tsv

The summary at the end gives each job's lowest and highest stdlib time over grippo
time, so a ratio over 1 means grippo takes less time. Where the library has two ways
to do a case, the faster one is the case's ratio.
"""

import argparse
import calendar
import csv
import gc
import importlib.util
import io
import json
import math
import os
import platform
import re
import statistics
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from importlib import metadata
from pathlib import Path
from typing import Any, TypeVar

from grippo import (
    LiteralSet,
    ParsePlan,
    PathSet,
    Program,
    Scrubber,
    StrMatcher,
    framing,
    grok,
)
from grippo import time as gtime

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "scripts"))
import bench_rows

CORPUS_MODULE = ROOT / "tests" / "_corpus.py"
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
TSV_COLUMNS = (
    "job",
    "case",
    "grippo",
    "stdlib",
    "records",
    "grippo_ns",
    "stdlib_ns",
    "ratio",
    "ratio_low",
    "ratio_high",
    "same_as",
    "answer",
)
# Nanoseconds a pass takes at least, by going over a short input again.
PASS_NS = 5_000_000
MONTHS = {name: f"{n:02}" for n, name in enumerate(calendar.month_abbr) if n}


def _load_corpus() -> Any:
    spec = importlib.util.spec_from_file_location("grippo_bench_corpus", CORPUS_MODULE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


CORPUS = _load_corpus()


def texts(tags: Sequence[str], *, keys: Sequence[str] = ()) -> list[str]:
    """Return the UTF-8 records of the committed files tagged `tags`.

    Args:
        tags: A file is read when it carries any of these tags.
        keys: When given, only files whose corpus key holds one of these.
    """
    found: list[str] = []
    for entry in CORPUS.committed_files(list(tags)):
        if keys and not any(key in entry.key for key in keys):
            continue
        found.extend(entry.texts())
    return found


T = TypeVar("T")


def sized(items: Sequence[T], low: int, high: int) -> list[T]:
    """Return `items` cut evenly down to `high`, or repeated up to `low`."""
    if len(items) > high:
        step = len(items) / high
        return [items[int(i * step)] for i in range(high)]
    if len(items) < low:
        repeats = -(-low // len(items))
        return list(items) * repeats
    return list(items)


@dataclass(frozen=True, slots=True)
class Row:
    """One grippo call and the stdlib call it replaces, over the same records.

    Attributes:
        job: The README job the row counts towards.
        case: What this row runs on.
        grippo_call: The grippo call, as the TSV prints it.
        stdlib_call: The standard-library call, as the TSV prints it, or empty.
        items: What each call takes, one at a time.
        count: How many records one pass over `items` reads.
        grippo: The grippo side, one item to a raw result.
        stdlib: The stdlib side, one item to a raw result, or None.
        norm_grippo: A grippo result as a value to compare.
        norm_stdlib: A stdlib result as a value to compare, or None.
        same_as: The case whose work this is, through another stdlib call.
    """

    job: str
    case: str
    grippo_call: str
    stdlib_call: str
    items: Sequence[Any]
    count: int
    grippo: Callable[[Any], Any]
    stdlib: Callable[[Any], Any] | None
    norm_grippo: Callable[[Any], Any]
    norm_stdlib: Callable[[Any], Any] | None
    same_as: str = ""


@dataclass(frozen=True, slots=True)
class Result:
    """The timing of one row, and the digest of grippo's answers.

    Attributes:
        row: The row.
        answer: The digest.
        grippo_ns: grippo's median nanoseconds a record.
        stdlib_ns: The library's, or None with no stdlib side.
        ratios: Stdlib time over grippo time in each pair of passes, lowest first.
    """

    row: Row
    answer: str
    grippo_ns: float
    stdlib_ns: float | None
    ratios: list[float]

    @property
    def ratio(self) -> float | None:
        """Return the median ratio, or None with no stdlib side."""
        return statistics.median(self.ratios) if self.ratios else None


def answered(row: Row) -> str:
    """Return the digest of grippo's answers, once each matches the stdlib's.

    Raises:
        bench_rows.Disagreement: Naming the input the sides read differently.
    """
    norm_stdlib = row.norm_stdlib
    stdlib = row.stdlib

    def ours(item: Any) -> Any:
        return row.norm_grippo(row.grippo(item))

    if stdlib is None or norm_stdlib is None:
        return bench_rows.answers(row.case, row.items, ours)

    def theirs(item: Any) -> Any:
        return norm_stdlib(stdlib(item))

    return bench_rows.answers(row.case, row.items, ours, theirs)


def pass_ns(fn: Callable[[Any], Any], items: Sequence[Any]) -> int:
    """Return the nanoseconds one pass over `items` takes."""
    clock = time.perf_counter_ns
    start = clock()
    for item in items:
        fn(item)
    return clock() - start


def measure(row: Row, answer: str, reps: int) -> Result:
    """Time the sides of a row whose answers are checked, in turn, a pass each."""
    sides = [row.grippo] if row.stdlib is None else [row.grippo, row.stdlib]
    gc.collect()
    gc.disable()
    try:
        shortest = min(pass_ns(side, row.items) for side in sides)
        again = -(-PASS_NS // max(shortest, 1))
        items = list(row.items) * again
        took: list[list[int]] = [[] for _ in sides]
        for rep in range(reps):
            order = range(len(sides))
            for side in order if rep % 2 == 0 else reversed(order):
                took[side].append(pass_ns(sides[side], items))
    finally:
        gc.enable()
    each = [statistics.median(side) / (row.count * again) for side in took]
    ratios = [] if len(took) == 1 else [b / a for a, b in zip(*took, strict=True)]
    stdlib_ns = each[1] if ratios else None
    return Result(row, answer, each[0], stdlib_ns, sorted(ratios))


def collapse(pairs: Iterable[tuple[str, Any]]) -> dict[str, list[str]]:
    """Return each field's values as text, a repeated field once with all of them."""
    fields: dict[str, list[str]] = {}
    for name, value in pairs:
        values = value if isinstance(value, list) else [value]
        fields.setdefault(name, []).extend(str(v) for v in values)
    return fields


def grok_row(job: str, case: str, pattern: str, lines: Sequence[str]) -> Row:
    """Return `Grok(...).parse` against the regex `grok.expand` gives."""
    parser = grok.Grok("bench", pattern)
    expanded = grok.expand(pattern)
    regex = re.compile(expanded.regex)
    captures = expanded.captures

    def theirs(line: str) -> Any:
        found = regex.search(line)
        return found.groupdict() if found else None

    def norm_ours(fields: dict[str, Any] | None) -> Any:
        return None if fields is None else collapse(fields.items())

    def norm_theirs(groups: dict[str, str | None] | None) -> Any:
        if groups is None:
            return None
        return collapse(
            (capture.field, groups[f"g{i}"])
            for i, capture in enumerate(captures)
            if groups[f"g{i}"] is not None
        )

    return Row(
        job,
        case,
        f'Grok("bench", "{pattern}").parse(line)',
        "re.compile(grok.expand(pattern).regex).search(line).groupdict()",
        lines,
        len(lines),
        parser.parse,
        theirs,
        norm_ours,
        norm_theirs,
    )


def regex_row(
    case: str, pattern: str, lines: Sequence[str], theirs: str = "", same_as: str = ""
) -> Row:
    """Return `StrMatcher.search` against `re.search` for one pattern.

    `theirs` is a quicker spelling for `re` of the same matches, and `same_as` the case
    it's another form of.
    """
    matcher = StrMatcher(pattern)
    compiled = re.compile(theirs or pattern)

    def span(found: Any) -> Any:
        return None if found is None else (found.start(), found.end())

    return Row(
        "Regex",
        case,
        f"StrMatcher({pattern!r}).search(line)",
        f"re.compile({theirs or pattern!r}).search(line)",
        lines,
        len(lines),
        matcher.search,
        compiled.search,
        span,
        span,
        same_as,
    )


def words_row(
    case: str, words: Sequence[str], docs: Sequence[str], *, boundary: bool
) -> Row:
    """Return `LiteralSet.find_all` against a `re` alternation's `finditer`."""
    literals = LiteralSet(words, boundary=boundary)
    alternation = "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True))
    if boundary:
        alternation = f"(?<![A-Za-z0-9])(?:{alternation})(?![A-Za-z0-9])"
    compiled = re.compile(alternation)

    def theirs(text: str) -> Any:
        return [found.span() for found in compiled.finditer(text)]

    return Row(
        "Word lists",
        case,
        f"LiteralSet(words, boundary={boundary}).find_all(text)",
        f"[m.span() for m in re.compile({alternation!r}).finditer(text)]",
        docs,
        len(docs),
        literals.find_all,
        theirs,
        lambda found: [(start, end) for start, end, _ in found],
        list,
    )


def instant_ns(moment: datetime) -> int:
    """Return an aware `datetime` as nanoseconds since the epoch."""
    delta = moment - EPOCH
    return (delta.days * 86_400 + delta.seconds) * 1_000_000_000 + (
        delta.microseconds * 1_000
    )


def time_rows() -> list[Row]:
    """Return the timestamp rows, each over stamps read out of corpus lines."""
    access = texts(["access"], keys=("nasa-http",))
    http = [m[1] for line in access if (m := re.search(r"\[([^\]]+)\]", line))]
    syslog_lines = texts(["syslog"], keys=("own-syslog/3164",))
    syslog = [
        m[1]
        for line in syslog_lines
        if (m := re.match(r"<\d+>(\w{3} [ \d]\d \d\d:\d\d:\d\d)", line))
    ]
    beats = texts(["json"], keys=("filebeat-run1",))
    iso = [m[1] for line in beats if (m := re.match(r'\{"@timestamp":"([^"]+)"', line))]

    http, syslog, iso = (sized(x, 5000, 20000) for x in (http, syslog, iso))
    http_format = gtime.TimeFormat.http_date()
    syslog_format = gtime.TimeFormat.syslog()
    iso_format = gtime.TimeFormat.iso()

    def ns(stamp: Any) -> int:
        return stamp.ns

    def http_cut(text: str) -> datetime:
        date = f"{text[7:11]}-{MONTHS[text[3:6]]}-{text[:2]}"
        return datetime.fromisoformat(f"{date}T{text[12:20]}{text[21:]}")

    def syslog_cut(text: str) -> datetime:
        day = text[4:6].replace(" ", "0")
        return datetime.fromisoformat(f"2026-{MONTHS[text[:3]]}-{day}T{text[7:]}Z")

    rows = [
        Row(
            "Timestamps",
            "web server log time",
            "time.parse(TimeFormat.http_date(), text)",
            'datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z")',
            http,
            len(http),
            partial(gtime.parse, http_format),
            lambda text: datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z"),
            ns,
            instant_ns,
        ),
        Row(
            "Timestamps",
            "syslog time",
            "time.parse(TimeFormat.syslog(), text, year=2026)",
            'datetime.strptime("2026 " + text, "%Y %b %d %H:%M:%S")',
            syslog,
            len(syslog),
            partial(gtime.parse, syslog_format, year=2026),
            lambda text: datetime.strptime(f"2026 {text}", "%Y %b %d %H:%M:%S").replace(
                tzinfo=UTC
            ),
            ns,
            instant_ns,
        ),
        Row(
            "Timestamps",
            "web server log time, cut up",
            "time.parse(TimeFormat.http_date(), text)",
            "datetime.fromisoformat of the text cut into ISO order",
            http,
            len(http),
            partial(gtime.parse, http_format),
            http_cut,
            ns,
            instant_ns,
            "web server log time",
        ),
        Row(
            "Timestamps",
            "syslog time, cut up",
            "time.parse(TimeFormat.syslog(), text, year=2026)",
            "datetime.fromisoformat of the text cut into ISO order",
            syslog,
            len(syslog),
            partial(gtime.parse, syslog_format, year=2026),
            syslog_cut,
            ns,
            instant_ns,
            "syslog time",
        ),
        Row(
            "Timestamps",
            "ISO 8601 time",
            "time.parse(TimeFormat.iso(), text)",
            "datetime.fromisoformat(text)",
            iso,
            len(iso),
            partial(gtime.parse, iso_format),
            datetime.fromisoformat,
            ns,
            instant_ns,
        ),
        Row(
            "Timestamps",
            "ISO 8601 time, a batch",
            "TimeReader([TimeFormat.iso()]).read_many(texts)",
            "[datetime.fromisoformat(t) for t in texts]",
            [iso],
            len(iso),
            gtime.TimeReader([iso_format]).read_many,
            lambda texts: [datetime.fromisoformat(t) for t in texts],
            lambda stamps: [stamp.ns for stamp in stamps],
            lambda moments: [instant_ns(moment) for moment in moments],
        ),
        Row(
            "Timestamps",
            "ISO 8601 time, strptime",
            "time.parse(TimeFormat.iso(), text)",
            'datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%f%z")',
            iso,
            len(iso),
            partial(gtime.parse, iso_format),
            lambda text: datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%f%z"),
            ns,
            instant_ns,
            "ISO 8601 time",
        ),
    ]
    return rows


def one_line_records(tags: Sequence[str], keys: Sequence[str]) -> list[str]:
    """Return the CSV records of the tagged files that sit on one line, as their lines.

    A record with a line end in a quoted value is left out whole, its lines with it, and
    so is the rest of a file from a record `csv` can't read.
    """
    found: list[str] = []
    for entry in CORPUS.committed_files(list(tags)):
        if not any(key in entry.key for key in keys):
            continue
        lines = entry.read().decode("utf-8-sig").splitlines(keepends=True)
        reader, at = csv.reader(lines, strict=True), 0
        try:
            for record in reader:
                if record and reader.line_num == at + 1:
                    found.append(lines[at].rstrip("\r\n"))
                at = reader.line_num
        except csv.Error:
            continue
    return found


def access_lines() -> list[str]:
    """Return the access log lines the regex rows read."""
    return sized(texts(["access"], keys=("nasa-http", "apache-http-logs")), 5000, 20000)


def syslog_lines(low: int = 5000) -> list[str]:
    """Return at least `low` syslog lines, for the regex, word and scrub rows."""
    return sized(texts(["syslog"], keys=("own-syslog",)), low, 20000)


def beats_records() -> list[str]:
    """Return the beats records of the JSON, CEL and scrub rows."""
    return sized(texts(["json"], keys=("filebeat-run1",)), 2000, 20000)


def format_rows() -> list[Row]:
    """Return the log-format and stream rows.

    The CSV rows read whole records, their byte order mark taken off as a file
    opened as `utf-8-sig` gives them.
    """
    csv_lines = sized(
        one_line_records(["csv"], ("jc/", "generic-csv", "windows-lab")), 5000, 20000
    )
    plan = ParsePlan("csv")

    def read_csv(line: str) -> Any:
        return next(csv.reader([line]))

    access_files = [
        entry.read()
        for entry in CORPUS.committed_files(["access"])
        if "nasa-http" in entry.key or "apache-http-logs" in entry.key
    ]
    blob = b"\n".join(access_files)
    lines = blob.count(b"\n") + 1

    def cut(data: bytes) -> list[bytes]:
        return list(framing.frames(io.BytesIO(data)))

    def lines_of(items: Iterable[bytes]) -> list[bytes]:
        return [item.removesuffix(b"\r") for item in items if item.strip(b"\r\n")]

    return [
        Row(
            "CSV logs",
            "CSV lines",
            'ParsePlan("csv").parse(line)',
            "next(csv.reader([line]))",
            csv_lines,
            len(csv_lines),
            plan.parse,
            read_csv,
            lambda result: [str(v) for v in result.fields.values()],
            lambda row: [str(v) for v in row],
        ),
        Row(
            "Stream splitting",
            "split a stream, bytes.split",
            "list(framing.frames(io.BytesIO(data)))",
            'io.BytesIO(data).read().split(b"\\n")',
            [blob],
            lines,
            cut,
            lambda data: io.BytesIO(data).read().split(b"\n"),
            lines_of,
            lines_of,
        ),
        Row(
            "Stream splitting",
            "split a stream, readlines",
            "list(framing.frames(io.BytesIO(data)))",
            "io.BytesIO(data).readlines()",
            [blob],
            lines,
            cut,
            lambda data: io.BytesIO(data).readlines(),
            lines_of,
            lambda items: lines_of(line.removesuffix(b"\n") for line in items),
        ),
        Row(
            "Stream splitting",
            "split a stream to a list, readlines",
            "framing.frames(io.BytesIO(data)).rest()",
            "io.BytesIO(data).readlines()",
            [blob],
            lines,
            lambda data: framing.frames(io.BytesIO(data)).rest(),
            lambda data: io.BytesIO(data).readlines(),
            lines_of,
            lambda items: lines_of(line.removesuffix(b"\n") for line in items),
        ),
    ]


def beat_holds(doc: dict[str, Any]) -> bool:
    """Return whether a parsed beats record meets the beats filter."""
    return (
        doc["agent"]["type"] == "filebeat"
        and doc["log"]["offset"] > 1000
        and "ERROR" in doc["message"]
    )


def json_rows() -> list[Row]:
    """Return the JSON field and CEL filter rows, the last over parsed records."""
    beats = beats_records()
    crowd = sized(texts(["ndjson"], keys=("crowdstrike",)), 2000, 20000)

    beat_paths = ("host.name", "agent.version", "log.file.path", "input.type")
    crowd_paths = ("event_simpleName", "aid", "name", "timestamp")
    beat_set = PathSet(beat_paths)
    crowd_set = PathSet(crowd_paths)

    def beat_dict(record: str) -> Any:
        doc = json.loads(record)
        return [
            doc["host"]["name"],
            doc["agent"]["version"],
            doc["log"]["file"]["path"],
            doc["input"]["type"],
        ]

    def crowd_dict(record: str) -> Any:
        doc = json.loads(record)
        return [doc["event_simpleName"], doc["aid"], doc["name"], doc["timestamp"]]

    beat_filter = Program.compile(
        'agent.type == "filebeat" && log.offset > 1000 && message.contains("ERROR")'
    )
    crowd_filter = Program.compile(
        'event_platform == "Win" && event_simpleName.startsWith("File")'
        ' && TargetFileName.endsWith(".dmp")'
    )

    def beat_test(record: str) -> bool:
        return beat_holds(json.loads(record))

    def crowd_test(record: str) -> bool:
        doc = json.loads(record)
        return (
            doc["event_platform"] == "Win"
            and doc["event_simpleName"].startswith("File")
            and doc["TargetFileName"].endswith(".dmp")
        )

    job = "JSON field reads"
    return [
        Row(
            job,
            "read 4 fields, beats records",
            f"PathSet({list(beat_paths)}).read(record)",
            "json.loads(record), then 4 dict reads",
            beats,
            len(beats),
            beat_set.read,
            beat_dict,
            lambda found: [str(v) for v in found],
            lambda values: [str(v) for v in values],
        ),
        Row(
            job,
            "read 4 fields, endpoint records",
            f"PathSet({list(crowd_paths)}).read(record)",
            "json.loads(record), then 4 dict reads",
            crowd,
            len(crowd),
            crowd_set.read,
            crowd_dict,
            lambda found: [str(v) for v in found],
            lambda values: [str(v) for v in values],
        ),
        Row(
            "CEL filters",
            "beats records",
            "Program.compile(expr).matches(record)",
            "json.loads(record), then a Python condition",
            beats,
            len(beats),
            beat_filter.matches,
            beat_test,
            bool,
            bool,
        ),
        Row(
            "CEL filters",
            "endpoint records",
            "Program.compile(expr).matches(record)",
            "json.loads(record), then a Python condition",
            crowd,
            len(crowd),
            crowd_filter.matches,
            crowd_test,
            bool,
            bool,
        ),
        Row(
            "CEL over a parsed record",
            "beats records",
            "Program.compile(expr).matches(mapping)",
            "a Python condition on the mapping",
            [json.loads(record) for record in beats],
            len(beats),
            beat_filter.matches,
            beat_holds,
            bool,
            bool,
        ),
    ]


def regex_rows() -> list[Row]:
    """Return the regex rows over access and syslog lines."""
    access, syslog = access_lines(), syslog_lines()
    cases = [
        ("literal, access", r'HTTP/1\.0" 404', access),
        ("literal list, access", r"(?:GET|POST|HEAD) /", access),
        ("IPv4 address, access", r"\d{1,3}(?:\.\d{1,3}){3}", access),
        ("anchored shape, access", r"^\S+ \S+ \S+ \[\d\d/\w{3}/\d{4}", access),
        ("case-insensitive, access", r"(?i)select\b.+\bfrom", access),
        (
            "literal list, syslog",
            r"(?:Failed|Accepted) (?:password|publickey) for",
            syslog,
        ),
        ("process and pid, syslog", r"\w+(?:-\w+)*\[\d+\]: ", syslog),
        ("key=value, syslog", r"\b(?:user|rhost|src)=\S+", syslog),
    ]
    rows = [regex_row(case, pattern, lines) for case, pattern, lines in cases]
    # `re` tries the pattern at every byte of a word. At a word's start alone it finds
    # the same matches.
    case, pattern, lines = cases[6]
    named = f"{case}, at a word start"
    return [*rows, regex_row(named, rf"{pattern}", lines, rf"\b{pattern}", case)]


def word_rows() -> list[Row]:
    """Return the word-list rows over syslog lines and prose."""
    syslog = syslog_lines(2000)
    words = [
        "error",
        "failed",
        "failure",
        "denied",
        "refused",
        "invalid",
        "timeout",
        "warning",
        "accepted",
        "closed",
        "connection",
        "session",
        "authentication",
        "disconnected",
        "reset",
        "unable",
    ]
    chapters = [
        "\n".join(entry.texts())
        for entry in CORPUS.committed_files(["text"])
        if "pride-and-prejudice" in entry.key
    ]
    names = ["Bennet", "Bingley", "Darcy", "Jane", "Elizabeth", "Lizzy", "Netherfield"]
    return [
        words_row("syslog lines, boundary off", words, syslog, boundary=False),
        words_row("syslog lines, boundary on", words, syslog, boundary=True),
        words_row("book chapters, boundary off", names, chapters, boundary=False),
        words_row("book chapters, boundary on", names, chapters, boundary=True),
    ]


def grok_rows() -> list[Row]:
    """Return the grok rows over access and syslog lines."""
    access = sized(texts(["access"], keys=("nasa-http",)), 5000, 20000)
    syslog = sized(texts(["syslog"], keys=("own-syslog/3164",)), 5000, 20000)
    syslog_pattern = (
        r"<%{POSINT:pri}>%{SYSLOGTIMESTAMP:timestamp} %{SYSLOGHOST:logsource} "
        r"%{DATA:program}(?:\[%{POSINT:pid}\])?: %{GREEDYDATA:message}"
    )
    return [
        grok_row("Grok patterns", "access log", "%{COMMONAPACHELOG}", access),
        grok_row("Grok patterns", "syslog line", syslog_pattern, syslog),
    ]


def whole(
    one: Row,
    call: str,
    many: Callable[[list[Any]], list[Any]],
    theirs: tuple[str, Callable[[list[Any]], list[Any]]] | None = None,
) -> Row:
    """Return `one`'s parse as one grippo call over all its records.

    `theirs` is the library's own call over all of them, and without one its call on
    each record runs in a list.
    """
    stdlib, norm_stdlib = one.stdlib, one.norm_stdlib
    assert stdlib is not None and norm_stdlib is not None
    return Row(
        "Batches",
        one.case,
        call,
        theirs[0] if theirs else f"[{one.stdlib_call} for line in lines]",
        [list(one.items)],
        one.count,
        many,
        theirs[1] if theirs else lambda lines: [stdlib(line) for line in lines],
        lambda found: [one.norm_grippo(each) for each in found],
        lambda found: [norm_stdlib(each) for each in found],
    )


def batch_rows() -> list[Row]:
    """Return the `parse_many` rows of a grok pattern and of the CSV format."""
    access = grok_rows()[0]
    csv_row = format_rows()[0]
    many = grok.Grok("bench", "%{COMMONAPACHELOG}").parse_many
    return [
        whole(access, 'Grok("bench", "%{COMMONAPACHELOG}").parse_many(lines)', many),
        whole(
            csv_row,
            'ParsePlan("csv").parse_many(lines)',
            ParsePlan("csv").parse_many,
            ("list(csv.reader(lines))", lambda lines: list(csv.reader(lines))),
        ),
    ]


def findall_sub_rows() -> list[Row]:
    """Return the `findall` and `sub` rows of `StrMatcher` against `re`."""
    access, syslog = access_lines(), syslog_lines()
    cases = [
        ("IPv4 address, access", r"\d{1,3}(?:\.\d{1,3}){3}", access),
        ("key=value, syslog", r"\b(?:user|rhost|src)=\S+", syslog),
    ]
    rows = []
    for case, pattern, lines in cases:
        matcher, compiled = StrMatcher(pattern), re.compile(pattern)
        for job, call, ours, theirs, norm in (
            ("Regex findall", "findall(line)", matcher.findall, compiled.findall, list),
            (
                "Regex sub",
                "sub('-', line)",
                partial(matcher.sub, "-"),
                partial(compiled.sub, "-"),
                str,
            ),
        ):
            rows.append(
                Row(
                    job,
                    case,
                    f"StrMatcher({pattern!r}).{call}",
                    f"re.compile({pattern!r}).{call}",
                    lines,
                    len(lines),
                    ours,
                    theirs,
                    norm,
                    norm,
                )
            )
    return rows


def scrubbed(found: tuple[str, Any]) -> tuple[str, Any]:
    """Return a scrub's text and what its report counts."""
    return found[0], found[1].counts()


def scrub_rows() -> list[Row]:
    """Return the scrub rows, over records where one in ten holds a token."""
    # Built at run time, so the source holds nothing a secret scanner would flag.
    token = "ghp_" + "".join(chr(ord("a") + i * 7 % 26) for i in range(36))
    syslog, beats = syslog_lines(2000), beats_records()
    lines = [
        line if i % 10 else f"{line} token={token}" for i, line in enumerate(syslog)
    ]
    records = [
        record if i % 10 else f'{record.rstrip()[:-1]},"token":"{token}"}}'
        for i, record in enumerate(beats)
    ]
    scrubber = Scrubber()
    cases = (
        ("syslog lines", "scrub_text(line)", lines, scrubber.scrub_text),
        ("beats records", "scrub_json(record)", records, scrubber.scrub_json),
    )
    return [
        Row(
            "Scrub",
            case,
            f"Scrubber().{call}",
            "",
            items,
            len(items),
            scrub,
            None,
            scrubbed,
            None,
        )
        for case, call, items, scrub in cases
    ]


def settled(results: Iterable[Result]) -> dict[str, dict[str, float]]:
    """Return each job's cases with the ratio to the library's fastest way."""
    jobs: dict[str, dict[str, float]] = {}
    for result in results:
        if result.ratio is not None:
            cases = jobs.setdefault(result.row.job, {})
            case = result.row.same_as or result.row.case
            cases[case] = min(result.ratio, cases.get(case, math.inf))
    return jobs


def say(ratio: float) -> str:
    """Return a ratio as the README's words, a loss named as one."""
    if ratio >= 1:
        return f"{ratio:.1f}x less time"
    return f"LOSS: {1 / ratio:.1f}x more time"


def environment() -> list[str]:
    """Return the facts a reader needs to repeat the run."""
    model = ""
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("model name"):
                model = line.split(":", 1)[1].strip()
                break
    return [
        f"grippo {metadata.version('grippo')}",
        f"python {platform.python_version()} {platform.python_implementation()}",
        f"cpu {model}",
        f"affinity {sorted(os.sched_getaffinity(0))}",
        f"platform {platform.platform()}",
    ]


def main() -> int:
    """Run every row and print the TSV and the summary."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reps", type=int, default=21, help="passes a side")
    parser.add_argument("--only", default="", help="run the jobs holding this text")
    parser.add_argument(
        "--pin", action="store_true", help="run on the lowest CPU this process may use"
    )
    parser.add_argument(
        "--warm", type=int, default=0, help="seconds to spin the core first"
    )
    parser.add_argument(
        "--rows",
        default=str(ROOT.parent / bench_rows.LIST),
        help="the frozen list whose answers the rows are held to, '' for none",
    )
    args = parser.parse_args()
    if args.pin:
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})

    rows = [
        *grok_rows(),
        *regex_rows(),
        *findall_sub_rows(),
        *word_rows(),
        *time_rows(),
        *format_rows(),
        *batch_rows(),
        *json_rows(),
        *scrub_rows(),
    ]
    rows = [row for row in rows if args.only.lower() in row.job.lower()]

    frozen = {}
    if args.rows:
        listed = bench_rows.read_list(Path(args.rows))
        frozen = {(r.bench, r.arm): r.answer for r in listed if r.suite == "py"}
    checked: list[tuple[Row, str]] = []
    wrong = []
    for row in rows:
        try:
            answer = answered(row)
        except bench_rows.Disagreement as why:
            wrong.append(str(why))
            continue
        want = frozen.get((row.job, row.case), answer)
        if answer != want:
            wrong.append(f"answer moved: {row.job}, {row.case}: {answer}, not {want}")
        checked.append((row, answer))
    if wrong:
        print("\n".join(wrong), file=sys.stderr)
        return 1

    deadline = time.monotonic() + args.warm
    while time.monotonic() < deadline:
        pass
    for line in environment():
        print(f"# {line}")
    print("TSV\t" + "\t".join(TSV_COLUMNS))
    results = []
    for row, answer in checked:
        result = measure(row, answer, args.reps)
        results.append(result)
        fields = (
            row.job,
            row.case,
            row.grippo_call,
            row.stdlib_call,
            str(row.count),
            f"{result.grippo_ns:.1f}",
            "" if result.stdlib_ns is None else f"{result.stdlib_ns:.1f}",
            "" if result.ratio is None else f"{result.ratio:.2f}",
            f"{result.ratios[0]:.2f}" if result.ratios else "",
            f"{result.ratios[-1]:.2f}" if result.ratios else "",
            row.same_as,
            result.answer,
        )
        print("TSV\t" + "\t".join(fields), flush=True)

    print()
    print("| Job | Lowest | Highest |")
    print("| --- | --- | --- |")
    for job, cases in settled(results).items():
        low, high = min(cases.values()), max(cases.values())
        print(f"| {job} | {say(low)} | {say(high)} |")
    for loss in results:
        if loss.ratio and loss.ratio < 1:
            print(f"loss: {loss.row.job}, {loss.row.case}: ratio {loss.ratio:.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
