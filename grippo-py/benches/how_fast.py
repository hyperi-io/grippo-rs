#  Project:   grippo
#  File:      grippo-py/benches/how_fast.py
#  Purpose:   Time grippo-py against the Python standard library, job by job
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Time each grippo call against the standard-library call a developer writes today.

Every row feeds the same real corpus records to both sides, checks that the two
give the same answer on each record, then times a loop over the records, best of
`--reps` passes. A record the two sides read differently is dropped and counted,
and a row that drops more than a tenth of its records is marked `no` and stays
out of the summary. Both sides run the same Python loop, so its cost is in both
numbers.

    uv build --wheel && uv venv && uv pip install dist/grippo-*.whl
    python benches/how_fast.py --pin --warm 45 > how-fast.log
    grep -P '^TSV\\t' how-fast.log | cut -f2- > benches/how-fast.tsv

The summary at the end gives each job's geometric mean of stdlib time over
grippo time, so a ratio over 1 means grippo takes less time.
"""

import argparse
import csv
import gc
import importlib.util
import io
import json
import math
import os
import platform
import re
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from importlib import metadata
from pathlib import Path
from typing import Any, TypeVar

from grippo import LiteralSet, ParsePlan, PathSet, Program, StrMatcher, framing, grok
from grippo import time as gtime

ROOT = Path(__file__).resolve().parents[1]
CORPUS_MODULE = ROOT / "tests" / "_corpus.py"
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
TSV_COLUMNS = (
    "job",
    "case",
    "grippo",
    "stdlib",
    "records",
    "dropped",
    "grippo_ns",
    "stdlib_ns",
    "ratio",
    "counted",
)
MAX_DROPPED = 0.1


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
        stdlib_call: The standard-library call, as the TSV prints it.
        items: What each call takes, one at a time.
        count: How many records one pass over `items` reads.
        grippo: The grippo side, one item to a raw result.
        stdlib: The stdlib side, one item to a raw result.
        norm_grippo: A grippo result as a value to compare.
        norm_stdlib: A stdlib result as a value to compare.
    """

    job: str
    case: str
    grippo_call: str
    stdlib_call: str
    items: Sequence[Any]
    count: int
    grippo: Callable[[Any], Any]
    stdlib: Callable[[Any], Any]
    norm_grippo: Callable[[Any], Any]
    norm_stdlib: Callable[[Any], Any]


@dataclass(frozen=True, slots=True)
class Result:
    """The timing of one row."""

    row: Row
    records: int
    dropped: int
    grippo_ns: float
    stdlib_ns: float

    @property
    def ratio(self) -> float:
        """Return stdlib time over grippo time."""
        return self.stdlib_ns / self.grippo_ns

    @property
    def counted(self) -> bool:
        """Return True when the sides agreed on all but a tenth of the records."""
        total = self.records + self.dropped
        return self.records > 0 and self.dropped <= MAX_DROPPED * total


def agreeing(row: Row) -> tuple[list[Any], int]:
    """Return the items both sides read the same, and how many they didn't."""
    kept: list[Any] = []
    dropped = 0
    first = True
    for item in row.items:
        try:
            ours = row.norm_grippo(row.grippo(item))
            theirs = row.norm_stdlib(row.stdlib(item))
        except (KeyError, ValueError, TypeError, IndexError):
            dropped += 1
            continue
        if ours == theirs:
            kept.append(item)
            continue
        dropped += 1
        if first:
            print(f"differs: {row.case}: {item!r:.120}", file=sys.stderr)
            print(f"  grippo: {ours!r:.200}", file=sys.stderr)
            print(f"  stdlib: {theirs!r:.200}", file=sys.stderr)
            first = False
    return kept, dropped


def best_ns(fn: Callable[[Any], Any], items: Sequence[Any], reps: int) -> int:
    """Return the fastest of `reps` passes over `items`, in nanoseconds."""
    clock = time.perf_counter_ns
    best = None
    for rep in range(reps + 1):
        start = clock()
        for item in items:
            fn(item)
        elapsed = clock() - start
        if rep and (best is None or elapsed < best):
            best = elapsed
    assert best is not None
    return best


def measure(row: Row, reps: int) -> Result:
    """Check that both sides agree, then time each."""
    kept, dropped = agreeing(row)
    if not kept:
        return Result(row, 0, dropped, math.nan, math.nan)
    scale = row.count / len(row.items)
    count = max(1, round(len(kept) * scale))
    gc.collect()
    gc.disable()
    try:
        grippo_ns = best_ns(row.grippo, kept, reps)
        stdlib_ns = best_ns(row.stdlib, kept, reps)
    finally:
        gc.enable()
    return Result(row, count, dropped, grippo_ns / count, stdlib_ns / count)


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


def regex_row(case: str, pattern: str, lines: Sequence[str]) -> Row:
    """Return `StrMatcher.search` against `re.search` for one pattern."""
    matcher = StrMatcher(pattern)
    compiled = re.compile(pattern)

    def span(found: Any) -> Any:
        return None if found is None else (found.start(), found.end())

    return Row(
        "Regex",
        case,
        f"StrMatcher({pattern!r}).search(line)",
        f"re.compile({pattern!r}).search(line)",
        lines,
        len(lines),
        matcher.search,
        compiled.search,
        span,
        span,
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
        "[m.span() for m in re.compile('|'.join(words)).finditer(text)]",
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
        ),
    ]
    return rows


def format_rows() -> list[Row]:
    """Return the log-format and stream rows."""
    csv_lines = sized(
        [
            line
            for line in texts(["csv"], keys=("jc/", "generic-csv", "windows-lab"))
            if line.strip()
        ],
        5000,
        20000,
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
            lambda items: lines_of(items),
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


def json_rows() -> list[Row]:
    """Return the JSON field and CEL filter rows."""
    beats = sized(texts(["json"], keys=("filebeat-run1",)), 2000, 20000)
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
        doc = json.loads(record)
        return (
            doc["agent"]["type"] == "filebeat"
            and doc["log"]["offset"] > 1000
            and "ERROR" in doc["message"]
        )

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
    ]


def regex_rows() -> list[Row]:
    """Return the regex rows over access and syslog lines."""
    access = sized(
        texts(["access"], keys=("nasa-http", "apache-http-logs")), 5000, 20000
    )
    syslog = sized(texts(["syslog"], keys=("own-syslog",)), 5000, 20000)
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
    return [regex_row(case, pattern, lines) for case, pattern, lines in cases]


def word_rows() -> list[Row]:
    """Return the word-list rows over syslog lines and prose."""
    syslog = sized(texts(["syslog"], keys=("own-syslog",)), 2000, 20000)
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


def geomean(values: Iterable[float]) -> float:
    """Return the geometric mean of `values`."""
    items = list(values)
    return math.exp(sum(math.log(v) for v in items) / len(items))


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
    parser.add_argument("--reps", type=int, default=9, help="passes a side, best kept")
    parser.add_argument("--only", default="", help="run the jobs holding this text")
    parser.add_argument(
        "--pin", action="store_true", help="run on the lowest CPU this process may use"
    )
    parser.add_argument(
        "--warm", type=int, default=0, help="seconds to spin the core first"
    )
    args = parser.parse_args()
    if args.pin:
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    deadline = time.monotonic() + args.warm
    while time.monotonic() < deadline:
        pass

    rows = [
        *grok_rows(),
        *regex_rows(),
        *word_rows(),
        *time_rows(),
        *format_rows(),
        *json_rows(),
    ]
    rows = [row for row in rows if args.only.lower() in row.job.lower()]

    for line in environment():
        print(f"# {line}")
    print("TSV\t" + "\t".join(TSV_COLUMNS))
    results = []
    for row in rows:
        result = measure(row, args.reps)
        results.append(result)
        if not result.records:
            print(f"no records agree: {row.case}", file=sys.stderr)
            continue
        fields = (
            row.job,
            row.case,
            row.grippo_call,
            row.stdlib_call,
            str(result.records),
            str(result.dropped),
            f"{result.grippo_ns:.1f}",
            f"{result.stdlib_ns:.1f}",
            f"{result.ratio:.2f}",
            "yes" if result.counted else "no",
        )
        print("TSV\t" + "\t".join(fields), flush=True)

    print()
    print("| Job | grippo takes |")
    print("| --- | --- |")
    jobs = dict.fromkeys(result.row.job for result in results)
    for job in jobs:
        ratios = [r.ratio for r in results if r.row.job == job and r.counted]
        if ratios:
            print(f"| {job} | {say(geomean(ratios))} |")
    losses = [r for r in results if r.counted and r.ratio < 1]
    for loss in losses:
        print(f"loss: {loss.row.job}, {loss.row.case}: ratio {loss.ratio:.2f}")
    return 0 if all(r.counted for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
