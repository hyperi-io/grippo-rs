#  Project:   grippo
#  File:      grippo-py/tests/test_time.py
#  Purpose:   grippo.time, number, cost, fp and score against independent readers and tables
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The time binding reads what Python's own readers read, over the real corpus.

Each stamp comes from a committed corpus file, and the reference is `datetime`,
`email.utils`, `zoneinfo` or the date text a source pairs with a count. The cost
and false-positive tables are read from the TSV files the Rust crate embeds.
"""

import datetime as dt
import email.utils
import functools
import math
import platform
import re
import struct
import zoneinfo
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any

import grippo
import pytest
from _corpus import CORPUS, REPO, committed_files
from grippo import FIELDS, cost, fp, number, score
from grippo import time as gt
from grippo._grippo import _detached_calls

UTC = dt.UTC
EPOCH = dt.datetime(1970, 1, 1, tzinfo=UTC)
DAY_NS = 86_400 * 10**9
CORE = REPO / "crates" / "grippo" / "src" / "sub" / "core"


def civil_ns(text: str) -> int:
    """Return the UTC nanoseconds of a date and clock, for any year."""
    text = text.replace("T", " ")
    date, _, clock = text.partition(" ")
    clock = clock or "00:00:00"
    negative = date.startswith("-")
    year, month, day = (int(n) for n in date.lstrip("-").split("-"))
    year = -year if negative else year
    whole, _, frac = clock.partition(".")
    hour, minute, second = (int(n) for n in whole.split(":"))
    y = year - (month <= 2)
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    days = era * 146097 + doe - 719468
    nanos = int((frac + "0" * 9)[:9])
    return (days * 86400 + hour * 3600 + minute * 60 + second) * 10**9 + nanos


# The first and last instants a `Stamp` holds.
TS_MAX = civil_ns("9999-12-30 22:00:00") + 999_999_999
TS_MIN = civil_ns("-9999-01-02 01:59:59")

# ---- counts from other epochs, paired with a date by the project that wrote them ----

UNITS = {
    "WebKitTime": ("webkit", 0),
    "CocoaTime": ("cocoa", 0),
    "HFSTime": ("hfs_plus", 0),
    "OLEAutomationDate": ("ole_date", 1_000),
}


def epoch_pairs() -> list[pytest.ParameterSet]:
    rows = []
    for file in committed_files(["epoch-pairs"]):
        source = file.key.split("/")[0]
        for n, line in enumerate(file.texts()):
            fields = line.split("\t")
            match source, fields:
                case "dfdatetime-tests", [kind, count, text]:
                    unit, slack = UNITS[kind]
                case "xlrd-tests", ["1900", count, text]:
                    unit, slack = "ole_date", 500_000
                case "xlrd-tests", ["1904", count, text]:
                    unit, slack = "excel1904", 500_000
                case "sqlite-date-tests", [text, count]:
                    unit, slack = "julian_day", 1_000_000
                case "jdcal-tests", [text, _, count]:
                    unit, slack = "modified_julian_day", 0
                case _:
                    raise AssertionError(
                        f"{file.key}: a line of an unknown shape: {fields}"
                    )
            rows.append(
                pytest.param(source, unit, count, text, slack, id=f"{source}-{n}")
            )
    return rows


@pytest.mark.parametrize(("source", "unit", "count", "text", "slack"), epoch_pairs())
def test_a_count_reads_as_the_date_its_source_pairs_with_it(
    source: str, unit: str, count: str, text: str, slack: int
) -> None:
    want = civil_ns(text)
    if not TS_MIN <= want <= TS_MAX:
        with pytest.raises(gt.RangeError):
            gt.parse(gt.TimeFormat.epoch(unit), count)
        return
    if unit == "hfs_plus":
        want -= want % 10**9
    got = gt.parse(gt.TimeFormat.epoch(unit), count).ns
    # xlrd's 1900 system is a day late for a serial below 61.
    if source == "xlrd-tests" and unit == "ole_date" and float(count) < 61:
        got += DAY_NS
    assert abs(got - want) <= slack


# ---- stamps found in the committed corpus ----

ISO = re.compile(
    r"\b(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)\b"
)
CLF = re.compile(r"\[(\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]")
SYSLOG = re.compile(r"^(?:<\d+>)?([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d)\b")
LIMIT = 4000


def found(tags: list[str], pattern: re.Pattern[str]) -> list[re.Match[str]]:
    """Return the first `LIMIT` distinct matches of `pattern` in files tagged `tags`."""
    seen: dict[str, re.Match[str]] = {}
    for file in committed_files(tags):
        for text in file.texts():
            for match in pattern.finditer(text):
                seen.setdefault(match.group(0), match)
                if len(seen) >= LIMIT:
                    return list(seen.values())
    return list(seen.values())


@functools.cache
def iso_stamps() -> list[tuple[str, int, int]]:
    """Return `(text, expected ns, offset seconds)` for each corpus ISO stamp."""
    out = []
    for match in found(["json", "syslog", "text", "kv", "access", "cef", "csv"], ISO):
        date, clock, frac, zone = match.groups()
        zone_text = "+00:00" if zone == "Z" else zone
        whole = dt.datetime.fromisoformat(f"{date}T{clock}{zone_text}")
        ns = int((whole - EPOCH).total_seconds()) * 10**9 + int(
            ((frac or "") + "0" * 9)[:9]
        )
        offset = int(whole.utcoffset().total_seconds())  # type: ignore[union-attr]
        out.append((match.group(0), ns, offset))
    return out


@pytest.mark.parametrize("profile", ["grok", "java_strict", "strict"])
def test_an_iso_stamp_reads_as_fromisoformat_reads_it(profile: str) -> None:
    stamps = iso_stamps()
    assert len(stamps) > 100
    fmt = gt.TimeFormat.iso(profile)
    wrong = []
    for text, ns, offset in stamps:
        if profile == "java_strict" and " " in text:
            with pytest.raises(gt.TimeError):
                gt.parse(fmt, text)
            continue
        got = gt.parse(fmt, text)
        want = (ns, dt.timedelta(seconds=offset), "text", "unique")
        if (got.ns, got.offset, got.zone_from, got.resolution) != want:
            wrong.append((text, got, want))
    assert not wrong[:5]


def test_a_batch_of_stamps_reads_as_one_at_a_time() -> None:
    texts = [text for text, _, _ in iso_stamps()]
    reader = gt.TimeReader([gt.TimeFormat.iso()])
    batch = reader.read_many(texts)
    assert [s.ns for s in batch if s] == [ns for _, ns, _ in iso_stamps()]
    assert reader.read_many(t.encode() for t in texts[:50]) == batch[:50]


@pytest.mark.parametrize("copies", [1, 200])
def test_a_batch_reads_each_kind_of_value_as_read_does(copies: int) -> None:
    reader = gt.TimeReader([gt.TimeFormat.iso(), gt.TimeFormat.epoch("seconds")])
    values: list[object] = [
        "2026-11-30T10:00:00Z",
        b"2026-11-30T10:00:01Z",
        "2026-11-30T10:00:02\ud800Z",
        1_700_000_000,
        1_700_000_000.5,
        2**70,
        True,
        None,
        [1],
        "no timestamp",
    ]

    def one(value: object) -> gt.Stamp | None:
        try:
            return reader.read(value)  # type: ignore[arg-type]
        except gt.TimeError:
            return None

    batch = reader.read_many(values * copies)  # type: ignore[arg-type]
    assert batch == [one(value) for value in values] * copies
    assert all(batch[i] is not None for i in (0, 1, 3, 4))


def test_a_common_log_stamp_reads_as_strptime_reads_it() -> None:
    stamps = found(["access"], CLF)
    assert len(stamps) > 20
    fmt = gt.TimeFormat.http_date()
    for match in stamps:
        text = match.group(1)
        want = dt.datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z")
        got = gt.parse(fmt, text)
        assert got.timestamp == want
        assert got.offset == want.utcoffset()


def test_an_rfc2822_stamp_reads_as_the_standard_library_writes_it() -> None:
    fmt = gt.TimeFormat.rfc2822()
    for match in found(["access"], CLF)[:300]:
        want = dt.datetime.strptime(match.group(1), "%d/%b/%Y:%H:%M:%S %z")
        text = email.utils.format_datetime(want)
        got = gt.parse(fmt, text)
        assert got.timestamp == want
        assert email.utils.parsedate_to_datetime(text) == got.timestamp


def test_a_syslog_stamp_takes_the_year_it_is_given() -> None:
    stamps = found(["syslog"], SYSLOG)
    assert len(stamps) > 20
    fmt = gt.TimeFormat.syslog()
    for match in stamps:
        text = match.group(1)
        want = dt.datetime.strptime(f"2026 {text}", "%Y %b %d %H:%M:%S").replace(
            tzinfo=UTC
        )
        assert gt.parse(fmt, text, year=2026).timestamp == want


# ---- formats written by hand, the failure and bad-data cases in the same tables ----

AEST = dt.timezone(dt.timedelta(hours=10))


def tai64n(seconds: int, nanos: int) -> str:
    return f"@{(2**62 + 10 + seconds):016x}{nanos:08x}"


READS = [
    (
        "tai64n",
        gt.TimeFormat.tai64n(),
        tai64n(1_700_000_000, 5),
        1_700_000_000_000_000_005,
    ),
    (
        "ms_json",
        gt.TimeFormat.ms_json_date(),
        "/Date(1700000000123+1000)/",
        1_700_000_000_123_000_000,
    ),
    ("ms_json_neg", gt.TimeFormat.ms_json_date(), r"\/Date(-86400000)\/", -DAY_NS),
    (
        "epoch_s",
        gt.TimeFormat.epoch("seconds"),
        "1700000000.25",
        1_700_000_000_250_000_000,
    ),
    (
        "epoch_auto_ms",
        gt.TimeFormat.epoch(),
        "1700000000123",
        1_700_000_000_123_000_000,
    ),
    ("epoch_auto_s", gt.TimeFormat.epoch(), "1700000000", 1_700_000_000 * 10**9),
    (
        "epoch_filetime",
        gt.TimeFormat.epoch("filetime"),
        "133444736000000000",
        1_700_000_000 * 10**9,
    ),
    (
        "jiff",
        gt.TimeFormat.strptime("%d/%b/%Y:%H:%M:%S %z"),
        "26/Nov/2026:11:22:33 +1100",
        civil_ns("2026-11-26 00:22:33"),
    ),
    (
        "percent_l",
        gt.TimeFormat.strptime("%Y-%m-%d %H:%M:%S,%L", "percent_l"),
        "2026-11-26 11:22:33,250",
        civil_ns("2026-11-26 11:22:33.25"),
    ),
    (
        "java",
        gt.TimeFormat.java("yyyy-MM-dd'T'HH:mm:ss.SSSXXX"),
        "2026-11-26T11:22:33.250+11:00",
        civil_ns("2026-11-26 00:22:33.25"),
    ),
    (
        "chrono",
        gt.TimeFormat.chrono("%Y-%m-%d %H:%M:%S%.f %z"),
        "2026-11-26 11:22:33.25 +1100",
        civil_ns("2026-11-26 00:22:33.25"),
    ),
]


@pytest.mark.parametrize(
    ("fmt", "text", "ns"), [r[1:] for r in READS], ids=[r[0] for r in READS]
)
def test_a_format_written_by_hand_reads_its_instant(
    fmt: gt.TimeFormat, text: str, ns: int
) -> None:
    got = gt.parse(fmt, text)
    assert got.ns == ns
    assert gt.parse(fmt, text.encode()) == got


ERRORS = [
    ("shape", gt.TimeError, gt.TimeFormat.iso(), "not a stamp", "shape", None),
    (
        "month",
        gt.RangeError,
        gt.TimeFormat.iso(),
        "2026-13-01T00:00:00Z",
        "range",
        "month",
    ),
    ("day", gt.RangeError, gt.TimeFormat.iso(), "2026-11-31T00:00:00Z", "range", "day"),
    (
        "hour",
        gt.RangeError,
        gt.TimeFormat.iso(),
        "2026-11-30T24:00:00Z",
        "range",
        "hour",
    ),
    ("empty", gt.TimeError, gt.TimeFormat.iso(), "", "shape", None),
    ("never_zero", gt.TimeError, gt.TimeFormat.epoch("filetime"), "0", "never", None),
    (
        "never_max",
        gt.TimeError,
        gt.TimeFormat.epoch("filetime"),
        "9223372036854775807",
        "never",
        None,
    ),
    (
        "unit_needed",
        gt.TimeError,
        gt.TimeFormat.epoch(),
        "133444736000000000",
        "unit_needed",
        None,
    ),
    (
        "no_year",
        gt.TimeError,
        gt.TimeFormat.syslog(),
        "Dec  2 02:36:46",
        "no_year",
        None,
    ),
    ("tai64n_short", gt.TimeError, gt.TimeFormat.tai64n(), "@4000", "shape", None),
]


@pytest.mark.parametrize(
    ("error", "fmt", "text", "kind", "detail"),
    [r[1:] for r in ERRORS],
    ids=[r[0] for r in ERRORS],
)
def test_a_text_no_format_reads_raises_its_kind(
    error: type[gt.TimeError],
    fmt: gt.TimeFormat,
    text: str,
    kind: str,
    detail: str | None,
) -> None:
    with pytest.raises(error) as caught:
        gt.parse(fmt, text)
    assert (caught.value.kind, caught.value.detail) == (kind, detail)
    assert isinstance(caught.value, (grippo.GrippoError, ValueError))


@pytest.mark.parametrize(
    ("build", "kind"),
    [
        (lambda: gt.TimeFormat.strptime("%Y %?"), "directive"),
        (lambda: gt.TimeFormat.strptime("%Y %Z"), "directive"),
        (lambda: gt.TimeFormat.java("yyyy 'unclosed"), "pattern"),
        (lambda: gt.TimeFormat.chrono("%Q"), "directive"),
        (lambda: gt.RenderFormat.strftime("%Y", "chrono"), "directive"),
    ],
)
def test_a_format_that_does_not_build_raises_format_error(
    build: object, kind: str
) -> None:
    with pytest.raises(gt.FormatError) as caught:
        build()  # type: ignore[operator]
    assert caught.value.kind == kind
    assert isinstance(caught.value, ValueError)


@pytest.mark.parametrize(
    ("build", "error"),
    [
        (lambda: gt.TimeFormat.epoch("fortnights"), ValueError),
        (lambda: gt.TimeFormat.iso("lenient"), ValueError),
        (lambda: gt.TimeFormat.strptime("%Y", "cobol"), ValueError),
        (lambda: gt.RenderFormat.rfc3339("digits:10"), ValueError),
        (lambda: gt.RenderFormat.rfc3339("tenths"), ValueError),
        (lambda: gt.TimeReader([gt.TimeFormat.iso()], dst="never"), ValueError),
        (lambda: gt.TimeReader([gt.TimeFormat.iso()], year_rule="last"), ValueError),
        (lambda: gt.TimeReader(gt.TimeFormat.iso()), TypeError),
        (
            lambda: gt.TimeReader([gt.TimeFormat.iso()]).read_many("2026-11-30"),
            TypeError,
        ),
        (lambda: gt.parse(gt.TimeFormat.iso(), object()), TypeError),
        (
            lambda: gt.parse(gt.TimeFormat.iso(), "2026-01-01T00:00:00Z", zone=5),
            TypeError,
        ),
        (
            lambda: gt.parse(
                gt.TimeFormat.iso(), "2026-01-01T00:00:00", now=dt.datetime(2026, 1, 1)
            ),
            ValueError,
        ),
        (
            lambda: gt.parse(
                gt.TimeFormat.iso(), "2026-01-01T00:00:00", zone="Mars/Olympus"
            ),
            ValueError,
        ),
        (lambda: gt.render(1.5, gt.RenderFormat.date()), TypeError),
        (lambda: gt.render(True, gt.RenderFormat.date()), TypeError),
    ],
)
def test_a_bad_argument_raises_value_error_or_type_error(
    build: object, error: type[Exception]
) -> None:
    with pytest.raises(error):
        build()  # type: ignore[operator]


@pytest.mark.parametrize("value", [None, True, [1], (1,), {"a": 1}])
def test_a_value_no_format_reads_is_a_shape_error(value: object) -> None:
    reader = gt.TimeReader([gt.TimeFormat.iso()])
    with pytest.raises(gt.TimeError) as caught:
        reader.read(value)  # type: ignore[arg-type]
    assert caught.value.kind == "shape"
    assert reader.read_many([value, "2026-11-30T10:00:00Z"])[0] is None  # type: ignore[list-item]


def test_a_number_reads_as_a_count_and_as_its_digits() -> None:
    seconds = gt.TimeFormat.epoch("seconds")
    assert gt.parse_value(seconds, 1_700_000_000).ns == 1_700_000_000 * 10**9
    assert gt.parse_value(seconds, 1_700_000_000.5).ns == 1_700_000_000_500_000_000
    reader = gt.TimeReader([gt.TimeFormat.epoch("millis")])
    assert reader.read(1_700_000_000_123).ns == 1_700_000_000_123_000_000
    with pytest.raises(gt.TimeError):
        gt.parse_value(gt.TimeFormat.iso(), 20261130)
    # Past 64 bits a count keeps its last digit.
    nanos, late = gt.TimeFormat.epoch("nanos"), 10**20 + 1
    assert gt.parse(nanos, late).ns == gt.parse(nanos, str(late)).ns == late
    assert gt.parse_any([nanos], -late).ns == -late
    assert gt.TimeReader([nanos]).read(late).ns == late
    assert gt.TimeReader([nanos]).read_many([late])[0].ns == late


def test_parse_any_takes_the_first_format_that_reads() -> None:
    formats = [gt.TimeFormat.http_date(), gt.TimeFormat.iso(), gt.TimeFormat.epoch()]
    for text, ns in [
        ("26/Nov/2026:11:22:33 +1100", civil_ns("2026-11-26 00:22:33")),
        ("2026-11-26T00:22:33Z", civil_ns("2026-11-26 00:22:33")),
        ("1700000000", 1_700_000_000 * 10**9),
    ]:
        assert gt.parse_any(formats, text).ns == ns
        assert gt.parse_any(iter(formats), text.encode()).ns == ns
    assert gt.parse_any(formats, 1_700_000_000).ns == 1_700_000_000 * 10**9
    with pytest.raises(gt.TimeError):
        gt.parse_any(formats, "no stamp here")
    with pytest.raises(gt.TimeError):
        gt.parse_any([], "2026-11-26T00:22:33Z")


# ---- zones, daylight saving and the chain a reader reads under ----

SYDNEY = zoneinfo.ZoneInfo("Australia/Sydney")
NEW_YORK = zoneinfo.ZoneInfo("America/New_York")


def local(text: str, zone: zoneinfo.ZoneInfo, fold: int) -> int:
    """Return the nanoseconds of the local time `text` in `zone`."""
    moment = dt.datetime.fromisoformat(text).replace(tzinfo=zone, fold=fold)
    return int((moment - EPOCH).total_seconds()) * 10**9


GAP = "2026-10-04 02:30:00"
FOLD = "2026-04-05 02:30:00"
PLAIN = "2026-07-04 12:00:00"


@pytest.mark.parametrize(
    ("text", "dst", "resolution", "want"),
    [
        (PLAIN, "compatible", "unique", local(PLAIN, SYDNEY, 0)),
        (GAP, "compatible", "gap", local(GAP, SYDNEY, 0)),
        (GAP, "earlier", "gap", min(local(GAP, SYDNEY, 0), local(GAP, SYDNEY, 1))),
        (GAP, "later", "gap", max(local(GAP, SYDNEY, 0), local(GAP, SYDNEY, 1))),
        (FOLD, "compatible", "fold", local(FOLD, SYDNEY, 0)),
        (FOLD, "earlier", "fold", local(FOLD, SYDNEY, 0)),
        (FOLD, "later", "fold", local(FOLD, SYDNEY, 1)),
    ],
)
def test_a_local_time_in_a_gap_or_fold_resolves_as_the_rule_says(
    text: str, dst: str, resolution: str, want: int
) -> None:
    reader = gt.TimeReader(
        [gt.TimeFormat.strptime("%Y-%m-%d %H:%M:%S")], zone=SYDNEY, dst=dst
    )
    stamp = reader.read(text)
    assert (stamp.ns, stamp.resolution) == (want, resolution)
    assert (stamp.zone_from, stamp.offset) == ("reader", None)
    expected_offset = dt.datetime.fromtimestamp(want // 10**9, SYDNEY).utcoffset()
    assert stamp.effective == expected_offset


@pytest.mark.parametrize(("text", "detail"), [(GAP, "gap"), (FOLD, "fold")])
def test_reject_refuses_a_gap_and_a_fold(text: str, detail: str) -> None:
    reader = gt.TimeReader(
        [gt.TimeFormat.strptime("%Y-%m-%d %H:%M:%S")],
        zone="Australia/Sydney",
        dst="reject",
    )
    with pytest.raises(gt.TimeError) as caught:
        reader.read(text)
    assert (caught.value.kind, caught.value.detail) == ("dst", detail)


def test_a_stamp_takes_the_zone_the_nearest_scope_names() -> None:
    fmt = gt.TimeFormat.strptime("%Y-%m-%d %H:%M:%S")
    text = "2026-07-04 12:00:00"
    reader = gt.TimeReader([fmt], zone=NEW_YORK, fallback="utc")
    want = {
        "reader": (local(text, NEW_YORK, 0), reader.read(text)),
        "record": (local(text, SYDNEY, 0), reader.read(text, zone="Australia/Sydney")),
    }
    for source, (ns, stamp) in want.items():
        assert (stamp.ns, stamp.zone_from) == (ns, source)
    batch = reader.read_many([text], zone=SYDNEY)[0]
    assert (batch.ns, batch.zone_from) == (local(text, SYDNEY, 0), "batch")
    # A `Zone` is the zone it holds, with no name to look up again.
    named = gt.TimeReader([fmt], names=gt.ZoneNames(aliases={"UTC": "+05:00"}))
    for zone, hours in [
        (gt.Zone("EST5EDT,M3.2.0,M11.1.0"), -4),
        (gt.Zone("UTC"), 0),
        (dt.timezone(dt.timedelta(hours=3)), 3),
        ("UTC", 5),
    ]:
        for one, source in [
            (named.read(text, zone=zone), "record"),
            (named.read_many([text], zone=zone)[0], "batch"),
        ]:
            assert (one.effective, one.zone_from) == (dt.timedelta(hours=hours), source)
    bare = gt.TimeReader([fmt]).read(text)
    assert (bare.ns, bare.zone_from) == (civil_ns(text), "fallback")
    named = gt.TimeReader([gt.TimeFormat.iso()], zone=NEW_YORK).read(
        "2026-07-04T12:00:00+02:00"
    )
    assert (named.zone_from, named.offset) == ("text", dt.timedelta(hours=2))
    count = gt.TimeReader([gt.TimeFormat.epoch("seconds")], zone=NEW_YORK).read(
        "1700000000"
    )
    assert count.zone_from == "format"


def test_a_record_zone_that_names_none_is_a_zone_error() -> None:
    reader = gt.TimeReader([gt.TimeFormat.strptime("%Y-%m-%d %H:%M:%S")])
    with pytest.raises(gt.ZoneError) as caught:
        reader.read(PLAIN, zone="Mars/Olympus")
    assert (caught.value.kind, caught.value.detail) == ("zone", "unknown")
    assert isinstance(caught.value, gt.TimeError)


def test_a_stamp_with_no_year_takes_one_from_now() -> None:
    now = dt.datetime(2027, 1, 2, tzinfo=UTC)
    stamp = "Dec 31 23:59:59"
    nearest = gt.TimeReader([gt.TimeFormat.syslog()], now=now).read(stamp)
    this_year = gt.TimeReader(
        [gt.TimeFormat.syslog()], now=now, year_rule="this_year"
    ).read(stamp)
    assert nearest.timestamp == dt.datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)
    assert this_year.timestamp == dt.datetime(2027, 12, 31, 23, 59, 59, tzinfo=UTC)
    assert (
        gt.parse(gt.TimeFormat.syslog(), stamp, now=now).timestamp == nearest.timestamp
    )
    assert gt.parse(gt.TimeFormat.syslog(), stamp, year=1999).timestamp.year == 1999


def test_a_time_of_day_takes_the_date_it_is_given() -> None:
    reader = gt.TimeReader([gt.TimeFormat.strptime("%H:%M:%S")])
    stamp = reader.read("10:11:12", date=dt.date(2026, 11, 30))
    assert stamp.timestamp == dt.datetime(2026, 11, 30, 10, 11, 12, tzinfo=UTC)
    batch = reader.read_many(["10:11:12"], date=dt.date(2026, 11, 30))
    assert batch[0] == stamp


def test_zone_reads_every_form_of_zone() -> None:
    at = dt.datetime(2026, 7, 4, 12, tzinfo=UTC)
    for given, name in [
        ("Australia/Sydney", "Australia/Sydney"),
        (b"Australia/Sydney", "Australia/Sydney"),
        (SYDNEY, "Australia/Sydney"),
        (grippo.time.Zone("Australia/Sydney"), "Australia/Sydney"),
        ("+10:00", None),
        (dt.timezone(dt.timedelta(hours=10)), None),
        ("UTC", "UTC"),
    ]:
        zone = gt.Zone(given)
        assert zone.name == name
        stamp = gt.parse(gt.TimeFormat.strptime("%Y-%m-%d"), "2026-07-04", zone=given)
        assert stamp.effective == zone.offset_at(at)
    assert repr(gt.Zone("Australia/Sydney")) == "Zone('Australia/Sydney')"
    assert repr(gt.Zone("+10:00")) == "Zone('+10:00')"
    assert (
        gt.Zone("Australia/Sydney").offset_at(at) == at.astimezone(SYDNEY).utcoffset()
    )
    assert gt.Zone("Australia/Sydney").offset_at(
        gt.parse(gt.TimeFormat.iso(), "2026-01-01T00:00:00Z")
    ) == dt.timedelta(hours=11)
    with pytest.raises(ValueError, match="naive"):
        gt.Zone("UTC").offset_at(dt.datetime(2026, 1, 1))


def test_zone_names_read_aliases_abbreviations_and_windows_names() -> None:
    names = gt.ZoneNames(aliases={"edt": "America/New_York"}, windows=True)
    assert names.zone("EDT").name == "America/New_York"
    # An alias may stand for a Windows name, and the aliases may be any mapping.
    aliases = MappingProxyType({"SYD": "AUS Eastern Standard Time"})
    assert gt.ZoneNames(aliases=aliases, windows=True).zone("SYD").name is not None
    with pytest.raises(gt.ZoneError):
        gt.ZoneNames(aliases=aliases)
    with pytest.raises(gt.ZoneError):
        gt.ZoneNames().zone("EDT")
    assert gt.ZoneNames().abbreviation("CET").offset_at(
        dt.datetime(2026, 7, 4, tzinfo=UTC)
    ) == dt.timedelta(hours=1)
    held = gt.Zone("Asia/Kolkata")
    assert gt.ZoneNames().abbreviation(held).name == held.name
    with pytest.raises(gt.ZoneError) as caught:
        gt.ZoneNames().abbreviation("IST")
    assert caught.value.detail == "ambiguous"
    reader = gt.TimeReader(
        [gt.TimeFormat.rfc2822()], names=gt.ZoneNames(aliases={"IST": "Asia/Kolkata"})
    )
    assert reader.read("Sat, 04 Jul 2026 12:00:00 IST").ns == civil_ns(
        "2026-07-04 06:30:00"
    )


def windows_zones() -> list[pytest.ParameterSet]:
    rows = []
    for file in committed_files(["windows-zones"]):
        for line in file.texts():
            name, _, ident = line.partition("\t")
            rows.append(pytest.param(name, ident, id=name))
    return rows


@pytest.mark.parametrize(("name", "ident"), windows_zones())
def test_a_windows_zone_name_reads_as_the_zone_cldr_gives_it(
    name: str, ident: str
) -> None:
    want = zoneinfo.ZoneInfo(ident)
    winter, summer = (
        dt.datetime(2026, 1, 15, tzinfo=UTC),
        dt.datetime(2026, 7, 15, tzinfo=UTC),
    )
    on = gt.ZoneNames(windows=True)
    for text in (name, name.lower(), name.upper()):
        zone = on.zone(text)
        assert zone.name == ident or [
            zone.offset_at(at) for at in (winter, summer)
        ] == [want.utcoffset(at) for at in (winter, summer)]
    assert (not name.startswith("UTC")) == (not _reads(gt.ZoneNames(), name))


def _reads(names: gt.ZoneNames, text: str) -> bool:
    try:
        names.zone(text)
    except gt.ZoneError:
        return False
    return True


class Odd(dt.datetime):
    """A datetime whose offset and microsecond the C code never checked."""

    offset: Any = dt.timedelta(0)
    microsecond: Any = 0

    def utcoffset(self) -> Any:
        return self.offset


@pytest.mark.parametrize("micros", [1, 500_000, 999_999, -1, -3_600_000_001])
def test_an_offset_of_part_of_a_second_moves_the_instant(micros: int) -> None:
    zone = dt.timezone(dt.timedelta(microseconds=micros))
    at = dt.datetime(2026, 1, 1, 12, tzinfo=zone)
    want = (at - dt.datetime(1970, 1, 1, tzinfo=UTC)) // dt.timedelta(microseconds=1)
    assert gt.render(at, gt.RenderFormat.epoch_nanos()) == str(want * 1_000)
    # A `Zone` holds whole seconds alone.
    with pytest.raises(ValueError, match="whole seconds"):
        gt.Zone(zone)


def test_a_part_out_of_range_is_a_value_error() -> None:
    # Each wraps to one in range in the integer it is turned into.
    wide = SimpleNamespace(days=2**60, seconds=0, microseconds=0)
    for part, value in [("offset", wide), ("microsecond", 4_294_968)]:
        at = type("At", (Odd,), {part: value})(2026, 1, 1, tzinfo=UTC)
        with pytest.raises(ValueError, match="either side of UTC|range"):
            gt.render(at, gt.RenderFormat.epoch_nanos())


# ---- Stamp and render ----


def test_a_stamp_is_a_value() -> None:
    fmt = gt.TimeFormat.iso()
    a = gt.parse(fmt, "2026-11-30T10:00:00.123456789+10:00")
    assert a == gt.parse(fmt, b"2026-11-30T10:00:00.123456789+10:00")
    assert hash(a) == hash(gt.parse(fmt, "2026-11-30T10:00:00.123456789+10:00"))
    assert a != gt.parse(fmt, "2026-11-30T10:00:00.123456789Z")
    assert a.timestamp == dt.datetime(2026, 11, 30, 0, 0, 0, 123456, tzinfo=UTC)
    assert (a.offset, a.effective) == (dt.timedelta(hours=10), dt.timedelta(hours=10))
    assert (
        repr(a) == "Stamp('2026-11-30T10:00:00.123456789+10:00', "
        "zone_from='text', resolution='unique')"
    )
    assert repr(gt.TimeFormat.strptime("%Y")) == "TimeFormat(strptime, '%Y')"
    assert (
        gt.TimeFormat.iso() == gt.TimeFormat.iso("grok") != gt.TimeFormat.iso("strict")
    )
    assert gt.TimeFormat.iso("strict", seconds_optional=True) != gt.TimeFormat.iso(
        "strict"
    )


def test_an_instant_past_the_years_python_holds_has_no_timestamp() -> None:
    stamp = gt.parse(gt.TimeFormat.iso(), "0000-01-01T00:00:00Z")
    assert stamp.ns == civil_ns("0000-01-01 00:00:00")
    with pytest.raises(ValueError):
        stamp.timestamp  # noqa: B018


INSTANT = civil_ns("2026-11-30 00:00:00.123456789")
RENDERS = [
    (gt.RenderFormat.rfc3339("digits:3"), "2026-11-30T10:00:00.123+10:00"),
    (gt.RenderFormat.rfc3339("trimmed:0"), "2026-11-30T10:00:00.123456789+10:00"),
    (gt.RenderFormat.rfc3339("groups:3"), "2026-11-30T10:00:00.123456789+10:00"),
    (gt.RenderFormat.rfc3339("digits:0"), "2026-11-30T10:00:00+10:00"),
    (gt.RenderFormat.epoch_seconds(), f"{INSTANT // 10**9}.{INSTANT % 10**9}"),
    (gt.RenderFormat.epoch_millis(), str(INSTANT // 10**6)),
    (gt.RenderFormat.epoch_micros(), str(INSTANT // 10**3)),
    (gt.RenderFormat.epoch_nanos(), str(INSTANT)),
    (gt.RenderFormat.date(), "2026-11-30"),
    (gt.RenderFormat.strftime("%d/%b/%Y:%H:%M:%S %z"), "30/Nov/2026:10:00:00 +1000"),
    (gt.RenderFormat.strftime("yyyy-MM-dd HH:mm", "java"), "2026-11-30 10:00"),
    (gt.RenderFormat.java("yyyy-MM-dd HH:mm"), "2026-11-30 10:00"),
]


@pytest.mark.parametrize(
    ("fmt", "text"), RENDERS, ids=[f"{f.kind}-{i}" for i, (f, _) in enumerate(RENDERS)]
)
def test_an_instant_is_written_as_the_format_says(
    fmt: gt.RenderFormat, text: str
) -> None:
    stamp = gt.parse(gt.TimeFormat.iso(), "2026-11-30T10:00:00.123456789+10:00")
    assert gt.render(stamp, fmt, AEST) == text
    assert gt.render(stamp.ns, fmt, "+10:00") == text
    assert gt.render(stamp, fmt, zoneinfo.ZoneInfo("Australia/Brisbane")) == text


def test_every_corpus_stamp_renders_back_to_its_instant() -> None:
    fmt = gt.RenderFormat.rfc3339("trimmed:0")
    for text, ns, _ in iso_stamps()[:500]:
        written = gt.render(ns, fmt)
        assert gt.parse(gt.TimeFormat.iso(), written).ns == ns, text


def test_render_takes_a_datetime_and_refuses_a_naive_one() -> None:
    moment = dt.datetime(2026, 11, 30, 10, tzinfo=AEST)
    assert (
        gt.render(moment, gt.RenderFormat.rfc3339(), moment.tzinfo)
        == "2026-11-30T10:00:00+10:00"
    )
    with pytest.raises(ValueError, match="naive"):
        gt.render(dt.datetime(2026, 11, 30), gt.RenderFormat.date())


# 2016-12-31T23:59:59Z, the second before the leap second that ended that year.
BEFORE_LEAP = 1_483_228_799


@pytest.mark.parametrize(
    ("secs", "nanos", "fmt", "zone", "want"),
    [
        (BEFORE_LEAP, 1_000_000_000, "digits:0", None, "2016-12-31T23:59:60Z"),
        (BEFORE_LEAP, 1_500_000_000, "digits:3", None, "2016-12-31T23:59:60.500Z"),
        (
            BEFORE_LEAP,
            1_500_000_000,
            "trimmed:0",
            "+11:00",
            "2017-01-01T10:59:60.5+11:00",
        ),
        (-1, 1_250_000_000, "digits:2", None, "1969-12-31T23:59:60.25Z"),
        (BEFORE_LEAP, 999_999_999, "digits:3", None, "2016-12-31T23:59:59.999Z"),
        (BEFORE_LEAP + 1, 0, "digits:0", None, "2017-01-01T00:00:00Z"),
    ],
)
def test_render_parts_writes_a_leap_second_as_second_60(
    secs: int, nanos: int, fmt: str, zone: str | None, want: str
) -> None:
    assert gt.render_parts(secs, nanos, gt.RenderFormat.rfc3339(fmt), zone) == want


@pytest.mark.parametrize(
    ("secs", "nanos", "fmt"),
    [
        (BEFORE_LEAP - 1, 1_000_000_000, gt.RenderFormat.rfc3339()),
        (BEFORE_LEAP, 2_000_000_000, gt.RenderFormat.rfc3339()),
        (BEFORE_LEAP, 1_000_000_000, gt.RenderFormat.epoch_seconds()),
        (2**62, 0, gt.RenderFormat.rfc3339()),
    ],
)
def test_render_parts_refuses_what_is_not_a_leap_second(
    secs: int, nanos: int, fmt: gt.RenderFormat
) -> None:
    with pytest.raises(gt.TimeError):
        gt.render_parts(secs, nanos, fmt)


# ---- the GIL ----


def test_a_large_batch_lets_go_of_the_gil_and_a_small_one_keeps_it() -> None:
    reader = gt.TimeReader([gt.TimeFormat.iso()])
    before = _detached_calls()
    reader.read_many(["2026-11-30T10:00:00Z"] * 10)
    assert _detached_calls() == before
    reader.read_many(["2026-11-30T10:00:00.123456789+10:00"] * 200)
    assert _detached_calls() == before + 1


# ---- number ----


def json_numbers() -> list[str]:
    token = re.compile(r"(?<![\w.\"-])-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?![\w.\"])")
    seen: dict[str, None] = {}
    for file in committed_files(["json"]):
        for text in file.texts():
            for match in token.finditer(text):
                seen.setdefault(match.group(0))
                if len(seen) >= LIMIT:
                    return list(seen)
    return list(seen)


def cel_number(text: str) -> int | float | None:
    """Return what CEL reads a JSON number as: a 64-bit int, else the nearest double."""
    if re.fullmatch(r"-?\d+", text):
        if text == "-0":
            return -0.0
        n = int(text)
        if -(2**63) <= n < 2**64:
            return n
    value = float(text)
    return None if value in (float("inf"), float("-inf")) else value


def exact_number(text: str) -> int | float | None:
    """Return what the exact reading gives: no value for a whole number past 64 bits."""
    if re.fullmatch(r"-?\d+", text):
        n = int(text)
        return n if -(2**63) <= n < 2**64 else None
    return cel_number(text)


def test_a_json_number_reads_as_cel_reads_it() -> None:
    tokens = json_numbers()
    assert len(tokens) > 100
    for text in tokens:
        got = number.read(text, "cel")
        want = cel_number(text)
        assert (got, type(got)) == (want, type(want)), text
        got = number.read(text)
        want = exact_number(text)
        assert (got, type(got)) == (want, type(want)), text


@pytest.mark.parametrize(
    ("text", "exact", "value", "cel"),
    [
        ("18446744073709551616", None, "18446744073709551616", 1.8446744073709552e19),
        ("-9223372036854775809", None, "-9223372036854775809", -9.223372036854776e18),
        (
            "18446744073709551615",
            18446744073709551615,
            18446744073709551615,
            18446744073709551615,
        ),
        ("1e999", None, "1e999", None),
        ("-0", 0, 0, -0.0),
        ("+7", 7, 7, 7),
        ("007", 7, 7, 7),
        ("1.50", 1.5, 1.5, 1.5),
        (" 1", None, None, None),
        ("nan", None, None, None),
        ("0x10", None, None, None),
        ("", None, None, None),
    ],
)
def test_the_two_readings_differ_past_64_bits(
    text: str, exact: object, value: object, cel: object
) -> None:
    assert number.read(text) == exact
    assert number.value(text) == value
    assert number.read(text, "cel") == cel


@pytest.mark.parametrize(
    ("text", "hint", "want"),
    [
        ("42", "int", 42),
        (b"-42", "int", -42),
        ("18446744073709551615", "int", 18446744073709551615),
        ("18446744073709551616", "int", None),
        ("1.5e3", "float", 1500.0),
        ("1.5", "int", None),
        ("42", "float", 42.0),
        ("abc", "float", None),
        ("42", "text", None),
        ("true", "bool", None),
    ],
)
def test_a_hint_reads_text_as_the_number_it_says(
    text: object, hint: str, want: object
) -> None:
    got = number.from_hint(text, hint)  # type: ignore[arg-type]
    assert got == want
    assert type(got) is type(want)


def test_number_arguments_are_checked() -> None:
    with pytest.raises(ValueError):
        number.read("1", "round")
    with pytest.raises(ValueError):
        number.from_hint("1", "complex")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        number.from_hint(1, "int")  # type: ignore[arg-type]


# ---- cost, fp and score, against the tables the crate embeds ----


def f32(text: str) -> float:
    return struct.unpack("f", struct.pack("f", float(text)))[0]


def table(path: Path) -> list[list[str]]:
    return [
        line.split("\t")
        for line in path.read_text(encoding="utf-8").splitlines()[1:]
        if line
    ]


def test_the_score_table_reads_as_the_file_writes_it() -> None:
    rows = table(CORE / "score" / "marks.tsv")
    assert len(rows) == len(score.all())
    for (job, readers, got), row in zip(score.all(), rows, strict=True):
        marks = [None if cell == "-" else int(cell) for cell in row[2:]]
        assert [job, " ".join(readers)] == row[:2]
        assert [got.common, got.faster, got.small] == marks
        held = [mark for mark in marks if mark is not None]
        assert got.overall == math.floor(sum(held) / len(held) + 0.5)
        floors = (score.FLOOR.common, score.FLOOR.faster, score.FLOOR.small)
        low = any(m is not None and m < f for m, f in zip(marks, floors, strict=True))
        known = None if None in marks else got.overall >= score.PASS
        assert got.passes is (False if low else known)
        assert all(score.of(name) == got for name in readers)
        assert ("not counted" in str(got)) is (None in marks)
    for name, field in FIELDS.items():
        assert field.score == score.of(f"field.{name}")
        assert (field.score is None) is (name == "SEMVER")
    assert score.FLOOR.passes is False
    assert score.of("field.NO_SUCH_FIELD") is None


def test_the_fp_table_reads_as_the_files_write_it() -> None:
    rows = [
        row
        for name in ("field", "parser")
        for row in table(CORE / "fp" / f"{name}.tsv")
    ]
    got = fp.all()
    assert [name for name, _ in got] == [row[0] for row in rows]
    blank = lambda cell: "" if cell == "-" else cell
    for (name, est), row in zip(got, rows, strict=True):
        _, value, method, basis, wrong, counted, corpus, date, _definition, note = row
        assert fp.of(name) == est
        kind, _, check = name.partition(".")
        assert fp.of_in(kind, check) == est
        assert (est.value, est.method, est.wrong, est.counted) == (
            int(value),
            method,
            int(wrong),
            int(counted),
        )
        assert est.basis == (() if basis == "-" else tuple(basis.split("+")))
        assert (est.corpus, est.date, est.note) == (blank(corpus), date, blank(note))
        assert str(est).startswith(f"fp {est.value} ({est.method}")
        assert est.over_estimate(est.value - 1) is (est.value > 0)
        assert not est.over_estimate(fp.NO_THRESHOLD)
    assert fp.of("field.no-such-scanner") is None
    assert fp.of("nodot") is None
    assert fp.definition_hash("") == 0x2D06800538D394C2


def test_the_cost_table_reads_as_the_file_writes_it() -> None:
    names = cost.primitives()
    if platform.machine() not in ("x86_64", "AMD64"):
        assert names == []
        assert cost.of("memchr") is None
        return
    rows = {row[0]: row for row in table(CORE / "cost" / "x86_64.tsv")}
    assert names == sorted(rows)
    for name, row in rows.items():
        got = cost.of(name)
        assert got is not None
        hit, miss = got.hit, got.miss
        assert (hit.fixed_ns, hit.ns_per_byte) == (f32(row[2]), f32(row[3]))
        assert (miss.fixed_ns, miss.ns_per_byte) == (f32(row[4]), f32(row[5]))
        assert got.label() == hit.ns(cost.REFERENCE_BYTES)
        assert got.ns(256, 1.0) == hit.ns(256)
        assert got.ns(256, 0.0) == miss.ns(256)
        assert got.ns(256, 7.0) == hit.ns(256)
        assert 2 ** got.band() <= max(got.label(), 1.0) < 2 ** (got.band() + 1)
    assert cost.of("no-such-primitive") is None
    assert cost.Cost(cost.Linear(1.0, 0.5), cost.Linear(2.0, 0.0)).ns(10, 0.5) == 4.0


def test_the_stub_names_every_new_module_function() -> None:
    for module in (gt, number, cost, fp):
        for name in module.__all__:
            assert hasattr(module, name), (module.__name__, name)
    assert CORPUS.is_dir()
