#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/corpus_fetch.py
# Purpose:   Fetch the real-world corpus's local tier and re-check committed sources
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Fetch the sources the corpus manifest names, crates/grippo-bench/benches/instr/fixtures/manifest.toml.

Local sources land in the cache, $GRIPPO_CORPUS or ~/.cache/grippo-corpus,
at <cache>/<id>/<path>, with `.lines` added where the row extracts. Each
download is checked against the row's sha256 and a mismatch stops the run.
So is what a row keeps against its `bytes`, which a reader holds a cached file to.
Each run rebuilds every file from the upstream copy kept in the cache, which is
downloaded again when it no longer has the row's sha256, and rewrites only a
file that differs.

    scripts/corpus_fetch.py                 every local source
    scripts/corpus_fetch.py --only loghub-2k
    scripts/corpus_fetch.py --tag access    local sources holding a tag
    scripts/corpus_fetch.py --check         also re-download every committed
                                            file and check it still builds the
                                            committed copy

A source with `fetch = "own"` is one we produced, with scripts/own_logs.py or
scripts/windows_lab.py. It has no upstream, so --check only re-hashes its files.
"""

import argparse
import contextlib
import fnmatch
import gzip
import hashlib
import http.client
import io
import json
import os
import re
import shlex
import struct
import sys
import tarfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "crates" / "grippo-bench" / "benches" / "instr" / "fixtures"
ATTEMPTS = 3
STALL_SECONDS = 60
RETRY_WAIT_SECONDS = 10
GZIP = b"\x1f\x8b"


def cache_dir() -> Path:
    env = os.environ.get("GRIPPO_CORPUS")
    return Path(env) if env else Path.home() / ".cache" / "grippo-corpus"


def yaml_scalar(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] == "'":
        return v[1:-1].replace("''", "'")
    if len(v) >= 2 and v[0] == v[-1] == '"':
        return json.loads(v) if "\\" in v else v[1:-1]
    return v


def ex_uap(data: bytes) -> list[str]:
    out = []
    for line in data.decode("utf-8").splitlines():
        m = re.match(r"\s*-?\s*user_agent_string:\s*(.+)$", line)
        if m:
            out.append(yaml_scalar(m.group(1)))
    return out


def ex_cri(data: bytes) -> list[str]:
    pat = re.compile(r'"([^"\\(]*\b(?:stdout|stderr) [^"\\]*)"')
    return pat.findall(data.decode("utf-8"))


def ex_go_strings(data: bytes) -> list[str]:
    out = []
    for line in data.decode("utf-8").splitlines():
        m = re.match(r'^\s*"(.+)",\s*$', line)
        if m:
            out.append(m.group(1).replace('\\"', '"'))
    return out


def ex_py_parse(data: bytes) -> list[str]:
    return re.findall(r'parse\(\s*["\']([^"\'\\]{4,80})["\']', data.decode("utf-8"))


def ex_cel(data: bytes) -> list[str]:
    out = []
    for line in data.decode("utf-8").splitlines():
        m = re.match(r'^\s*expr:\s*"((?:[^"\\]|\\.)*)"\s*$', line)
        if m and "\\n" not in m.group(1):
            text = (
                m.group(1).replace('\\"', '"').replace("\\'", "'").replace("\\\\", "\\")
            )
            out.append(text)
    return out


def ex_nasa_anon(data: bytes) -> list[str]:
    """Each line with its client host swapped for a stand-in: an IPv4 address
    for 198.18.0.0/15, a name for h<n>.example.<its top-level domain>."""
    hosts = {}
    out = []
    for line in data.decode("utf-8", "surrogateescape").splitlines():
        host, sep, rest = line.partition(" ")
        if not sep:
            continue
        if host not in hosts:
            n = len(hosts) + 1
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
                hosts[host] = f"198.{18 + n // 65536}.{n // 256 % 256}.{n % 256}"
            else:
                tld = host.rsplit(".", 1)[-1].lower() if "." in host else "invalid"
                hosts[host] = f"h{n}.example.{tld}"
        out.append(hosts[host] + " " + rest)
    return out


def ex_lines(data: bytes) -> list[str]:
    """Return each line as it stands."""
    return data.decode("utf-8").splitlines()


def ex_log_lines(data: bytes) -> list[str]:
    """Return each line of a log, split at a newline alone, its CR dropped."""
    text = data.decode("utf-8", "surrogateescape")
    return [line.removesuffix("\r") for line in text.split("\n")]


def ex_splunk_raw(data: bytes) -> list[str]:
    """Return the one-line events of a Splunk JSON export as they were logged."""
    events = [json.loads(line) for line in data.splitlines()]
    raws = [event["result"]["_raw"].strip() for event in events if "result" in event]
    return [raw for raw in raws if "\n" not in raw]


def ex_rst_json(data: bytes) -> list[str]:
    """Return each indented block of a reStructuredText page that is one JSON
    object or array, written compact on one line."""
    out = []
    for block in re.split(r"\n(?=\S)", data.decode("utf-8")):
        text = block.partition("\n")[2]
        try:
            record = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict | list):
            out.append(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
    return out


def ex_shell_lines(data: bytes) -> list[str]:
    """Return each line with the lines its trailing backslashes continue it
    onto joined by one space, outer white space dropped."""
    joined = re.sub(r"[ \t]*\\\r?\n[ \t]*", " ", data.decode("utf-8"))
    return [line.strip() for line in joined.splitlines()]


def ex_json_array(data: bytes) -> list[str]:
    """Return each member of a JSON array, written compact on one line."""
    return [
        json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        for record in json.loads(data)
    ]


def valid_date(text: str) -> bool:
    """Whether the YYYY-MM-DD at the head of `text` is a day of the proleptic
    Gregorian calendar, a year before 1 and a leading `-` included."""
    m = re.match(r"(-?\d+)-(\d\d)-(\d\d)", text)
    year, month, day = (int(g) for g in m.groups())
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    return 1 <= month <= 12 and 1 <= day <= days[month - 1]


def ex_dfdatetime_pairs(data: bytes) -> list[str]:
    """`class<TAB>count<TAB>text`: each count a dfdatetime test pairs with a
    date text, from the text to the count or the count to the text. A count
    that isn't a plain number and a text with an offset are left out."""
    plain = r"-?\d+(?:\.\d+)?"
    when = re.compile(r"\d{4}-\d\d-\d\d(?: \d\d:\d\d:\d\d(?:\.\d+)?)?")
    out = []
    name = count = text = None
    for line in data.decode("utf-8").splitlines():
        if m := re.match(r"class (\w+)Test\(", line):
            name = None if m.group(1).endswith("Epoch") else m.group(1)
        elif re.match(r"\s*def test", line):
            count = text = None
        elif "timestamp=" in line and "_timestamp" not in line:
            m = re.search(rf"(?<![\w.])timestamp=({plain})\)?\s*$", line)
            count = m.group(1) if m and "time_zone_offset" not in line else None
        elif m := re.search(r'assertEqual\(date_time_string, "([^"]+)"\)', line):
            if name and count and when.fullmatch(m.group(1)):
                out.append(f"{name}\t{count}\t{m.group(1)}")
        elif m := re.search(r'CopyFromDateTimeString\("([^"]+)"\)', line):
            text = m.group(1) if when.fullmatch(m.group(1)) else None
        elif (
            (m := re.search(rf"assertEqual\(\w+\._timestamp, ({plain})\)", line))
            and name
            and text
        ):
            out.append(f"{name}\t{m.group(1)}\t{text}")
    return out


def ex_xlrd_serials(data: bytes) -> list[str]:
    """`system<TAB>serial<TAB>text`: an Excel serial taken from an Excel file,
    the date system it is in (1900 or 1904) and the date xlrd's test expects."""
    out = []
    system = "1900"
    for line in data.decode("utf-8").splitlines():
        if re.match(r"\s*def test", line):
            system = "1904" if "1904" in line else "1900"
        elif m := re.match(
            r"\s*\('(\d{4}-\d\d-\d\d(?:T[\d:.]+)?)',\s*(-?[\d.]+(?:[eE][-+]?\d+)?)\)",
            line,
        ):
            out.append(f"{system}\t{m.group(2)}\t{m.group(1)}")
    return out


def ex_sqlite_julianday(data: bytes) -> list[str]:
    """`text<TAB>julian day`: each `julianday('<date>')` check in SQLite's date
    tests whose answer is a number and whose date is a real day."""
    out = []
    for line in data.decode("utf-8").splitlines():
        m = re.match(
            r"datetest \S+ \{?julianday\('(-?\d{4}-\d\d-\d\d(?: \d\d:\d\d:\d\d(?:\.\d+)?)?)'\)\}?"
            r"\s+\{?(-?\d+(?:\.\d+)?)\}?\s*$",
            line,
        )
        if m and valid_date(m.group(1)):
            out.append(f"{m.group(1)}\t{m.group(2)}")
    return out


def ex_jdcal_gcal2jd(data: bytes) -> list[str]:
    """`date<TAB>JD offset<TAB>MJD`: the day jdcal's test converts with
    gcal2jd, the Julian day offset and the Modified Julian day it expects."""
    pat = (
        r"r = gcal2jd\((\d+), (\d+), (\d+)\)\s+"
        r"assert round\(r\[0\], 12\) == ([\d.]+)\s+"
        r"assert round\(r\[1\], 12\) == ([\d.]+)"
    )
    return [
        f"{int(y):04d}-{int(m):02d}-{int(d):02d}\t{jd}\t{mjd}"
        for y, m, d, jd, mjd in re.findall(pat, data.decode("utf-8"))
    ]


def ex_cldr_windows_zones(data: bytes) -> list[str]:
    """`Windows name<TAB>IANA id`: each territory 001 row of CLDR's
    windowsZones.xml, the zone a Windows name stands for everywhere else."""
    pat = r'<mapZone other="([^"]+)" territory="001" type="([^"]+)"/>'
    return [f"{a}\t{b}" for a, b in re.findall(pat, data.decode("utf-8"))]


# The `keep = "extract NAME"` rules, one record a line.
EXTRACT = {
    "dfdatetime-pairs": ex_dfdatetime_pairs,
    "xlrd-serials": ex_xlrd_serials,
    "sqlite-julianday": ex_sqlite_julianday,
    "jdcal-gcal2jd": ex_jdcal_gcal2jd,
    "cldr-windows-zones": ex_cldr_windows_zones,
    "uap-ua-strings": ex_uap,
    "cri-strings": ex_cri,
    "go-string-list": ex_go_strings,
    "py-parse-args": ex_py_parse,
    "cel-exprs": ex_cel,
    "nasa-anon": ex_nasa_anon,
    "lines": ex_lines,
    "log-lines": ex_log_lines,
    "splunk-raw": ex_splunk_raw,
    "rst-json": ex_rst_json,
    "shell-lines": ex_shell_lines,
    "json-array": ex_json_array,
}

# Extracts of logged records, whose repeats and order a bench times. The others are sets.
KEEP_REPEATS = {"nasa-anon", "log-lines", "splunk-raw", "json-array", "find"}


def unpacked(data: bytes) -> bytes:
    """`data` out of its gzip, or as it stands. One cut short gives what it holds."""
    if data[:2] != GZIP:
        return data
    parts = []
    while data[:2] == GZIP:
        stream = zlib.decompressobj(31)
        parts.append(stream.decompress(data))
        data = stream.unused_data
    return b"".join(parts)


def members(data: bytes, pattern: str) -> bytes:
    """The files of a tar or zip whose names match `pattern`, unpacked and joined.

    `data` may also be the one zip member a byte range covers, with no directory, or
    the head of a .tgz, which gives the files it holds whole.
    """
    found = {}
    if data[:2] == GZIP:
        with (
            tarfile.open(fileobj=io.BytesIO(data)) as tar,
            contextlib.suppress(EOFError),
        ):
            for info in tar:
                if info.isfile() and fnmatch.fnmatchcase(info.name, pattern):
                    found[info.name] = tar.extractfile(info).read()
    elif zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = [
                name for name in z.namelist() if fnmatch.fnmatchcase(name, pattern)
            ]
            found = {name: z.read(name) for name in names}
    else:
        method, name_size, extra_size = struct.unpack("<8xH16xHH", data[:30])
        body = 30 + name_size + extra_size
        name = data[30 : 30 + name_size].decode("utf-8")
        if method == zipfile.ZIP_DEFLATED and fnmatch.fnmatchcase(name, pattern):
            found[name] = zlib.decompressobj(-15).decompress(data[body:])
    if not found:
        raise SystemExit(f"no member matches {pattern!r}")
    return b"".join(unpacked(found[name]) for name in sorted(found))


def kept(data: bytes, row: dict) -> bytes:
    """The bytes a row keeps: all, all drop A-B (lines A to B, from 1),
    head N lines, or extract NAME [grep TEXT] [match REGEX] [head N] [spread N],
    grep keeping the records holding TEXT, match those REGEX finds and spread at
    most N taken evenly. A log's repeated lines stay, and any other extract drops them.
    `extract find REGEX` keeps each text it finds in the bytes of a
    file that isn't lines. Words split as a shell does, so TEXT and REGEX can be
    quoted. `member` names the files to read out of an archive, and a `range` that
    ends inside a line loses that line.
    An upstream .gz is read unpacked, and an upstream .zip as its members
    joined. Packing for `gzip = true` is left to the caller."""
    if "member" in row:
        data = members(data, row["member"])
    elif "range" in row:
        data = unpacked(data)
        data = data[: data.rfind(b"\n") + 1]
    if row["path"].endswith(".gz"):
        data = gzip.decompress(data)
    if row["path"].endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            data = b"".join(z.read(name) for name in z.namelist())
    words = shlex.split(row["keep"])
    if words[0] == "all":
        if words[1:2] == ["drop"]:
            first, last = (int(n) for n in words[2].split("-"))
            lines = data.split(b"\n")
            return b"\n".join(lines[: first - 1] + lines[last:])
        return data
    if words[0] == "head":
        return b"\n".join(data.split(b"\n")[: int(words[1])]) + b"\n"
    if words[0] == "extract":
        if words[1:3] == ["lines", "grep"]:
            # A big log keeps few of its lines, so the rest go before any is decoded.
            text = words[3].encode()
            data = b"".join(line for line in io.BytesIO(data) if text in line)
        if words[1] == "find":
            found = re.findall(words.pop(2).encode(), data)
            lines = [text.decode("ascii") for text in found]
        else:
            lines = [x for x in EXTRACT[words[1]](data) if x]
        if words[1] not in KEEP_REPEATS:
            lines = list(dict.fromkeys(lines))
        options = dict(zip(words[2::2], words[3::2], strict=True))
        if "grep" in options:
            lines = [x for x in lines if options["grep"] in x]
        if "match" in options:
            lines = [x for x in lines if re.search(options["match"], x)]
        if "head" in options:
            lines = lines[: int(options["head"])]
        if "spread" in options:
            lines = lines[:: -(-len(lines) // int(options["spread"])) or 1]
        return ("\n".join(lines) + "\n").encode("utf-8", "surrogateescape")
    raise SystemExit(f"unknown keep {row['keep']!r}")


def checked(data: bytes, row: dict) -> bytes:
    """Return the bytes a row keeps, or stop where they aren't as many as it says."""
    if row.get("bytes", len(data)) != len(data):
        raise SystemExit(f"keeps {len(data)} bytes, manifest {row['bytes']}")
    return data


def stored(row: dict) -> str:
    """Where a row sits under its source's directory: the upstream path with
    a .gz dropped, .lines added for an extract, and .gz for a packed row."""
    path = row["path"]
    base = path.removesuffix(".gz")
    base += ".lines" if row["keep"].startswith("extract") else ""
    return base + ".gz" if row.get("gzip") else base


def url_of(source: dict, row: dict) -> str:
    if "url" in row:
        return row["url"]
    repo = urllib.parse.urlparse(source["url"]).path.strip("/")
    host = (
        "media.githubusercontent.com/media"
        if source["fetch"] == "lfs"
        else "raw.githubusercontent.com"
    )
    return f"https://{host}/{repo}/{source['ref']}/{urllib.parse.quote(row['path'])}"


def download(url: str, span: str = "") -> bytes:
    """The body at `url`, an https URL from the manifest, or its bytes `span`, as
    `0-99`. Any other scheme, file:// above all, is refused.

    A connect or read that stalls for STALL_SECONDS, a dropped connection and an
    HTTP 429 or 5xx are tried again, ATTEMPTS times in all with a growing wait.
    The timeout bounds each socket operation, so a slow download that keeps
    moving is never cut off.
    """
    if urllib.parse.urlparse(url).scheme != "https":
        raise SystemExit(f"{url}: only https URLs are fetched")
    headers = {"User-Agent": "grippo-corpus-fetch"}
    if span:
        headers["Range"] = f"bytes={span}"
    req = urllib.request.Request(url, headers=headers)
    for attempt in range(1, ATTEMPTS + 1):
        try:
            # The scheme check above is what this rule asks for.
            with urllib.request.urlopen(req, timeout=STALL_SECONDS) as r:  # nosemgrep
                return r.read()
        except urllib.error.HTTPError as e:
            if (e.code != 429 and e.code < 500) or attempt == ATTEMPTS:
                raise OSError(f"HTTP {e.code} from {url} on attempt {attempt}") from e
            why = f"HTTP {e.code}"
        except (OSError, http.client.HTTPException) as e:
            if attempt == ATTEMPTS:
                raise OSError(f"{e} on {url}, after {ATTEMPTS} attempts") from e
            why = str(e) or type(e).__name__
        wait = RETRY_WAIT_SECONDS * attempt
        print(
            f"retry {url}: attempt {attempt} failed ({why}), next in {wait}s",
            file=sys.stderr,
        )
        time.sleep(wait)
    raise AssertionError("unreachable: the last attempt returns or raises")


def own_intact(source: dict, row: dict) -> bool:
    """A source we produced has no upstream: its committed file, unpacked, still
    has the row's sha256."""
    data = (CORPUS / source["id"] / stored(row)).read_bytes()
    if row.get("gzip"):
        data = gzip.decompress(data)
    return hashlib.sha256(data).hexdigest() == row["sha256"]


def upstream(source: dict, row: dict, cache: Path) -> Path:
    """Where a row's download is kept. Rows that read one archive share it."""
    name = row["sha256"] if "member" in row or "range" in row else row["path"]
    return cache / source["id"] / "upstream" / name


def cached(source: dict, row: dict, cache: Path) -> bytes | None:
    """Return the kept upstream copy, if it still has the row's sha256."""
    raw = upstream(source, row, cache)
    if not raw.is_file():
        return None
    data = raw.read_bytes()
    return data if hashlib.sha256(data).hexdigest() == row["sha256"] else None


def fetch(source: dict, row: dict, cache: Path) -> bytes:
    data = cached(source, row, cache)
    if data is not None:
        return data
    data = download(url_of(source, row), row.get("range", ""))
    digest = hashlib.sha256(data).hexdigest()
    if digest != row["sha256"]:
        raise SystemExit(
            f"{source['id']}/{row['path']}: sha256 {digest}, manifest {row['sha256']}"
        )
    raw = upstream(source, row, cache)
    raw.parent.mkdir(parents=True, exist_ok=True)
    raw.write_bytes(data)
    return data


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--only", action="append", default=[], help="source id, repeatable")
    ap.add_argument("--tag", action="append", default=[], help="format tag, repeatable")
    ap.add_argument(
        "--check", action="store_true", help="re-check committed sources too"
    )
    args = ap.parse_args()

    manifest = tomllib.loads((CORPUS / "manifest.toml").read_text(encoding="utf-8"))
    cache = cache_dir()
    failed = 0
    for source in manifest["source"]:
        if args.only and source["id"] not in args.only:
            continue
        committed = source["mode"] == "committed"
        if committed and not args.check:
            continue
        for row in source["file"]:
            if args.tag and not set(args.tag) & set(row["tags"]):
                continue
            if source["fetch"] == "own":
                if not own_intact(source, row):
                    print(
                        f"FAIL {source['id']}/{stored(row)}: not the bytes the row hashes",
                        file=sys.stderr,
                    )
                    failed += 1
                continue
            dest = (CORPUS if committed else cache) / source["id"] / stored(row)
            try:
                data = checked(kept(fetch(source, row, cache), row), row)
            except (OSError, SystemExit) as e:
                print(f"FAIL {source['id']}/{row['path']}: {e}", file=sys.stderr)
                failed += 1
                # A cached file the current row could not rebuild may be stale.
                if not committed:
                    dest.unlink(missing_ok=True)
                continue
            if committed:
                have = dest.read_bytes()
                if row.get("gzip"):
                    have = gzip.decompress(have)
                if have != data:
                    print(
                        f"FAIL {dest}: no longer what the manifest row builds",
                        file=sys.stderr,
                    )
                    failed += 1
                continue
            if row.get("gzip"):
                data = gzip.compress(data, compresslevel=9, mtime=0)
            if dest.is_file() and dest.read_bytes() == data:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            part = dest.with_name(dest.name + ".part")
            part.write_bytes(data)
            part.replace(dest)
            print(f"fetched {source['id']}/{stored(row)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
