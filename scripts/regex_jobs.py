#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/regex_jobs.py
# Purpose:   Count what public Rust, Python and JavaScript projects use regexes for
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Count, of the public projects that match text, how many do each job.

    scripts/regex_jobs.py               read the sample, print the table and
                                        write docs/data/regex-jobs.tsv
    scripts/regex_jobs.py --resample    draw a new sample from the registries
    scripts/regex_jobs.py --unread F    write the drawn patterns with no verdict

The sample is docs/data/regex-jobs-sample.tsv: per language the most downloaded
packages plus a seeded draw from the ranks below them. The order of download
comes from the list at <https://hugovk.dev/top-pypi-packages/> (PyPI), the
download list of the `npm-high-impact` package (npm, MIT) and the crates.io
API's recent downloads.

Archives are read in memory, never unpacked, imported or run. What each one
holds (its regex literals and what it imports) is cached under --cache, so a
rerun downloads nothing.

Left out, by path: tests (a test, tests, testing, __tests__, spec, bench or
fixtures directory, or a test_*, *_test, *.test.* or *.spec.* file), examples,
and vendored copies (vendor, _vendor, vendored, third_party, node_modules,
extern). Generated files are those over 1 MB, those whose first 2 KB say so,
and minified JavaScript (*.min.js, or lines averaging over 200 bytes). In Rust
a `#[cfg(test)] mod` block is dropped too.

The verdicts in docs/data/regex-jobs-verdicts.tsv record what each drawn pattern
does. A job's precision is the share of its drawn patterns that do the job, over
the three languages together, so each language's rows repeat it. The `unnamed` rows are drawn from the patterns no rule named. A job's `missed` count
is how many of those do it, out of `unnamed_total` unnamed patterns a language.

A name a Python file imports counts as used, so `from uuid import UUID` for a
type hint alone counts as reading a UUID. The Python running this parses those
files, 3.14.4 for the committed table, and one it can't parse adds nothing.
"""

import argparse
import ast
import csv
import hashlib
import http.client
import io
import json
import math
import os
import random
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings
import zipfile
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "docs" / "data"
SAMPLE = DATA / "regex-jobs-sample.tsv"
VERDICTS = DATA / "regex-jobs-verdicts.tsv"
OUTPUT = DATA / "regex-jobs.tsv"

LANGS = ("rust", "python", "javascript")
AGENT = {"User-Agent": "source-survey"}
SEED = 20261222
TOP = 500
BELOW = 500
UNIVERSE = 15_000
ARCHIVE_CAP = 20 * 1024 * 1024
UNPACKED_CAP = 200 * 1024 * 1024
FILE_CAP = 1024 * 1024
PATTERN_CAP = 2000
WORKERS = 4
DRAW_JOB = 40
DRAW_UNNAMED = 200
# The precision a job needs before its share is reported.
BAR = 0.80
# Raise when extraction changes, so cached results are read again.
EXTRACT = 3

PYPI_LIST = "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json"
NPM_LIST_VERSION = "1.14.0"
NPM_LIST = (
    "https://registry.npmjs.org/npm-high-impact/-/"
    f"npm-high-impact-{NPM_LIST_VERSION}.tgz"
)


def get(url: str, cap: int = ARCHIVE_CAP) -> bytes:
    """Return the body at `url`, retrying a busy server.

    Args:
        url: An https address.
        cap: The most bytes to accept.

    Returns:
        The body.

    Raises:
        ValueError: If the body is over `cap` or the address is not https.
        urllib.error.URLError: If the server refuses, or can't be read after three tries.
    """
    if not url.startswith("https://"):
        raise ValueError(f"not an https address: {url}")
    request = urllib.request.Request(url, headers=AGENT)
    attempt = 0
    while True:
        try:
            with urllib.request.urlopen(request, timeout=60) as reply:
                length = int(reply.headers.get("Content-Length") or 0)
                if length > cap:
                    raise ValueError(f"over the {cap} byte cap")
                body = reply.read(cap + 1)
            if len(body) > cap:
                raise ValueError(f"over the {cap} byte cap")
            if len(body) < length:
                raise ConnectionError(f"{len(body)} of {length} bytes came")
            return body
        except urllib.error.HTTPError as error:
            if attempt == 2 or (error.code != 429 and error.code < 500):
                raise
        except (OSError, http.client.HTTPException) as error:
            if attempt == 2:
                raise urllib.error.URLError(str(error)) from error
        attempt += 1
        time.sleep(5 * attempt)


# Sample ---------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Package:
    """One sampled package.

    Attributes:
        lang: One of LANGS.
        stratum: `top` or `below`.
        rank: Its place in the registry's download order.
        name: Its registry name.
        version: The version read.
        date: The day that version was published, or the crate last updated.
        file: The PyPI file read, empty for the other registries.
    """

    lang: str
    stratum: str
    rank: int
    name: str
    version: str
    date: str
    file: str = ""


def draw_ranks(lang: str) -> list[tuple[str, int]]:
    """Return (stratum, rank) for the top packages and the seeded draw below."""
    rng = random.Random(f"{SEED}:{lang}")
    below = sorted(rng.sample(range(TOP + 1, UNIVERSE + 1), BELOW))
    top = [("top", rank) for rank in range(1, TOP + 1)]
    return top + [("below", rank) for rank in below]


def crate_names() -> list[tuple[str, str, str, str]]:
    """Return (name, version, date, "") for each drawn crate, in rank order."""
    wanted = draw_ranks("rust")
    pages: dict[int, list[dict]] = {}
    for _, rank in wanted:
        page = (rank - 1) // 100 + 1
        if page not in pages:
            url = (
                "https://crates.io/api/v1/crates"
                f"?sort=recent-downloads&per_page=100&page={page}"
            )
            pages[page] = json.loads(get(url))["crates"]
            time.sleep(1.0)
    out = []
    for _, rank in wanted:
        crate = pages[(rank - 1) // 100 + 1][(rank - 1) % 100]
        version = crate["max_stable_version"] or crate["max_version"]
        out.append((crate["name"], version, crate["updated_at"][:10], ""))
    return out


def pypi_file(files: Sequence[dict]) -> dict | None:
    """Choose the release file that holds the Python source within the cap."""
    fits = [f for f in files if f["size"] <= ARCHIVE_CAP]
    pure = [f for f in fits if f["filename"].endswith("-none-any.whl")]
    sdists = [f for f in fits if f["packagetype"] == "sdist"]
    wheels = sorted(
        (f for f in fits if f["filename"].endswith(".whl")), key=lambda f: f["size"]
    )
    return next(iter(pure or sdists or wheels), None)


def pypi_resolve(name: str) -> tuple[str, str, str, str]:
    """Return (name, version, date, file) for a PyPI project's latest release."""
    try:
        reply = json.loads(get(f"https://pypi.org/pypi/{name}/json", UNPACKED_CAP))
    except (ValueError, urllib.error.URLError):
        return (name, "", "", "")
    chosen = pypi_file(reply["urls"])
    if chosen is None:
        return (name, reply["info"]["version"], "", "")
    day = chosen["upload_time"][:10]
    return (name, reply["info"]["version"], day, chosen["filename"])


def npm_resolve(name: str) -> tuple[str, str, str, str]:
    """Return (name, version, date, "") for an npm package's latest release."""
    url = f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}"
    try:
        reply = json.loads(get(url, UNPACKED_CAP))
        version = reply["dist-tags"]["latest"]
    except (ValueError, KeyError, urllib.error.URLError):
        return (name, "", "", "")
    return (name, version, reply.get("time", {}).get(version, "")[:10], "")


def npm_names() -> list[str]:
    """Return npm-high-impact's names in download order."""
    body = get(NPM_LIST)
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tar:
        member = tar.extractfile("package/lib/top-download.js")
        if member is None:
            raise ValueError("npm-high-impact holds no download list")
        text = member.read().decode("utf-8")
    return re.findall(r"^\s*'([^']+)',?$", text, re.MULTILINE)


def resample() -> list[Package]:
    """Draw a new sample from the three registries and write it."""
    pypi = [row["project"] for row in json.loads(get(PYPI_LIST))["rows"]]
    npm = npm_names()
    out: list[Package] = []
    with ProcessPoolExecutor(WORKERS) as pool:
        for lang in LANGS:
            ranks = draw_ranks(lang)
            if lang == "rust":
                found = crate_names()
            elif lang == "python":
                found = list(pool.map(pypi_resolve, [pypi[r - 1] for _, r in ranks]))
            else:
                found = list(pool.map(npm_resolve, [npm[r - 1] for _, r in ranks]))
            out += [
                Package(lang, stratum, rank, *entry)
                for (stratum, rank), entry in zip(ranks, found, strict=True)
            ]
            print(f"sampled {lang}", file=sys.stderr)
    rows = [(p.lang, p.stratum, p.rank, p.name, p.version, p.date, p.file) for p in out]
    header = ("lang", "stratum", "rank", "name", "version", "date", "file")
    write_tsv(SAMPLE, header, rows)
    return out


def write_tsv(path: Path, header: Sequence[str], rows: Iterable[Sequence]) -> None:
    """Write a tab separated file with LF line ends."""
    with path.open("w", encoding="utf-8", newline="\n") as out:
        out.write("\t".join(header) + "\n")
        for row in rows:
            out.write("\t".join(str(cell) for cell in row) + "\n")


def read_tsv(path: Path) -> list[dict[str, str]]:
    """Return the rows of a tab separated file."""
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE))


def load_sample() -> list[Package]:
    """Return the committed sample."""
    return [
        Package(
            r["lang"],
            r["stratum"],
            int(r["rank"]),
            r["name"],
            r["version"],
            r["date"],
            r["file"],
        )
        for r in read_tsv(SAMPLE)
    ]


# Archives -------------------------------------------------------------------

SUFFIXES = {
    "rust": (".rs",),
    "python": (".py",),
    "javascript": (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"),
}
TEST_DIRS = frozenset(
    "test tests testing __tests__ __test__ spec specs bench benches benchmark "
    "benchmarks fixtures __fixtures__ testdata".split()
)
EXAMPLE_DIRS = frozenset(("example", "examples", "demo", "demos"))
VENDOR_DIRS = frozenset(
    "vendor _vendor vendored _vendored third_party thirdparty node_modules "
    "bower_components extern externals".split()
)
TEST_FILE = re.compile(r"^test_|^tests?\.|_tests?\.|\.test\.|\.spec\.|^conftest\.py$")
GENERATED = re.compile(
    rb"@generated|code generated|auto-?generated|automatically[ -]generated|"
    rb"do not edit|generated by [`\w-]*(?:bindgen|protoc|swagger|openapi)",
    re.IGNORECASE,
)


def skip_path(path: str) -> str | None:
    """Return why a file is left out by its path, or None to read it."""
    parts = path.lower().split("/")
    dirs, name = set(parts[:-1]), parts[-1]
    if dirs & VENDOR_DIRS:
        return "vendored"
    if dirs & TEST_DIRS or TEST_FILE.search(name):
        return "test"
    if dirs & EXAMPLE_DIRS:
        return "example"
    if name.endswith((".d.ts", ".d.mts", ".d.cts")):
        return "types"
    if name.endswith((".min.js", ".min.mjs", ".min.cjs")):
        return "generated"
    return None


def generated(data: bytes, lang: str) -> bool:
    """Return True when a file's own text or line length marks it generated."""
    if GENERATED.search(data[:2048]):
        return True
    if lang != "javascript" or len(data) <= 4000:
        return False
    return len(data) / (data.count(b"\n") + 1) > 200


def members(body: bytes) -> Iterator[tuple[str, int, Callable[[], bytes]]]:
    """Yield (path, size, reader) for each regular file of a tar or zip in memory."""
    if body[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            for info in archive.infolist():
                if not info.is_dir():
                    name = info.filename
                    yield name, info.file_size, lambda i=info: archive.read(i)
        return
    with tarfile.open(fileobj=io.BytesIO(body), mode="r|*") as archive:
        for info in archive:
            if info.isfile():
                yield info.name, info.size, lambda i=info: archive.extractfile(i).read()


def sources(body: bytes, lang: str, wheel: bool) -> Iterator[tuple[str, bytes]]:
    """Yield the path and text of each source file the rules keep."""
    unpacked = 0
    for path, size, read in members(body):
        # A tarball has one top directory holding the package, a wheel does not.
        inner = path if wheel else path.partition("/")[2]
        if not inner.lower().endswith(SUFFIXES[lang]) or skip_path(inner):
            continue
        if size > FILE_CAP:
            continue
        unpacked += size
        if unpacked > UNPACKED_CAP:
            return
        data = read()
        if not generated(data, lang):
            yield inner, data


# Rust -----------------------------------------------------------------------

RUST_SKIP = re.compile(
    r"//[^\n]*|/\*.*?\*/|"
    r'(?<![A-Za-z0-9_])[bc]?r(?P<h>#*)"(?P<raw>.*?)"(?P=h)|'
    r'(?<![A-Za-z0-9_\'])[bc]?"(?P<str>(?:[^"\\]|\\.)*)"|'
    r"b?'(?:[^'\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))'",
    re.DOTALL,
)
HOLE = "\x00(\\d+)\x00"
RUST_CALL = re.compile(
    r"(?:\bRegex(?P<set>Set|SetBuilder|Builder)?\s*::\s*new|"
    r"\b(?:lazy_)?regex(?:_is_match|_captures|_captures_iter|_find|_if|_replace|"
    r"_replace_all)?\s*!|#\[regex)"
    r"\s*[(\[{]\s*(?:&\s*)?(?:\[\s*)?"
    r"(?P<args>(?:\x00\d+\x00\s*,?\s*)+|[^\s\]\)])"
)
RUST_SWITCH = re.compile(r"\bregex_switch\s*!\s*[(\[{]")
RUST_ARM = re.compile(r"[(\[{]|(?P<close>[)\]}])|\x00(?P<arm>\d+)\x00\w*\s*=>")
RUST_TEST = re.compile(
    r"#\[cfg\((?:test|all\(\s*test\b[^\]]*)\)\]\s*(?:#\[[^\]]*\]\s*)*"
    r"(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+\w+\s*\{"
)
RUST_PATH = re.compile(r"\b[A-Za-z_]\w*(?:::[A-Za-z_]\w*)+|\bparse::<\s*[\w:]+")
RUST_USE = re.compile(r"\buse\s+([^;]{1,400});")
ESCAPES = re.compile(r"\\(\r?\n\s*|.)", re.DOTALL)


def unescape(text: str) -> str:
    """Undo the escapes a string literal adds, keeping the regex's own."""

    def one(match: re.Match) -> str:
        got = match[1]
        if got in "\\\"'":
            return got
        return "" if got[0] in "\r\n" else "\\" + got

    return ESCAPES.sub(one, text)


def drop_tests(code: str) -> str:
    """Remove each `#[cfg(test)] mod` block from code with its strings blanked."""
    while found := RUST_TEST.search(code):
        depth, end = 1, len(code)
        for brace in re.compile(r"[{}]").finditer(code, found.end()):
            depth += 1 if brace[0] == "{" else -1
            if depth == 0:
                end = brace.end()
                break
        code = code[: found.start()] + code[end:]
    return code


def rust_uses(code: str) -> set[str]:
    """Return the paths a file names, `use` groups spelt out one by one."""
    found = {re.sub(r"\s|<", "", m) for m in RUST_PATH.findall(code)}
    for tree in RUST_USE.findall(code):
        heads = [""]
        for name, mark in re.findall(r"([^{},]*)([{},]|$)", tree):
            path = heads[-1] + re.sub(r"\s+as\s.*|\s", "", name, flags=re.DOTALL)
            if mark == "{":
                heads.append(path)
            elif len(heads) > 1:
                found.add(path)
            if mark == "}" and len(heads) > 1:
                heads.pop()
    return found


def switch_arms(code: str) -> list[int]:
    """Return the literal each arm of a `regex_switch!` tests, by its number."""
    found = []
    for call in RUST_SWITCH.finditer(code):
        depth = 1
        for token in RUST_ARM.finditer(code, call.end()):
            if token["arm"]:
                found += [int(token["arm"])] if depth == 1 else []
            else:
                depth += -1 if token["close"] else 1
            if not depth:
                break
    return found


def rust_read(text: str) -> tuple[list[str], set[str], int]:
    """Return a Rust file's regex literals, paths and count of built patterns."""
    literals: list[str] = []

    def blank(match: re.Match) -> str:
        if match["raw"] is not None:
            literals.append(match["raw"])
        elif match["str"] is not None:
            literals.append(unescape(match["str"]))
        else:
            return " "
        return f"\x00{len(literals) - 1}\x00"

    code = drop_tests(RUST_SKIP.sub(blank, text.replace("\x00", "")))
    patterns, built = [literals[i] for i in switch_arms(code)], 0
    for call in RUST_CALL.finditer(code):
        holes = re.findall(HOLE, call["args"])
        built += not holes
        # Only a set takes a list: a second string elsewhere is the text to search.
        if call["set"] not in ("Set", "SetBuilder"):
            del holes[1:]
        patterns += [literals[int(i)] for i in holes]
    return patterns, rust_uses(code), built


# Python ---------------------------------------------------------------------

RE_CALLS = frozenset(
    "compile match search fullmatch sub subn split findall finditer".split()
)
PY_MODULES = frozenset(("re", "regex", "re2"))
PY_VERBOSE = frozenset(f"{m}.{f}" for m in PY_MODULES for f in ("X", "VERBOSE"))
# A string that isn't raw holds these where the regex means their escapes.
PY_BLANKS = str.maketrans({"\n": r"\n", "\r": r"\r", "\t": r"\t"})


def is_name(node: ast.AST) -> bool:
    """Say whether a node reads a name or an attribute."""
    return isinstance(node, ast.Attribute | ast.Name)


def dotted(node: ast.expr, names: dict[str, str]) -> str:
    """Return the imported dotted name an expression reads, or an empty string."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name) or node.id not in names:
        return ""
    return ".".join([names[node.id], *reversed(parts)])


# Each line that binds a name, and the string it binds or None for anything else.
type Consts = dict[str, list[tuple[float, str | None]]]


def bound(name: str, line: int, consts: Consts) -> str | None:
    """Return the string a name holds at a line.

    A use above every binding is in a function that runs later, so it reads the last.
    """
    held = consts.get(name, [])
    before = [text for at, text in held if at < line]
    return before[-1] if before else held[-1][1] if held else None


def literal(node: ast.expr, consts: Consts, depth: int = 0) -> str | None:
    """Return the string an expression spells out, or None when it is built."""
    if depth > 20:
        return None
    match node:
        case ast.Constant(value=str(text)):
            return text
        case ast.Constant(value=bytes(raw)):
            return raw.decode("latin-1")
        case ast.Name(id=name):
            return bound(name, node.lineno, consts)
        case ast.BinOp(left=left, op=ast.Add(), right=right):
            first = literal(left, consts, depth + 1)
            second = literal(right, consts, depth + 1)
            return None if first is None or second is None else first + second
    return None


def python_names(tree: ast.Module) -> tuple[dict[str, str], set[str], Consts]:
    """Return a module's imported names, imports and string constants."""
    names: dict[str, str] = {}
    uses: set[str] = set()
    consts: Consts = {}
    for node in ast.walk(tree):
        match node:
            case ast.Import():
                for alias in node.names:
                    local = alias.asname or alias.name.partition(".")[0]
                    names[local] = alias.name if alias.asname else local
                    uses.add(alias.name)
            case ast.ImportFrom(module=str(module), level=0):
                for alias in node.names:
                    names[alias.asname or alias.name] = f"{module}.{alias.name}"
                    uses.add(f"{module}.{alias.name}")
    held: list[tuple[float, str, ast.expr | None]] = []
    for node in ast.walk(tree):
        match node:
            case (
                ast.Assign(targets=[ast.Name(id=name)], value=value)
                | ast.AnnAssign(target=ast.Name(id=name), value=ast.expr() as value)
            ):
                held.append((node.lineno, name, value))
            case ast.AugAssign(target=ast.Name(id=name)):
                held.append((node.lineno, name, None))
            case ast.arg(arg=name):
                # A lambda reads its parameter on the line that names it.
                held.append((node.lineno - 0.5, name, None))
    for line, name, value in sorted(held, key=lambda found: found[0]):
        spelt = None if value is None else literal(value, consts)
        consts.setdefault(name, []).append((line, spelt))
    return names, uses, consts


def python_read(text: str) -> tuple[list[str], set[str], int]:
    """Return a Python file's regex literals, imported names used and built count."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return [], set(), 0
    names, uses, consts = python_names(tree)
    patterns, built = [], 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not (name := dotted(node.func, names)):
            continue
        uses.add(name)
        module, _, function = name.rpartition(".")
        if module not in PY_MODULES or function not in RE_CALLS:
            continue
        keyword = [k.value for k in node.keywords if k.arg == "pattern"]
        argument = node.args[0] if node.args else next(iter(keyword), None)
        if argument is None:
            continue
        spelt = literal(argument, consts)
        if spelt is None:
            built += 1
            continue
        given = [*node.args[1:], *(k.value for k in node.keywords)]
        flags = {dotted(n, names) for g in given for n in ast.walk(g) if is_name(n)}
        verbose = flags & PY_VERBOSE or re.match(r"\(\?[a-zA-Z]*x", spelt)
        patterns.append(spelt if verbose else spelt.translate(PY_BLANKS))
    return patterns, uses, built


# JavaScript and TypeScript --------------------------------------------------

JS_NEXT = re.compile(r"//|/\*|[\"'`/{}]")
JS_STRING = {
    '"': re.compile(r'"((?:[^"\\\n]|\\(?:\r\n|.))*)"', re.DOTALL),
    "'": re.compile(r"'((?:[^'\\\n]|\\(?:\r\n|.))*)'", re.DOTALL),
}
JS_TEMPLATE = re.compile(r"(?:[^`\\$]|\\.|\$(?!\{))*", re.DOTALL)
JS_REGEX = re.compile(
    r"/((?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+)/[dgimsuvy]*(?![\w$])"
)
# What may stand before a `/` that opens a regex rather than divides. A bare `<`
# is left out, so a JSX closing tag is not read as one.
JS_OPENS = re.compile(
    r"(?:^|[(,=:\[!&|?{};*%~^>]|(?<!\+)\+|(?<!-)-|"
    r"(?<![\w$.])(?:return|typeof|instanceof|in|of|new|delete|void|throw|case|do|"
    r"else|yield|await))$"
)
JS_REGEXP = re.compile(r"(?<![\w$.])(?:new\s+)?RegExp\s*\($")
JS_IMPORT = re.compile(r"(?:\bfrom|\brequire\s*\(|\bimport\s*\(?)$")
JS_CALL = re.compile(
    r"\b(?:Date\.parse|new URL|url\.parse|URL\.canParse|net\.isIP|isIP(?:v[46])?|"
    r"URLSearchParams|querystring\.parse|stripVTControlCharacters)\b"
)


class JsScanner:
    """One pass over a JavaScript file, telling regex literals from division."""

    def __init__(self, text: str, jsx: bool = False) -> None:
        self.text = text
        self.jsx = jsx
        self.patterns: list[str] = []
        self.uses: set[str] = set()
        self.built = 0
        self._stack: list[str] = []
        self._code: list[str] = []
        # The last code seen, comments dropped and each string written as S.
        self._tail = ""

    def _keep(self, chunk: str) -> None:
        self._code.append(chunk)
        if stripped := chunk.strip():
            self._tail = (self._tail + " " + stripped)[-40:]

    def _string(self, value: str, end: int) -> None:
        if JS_REGEXP.search(self._tail):
            # A string that is one part of a longer argument is not the pattern.
            if self.text[end : end + 80].lstrip().startswith((",", ")")):
                self.patterns.append(unescape(value))
            else:
                self.built += 1
        elif JS_IMPORT.search(self._tail):
            self.uses.add(value)

    def _template(self, start: int) -> int:
        """Read a template's text from `start`, returning where code resumes."""
        end = JS_TEMPLATE.match(self.text, start).end()
        if self.text.startswith("${", end):
            self._stack.append("`")
            self._keep("(")
            return end + 2
        self._keep("S")
        return end + 1

    def _token(self, token: str, at: int) -> int:
        """Handle the token at `at`, returning where to read from next."""
        text = self.text
        if token == "//":
            end = text.find("\n", at)
            return len(text) if end < 0 else end
        if token == "/*":
            end = text.find("*/", at + 2)
            return len(text) if end < 0 else end + 2
        if token in JS_STRING:
            string = JS_STRING[token].match(text, at)
            if not string:
                return at + 1
            self._string(string[1], string.end())
            self._keep("S")
            return string.end()
        if token == "`":
            end = JS_TEMPLATE.match(text, at + 1).end()
            if text.startswith("`", end):
                self._string(text[at + 1 : end], end + 1)
            elif JS_REGEXP.search(self._tail):
                self.built += 1
            return self._template(at + 1)
        if token == "{":
            self._stack.append("{")
        elif token == "}" and self._stack and self._stack.pop() == "`":
            return self._template(at + 1)
        elif token == "/" and JS_OPENS.search(self._tail):
            regex = JS_REGEX.match(text, at)
            if regex and not (self.jsx and regex[1].startswith(">")):
                self.patterns.append(regex[1])
                self._keep("R")
                return regex.end()
        self._keep(token)
        return at + 1

    def scan(self) -> tuple[list[str], set[str], int]:
        """Return the file's regex literals, modules used and built count."""
        at = 0
        while found := JS_NEXT.search(self.text, at):
            self._keep(self.text[at : found.start()])
            at = self._token(found[0], found.start())
        self._keep(self.text[at:])
        joined = "".join(self._code)
        self.uses |= {re.sub(r"\s+", " ", call) for call in JS_CALL.findall(joined)}
        self.built += len(re.findall(r"\bRegExp\s*\(\s*(?!S|\))[^\s]", joined))
        return self.patterns, self.uses, self.built


def js_read(text: str, jsx: bool = False) -> tuple[list[str], set[str], int]:
    """Return a JavaScript file's regex literals, modules used and built count.

    In a `jsx` file `/>` closes a tag.
    """
    return JsScanner(text, jsx).scan()


READERS = {"rust": rust_read, "python": python_read, "javascript": js_read}


# Reading a package ----------------------------------------------------------


def archive_url(package: Package) -> str:
    """Return where the registry serves this package's archive."""
    name, version = package.name, package.version
    if package.lang == "rust":
        return f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    if package.lang == "javascript":
        base = name.rpartition("/")[2]
        return f"https://registry.npmjs.org/{name}/-/{base}-{version}.tgz"
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    for file in json.loads(get(url, UNPACKED_CAP))["urls"]:
        if file["filename"] == package.file:
            return file["url"]
    raise ValueError(f"{package.file} is gone")


def extract(body: bytes, lang: str, wheel: bool) -> dict:
    """Return what an archive's kept source files hold."""
    patterns: dict[str, None] = {}
    uses: set[str] = set()
    built = files = 0
    for path, data in sources(body, lang, wheel):
        files += 1
        jsx = [True] if path.lower().endswith((".jsx", ".tsx")) else []
        code = data.decode("utf-8", errors="replace")
        found, used, unread = READERS[lang](code, *jsx)
        patterns |= dict.fromkeys(p[:PATTERN_CAP] for p in found if p)
        uses |= used
        built += unread
    return {
        "status": "read",
        "files": files,
        "built": built,
        "patterns": list(patterns),
        "uses": sorted(uses),
    }


def read_package(job: tuple[Package, Path]) -> dict:
    """Return a package's cached extract, downloading it the first time."""
    package, cache = job
    stem = f"{package.name.replace('/', '__')}@{package.version}"
    path = cache / package.lang / f"{stem}.json"
    if path.is_file():
        held = json.loads(path.read_text(encoding="utf-8"))
        if held.get("extract") == EXTRACT:
            return held
    if not package.version or (package.lang == "python" and not package.file):
        result = {"status": "no file under the cap"}
    else:
        try:
            body = get(archive_url(package))
            result = extract(body, package.lang, package.file.endswith(".whl"))
        except urllib.error.URLError as error:
            # Only a file that is gone stays gone, so no other fault is cached.
            if getattr(error, "code", 0) not in (404, 410):
                return {"status": f"not fetched: {error}"}
            result = {"status": f"not read: {error}"}
        except (
            ValueError,
            OSError,
            EOFError,
            tarfile.TarError,
            zipfile.BadZipFile,
        ) as error:
            result = {"status": f"not read: {type(error).__name__}: {error}"}
    result["extract"] = EXTRACT
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result), encoding="utf-8", newline="\n")
    return result


# Jobs -----------------------------------------------------------------------

HEX_CLASS = re.compile(
    r"\[(?:a-fA-F0-9|A-Fa-f0-9|0-9a-fA-F|0-9A-Fa-f|0-9a-f|a-f0-9|0-9A-F|A-F0-9|"
    r"\\da-fA-F|\\da-f|a-f\\d|A-Fa-f\\d|a-fA-F\\d|\\dA-Fa-f|\\dA-F)\]"
)
ALPHA_CLASS = re.compile(r"\[(?:a-zA-Z|A-Za-z)\]")
GROUP_NAME = re.compile(r"\(\?P?<([A-Za-z_]\w*)>")
FLAGS = re.compile(r"\(\?[aimsuxLU-]+\)")


def normalise(pattern: str) -> str:
    """Spell a pattern one way, so a rule need not know each dialect's forms.

    `[0-9]` becomes `\\d`, a hex class `\\h`, a letter class `\\a`, `(?:` and a
    named group a plain `(`, and escapes of plain punctuation are dropped.
    """
    text = pattern
    if "\n" in text:
        text = re.sub(r"(?<!\\)#[^\n]*|\s+", "", text)
    text = GROUP_NAME.sub("(", text)
    text = FLAGS.sub("", text).replace("(?:", "(")
    text = re.sub(r"\\([/:@\"'\-_=<>,;#!%&~` ])", r"\1", text)
    text = text.replace("[.]", r"\.").replace("[0-9]", r"\d").replace(r"[\d]", r"\d")
    text = HEX_CLASS.sub(r"\\h", text)
    return ALPHA_CLASS.sub(r"\\a", text)


JOBS = (
    "strip colour codes",
    "email address",
    "white space clean-up",
    "identifier check",
    "split names into words",
    "${NAME} references",
    "version number",
    "size such as 10MB",
    "hex colour",
    "message to template",
    "hide a known secret",
    "card check digits (Luhn)",
    "money amount",
    "bank account (IBAN)",
    "duration",
    "link in text",
    "natural sort",
    "media type",
    "shell words",
    "secret-looking value",
    "IP address",
    "date and time",
    "number",
    "URL",
    "UUID",
    "quoted string",
    "key and value",
    "path",
    "host name",
    "log line",
    "user agent",
    "MAC address",
    "JSON path",
    "card number",
    "phone number",
)

# job -> the rule a normalised pattern matches when it does the job. A job with
# no rule is counted from packages alone, or not at all.
RULES = {
    "strip colour codes": (
        r"(\\(x1[bB]|u001[bB]|u\{1[bB]\}|033|x9[bB]|e(?=\\\[))|\x1b).{0,60}(m(?![a-z])|"
        r"\[@-~\]|\[\\a\]|\[mGK)"
    ),
    "email address": (
        r"(\]|\\[wS])(\{[\d,]+\}|[+*])\??\)?@\(?"
        r"(\[[^\]]*\.[^\]]*\](\{[\d,]+\}|[+*])|"
        r"(\[[^\]]*\]|\\[wS])(\{[\d,]+\}|[+*])\??\)?\(?(\\\.|>)|"
        r"\[\^\\s@[^\]]*\](\{[\d,]+\}|[+*])\)?\$)"
    ),
    "white space clean-up": (
        r"^\^?\(?(\\s|\\n|\\r|\\t| |\[(\\s|\\t|\\r|\\n|\\f|\\v| )+\])"
        r"([+*]|\{\d+,\d*\})\??\)?\$?$|"
        r"^\^?(\\s|\[[\\ tsrn]+\])[+*]\|(\\s|\[[\\ tsrn]+\])[+*]\$?$|"
        r"^(\\r)?\\n(\\s|[ \\t])*(\\r)?\\n|^(\\r)?\\n\{2,\}$|"
        r"^\\r\?\\n\$?$|^\\r\\n$|^\\n[+]?\$?$"
    ),
    "identifier check": (
        r"^\^?\(?\[(\\a|a-z|A-Z|_|\$){2,}\]\)?\(?\["
        r"(\\a|a-z|A-Z|\\d|0-9|\\w|_|\$|-|\\\.)+\]\)?(\{\d*,?\d*\}|[+*])\$?\)?$|"
        r"^\^?\[\^?(a-zA-Z0-9|A-Za-z0-9|a-z0-9|A-Z0-9|\\a\\d|\\w)"
        r"[_\-\\ .]*\](\{\d*,?\d*\}|[+*])\$?$"
    ),
    "split names into words": (
        r"\(\[a-z(0-9|\\d)?\]\)\(\[?A-Z|\(\[A-Z\]\+\)\(\[A-Z\]\[a-z|"
        r"\(\?<=\[a-z(0-9|\\d)?\]\)\(?\[?A-Z|\(\?=\[A-Z\]|"
        r"^\[(?=[^\]]*_)[-_\\ s]+\]\+?$|^\(?\[A-Z\]\)?$"
    ),
    "${NAME} references": (
        r"\\\$\\\{|\\\$\(?\[\{\]|\\\{\\\{\\s\*|\\\$\(\\w\+\)|\\\$\(?\[(A-Z|\\a|a-z|_)"
    ),
    "version number": (
        r"(\\d(\{\d*,?\d*\}|[+*])\)?\\\.\(?){2}\\d|^\^?[vV]=?\??\(?\\d\+\)?\\\.\(?\\d|"
        r"[vV]\??\(\\d\+\\\.|\(\\\.\\d\+\)[*+]|\[\\d\.\]\+.{0,6}(alpha|beta|rc)|"
        r"(?i:version).{0,16}\\d.{0,8}\\\."
    ),
    "size such as 10MB": (
        r"(?i)\\d.{0,30}(\(|\[)([kmgtp]\|?){2,}.{0,8}i?\??b|"
        r"\\d[^a-z]{0,8}(\\s[*?+]*| )?\(?([kmg]i?b)\b|\[kmgt"
    ),
    "hex colour": (
        r"#\??\(?\\h\)?\{[3468]|#\(\\h\{[368]\}|#\(\\h\{2\}\)\{3|"
        r"\(\\h\{2\}\)\(\\h\{2\}\)\(\\h\{2\}\)"
    ),
    "money amount": (
        "\\[[^\\]^]*(\xa3|\u20ac|\xa5|\\\\u20[aAbB]|\\\\xa[35])|"
        r"\\\$(\\s\??)?\(?\\d[^$]{0,16}(\\\.|,)\)?\\d|(USD|EUR|GBP)\||^\^?(\xa3|\u20ac)|\((\xa3|\u20ac)"
    ),
    "bank account (IBAN)": r"(?i)iban|\[A-Z\]\{2\}\\d\{2\}\[A-Z0-9",
    "duration": (
        r"\\d.{0,25}(\(|\[)(ms\|s\|m|s\|m\|h|smhd|hms|dhms|ns\|us)|P\(\?!|"
        r"\^P\(?\(?\\d|\\d\+\)?\??[hms]\)?\(?\\d"
    ),
    "link in text": (
        r"^(?!\^).*(https?\??\)?:(\\?/){2}\)?(\[\^|\\S)|\\b\(?https?\??:|"
        r"www\\\.\)?\??\[|\\\]\\\(\(?https?)"
    ),
    "media type": (
        r"(application|text|image|audio|video|multipart)\\?/|\[\^/;\]|^\^?\[\\w!#$"
    ),
    "secret-looking value": (
        r"AKIA|gh[pousr]_|xox[abp]|sk_(live|test)|BEGIN.{0,20}PRIVATE|eyJ|"
        r"(?i:(passw(or)?d|secret|token(?!s)|api[_\-]?key).{0,30}[=:].{0,20}"
        r"(\[|\\S|\.\+|\.\*))"
    ),
    "IP address": (
        r"(\\d(\{1,3\}|\+|\{1,\})\)?\\\.\(?){3}\\d|\\d(\{1,3\}|\+)\\\.\)\{3\}|"
        r"25\[0-5\]|\\h\{(1,4|,4|4)\}:|\[\\h:\]|::ffff"
    ),
    "date and time": (
        r"\\d\{4\}\)?[-/]\??\(?\\d\{(2|1,2)\}|\\d\{(2|1,2)\}\)?:\??\(?\\d\{2\}|"
        r"\\d\\d:\\d\\d|\\d\{4\}-\\d\\d|"
        r"\\d\{(2|1,2)\}\)?[/.-]\(?\\d\{(2|1,2)\}\)?[/.-]\(?\\d\{(2|4|2,4)\}|"
        r"(Jan\|Feb|Mon\|Tue|January\|February)|\\d\+:\\d\+:\\d|\\d\{8\}T"
    ),
    "number": (
        r"^\^?\(?\[\+?\\?-?\+?\]\??\(?(\\d|\[\\d[_,.]*\]|\[1-9\]\\d)|"
        r"^\^?\(?-\??\(?\\d\+|^\(?\\d\+\)?\$?$|^\^\(?\\d(\{\d*,?\d*\}|[+*])\)?\$?$|"
        r"\[eE\]\[[+\\-]+\]|\\d\*\\\.\??\\d\+|\\d\+\(\\\.\\d\+\)\?"
    ),
    "URL": (
        r"(?i)https?\??:?\)?//|https\?|://|\(\?(https?|ftp|wss?)\b|\[a-z\].{0,12}\]\*:(//)?|"
        r"^\^?\(?(https?|ftp|file|git|ssh):"
    ),
    "UUID": (r"\\h\{8\}-?\??\(?\\h\{4\}|(\\h\{4\}-){3}|\[\\h-\]\{36\}"),
    "quoted string": (
        r"\"\(?\[\^\\?\\?\"|'\(?\[\^\\?\\?'|\"\(?\.[*+]\??\)?\"|'\(?\.[*+]\??\)?'|"
        r"\(\[\"'\]\)|\[\"'\]\(?\[\^|\"\(\(?\\\\\.\||'\(\(?\\\\\.\||\[\"'\]\(\.[*+]"
    ),
    "key and value": (
        r"(\\w\+|\\S\+|\[\^=[^\]]*\][+*]|\[\^:[^\]]*\][+*]|\[\\w[^\]]*\]\+)\)?"
        r"(\\s[*?])?=\(?(\\s[*?])?\(?[\"']?\(?(\.[*+]|\\S[+*]|\\w[+*]|\[\^|\\d\+)|"
        r"^\^?\(\[\^:[^\]]*\][+*]\??\):(\\s|\s)?[*?]?\(\.[*+]|"
        r"^\^?\(\[\^=[^\]]*\][+*]\??\)="
    ),
    "path": (
        r"\[\^?(\\\\/|/\\\\)\]|\[\^/[^\]]*\][+*].{0,10}/|\\\\/|/\[\^/\]|\(\?/\||"
        r"^\^?(\\?\.){0,2}/\(?[\w.\-]|\[a-zA-Z\]:\\\\|\\a:\\\\|\\\.\[\^\./\\?\\?\]|"
        r"\[/\\\\\]"
    ),
    "host name": (
        r"\[(a-z0-9|a-zA-Z0-9|\\a0-9|\\a\\d|a-z\\d|A-Za-z0-9|\\w)[\\\-]*\]\)?[+*?]?"
        r".{0,30}\\\.\)?.{0,20}(\[(a-z|\\a)\]|\\a)\{2,|"
        r"\][+*]\)?\\\..{0,30}(com|org|net|io)\b"
    ),
    "log line": (
        r"(?i)\\\[?\(?(error|warn(ing)?|info|debug|fatal|trace)\b.{0,12}(\||\\\]|:)|"
        r"(\\d\{4\}-\\d\{2\}-\\d\{2\}|\\d\\d:\\d\\d:\\d\\d).{4,}(\(\.\*\)|\\\[)"
    ),
    "user agent": (
        r"(?i)mozilla|msie|trident|chrome\\?/|safari\\?/|firefox\\?/|android|iphone|"
        r"ipad|applewebkit|googlebot|\bopera\b|\bedge?\\?/"
    ),
    "MAC address": (
        r"\\h\{2\}\)?\[?[:\\\-]+\]?\)?\{5\}|(\\h\{2\}[:-]){3,}|\\h\{2\}[:-]\)\{5\}"
    ),
    "JSON path": (
        r"\^\\\$\\\.|\\\$\\\.\(|^\^?\\\[\(?\\d\+\)?\\\]\$?$|"
        r"^\^?\\\[\(\\d\+|\\\.\(?\[\^\.\\?\["
    ),
    "card number": (
        r"(\\d\{4\}\)?\[?[ \\s\-]*\]?\??\)?\(?){3,}\\d|4\[0-9\]\{12|\^4\\d\{12|3\[47\]|"
        r"5\[1-5\]|\\d\{13,1[69]\}"
    ),
    "phone number": (
        r"\\d\{3\}\)?\\?\)?\[?[\-. \\s]+\]?\??\(?\\d\{3\}\)?\[?[\-. \\s]+\]?\??\(?\\d\{4\}|"
        r"\^\\\+\??\(?\[1-9\]\\d\{|\^\\\+\\d\{"
    ),
}

# job -> what rules a pattern out again, whatever rule it met.
VETOES = {
    # Code that reads template literals, password hashes, calls and dollar quotes.
    "${NAME} references": (
        r"`|\\\$2a|\\\{\\\{\\s\*\w+\\\(|\\\$\(?\[[^\]]*\][*+]\)?\\\$|\]\*\)\?\\\$"
    ),
}

# job -> the draw its precision is read from. A rule mended on what a draw showed
# is measured on a fresh one.
REDRAWN = {"email address": 2, "${NAME} references": 2}

# job -> the rule a named group meets, the writer's own word for what it reads.
NAMES = {
    "email address": r"^e?mail$|email",
    "version number": r"^(major|minor|patch|prerelease|semver|version)$",
    "date and time": r"^(year|month|day|hour|minute|second|tzinfo)$",
    "URL": r"^(scheme|netloc|url|authority)$",
    "host name": r"^(hostname|domain|subdomain)$",
    "IP address": r"^(ip|ipv4|ipv6|ip_address)$",
    "UUID": r"^(uuid|guid)$",
}

# job -> the imports and calls that show a project does it without a regex. A
# name matches itself and anything under it.
PACKAGES = {
    "rust": {
        "strip colour codes": (
            "strip_ansi_escapes",
            "console::strip_ansi_codes",
            "anstream::adapter::strip_str",
            "anstream::adapter::strip_bytes",
        ),
        "email address": ("email_address", "mailparse::addrparse"),
        "split names into words": ("heck", "convert_case", "inflector", "Inflector"),
        "${NAME} references": ("shellexpand", "envsubst", "subst::substitute"),
        "version number": ("semver::Version", "semver::VersionReq"),
        "size such as 10MB": ("bytesize", "byte_unit"),
        "hex colour": ("csscolorparser",),
        "card check digits (Luhn)": ("luhn", "luhn3", "card_validate"),
        "bank account (IBAN)": ("iban", "iban_validate"),
        "duration": ("humantime::parse_duration", "duration_str", "iso8601_duration"),
        "link in text": ("linkify",),
        "natural sort": ("natord", "natural_sort_rs", "alphanumeric_sort"),
        "media type": ("mime::Mime", "mediatype"),
        "shell words": ("shlex", "shell_words", "shellwords"),
        # The address types alone open sockets, so only a parse counts.
        "IP address": (
            "parse::IpAddr",
            "parse::std::net::IpAddr",
            "IpAddr::from_str",
            "std::net::IpAddr::from_str",
            "parse::Ipv4Addr",
            "parse::std::net::Ipv4Addr",
            "Ipv4Addr::from_str",
            "std::net::Ipv4Addr::from_str",
            "parse::Ipv6Addr",
            "parse::std::net::Ipv6Addr",
            "Ipv6Addr::from_str",
            "std::net::Ipv6Addr::from_str",
            "parse::SocketAddr",
            "parse::std::net::SocketAddr",
            "SocketAddr::from_str",
            "std::net::SocketAddr::from_str",
            "ipnet",
            "ipnetwork",
        ),
        "date and time": (
            "chrono::DateTime::parse_from_str",
            "chrono::DateTime::parse_from_rfc3339",
            "DateTime::parse_from_str",
            "DateTime::parse_from_rfc3339",
            "DateTime::parse_from_rfc2822",
            "NaiveDateTime::parse_from_str",
            "NaiveDate::parse_from_str",
            "OffsetDateTime::parse",
            "PrimitiveDateTime::parse",
            "humantime::parse_rfc3339",
            "httpdate::parse_http_date",
            "speedate",
        ),
        "URL": ("url::Url", "Url::parse", "parse::Url", "parse::Uri", "Uri::from_str"),
        "UUID": ("Uuid::parse_str", "Uuid::try_parse", "uuid::Uuid::parse_str"),
        "key and value": ("dotenv", "dotenvy", "serde_urlencoded", "configparser"),
        "host name": ("publicsuffix", "addr::parse_domain_name", "psl"),
        "user agent": ("woothee", "uaparser"),
        "JSON path": ("jsonpath_rust", "serde_json_path", "jsonpath_lib"),
        "phone number": ("phonenumber",),
    },
    "python": {
        "strip colour codes": ("click.unstyle", "click.utils.strip_ansi"),
        "email address": ("email_validator", "email.utils.parseaddr"),
        "white space clean-up": ("textwrap.dedent",),
        "split names into words": (
            "inflection",
            "stringcase",
            "humps",
            "caseconverter",
        ),
        "${NAME} references": ("string.Template", "os.path.expandvars", "envsubst"),
        "version number": (
            "packaging.version",
            "semver",
            "pkg_resources.parse_version",
            "distutils.version",
        ),
        "size such as 10MB": ("humanfriendly.parse_size",),
        "hex colour": ("webcolors", "colour.Color", "PIL.ImageColor"),
        "card check digits (Luhn)": ("stdnum.luhn", "luhn"),
        "money amount": ("price_parser",),
        "bank account (IBAN)": ("stdnum.iban", "schwifty"),
        "duration": ("pytimeparse", "isodate.parse_duration", "durationpy"),
        "link in text": ("linkify_it", "urlextract"),
        "natural sort": ("natsort",),
        "shell words": ("shlex.split", "shlex.shlex"),
        "IP address": (
            "ipaddress.ip_address",
            "ipaddress.ip_network",
            "ipaddress.IPv4Address",
            "ipaddress.IPv6Address",
            "ipaddress.IPv4Network",
            "ipaddress.IPv6Network",
            "netaddr",
            "socket.inet_aton",
            "socket.inet_pton",
        ),
        "date and time": (
            "datetime.datetime.strptime",
            "datetime.datetime.fromisoformat",
            "datetime.date.fromisoformat",
            "dateutil.parser",
            "arrow.get",
            "pendulum.parse",
            "ciso8601",
            "email.utils.parsedate_to_datetime",
        ),
        "URL": (
            "urllib.parse.urlparse",
            "urllib.parse.urlsplit",
            "urlparse.urlparse",
            "rfc3986",
            "yarl.URL",
            "httpx.URL",
            "urllib3.util.parse_url",
        ),
        "UUID": ("uuid.UUID",),
        "key and value": (
            "configparser",
            "dotenv",
            "urllib.parse.parse_qs",
            "urllib.parse.parse_qsl",
        ),
        "host name": ("tldextract", "publicsuffix2", "publicsuffixlist"),
        "user agent": ("ua_parser", "user_agents"),
        "JSON path": ("jsonpath_ng", "jsonpath_rw", "jsonpath"),
        "phone number": ("phonenumbers",),
    },
    "javascript": {
        "strip colour codes": ("strip-ansi", "ansi-regex", "stripVTControlCharacters"),
        "email address": ("email-validator", "email-addresses"),
        "split names into words": (
            "camelcase",
            "decamelize",
            "change-case",
            "camel-case",
            "param-case",
            "lodash.camelcase",
            "lodash/camelCase",
            "lodash/kebabCase",
            "lodash/snakeCase",
        ),
        "${NAME} references": ("dotenv-expand", "envsubst", "expand-env-variables"),
        "version number": ("semver", "compare-versions", "compare-version"),
        "size such as 10MB": ("bytes",),
        "hex colour": ("color-string", "tinycolor2", "color", "@ctrl/tinycolor"),
        "card check digits (Luhn)": ("luhn", "card-validator", "fast-luhn"),
        "bank account (IBAN)": ("iban", "ibantools"),
        "duration": ("ms", "parse-duration", "parse-ms"),
        "link in text": ("linkify-it", "linkifyjs"),
        "natural sort": (
            "natural-compare",
            "natural-orderby",
            "javascript-natural-sort",
        ),
        "media type": ("content-type", "media-typer", "whatwg-mimetype"),
        "shell words": ("shell-quote", "string-argv", "shell-words"),
        "IP address": (
            "ipaddr.js",
            "ip-address",
            "net.isIP",
            "isIP",
            "isIPv4",
            "isIPv6",
        ),
        "date and time": (
            "Date.parse",
            "date-fns/parse",
            "date-fns/parseISO",
            "moment",
            "dayjs",
            "luxon",
        ),
        "URL": ("new URL", "url.parse", "URL.canParse", "whatwg-url"),
        "key and value": (
            "qs",
            "querystring",
            "cookie",
            "dotenv",
            "ini",
            "URLSearchParams",
            "querystring.parse",
        ),
        "host name": ("psl", "tldts"),
        "user agent": ("ua-parser-js", "bowser"),
        "JSON path": ("jsonpath", "jsonpath-plus"),
        "phone number": ("libphonenumber-js", "google-libphonenumber"),
    },
}

COMPILED = {job: re.compile(rule) for job, rule in RULES.items()}
COMPILED_NAMES = {job: re.compile(rule, re.IGNORECASE) for job, rule in NAMES.items()}


def jobs_of(pattern: str) -> set[str]:
    """Return the jobs a regex pattern does."""
    text = normalise(pattern)
    found = {job for job, rule in COMPILED.items() if rule.search(text)}
    # Four numbers with dots are an address unless the pattern speaks of versions.
    if "IP address" in found and not re.search(r"(?i)version|major", pattern):
        found.discard("version number")
    found -= {job for job, rule in VETOES.items() if re.search(rule, text)}
    for name in GROUP_NAME.findall(pattern):
        found |= {job for job, rule in COMPILED_NAMES.items() if rule.search(name)}
    return found


def package_jobs(lang: str, uses: Iterable[str]) -> set[str]:
    """Return the jobs a project's imports and calls show it does."""
    owner = {name: job for job, names in PACKAGES[lang].items() for name in names}
    split = re.compile(r"(/)" if lang == "javascript" else r"(::|\.)")
    found = set()
    for use in uses:
        parts = split.split(use.removeprefix("node:"))
        # Each prefix, so `semver::Version::parse` is met by `semver::Version`.
        for end in range(1, len(parts) + 1, 2):
            if job := owner.get("".join(parts[:end])):
                found.add(job)
    return found


# Error and report -----------------------------------------------------------


def wilson(hits: int, total: int) -> tuple[float, float]:
    """Return the 95% Wilson score range of `hits` out of `total`."""
    if not total:
        return 0.0, 1.0
    z = 1.959964
    p = hits / total
    scale = 1 + z * z / total
    mid = (p + z * z / (2 * total)) / scale
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / scale
    return max(0.0, mid - half), min(1.0, mid + half)


def order(*parts: str) -> bytes:
    """Return a seeded sort key, so a draw keeps its picks as the pool changes."""
    return hashlib.sha256("\x1f".join((str(SEED), *parts)).encode()).digest()


def draw(pool: Iterable[tuple[str, str, str]], key: str, size: int) -> list:
    """Return `size` (lang, pattern) pairs drawn from (lang, project, pattern)."""
    picked: dict[tuple[str, str], None] = {}
    for lang, _, pattern in sorted(pool, key=lambda row: order(key, *row)):
        picked[lang, pattern] = None
        if len(picked) == size:
            break
    return list(picked)


CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def shown(pattern: str) -> str:
    """Return a pattern as one line of printable ASCII."""
    plain = pattern.replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n")
    plain = CONTROL.sub(lambda m: f"\\x{ord(m[0]):02x}", plain)
    return plain.encode("ascii", "backslashreplace").decode()


@dataclass(slots=True)
class Project:
    """What one read package matches."""

    lang: str
    stratum: str
    name: str
    named: dict[str, set[str]]
    package: set[str]

    @property
    def regex(self) -> set[str]:
        """Return the jobs the project's patterns do."""
        return set().union(*self.named.values())

    @property
    def matches(self) -> bool:
        """Return True when the project does any text matching the survey sees."""
        return bool(self.named or self.package)


def project_of(pair: tuple[Package, dict]) -> Project:
    """Name the jobs one read package does."""
    package, held = pair
    named = {pattern: jobs_of(pattern) for pattern in held["patterns"]}
    by_package = package_jobs(package.lang, held["uses"])
    return Project(package.lang, package.stratum, package.name, named, by_package)


def redraw_key(job: str) -> str:
    """Return the key a job's draw is ordered by."""
    return f"{job}/{REDRAWN[job]}" if job in REDRAWN else job


def judged(projects: Sequence[Project]) -> tuple[dict, list]:
    """Draw each job's patterns and the unnamed ones.

    Returns:
        A map of job to its drawn (lang, pattern) pairs, and the unnamed draw.
    """
    pools: dict[str, list] = {job: [] for job in JOBS}
    unnamed = []
    for project in projects:
        for pattern, jobs in project.named.items():
            row = (project.lang, project.name, shown(pattern))
            for job in jobs:
                pools[job].append(row)
            if not jobs:
                unnamed.append(row)
    drawn = {
        job: draw(pool, redraw_key(job), DRAW_JOB)
        for job, pool in pools.items()
        if pool
    }
    return drawn, draw(unnamed, "unnamed", DRAW_UNNAMED)


def verdicts() -> dict[tuple[str, str, str], str]:
    """Return the committed verdicts by (set, lang, pattern).

    Raises:
        ValueError: A job's verdict isn't `y` or `n`, or an unnamed pattern's isn't
            `none` or names from `JOBS` with `;` between them.
    """
    if not VERDICTS.is_file():
        return {}
    held = {}
    for row in read_tsv(VERDICTS):
        name, verdict = row["set"], row["verdict"]
        if name == "unnamed":
            known = verdict == "none" or set(verdict.split(";")) <= set(JOBS)
        else:
            known = name in JOBS and verdict in ("y", "n")
        if not known:
            raise ValueError(f"{name}: {row['pattern']!r} has the verdict {verdict!r}")
        held[name, row["lang"], row["pattern"]] = verdict
    return held


@dataclass(frozen=True, slots=True)
class Error:
    """What the verdicts say of one job's rule.

    Attributes:
        right: Drawn patterns that do the job.
        read: Drawn patterns with a verdict.
        drawn: Patterns drawn.
        missed: Unnamed patterns read that do the job.
        unnamed: Unnamed patterns read.
    """

    right: int
    read: int
    drawn: int
    missed: int
    unnamed: int

    def status(self, job: str) -> str:
        """Return whether the job's share may be quoted."""
        if job not in RULES:
            packaged = any(job in PACKAGES[lang] for lang in LANGS)
            return "packages only" if packaged else "not measured"
        if self.read < self.drawn:
            return "unread"
        if not self.read or self.right / self.read < BAR:
            return "not measured"
        return "measured"


def errors(drawn: dict, unnamed: list, held: dict) -> dict[str, Error]:
    """Score each job's rule against the verdicts."""
    keys = [("unnamed", *pair) for pair in unnamed]
    read_unnamed = [held[key] for key in keys if key in held]
    out = {}
    for job in JOBS:
        pairs = drawn.get(job, [])
        got = [held[job, *pair] for pair in pairs if (job, *pair) in held]
        out[job] = Error(
            right=got.count("y"),
            read=len(got),
            drawn=len(pairs),
            missed=sum(job in verdict.split(";") for verdict in read_unnamed),
            unnamed=len(read_unnamed),
        )
    return out


COLUMNS = (
    "lang job status sampled read matching regex package either share_pct low_pct "
    "high_pct regex_share_pct top_pct below_pct precision_pct precision_low_pct "
    "precision_high_pct judged missed unnamed_judged missed_low_pct "
    "missed_high_pct unnamed_total"
).split()


def pct(part: float, whole: float, places: int = 1) -> str:
    """Return a share as a percentage, empty when there is nothing to divide."""
    return f"{100 * part / whole:.{places}f}" if whole else ""


def table(
    sample: Sequence[Package],
    projects: Sequence[Project],
    scores: dict[str, Error],
) -> list[dict[str, str]]:
    """Return one row for each language and job."""
    rows = []
    for lang in LANGS:
        ours = [p for p in projects if p.lang == lang]
        matching = [(p, p.regex, p.package) for p in ours if p.matches]
        unnamed_total = sum(not jobs for p in ours for jobs in p.named.values())
        for job in JOBS:
            score = scores[job]
            either = sum(job in r | k for _, r, k in matching)
            by_regex = sum(job in r for _, r, _ in matching)
            low, high = wilson(either, len(matching))
            strata = {}
            for stratum in ("top", "below"):
                held = [job in r | k for p, r, k in matching if p.stratum == stratum]
                strata[stratum] = pct(sum(held), len(held))
            p_low, p_high = wilson(score.right, score.read)
            judged_here = bool(score.read)
            m_low, m_high = wilson(score.missed, score.unnamed)
            row = {
                "lang": lang,
                "job": job,
                "status": score.status(job),
                "sampled": sum(p.lang == lang for p in sample),
                "read": len(ours),
                "matching": len(matching),
                "regex": by_regex,
                "package": sum(job in k for _, _, k in matching),
                "either": either,
                "share_pct": pct(either, len(matching)),
                "low_pct": f"{100 * low:.1f}",
                "high_pct": f"{100 * high:.1f}",
                "regex_share_pct": pct(by_regex, len(matching)),
                "top_pct": strata["top"],
                "below_pct": strata["below"],
                "precision_pct": pct(score.right, score.read, 0),
                "precision_low_pct": f"{100 * p_low:.0f}" if judged_here else "",
                "precision_high_pct": f"{100 * p_high:.0f}" if judged_here else "",
                "judged": score.read,
                "missed": score.missed,
                "unnamed_judged": score.unnamed,
                "missed_low_pct": f"{100 * m_low:.1f}",
                "missed_high_pct": f"{100 * m_high:.1f}",
                "unnamed_total": unnamed_total,
            }
            rows.append({name: str(value) for name, value in row.items()})
    return rows


def render(rows: Sequence[dict[str, str]]) -> str:
    """Return the table a person reads, most common first."""
    by_job: dict[str, dict[str, dict]] = {}
    for row in rows:
        by_job.setdefault(row["job"], {})[row["lang"]] = row

    def weight(job: str) -> float:
        return sum(float(by_job[job][lang]["share_pct"] or 0) for lang in LANGS)

    heads = "".join(f"{lang + ' % (range)':>22}" for lang in LANGS)
    lines = [
        f"{'job':26}{heads}  {'precision % (range)':>22}  {'missed by the rule':>18}  status"
    ]
    for job in sorted(by_job, key=weight, reverse=True):
        cells = "".join(
            f"{r['share_pct']} ({r['low_pct']}-{r['high_pct']})".rjust(22)
            for r in (by_job[job][lang] for lang in LANGS)
        )
        row = by_job[job]["rust"]
        precision = ""
        if row["precision_pct"]:
            precision = (
                f"{row['precision_pct']} ({row['precision_low_pct']}-"
                f"{row['precision_high_pct']}) n={row['judged']}"
            )
        missed = (
            f"{row['missed']}/{row['unnamed_judged']} "
            f"({row['missed_low_pct']}-{row['missed_high_pct']}%)"
        )
        lines.append(f"{job:26}{cells}  {precision:>22}  {missed:>18}  {row['status']}")
    for lang in LANGS:
        row = next(r for r in rows if r["lang"] == lang)
        lines.append(
            f"{lang}: {row['sampled']} sampled, {row['read']} read, "
            f"{row['matching']} match text"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the survey."""
    parser = argparse.ArgumentParser(description="Count what regexes are used for.")
    parser.add_argument("--resample", action="store_true", help="draw a new sample")
    parser.add_argument("--unread", type=Path, help="write patterns with no verdict")
    env = os.environ.get("GRIPPO_SHARE_CACHE")
    fallback = Path(env) if env else Path.home() / ".cache" / "grippo-share"
    parser.add_argument("--cache", type=Path, default=fallback)
    args = parser.parse_args(argv)

    sample = resample() if args.resample or not SAMPLE.is_file() else load_sample()
    with ProcessPoolExecutor(WORKERS) as pool:
        jobs = [(package, args.cache) for package in sample]
        held = list(pool.map(read_package, jobs, chunksize=4))
        read = [
            (p, h) for p, h in zip(sample, held, strict=True) if h["status"] == "read"
        ]
        projects = list(pool.map(project_of, read, chunksize=20))
    failed = Counter(h["status"][:60] for h in held if h["status"] != "read")
    for status, count in failed.most_common(8):
        print(f"{count} packages: {status}", file=sys.stderr)
    if unfetched := sum(h["status"].startswith("not fetched") for h in held):
        sys.exit(f"{unfetched} packages weren't fetched, so run it again for the table")

    drawn, unnamed = judged(projects)
    answers = verdicts()
    if args.unread:
        missing = [
            (name, lang, "", pattern)
            for name, pairs in [*drawn.items(), ("unnamed", unnamed)]
            for lang, pattern in pairs
            if (name, lang, pattern) not in answers
        ]
        write_tsv(args.unread, ("set", "lang", "verdict", "pattern"), missing)
        print(f"{len(missing)} patterns unread, written to {args.unread}")
        return 0

    rows = table(sample, projects, errors(drawn, unnamed, answers))
    write_tsv(OUTPUT, COLUMNS, ([row[c] for c in COLUMNS] for row in rows))
    print(render(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
