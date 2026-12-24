#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/how_fast.py
# Purpose:   Print grippo against the alternative a developer would use, job by job
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Run every pair of arms that sets grippo against its default alternative.

One build of the instruction examples and the `vs_crates` bench. A grippo arm and
its alternatives run in turn at one N, in the opposite order each repeat, and a
repeat gives one ratio of alternative over grippo, in instructions:u and in
cycles:u. A ratio over 1 means grippo runs fewer. A count is what N iterations take
less what a fifth of N take, so process start, setup and warm-up drop out.

    hyperi-ai remote run -- scripts/how_fast.py --build exes   # on a build host, then copy exes back
    hyperi-ai remote run --bench -- scripts/how_fast.py --exes exes \\
        --revision "$(git rev-parse --short=9 HEAD)" > how-fast.log
    rg '^TSV\\t' how-fast.log | sed 's/^TSV\\t//' > docs/data/how-fast.tsv
    scripts/how_fast.py --dry        # build, list arms and check equality only
    scripts/how_fast.py --docs      # every published table and chart, from the two TSVs
    scripts/how_fast.py --table docs/data/how-fast.tsv    # every average, with its rows and losses

A pair counts only when both arms give the same result: the example asserts it
in setup, the two arms print equal checksums at one run length, or
`vs_crates check` agrees. A pair that fails that test, or fails to build or run, goes
in the TSV with `counted` set to no and fails the run, because a table without it
would look better than grippo is.
"""

import argparse
import csv
import functools
import json
import math
import platform
import re
import shutil
import statistics
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Self
from xml.sax.saxutils import escape

import bench_optimised

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "crates" / "grippo" / "Cargo.toml"
LOCK = ROOT / "Cargo.lock"
EVENTS = ("instructions:u", "cycles:u")
# The short run is this part of N.
WARM = 5
# How many times `--seconds` the slowest arm of a race may take.
SLOWEST = 15
# The least seconds the fastest arm of a race runs.
LEAST = 0.02
# The build class of every figure: all targets from one cargo invocation.
BUILD_CLASS = (
    "release: fat LTO, codegen-units 1, target-cpu x86-64-v3 with pclmulqdq "
    "(.cargo/config.toml), no PGO or BOLT, one build of every target"
)
COLUMNS = (
    "job",
    "alternative",
    "grippo_arm",
    "alt_arm",
    "n",
    "grippo_median",
    "alt_median",
    "ratio",
    "ratio_low",
    "ratio_high",
    "grippo_cycles",
    "alt_cycles",
    "cycles_ratio",
    "cycles_low",
    "cycles_high",
    "revision",
    "counted",
    "equality",
    "build_class",
    "note",
)


class Equal(StrEnum):
    """How two arms are known to give the same result."""

    ASSERTED = "setup assert"
    SUMS = "equal checksums"
    CHECK = "vs_crates check"


@dataclass(frozen=True, slots=True)
class Pair:
    """One grippo arm set against one alternative's arm on the same input.

    Attributes:
        job: What a consumer would be doing, one table row with the alternative.
        alternative: The crate and version, or the hand-written loop.
        grippo: The grippo arm's name in the target's `list`.
        alt: The alternative's arm name.
        equal: How the two are known to give one result.
        label: The row's name in the table, `grippo vs alt` when empty.
    """

    job: str
    alternative: str
    grippo: str
    alt: str
    equal: Equal
    label: str = ""

    @property
    def name(self) -> str:
        """The row's name in the table."""
        return self.label or f"{self.grippo} vs {self.alt}"


@dataclass(frozen=True, slots=True)
class Group:
    """An example or bench and the pairs its arms make.

    Attributes:
        target: The example or bench name.
        kind: `example` or `bench`.
        check_n: Iterations at which two arms' printed checksums are compared.
        pairs: The pairs, fixed.
        discover: Builds the pairs from the arms the target lists, for a target
            whose arm names come from its data.
    """

    target: str
    kind: str
    check_n: int
    pairs: tuple[Pair, ...] = ()
    discover: Callable[[list[str]], list[Pair]] | None = None


@dataclass(frozen=True, slots=True)
class Reading:
    """One event an iteration on both sides of a pair.

    Attributes:
        grippo: The median of grippo's repeats.
        alt: The median of the alternative's.
        ratio: The median of alternative over grippo, a ratio a repeat.
        low: The lowest of those ratios.
        high: The highest.
    """

    grippo: float
    alt: float
    ratio: float
    low: float
    high: float

    @classmethod
    def of(cls, grippo: Sequence[float], alt: Sequence[float]) -> Self:
        """Read the two sides' repeats, which ran in turn.

        Raises:
            RuntimeError: A repeat gave no count over 0.
        """
        if min(*grippo, *alt) <= 0:
            raise RuntimeError("a repeat gave no count over 0")
        ratios = [a / g for g, a in zip(grippo, alt, strict=True)]
        return cls(
            statistics.median(grippo),
            statistics.median(alt),
            statistics.median(ratios),
            min(ratios),
            max(ratios),
        )


@dataclass(slots=True)
class Row:
    """One pair's outcome, as the TSV writes it."""

    pair: Pair
    instructions: Reading | None
    cycles: Reading | None
    counted: bool
    equality: str
    note: str = ""
    n: int = 0


def versus(
    job: str, alternative: str, equal: Equal, arms: Iterable[tuple[str, str]]
) -> tuple[Pair, ...]:
    """The pairs of `arms`, each `(grippo arm, alternative arm)`."""
    return tuple(Pair(job, alternative, g, a, equal) for g, a in arms)


MEMBERS = ("grippo", "grippo-bench")
# A Cargo.lock package: name, version and source without its #commit fragment,
# which the dependency edges leave out ("" for a workspace member).
PackageKey = tuple[str, str, str]


def edge_targets(edge: str, by_name: dict[str, list[PackageKey]]) -> list[PackageKey]:
    """The packages an edge names: `name`, then an optional version and (source)."""
    name, _, rest = edge.partition(" ")
    version, _, source = rest.partition(" ")
    if version.startswith("("):
        version, source = "", version
    source = source.strip("()")
    return [
        key
        for key in by_name.get(name, [])
        if version in ("", key[1]) and source in ("", key[2])
    ]


@functools.cache
def lock_graph() -> dict[PackageKey, tuple[PackageKey, ...]]:
    """Each Cargo.lock package with the packages its dependency edges name."""
    packages = tomllib.loads(LOCK.read_text(encoding="utf-8"))["package"]
    keys = [
        (p["name"], p["version"], p.get("source", "").split("#")[0]) for p in packages
    ]
    by_name: dict[str, list[PackageKey]] = {}
    for key in keys:
        by_name.setdefault(key[0], []).append(key)
    return {
        key: tuple(
            target
            for edge in package.get("dependencies", ())
            for target in edge_targets(edge, by_name)
        )
        for key, package in zip(keys, packages, strict=True)
    }


def linked_versions(crate: str) -> list[str]:
    """The versions of `crate` that the MEMBERS packages reach through Cargo.lock."""
    graph = lock_graph()
    todo = [key for key in graph if key[0] in MEMBERS]
    seen: set[PackageKey] = set()
    while todo:
        key = todo.pop()
        if key not in seen:
            seen.add(key)
            todo.extend(graph[key])
    return sorted({key[1].split("+")[0] for key in seen if key[0] == crate})


def locked(crate: str) -> str:
    """`crate` and the versions grippo or grippo-bench link, such as `csv 1.4.0`.

    A crate the lock holds at two versions names the ones these packages reach,
    so the label says which version the bench measures.
    """
    versions = linked_versions(crate)
    if not versions:
        raise SystemExit(
            f"Cargo.lock holds no {crate} that grippo or grippo-bench links"
        )
    return f"{crate} {', '.join(versions)}"


# ---- The pairs, one group an example.

CSV = Group(
    "instr_csv",
    "example",
    3,
    (
        *versus(
            "Read CSV", locked("csv"), Equal.ASSERTED, [("grippo-stream", "csv-stream")]
        ),
        *versus(
            "Read small CSV files", locked("csv"), Equal.ASSERTED, [("grippo", "csv")]
        ),
    ),
)
HTTP = Group(
    "instr_http",
    "example",
    3,
    versus(
        "Read an HTTP message",
        locked("httparse"),
        Equal.ASSERTED,
        [("grippo", "httparse")],
    ),
)
INI = Group(
    "instr_ini",
    "example",
    3,
    versus(
        "Read an INI file",
        locked("configparser"),
        Equal.ASSERTED,
        [("grippo", "configparser")],
    ),
)
TOML = Group(
    "instr_toml",
    "example",
    3,
    versus("Read a TOML file", locked("toml"), Equal.ASSERTED, [("grippo", "toml")]),
)
MSGPACK = Group(
    "instr_msgpack",
    "example",
    3,
    versus("Read MessagePack", locked("rmpv"), Equal.ASSERTED, [("grippo", "rmpv")]),
)
PROTOBUF = Group(
    "instr_protobuf",
    "example",
    3,
    versus(
        "Read protobuf (OTLP logs)",
        locked("prost-reflect"),
        Equal.ASSERTED,
        [("grippo", "prost-reflect")],
    ),
)
W3C = Group(
    "instr_w3c",
    "example",
    3,
    (
        *versus(
            "Read W3C log lines",
            "a hand-written split loop",
            Equal.ASSERTED,
            [("grippo-stream", "split-stream")],
        ),
        *versus(
            "Read W3C log lines",
            locked("csv"),
            Equal.ASSERTED,
            [("grippo-stream", "csv-stream")],
        ),
        *versus(
            "Read small W3C logs", locked("csv"), Equal.ASSERTED, [("grippo", "csv")]
        ),
    ),
)
LOGFMT = Group(
    "instr_logfmt",
    "example",
    5_000,
    (
        *versus(
            "Read logfmt",
            "a hand-written byte loop, same fields",
            Equal.ASSERTED,
            [("grippo", "split-sink")],
        ),
        *versus(
            "Read key=value pairs",
            "a hand-written byte loop",
            Equal.SUMS,
            [("pairs", "split-sink")],
        ),
    ),
)
FIELDS_JSON = Group(
    "instr_fields_json",
    "example",
    1_000,
    versus(
        "Write parsed fields as JSON",
        f"{locked('serde_json')} Value built by hand, its buffer reused",
        Equal.ASSERTED,
        [(f"{size}-grippo", f"{size}-hand-reuse") for size in ("small", "mid", "wide")],
    ),
)
UA = Group(
    "instr_ua",
    "example",
    2_000,
    versus(
        "Read a user agent",
        locked("ua-parser"),
        Equal.SUMS,
        [(f"grippo/{d}", f"ua_parser/{d}") for d in ("user_agent", "os", "device")],
    ),
)
IPSET_JOB = "Test an address against a list of networks"
IPSET_ALT = "a hand-written loop over prepared rules"
IPSET = Group(
    "instr_ipset",
    "example",
    5_000,
    versus(
        IPSET_JOB,
        IPSET_ALT,
        Equal.SUMS,
        [(f"set/{n}", f"rules/{n}") for n in ("typical", "names", "long", "long-half")],
    ),
)
DIGITS = Group(
    "instr_digits",
    "example",
    5_000,
    (
        *versus(
            "Read a decimal number",
            "std `str::parse::<u64>`",
            Equal.ASSERTED,
            [(f"kernel/{n}", f"std/{n}") for n in (1, 2, 3, 4, 8, 13, 18, 19)],
        ),
        *versus(
            "Read a decimal number",
            "std parse of a trimmed Content-Length",
            Equal.ASSERTED,
            [(f"http/{n}", f"http-std/{n}") for n in (1, 2, 3, 4)],
        ),
    ),
)

HAND_MEMCHR = "a hand-written memchr loop"
HAND_COUNTED = "a hand-written count loop with the receiver's checks"
HAND_SEQ = "a hand-written RS split, each value parsed by sonic-rs"
HAND_COUNT = "a hand-written bracket count"
SERDE_JSON = locked("serde_json")
SONIC_STREAM = f"{locked('sonic-rs')} reading each value"
SPLIT = "Split a stream into records"


def frames(kind: str, hand: str, *, each: bool = False) -> list[tuple[str, str]]:
    """The arms of a split kind beside `hand`, a record a call and 320 a call.

    The grippo arms are the split's `frame` arms, or its `frame_each` arms when
    `each` is set. `frame` pushes each record into a Vec and `frame_each` sums
    it in place, as the hand loops do.
    """
    own = f"{kind}-each" if each else kind
    return [
        (f"{own}-reuse", f"{kind}-{hand}"),
        (f"{own}-chunk", f"{kind}-{hand}-chunk"),
    ]


JSON_FRAME = Group(
    "instr_json_frame",
    "example",
    5_000,
    (
        *versus(
            SPLIT,
            HAND_MEMCHR,
            Equal.SUMS,
            [
                *frames("lf", "memchr", each=True),
                *frames("lf-ndjson", "memchr", each=True),
                *frames("nul", "memchr", each=True),
            ],
        ),
        *versus(
            SPLIT,
            HAND_COUNTED,
            Equal.SUMS,
            frames("counted", "hand-checked", each=True),
        ),
        *versus(
            SPLIT,
            HAND_SEQ,
            Equal.SUMS,
            frames("seq", "split-sonic", each=True),
        ),
        *versus(SPLIT, HAND_COUNT, Equal.SUMS, frames("concat", "hand")),
        *versus(
            SPLIT,
            SERDE_JSON,
            Equal.SUMS,
            [*frames("concat", "serde"), *frames("array", "serde")],
        ),
        *versus(
            SPLIT,
            SONIC_STREAM,
            Equal.SUMS,
            [*frames("concat", "sonic"), *frames("array", "sonic")],
        ),
    ),
)
MSGPACK_FRAME = Group(
    "instr_msgpack_frame",
    "example",
    10_000,
    (
        *versus(
            SPLIT,
            locked("rmp-serde"),
            Equal.ASSERTED,
            [
                ("split-reuse", "rmp-serde"),
                ("split-chunk", "rmp-serde-chunk"),
                ("split-cut", "rmp-serde-cut"),
            ],
        ),
        *versus(
            SPLIT,
            f"a hand-written marker walk on {locked('rmp')}",
            Equal.SUMS,
            [("split-each-reuse", "marker"), ("split-each-chunk", "marker-chunk")],
        ),
    ),
)

GROK = "Run a grok pattern"
GROK_STOCK = "Run a stock grok pattern, anchored"
MATCHES = ", on a line it matches"
MISSES = ", on a line it doesn't"
GROK_LIST_ALT = f"{locked('regex')} engine, one regex a pattern, captures reused"
GROK_LIST = Group(
    "instr_grok_list",
    "example",
    5_000,
    (
        *versus(
            "Run a grok pattern list",
            GROK_LIST_ALT,
            Equal.SUMS,
            [("grippo", "regex"), ("grippo-miss", "regex-miss")],
        ),
        *versus(
            "Run a grok pattern list",
            f"{locked('regex')} RegexSet, then the captures of the first pattern it gives",
            Equal.SUMS,
            [("grippo", "regex-set"), ("grippo-miss", "regex-set-miss")],
        ),
        *versus(
            f"{GROK_STOCK}{MATCHES}",
            GROK_LIST_ALT,
            Equal.SUMS,
            [("rfc5424", "regex-5424"), ("rfc5424-sd", "regex-5424-sd")],
        ),
    ),
)

REGEX = locked("regex")
AC = f"{locked('aho-corasick')}, default match kind"
AC_LF = f"{locked('aho-corasick')}, leftmost-first"
WORDS = "Find any of a word list"
SSHD = "find-iter-set"
SSHD_STREAM = f"{SSHD}-16-stream"


def strmatch_pairs() -> tuple[Pair, ...]:
    """Grippo's `StrMatcher` beside the regex crate and aho-corasick."""
    regex_names = [
        "split",
        "find-iter",
        "split-long",
        "find-iter-long",
        "is-match",
        "is-match-short",
        "find-ci-secret",
        "find-ci-password",
        "find-iter-literal-dense",
        "find-regex-tier",
        "find-iter-regex-tier",
        "captures-regex-tier",
        "captures-iter-regex-tier",
        "replace-all-regex-tier",
        "find-ascii-ci-secret",
        "find-ascii-ci-password",
        "find-ascii-ci-set",
    ]
    word_names = [
        "find-set-error",
        "find-set-accepted",
        "find-set-lower",
        "find-set-3",
        "find-set-prefix",
        "find-set-prefix-rev",
        "find-set-2byte",
        "find-set-17",
        "find-iter-ci-set-2-miss",
        "find-iter-ci-set-and-or",
        "find-iter-ci-set-8-hit",
        "find-iter-ci-set-8-miss",
        "find-iter-set-32-regex-tier",
        "find-iter-set-32-2byte",
    ]
    # Arms the example also runs on aho-corasick, whose spans its setup asserts.
    four = [
        *(f"{SSHD}-{n}-{kind}" for n in (17, 32, 64) for kind in ("hit", "miss")),
        *(f"{SSHD}-{n}-hit-lines" for n in (17, 32, 64)),
        f"{SSHD}-32-miss-lines",
        f"{SSHD}-8-hit",
        f"{SSHD}-12-hit",
        f"{SSHD}-12-hit-lines",
        f"{SSHD}-32-hit-256k",
        SSHD_STREAM,
        *(
            f"{SSHD}-32-{shape}{tail}"
            for shape in ("sparse", "clustered", "pairs")
            for tail in ("", "-lines")
        ),
    ]
    regex_only = [
        *(
            f"{SSHD}-{n}-miss-{hay}"
            for n in (17, 32, 64)
            for hay in ("nginx", "fwline")
        ),
        f"{SSHD}-32-hit-for",
        f"{SSHD}-32-sparse-for",
        f"{SSHD}-17-miss-nginx-for",
    ]
    return (
        *versus(
            "Match a regex",
            REGEX,
            Equal.SUMS,
            [(name, f"{name}-regex") for name in regex_names],
        ),
        *versus(
            WORDS,
            REGEX,
            Equal.SUMS,
            [(n, f"{n}-regex") for n in (*word_names, *four, *regex_only)],
        ),
        *versus(WORDS, AC, Equal.ASSERTED, [(n, f"{n}-ac") for n in four]),
        *versus(WORDS, AC_LF, Equal.ASSERTED, [(n, f"{n}-ac-lf") for n in four]),
    )


STRMATCH = Group("instr_strmatch", "example", 3_000, strmatch_pairs())

CEL = "Filter JSON records with a CEL expression"
CEL_REAL = "Filter real JSON records with a CEL expression"
CEL_SET = "Pick the first of 986 CEL rules that matches"
SONIC = f"{locked('sonic-rs')} reads, hand-written"
CEL_INTERP = f"the {locked('cel')} crate's interpreter"
SET_RECORDS = (
    "hit_first",
    "hit_last",
    "miss",
    "swapped_first",
    "swapped_last",
    "swapped_miss",
    "wide_last",
    "ecs_last",
    "escaped_last",
)
SET_ALL_RECORDS = (*SET_RECORDS, "wide_split", "ecs_fault", "absent")
ONE_RECORDS = (
    "below_first",
    "below_second",
    "wrong",
    "absent",
    "wide_below",
    "wide_absent",
)
SINGLE_FILTERS = ("eq", "ne", "has", "starts", "in", "root", "num", "host")


def cel_pairs(job: str, arms: Iterable[tuple[str, str]]) -> tuple[Pair, ...]:
    """The lowered arm of each filter beside both hand reads and both cel bindings.

    Args:
        job: The row's job.
        arms: What an arm's name has before and after its side, for each filter.
    """
    sides = ((SONIC, ("hand", "many")), (CEL_INTERP, ("cel", "cel-direct")))
    return tuple(
        pair
        for before, after in arms
        for alternative, names in sides
        for pair in versus(
            job,
            alternative,
            Equal.SUMS,
            [(f"{before}lowered{after}", f"{before}{name}{after}") for name in names],
        )
    )


SET = Group(
    "instr_set",
    "example",
    3_000,
    (
        *versus(
            CEL_SET,
            f"two {locked('sonic-rs')} reads and a HashMap lookup, hand-written",
            Equal.SUMS,
            [
                (f"{arm}/{rec}", f"{hand}/{rec}")
                for arm, hands in (
                    ("set", ("hand", "many")),
                    ("first", ("hand", "many", "short")),
                )
                for hand in hands
                for rec in SET_ALL_RECORDS
            ],
        ),
        *cel_pairs(CEL, (("eq1/", f"/{rec}") for rec in SET_ALL_RECORDS)),
        *(
            pair
            for pair in cel_pairs(CEL, ((f"{k}/", "") for k in SINGLE_FILTERS))
            if not pair.alt.endswith("/many")
        ),
    ),
)
ONE = Group(
    "instr_one",
    "example",
    5_000,
    (
        *cel_pairs(CEL, ((f"{r}/", "") for r in ONE_RECORDS)),
        *cel_pairs(CEL_REAL, ((f"{r}/", "") for r in ("beats", "endpoint"))),
    ),
)

# Rows of `benches/common/time_rows.rs` whose text a developer reads with a crate.
TIME_ROWS = (
    "iso_offset",
    "iso_z",
    "ymd_hms_utc",
    "ymd_hms_sydney",
    "syslog_noyear",
    "clf",
    "http_date",
    "epoch_s",
    "epoch_ms",
    "splunk_n",
    "zone_rotating",
    "zone_ignored",
    "epoch_int",
    "epoch_float",
)
TIME_JOB = "Parse a timestamp"


def crate_of(arm: str) -> str:
    """The crate and version of an instr_time arm named `crate-1.2.3-call`."""
    words = arm.split("-")
    at = next(i for i, word in enumerate(words) if word[:1].isdigit())
    return f"{'-'.join(words[:at])} {words[at]}"


def time_pairs(listed: list[str]) -> list[Pair]:
    """Each row's first grippo arm beside every crate's arms of the row.

    Every arm of a row is held to jiff's instant on every sample in its setup, so a
    pair needs no other check.
    """
    rows: dict[str, list[str]] = {}
    for full in listed:
        row, _, arm = full.partition("/")
        rows.setdefault(row, []).append(arm)
    pairs = []
    for row in TIME_ROWS:
        ours = [a for a in rows.get(row, []) if a.startswith("grippo")]
        if not ours:
            raise SystemExit(f"instr_time has no grippo arm for {row}")
        pairs += [
            Pair(
                TIME_JOB,
                crate_of(arm),
                f"{row}/{ours[0]}",
                f"{row}/{arm}",
                Equal.ASSERTED,
            )
            for arm in rows[row]
            if not arm.startswith("grippo")
        ]
    return pairs


TIME = Group("instr_time", "example", 0, discover=time_pairs)

VS_ALTS = (
    ("regex", f"{locked('regex')}, captures"),
    ("regex_reuse", f"{locked('regex')}, captures"),
    ("grok_crate", f"{locked('grok')} (Oniguruma)"),
)
VS_JOBS = (
    (GROK, ("syslog", "access", "firewall", "kv")),
    (
        GROK_STOCK,
        ("syslog_anchored", "access_anchored", "firewall_anchored"),
    ),
)
VS_SETS = ("hit", "late_miss", "early_miss")


def vs_crates_pairs() -> tuple[Pair, ...]:
    """Each rule and line set on grippo beside each engine, from `vs_crates check`."""
    return tuple(
        Pair(
            job + (MATCHES if kind == "hit" else MISSES),
            alternative,
            f"{rule}.grippo.{kind}",
            f"{rule}.{engine}.{kind}",
            Equal.CHECK,
            f"{rule} {kind.replace('_', ' ')}",
        )
        for job, rules in VS_JOBS
        for engine, alternative in VS_ALTS
        for rule in rules
        for kind in VS_SETS
    )


VS_CRATES = Group("vs_crates", "bench", 0, vs_crates_pairs())

GROUPS = (
    VS_CRATES,
    GROK_LIST,
    STRMATCH,
    TIME,
    CSV,
    LOGFMT,
    W3C,
    HTTP,
    INI,
    TOML,
    MSGPACK,
    PROTOBUF,
    UA,
    FIELDS_JSON,
    JSON_FRAME,
    MSGPACK_FRAME,
    SET,
    ONE,
    IPSET,
    DIGITS,
)


# ---- Building.


def features_of(groups: Iterable[Group]) -> str:
    """The union of the `required-features` the manifest gives each target."""
    manifest = tomllib.loads(MANIFEST.read_text(encoding="utf-8"))
    wanted = {(g.kind, g.target) for g in groups}
    found: set[str] = set()
    for kind in ("example", "bench"):
        for entry in manifest.get(kind, []):
            if (kind, entry["name"]) in wanted:
                found.update(entry.get("required-features", []))
    return ",".join(sorted(found))


def build(groups: list[Group]) -> tuple[dict[str, Path], list[str]]:
    """Build every target in one cargo run and return the executables.

    Args:
        groups: The targets to build.

    Returns:
        The executable of each target that built, by name, and a line for each
        target that didn't.
    """
    cmd = ["cargo", "build", "--release", "--keep-going", "-p", "grippo"]
    cmd += ["--features", features_of(groups)]
    cmd += ["--message-format=json-render-diagnostics"]
    for group in groups:
        cmd += [f"--{group.kind}", group.target]
    print("+", " ".join(cmd), file=sys.stderr)
    done = subprocess.run(
        cmd, check=False, stdout=subprocess.PIPE, encoding="utf-8", errors="replace"
    )
    built: dict[str, Path] = {}
    for line in done.stdout.splitlines():
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if message.get("reason") == "compiler-artifact" and message.get("executable"):
            target = message["target"]
            if set(target["kind"]) & {"example", "bench"}:
                built[target["name"]] = Path(message["executable"])
    return built, unbuilt(groups, built)


def unbuilt(groups: Iterable[Group], built: Mapping[str, Path]) -> list[str]:
    """A line for each target with no executable."""
    return [f"{g.target} did not build" for g in groups if g.target not in built]


# ---- Measuring.


def printed_sum(exe: Path, arm: str, n: int) -> int | None:
    """The checksum `exe ARM N` prints on stderr, or None when it fails."""
    done = subprocess.run(
        [str(exe), arm, str(n)],
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if done.returncode:
        return None
    for line in reversed(done.stderr.splitlines()):
        cells = line.split()
        if len(cells) >= 4 and cells[1] == arm and cells[2] == str(n):
            return int(cells[3]) if cells[3].isdigit() else None
    return None


def check_table(exe: Path) -> dict[tuple[str, str, str], bool]:
    """`vs_crates check`: whether each engine agreed with grippo on a rule and set."""
    done = subprocess.run(
        [str(exe), "check"],
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    agreed: dict[tuple[str, str, str], bool] = {}
    for line in done.stdout.splitlines():
        cells = line.split("\t")
        if len(cells) >= 7 and cells[3].isdigit() and cells[5].isdigit():
            rule, engine, kind, lines, _, took, fields = cells[:7]
            agreed[(rule, engine, kind)] = lines == took == fields
    return agreed


def sized(exe: Path, arm: str, seconds: float, pin: str) -> int:
    """The iterations `arm` runs in about `seconds`."""
    args = argparse.Namespace(
        n=0, seconds=seconds, elapsed=True, pin=pin, tcache=bench_optimised.TCACHE
    )
    return bench_optimised.iterations(exe, arm, args)


def shared_n(fits: Sequence[int], seconds: float) -> int:
    """The N arms share, from the iterations each runs in `seconds`.

    N keeps the fastest arm busy for `seconds`, unless the slowest would then take
    `SLOWEST` times that. The fastest still runs `LEAST` seconds, or the start of its
    process, which varies, is a visible part of its count.
    """
    capped = min(max(fits), SLOWEST * min(fits))
    return max(capped, round(max(fits) * LEAST / seconds))


def measure(
    exe: Path, arms: Sequence[str], opts: argparse.Namespace
) -> tuple[int, dict[str, dict[str, list[float]]]]:
    """Count `arms` in turn: N, and each arm's `EVENTS` an iteration, one a repeat.

    Raises:
        RuntimeError: An arm failed to run, with what perf or the arm printed.
    """
    try:
        fits = [sized(exe, arm, opts.seconds, opts.pin) for arm in arms]
        n = shared_n(fits, opts.seconds)
        warm = n // WARM
        found = {arm: {event: [] for event in EVENTS} for arm in arms}
        for repeat in range(opts.repeats):
            for at in bench_optimised.turns(len(arms), repeat):
                long, short = (
                    bench_optimised.counts(
                        exe,
                        arms[at],
                        count,
                        opts.pin,
                        EVENTS,
                        tcache=bench_optimised.TCACHE,
                    )
                    for count in (n, warm)
                )
                for event in EVENTS:
                    each = (long[event] - short[event]) / (n - warm)
                    found[arms[at]][event].append(each)
    except (SystemExit, subprocess.CalledProcessError) as err:
        raise RuntimeError(str(err)) from err
    return n, found


def verdict(
    pair: Pair, group: Group, exe: Path, checks: dict[tuple[str, str, str], bool]
) -> tuple[bool, str]:
    """Whether `pair` gives one result on both arms, and how that is known."""
    if pair.equal is Equal.SUMS:
        left = printed_sum(exe, pair.grippo, group.check_n)
        right = printed_sum(exe, pair.alt, group.check_n)
        if left is None or right is None:
            return False, "a checksum run failed"
        return left == right, f"{pair.equal}: {left} and {right} at n={group.check_n}"
    if pair.equal is Equal.CHECK:
        rule, engine, kind = pair.alt.split(".")
        agreed = checks.get((rule, engine, kind))
        return bool(agreed), f"{pair.equal}: {agreed}"
    ran = all(printed_sum(exe, arm, 0) is not None for arm in (pair.grippo, pair.alt))
    return ran, pair.equal.value if ran else f"{pair.equal}: an arm failed its setup"


def run_group(group: Group, exe: Path, opts: argparse.Namespace) -> list[Row]:
    """Measure every pair of a group whose arms exist and give one result.

    The alternatives of one grippo arm run in turn with it, so each has its own ratio
    a repeat against the same grippo counts.
    """
    try:
        listed = bench_optimised.arms(exe, "")
    except subprocess.CalledProcessError as err:
        # An example's setup assertion fails before it lists its arms.
        why = f"{group.target} list exited {err.returncode}"
        return [Row(p, None, None, False, "-", why) for p in group.pairs]
    pairs = list(group.pairs) + (group.discover(listed) if group.discover else [])
    if opts.pairs:
        pairs = pairs[: opts.pairs]
    if opts.dry and group.discover:
        print(f"{group.target} arms: {' '.join(listed)}")
    checks = check_table(exe) if group.kind == "bench" else {}
    rows = []
    races: dict[str, list[Row]] = {}
    for pair in pairs:
        missing = [a for a in (pair.grippo, pair.alt) if a not in listed]
        if missing:
            rows.append(Row(pair, None, None, False, "-", f"no arm {missing}"))
            continue
        row = Row(pair, None, None, *verdict(pair, group, exe, checks))
        rows.append(row)
        races.setdefault(pair.grippo, []).append(row)
    if opts.dry:
        return rows
    for ours, race in races.items():
        arms = list(dict.fromkeys([ours, *(row.pair.alt for row in race)]))
        print(f"measuring {group.target} {' '.join(arms)}", file=sys.stderr)
        try:
            n, found = measure(exe, arms, opts)
            for row in race:
                sides = found[ours], found[row.pair.alt]
                row.n = n
                row.instructions, row.cycles = (
                    Reading.of(*(side[event] for side in sides)) for event in EVENTS
                )
        except RuntimeError as err:
            for row in race:
                row.counted = False
                row.note = f"{' '.join(arms)}: {err}".splitlines()[0][:200]
    return rows


# ---- Reporting.


def revision(given: str) -> str:
    """The revision of the tree measured, from `--revision` or git."""
    if given:
        return given
    done = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--short=9", "HEAD"],
        check=False,
        capture_output=True,
        encoding="utf-8",
    )
    return done.stdout.strip() or "unknown"


def cpu_model() -> str:
    """The CPU model name, for the line above the table."""
    path = Path("/proc/cpuinfo")
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("model name"):
                return line.partition(":")[2].strip()
    return platform.processor() or "unknown CPU"


def tsv_line(row: Row, rev: str) -> str:
    """One TSV row."""

    def side(got: Reading | None) -> list[str]:
        if got is None:
            return [""] * 5
        ratios = (f"{x:.4f}" for x in (got.ratio, got.low, got.high))
        return [f"{got.grippo:.2f}", f"{got.alt:.2f}", *ratios]

    cells = [
        row.pair.job,
        row.pair.alternative,
        row.pair.grippo,
        row.pair.alt,
        str(row.n or ""),
        *side(row.instructions),
        *side(row.cycles),
        rev,
        "yes" if row.counted else "no",
        row.equality,
        BUILD_CLASS,
        row.note,
    ]
    return "\t".join(c.replace("\t", " ").replace("\n", " ") for c in cells)


def reading_of(cells: Mapping[str, str], names: Sequence[str]) -> Reading | None:
    """One event's reading from the columns of a TSV row, or None where it has none."""
    figures = [cells[name] for name in names]
    return Reading(*map(float, figures)) if all(figures) else None


def load_tsv(path: Path) -> list[Row]:
    """The rows of a TSV a run wrote, named as the pair tables name them now.

    The pair tables own every job and alternative name, so a TSV from before a
    rename reads under the new one. Arms they don't list, the ones `time_pairs`
    finds, keep the TSV's names.
    """
    known = {}
    for group in GROUPS:
        for pair in group.pairs:
            known[pair.job, pair.grippo, pair.alt] = pair
    rows = []
    with path.open(encoding="utf-8", newline="") as handle:
        for cells in csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE):
            equality = cells["equality"]
            pair = known.get((cells["job"], cells["grippo_arm"], cells["alt_arm"]))
            if pair is None:
                how = next(e for e in Equal if equality.startswith(e))
                pair = Pair(
                    cells["job"],
                    cells["alternative"],
                    cells["grippo_arm"],
                    cells["alt_arm"],
                    how,
                )
            rows.append(
                Row(
                    pair,
                    reading_of(cells, COLUMNS[5:10]),
                    reading_of(cells, COLUMNS[10:15]),
                    cells["counted"] == "yes",
                    equality,
                    cells["note"],
                    int(cells["n"] or 0),
                )
            )
    return rows


@dataclass(frozen=True, slots=True)
class Figure:
    """A job against an alternative, over the cases the harness holds.

    Attributes:
        job: What the code does.
        alternative: What a developer would use instead.
        ratios: Alternative over grippo in instructions, one a case, lowest first.
        cycles: The same cases in CPU cycles, in that order.
        least: The name of the case with the lowest instruction ratio.
    """

    job: str
    alternative: str
    ratios: tuple[float, ...]
    cycles: tuple[float, ...]
    least: str = ""

    @classmethod
    def of(cls, job: str, alternative: str, rows: Iterable[Row]) -> Self:
        """Read a job's rows, a case for each grippo arm.

        Where an alternative has several arms on a case, the one that runs fewest
        counts, so grippo is never held against a rival's slower form.
        """
        races: dict[str, list[Row]] = {}
        for row in rows:
            races.setdefault(row.pair.grippo, []).append(row)
        cases = []
        for race in races.values():
            least = min(race, key=lambda row: row.instructions.ratio)
            cycles = min(row.cycles.ratio for row in race if row.cycles)
            cases.append((least.instructions.ratio, cycles, least.pair.name))
        ratios, cycles, names = zip(*sorted(cases), strict=True)
        return cls(job, alternative, ratios, cycles, names[0])

    @property
    def middle(self) -> float:
        """The middle case: half of them save more and half less."""
        return statistics.median(self.ratios)

    @property
    def middle_cycles(self) -> float:
        """The middle case in cycles."""
        return statistics.median(self.cycles)

    @property
    def less(self) -> float:
        """The middle saving the READMEs give, the lower of the two counts."""
        return min(self.middle, self.middle_cycles)

    @property
    def most(self) -> float:
        """The highest case, each read by the lower of its two counts."""
        return max(map(min, self.ratios, self.cycles))


def ratio_x(ratio: float) -> str:
    """A ratio as the docs print it: an x, and one decimal under 100."""
    return f"{ratio:.0f}x" if ratio >= 100 else f"{ratio:.1f}x"


def range_x(ratios: Sequence[float]) -> str:
    """The lowest and highest of a figure's cases, or nothing for one case."""
    low, high = ratio_x(min(ratios)), ratio_x(max(ratios))
    return "" if len(ratios) == 1 else low if low == high else f"{low} to {high}"


def grouped(rows: Iterable[Row]) -> dict[tuple[str, str], list[Row]]:
    """The counted rows of each job and alternative."""
    found: dict[tuple[str, str], list[Row]] = {}
    for row in rows:
        if row.counted and row.instructions:
            found.setdefault((row.pair.job, row.pair.alternative), []).append(row)
    return found


HEAD = (
    "| Job | Against | Fewer instructions | Across its cases | Fewer cycles |",
    "| --- | --- | ---: | ---: | ---: |",
)


def table_lines(figures: Iterable[Figure]) -> list[str]:
    """A Markdown table of `figures`, a row each."""
    return [
        *HEAD,
        *(
            f"| {f.job} | {f.alternative} | {ratio_x(f.middle)} "
            f"| {range_x(f.ratios)} | {ratio_x(f.middle_cycles)} |"
            for f in figures
        ),
    ]


WHAT = "What you'd use"


def table(rows: Iterable[Row]) -> list[str]:
    """Every job and alternative of the counted pairs, with its cases."""
    head, rule, *lines = table_lines(
        figures := [Figure.of(*key, found) for key, found in grouped(rows).items()]
    )
    return [
        f"{head.replace('Against', WHAT)} Cases | Closest case |",
        f"{rule} ---: | --- |",
        *(
            f"{line} {len(figure.ratios)} | {figure.least} |"
            for line, figure in zip(lines, figures, strict=True)
        ),
    ]


def missing(rows: Iterable[Row]) -> list[str]:
    """Each pair the harness lists that a run didn't count."""
    counted = {
        (r.pair.job, r.pair.grippo, r.pair.alt)
        for r in rows
        if r.counted and r.instructions and r.cycles
    }
    return [
        f"{group.target}: {pair.name}"
        for group in GROUPS
        for pair in group.pairs
        if (pair.job, pair.grippo, pair.alt) not in counted
    ] + [
        f"{TIME.target}: {row} against {crate}"
        for row in TIME_ROWS
        for crate in ("jiff", "chrono")
        if not any(
            job == TIME_JOB
            and arm.startswith(f"{row}/")
            and alt.startswith(f"{row}/{crate}-")
            for job, arm, alt in counted
        )
    ]


FORMATS = (
    ("Read an INI file", "configparser"),
    ("Read a TOML file", "toml"),
    ("Read MessagePack", "rmpv"),
    ("Read protobuf (OTLP logs)", "prost-reflect"),
)
CAPTURES, GROK_CRATE = "the regex crate's captures", "the `grok` crate"
STOCK = "Run a stock grok pattern (`^%{NAME}$`)"
INTERPRETER = "the cel crate's interpreter"
# The docs' job and alternative, then the pair tables' own without the crate version.
# Rows that share the docs' words are one figure over all their cases.
README_ROWS = (
    *(
        (f"{shown}{line}", alternative, f"{job}{line}", source)
        for shown, job in (
            ("Run a grok pattern", GROK),
            (STOCK, GROK_STOCK),
        )
        for line in (MATCHES, MISSES)
        for alternative, source in (
            (CAPTURES, "regex captures"),
            (GROK_CRATE, "grok (Oniguruma)"),
        )
    ),
    (
        "Run a list of grok patterns",
        "a `RegexSet`, then one regex",
        "Run a grok pattern list",
        "regex RegexSet, then the captures of the first pattern it gives",
    ),
    ("Match a regex", "the regex crate", "Match a regex", REGEX),
    (WORDS, "a regex alternation", WORDS, REGEX),
    *((WORDS, "aho-corasick", WORDS, alternative) for alternative in (AC, AC_LF)),
    (TIME_JOB, "jiff", TIME_JOB, "jiff"),
    (TIME_JOB, "chrono", TIME_JOB, "chrono"),
    *(
        (job, "the csv crate", job, "csv")
        for job in (
            "Read CSV",
            "Read small CSV files",
            "Read W3C log lines",
            "Read small W3C logs",
        )
    ),
    (
        "Read W3C log lines",
        "a hand-written split",
        "Read W3C log lines",
        "a hand-written split loop",
    ),
    ("Read HTTP headers (no body)", "httparse", "Read an HTTP message", "httparse"),
    ("Read a user agent", "ua-parser", "Read a user agent", "ua-parser"),
    (
        "Write parsed fields as JSON",
        "serde_json `Value` built by hand",
        "Write parsed fields as JSON",
        "serde_json Value built by hand, its buffer reused",
    ),
    (SPLIT, "serde_json", SPLIT, SERDE_JSON),
    (SPLIT, "sonic-rs", SPLIT, SONIC_STREAM),
    (SPLIT, "rmp-serde", SPLIT, "rmp-serde"),
    *(
        (job, alternative, job, source)
        for alternative, source in (
            ("hand-written sonic-rs reads", SONIC),
            (INTERPRETER, CEL_INTERP),
        )
        for job in (CEL, CEL_REAL)
    ),
    (
        "Pick a matching CEL rule (`first` and `matching`)",
        "hand-written sonic-rs reads and `HashMap` lookups",
        CEL_SET,
        "two sonic-rs reads and a HashMap lookup, hand-written",
    ),
    (IPSET_JOB, IPSET_ALT, IPSET_JOB, IPSET_ALT),
    (
        "Read a decimal number",
        "`str::parse`",
        "Read a decimal number",
        "std `str::parse::<u64>`",
    ),
    *(
        (
            "Read INI, TOML, MessagePack or protobuf",
            "the crate grippo wraps for each",
            job,
            alternative,
        )
        for job, alternative in FORMATS
    ),
)


VERSION = re.compile(r" \d+(?:\.\d+)+,?")


def unversioned(alternative: str) -> str:
    """Return an alternative's label without its crate version."""
    return VERSION.sub("", alternative)


def largest_first(figures: Iterable[Figure]) -> list[Figure]:
    """Order the rows the docs show, the largest middle case first."""
    return sorted(figures, key=lambda figure: -figure.middle)


def readme_figures(rows: Sequence[Row]) -> list[Figure]:
    """The rows behind the How fast table and chart, the largest figure first."""
    if gone := missing(rows):
        raise SystemExit(f"{len(gone)} pairs weren't counted, so no table: {gone[:5]}")
    held: dict[tuple[str, str], list[Row]] = {}
    for (job, alternative), found in grouped(rows).items():
        held.setdefault((job, unversioned(alternative)), []).extend(found)
    shown: dict[tuple[str, str], list[Row]] = {}
    for job, alternative, source_job, source_alt in README_ROWS:
        key = (source_job, unversioned(source_alt))
        if key not in held:
            raise SystemExit(f"no counted rows for {source_job} / {key[1]}")
        shown.setdefault((job, alternative), []).extend(held[key])
    return largest_first(Figure.of(*key, found) for key, found in shown.items())


def saving(ratio: float, words: str = "less CPU") -> str:
    """A saving as the READMEs word it.

    Raises:
        SystemExit: The ratio is a loss, so the row needs other words.
    """
    if round(ratio, 1) < 1:
        raise SystemExit(f"a README row reads {ratio:.2f}x {words}: reword it")
    return f"{ratio_x(ratio)} {words}"


def readme_lines(figures: Iterable[Figure]) -> list[str]:
    """The README's How fast table, on the lower of instructions and cycles."""
    of = {(f.job, f.alternative): f for f in figures}
    grok = f"Run a grok pattern{MATCHES}"
    stock = of[f"{STOCK}{MATCHES}", CAPTURES]
    jiff, chrono = of[TIME_JOB, "jiff"], of[TIME_JOB, "chrono"]
    cel, serde = of[CEL_REAL, INTERPRETER], of[SPLIT, "serde_json"]
    crate_hit = of[grok, GROK_CRATE]
    crate_miss = of[f"Run a grok pattern{MISSES}", GROK_CRATE]
    words = {
        "Grok patterns": (
            f"{saving(of[grok, CAPTURES].less)} than regex on a line that matches, "
            f"up to {ratio_x(stock.most)} on a stock format. Against the grok crate, "
            f"{saving(crate_hit.less, 'less')} on a line that matches and "
            f"{ratio_x(crate_miss.less)} on one that doesn't"
        ),
        "Regex and word lists": (
            f"{saving(of['Match a regex', 'the regex crate'].less)} than regex on a "
            f"pattern, {saving(of[WORDS, 'a regex alternation'].less, 'less')} on a "
            f"word list, and {saving(of[WORDS, 'aho-corasick'].less, 'less')} than "
            "aho-corasick"
        ),
        "Timestamps": (
            f"{saving(jiff.less)} than jiff (up to {ratio_x(jiff.most)}) and "
            f"{saving(chrono.less, 'less')} than chrono (up to {ratio_x(chrono.most)})"
        ),
        "Log formats and streams": (
            f"{saving(serde.less)} than serde_json to split a JSON stream (up to "
            f"{ratio_x(serde.most)}), {saving(of[SPLIT, 'sonic-rs'].less, 'less')} "
            "than sonic-rs"
        ),
        "CEL filters": (
            f"{saving(cel.less)} than the cel crate's interpreter on real logs, up to "
            f"{ratio_x(cel.most)}"
        ),
    }
    return [
        "| Job | grippo uses |",
        "| --- | --- |",
        *(f"| {job} | {text} |" for job, text in words.items()),
    ]


# ---- The Python tables, from the TSV grippo-py/benches/how_fast.py writes.

# The Python README's row, the TSV's job, what a case starts with and the other side.
PY_ROWS = (
    ("Grok patterns", "Grok patterns", "", "`re` running the same regex"),
    ("Regex", "Regex", "", "`re`"),
    ("Word lists", "Word lists", "", "a `re` alternation"),
    (
        "Web and syslog timestamps",
        "Timestamps",
        ("web", "syslog"),
        "`datetime.fromisoformat` on the text cut into ISO order",
    ),
    ("JSON field reads", "JSON field reads", "", "`json.loads`"),
    ("CEL filters", "CEL filters", "", "`json.loads` and Python code"),
)


def py_say(ratio: float) -> str:
    """A time against the standard library's in words, a tie within 5%."""
    if 0.95 <= ratio <= 1.05:
        return "about the same"
    if ratio > 1:
        return f"{ratio_x(ratio)} less time"
    return f"{ratio_x(1 / ratio)} more time"


def py_lines(cells: Iterable[Mapping[str, str]]) -> tuple[list[str], list[str]]:
    """The tables of grippo-py/README.md and docs/python.md.

    Where the library has two ways to do a case, the README takes the faster one.
    """
    cells = [row for row in cells if row["ratio"]]
    readme = ["| Job | grippo takes |", "| --- | --- |"]
    for shown, job, starts, rival in PY_ROWS:
        cases: dict[str, float] = {}
        for row in cells:
            if row["job"] == job and row["case"].startswith(starts):
                case = row["same_as"] or row["case"]
                cases[case] = min(float(row["ratio"]), cases.get(case, math.inf))
        low, high = saving(min(cases.values()), "less time"), max(cases.values())
        span = low if ratio_x(high) == low.split()[0] else f"{ratio_x(high)} less time"
        text = low if span == low else f"{low.split()[0]} to {span}"
        readme.append(f"| {shown} | {text} than {rival} |")
    page = [
        "| Job | Case | grippo ns | stdlib ns | grippo takes | Across the passes |",
        "| --- | --- | ---: | ---: | --- | --- |",
    ]
    last = ""
    for row in cells:
        job = "" if row["job"] == last else row["job"]
        last = row["job"]
        low, high = (ratio_x(float(row[name])) for name in ("ratio_low", "ratio_high"))
        page.append(
            f"| {job}{' ' if job else ''}| {row['case']} "
            f"| {float(row['grippo_ns']):,.0f} | {float(row['stdlib_ns']):,.0f} "
            f"| {py_say(float(row['ratio']))} "
            f"| {low if low == high else f'{low} to {high}'} |"
        )
    return readme, page


def with_table(text: str, head: str, lines: Iterable[str]) -> str:
    """Return a page with its one table whose heading starts with `head` replaced."""
    page = text.split("\n")
    (at,) = (n for n, line in enumerate(page) if line.startswith(head))
    end = next(n for n in range(at, len(page)) if not page[n].startswith("|"))
    return "\n".join([*page[:at], *lines, *page[end:]])


TSV = ROOT / "docs" / "data" / "how-fast.tsv"
PY_TSV = ROOT / "grippo-py" / "benches" / "how-fast.tsv"
USES, TAKES = "| Job | grippo uses |", "| Job | grippo takes |"


def published(tsv: Path, py_tsv: Path) -> dict[Path, str]:
    """Every page and chart that shows a figure of the two runs, as it should read."""
    rows = load_tsv(tsv)
    figures = readme_figures(rows)
    uses = readme_lines(figures)
    with py_tsv.open(encoding="utf-8", newline="") as handle:
        cells = list(csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE))
    takes, page = py_lines(cells)
    tables = {
        "README.md": [(USES, uses)],
        "docs/performance.md": [
            (USES, uses),
            ("| Job | Against |", table_lines(figures)),
        ],
        "docs/benchmarks.md": [(f"| Job | {WHAT} |", table(rows))],
        "grippo-py/README.md": [(TAKES, takes)],
        "docs/python.md": [("| Job | Case |", page)],
    }
    pages = {}
    for name, found in tables.items():
        text = (ROOT / name).read_text(encoding="utf-8")
        for head, lines in found:
            text = with_table(text, head, lines)
        pages[ROOT / name] = text
    for name, theme in THEMES.items():
        path = ROOT / "docs" / "img" / f"how-fast-{name}.svg"
        pages[path] = chart_svg(figures, theme)
    return pages


@dataclass(frozen=True, slots=True)
class Theme:
    """The chart palette for one canvas, from the docs chart standard.

    Attributes:
        canvas: The background.
        ink: Labels and the 1x rule.
        muted: Axis text and the alternative's name.
        grid: Tick lines.
        dot: The dots and their stems.
    """

    canvas: str
    ink: str
    muted: str
    grid: str
    dot: str


# Ink meets 4.5:1 and the grid 3:1 on their canvas, which the tests check.
THEMES = {
    "light": Theme("#FFFFFF", "#000647", "#767676", "#949494", "#0072B2"),
    "dark": Theme("#0D1117", "#E6EDF3", "#8B949E", "#6E7681", "#56B4E9"),
}

AXIS_MIN = 0.5
AXIS_MAX = 100.0
AXIS_TICKS = (0.5, 1, 2, 5, 10, 20, 50, 100)
CHART_FONT = "-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
LABEL_WIDTH = 350
PLOT_WIDTH = 440
VALUE_WIDTH = 110
ROW_HEIGHT = 38
TOP = 16
FOOT = 64


def axis_x(ratio: float) -> float:
    """Return the x of a ratio on the log axis, clamped to its ends."""
    clamped = min(max(ratio, AXIS_MIN), AXIS_MAX)
    span = math.log(AXIS_MAX / AXIS_MIN)
    return LABEL_WIDTH + PLOT_WIDTH * math.log(clamped / AXIS_MIN) / span


def chart_text(text: str) -> str:
    """Return a label as SVG text: no backticks and the XML characters escaped."""
    return escape(text.replace("`", ""))


def chart_svg(figures: list[Figure], theme: Theme) -> str:
    """Draw each figure's middle case as a dot on the line its cases span, a row a job."""
    width = LABEL_WIDTH + PLOT_WIDTH + VALUE_WIDTH
    bottom = TOP + ROW_HEIGHT * len(figures)
    height = bottom + FOOT
    title = "grippo against the alternative, fewer instructions"
    out = [
        (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}"'
            f' viewBox="0 0 {width} {height}" role="img" font-family="{CHART_FONT}">'
        ),
        f"<title>{title}</title>",
        f'<rect width="{width}" height="{height}" fill="{theme.canvas}"/>',
    ]
    for tick in AXIS_TICKS:
        x = axis_x(tick)
        out.append(
            f'<line x1="{x:.1f}" y1="{TOP}" x2="{x:.1f}" y2="{bottom}"'
            f' stroke="{theme.grid}" stroke-width="1"/>'
        )
        out.append(
            f'<text x="{x:.1f}" y="{bottom + 18}" text-anchor="middle" font-size="12"'
            f' fill="{theme.muted}">{tick:g}x</text>'
        )
    x_one = axis_x(1)
    out.append(
        f'<line x1="{x_one:.1f}" y1="{TOP}" x2="{x_one:.1f}" y2="{bottom}"'
        f' stroke="{theme.ink}" stroke-width="1.5"/>'
    )
    caption_x = LABEL_WIDTH + PLOT_WIDTH / 2
    out.append(
        f'<text x="{caption_x:.1f}" y="{bottom + 42}" text-anchor="middle"'
        f' font-size="12" fill="{theme.muted}">'
        "Fewer instructions: the middle case, and the range (log scale, 1x is equal)</text>"
    )
    for row, figure in enumerate(figures):
        y = TOP + ROW_HEIGHT * row + ROW_HEIGHT / 2
        x, high = axis_x(figure.middle), axis_x(max(figure.ratios))
        out.append(
            f'<text x="{LABEL_WIDTH - 14}" y="{y - 3:.1f}" text-anchor="end"'
            f' font-size="13" fill="{theme.ink}">{chart_text(figure.job)}</text>'
        )
        out.append(
            f'<text x="{LABEL_WIDTH - 14}" y="{y + 12:.1f}" text-anchor="end"'
            f' font-size="11.5" fill="{theme.muted}">'
            f"against {chart_text(figure.alternative)}</text>"
        )
        out.append(
            f'<line x1="{axis_x(min(figure.ratios)):.1f}" y1="{y:.1f}" x2="{high:.1f}"'
            f' y2="{y:.1f}"'
            f' stroke="{theme.dot}" stroke-width="2"/>'
        )
        out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="5" fill="{theme.dot}"/>')
        out.append(
            f'<text x="{high + 11:.1f}" y="{y + 4:.1f}" font-size="13"'
            f' font-weight="600" fill="{theme.ink}" stroke="{theme.canvas}"'
            f' stroke-width="4" stroke-linejoin="round" paint-order="stroke">'
            f"{ratio_x(figure.middle)}</text>"
        )
    out.append("</svg>")
    return "\n".join(out) + "\n"


def report(rows: Sequence[Row]) -> None:
    """Print the table, the pairs left out, the cycles that disagree and the losses."""
    print("\n".join(table(rows)))
    uncounted = [r for r in rows if not r.counted]
    print(f"\nPairs counted: {len(rows) - len(uncounted)} of {len(rows)}")
    for r in uncounted:
        print(f"not counted: {r.pair.job} / {r.pair.name}: {r.equality} {r.note}")
    for key, found in grouped(rows).items():
        figure = Figure.of(*key, found)
        if (figure.middle >= 1) != (figure.middle_cycles >= 1):
            print(
                f"cycles differ: {' / '.join(key)}: {figure.middle:.2f} in "
                f"instructions, {figure.middle_cycles:.2f} in cycles"
            )
    for r in rows:
        if r.counted and r.instructions and r.instructions.ratio < 1:
            name = f"{r.pair.job} / {r.pair.alternative} / {r.pair.name}"
            print(f"grippo loses: {name}: {r.instructions.ratio:.3f}")


def finish(rows: list[Row], rev: str, out: Path | None) -> None:
    """Write the TSV and print the report, so a report that fails keeps the counts."""
    if out:
        header = "\t".join(COLUMNS)
        body = "\n".join(tsv_line(r, rev) for r in rows)
        out.write_text(f"{header}\n{body}\n", encoding="utf-8", newline="\n")
        print(f"\nTSV: {out}")
    report(rows)


def main() -> None:
    """Build, measure and print the table."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, help="write the TSV here")
    parser.add_argument("--revision", default="", help="the revision measured")
    parser.add_argument("--only", default="", help="targets to run, comma separated")
    parser.add_argument("--repeats", type=int, default=7, help="ratios a pair")
    parser.add_argument("--pin", default="0", help="the CPU to pin every run to")
    parser.add_argument(
        "--warmup", type=int, default=45, help="seconds before the first arm"
    )
    parser.add_argument(
        "--seconds", type=float, default=0.15, help="the fastest arm's time a run"
    )
    parser.add_argument(
        "--pairs", type=int, default=0, help="run only the first N pairs of a target"
    )
    parser.add_argument(
        "--build", type=Path, metavar="DIR", help="build the targets into DIR and stop"
    )
    parser.add_argument(
        "--exes", type=Path, metavar="DIR", help="run the targets a --build left in DIR"
    )
    parser.add_argument(
        "--dry",
        action="store_true",
        help="build, list arms and check equality, measure nothing",
    )
    parser.add_argument(
        "--docs",
        action="store_true",
        help="write every published table and chart from the two committed TSVs",
    )
    parser.add_argument(
        "--table",
        type=Path,
        metavar="TSV",
        help="print every average, the cycles cross-check and the losses from a TSV",
    )
    opts = parser.parse_args()
    if opts.docs:
        for path, text in published(TSV, PY_TSV).items():
            path.write_text(text, encoding="utf-8", newline="\n")
        return
    if opts.table:
        report(load_tsv(opts.table))
        return
    wanted = set(filter(None, opts.only.split(",")))
    groups = [g for g in GROUPS if not wanted or g.target in wanted]
    if opts.exes:
        built = {exe.name: exe.resolve() for exe in opts.exes.iterdir()}
        failed = unbuilt(groups, built)
    else:
        built, failed = build(groups)
    if opts.build:
        opts.build.mkdir(parents=True, exist_ok=True)
        for name, exe in built.items():
            shutil.copy2(exe, opts.build / name)
        sys.exit("\n".join(failed) or None)
    rev = revision(opts.revision)
    rows: list[Row] = []
    warmed = opts.dry
    header = "\t".join(COLUMNS)
    print(f"TSV\t{header}", flush=True)
    for group in groups:
        exe = built.get(group.target)
        if exe is None:
            found = [
                Row(p, None, None, False, "-", "target did not build")
                for p in group.pairs
            ]
        else:
            if not warmed:
                try:
                    first = bench_optimised.arms(exe, "")[0]
                except subprocess.CalledProcessError:
                    first = ""
                if first:
                    warm = argparse.Namespace(
                        n=sized(exe, first, opts.seconds, opts.pin),
                        warmup=opts.warmup,
                        pin=opts.pin,
                        tcache=bench_optimised.TCACHE,
                    )
                    bench_optimised.warm(exe, first, warm)
                    warmed = True
            found = run_group(group, exe, opts)
        rows += found
        for row in found:
            print(f"TSV\t{tsv_line(row, rev)}", flush=True)
    print(
        f"{cpu_model()}, pinned to CPU {opts.pin}, {opts.repeats} repeats, "
        f"{time.strftime('%Y-%m-%d')}, revision {rev}"
    )
    print(f"Build: {BUILD_CLASS}\n")
    for line in failed:
        print(f"not built: {line}")
    finish(rows, rev, None if opts.dry else opts.out)
    lost = [
        f"{row.pair.name}: {row.equality} {row.note}" for row in rows if not row.counted
    ]
    if not (opts.dry or opts.only or opts.pairs):
        lost += missing(rows)
    if failed or lost:
        sys.exit(f"{len(failed)} targets and {len(lost)} pairs failed: {lost[:5]}")


if __name__ == "__main__":
    main()
