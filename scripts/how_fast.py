#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/how_fast.py
# Purpose:   Print grippo against the alternative a developer would use, job by job
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Run every pair of arms that sets grippo against its default alternative.

One build of the instruction examples and the `vs_crates` bench, each pair read
as instructions:u an iteration through scripts/bench_optimised.py (and
scripts/bench_vs_crates.py for `vs_crates`), then one markdown row a job and
alternative with the geometric mean of alternative over grippo. A ratio over 1
means grippo runs fewer instructions. Cycles are read beside each pair as a
cross-check and never set against instructions.

    hyperi-ai remote run --quiet -- python3 scripts/how_fast.py \\
        --revision "$(git rev-parse --short=9 HEAD)" > how-fast.log
    rg '^TSV\\t' how-fast.log | sed 's/^TSV\\t//' > docs/data/how-fast.tsv
    scripts/how_fast.py --dry        # build, list arms and check equality only
    scripts/how_fast.py --readme docs/data/how-fast.tsv   # the How fast table in docs/performance.md, from a run's TSV
    scripts/how_fast.py --readme docs/data/how-fast.tsv --chart docs/img   # and the chart beside it, light and dark
    scripts/how_fast.py --table docs/data/how-fast.tsv    # every average, with its rows and losses

A pair counts only when both arms give the same result: the example asserts it
in setup, the two arms print equal checksums at one run length, or
`vs_crates check` agrees. Pairs that fail that test, or that fail to build or
run, go in the TSV with `counted` set to no and stay out of the table.
"""

import argparse
import csv
import functools
import json
import math
import platform
import re
import statistics
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from xml.sax.saxutils import escape

import bench_optimised
import bench_vs_crates

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "crates" / "grippo" / "Cargo.toml"
LOCK = ROOT / "Cargo.lock"
METRIC = "instructions:u"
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
    "metric",
    "grippo_median",
    "alt_median",
    "ratio",
    "revision",
    "counted",
    "equality",
    "grippo_spread_pct",
    "alt_spread_pct",
    "grippo_cycles",
    "alt_cycles",
    "cycles_ratio",
    "build_class",
    "note",
)


class Equal(StrEnum):
    """How two arms are known to give the same result."""

    ASSERTED = "setup assert"
    SUMS = "equal checksums"
    CHECK = "vs_crates check"
    NONE = "not checked"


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
        skip: Why the pair stays out of the table, or empty when it counts.
    """

    job: str
    alternative: str
    grippo: str
    alt: str
    equal: Equal
    label: str = ""
    skip: str = ""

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
        n: Iterations an arm runs, or records for `vs_crates`. A pass over the
            whole corpus is one iteration, so those groups run few.
        check_n: Iterations at which two arms' printed checksums are compared.
        pairs: The pairs, fixed.
        discover: Builds the pairs from the arms the target lists, for a target
            whose arm names come from its data.
    """

    target: str
    kind: str
    n: int
    check_n: int
    pairs: tuple[Pair, ...] = ()
    discover: Callable[[list[str]], list[Pair]] | None = None


@dataclass(slots=True)
class Figures:
    """What one arm costs an iteration.

    Attributes:
        instructions: Median instructions:u over the repeats.
        spread: Range of the repeats as a percent of their mean.
        cycles: Median cycles:u an iteration, or None when not read.
    """

    instructions: float
    spread: float
    cycles: float | None


@dataclass(slots=True)
class Row:
    """One pair's outcome, as the TSV writes it."""

    pair: Pair
    grippo: Figures | None
    alt: Figures | None
    counted: bool
    equality: str
    note: str = ""

    @property
    def ratio(self) -> float | None:
        """Alternative over grippo in instructions, over 1 when grippo does less."""
        if self.grippo is None or self.alt is None:
            return None
        return self.alt.instructions / self.grippo.instructions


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
    20,
    3,
    versus("Read CSV", locked("csv"), Equal.ASSERTED, [("grippo", "csv")]),
)
HTTP = Group(
    "instr_http",
    "example",
    20,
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
    20,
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
    20,
    3,
    versus("Read a TOML file", locked("toml"), Equal.ASSERTED, [("grippo", "toml")]),
)
MSGPACK = Group(
    "instr_msgpack",
    "example",
    20,
    3,
    versus("Read MessagePack", locked("rmpv"), Equal.ASSERTED, [("grippo", "rmpv")]),
)
PROTOBUF = Group(
    "instr_protobuf",
    "example",
    20,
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
    20,
    3,
    (
        *versus(
            "Read W3C log lines",
            "a hand-written split loop",
            Equal.ASSERTED,
            [("grippo", "split")],
        ),
        *versus(
            "Read W3C log lines", locked("csv"), Equal.ASSERTED, [("grippo", "csv")]
        ),
    ),
)
LOGFMT = Group(
    "instr_logfmt",
    "example",
    100_000,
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
        # These two skip the names and leave escapes in, so they do less work.
        *versus(
            "Read logfmt",
            "a hand-written split, less work",
            Equal.NONE,
            [("grippo", "split")],
        ),
        *versus(
            "Read logfmt",
            f"{locked('regex')} captures_iter, less work",
            Equal.NONE,
            [("grippo", "regex")],
        ),
    ),
)
FIELDS_JSON = Group(
    "instr_fields_json",
    "example",
    100_000,
    1_000,
    versus(
        "Write parsed fields as JSON",
        f"{locked('serde_json')} Value built by hand",
        Equal.ASSERTED,
        [(f"{size}-grippo", f"{size}-hand") for size in ("small", "mid", "wide")],
    ),
)
UA = Group(
    "instr_ua",
    "example",
    20_000,
    2_000,
    versus(
        "Read a user agent",
        locked("ua-parser"),
        Equal.SUMS,
        [(f"grippo/{d}", f"ua_parser/{d}") for d in ("user_agent", "os", "device")],
    ),
)
IPSET_JOB = "Test an address against a list of networks"
IPSET_ALT = "a hand-written matcher (std predicates, CIDR parsed each call)"
IPSET = Group(
    "instr_ipset",
    "example",
    100_000,
    5_000,
    (
        *versus(
            IPSET_JOB,
            IPSET_ALT,
            Equal.SUMS,
            [(f"set/{n}", f"hand/{n}") for n in ("typical", "long")],
        ),
        Pair(
            IPSET_JOB,
            IPSET_ALT,
            "set/names",
            "hand/names",
            Equal.SUMS,
            skip=(
                "the hand matcher counts 255.255.255.255 as unicast, "
                "which Elastic's network-direction docs exclude"
            ),
        ),
    ),
)
DIGITS = Group(
    "instr_digits",
    "example",
    100_000,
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
    100_000,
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
    ),
)
MSGPACK_FRAME = Group(
    "instr_msgpack_frame",
    "example",
    100_000,
    10_000,
    (
        *versus(
            SPLIT,
            locked("rmp-serde"),
            Equal.SUMS,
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
GROK_LIST_ALT = f"{locked('regex')} engine, one regex a pattern, captures reused"
GROK_LIST = Group(
    "instr_grok_list",
    "example",
    100_000,
    5_000,
    (
        *versus(
            "Run a grok pattern list",
            GROK_LIST_ALT,
            Equal.SUMS,
            [("grippo", "regex"), ("grippo-miss", "regex-miss")],
        ),
        *versus(
            GROK_STOCK,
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
        "next-past-end",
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


STRMATCH = Group("instr_strmatch", "example", 20_000, 3_000, strmatch_pairs())

CEL = "Filter JSON records with a CEL expression"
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

SET = Group(
    "instr_set",
    "example",
    20_000,
    3_000,
    (
        *versus(
            CEL_SET,
            f"two {locked('sonic-rs')} reads and a HashMap lookup, hand-written",
            Equal.SUMS,
            [
                (f"{arm}/{rec}", f"hand/{rec}")
                for arm in ("set", "first")
                for rec in SET_ALL_RECORDS
            ],
        ),
        *versus(
            CEL,
            SONIC,
            Equal.SUMS,
            [
                *((f"eq1/lowered/{r}", f"eq1/hand/{r}") for r in SET_ALL_RECORDS),
                *((f"{k}/lowered", f"{k}/hand") for k in SINGLE_FILTERS),
            ],
        ),
        *versus(
            CEL,
            CEL_INTERP,
            Equal.SUMS,
            [
                *((f"eq1/lowered/{r}", f"eq1/cel/{r}") for r in SET_ALL_RECORDS),
                *((f"{k}/lowered", f"{k}/cel") for k in SINGLE_FILTERS),
            ],
        ),
    ),
)
ONE = Group(
    "instr_one",
    "example",
    100_000,
    5_000,
    (
        *versus(
            CEL,
            SONIC,
            Equal.SUMS,
            [(f"{r}/lowered", f"{r}/hand") for r in ONE_RECORDS],
        ),
        *versus(
            CEL,
            CEL_INTERP,
            Equal.SUMS,
            [(f"{r}/lowered", f"{r}/cel") for r in ONE_RECORDS],
        ),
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
    "java_z",
    "zone_rotating",
    "zone_ignored",
    "epoch_int",
    "epoch_float",
)
TIME_JOB = "Parse a timestamp"


def crate_of(arm: str) -> tuple[str, str]:
    """Split an instr_time arm named `crate-1.2.3-call` into crate and call."""
    words = arm.split("-")
    for i, word in enumerate(words[1:], start=1):
        if word[:1].isdigit():
            return f"{'-'.join(words[:i])} {word}", "-".join(words[i + 1 :])
    return arm, ""


def time_pairs(listed: list[str]) -> list[Pair]:
    """Each row's first grippo arm beside every other arm of the row.

    Every arm of a row is held to jiff's instant on every sample in its setup,
    so a pair needs no other check. A crate that reads a row two ways has its
    second call named in the alternative, so the two don't share one average.
    """
    rows: dict[str, list[str]] = {}
    for full in listed:
        row, _, arm = full.partition("/")
        rows.setdefault(row, []).append(arm)
    pairs = []
    for row in TIME_ROWS:
        arms = rows.get(row, [])
        grippo = [a for a in arms if a.startswith("grippo")]
        if not grippo:
            continue
        seen: set[str] = set()
        for arm in arms:
            if arm.startswith("grippo"):
                continue
            crate, call = crate_of(arm)
            alt = "a hand-written reader" if arm == "hand" else crate
            if crate in seen:
                alt = f"{crate} ({call})"
            seen.add(crate)
            pairs.append(
                Pair(
                    TIME_JOB, alt, f"{row}/{grippo[0]}", f"{row}/{arm}", Equal.ASSERTED
                )
            )
    return pairs


TIME = Group("instr_time", "example", 100_000, 0, discover=time_pairs)

VS_ALTS = (
    ("regex", f"{locked('regex')}, captures"),
    ("regex_reuse", f"{locked('regex')}, captures_read with locations reused"),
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
            job,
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


# vs_crates runs this many records for its long count and a quarter for its short one.
VS_CRATES = Group("vs_crates", "bench", 20_000, 0, vs_crates_pairs())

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
    failed = [f"{g.target} did not build" for g in groups if g.target not in built]
    return built, failed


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


def namespace(
    n: int, repeats: int, pin: str, seconds: float, warmup: int = 0
) -> argparse.Namespace:
    """The arguments bench_optimised's measuring functions read."""
    return argparse.Namespace(
        n=n,
        repeats=repeats,
        pin=pin,
        seconds=seconds,
        warmup=warmup,
        tcache=bench_optimised.TCACHE,
        elapsed=False,
        callgrind=False,
    )


def side_namespace(group: Group, opts: argparse.Namespace) -> argparse.Namespace:
    """The cycles pass's arguments, with an example's N sized to --side-seconds.

    A fixed N leaves a cycles run shorter than the baseline's noise on a quiet arm,
    and the baseline subtraction then gives a count at or below zero. A bench keeps
    its N, since bench_vs_crates sizes its own runs from its records.
    """
    n = 0 if group.kind == "example" else group.n
    return namespace(n, opts.side_repeats, opts.pin, opts.side_seconds)


def cycles(exe: Path, arm: str, args: argparse.Namespace) -> float | None:
    """Median cycles:u an iteration, or None when perf can't give it."""
    try:
        return bench_optimised.side_events(exe, arm, args)["cycles:u"][0]
    except SystemExit as err:
        print(f"cycles of {arm}: {err}", file=sys.stderr)
        return None


def measure(exe: Path, group: Group, arm: str, opts: argparse.Namespace) -> Figures:
    """Instructions and cycles an iteration of `arm`, from the repeats of one run.

    Raises:
        RuntimeError: The arm failed to run, with what perf or the arm printed.
    """
    try:
        if group.kind == "bench":
            args = argparse.Namespace(
                records=group.n,
                seconds=1.0,
                repeats=opts.repeats,
                pin=opts.pin,
                allocs=False,
                perf=True,
            )
            _, found = bench_vs_crates.slopes(exe, [arm], args)
            runs = found[arm]["instr"]
        else:
            args = namespace(group.n, opts.repeats, opts.pin, 0)
            _, per_arm = bench_optimised.per_iteration([exe], arm, args)
            runs = per_arm[0]
    except (SystemExit, KeyError) as err:
        raise RuntimeError(str(err)) from err
    side = side_namespace(group, opts)
    return Figures(
        statistics.median(runs), bench_optimised.spread(runs), cycles(exe, arm, side)
    )


def verdict(
    pair: Pair, group: Group, exe: Path, checks: dict[tuple[str, str, str], bool]
) -> tuple[bool, str]:
    """Whether `pair` gives one result on both arms, and how that is known."""
    if pair.skip:
        return False, f"left out: {pair.skip}"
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
    if pair.equal is Equal.NONE:
        return False, "no check: the alternative does less work"
    return True, pair.equal.value


def run_group(
    group: Group,
    exe: Path,
    opts: argparse.Namespace,
    cache: dict[tuple[str, str], Figures],
) -> list[Row]:
    """Measure every pair of a group whose arms exist and give one result."""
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
    for pair in pairs:
        missing = [a for a in (pair.grippo, pair.alt) if a not in listed]
        if missing:
            rows.append(Row(pair, None, None, False, "-", f"no arm {missing}"))
            continue
        counted, how = verdict(pair, group, exe, checks)
        figures: list[Figures | None] = []
        note = ""
        for arm in (pair.grippo, pair.alt):
            key = (group.target, arm)
            if key not in cache and not opts.dry:
                try:
                    print(f"measuring {group.target} {arm}", file=sys.stderr)
                    cache[key] = measure(exe, group, arm, opts)
                except RuntimeError as err:
                    note = f"{arm}: {err}".splitlines()[0][:200]
            figures.append(cache.get(key))
        if None in figures and not opts.dry:
            counted = False
        rows.append(Row(pair, figures[0], figures[1], counted, how, note))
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
    g, a = row.grippo, row.alt
    ratio = row.ratio
    cycle_ratio = (
        f"{a.cycles / g.cycles:.4f}" if g and a and g.cycles and a.cycles else ""
    )
    cells = [
        row.pair.job,
        row.pair.alternative,
        row.pair.grippo,
        row.pair.alt,
        METRIC,
        f"{g.instructions:.2f}" if g else "",
        f"{a.instructions:.2f}" if a else "",
        f"{ratio:.4f}" if ratio else "",
        rev,
        "yes" if row.counted else "no",
        row.equality,
        f"{g.spread:.3f}" if g else "",
        f"{a.spread:.3f}" if a else "",
        f"{g.cycles:.2f}" if g and g.cycles else "",
        f"{a.cycles:.2f}" if a and a.cycles else "",
        cycle_ratio,
        BUILD_CLASS,
        row.note,
    ]
    return "\t".join(c.replace("\t", " ").replace("\n", " ") for c in cells)


def figures_of(cells: dict[str, str], side: str) -> Figures | None:
    """One arm's figures from a TSV row, `side` being `grippo` or `alt`."""
    if not cells[f"{side}_median"]:
        return None
    cycles = cells[f"{side}_cycles"]
    return Figures(
        float(cells[f"{side}_median"]),
        float(cells[f"{side}_spread_pct"]),
        float(cycles) if cycles else None,
    )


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
                how = next((e for e in Equal if equality.startswith(e)), Equal.NONE)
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
                    figures_of(cells, "grippo"),
                    figures_of(cells, "alt"),
                    cells["counted"] == "yes",
                    equality,
                    cells["note"],
                )
            )
    return rows


def times(ratio: float) -> str:
    """A ratio as the table prints it, with a note where grippo does more."""
    if ratio >= 100:
        shown = f"{ratio:.0f}"
    elif ratio >= 10:
        shown = f"{ratio:.1f}"
    else:
        shown = f"{ratio:.2f}"
    return shown if ratio >= 1 else f"{shown} (grippo does more)"


def grouped(rows: list[Row]) -> dict[tuple[str, str], list[Row]]:
    """The counted rows of each job and alternative."""
    found: dict[tuple[str, str], list[Row]] = {}
    for row in rows:
        if row.counted and row.ratio:
            found.setdefault((row.pair.job, row.pair.alternative), []).append(row)
    return found


def mean_ratio(found: list[Row]) -> float:
    """The geometric mean of alternative over grippo across `found`."""
    return statistics.geometric_mean(r.ratio for r in found if r.ratio)


def table(rows: list[Row]) -> list[str]:
    """Every job and alternative of the counted pairs, with its rows and slowest."""
    lines = [
        (
            "| Job | What you'd use | grippo, N times fewer instructions on average "
            "| Rows | Slowest row |"
        ),
        "| --- | --- | --- | --- | --- |",
    ]
    for (job, alternative), found in grouped(rows).items():
        slowest = min(found, key=lambda r: r.ratio or math.inf)
        lines.append(
            f"| {job} | {alternative} | {times(mean_ratio(found))} "
            f"| {len(found)} | {slowest.pair.name} ({slowest.ratio or 0:.2f}) |"
        )
    return lines


FORMATS = (
    ("Read an INI file", "configparser"),
    ("Read a TOML file", "toml"),
    ("Read MessagePack", "rmpv"),
    ("Read protobuf (OTLP logs)", "prost-reflect"),
)
# README job and alternative, then the pair tables' own without the crate version.
# Shared README words print a range.
README_ROWS = (
    (GROK, "regex `captures`", GROK, "regex captures"),
    (
        "Run a stock grok pattern (`^%{NAME}$`)",
        "regex `captures`",
        GROK_STOCK,
        "regex captures",
    ),
    (GROK, "the `grok` crate", GROK, "grok (Oniguruma)"),
    (
        "Run a stock grok pattern (`^%{NAME}$`)",
        "the `grok` crate",
        GROK_STOCK,
        "grok (Oniguruma)",
    ),
    (
        "Run a list of grok patterns",
        "one regex a pattern",
        "Run a grok pattern list",
        GROK_LIST_ALT,
    ),
    ("Match a regex", "the regex crate", "Match a regex", REGEX),
    (WORDS, "a regex alternation", WORDS, REGEX),
    (WORDS, "aho-corasick", WORDS, AC),
    (TIME_JOB, "jiff", TIME_JOB, "jiff"),
    (TIME_JOB, "chrono", TIME_JOB, "chrono"),
    ("Read CSV", "the csv crate", "Read CSV", "csv"),
    ("Read W3C log lines", "the csv crate", "Read W3C log lines", "csv"),
    ("Read HTTP headers (no body)", "httparse", "Read an HTTP message", "httparse"),
    ("Read a user agent", "ua-parser", "Read a user agent", "ua-parser"),
    (
        "Write parsed fields as JSON",
        "serde_json `Value` built by hand",
        "Write parsed fields as JSON",
        "serde_json Value built by hand",
    ),
    (SPLIT, "serde_json", SPLIT, SERDE_JSON),
    (SPLIT, "rmp-serde", SPLIT, "rmp-serde"),
    (CEL, "hand-written sonic-rs reads", CEL, SONIC),
    (CEL, "the cel crate's interpreter", CEL, CEL_INTERP),
    (
        "Pick a matching CEL rule (`first` and `matching`)",
        "hand-written sonic-rs reads and `HashMap` lookups",
        CEL_SET,
        "two sonic-rs reads and a HashMap lookup, hand-written",
    ),
    (
        IPSET_JOB,
        "a hand-written matcher that parses CIDRs per call",
        IPSET_JOB,
        IPSET_ALT,
    ),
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


def ratio_x(ratio: float) -> str:
    """A ratio as the docs table prints it: one decimal and an x."""
    return f"{ratio:.1f}x"


@dataclass(frozen=True, slots=True)
class Figure:
    """One How fast row: a job against an alternative and the means it shows.

    Attributes:
        job: What the code does.
        alternative: What a developer would use instead.
        found: The geometric means the row shows, one for each source it joins.
    """

    job: str
    alternative: str
    found: tuple[float, ...]

    @property
    def label(self) -> str:
        """The figure as the docs table prints it."""
        low, high = ratio_x(min(self.found)), ratio_x(max(self.found))
        if low == high and len(self.found) > 1:
            return f"about {low.removesuffix('x').removesuffix('.0')}x"
        return low if low == high else f"{low} to {high}"

    @property
    def position(self) -> float:
        """Where the chart puts the dot: the middle of the figure's range."""
        return math.sqrt(min(self.found) * max(self.found))


def largest_first(shown: dict[tuple[str, str], list[float]]) -> list[Figure]:
    """Order the rows the docs show, the largest figure first."""
    ordered = sorted(shown.items(), key=lambda kv: -max(kv[1]))
    return [Figure(job, alt, tuple(found)) for (job, alt), found in ordered]


def readme_figures(rows: list[Row]) -> list[Figure]:
    """The rows behind the How fast table and chart, the largest figure first."""
    means: dict[tuple[str, str], float] = {}
    for (job, alternative), found in grouped(rows).items():
        key = (job, unversioned(alternative))
        if key in means:
            raise SystemExit(f"two {job} alternatives read {key[1]!r} unversioned")
        means[key] = mean_ratio(found)
    shown: dict[tuple[str, str], list[float]] = {}
    for job, alternative, source_job, source_alt in README_ROWS:
        key = (source_job, unversioned(source_alt))
        if key not in means:
            raise SystemExit(f"no counted rows for {source_job} / {key[1]}")
        shown.setdefault((job, alternative), []).append(means[key])
    return largest_first(shown)


def table_lines(figures: list[Figure]) -> list[str]:
    """The How fast table in docs/performance.md, a row a job, largest first."""
    lines = [
        "| Job | Against | Fewer instructions |",
        "| --- | --- | ---: |",
    ]
    lines.extend(f"| {f.job} | {f.alternative} | {f.label} |" for f in figures)
    return lines


def readme_table(rows: list[Row]) -> list[str]:
    """The How fast table in docs/performance.md, from a run's rows."""
    return table_lines(readme_figures(rows))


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

AXIS_MIN = 1.0
AXIS_MAX = 40.0
AXIS_TICKS = (1, 2, 5, 10, 20, 40)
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
    return LABEL_WIDTH + PLOT_WIDTH * math.log(clamped) / math.log(AXIS_MAX)


def chart_text(text: str) -> str:
    """Return a label as SVG text: no backticks and the XML characters escaped."""
    return escape(text.replace("`", ""))


def chart_svg(figures: list[Figure], theme: Theme) -> str:
    """Draw the figures as a dot plot on a log axis, a row a job in the order given."""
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
            f' fill="{theme.muted}">{tick}x</text>'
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
        "Fewer instructions than the alternative (log scale, 1x is equal)</text>"
    )
    for row, figure in enumerate(figures):
        y = TOP + ROW_HEIGHT * row + ROW_HEIGHT / 2
        x = axis_x(figure.position)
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
            f'<line x1="{x_one:.1f}" y1="{y:.1f}" x2="{x:.1f}" y2="{y:.1f}"'
            f' stroke="{theme.dot}" stroke-width="2"/>'
        )
        out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="5" fill="{theme.dot}"/>')
        out.append(
            f'<text x="{x + 11:.1f}" y="{y + 4:.1f}" font-size="13"'
            f' font-weight="600" fill="{theme.ink}" stroke="{theme.canvas}"'
            f' stroke-width="4" stroke-linejoin="round" paint-order="stroke">'
            f"{figure.label}</text>"
        )
    out.append("</svg>")
    return "\n".join(out) + "\n"


def write_charts(figures: list[Figure], directory: Path) -> list[Path]:
    """Write how-fast-light.svg and how-fast-dark.svg and return their paths."""
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    for name, theme in THEMES.items():
        path = directory / f"how-fast-{name}.svg"
        path.write_text(chart_svg(figures, theme), encoding="utf-8", newline="\n")
        written.append(path)
    return written


def cycle_agreement(rows: list[Row]) -> tuple[int, list[str], int]:
    """Averages with cycles, those where cycles name the other winner, and pairs skipped.

    A pair whose cycle count is not positive is skipped, since a count with the
    baseline taken off can go below zero on a noisy host.
    """
    read = 0
    skipped = 0
    split = []
    for (job, alternative), found in grouped(rows).items():
        by_cycles = []
        for r in found:
            if not (r.grippo and r.alt):
                continue
            if r.grippo.cycles is None or r.alt.cycles is None:
                continue
            if r.grippo.cycles <= 0 or r.alt.cycles <= 0:
                skipped += 1
                continue
            by_cycles.append(r.alt.cycles / r.grippo.cycles)
        if not by_cycles:
            continue
        read += 1
        instructions = mean_ratio(found)
        cycles = statistics.geometric_mean(by_cycles)
        if (instructions >= 1) != (cycles >= 1):
            split.append(
                f"{job} / {alternative}: {instructions:.2f} in instructions, "
                f"{cycles:.2f} in cycles"
            )
    return read, split, skipped


def losses(rows: list[Row]) -> list[str]:
    """Each counted pair where grippo ran more instructions than the alternative."""
    return [
        f"{r.pair.job} / {r.pair.alternative} / {r.pair.name}: {r.ratio:.3f}"
        for r in rows
        if r.counted and r.ratio and r.ratio < 1
    ]


def report(rows: list[Row]) -> None:
    """Print the table, the pairs left out, the cycles cross-check and the losses."""
    print("\n".join(table(rows)))
    uncounted = [r for r in rows if not r.counted]
    print(f"\nPairs counted: {len(rows) - len(uncounted)} of {len(rows)}")
    for r in uncounted:
        print(f"not counted: {r.pair.job} / {r.pair.name}: {r.equality} {r.note}")
    read, split, skipped = cycle_agreement(rows)
    noun = "pair" if skipped == 1 else "pairs"
    print(
        f"Cycles name the same winner as instructions on {read - len(split)} "
        f"of {read} averages; {skipped} {noun} skipped for a cycle count that "
        "is not positive"
    )
    for line in split:
        print(f"cycles differ: {line}")
    for line in losses(rows):
        print(f"grippo loses: {line}")


def finish(rows: list[Row], rev: str, out: Path | None) -> None:
    """Write the TSV, then print the report, so a report that fails keeps the counts."""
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
    parser.add_argument("--repeats", type=int, default=5, help="runs for each count")
    parser.add_argument("--pin", default="0", help="the CPU to pin every run to")
    parser.add_argument(
        "--warmup", type=int, default=45, help="seconds before the first arm"
    )
    parser.add_argument(
        "--side-repeats", type=int, default=3, help="repeats for cycles"
    )
    parser.add_argument(
        "--side-seconds", type=float, default=0.3, help="least run of a cycles count"
    )
    parser.add_argument(
        "--pairs", type=int, default=0, help="run only the first N pairs of a target"
    )
    parser.add_argument(
        "--dry",
        action="store_true",
        help="build, list arms and check equality, measure nothing",
    )
    parser.add_argument(
        "--readme",
        type=Path,
        metavar="TSV",
        help="print the How fast table (docs/performance.md) from a TSV",
    )
    parser.add_argument(
        "--chart",
        type=Path,
        metavar="DIR",
        help="with --readme, write how-fast-light.svg and how-fast-dark.svg to DIR",
    )
    parser.add_argument(
        "--table",
        type=Path,
        metavar="TSV",
        help="print every average, the cycles cross-check and the losses from a TSV",
    )
    opts = parser.parse_args()
    if opts.chart and not opts.readme:
        parser.error("--chart needs --readme TSV, the run it draws")
    if opts.readme:
        figures = readme_figures(load_tsv(opts.readme))
        print("\n".join(table_lines(figures)))
        if opts.chart:
            write_charts(figures, opts.chart)
        return
    if opts.table:
        report(load_tsv(opts.table))
        return
    wanted = set(filter(None, opts.only.split(",")))
    groups = [g for g in GROUPS if not wanted or g.target in wanted]
    built, failed = build(groups)
    rev = revision(opts.revision)
    rows: list[Row] = []
    cache: dict[tuple[str, str], Figures] = {}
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
                    warm = namespace(group.n, 1, opts.pin, 0, opts.warmup)
                    bench_optimised.warm(exe, first, warm)
                    warmed = True
            found = run_group(group, exe, opts, cache)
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


if __name__ == "__main__":
    main()
