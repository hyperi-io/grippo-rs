#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/success_table.py
# Purpose:   Compare two runs of speed_gate.py and write the release page
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Write the release page from two runs of speed_gate.py.

    speed_gate.py take v0.5.10 ~/gate/v0.5.10 --inputs .
    speed_gate.py take . ~/gate/v0.5.11 --sizes-from ~/gate/v0.5.10
    success_table.py ~/gate/v0.5.10 ~/gate/v0.5.11

A run's directory names its release. Every row goes to `docs/data/release-speed.tsv`
and the page to `docs/success-table.md`. speed_gate.py builds and reads the benches
with the helpers here.
"""

import argparse
import csv
import dataclasses
import hashlib
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any

SCRIPTS = Path(__file__).resolve().parent
# The committed corpus, from a checkout's root.
CORPUS = Path("crates/grippo-bench/benches/instr/fixtures")
sys.path.insert(0, str(SCRIPTS))
import bench_optimised as bo
import how_fast

# Instructions the N-less-a-warm-N window should hold: long enough that the
# process's own noise falls under 0.1% of it, short enough to run in seconds.
WINDOW = 1_000_000_000
N_MIN = 200
N_MAX = 100_000_000
# The warm run is a fifth of N.
WARM = 5
INSTR = "instructions:u"
EVENTS = (INSTR, "cycles:u", "task-clock")
# Which workload each function of the Gungraun app group belongs to.
WORKLOADS = {
    "loader": "W1",
    "transform": "W2",
    "receiver": "W3",
    "agent": "W4",
    "hostile": "W5",
    "binary": "W6",
    "filters": "W7",
    "compile": "W7",
}
# Races `how_fast.GROUPS` doesn't list: a source, grippo's arm and the other's.
RACES = (
    ("instr_cel_parse", "grippo", "cel"),
    ("instr_json_frame", "lf-ndjson-chunk", "lf-ndjson-memchr-vec-chunk"),
)
# The suffixes a source's arm adds for another engine: the regex crate, aho-corasick under
# each match kind and fancy-regex, and for a set one joined regex, `RegexSet` and a regex
# a pattern.
SUFFIXES = {
    "instr_strmatch": ("-regex", "-ac-lf", "-ac", "-fancy"),
    "instr_strmatch_set": ("-joined", "-regexset", "-each"),
}
# The arms of other engines that race no grippo arm, by source. A profile of each finds
# no grippo function past its setup.
OTHERS = {
    "instr_find_agree": r"(?:4k|wideN?)-.+-(?:many|serde|sonic|value)"
    r"|cold-reads-.+-sonic.*",
    "instr_ipset": r"hand(?:-parsed)?/.+",
    "instr_json_frame": r".+-(?:hand|memchr|memchr-vec|serde)(?:-chunk)?",
    "instr_json_write": r".+-(?:serde|sonic)(?:-.+)?",
    "instr_line_end_d": r".+-fancy(?:-.)?",
    "instr_lines": r".+-sonic",
    "instr_literalset": r"old/.+",
    "instr_logfmt": r"regex|split",
    "instr_msgpack_sniff": r"hand-.+",
    "instr_pairs": r"forti-regex|query-form|sd-long-split",
    "instr_paths_small": r".+-(?:many|sonic)(?:-u)?|.+-(?:memmem|skip|value)",
    "instr_scrub": r"cold-scrub-hand(?:-first)?|value-(?:.+-)?clone",
    "instr_set": r"(?:many|short|turn)/.+|cold-set-986-hand.*",
    "instr_strmatch": r"cold-.+-(?:ac|ac-lf|regex)-first|probe-.+",
    "instr_strmatch_set": r"find-iter-.+-joined",
    "instr_text_jobs": r".+-(?:heck|join|push|regex|shellexpand)",
    "instr_xml_fields": r".+-hand(?:-.+)?",
}
# Rivals that write or read names through a grippo helper, up to 10% of their time, so
# grippo can slow them.
HELPED = {
    "instr_fields_json/mid-hand-reuse",
    "instr_fields_json/small-hand-reuse",
    "instr_fields_json/wide-hand-reuse",
    "instr_http/httparse",
    "instr_ini/configparser",
    "instr_msgpack/rmpv",
    "instr_toml/toml",
    "instr_w3c/csv",
    "instr_w3c/csv-stream",
}
# What parts an arm's case from the side that runs it, where every other side of a
# case races grippo's.
SIDES = {"instr_time": "/", "instr_real": "/", "instr_fields": "-"}
# Where a host mixes core types, the CPUs of the performance cores.
CORE_CPUS = Path("/sys/devices/cpu_core/cpus")
GUNGRAUN_ARGS = ("--default-tool=perf", "--output-format=json")
# perf names the user-space instruction count `instructions:u`, or
# `cpu_core/instructions/u` where the CPU mixes core types.
INSTRUCTIONS = re.compile(r"(?:\w+/)?instructions(?::u|/u)")
CYCLES = re.compile(r"(?:\w+/)?cycles(?::u|/u)")
# Nanoseconds in each unit Gungraun gives a perf time metric.
TO_NS = {"ns": 1.0, "us": 1e3, "ms": 1e6, "s": 1e9}
# A row moved when its count changed by more than this, in percent.
SAME_PCT = 2.0
# The frozen list of the rows a run counts.
LIST = Path("docs/data/bench-rows.tsv")
DATA = Path("docs/data/release-speed.tsv")
PAGE = Path("docs/success-table.md")
# Rows a percentage limit lets through, each with its reason.
EXCEPTIONS = Path("docs/data/speed-exceptions.tsv")
# The counts a step took again to judge a row, by run, row and figure.
RECOUNT = "recount.json"
# What two runs must share for their counts to compare.
SAME = ("host", "src", "rustc", "corpus", "local_corpus")
# How a W workload's control arm ends: one step nothing under test touches.
CONTROL = "/control"
# The file that marks a directory as the gate's own, so the gate may clear it.
OURS = ".speed-gate"
COLUMNS = (
    "row",
    "tier",
    "before",
    "after",
    "change_pct",
    "allocs_before",
    "allocs_after",
    "alt",
    "alt_after",
    "over_alt_pct",
)


class Unreadable(Exception):
    """A row gave no figure on one side."""


@dataclasses.dataclass(slots=True)
class Reading:
    """What one side gave for one row.

    Attributes:
        warm: Instructions an iteration, N less a warm N.
        n: The iterations the run was sized to.
        tier: The tier the bench says ran, or empty.
        why: Why there is no figure, or empty.
        cpu_ns: CPU nanoseconds an iteration, on the host that counted.
        ghz: The core clock while those nanoseconds ran.
        allocs: Heap blocks an iteration, read only where the caller asks.
        alloc_bytes: Heap bytes an iteration, with `allocs`.
    """

    warm: float | None = None
    n: int = 0
    tier: str = ""
    why: str = ""
    cpu_ns: float | None = None
    ghz: float | None = None
    allocs: float | None = None
    alloc_bytes: float | None = None


# What a library says of a bench it can't run: it lacks a call or a feature the bench
# uses, or answers another way. Any other failure is the host's or the run's.
UNRUN = re.compile(r"error\[E\d+\]|does not contain this feature|panicked at")


def reason(text: str) -> str:
    """Return the line of a failure's output that says what went wrong."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for i, line in enumerate(lines):
        if "panicked at" in line or line.startswith("error"):
            return " ".join(lines[i : i + 2])[:200]
    return lines[-1][:200] if lines else "no output"


def failure(stop: BaseException) -> str:
    """Return what a failed command, or an exit, said."""
    if isinstance(stop, subprocess.CalledProcessError):
        return reason(f"{stop.stderr or ''}\n{stop.stdout or ''}") or str(stop)
    if isinstance(stop, SystemExit):
        return reason(str(stop.code))
    return reason(str(stop))


def git(*args: str, cwd: Path | None = None) -> str:
    """Run git and return its output."""
    return bo.run(["git", *args], capture=True, cwd=cwd).strip()


def cleared(src: Path) -> None:
    """Empty the gate's own `src`, or exit where the gate didn't make it."""
    if src.is_symlink() or (src.exists() and not (src / OURS).is_file()):
        sys.exit(f"{src} isn't the gate's to clear: name the run under another parent")
    if src.exists():
        shutil.rmtree(src)
    src.mkdir(parents=True)
    (src / OURS).touch()


def populate(src: Path, spec: str) -> str:
    """Fill the gate's `src` with the tree `spec` names and return what to call it.

    `spec` is a directory, a tar archive (`git archive` writes one), or a revision.
    Files take the time of extraction: cargo treats a source older than its last
    build as unchanged, and a commit's date is older than that build.
    """
    path = Path(spec)
    if path.is_dir():
        tree, into = path.resolve(), src.resolve()
        if tree.is_relative_to(into) or into.is_relative_to(tree):
            sys.exit(f"{path} and the build directory {src} hold one another")
    cleared(src)
    if path.is_dir():
        ignore = shutil.ignore_patterns(".git", "target")
        shutil.copytree(
            path, src, dirs_exist_ok=True, ignore=ignore, copy_function=shutil.copyfile
        )
        return path.name
    if path.is_file():
        subprocess.run(["tar", "-xmf", str(path), "-C", str(src)], check=True)
        return path.name
    rev = git("rev-parse", "--verify", f"{spec}^{{commit}}")
    archive = subprocess.Popen(["git", "archive", rev], stdout=subprocess.PIPE)
    subprocess.run(["tar", "-xm", "-C", str(src)], stdin=archive.stdout, check=True)
    if archive.wait():
        sys.exit(f"git archive {rev} failed")
    return rev[:9]


def counted(exe: Path, arm: str, n: int, args: argparse.Namespace) -> dict[str, int]:
    """Count the user instructions, cycles and CPU time of `exe ARM N`, or raise Unreadable."""
    try:
        return bo.counts(exe, arm, n, args.pin, EVENTS, tcache=args.tcache)
    except SystemExit as stop:
        raise Unreadable(failure(stop)) from None


def allocated(exe: Path, arm: str, n: int, shim: Path) -> tuple[float, float]:
    """Return the heap blocks and bytes an iteration, N less a warm N."""
    warm = n // WARM
    try:
        base = bo.allocations(exe, arm, warm, shim)
        full = bo.allocations(exe, arm, n, shim)
    except SystemExit as stop:
        raise Unreadable(failure(stop)) from None
    # A few bytes differ with the text of N, so a row that allocates nothing reads 0.
    span = n - warm
    blocks, size = (round((b - a) / span, 3) for a, b in zip(base, full, strict=True))
    return blocks, size


def examples(tree: Path) -> dict[str, str]:
    """Return the features of each instr_* example of the tree's grippo crate."""
    text = bo.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"],
        capture=True,
        cwd=tree,
    )
    found: dict[str, str] = {}
    for package in json.loads(text)["packages"]:
        if package["name"] != "grippo":
            continue
        for target in package["targets"]:
            if "example" in target["kind"] and target["name"].startswith("instr_"):
                found[target["name"]] = ",".join(target.get("required-features", []))
    return found


def executable(output: str, name: str) -> Path:
    """Return the executable of target `name` from cargo's JSON messages."""
    for line in reversed(output.splitlines()):
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if message.get("executable") and message["target"]["name"] == name:
            return Path(message["executable"])
    raise Unreadable(f"no {name} executable built")


def build_bench(
    tree: Path,
    package: str,
    name: str,
    features: str,
    env: dict[str, str] | None = None,
) -> Path:
    """Build the release bench `name` of `package` and return its executable."""
    cmd = ["cargo", "build", "--release", "-p", package, "--bench", name]
    if features:
        cmd += ["--features", features]
    cmd.append("--message-format=json-render-diagnostics")
    return executable(bo.run(cmd, capture=True, cwd=tree, env=env), name)


def build_gungraun(tree: Path, bin_dir: Path, env: dict[str, str]) -> Path:
    """Build the instr bench in the tree and save it, with its corpus, in `bin_dir`.

    The saved binary gets the tree's corpus beside it, where the harness looks when
    no cargo started it.
    """
    cmd = ["cargo", "bench", "-p", "grippo-bench", "--bench", "instr"]
    cmd += ["--no-run", "--message-format=json-render-diagnostics"]
    built = bo.run(cmd, capture=True, cwd=tree, env=env)
    saved = bin_dir / "app"
    shutil.copy2(executable(built, "instr"), saved)
    shutil.rmtree(bin_dir / "corpus", ignore_errors=True)
    shutil.copytree(tree / CORPUS, bin_dir / "corpus")
    return saved


def parse_check(listing: str) -> dict[str, str]:
    """Return the tier of each vs_crates grippo row, from its `check` listing."""
    found: dict[str, str] = {}
    for line in listing.splitlines()[1:]:
        cells = line.split("\t")
        if len(cells) >= 8 and cells[1] == "grippo" and cells[7]:
            found[f"vs_crates/{cells[0]}.grippo.{cells[2]}"] = cells[7]
    return found


def check_listing(exe: Path) -> str:
    """Run vs_crates `check` and return its listing.

    Raises:
        subprocess.CalledProcessError: Where the engines read a line differently.
    """
    return subprocess.run(
        [str(exe), "check"],
        check=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=bo.measured_env(bo.TCACHE),
    ).stdout


def inventory_n(path: Path) -> dict[str, int]:
    """Return the N of each arm, keyed `function::id`, from a harness inventory.

    Each line's `bench_key` is `<target>::<group>::<function>::<id>`.
    """
    if not path.exists():
        return {}
    found: dict[str, int] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.removeprefix("BENCH_ROW ").strip()
        if line.startswith("{"):
            row = json.loads(line)
            found["::".join(row["bench_key"].split("::")[-2:])] = int(row["n"])
    return found


def gungraun_rows(lines: Sequence[str], n_of: dict[str, int]) -> dict[str, Reading]:
    """Read one Reading a row from the JSON lines of a Gungraun perf run.

    `n_of` is keyed `function::id`, as inventory_n returns it.
    """
    out: dict[str, Reading] = {}
    for line in lines:
        if not line.startswith("{"):
            continue
        summary = json.loads(line)
        arm = re.search(r'"([^"]+)"', summary.get("description") or "")
        name = arm.group(1) if arm else summary["id"]
        function = summary["function_name"]
        row = f"{WORKLOADS[function]}/{name}"
        n = n_of.get(f"{function}::{summary['id']}")
        if n is None:
            out[row] = Reading(why=f"no inventory row for {function}::{summary['id']}")
            continue
        metrics: dict[str, float] = {}
        units: dict[str, str] = {}
        for profile in summary["profiles"]:
            if profile["tool"] != "Perf":
                continue
            for part in profile["data"]["parts"]:
                for event, got in part["metrics"].items():
                    new = got["values"]["new"]
                    metrics[event] = metrics.get(event, 0.0) + new["value"]
                    units[event] = new.get("unit", "")
        counted = [v for e, v in metrics.items() if INSTRUCTIONS.fullmatch(e)]
        if not counted:
            seen = ", ".join(sorted(metrics)) or "none"
            out[row] = Reading(why=f"Gungraun gave no instructions event, only {seen}")
            continue
        per = sum(counted) / n
        got = Reading(warm=per, n=n)
        # perf names the event `task-clock:u`, or `task-clock` where the CPU mixes core types.
        tick = next((e for e in ("task-clock:u", "task-clock") if e in units), "")
        if units.get(tick) in TO_NS:
            took = metrics[tick] * TO_NS[units[tick]]
            got.cpu_ns = took / n
            cycles = sum(v for e, v in metrics.items() if CYCLES.fullmatch(e))
            got.ghz = cycles / took if cycles and took else None
        out[row] = got
    return out


def source_of(row: str) -> str:
    """Return the source a row belongs to: its example, `vs_crates`, or Gungraun's group."""
    head = row.split("/", 1)[0]
    return "app" if re.fullmatch(r"W\d", head) else head


def without_regex(arm: str) -> str:
    """Return the arm a `-regex` twin such as `cold-list-regex-first` is held against."""
    words = arm.split("-")
    if "/" in arm or "regex" not in words[1:]:
        return ""
    return "-".join(w for w in words if w != "regex")


def rivals(rows: Collection[str]) -> dict[str, list[str]]:
    """Return the rows each grippo row of `rows` races, where both do the same work.

    `how_fast.GROUPS` lists the races, bar the pairs it leaves out for unequal work,
    and `RACES` adds to them. In a source of `SIDES` grippo's arm of a case races
    every other side's. Elsewhere an arm races its own name with an engine's suffix, a
    `-regex` twin such as `cold-list-regex-first` included. A joined regex skips a
    match that overlaps the one before, so it doesn't race an arm that finds all.
    """
    found: dict[str, list[str]] = {}

    def race(source: str, ours: str, theirs: str) -> None:
        ours, theirs = f"{source}/{ours}", f"{source}/{theirs}"
        if ours in rows and theirs in rows:
            against = found.setdefault(ours, [])
            if theirs not in against:
                against.append(theirs)

    for group in how_fast.GROUPS:
        pairs = list(group.pairs)
        if group.discover and group.target not in SIDES:
            named = (row.partition("/") for row in rows)
            pairs += group.discover([a for t, _, a in named if t == group.target])
        for pair in pairs:
            race(group.target, pair.grippo, pair.alt)
    for source, ours, theirs in RACES:
        race(source, ours, theirs)
    cases: dict[str, list[str]] = {}
    for row in rows:
        source, _, arm = row.partition("/")
        if source in SIDES:
            case = row.rpartition(SIDES[source])[0]
            cases.setdefault(case, []).append(arm)
        elif suffix := next(
            (x for x in SUFFIXES.get(source, ()) if arm.endswith(x)), ""
        ):
            if not (suffix == "-joined" and arm.startswith("find-iter")):
                race(source, arm.removesuffix(suffix), arm)
        elif source not in SUFFIXES and (twin := without_regex(arm)):
            race(source, twin, arm)
    for case, arms in cases.items():
        source = case.partition("/")[0]
        ours = [a for a in arms if a.rpartition(SIDES[source])[2].startswith("grippo")]
        for arm in ours:
            for other in arms:
                if other not in ours:
                    race(source, arm, other)
    return found


def other_engines(rows: Collection[str]) -> set[str]:
    """Return the rows that run no grippo code: the rivals, and the arms of `OTHERS`."""
    found = {row for against in rivals(rows).values() for row in against}
    for row in rows:
        source, _, arm = row.partition("/")
        if source in OTHERS and re.fullmatch(OTHERS[source], arm):
            found.add(row)
    return found - HELPED


def sized_together(rows: Sequence[str]) -> dict[str, list[str]]:
    """Return `rows` in groups that share an N: a race's rows, each other row alone.

    A reader that warms up over many calls is then held against its rival at the
    same point on both curves. A group goes under its first grippo row by name, so
    a rival added later leaves the key as it was.
    """
    group = {row: [row] for row in rows}
    races = rivals(rows)
    for ours, against in races.items():
        for theirs in against:
            joined, other = group[ours], group[theirs]
            if joined is not other:
                joined += other
                group.update(dict.fromkeys(other, joined))
    groups = {id(g): g for g in group.values()}.values()
    return {min((r for r in g if r in races), default=g[0]): g for g in groups}


def delta(before: float | None, after: float | None) -> float | None:
    """Return the change from `before` to `after` as a percent."""
    if before is None or after is None or not before:
        return None
    return 100 * (after - before) / before


def alternatives(rows: dict[str, Reading]) -> dict[str, tuple[str, float]]:
    """Return, for each grippo row, its cheapest rival's arm and figure."""
    best = {}
    for ours, against in rivals(rows).items():
        figures = [(got, r) for r in against if (got := rows[r].warm) is not None]
        if figures:
            figure, name = min(figures)
            best[ours] = (name.partition("/")[2], figure)
    return best


def shown(value: float | None, places: int = 1) -> str:
    """Return a figure as a cell, empty where there is none."""
    return "" if value is None else f"{value:.{places}f}"


def hybrid_pin(cpus: Path = CORE_CPUS) -> str:
    """Return a performance-core CPU on a host that mixes core types, else empty.

    A run that moves between core types has its count split over two PMUs, and
    bench_optimised.py rejects a split count.
    """
    if not cpus.exists():
        return ""
    return re.split(r"[-,]", cpus.read_text(encoding="utf-8").strip())[0]


def tree_digest(root: Path) -> str:
    """Return a digest of every file's path and bytes under `root`, or empty where it's missing."""
    if not root.is_dir():
        return ""
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(f"{path.relative_to(root)}\0".encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()[:16]


def toolchain(src: Path) -> dict[str, str]:
    """Return where a run is counted: the host, the build path and rustc."""
    rustc = bo.run(["rustc", "-vV"], capture=True, cwd=SCRIPTS.parent).strip()
    return {"host": platform.node(), "src": str(src), "rustc": rustc}


def corpora(src: Path) -> dict[str, str]:
    """Return digests of the tree's committed corpus and of the local corpus tier."""
    return {
        "corpus": tree_digest(src / CORPUS),
        "local_corpus": tree_digest(Path(os.environ["GRIPPO_CORPUS"])),
    }


@dataclasses.dataclass(slots=True)
class Taken:
    """What speed_gate.py saved of one run.

    Attributes:
        rows: Every row's reading.
        sizes: The N of each comparison.
        why: Why a bench has no rows, by bench.
        inherited: The run each part a quick step didn't count came from, by bench.
        parts: How many arms each part has left to count, by bench.
    """

    rows: dict[str, Reading] = dataclasses.field(default_factory=dict)
    sizes: dict[str, int] = dataclasses.field(default_factory=dict)
    why: dict[str, str] = dataclasses.field(default_factory=dict)
    inherited: dict[str, str] = dataclasses.field(default_factory=dict)
    parts: dict[str, int] = dataclasses.field(default_factory=dict)


def held(kind: type, record: Mapping[str, Any]) -> dict[str, Any]:
    """Return the fields of `record` that `kind` has, as an older gate saved more."""
    fields = {f.name for f in dataclasses.fields(kind)}
    return {k: v for k, v in record.items() if k in fields}


def settle(
    rows: Mapping[str, Reading], again: Mapping[str, Mapping[str, list[float]]]
) -> None:
    """Put the median of the repeated counts `again` holds in place of `rows`' figures."""
    for row, figures in again.items():
        for name, seen in figures.items():
            setattr(rows[row], name, statistics.median(seen))


def load(run: Path, judged: Path | None = None) -> Taken:
    """Read the parts speed_gate.py wrote under `run`.

    The rows the step `judged` counted again read as the medians of those counts.
    """
    taken = Taken()
    for file in sorted((run / "before").glob("*.json")):
        record = json.loads(file.read_text(encoding="utf-8"))
        if record["why"]:
            taken.why[file.stem] = record["why"]
        if record.get("inherited"):
            taken.inherited[file.stem] = record["inherited"]
        for row, got in record["rows"].items():
            taken.rows[row] = Reading(**held(Reading, got))
        taken.sizes |= record["sizes"]
        left = set(record.get("arms") or ()) - set(record.get("done", ()))
        taken.parts[file.stem] = len(left)
    if not taken.rows and not taken.why:
        sys.exit(f"{run / 'before'} holds no readings")
    counted_again = judged / RECOUNT if judged else None
    if counted_again and counted_again.exists():
        runs = json.loads(counted_again.read_text(encoding="utf-8"))
        settle(taken.rows, runs.get(run.resolve().name, {}))
    return taken


@dataclasses.dataclass(slots=True, frozen=True)
class Compared:
    """One row on both releases, with the best alternative on the later one."""

    row: str
    was: Reading
    now: Reading
    alt: str = ""
    alt_warm: float | None = None

    @property
    def change(self) -> float | None:
        """Return the change in instructions, in percent, where both ran one N."""
        return None if self.resized else delta(self.was.warm, self.now.warm)

    @property
    def resized(self) -> bool:
        """Say whether the two counts ran different iterations."""
        both = self.was.warm is not None and self.now.warm is not None
        return both and self.was.n != self.now.n

    @property
    def over_alt(self) -> float | None:
        """Return how far the row is over its alternative, in percent."""
        return delta(self.alt_warm, self.now.warm)

    def cells(self) -> tuple[str, ...]:
        """Return the row as `COLUMNS` lists it."""
        return (
            self.row,
            self.now.tier,
            shown(self.was.warm),
            shown(self.now.warm),
            shown(self.change, 2),
            shown(self.was.allocs, 3),
            shown(self.now.allocs, 3),
            self.alt,
            shown(self.alt_warm),
            shown(self.over_alt, 2),
        )


def compared(before: dict[str, Reading], after: dict[str, Reading]) -> list[Compared]:
    """Join two runs' rows in row order, leaving out the control arms."""
    best = alternatives(after)
    empty = Reading()
    return [
        Compared(
            row,
            before.get(row, empty),
            after.get(row, empty),
            *best.get(row, ("", None)),
        )
        for row in sorted(before.keys() | after.keys())
        if not row.endswith(CONTROL)
    ]


def drift(before: dict[str, Reading], after: dict[str, Reading]) -> str:
    """Return how far the control arms moved, each a clone of the same record."""
    moved = [
        (abs(change), row.removesuffix(CONTROL), change)
        for row in sorted(before.keys() & after.keys())
        if row.endswith(CONTROL)
        and before[row].n == after[row].n
        and (change := delta(before[row].warm, after[row].warm)) is not None
    ]
    if not moved:
        return "No control arm was counted in both, so a build's own drift isn't known."
    _, row, change = max(moved)
    return (
        f"The {len(moved)} control arms, a clone of one record each, moved by "
        f"{change:+.1f}% at most ({row})."
    )


def folded(title: str, head: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    """Return a Markdown table folded under `title`, its `[...]` columns to the right."""
    rule = ["---:" if name.endswith("]") else "---" for name in head]
    lines = "\n".join(
        "|" + "".join(f" {cell} |" if cell else " |" for cell in line)
        for line in (head, rule, *rows)
    )
    return f"<details>\n<summary>{title}</summary>\n\n{lines}\n\n</details>"


def points(pct: float) -> str:
    """Return a change to one decimal, a zero with no sign."""
    text = f"{pct:+.1f}"
    return "0.0" if text in ("+0.0", "-0.0") else text


def by_bench(changes: Sequence[tuple[Compared, float]]) -> list[list[str]]:
    """Return the count of faster and slower rows a bench, the largest bench first."""
    benches: dict[str, list[float]] = {}
    for r, change in changes:
        benches.setdefault(r.row.partition("/")[0], []).append(change)
    return [
        [
            bench,
            str(len(found)),
            str(sum(c < -SAME_PCT for c in found)),
            str(sum(c > SAME_PCT for c in found)),
            points(statistics.median(found)),
        ]
        for bench, found in sorted(benches.items(), key=lambda b: -len(b[1]))
    ]


def page(
    rows: Sequence[Compared],
    names: Sequence[str],
    why: Mapping[str, str],
    controls: str,
    unrun: Collection[str] = (),
) -> str:
    """Return the release page.

    Args:
        rows: Every row of the two runs.
        names: The earlier release and the later one.
        why: The reason each excused row takes more instructions.
        controls: How far the control arms moved, from `drift`.
        unrun: The benches the earlier release can't run.
    """
    old, new = names

    def count(figure: float) -> str:
        return f"{figure:,.0f}"

    def ran(*figures: float) -> list[str]:
        *counts, pct = figures
        return [*map(count, counts), points(pct)]

    others = other_engines({r.row for r in rows})
    theirs = [r.change for r in rows if r.row in others and r.change is not None]
    rows = [r for r in rows if r.row not in others]
    changes = [(r, r.change) for r in rows if r.change is not None]
    fewer = sum(c < -SAME_PCT for _, c in changes)
    more = sorted((x for x in changes if x[1] > SAME_PCT), key=lambda x: -x[1])
    raced = [(r, r.over_alt) for r in rows if r.over_alt is not None]
    lost = sorted(
        # Two counts that print alike are a tie.
        (x for x in raced if x[1] > 0 and count(x[0].now.warm) != count(x[0].alt_warm)),
        key=lambda x: -x[1],
    )
    added = sum(r.was.warm is None and r.now.warm is not None for r in rows)
    gone = sum(r.was.warm is not None and r.now.warm is None for r in rows)

    resized = sum(r.resized for r in rows)
    other_n = f" {resized:,} ran another count of iterations, so they show no change."
    left_out = f": it can't run {', '.join(sorted(unrun))}" if unrun else ""
    apart = [
        r.row
        for r in rows
        if r.was.warm is None
        and r.now.warm is not None
        and source_of(r.row) not in unrun
    ]
    if apart:
        left_out += f"{', and' if unrun else ':'} it doesn't give this release's answer"
        left_out += f" on {', '.join(apart)}"

    counts = [f"{old} [instructions]", f"{new} [instructions]", "Change [%]"]
    whole = folded(
        "Every workload with a figure on both releases",
        ["Workload", *counts],
        [
            [r.row, *ran(r.was.warm, r.now.warm, c)]
            for r, c in changes
            if re.match(r"W\d/", r.row)
        ],
    )
    benches = folded(
        "Every bench with a figure on both releases, largest first",
        ["Bench", "Rows [n]", "Fewer [n]", "More [n]", "Median change [%]"],
        by_bench(changes),
    )
    slower = folded(
        f"{len(more)} rows, largest first",
        ["Row", "Why", *counts],
        [[r.row, why.get(r.row, ""), *ran(r.was.warm, r.now.warm, c)] for r, c in more],
    )
    losses = folded(
        f"{len(lost)} rows, largest first",
        ["Row", "Alternative", "grippo [instructions]"]
        + ["Alternative [instructions]", "grippo over it [%]"],
        [[r.row, r.alt, *ran(r.now.warm, r.alt_warm, over)] for r, over in lost],
    )
    return f"""# {new} against {old}

**{new} takes fewer instructions than {old} on {fewer:,} of its {len(changes):,} bench rows and more on {len(more):,}. The rest are within {SAME_PCT:g}%. On {len(lost):,} of the {len(raced):,} rows that race an alternative, the alternative takes fewer.**

Both releases ran one set of bench code and inputs, built in one directory on one host. The build is the release profile with fat LTO, `-C target-cpu=x86-64-v3` and PCLMULQDQ. glibc malloc ran with `tcache_count=4096`.

A figure is `instructions:u` an iteration. Most rows leave out the first fifth of their iterations as a warm-up. A `W` row warms up in its setup, outside the count. A `-first` row is the first call of a fresh process.

{added:,} rows have no {old} figure{left_out}.{f" {gone:,} have no {new} figure." if gone else ""}{other_n if resized else ""} {len(theirs):,} more rows run another engine alone and {sum(abs(c) > SAME_PCT for c in theirs):,} of them moved by over {SAME_PCT:g}%. {controls}

See [every row but the controls](data/{DATA.name}) with its [tier](strmatch.md#tiers), its allocations and its alternative where the bench reports them, and [the jobs an alternative wins](performance.md#where-alternatives-win).

## Whole workloads

W1 is a loader, W2 a transform, W3 a receiver, W4 an agent, W5 hostile records, W6 binary records and W7 filters, sizes and first calls. See [what each one runs](benchmarks.md#whole-workloads-in-instructions).

{whole}

## By bench

{benches}

## Rows that take more

These take over {SAME_PCT:g}% more, tested before rounding. A row has a reason where it is over the speed gate's 5%.

{slower}

## Rows an alternative wins

These are the rows the benches pair with an alternative that does the same job.

{losses}
"""


def unfit(taken: Taken, listed: Collection[str], earlier: bool) -> str:
    """Return why a run can't stand behind the page, or empty.

    An `earlier` library may lack what today's bench calls, or answer it another way and
    panic, which leaves no figure. Any other lost figure is the run's own fault.
    """
    for part, why in taken.why.items():
        if not earlier or part == "app" or not UNRUN.search(why):
            return f"has no rows for {part}: {why}"
    for part, source in taken.inherited.items():
        return f"holds {part} as {source} counted it: take a full step"
    for part, left in taken.parts.items():
        if left and part not in taken.why:
            return f"has {left} arms of {part} left to count"
    if missing := sorted(set(listed) - taken.parts.keys()):
        return f"didn't count {', '.join(missing)}"
    for row, got in taken.rows.items():
        if got.warm is None and not (earlier and UNRUN.search(got.why)):
            return f"has no figure for {row}: {got.why}"
    return ""


def main(argv: Sequence[str] | None = None) -> int:
    """Write every row and the page."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("before", type=Path, help="the earlier release's run")
    parser.add_argument("after", type=Path, help="the later release's run")
    args = parser.parse_args(argv)
    runs = (args.before, args.after)
    metas = [json.loads((r / "meta.json").read_text(encoding="utf-8")) for r in runs]
    # `inputs` is the bench code as well as the corpus, and an older gate saved none.
    for key in (*SAME, "inputs"):
        if metas[0].get(key, "") != metas[1].get(key):
            sys.exit(f"the runs differ in {key}, so their counts don't compare")
    names = [run.resolve().name.removeprefix("v") for run in runs]
    before, after = load(args.before, args.after), load(args.after, args.after)
    root = SCRIPTS.parent
    with (root / LIST).open(encoding="utf-8", newline="") as handle:
        frozen = csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE)
        listed = {source_of(f"{r['bench']}/") for r in frozen if r["suite"] == "table"}
    for name, taken in zip(names, (before, after), strict=True):
        if fault := unfit(taken, listed, earlier=taken is before):
            sys.exit(f"{name} {fault}")
    rows = compared(before.rows, after.rows)
    with (root / DATA).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
        writer.writerow(COLUMNS)
        writer.writerows(r.cells() for r in rows)
    with (root / EXCEPTIONS).open(encoding="utf-8", newline="") as handle:
        excused = csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE)
        why = {r["row"]: r["reason"] for r in excused if r["figure"] == "instructions"}
    controls = drift(before.rows, after.rows)
    (root / PAGE).write_text(
        page(rows, names, why, controls, set(before.why)),
        encoding="utf-8",
        newline="\n",
    )
    print(f"{len(rows)} rows to {DATA}, the page to {PAGE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
