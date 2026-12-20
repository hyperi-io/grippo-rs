#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/w_ab.py
# Purpose:   Gungraun A/B of a bench, a revision against the working tree, and Callgrind attribution
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Read a Gungraun bench built at a revision against the working tree.

`ab` runs the bench in ABBA order and saves every run as a Gungraun baseline (ported
from Derek's Gungraun bench automation framework) then reads each pair back with
`--load-baseline` so Gungraun works out the change and this script adds the order, the
median and range over the pairs and the verdicts of the bench standard. `callgrind` runs the same ids under Callgrind and tables the cost by
function and line, an operation each.

    scripts/w_ab.py ab --base BASE_SHA --filter 'instr::app::receiver::*'
    scripts/w_ab.py callgrind --base BASE_SHA --filter 'instr::app::receiver::frame'

The bench is `instr` of `grippo-bench` unless --package and --bench say otherwise.
Run it on the bench host as `hyperi-ai remote run --quiet -- scripts/w_ab.py ab ...`.
That host has no ga/beta ref so give --base a SHA from the branch's history.
A reading here steers a grind. A baseline or a pull request row comes from
`hyperi-ci bench table`.
"""

import argparse
import contextlib
import json
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from collections.abc import Generator, Sequence
from dataclasses import dataclass
from pathlib import Path

# Percent. The bench standard's regression bands: under PASS_BELOW clears, from
# REWORK_FROM is reworked, and between the two is the owner's call.
PASS_BELOW = 2.0
REWORK_FROM = 5.0
# Percent. A floor over this leaves a row ungated.
UNGATED_FLOOR = 1.0
# The table prints changes to 4 places, so a floor never reads finer than that.
RESOLUTION = 0.0001
# Valgrind appends the hash of a Rust symbol, which differs between two builds.
SYMBOL_HASH = re.compile(r"::h[0-9a-f]{16}$")
# What leads a source path that a build in a worktree or the registry wrote.
SOURCE_ROOT = re.compile(r"^.*/(\.w-ab-[^/]+/src|registry/src/[^/]+|rustc/[0-9a-f]+)/")
NAME_ID = re.compile(r"\((\d+)\)(?: (.*))?")


@dataclass(frozen=True, slots=True)
class Pair:
    """One compare of the head's read against the base's, as Gungraun reports it."""

    before: float
    after: float
    change: float


def run(
    cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None
) -> str:
    """Run `cmd`, echoing it, and return its stdout. A failure stops the script."""
    print("+", " ".join(cmd), file=sys.stderr)
    done = subprocess.run(
        cmd,
        check=False,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
    )
    if done.returncode:
        sys.exit(f"{' '.join(cmd)} failed with {done.returncode}")
    return done.stdout


def execute(cmd: list[str], env: dict[str, str]) -> str:
    """Run a bench command and return its stdout, or stop with the end of its stderr."""
    done = subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    if done.returncode:
        sys.exit(
            f"{' '.join(cmd)} failed with {done.returncode}:\n{done.stderr[-3000:]}"
        )
    return done.stdout


@contextlib.contextmanager
def held_dir(root: Path) -> Generator[Path]:
    """A scratch directory beside the checkout, removed when the block ends."""
    held = Path(tempfile.mkdtemp(prefix=".w-ab-", dir=root.parent))
    try:
        yield held
    finally:
        shutil.rmtree(held, ignore_errors=True)


def bench_env(root: Path) -> dict[str, str]:
    """The environment for a build and a run: fixtures from the checkout, a Gungraun runner.

    `hyperi-ci bench install-runner` installs the runner the lockfile resolves when
    none is set or on PATH.
    """
    env = dict(os.environ)
    env.setdefault(
        "BENCH_FIXTURES",
        str(root / "crates" / "grippo-bench" / "benches" / "instr" / "fixtures"),
    )
    if "GUNGRAUN_RUNNER" in env or shutil.which("gungraun-runner"):
        return env
    run(["hyperi-ci", "bench", "install-runner"], cwd=root)
    home = Path(env.get("CARGO_HOME") or Path.home() / ".cargo")
    found = list(home.glob("gungraun-runner/*/bin/gungraun-runner"))
    if not found:
        sys.exit(f"hyperi-ci bench install-runner left no runner under {home}")
    env["GUNGRAUN_RUNNER"] = str(
        max(found, key=lambda p: tuple(int(n) for n in p.parts[-3].split(".")))
    )
    return env


def build_bench(args: argparse.Namespace, cwd: Path, env: dict[str, str]) -> Path:
    """Build the bench at `cwd` and return its executable."""
    cmd = ["cargo", "bench", "-p", args.package, "--bench", args.bench, "--no-run"]
    if args.features:
        cmd += ["--features", args.features]
    cmd.append("--message-format=json-render-diagnostics")
    for line in reversed(run(cmd, cwd=cwd, env=env).splitlines()):
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if message.get("executable") and message["target"]["name"] == args.bench:
            return Path(message["executable"])
    sys.exit(f"no {args.bench} executable built")


def build_pair(
    args: argparse.Namespace, root: Path, held: Path, env: dict[str, str]
) -> tuple[Path, Path]:
    """Build the bench at `--base`, then at the working tree, in one worktree path.

    Two builds of the same source in different directories move a count, so both
    builds run in turn in `held/src`. The tree's build has the uncommitted changes
    and the untracked files of the checkout.

    Returns:
        The executables built at the base and at the working tree, copied into `held`.
    """
    git = ["git", "-C", str(root)]
    head = run([*git, "rev-parse", "HEAD"]).strip()
    changes = subprocess.run(
        [*git, "diff", "--binary", "HEAD"], check=True, capture_output=True
    ).stdout
    untracked = run([*git, "ls-files", "--others", "--exclude-standard", "-z"])
    src = held / "src"
    try:
        run([*git, "worktree", "add", "--detach", str(src), args.base])
        base = held / f"{args.bench}.base"
        shutil.copy2(build_bench(args, src, env), base)
        run(["git", "checkout", "--quiet", "--detach", head], cwd=src)
        if changes:
            patch = held / "tree.patch"
            patch.write_bytes(changes)
            run(["git", "apply", "--binary", str(patch)], cwd=src)
        for path in filter(None, untracked.split("\0")):
            (src / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / path, src / path, follow_symlinks=False)
        tree = held / f"{args.bench}.tree"
        shutil.copy2(build_bench(args, src, env), tree)
    finally:
        subprocess.run([*git, "worktree", "remove", "--force", str(src)], check=False)
        subprocess.run([*git, "worktree", "prune"], check=False)
    return base, tree


def executables(
    args: argparse.Namespace, root: Path, held: Path, env: dict[str, str]
) -> tuple[Path | None, Path]:
    """Return the base executable, None when there's none, and the head executable."""
    if args.exe or args.against:
        if not (args.exe and args.against):
            sys.exit("--exe and --against come together")
        return args.exe, args.against
    if args.base:
        return build_pair(args, root, held, env)
    tree = held / f"{args.bench}.tree"
    shutil.copy2(build_bench(args, root, env), tree)
    return None, tree


def bench_command(
    exe: Path, root: Path, home: Path, tool: str, args: argparse.Namespace
) -> list[str]:
    """The command that runs `exe` under `tool` into the Gungraun `home`."""
    cmd = [
        str(exe),
        "--bench",
        f"--default-tool={tool}",
        "--output-format=json",
        "--home",
        str(home),
        "--workspace-root",
        str(root),
    ]
    return [*cmd, args.filter] if args.filter else cmd


def summaries(stdout: str) -> list[dict]:
    """The JSON summaries Gungraun printed, one a bench id."""
    return [json.loads(line) for line in stdout.splitlines() if line.startswith("{")]


def key_of(summary: dict) -> str:
    """The id a summary and the inventory share: `instr::app::receiver::frame`."""
    return f"{summary['module_path']}::{summary['id']}"


def metric_of(summary: dict, tool: str, metric: str) -> dict:
    """The `metric` of the first part of the `tool` profile in a summary.

    A hybrid CPU's perf names an event per core type, as `cpu_core/instructions:u/`
    or `cpu_core/instructions/u/`, and the performance cores' count is the one read.
    """
    event, _, modifier = metric.partition(":")
    hybrid = [f"cpu_core/{metric}/", f"cpu_core/{metric}"]
    if modifier:
        hybrid += [f"cpu_core/{event}/{modifier}", f"cpu_core/{event}/{modifier}/"]
    for profile in summary["profiles"]:
        if profile["tool"] == tool:
            metrics = profile["data"]["parts"][0]["metrics"]
            for key in (metric, *hybrid):
                if key in metrics:
                    return metrics[key]
            sys.exit(f"{key_of(summary)} has no {metric}: it has {sorted(metrics)}")
    sys.exit(f"{key_of(summary)} has no {tool} profile")


def number(cell: float | dict) -> float:
    """A metric value, as a bare number or as the object that holds it in `value`."""
    return float(cell["value"] if isinstance(cell, dict) else cell)


def inventory(home: Path, bench: str) -> dict[str, dict]:
    """The bench's static rows by key: workload, control, N, B and unit of each arm."""
    text = (home / f"{bench}-inventory.jsonl").read_text(encoding="utf-8")
    rows = [json.loads(line.removeprefix("BENCH_ROW ")) for line in text.splitlines()]
    return {row["bench_key"]: row for row in rows}


def divisor(row: dict | None) -> float:
    """What a run's count divides by: N x B for a record arm, N for a batch or prepare arm."""
    if row is None:
        return 1.0
    return float(row["n"] * row["b"] if row["unit"] == "record" else row["n"])


def schedule(blocks: int) -> list[tuple[str, int]]:
    """The reads in run order, ABBA a block, numbered a side in the order each runs."""
    seen = {"a": 0, "b": 0}
    order = []
    for _ in range(blocks):
        for side in "abba":
            seen[side] += 1
            order.append((side, seen[side]))
    return order


def pct(value: float) -> str:
    """A percent change to four places, with no sign on a zero."""
    return f"{value:+.4f}%".replace("-0.0000", "+0.0000")


def spread(reads: Sequence[float]) -> float:
    """The noise floor of same-binary reads: 100 x (max - min) / median, in percent."""
    middle = statistics.median(reads)
    return 100 * (max(reads) - min(reads)) / middle if middle else 0.0


def verdicts(changes: Sequence[float], floor: float) -> tuple[str, str]:
    """The regression and win verdicts of the pair changes, which are in ABBA order.

    The first pair of each ABBA and the second pair of each ABBA are the two halves.
    A steady drift moves them apart, and halves that differ by more than the floor
    leave the row inconclusive.
    """
    first, second = changes[0::2], changes[1::2]
    if abs(statistics.median(first) - statistics.median(second)) > floor:
        return "inconclusive: drift", "inconclusive: drift"
    low, high = min(changes), max(changes)
    if high < PASS_BELOW:
        regression = "pass"
    elif low >= REWORK_FROM:
        regression = "rework or opt-in"
    elif low >= PASS_BELOW:
        regression = "owner's call"
    else:
        regression = "inconclusive"
    return regression, "win" if high < -floor else "no win"


def read_ab(
    args: argparse.Namespace, root: Path, held: Path, env: dict[str, str]
) -> dict[str, list[Pair]]:
    """Build both sides, run the reads in ABBA order and compare each pair.

    Returns:
        The pairs of each bench key, in pair order.
    """
    base, head = executables(args, root, held, env)
    if base is None:
        sys.exit("ab needs --base, or --exe and --against")
    home = held / "home"
    pin = str(min(os.sched_getaffinity(0))) if args.pin == "auto" else args.pin
    for side, count in schedule(args.blocks):
        cmd = bench_command(base if side == "a" else head, root, home, "perf", args)
        cmd.append(f"--save-baseline={side}{count}")
        print(f"read {side}{count}", file=sys.stderr)
        execute(["taskset", "-c", pin, *cmd] if pin else cmd, env)
    pairs: dict[str, list[Pair]] = {}
    unmatched: set[str] = set()
    for count in range(1, 2 * args.blocks + 1):
        cmd = bench_command(head, root, home, "perf", args)
        cmd += [f"--load-baseline=b{count}", f"--baseline=a{count}"]
        for summary in summaries(execute(cmd, env)):
            cell = metric_of(summary, "Perf", args.metric)
            if "old" not in cell["values"]:
                unmatched.add(key_of(summary))
                continue
            pairs.setdefault(key_of(summary), []).append(
                Pair(
                    number(cell["values"]["old"]),
                    number(cell["values"]["new"]),
                    float(cell["change"]["diff_pct"]),
                )
            )
    for key in unmatched:
        pairs.pop(key, None)
        print(f"{key} has no base read, so it has no row", file=sys.stderr)
    return pairs


def report_ab(
    args: argparse.Namespace, pairs: dict[str, list[Pair]], rows: dict[str, dict]
) -> None:
    """Print the change table: median and range of the pairs, the floor and the verdicts."""
    medians = {k: statistics.median(p.change for p in v) for k, v in pairs.items()}
    floors = {
        k: max(spread([p.before for p in v]), spread([p.after for p in v]), RESOLUTION)
        for k, v in pairs.items()
    }
    controls = {
        rows[k]["workload"]: k for k in pairs if k in rows and rows[k]["control"]
    }
    print(
        f"{args.bench} {args.filter or 'every arm'}, {args.metric}, "
        f"{args.blocks} ABBA blocks"
    )
    print(
        "| Arm | Per | Before | After | Change | Range | Floor | Control "
        "| Regression | Win |"
    )
    print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for key, found in pairs.items():
        row = rows.get(key)
        changes = [p.change for p in found]
        regression, win = verdicts(changes, floors[key])
        ungated = " (ungated)" if floors[key] > UNGATED_FLOOR else ""
        control = controls.get(row["workload"]) if row else None
        beside = pct(medians[control]) if control else ""
        scale = divisor(row)
        before = statistics.median(p.before for p in found) / scale
        after = statistics.median(p.after for p in found) / scale
        print(
            f"| {row['id'] if row else key} | {row['unit'] if row else 'run'} "
            f"| {before:,.1f} | {after:,.1f} | {pct(medians[key])} "
            f"| {pct(min(changes))} to {pct(max(changes))} "
            f"| {floors[key]:.4f}%{ungated} | {beside} | {regression} | {win} |"
        )
    for workload, key in controls.items():
        if abs(medians[key]) > floors[key]:
            print(
                f"\n{workload}'s control moved {pct(medians[key])}, past its floor "
                f"of {floors[key]:.4f}%: layout drift, so its rows are inconclusive."
            )
    print(
        "\nThe floor is the spread of each side's reads, 100 x (max - min) / median. "
        "No build floor was read, so a win under twice the build floor isn't confirmed."
    )


def ab(args: argparse.Namespace) -> None:
    """The `ab` verb: build both sides, read them in ABBA order and print the table."""
    root = Path(run(["git", "rev-parse", "--show-toplevel"]).strip())
    env = bench_env(root)
    with held_dir(root) as held:
        pairs = read_ab(args, root, held, env)
        report_ab(args, pairs, inventory(held / "home", args.bench))


def resolve(table: dict[str, str], text: str) -> str:
    """A name from a Callgrind file, which gives it once as `(id) name` and then as `(id)`."""
    match = NAME_ID.match(text)
    if not match:
        return text
    if match.group(2) is not None:
        table[match.group(1)] = match.group(2)
    return table.get(match.group(1), text)


def parse_callgrind(path: Path) -> tuple[Counter[str], Counter[tuple[str, int]]]:
    """Read the self cost of each function and of each source line from a Callgrind file.

    Gungraun runs Callgrind on the bench function alone, so setup is never in the
    file. The first event is Ir. A `calls=` record is followed by one line that costs
    the call, which the callee's lines count, so that line is skipped.
    """
    files: dict[str, str] = {}
    functions: dict[str, str] = {}
    by_function: Counter[str] = Counter()
    by_line: Counter[tuple[str, int]] = Counter()
    columns, line_column, last = 1, 0, [0]
    unit_file = current_file = current_function = ""
    skip = False
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if raw.startswith("positions:"):
            names = raw.split()[1:]
            columns, line_column, last = (
                len(names),
                names.index("line"),
                [0] * len(names),
            )
        elif raw.startswith("fl="):
            unit_file = current_file = resolve(files, raw[3:])
        elif raw.startswith(("fi=", "fe=")):
            current_file = resolve(files, raw[3:])
        elif raw.startswith("fn="):
            current_function = resolve(functions, raw[3:])
            current_file = unit_file
        elif raw.startswith(("cfi=", "cfl=")):
            resolve(files, raw[4:])
        elif raw.startswith("cfn="):
            resolve(functions, raw[4:])
        elif raw.startswith("calls="):
            skip = True
        elif raw and (raw[0].isdigit() or raw[0] in "+-*"):
            cells = raw.split()
            for column in range(columns):
                token = cells[column]
                if token[0] in "+-":
                    last[column] += int(token)
                elif token != "*":
                    last[column] = int(token, 0)
            if skip:
                skip = False
                continue
            cost = int(cells[columns])
            by_function[current_function] += cost
            by_line[(current_file, last[line_column])] += cost
    return by_function, by_line


def callgrind_run(
    args: argparse.Namespace,
    exe: Path,
    paths: tuple[Path, Path],
    tag: str,
    against: str,
    env: dict[str, str],
) -> dict[str, tuple[dict, Path]]:
    """Run `exe` under Gungraun's Callgrind, saved as baseline `tag`, and find each out file.

    Args:
        args: The parsed command line.
        exe: The bench executable.
        paths: The repository root and the Gungraun home.
        tag: The baseline name this run is saved as.
        against: The baseline to compare with, or empty for none.
        env: The environment of the run.

    Returns:
        Each bench key's summary and its Callgrind output file.
    """
    root, home = paths
    cmd = bench_command(exe, root, home, "callgrind", args)
    cmd.append(f"--save-baseline={tag}")
    if against:
        cmd.append(f"--baseline={against}")
    print(f"callgrind {tag}", file=sys.stderr)
    found = {}
    for summary in summaries(execute(cmd, env)):
        out = Path(summary["project_root"]) / summary["output_dir"]
        name = f"callgrind.{summary['function_name']}.{summary['id']}.out.base@{tag}"
        if not (out / name).exists():
            sys.exit(f"no Callgrind file {name} under {out}")
        found[key_of(summary)] = (summary, out / name)
    return found


def table(headers: list[str], rows: list[list[str]]) -> None:
    """Print `rows` under `headers` as a markdown table."""
    print("| " + " | ".join(headers) + " |")
    print("|" + " --- |" * len(headers))
    for row in rows:
        print("| " + " | ".join(row) + " |")


def shorten(path: str, root: Path) -> str:
    """A source path without the directory the build ran in."""
    return SOURCE_ROOT.sub("", path).removeprefix(f"{root}/")


def function_costs(costs: Counter[str], scale: float) -> defaultdict[str, float]:
    """The cost of each function for one operation, a symbol's hash cut so two builds meet."""
    merged: defaultdict[str, float] = defaultdict(float)
    for name, cost in costs.items():
        merged[SYMBOL_HASH.sub("", name)] += cost / scale
    return merged


def missing_arms(runs: dict[str, dict[str, tuple[dict, Path]]]) -> list[str]:
    """The arms the newest build runs that an older build lacks, such as one the head adds."""
    tags = list(runs)
    return [key for key in runs[tags[-1]] if any(key not in runs[t] for t in tags)]


def report_callgrind(
    args: argparse.Namespace,
    runs: dict[str, dict[str, tuple[dict, Path]]],
    rows: dict[str, dict],
    root: Path,
) -> None:
    """Print each arm's cost by function, base against head, and its heaviest lines."""
    tags = list(runs)
    last = tags[-1]
    print(
        "Callgrind runs under Valgrind's CPUID, so a runtime-dispatched kernel takes "
        "another branch than under perf. These counts attribute cost, and never enter "
        "a table beside perf counts."
    )
    missing = set(missing_arms(runs))
    for key, (head_summary, _) in runs[last].items():
        if key in missing:
            print(f"\n### {key}: not in every build, so it has no comparison")
            continue
        row = rows.get(key)
        scale = divisor(row)
        parsed = {tag: parse_callgrind(runs[tag][key][1]) for tag in tags}
        print(
            f"\n### {row['id'] if row else key}, instructions a {row['unit'] if row else 'run'}"
        )
        by_name = {tag: function_costs(parsed[tag][0], scale) for tag in tags}
        for tag in tags:
            counted = number(
                metric_of(runs[tag][key][0], "Callgrind", "Ir")["values"]["new"]
            )
            total = sum(parsed[tag][0].values())
            if abs(total - counted) > 0.005 * counted:
                print(
                    f"{tag}: out file {total:,} against Gungraun's {counted:,.0f}",
                    file=sys.stderr,
                )
            print(f"- {tag}: {total / scale:,.1f}")
        change = metric_of(head_summary, "Callgrind", "Ir").get("change")
        if change:
            print(f"- Gungraun's change in Ir: {pct(float(change['diff_pct']))}")
        names = set().union(*by_name.values())
        first = tags[0]
        ranked = sorted(
            names,
            key=lambda n: (
                -round(abs(by_name[last][n] - by_name[first][n]), 1),
                -max(by_name[t][n] for t in tags),
            ),
        )
        shown = ranked[: args.top]
        print()
        if len(tags) == 1:
            table(
                ["Function", first],
                [[n[:140], f"{by_name[first][n]:,.1f}"] for n in shown],
            )
        else:
            table(
                ["Function", *tags, "Change"],
                [
                    [n[:140]]
                    + [f"{by_name[t][n]:,.1f}" for t in tags]
                    + [f"{by_name[last][n] - by_name[first][n]:+,.1f}"]
                    for n in shown
                ],
            )
        lines = sorted(parsed[last][1].items(), key=lambda item: -item[1])[: args.lines]
        print()
        table(
            [f"Line, {last}", "Instructions"],
            [[f"{shorten(f, root)}:{n}", f"{c / scale:,.1f}"] for (f, n), c in lines],
        )


def callgrind(args: argparse.Namespace) -> None:
    """The `callgrind` verb: run the bench under Callgrind and print where the cost sits."""
    root = Path(run(["git", "rev-parse", "--show-toplevel"]).strip())
    env = bench_env(root)
    # Line tables add no code, and they give the per-line rows their source lines.
    env["CARGO_PROFILE_BENCH_DEBUG"] = "line-tables-only"
    with held_dir(root) as held:
        base, head = executables(args, root, held, env)
        home = held / "home"
        runs = {}
        if base:
            runs["base"] = callgrind_run(args, base, (root, home), "base", "", env)
        against = "base" if base else ""
        runs["head"] = callgrind_run(args, head, (root, home), "head", against, env)
        report_callgrind(args, runs, inventory(home, args.bench), root)


def main() -> None:
    """Parse the command line and run the verb."""
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--package", default="grippo-bench")
    common.add_argument("--bench", default="instr")
    common.add_argument("--features", default="", help="cargo features of the build")
    common.add_argument(
        "--filter",
        default="",
        help="a Gungraun wildcard on the module path, as in 'instr::app::receiver::*'",
    )
    common.add_argument(
        "--base",
        default="",
        help="a revision to build as the base, the working tree being the head",
    )
    common.add_argument("--exe", type=Path, help="a built bench as the base")
    common.add_argument("--against", type=Path, help="a built bench as the head")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    verbs = parser.add_subparsers(dest="verb", required=True)
    first = verbs.add_parser(
        "ab", parents=[common], help="the base against the head, in ABBA order"
    )
    first.add_argument(
        "--blocks", type=int, default=3, help="ABBA blocks, six reads a side at 3"
    )
    first.add_argument(
        "--pin",
        default="auto",
        help="a CPU to pin the runs to, auto for the lowest allowed, empty for none",
    )
    first.add_argument("--metric", default="instructions:u", help="the perf metric")
    first.set_defaults(run=ab)
    second = verbs.add_parser(
        "callgrind", parents=[common], help="where an arm's cost sits"
    )
    second.add_argument("--top", type=int, default=12, help="functions to print")
    second.add_argument("--lines", type=int, default=20, help="lines to print")
    second.set_defaults(run=callgrind)
    args = parser.parse_args()
    if args.verb == "ab" and args.blocks < 1:
        parser.error("--blocks is at least 1")
    # A stopped job still runs the `finally` that removes its worktree.
    for name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda num, _: sys.exit(128 + num))
    args.run(args)


if __name__ == "__main__":
    main()
