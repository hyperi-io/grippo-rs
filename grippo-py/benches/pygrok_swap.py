#  Project:   grippo
#  File:      grippo-py/benches/pygrok_swap.py
#  Purpose:   Time grippo.pygrok against pygrok 1.0.0, pattern by pattern
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Time each `Grok` of `grippo.pygrok` against pygrok's own, over the committed logs. The
made-up ones of LogTriage are left out.

A row's lines are the ones its pattern matches, or for a `no match` row the ones it
doesn't. Every answer of the two is compared before a row is timed, and one that isn't
the same stops the run. The two take turns, `--reps` passes each, as in how_fast.py.

    uv run --no-project --with dist/grippo-*.whl --with pygrok==1.0.0 \\
        python benches/pygrok_swap.py --pin
"""

import argparse
import os
import warnings
from collections.abc import Callable, Sequence
from operator import attrgetter
from typing import Any

import regex
from grippo import pygrok as ours
from grippo._pygrok_native import _scanners, compiled
from grippo._pygrok_read import defaults
from how_fast import CORPUS, Row, answered, instruction_counter, measure

with warnings.catch_warnings():
    # pygrok's source has an invalid escape sequence.
    warnings.simplefilter("ignore")
    import pygrok as theirs

HEADER = (
    r"%{SYSLOGTIMESTAMP:time} %{HOSTNAME:host} %{DATA:program}(?:\[%{POSINT:pid:int}\])?: "
    "%{GREEDYDATA:message}"
)
MATCHES = [
    ("syslog", "%{SYSLOGLINE}"),
    ("syslog", "%{SYSLOGBASE} %{GREEDYDATA:message}"),
    ("syslog", HEADER),
    ("syslog", f"^{HEADER}$"),
    ("access", "%{COMBINEDAPACHELOG}"),
    ("access", "^%{COMBINEDAPACHELOG}$"),
    ("access", "%{COMMONAPACHELOG}"),
    ("access", "%{QS:request} %{NUMBER:status:int} %{NUMBER:bytes:int}"),
    ("syslog", "%{IP:ip} %{WORD:word}"),
    ("syslog", "%{IP:ip}"),
    ("syslog", "%{WORD:word} %{WORD:word}"),
]
MISSES = [
    ("syslog", "%{COMBINEDAPACHELOG}"),
    ("syslog", "%{IP:ip}"),
    ("access", "%{SYSLOGLINE}"),
    ("syslog", "%{CISCOFW106023}"),
]
MADE = ["%{SYSLOGLINE}", "%{COMBINEDAPACHELOG}", "%{IP:ip}"]


def row(
    case: str,
    pattern: str,
    items: Sequence[str],
    mine: Callable[[str], Any],
    other: Callable[[str], Any],
    norm: Callable[[Any], Any],
) -> Row:
    """Return the row that gives each of `items` to `mine` and to pygrok's `other`."""
    engine = "regex" if ours.Grok(pattern)._matcher is None else "grippo"
    return Row(engine, case, pattern, "", items, len(items), mine, other, norm, norm)


def first(pattern: str) -> ours.Grok:
    """Return grippo's `Grok` with nothing kept from an earlier one."""
    for kept in (compiled, _scanners, defaults):
        kept.cache_clear()
    return ours.Grok(pattern)


def theirs_first(pattern: str) -> Any:
    """Return pygrok's `Grok` with nothing kept in `regex`'s own cache."""
    regex.purge()
    return theirs.Grok(pattern)


def lines(tag: str) -> list[str]:
    """Return the committed records tagged `tag`, less the made-up ones."""
    files = CORPUS.committed_files([tag])
    kept = [each for each in files if not each.key.startswith("logtriage/")]
    return [text for each in kept for text in each.texts()]


def rows() -> list[Row]:
    """Return the rows that match, the rows that don't, then the constructor's."""
    logs = {tag: lines(tag) for tag in ("syslog", "access")}
    found = []
    for hit, each in ((True, MATCHES), (False, MISSES)):
        for kind, pattern in each:
            mine, other = ours.Grok(pattern).match, theirs.Grok(pattern).match
            took = [line for line in logs[kind] if (other(line) is not None) is hit]
            case = kind if hit else f"{kind}, no match"
            found.append(
                row(case, pattern, took[:: len(took) // 4000 + 1], mine, other, repr)
            )
    for pattern in MADE:
        norm = attrgetter("regex_obj.pattern")
        for case, mine, other in (
            ("first constructor", first, theirs_first),
            ("later constructor", ours.Grok, theirs.Grok),
        ):
            found.append(row(case, pattern, [pattern], mine, other, norm))
    return found


def main() -> None:
    """Print a line of Markdown for each row."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reps", type=int, default=21, help="passes a side")
    parser.add_argument(
        "--pin", action="store_true", help="run on the lowest CPU this process may use"
    )
    parser.add_argument("--only", default="", help="run the rows holding this text")
    args = parser.parse_args()
    if args.pin:
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    counted = instruction_counter()
    print("| Pattern | Lines | Runs on | pygrok | grippo.pygrok | Ratio | Range |")
    print("| --- | --- | --- | ---: | ---: | ---: | --- |")
    for each in rows():
        if args.only not in f"{each.case} {each.grippo_call}":
            continue
        if not each.items:
            raise SystemExit(f"no line for {each.grippo_call}")
        took = measure(each, answered(each), args.reps, counted)
        print(
            f"| `{each.grippo_call}` | {each.count} {each.case} | {each.job} "
            f"| {took.stdlib_ns:,.0f} ns | {took.grippo_ns:,.0f} ns | {took.ratio:.2f} "
            f"| {took.ratios[0]:.2f} to {took.ratios[-1]:.2f} |",
            flush=True,
        )


if __name__ == "__main__":
    main()
