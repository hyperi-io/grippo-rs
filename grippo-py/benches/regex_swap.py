#  Project:   grippo
#  File:      grippo-py/benches/regex_swap.py
#  Purpose:   Time `from grippo import regex` against the `regex` package
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Time each call of `grippo.regex` against the same call of the `regex` package.

The first rows run common patterns over log lines of the committed corpus, and the rest
run each kind of scripts/py_re_kinds.json over texts of 4 to 256 characters. The two
modules take turns, and a row holds the lowest time of each. It exits with 1 where
grippo's is over `--most` times `regex`'s.
"""

import argparse
import json
import sys
import time
from collections.abc import Callable, Iterator, Sequence
from importlib import metadata
from pathlib import Path
from typing import Any

import regex
from grippo import _grippo
from grippo import regex as ours

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT.parent / "scripts")]
from _regex_lines import corpus_lines
from py_re_check import KINDS, texts_of

PATTERNS = {
    "IPv4": r"\b\d{1,3}(?:\.\d{1,3}){3}\b",
    "key=value": r"(\w+)=(\S+)",
    "level": r"\b(ERROR|WARN|INFO|DEBUG)\b",
    "timestamp": r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}",
    "user": r"user[= ](\S+)",
    "call": r"[A-Za-z_][A-Za-z0-9_]*\(\)",
    "first three": r"^(\S+)\s+(\S+)\s+(\S+)",
    "path": r"/(?:[\w.-]+/)*[\w.-]+",
    "words": "GET|POST|DELETE",
    "number": "[0-9]+",
}
CALLS: dict[str, Callable[[Any, Any], Any]] = {
    "search": lambda p, t: p.search(t),
    "findall": lambda p, t: p.findall(t),
    "match": lambda p, t: p.match(t),
    "fullmatch": lambda p, t: p.fullmatch(t),
    "finditer": lambda p, t: [m[0] for m in p.finditer(t)],
    "split": lambda p, t: p.split(t),
    "sub": lambda p, t: p.sub("-", t),
}
# Each hands the call over where grippo runs the pattern, or compiles, so `--most` leaves it out.
OTHER: dict[str, Callable[[Any, Any], Any]] = {
    "overlapped": lambda p, t: p.findall(t, overlapped=True),
    "partial": lambda p, t: p.search(t, partial=True),
}
Row = tuple[str, str, Callable[[Any], Any], Callable[[Any], Any], Sequence[str]]


def bound(call: Callable[[Any, Any], Any], on: Any) -> Callable[[Any], Any]:
    return lambda text: call(on, text)


def cold(module: Any, pattern: str) -> Callable[[Any], Any]:
    def compile_cold(_text: object) -> Any:
        module.purge()
        return module.compile(pattern)

    return compile_cold


def rows(lines: Sequence[str]) -> Iterator[Row]:
    """Yield the name, the call and its two sides, and the texts of each row."""
    for name, pattern in PATTERNS.items():
        both = [module.compile(pattern) for module in (regex, ours)]
        for call, run in (CALLS | OTHER).items():
            yield name, call, bound(run, both[0]), bound(run, both[1]), lines
        yield (
            name,
            "regex.search",
            lambda t, p=pattern: regex.search(p, t),
            lambda t, p=pattern: ours.search(p, t),
            lines,
        )
        yield name, "compile", cold(regex, pattern), cold(ours, pattern), [""] * 20
    table = json.loads(KINDS.read_text(encoding="utf-8"))
    lengths = table["rule"]["lengths"]
    for kind in table["kinds"]:
        pattern = kind["pattern"]
        both = [module.compile(pattern) for module in (regex, ours)]
        for call, run in CALLS.items():
            like = call if call in ("match", "fullmatch") else "search"
            for text, subjects in texts_of(like, kind, lengths):
                for subject in dict.fromkeys(subjects):
                    name = f"{pattern}  {text} {len(subject)}"
                    texts = [subject] * 400
                    yield name, call, bound(run, both[0]), bound(run, both[1]), texts


def timed(
    theirs: Callable[[Any], Any],
    mine: Callable[[Any], Any],
    texts: Sequence[str],
    turns: int,
) -> list[float]:
    """Return the lowest nanoseconds a text of each side, over `turns` turns."""
    least = [float("inf")] * 2
    for turn in range(turns):
        for side in (0, 1) if turn % 2 else (1, 0):
            run = (theirs, mine)[side]
            start = time.perf_counter_ns()
            for text in texts:
                run(text)
            least[side] = min(least[side], time.perf_counter_ns() - start)
    return [ns / len(texts) for ns in least]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--turns", type=int, default=15)
    parser.add_argument("--most", type=float, default=1.03)
    parser.add_argument("--all", action="store_true", help="print every row")
    args = parser.parse_args()
    lines = corpus_lines()
    print(
        f"regex {metadata.version('regex')}, Python {sys.version.split()[0]},"
        f" {len(lines)} lines, {sum(map(len, lines)) // len(lines)} characters each"
    )
    print(f"{'regex ns':>9}{'grippo ns':>11}{'times':>7}")
    slow, count, ratios = 0, 0, []
    for name, call, theirs, mine, texts in rows(lines):
        cost = timed(theirs, mine, texts, args.turns)
        judged = call not in OTHER and call != "compile"
        if judged and cost[1] > cost[0] * args.most:
            # A busy host slows either side of a row, so a slow one is timed again.
            cost = timed(theirs, mine, texts, 4 * args.turns)
        lost = judged and cost[1] > cost[0] * args.most
        slow += lost
        count += 1
        ratios.append(cost[0] / cost[1])
        if lost or args.all or name in PATTERNS:
            took = type(ours.compile(PATTERNS.get(name, name.split("  ")[0])))
            on = "grippo" if took is _grippo._RegexPattern else "regex"
            mark = "  slower" if lost else ""
            print(
                f"{cost[0]:9.0f}{cost[1]:11.0f}{ratios[-1]:7.2f}"
                f"  {name}, {call}, on {on}{mark}"
            )
    ratios.sort()
    print(f"{slow} of {count} rows slower, median {ratios[count // 2]:.2f} times")
    return 1 if slow else 0


if __name__ == "__main__":
    sys.exit(main())
