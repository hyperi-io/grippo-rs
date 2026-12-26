#!/usr/bin/env python3
#  Project:   grippo
#  File:      grippo-py/benches/readers.py
#  Purpose:   grippo-py's readers against what a developer writes today
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Read values of real corpus text by grippo and by the standard library.

`readers.py list` prints the arms, each `CASE-SIDE`, and `readers.py ARM N` runs
one over N values. `scripts/scores.py bench` counts them for docs/data/scores.tsv.

A field name is the field's scan at the place its value starts in a line, against
`re` on the field's own regex, lookarounds and all. `space` and `vars` read 100
characters, `pairs` a line of `key=value` and the rest a value alone. The rivals alone
pick the texts, so one grippo reads another way stops the run. Every text holds a value,
so a miss isn't timed here. Each `vars` text has a reference that takes a value, and a
case that changes none of its texts stops the run. Every side is called through one
lambda.
"""

import ipaddress
import re
import string
import sys
import urllib.parse
import uuid
from collections.abc import Callable
from pathlib import Path

from grippo import FIELDS, convert, format, text, uri

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
import _corpus

FIELD_CASES = (
    "NOTSPACE",
    "WORD",
    "NUMBER",
    "IPV4",
    "HOSTNAME",
    "MAC",
    "UUID",
    "QUOTEDSTRING",
    "LOGLEVEL",
    "TIMESTAMP_ISO8601",
    "URIPATH",
    "UNIXPATH",
    "EMAILADDRESS",
)
TAGS = [
    "syslog",
    "access",
    "audit-json",
    "text",
    "yaml",
    "kv",
    "cef",
    "commands",
    "emails",
    "uri",
]
VALUES = 256
LINK = re.compile(r"https?://[^\s\"'<>)]+")
SPACES = re.compile(r"\s+")
NAME = re.compile(r'"((?:[A-Z][a-z]+){2,})"')
HEAD = re.compile(r"([A-Z]+)([A-Z][a-z])")
TAIL = re.compile(r"([a-z0-9])([A-Z])")
PAIR = re.compile(r'([\w.-]+)=(?:"([^"]*)"|([^\s"]*))')
# A line `PAIR` misreads: it ends a pair with a comma, quotes one with `'` or escapes.
OTHER_PAIRS = re.compile(r"""['\\]|",""")
PLAIN = re.compile(r"\$\{?([A-Za-z_]\w*)", re.ASCII)
REGION = "ap-southeast-2"
# The cases whose answer is their text written another way.
REWRITES = ("space", "names", "vars")

Place = tuple[str, int]


def records(tags: list[str]) -> list[str]:
    """Return the records of the committed corpus files with any of `tags`."""
    return [t for file in _corpus.committed_files(tags) for t in file.texts()]


def lines() -> list[str]:
    """Return the lines the field cases read."""
    found = [line for t in records(TAGS) for line in t.splitlines()]
    return [line for line in found if len(line) < 4096]


def cut(whole: str) -> list[Place]:
    """Return texts of 100 characters cut from `whole`, one after another."""
    return [(whole[i : i + 100], 0) for i in range(0, 100 * VALUES, 100)]


def pattern(name: str) -> re.Pattern[str]:
    """Return a field's regex as `re` spells it."""
    return re.compile(FIELDS[name].regex.replace(r"\p{L}\p{M}\p{Nd}_", r"\w"))


def places(name: str) -> list[Place]:
    """Return places where `re` finds the field, no value twice."""
    out: dict[str, Place] = {}
    for line in lines():
        for hit in pattern(name).finditer(line):
            if hit[0] and hit[0] not in out:
                out[hit[0]] = (line, hit.start())
                break
        if len(out) == VALUES:
            break
    return list(out.values())


def values(name: str) -> list[Place]:
    """Return the values alone, as `re` takes them."""
    match = pattern(name).match
    return [(hit[0], 0) for place in places(name) if (hit := match(*place))]


def field_sides(name: str) -> dict[str, Callable[[str, int], object]]:
    """Return a field's two sides, each giving where the value ends."""
    match, scan = pattern(name).match, FIELDS[name].scan
    return {
        "grippo": lambda line, at: scan(line, at),
        "re": lambda line, at: m.end() if (m := match(line, at)) else None,
    }


def reads(read: Callable[[str], object], value: str) -> bool:
    """Return False for a value the side refuses."""
    try:
        read(value)
    except ValueError:
        return False
    return True


def sides(case: str) -> tuple[list[Place], dict[str, Callable[[str, int], object]]]:
    """Return a case's values and its sides, grippo's first."""
    if case in FIELD_CASES:
        return places(case), field_sides(case)
    if case == "int":
        read = {"grippo": convert.parse_int, "int": int}
        # grippo gives a 64-bit integer.
        found = [(t, at) for t, at in values("INT") if -(2**63) <= int(t) < 2**63]
    elif case == "ip":
        read = {
            "grippo": lambda t: convert.parse_ip(t).text,
            "ipaddress": lambda t: ipaddress.ip_address(t) and t,
        }
        found = values("IPV4")
    elif case == "uuid":
        whole = FIELDS["UUID"].fullmatch
        spelt = pattern("UUID").fullmatch
        read = {
            "grippo": lambda t: whole(t),
            "uuid": lambda t: uuid.UUID(t) is not None,
            "re": lambda t: spelt(t) is not None,
        }
        found = values("UUID")
    elif case == "uri":
        links = sorted({hit for line in lines() for hit in LINK.findall(line)})
        found = [(link, 0) for link in links[:: -(-len(links) // VALUES)]]
        read = {
            "grippo": lambda t: uri.split(t).path,
            "urlsplit": lambda t: urllib.parse.urlsplit(t).path,
        }
    elif case == "space":
        found = cut("\n".join(records(["prose"])))
        read = {
            "grippo": lambda t: text.collapse_whitespace(t),
            "join": lambda t: " ".join(t.split()),
            "re": lambda t: SPACES.sub(" ", t).strip(),
        }
    elif case == "names":
        named = {m for t in records(["audit-json"]) for m in NAME.findall(t)}
        found = [(name, 0) for name in sorted(named)[:VALUES]]
        read = {
            "grippo": lambda t: text.to_snake_case(t),
            "re": lambda t: TAIL.sub(r"\1_\2", HEAD.sub(r"\1_\2", t)).lower(),
        }
    elif case == "pairs":
        read = {
            "grippo": lambda t: format.kv_pairs(t),
            "re": lambda t: [(k, q or v) for k, q, v in PAIR.findall(t)],
        }
        logs = [line for t in records(["kv"]) for line in t.splitlines()]
        found = [
            (line, 0)
            for line in logs
            if read["re"](line) and not OTHER_PAIRS.search(line)
        ]
        found = found[:: -(-len(found) // VALUES)]
    elif case == "vars":
        whole = "\n".join(records(["env-templates"]))
        env = dict.fromkeys(PLAIN.findall(whole), REGION)
        read = {
            "grippo": lambda t: text.expand_vars(t, env.get),
            "Template": lambda t: string.Template(t).safe_substitute(env),
        }
        starts = [max(hit.start() - 33, 0) for hit in PLAIN.finditer(whole)]
        texts = [whole[at : at + 100] for at in starts]
        found = [(t, 0) for t in texts if REGION in read["Template"](t)]
    else:
        raise ValueError(f"no case {case}")
    rivals = [f for side, f in read.items() if side != "grippo"]
    found = [place for place in found if all(reads(f, place[0]) for f in rivals)]
    return found, {side: lambda t, _, f=f: f(t) for side, f in read.items()}


def main() -> None:
    """Print the arms, or run one."""
    cases = (
        *FIELD_CASES,
        "int",
        "ip",
        "uuid",
        "uri",
        "space",
        "names",
        "vars",
        "pairs",
    )
    if sys.argv[1] == "list":
        for case in cases:
            for side in sides(case)[1]:
                print(f"{case}-{side}")
        return
    case, _, side = sys.argv[1].partition("-")
    found, read = sides(case)
    if len(found) < 16:
        raise SystemExit(f"{case} has {len(found)} values")
    worked = 0
    for line, at in found:
        answers = {str(f(line, at)) for f in read.values()}
        if len(answers) != 1:
            raise SystemExit(f"{case} reads {line!r} at {at} as {answers}")
        worked += answers.isdisjoint({"None", "False", "[]", ""}) and (
            case not in REWRITES or answers != {line}
        )
    if not worked:
        raise SystemExit(f"{case} finds nothing in its {len(found)} values")
    run = read[side]
    for i in range(int(sys.argv[2])):
        run(*found[i % len(found)])


if __name__ == "__main__":
    main()
