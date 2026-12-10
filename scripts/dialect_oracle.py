#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/dialect_oracle.py
# Purpose:   Run a dialect's own regex engine and write its answers for grippo's tests
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Write the answers a dialect's own regex engine gives, for grippo's tests.

`corpus` rewrites the committed fixture from the real-pattern corpus, and with
`--check` fails instead when the engine now answers differently. `random`
writes answers for seeded random patterns to a file the tests read through
the environment variable named in ENGINES. Java runs in the image pinned below
by digest, through `docker` or the command `--docker` names. PCRE2, JavaScript
and the three replacement forms run the engines on the PATH: pcre2test, node,
CPython and GNU sed, each of which writes its version into the fixture.

    scripts/dialect_oracle.py java corpus
    scripts/dialect_oracle.py pcre2 corpus --check
    scripts/dialect_oracle.py js random --count 2000 --seed 7 --out js-random.jsonl
    GRIPPO_DIALECT_JS_FIXTURE=js-random.jsonl \\
        cargo nextest run --all-features -E 'test(js_oracle)'
"""

import argparse
import base64
import difflib
import json
import os
import random
import re
import shlex
import subprocess
import sys
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "dialect"

# Each dialect's engine: the fixture it writes, the environment variable the
# tests read a random fixture from, and for Java the pinned image and source.
ENGINES = {
    "java": {
        "image": "eclipse-temurin:25.0.5.1_2-jdk-jammy@sha256:"
        "43d6f1775a0660b561c1c42edfdf8538a89672a040961acb3730c3ccc53c53de",
        "source": FIXTURES / "JavaOracle.java",
        "fixture": FIXTURES / "java.jsonl",
        "run": 'read -r src; echo "$src" | base64 -d > /tmp/JavaOracle.java; '
        'exec java -Xss8m /tmp/JavaOracle.java "$@"',
    },
    "pcre2": {"fixture": FIXTURES / "pcre2.jsonl"},
    "pcre2-possess": {"fixture": FIXTURES / "pcre2_possess.jsonl"},
    "pcre2-possessive": {"fixture": FIXTURES / "possessive_pcre2.jsonl"},
    "java-possessive": {"fixture": FIXTURES / "possessive_java.jsonl"},
    "python-possessive": {"fixture": FIXTURES / "possessive_python.jsonl"},
    "pcre2-casefold": {"fixture": FIXTURES / "casefold_pcre2.jsonl"},
    "js-casefold": {"fixture": FIXTURES / "casefold_js.jsonl"},
    "js": {"fixture": FIXTURES / "js.jsonl"},
    "python": {"fixture": FIXTURES / "python.jsonl"},
    "python-multiline": {"fixture": FIXTURES / "python_multiline.jsonl"},
    "replace-js": {"fixture": FIXTURES / "replace_js.jsonl"},
    "replace-python": {"fixture": FIXTURES / "replace_python.jsonl"},
    "replace-sed": {"fixture": FIXTURES / "replace_sed.jsonl"},
}

# Text each pattern runs over. None holds a backslash before `x{`, which
# pcre2test's output can't tell from an escape.
HAYS = [
    "user.name+tag@example.com",
    "https://user:pass@www.example.org:8080/path/to/file.html?q=1&r=2#frag",
    "2026-12-02T17:01:06+11:00 INFO started v1.2.3-rc.1+build.5",
    "Foo\\Bar\\Baz::method() in /var/www/html/index.php on line 42",
    "camelCaseIdentifier snake_case_name kebab-case-name PascalCase",
    '<div class="a b" id=x>Hello, <b>world</b>!</div>\n',
    "  \tleading and trailing space  \t",
    "line one\nline two\r\nline three\n\nlast",
    "Gr\u00fc\u00dfe, \u0395\u03bb\u03bb\u03ac\u03b4\u03b1! \u0663\u0664 \u00e9t\u00e9",
    "K\u212a s\u017f \u00c5\u212b \u01c5\u01c4\u01c6 \u1e9e\u00df \u00b5\u03bc",
    "\ufeff\u00a0x\u2003y\u2028z\u2029w\u0085v\u180e",
    "emoji \U0001f600 and \U0001d11e clef \U00010400\U00010428 deseret",
    "192.168.0.1 10.0.0.255 256.1.1.1 ::1 fe80::1%eth0",
    "price: $1,234.50 (USD) 99% off -- 3.14159e10",
    "key1=value1; key2 = \"quoted value\"; key3='single'",
    "a\n",
    "abc\r\n",
    "\n",
    "foo.bar-baz_qux 123abc ABC_def",
    "((a)(b))[c]{d}",
    "aaa bbb aaab abab abba",
    "The quick brown fox jumps over the lazy dog 0123456789",
    "AbC dEf GhI",
    "tab\tseparated\tvalues\tend",
    "%{WORD}:%{NUMBER} \\d+ \\w \\\\",
    "x",
    "ab",
]

# The text a Python pattern also runs over: combining marks, numeric characters
# that \w takes, the dotless and dotted i, and the controls \s takes.
PYTHON_HAYS = [
    *HAYS,
    "a\u0301b \u00b2\u2460 \x1c\x1f \u0131\u0130Ii \u01c5\u01c6",
    "\u00e9\u00c9 \u03a3\u03c3\u03c2 \u1e9e\u00df \u212a\u017f",
]

# Possessive repeats X{2}+, PCRE2's (?>X{2}) but (?>(?>X){2}) in Java and CPython.
POSSESSIVE_OPERANDS = [
    "(?:aa|a)", "(?:a|aa)", "(?:a+)", "(?:a{2,})", "(?:ab|a)", "(aa|a)",
    "(?:b|[^a-z]{2,})",
]  # fmt: skip
POSSESSIVE_QUANTIFIERS = ["{2}+", "{3}+", "{2,}+", "{2,3}+", "{1,2}+", "*+", "++", "?+"]
POSSESSIVE_EXTRA = [
    "x(?:aa|a){2}+",
    "(?:(?:aa|a){2}+b){2}+",
    "\\BK*(?m:[a\\]b]{2,}x|(?s:b|[^a-z]{2,}){2}+\\r?[^\\W\\d])",
]
# Start-anchored class patterns, and lines that open on a character outside
# ASCII that Unicode folds to an ASCII letter: U+017F to s, U+212A to k.
CASEFOLD_ROWS = {
    "pcre2": [
        ("", "^[a-zA-Z]:"), ("", "^/[a-zA-Z]:/"), ("", "^[a-zA-Z]:/"),
        ("", "^/[a-zA-Z]:"), ("", "^[A-Z]{2}"), ("i", "^[A-Z]:[/\\\\]"),
        ("", "^[A-Za-z]:\\\\"), ("", "^\\d"), ("", "^[0-7]"),
        ("i", "^[A-Z]{2}"), ("i", "^[a-z]:"), ("i", "^sk"),
    ],
    "js": [("i", "/^ene/i"), ("i", "/^gru/i"), ("i", "/^[a-z]{2}/i"), ("i", "/^sk/i")],
}  # fmt: skip
CASEFOLD_HAYS = [
    "\u017f:/x", "\u212a:/x", "/\u017f:/x", "/\u212a:", "\u017f\u212a", "\u212aene",
    "\u017fgru", "s:/x", "K:\\x", "SK", "ENE", "gRU", "\u0660x", "7x",
]  # fmt: skip
POSSESSIVE_HAYS = [
    "a", "aa", "aab", "aaab", "aaaab", "aaaaab", "aaaaaab", "ab", "abab", "aabaab",
    "bab", "xaa xaaa", "AA 12a", " K42Ka\u2000", "!\r\u03b1 A\r\nk\u00b2b\x1f",
]  # fmt: skip

# Random patterns are built from these. Constructs the dialects read come up
# most, so most patterns get far enough to be compared, and a few the dialect
# refuses come up now and then so refusals get checked too.
COMMON_ATOMS = [
    "a", "b", "k", "K", "s", "x", "1", "_", "-", " ", "\\.", "\\-", "\\\\", "\\/",
    "\\d", "\\D", "\\w", "\\W", "\\s", "\\S", "\\t", "\\n", "\\r", "\\x41", ".", ".",
    ".", "[abc]", "[^a-z]", "[\\d.]", "[\\w-]", "[]a]", "[a-]", "[\\x41-\\x5a]",
    "[^\\s]", "\u00e9", "\u212a", "\u017f",
]  # fmt: skip
PCRE2_ATOMS = [
    "\\h", "\\H", "\\v", "\\V", "\\N", "\\R", "\\e", "\\x{e9}", "\\0101", "\\cA",
    "\\Q.*\\E", "(?i)", "(?s)", "(?m)", "(?-i)", "\\p{L}", "\\p{Lu}", "\\P{Nd}",
    "\\p{Greek}", "\\pL", "\\p{L&}", "\\p{Any}", "[[:alpha:]]", "[[:^digit:]]",
    "[[:upper:]]", "[\\x{e9}-\\x{ff}]", "[a\\Q-]\\E]", "\\b", "\\B",
]  # fmt: skip
PCRE2_REFUSED = [
    "\\G", "\\K", "\\X", "\\C", "(?|a|b)", "(*UTF)", "(?R)", "(?1)", "(?(1)a|b)",
    "\\g<1>", "(?U)", "(?J)", "{,3}", "\\u0041", "[[:<:]]", "\\o{101}x", "[\\d-z]",
]  # fmt: skip
JS_ATOMS = [
    "\\f", "\\v", "\\0", "\\cJ", "\\u00e9", "[\\u00e9-\\u00ff]", "[\\b]", "\\b",
    "\\B", "\\$", "\\(",
]  # fmt: skip
JS_U_ATOMS = [
    "\\u{1F600}", "\\p{L}", "\\p{Lu}", "\\P{Nd}", "\\p{Script=Greek}", "\\p{ASCII}",
    "[\\p{L}\\d]",
]  # fmt: skip
JS_REFUSED = [
    "\\1", "(?<n>a)\\k<n>", "\\k<n>", "(?i:a)", "\\-", "\\a", "\\p{Foo}", "{",
    "a{,2}", "[a-\\d]",
]  # fmt: skip
PYTHON_ATOMS = [
    "\\a", "\\f", "\\v", "\\0", "\\101", "\\u00e9", "\\U0001F600", "\\A", "\\Z", "\\z",
    "[\\W\\d]", "[^\\W\\d]", "[\\u00e0-\\u00ff]", "[a\\]b]", "(?#c)", "\\b", "\\B",
    "\\1",
    "[\\x41-\\x5a]", "\u0301", "\u00b2", "\u0131", "\u0130", "\u01c5",
]  # fmt: skip
PYTHON_REFUSED = [
    "(?<n>a)", "\\N{LATIN SMALL LETTER A}", "(?(1)a|b)", "\\g<1>", "(?L)", "[\\d-z]",
    "\\12", "{,}", "x(?i)y", "(?a:\\w)", "\\8", "(?<=a|bc)x",
]  # fmt: skip
ANCHORS = ["^", "$", "\\b", "\\B"]
PCRE2_ANCHORS = ["\\A", "\\z", "\\Z"]
QUANTIFIERS = ["*", "+", "?", "{2}", "{1,3}", "{2,}", "*?", "+?", "??", "{1,2}?"]
PCRE2_QUANTIFIERS = ["*+", "++", "?+", "{2}+"]
OPENS = ["(", "(?:", "(?<g>", "(?=", "(?!", "(?<=", "(?<!"]
PCRE2_OPENS = ["(?>", "(?'q'", "(?P<p>", "(?i:", "(?-i:", "(?s:", "(?m:"]
PYTHON_OPENS = [
    "(?>",
    "(?P<p>",
    "(?i:",
    "(?-i:",
    "(?s:",
    "(?m:",
    "(?x:",
    "(?<=a)(",
    "(?<!b)(",
]
HAY_PIECES = [
    "a", "b", "A", "B", "k", "K", "\u212a", "s", "\u017f", "1", "42", "_", "-", " ",
    "\t", "\n", "\r\n", "\r", "\u0085", "\u2028", "\u00a0", "\u2000", "\u00e9",
    "\u00c9", "\u0663", "\u03b1", ".", "*", "!", "\u0001", "x", "\ufeff",
    "\U0001f600",
]  # fmt: skip
PYTHON_HAY_PIECES = [
    "\u0301",
    "\u00b2",
    "\u2460",
    "\u0131",
    "\u0130",
    "\u01c5",
    "\x1c",
    "\x1f",
    "\u180e",
]
REFUSED_SHARE = 0.05


def sequence(rng: random.Random, kind: str, depth: int, unicode: bool = False) -> str:
    """Return a random run of atoms, groups, anchors and quantifiers.

    Args:
        rng: The generator.
        kind: `pcre2` or `js`.
        depth: How many groups are open around the run.
        unicode: A JavaScript pattern has the u flag, so its u-only escapes may appear.

    Returns:
        The pattern text.
    """
    pcre2 = kind == "pcre2"
    python = kind == "python"
    atoms = COMMON_ATOMS + (
        PCRE2_ATOMS
        if pcre2
        else PYTHON_ATOMS
        if python
        else JS_ATOMS + (JS_U_ATOMS if unicode else [])
    )
    refused = PCRE2_REFUSED if pcre2 else PYTHON_REFUSED if python else JS_REFUSED
    opens = OPENS + (PCRE2_OPENS if pcre2 else PYTHON_OPENS if python else [])
    anchors = ANCHORS + (PCRE2_ANCHORS if pcre2 else [])
    quantifiers = QUANTIFIERS + (PCRE2_QUANTIFIERS if pcre2 or python else [])
    parts = []
    for _ in range(rng.randint(1, 4)):
        roll = rng.random()
        if roll < 0.15 and depth < 2:
            part = rng.choice(opens) + sequence(rng, kind, depth + 1, unicode)
            if rng.random() < 0.3:
                part += "|" + sequence(rng, kind, depth + 1, unicode)
            part += ")"
        elif roll < 0.25:
            parts.append(rng.choice(anchors))
            continue
        else:
            pool = refused if rng.random() < REFUSED_SHARE else atoms
            part = rng.choice(pool)
        if rng.random() < 0.35:
            part += rng.choice(quantifiers)
        parts.append(part)
    return "".join(parts)


def generate(kind: str, count: int, seed: int) -> tuple[list[dict], list[str]]:
    """Return `count` random rows and 24 haystacks, the same for a seed.

    Args:
        kind: `pcre2` or `js`.
        count: How many patterns.
        seed: The generator's seed.

    Returns:
        The rows, each with a `pattern` and `flags`, and the haystacks.
    """
    rng = random.Random(seed)  # noqa: S311
    letters = {"pcre2": "imsx", "python": "imsxa"}.get(kind, "imsu")
    rows = []
    for _ in range(count):
        flags = "".join(f for f in letters if rng.random() < 0.12)
        if kind == "js" and rng.random() < 0.02:
            flags += rng.choice("yv")
        body = sequence(rng, kind, 0, "u" in flags)
        pattern = body if kind in ("pcre2", "python") else f"/{body}/{flags}"
        rows.append(
            {"source": "generated", "licence": "", "flags": flags, "pattern": pattern}
        )
    hays = []
    for _ in range(24):
        pool = HAY_PIECES + (PYTHON_HAY_PIECES if kind == "python" else [])
        pieces = [rng.choice(pool) for _ in range(rng.randint(0, 12))]
        hays.append("".join(pieces) or "a")
    return rows, hays


def encode(tag: str, text: str) -> str:
    """Return one stdin line for the oracle: a tag and the text in base64."""
    return f"{tag} " + base64.b64encode(text.encode("utf-8")).decode("ascii")


def run_java(docker: str, lines: list[str], args: list[str]) -> str:
    """Run the Java oracle in its pinned image and return what it wrote.

    Args:
        docker: The docker command, split as a shell would.
        lines: The stdin lines after the oracle source.
        args: Arguments for the oracle.

    Returns:
        The oracle's output, one JSON object a line.
    """
    spec = ENGINES["java"]
    source = base64.b64encode(spec["source"].read_bytes()).decode("ascii")
    stdin = "\n".join([source, *lines]) + "\n"
    command = [
        *shlex.split(docker),
        "run",
        "--rm",
        "-i",
        spec["image"],
        "sh",
        "-c",
        spec["run"],
        "sh",
        *args,
    ]
    done = subprocess.run(  # noqa: S603
        command,
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if done.returncode != 0:
        sys.exit(f"java oracle failed ({done.returncode}):\n{done.stderr}")
    return done.stdout


def escape_subject(text: str) -> str:
    """Return `text` as a pcre2test subject line: printable ASCII or `\\x{..}`, with the
    spaces escaped because pcre2test drops leading white space from a subject."""
    out = []
    for c in text:
        if c == "\\":
            out.append("\\\\")
        elif "!" <= c <= "~":
            out.append(c)
        else:
            out.append(f"\\x{{{ord(c):x}}}")
    return "".join(out)


TOKEN = re.compile(r"\\x\{[0-9a-fA-F]+\}|.", re.DOTALL)


def pcre2_flags(flags: str) -> str:
    """Return the pcre2test pattern modifiers for PHP-style `flags`."""
    names = {"i": "caseless", "m": "multiline", "s": "dotall", "x": "extended"}
    return ",".join(["utf", "g", "aftertext"] + [names[f] for f in flags])


def pcre2_row(row: dict, hays: list[str]) -> dict | None:
    """Run pcre2test on one row and return the row with its answer.

    Args:
        row: A row with `pattern` and `flags`.
        hays: The haystacks.

    Returns:
        The row with `matches` (UTF-8 byte spans per haystack) or `error`, or
        `None` when pcre2test failed at match time, which no fixture holds.
    """
    pattern = row["pattern"]
    delimiter = next(d for d in "/!%~@;:,'\"" if d not in pattern)
    subjects = [escape_subject(h) for h in hays]
    stdin = f"{delimiter}{pattern}{delimiter}{pcre2_flags(row['flags'])}\n"
    stdin += "\n".join(subjects) + "\n\n"
    done = subprocess.run(
        ["pcre2test"],  # noqa: S607
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    lines = done.stdout.split("\n")
    out = {k: v for k, v in row.items() if k not in ("matches", "error")}
    for line in lines:
        if line.startswith("Failed: "):
            out["error"] = line[len("Failed: ") :]
            return out
    bounds = []
    at = 0
    for subject in subjects:
        try:
            at = lines.index(subject, at)
        except ValueError:
            sys.exit(f"pcre2test output lost the subject {subject!r} for {pattern!r}")
        bounds.append(at)
        at += 1
    bounds.append(len(lines))
    matches = []
    for i, hay in enumerate(hays):
        body = lines[bounds[i] + 1 : bounds[i + 1]]
        prefix = [0]
        for c in hay:
            prefix.append(prefix[-1] + len(c.encode("utf-8")))
        total = len(hay)
        spans = []
        text = None
        for line in body:
            if line.startswith("Error ") or "match limit" in line:
                print(f"dropped {pattern!r}: {line}", file=sys.stderr)
                return None
            if line.startswith(" 0: "):
                text = line[4:]
            elif line.startswith(" 0+ ") and text is not None:
                rest = len(TOKEN.findall(line[4:]))
                end = total - rest
                start = end - len(TOKEN.findall(text))
                spans.append([prefix[start], prefix[end]])
                text = None
        matches.append(spans)
    out["matches"] = matches
    return out


def run_pcre2(rows: list[dict], hays: list[str]) -> str:
    """Return the fixture text for `rows` answered by pcre2test."""
    version = subprocess.run(
        ["pcre2test", "-C"],  # noqa: S607
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    ).stdout.splitlines()[0]
    answered = [a for a in (pcre2_row(r, hays) for r in rows) if a is not None]
    lines = [json.dumps(a, ensure_ascii=True) for a in answered]
    meta = {"engine": f"{version}, UTF without UCP, newline LF", "hays": hays}
    return "\n".join([*lines, json.dumps(meta, ensure_ascii=True)]) + "\n"


def run_node(mode: str, rows: list[dict], hays: list[str]) -> str:
    """Return the fixture text for `rows` answered by node's RegExp or replace."""
    payload = json.dumps({"mode": mode, "rows": rows, "hays": hays})
    done = subprocess.run(
        [os.environ.get("NODE", "node"), str(FIXTURES / "js_oracle.js")],
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if done.returncode != 0:
        sys.exit(f"node oracle failed ({done.returncode}):\n{done.stderr}")
    answers = done.stdout.rstrip("\n").split("\n")
    return (
        "\n".join(json.dumps(json.loads(line), ensure_ascii=True) for line in answers)
        + "\n"
    )


def python_replace(row: dict) -> dict:
    """Return `row` with CPython's `re.sub` answers, or the error it raises."""
    out = {k: v for k, v in row.items() if k not in ("out", "error")}
    flags = 0
    for f, bit in (("i", re.IGNORECASE), ("m", re.MULTILINE), ("s", re.DOTALL)):
        if f in row.get("flags", ""):
            flags |= bit
    count = 0 if "g" in row.get("flags", "") else 1
    try:
        out["out"] = [
            re.sub(row["pattern"], row["template"], hay, count=count, flags=flags)
            for hay in row["hays"]
        ]
    except (re.error, IndexError) as e:
        out["error"] = f"{type(e).__name__}: {getattr(e, 'msg', e)}"
    return out


def sed_replace(row: dict) -> dict:
    """Return `row` with GNU sed's `s` answers, or its error."""
    out = {k: v for k, v in row.items() if k not in ("out", "error")}
    delimiter = "\x01"
    flags = "g" if "g" in row.get("flags", "") else ""
    flags += "I" if "i" in row.get("flags", "") else ""
    script = (
        f"s{delimiter}{row['pattern']}{delimiter}{row['template']}{delimiter}{flags}"
    )
    answers = []
    for hay in row["hays"]:
        done = subprocess.run(
            ["sed", "-E", "-e", script],  # noqa: S607
            input=(hay + "\n").encode("utf-8"),
            capture_output=True,
            check=False,
        )
        if done.returncode != 0:
            out["error"] = (
                done.stderr.decode("utf-8", "replace").strip().split(": ", 1)[-1]
            )
            return out
        answers.append(done.stdout.decode("utf-8", "replace").removesuffix("\n"))
    out["out"] = answers
    return out


def python_match(row: dict, hays: list[str]) -> dict:
    """Return `row` with the spans CPython's `re.finditer` gives on each haystack."""
    out = {k: v for k, v in row.items() if k not in ("matches", "error")}
    flags = 0
    for f, bit in (
        ("i", re.IGNORECASE),
        ("m", re.MULTILINE),
        ("s", re.DOTALL),
        ("x", re.VERBOSE),
        ("a", re.ASCII),
    ):
        if f in row["flags"]:
            flags |= bit
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            compiled = re.compile(row["pattern"], flags)
    except (re.error, RecursionError, OverflowError) as e:
        out["error"] = f"{type(e).__name__}: {getattr(e, 'msg', e)}"
        return out
    matches = []
    for hay in hays:
        prefix = [0]
        for c in hay:
            prefix.append(prefix[-1] + len(c.encode("utf-8")))
        matches.append(
            [[prefix[m.start()], prefix[m.end()]] for m in compiled.finditer(hay)]
        )
    out["matches"] = matches
    return out


def run_local(dialect: str, rows: list[dict], hays: list[str]) -> str:
    """Return the fixture text for `rows` from a dialect's local engine."""
    if dialect in ("pcre2", "pcre2-possess"):
        return run_pcre2(rows, hays)
    if dialect == "js":
        return run_node("match", rows, hays)
    if dialect in ("python", "python-multiline"):
        engine = f"CPython {sys.version.split()[0]} re, str patterns"
        answered = [json.dumps(python_match(r, hays), ensure_ascii=True) for r in rows]
        meta = json.dumps({"engine": engine, "hays": hays}, ensure_ascii=True)
        return "\n".join([*answered, meta]) + "\n"
    if dialect == "replace-js":
        return run_node("replace", rows, [])
    if dialect == "replace-python":
        engine = f"CPython {sys.version.split()[0]} re.sub"
        answers = [python_replace(r) for r in rows]
    else:
        version = subprocess.run(
            ["sed", "--version"],  # noqa: S607
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        ).stdout.splitlines()[0]
        engine = f"{version}, sed -E s"
        answers = [sed_replace(r) for r in rows]
    lines = [json.dumps(a, ensure_ascii=True) for a in answers]
    return "\n".join([*lines, json.dumps({"engine": engine})]) + "\n"


# Each replacement engine's random rows: a pattern that never matches empty, the
# haystacks it runs on, and the template atoms that engine reads.
REPLACE_HOSTS = {
    "replace-js": (
        ["/(a)(b)?(?<n>c)/", "/(?<y>\\d+)-(?<m>\\d+)/g", "/b+/"],
        ["xabcx", "abc ac", "2026-12 and 1999-01", "bb-b"],
        [
            "$1",
            "$2",
            "$9",
            "$10",
            "$01",
            "$<n>",
            "$<y>",
            "$<q>",
            "$<",
            "$&",
            "$`",
            "$'",
            "$$",
            "$0",
            "$",
            "-",
            " ",
            "\\1",
            "\\",
            "<",
            ">",
            "x",
            "$11",
            "$100",
        ],
    ),
    "replace-python": (
        ["(a)(b)?(?P<n>c)", "(?P<y>\\d+)-(?P<m>\\d+)", "b+"],
        ["xabcx", "abc ac", "2026-12 and 1999-01", "bb-b"],
        [
            "\\1",
            "\\2",
            "\\g<1>",
            "\\g<n>",
            "\\g<0>",
            "\\n",
            "\\t",
            "\\\\",
            "\\0",
            "\\012",
            "\\a",
            "\\b",
            "\\.",
            "\\1\\2",
            "\\g<1>0",
            "\\01",
            "\\10",
            "&",
            "$1",
            "-",
            " ",
            "x",
            "\\123",
            "\\1",
            "\\2",
            "\\g<0>",
            "-",
            " ",
            "x",
            "\\9",
            "\\g<q>",
            "\\g<",
            "\\g",
            "\\q",
            "\\x41",
            "\\777",
            "\\",
            "\\g< 1>",
            "\\g<-1>",
            "\\u00e9",
        ],
    ),
    "replace-sed": (
        ["(a)(b)?(c)", "([0-9]+)-([0-9]+)", "b+"],
        ["xabcx", "abc ac", "2026-12 and 1999-01", "bb-b"],
        [
            "\\1",
            "\\2",
            "\\3",
            "\\4",
            "\\0",
            "&",
            "\\&",
            "\\n",
            "\\t",
            "\\\\",
            "\\",
            "\\q",
            "\\x41",
            "\\o101",
            "\\d65",
            "\\cA",
            "\\L&",
            "\\U\\1",
            "\\u\\1",
            "\\E",
            "$1",
            "-",
            " ",
            "x",
            "\\/",
            "\\1\\2",
            "&&",
            "\\a",
            "\\f",
            "\\v",
            "\\r",
        ],
    ),
}


def random_replace(dialect: str, count: int, seed: int) -> list[dict]:
    """Return `count` random replacement rows for a replacement dialect."""
    patterns, hays, atoms = REPLACE_HOSTS[dialect]
    rng = random.Random(seed)  # noqa: S311
    rows = []
    for _ in range(count):
        pattern = rng.choice(patterns)
        template = "".join(rng.choice(atoms) for _ in range(rng.randint(1, 4)))
        flags = "g" if rng.random() < 0.5 else ""
        if dialect == "replace-js":
            flags = pattern.rsplit("/", 1)[1] if flags == "" else "g"
            pattern = pattern.rsplit("/", 1)[0] + "/" + flags
        rows.append(
            {
                "source": "generated",
                "licence": "",
                "flags": flags,
                "pattern": pattern,
                "hays": rng.sample(hays, 2),
                "template": template,
            }
        )
    return rows


def possessive_rows() -> list[dict]:
    """Return a row for each possessive operand, quantifier and tail, and the extras."""
    patterns = []
    for operand in POSSESSIVE_OPERANDS:
        for quantifier in POSSESSIVE_QUANTIFIERS:
            patterns.extend(operand + quantifier + tail for tail in ("b", "a"))
    patterns.extend(POSSESSIVE_EXTRA)
    return [
        {"source": "generated", "licence": "", "flags": "", "pattern": p}
        for p in patterns
    ]


def casefold_rows(engine: str) -> list[dict]:
    """Return a row for each of `engine`'s case-fold patterns."""
    return [
        {"source": "generated", "licence": "", "flags": f, "pattern": p}
        for f, p in CASEFOLD_ROWS[engine]
    ]


def committed_rows(dialect: str) -> tuple[list[dict], list[str]]:
    """Return the committed fixture's rows, without answers, and its haystacks."""
    lines = (
        ENGINES[dialect]["fixture"].read_text(encoding="utf-8").rstrip("\n").split("\n")
    )
    *rows, meta = (json.loads(line) for line in lines)
    return rows, meta.get("hays", HAYS)


def corpus(dialect: str, docker: str, check: bool) -> int:
    """Write the corpus fixture, or with `check` compare it with the engine.

    Args:
        dialect: A key of ENGINES.
        docker: The docker command.
        check: Compare and write nothing.

    Returns:
        The exit status: 1 when `check` finds a difference.
    """
    fixture = ENGINES[dialect]["fixture"]
    engine = dialect.removesuffix("-possessive").removesuffix("-casefold")
    if dialect.endswith("-casefold"):
        answers = run_local(engine, casefold_rows(engine), CASEFOLD_HAYS)
    elif engine == "java" and dialect != engine:
        lines = [encode("P", r["pattern"]) for r in possessive_rows()]
        lines += [encode("H", h) for h in POSSESSIVE_HAYS]
        answers = run_java(docker, lines, ["stdin"])
    elif dialect != engine:
        answers = run_local(engine, possessive_rows(), POSSESSIVE_HAYS)
    elif dialect == "java":
        answers = run_java(docker, [], [])
    else:
        rows, hays = committed_rows(dialect)
        answers = run_local(dialect, rows, hays)
    name = fixture.relative_to(ROOT)
    if not check:
        fixture.write_text(answers, encoding="utf-8", newline="\n")
        print(f"wrote {name}: {answers.count(chr(10)) - 1} rows")
        return 0
    committed = fixture.read_text(encoding="utf-8")
    if committed == answers:
        print(f"{name} matches the engine")
        return 0
    diff = difflib.unified_diff(
        committed.splitlines(keepends=True),
        answers.splitlines(keepends=True),
        "committed",
        "engine",
    )
    sys.stdout.writelines(diff)
    return 1


def main() -> int:
    """Run the command line."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dialect", choices=sorted(ENGINES))
    parser.add_argument("mode", choices=["corpus", "random"])
    parser.add_argument("--docker", default="docker", help="java: the docker command")
    parser.add_argument("--check", action="store_true", help="corpus: compare only")
    parser.add_argument("--count", type=int, default=1000, help="random: patterns")
    parser.add_argument("--seed", type=int, default=1, help="random: the seed")
    parser.add_argument("--out", type=Path, help="random: the answers file")
    args = parser.parse_args()
    if args.mode == "corpus":
        return corpus(args.dialect, args.docker, args.check)
    if args.out is None:
        parser.error("random needs --out")
    if args.dialect == "pcre2-possess" or args.dialect.endswith(("-possessive", "-casefold")):
        parser.error(
            f"{args.dialect} is a corpus only: random patterns need its engine"
        )
    if args.dialect == "java":
        rng = random.Random(args.seed)  # noqa: S311
        patterns, hays = generate_java(rng, args.count)
        lines = [encode("P", p) for p in patterns] + [encode("H", h) for h in hays]
        answers = run_java(args.docker, lines, ["stdin"])
    elif args.dialect.startswith("replace-"):
        answers = run_local(
            args.dialect, random_replace(args.dialect, args.count, args.seed), []
        )
    else:
        rows, hays = generate(args.dialect, args.count, args.seed)
        answers = run_local(args.dialect, rows, hays)
    args.out.write_text(answers, encoding="utf-8", newline="\n")
    print(f"wrote {args.out}: {args.count} patterns, seed {args.seed}")
    return 0


# What a random Java pattern is built from. Inline flag groups sit among the
# atoms so they land inside groups, where a flag holds to the group's end.
JAVA_ATOMS = [
    "a", "b", "k", "K", "s", "x", "1", "_", "-", " ", "\\.", "\\-", "\\\\",
    "\\Q.*\\E", "\\d", "\\D", "\\w", "\\W", "\\s", "\\S", "\\h", "\\H", "\\v", "\\V",
    "\\R", "\\t", "\\n", "\\r", "\\e", "\\x41", "\\u00e9", "\\0101", "\\cA", ".", ".",
    ".", "(?s)", "(?-s)", "(?i)", "\\p{Alpha}", "\\p{Digit}", "\\P{Punct}", "\\p{Lu}",
    "\\p{IsLatin}", "\\p{L}", "[abc]", "[^a-z]", "[a-z&&[^aeiou]]", "[\\h&&[^\\t]]",
    "[a-d[x-z]]", "[\\d.]", "\u00e9", "\u212a", "\u017f",
]  # fmt: skip
JAVA_REFUSED = [
    "\\p{IsAlpha}", "\\p{InGreek}", "\\G", "\\X", "[\\v-\\r]", "[a--b]", "[^a[b]]",
]  # fmt: skip
JAVA_ANCHORS = ["^", "$", "\\b", "\\B", "\\A", "\\z", "\\Z"]
JAVA_QUANTIFIERS = [
    "*", "+", "?", "{2}", "{1,3}", "{2,}", "*?", "+?", "??", "*+", "++", "{2}+",
    "{2,}+",
]  # fmt: skip
JAVA_OPENS = ["(", "(?:", "(?<g>", "(?=", "(?!", "(?<=", "(?>", "(?s:", "(?-s:", "(?i:"]
JAVA_PREFIXES = [
    "",
    "",
    "",
    "",
    "",
    "",
    "(?i)",
    "(?s)",
    "(?m)",
    "(?x)",
    "(?U)",
    "(?iu)",
]
JAVA_HAY_PIECES = [
    "a", "b", "A", "B", "k", "K", "\u212a", "s", "\u017f", "1", "42", "_", "-", " ",
    "\t", "\n", "\r\n", "\r", "\u0085", "\u2028", "\u00a0", "\u2000", "\u00e9",
    "\u00c9", "\u0663", "\u03b1", ".", "*", "!", "\u0001", "x",
]  # fmt: skip


def java_sequence(rng: random.Random, depth: int) -> str:
    """Return a random run of Java atoms, groups, anchors and quantifiers."""
    parts = []
    for _ in range(rng.randint(1, 4)):
        roll = rng.random()
        if roll < 0.15 and depth < 2:
            part = rng.choice(JAVA_OPENS) + java_sequence(rng, depth + 1)
            if rng.random() < 0.3:
                part += "|" + java_sequence(rng, depth + 1)
            part += ")"
        elif roll < 0.25:
            parts.append(rng.choice(JAVA_ANCHORS))
            continue
        else:
            pool = JAVA_REFUSED if rng.random() < REFUSED_SHARE else JAVA_ATOMS
            part = rng.choice(pool)
        if rng.random() < 0.35:
            part += rng.choice(JAVA_QUANTIFIERS)
        parts.append(part)
    return "".join(parts)


def generate_java(rng: random.Random, count: int) -> tuple[list[str], list[str]]:
    """Return `count` random Java patterns and 24 haystacks."""
    patterns = [rng.choice(JAVA_PREFIXES) + java_sequence(rng, 0) for _ in range(count)]
    hays = []
    for _ in range(24):
        pieces = [rng.choice(JAVA_HAY_PIECES) for _ in range(rng.randint(0, 12))]
        hays.append("".join(pieces))
    return patterns, hays


if __name__ == "__main__":
    sys.exit(main())
