#!/usr/bin/env python3
#  Project:   grippo
#  File:      scripts/py_re_check.py
#  Purpose:   Hold `grippo.re` to Python's own `re`: its test suite, generated cases and cost
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Check `from grippo import re` against the `re` of the interpreter running this.

`suite` runs CPython's `test_re.py` twice, on `re` and on `grippo.re`, and prints
the tests run, skipped and failed for each. `compare` runs generated patterns and
texts through both and stops at the first answer that differs. `speed` counts the
user instructions a call takes on each. The interpreter needs grippo installed.

CPython's files are fetched from the tag of the running version, checked against
the sums below and never kept in the repository.
"""

import argparse
import ast
import contextlib
import hashlib
import io
import json
import os
import platform
import random
import re
import string
import subprocess
import sys
import tempfile
import types
import unittest
import urllib.request
import warnings
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from py_call_cost import Instructions

SOURCE = "https://raw.githubusercontent.com/python/cpython/v{version}/Lib/{path}"

SUMS = {
    "3.11.18": {
        "test/__init__.py": "836cdb388117cf81e78d9fa2a141cca1b14b0179733322e710067749a1b16fe9",
        "test/re_tests.py": "33033dc23d20a6924391819395e7bdd3c16d11cf3bb79eedb6298e79f65bb4e8",
        "test/support/__init__.py": "1aeb789756647c5ef96567632a39f059930313a3adcc3ed211294e1725454014",
        "test/support/import_helper.py": "529d6a1e517d89e4270308d8fdf3a44058f23249e82fc0b305da8844c0bc13a4",
        "test/support/os_helper.py": "17348124a779f4aab5405cc148b020c828ec514b5e8d984509885de7dd45637a",
        "test/support/script_helper.py": "65a4dc19ffb84e91400a7e3c6e51a58ced9f998270703fb8f9fc96daaa0c5740",
        "test/support/warnings_helper.py": "515c10201568a2fcb868d1c34ffe9d7f04e3f617a2cb61d587167359a83b09ec",
        "test/test_re.py": "9be409343610e901008fc37236669d0288b2ff2c2a3d2c83928463c155f04b62",
    },
    "3.12.16": {
        "test/__init__.py": "836cdb388117cf81e78d9fa2a141cca1b14b0179733322e710067749a1b16fe9",
        "test/re_tests.py": "33033dc23d20a6924391819395e7bdd3c16d11cf3bb79eedb6298e79f65bb4e8",
        "test/support/__init__.py": "813138a77530c4a060fb2edb86a7c0255b34c45eb42e8bb939cf756d2ba41c78",
        "test/support/import_helper.py": "81cc2bd878bdcd9670f2b2c4a024f9387f917d45b621cd295a3747d7b3ab1778",
        "test/support/os_helper.py": "27b9cf4265bdcbf359b4341b541f54458a4f867184f095953902fcf77865e238",
        "test/support/script_helper.py": "47883d1efd28834b54d381d8dba0298f733c78a211c1e103bd77d2e560f39721",
        "test/support/warnings_helper.py": "515c10201568a2fcb868d1c34ffe9d7f04e3f617a2cb61d587167359a83b09ec",
        "test/test_re.py": "1dfaabec7cf49d64c8c8b156120957c8515c2d17ecd4dfc25170aca0b8378dc9",
    },
    "3.13.18": {
        "test/__init__.py": "836cdb388117cf81e78d9fa2a141cca1b14b0179733322e710067749a1b16fe9",
        "test/re_tests.py": "33033dc23d20a6924391819395e7bdd3c16d11cf3bb79eedb6298e79f65bb4e8",
        "test/support/__init__.py": "c816c165f0b06450fcd731220d5da0702bf5405e7150e4d72e8c050b6f821b46",
        "test/support/import_helper.py": "fa24725cfc954a8ac3382b7ed923714d9152c5775dd3682d45b6eb33d3ab075e",
        "test/support/isolation.py": "90c9cc06b9b9a2cedf782a574879f3ddaa2c29851a311b84a3755a0a0f785a5d",
        "test/support/os_helper.py": "108062fb11577dc67fcf5230cefe0ef29d9e261748c03b849536224a45fc9946",
        "test/support/script_helper.py": "a66438c96b94dad0c74797740ee0e114dd3292cfc209143b90636f71b9128fdb",
        "test/support/warnings_helper.py": "515c10201568a2fcb868d1c34ffe9d7f04e3f617a2cb61d587167359a83b09ec",
        "test/test_re.py": "3088843e019e4f0f52a1f89631fd7e3132b553c7677ae0a40e6e6e11b7a00e3f",
    },
    "3.14.11": {
        "test/__init__.py": "836cdb388117cf81e78d9fa2a141cca1b14b0179733322e710067749a1b16fe9",
        "test/re_tests.py": "ec04a2b2a77338d20b37d931693c7e588a2896d3c73c7b4b47973e24c13b5aab",
        "test/support/__init__.py": "21c7de5fbe638aab7951c9d819948cb34fa4462f2e41163f76d7d8a6eab53f06",
        "test/support/import_helper.py": "96f238fd1d852e59c60cded194e4b0abcdb6eb29d05697138a3aa1081b6b2caa",
        "test/support/isolation.py": "90c9cc06b9b9a2cedf782a574879f3ddaa2c29851a311b84a3755a0a0f785a5d",
        "test/support/os_helper.py": "6fd09cf580ae3cf5564469d77d9f85f65050f83574c24b29cbb5993ef75696cc",
        "test/support/script_helper.py": "d94c1502c2b7a3f1e57deb1c8913e1890049c73979261f205fc2f7e96fc03677",
        "test/support/warnings_helper.py": "fc02de4d91bae3988079e3fb3fec3da96ae467fd548295745c2846af179f3870",
        "test/test_re.py": "bd2e5c11495c9e93792602dc0feeacc8bfb5e8b7b4e1f81b0028bdde7325af25",
    },
    "3.15.3": {
        "test/__init__.py": "836cdb388117cf81e78d9fa2a141cca1b14b0179733322e710067749a1b16fe9",
        "test/re_tests.py": "ec04a2b2a77338d20b37d931693c7e588a2896d3c73c7b4b47973e24c13b5aab",
        "test/support/__init__.py": "85e1b1e3dcd492b0231240ffcaa910fb77d5fd6e7f5935fdfbb5ed518b7523c6",
        "test/support/import_helper.py": "584a66e7233b7a71c683d49433a855c37e45bbe5feb4fb4946c5052775aba522",
        "test/support/isolation.py": "90c9cc06b9b9a2cedf782a574879f3ddaa2c29851a311b84a3755a0a0f785a5d",
        "test/support/os_helper.py": "dbc572f4edb1aa402c5891007dc3da748dbe24f76a14818d9c3ed08350c0d99c",
        "test/support/script_helper.py": "d94c1502c2b7a3f1e57deb1c8913e1890049c73979261f205fc2f7e96fc03677",
        "test/support/warnings_helper.py": "2b28a15d30a09ba1075abd44a8cbd79c4dd42bb30c25589871966cf15f86f370",
        "test/test_re.py": "01c7fc7d988df6ed55ab6244257df2d9644d515b159c3eb6fe2c6242b17e310a",
    },
}

# The fewest patterns of CPython's tests that show grippo's side was tested.
LEAST_TAKEN = 40


# CPython's own tests


def fetch(root: Path) -> None:
    """Write the running version's test files under `root`, each checked against its sum."""
    version = platform.python_version()
    if version not in SUMS:
        sys.exit(f"no sums for Python {version}, only for {', '.join(SUMS)}")
    for path, want in SUMS[version].items():
        file = root / path
        if not file.exists():
            url = SOURCE.format(version=version, path=path)
            with urllib.request.urlopen(url, timeout=60) as reply:
                data = reply.read()
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)
        got = hashlib.sha256(file.read_bytes()).hexdigest()
        if got != want:
            sys.exit(f"{path} is {got}, not {want}")


class OnGrippo(ast.NodeTransformer):
    """`import re` and `from re import ..` on `grippo.re`."""

    def visit_Import(self, node: ast.Import) -> ast.stmt:
        if [a.name for a in node.names] != ["re"]:
            return node
        return ast.copy_location(ast.ImportFrom("grippo", node.names, 0), node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> ast.stmt:
        if node.module == "re":
            node.module = "grippo.re"
        return node


def run_suite(root: Path, side: str) -> dict[str, Any]:
    """Run `test_re.py` on `side`, `re` or `grippo`, and return what each test did."""
    sys.path.insert(0, str(root))
    path = root / "test" / "test_re.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
    taken: dict[str, bool] = {}
    if side != "re":
        tree = ast.fix_missing_locations(OnGrippo().visit(tree))
    if side == "count":
        count_taken(taken)
    module = types.ModuleType("test.test_re")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(tree, str(path), "exec"), vars(module))  # noqa: S102
    tests = unittest.defaultTestLoader.loadTestsFromModule(module)
    log = io.StringIO()
    result = unittest.TextTestRunner(log, verbosity=0).run(tests)
    return {
        "run": result.testsRun,
        "skipped": sorted(f"{test.id()}: {why}" for test, why in result.skipped),
        "failed": sorted(t.id() for t, _ in result.failures + result.errors),
        "log": log.getvalue(),
        "taken": taken,
    }


def count_taken(taken: dict[str, bool]) -> None:
    """Record in `taken` which patterns `grippo.re` compiles itself.

    The added frame moves where a warning points, so this run's results aren't read.
    """
    from grippo import _grippo
    from grippo import re as ours

    kind = type(ours._compiler)
    compile_ = kind.compile

    def counted(pattern: Any, flags: int = 0) -> Any:
        compiled = compile_(pattern, flags)
        taken[repr((pattern, flags))] = isinstance(compiled, _grippo._RePattern)
        return compiled

    kind.compile = staticmethod(counted)


def suite(args: argparse.Namespace) -> int:
    """Print the control run beside grippo's, and return 1 where they differ."""
    with contextlib.ExitStack() as stack:
        root = args.files or Path(stack.enter_context(tempfile.TemporaryDirectory()))
        fetch(root)
        sides = {}
        for side in ("re", "grippo", "count"):
            command = [
                sys.executable,
                __file__,
                "suite",
                "--files",
                root,
                "--side",
                side,
            ]
            done = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                encoding="utf-8",
                errors="replace",
                check=True,
            )
            sides[side] = json.loads(done.stdout.splitlines()[-1])
    print(f"{'':10}{'run':>6}{'skipped':>9}{'failed':>8}")
    for side in ("re", "grippo"):
        row = sides[side]
        print(f"{side:10}{row['run']:6}{len(row['skipped']):9}{len(row['failed']):8}")
    control, ours = sides["re"], sides["grippo"]
    same = all(control[key] == ours[key] for key in ("run", "skipped", "failed"))
    if not same:
        print(ours["log"])
    taken = sides["count"]["taken"]
    count = sum(taken.values())
    print(f"patterns compiled by grippo: {count} of {len(taken)}")
    return 0 if same and count >= LEAST_TAKEN else 1


# Generated cases

LITERALS = "abcxyzABC019_-= ,:/"
CLASSES = [
    "[a-c]",
    "[abc]",
    "[0-2]",
    "[x\\-z]",
    "[-a]",
    "[--9]",
    "[a|b]",
    "[\\]a]",
    "[ ,]",
]
ESCAPES = [r"\.", r"\-", r"\n", r"\t", r"\\"]
OTHERS = [
    ".",
    "*",
    "+",
    "{2}",
    "(a)",
    r"\w",
    r"\d",
    "\u00e9",
    "^",
    "$",
    r"\b",
    "+?",
    "(?:",
    "(?=a)",
    r"\1",
    "[^a]",
    "|",
    "\u00e9+",
    "{",
    "(?i)",
    "}",
]
# The parts of a row, each repeated some way.
ROW_CLASSES = [
    *CLASSES,
    ".",
    "[^,]",
    "[^ab\\n]",
    "[^\\s=]",
    "[\\w-]",
    "[\\d.]",
    r"\d",
    r"\w",
    r"\s",
    r"\S",
    r"\D",
    r"\W",
]
COUNTS = ["", "", "", "+", "+", "*", "?", "{2}", "{1,3}", "{2,}", "{0}", "+?", "*?"]
COUNTS.append("{1,20}")
TEXTS = "aabbccxyzABC01289_-= ,:/|\n\t.\\]\u00e9\u4e2d\U0001f600"


class Text(str):
    """A `str` whose own methods lie, which `re` never calls."""

    __slots__ = ()

    def __getitem__(self, _key: object) -> str:
        return "wrong"

    def __len__(self) -> int:
        return 1

    def encode(self, *_args: object) -> bytes:
        return b"wrong"


def pattern_of(rng: random.Random, depth: int = 0) -> str:
    """Return a pattern that is often one grippo takes."""
    branches = []
    for _ in range(rng.choice([1, 2, 2, 3, 5])):
        parts = []
        for _ in range(rng.randint(1, 3)):
            pick = rng.random()
            if pick < 0.6:
                parts.append(re.escape(rng.choice(LITERALS)))
            elif pick < 0.75:
                parts.append(rng.choice(CLASSES))
            elif pick < 0.8:
                parts.append(rng.choice(ESCAPES))
            elif pick < 0.97 and depth < 3:
                parts.append(f"(?:{pattern_of(rng, depth + 1)})")
            else:
                parts.append(rng.choice(OTHERS))
                continue
            if rng.random() < 0.1:
                parts.append("?")
        branches.append("".join(parts))
    return "|".join(branches)


def row_of(rng: random.Random) -> str:
    """Return a pattern that is characters, classes and groups in a row."""
    parts = ["^"] if rng.random() < 0.2 else []
    opened = 0
    for place in range(rng.randint(1, 5)):
        if rng.random() < 0.35:
            parts.append(rng.choice(["(", "(", "(?:", f"(?P<n{place}>"]))
            opened += 1
        literal = rng.random() < 0.4
        unit = re.escape(rng.choice(LITERALS)) if literal else rng.choice(ROW_CLASSES)
        parts.append(unit + rng.choice(COUNTS))
        while opened and rng.random() < 0.5:
            parts.append(")")
            opened -= 1
    parts.append(")" * opened)
    if rng.random() < 0.15:
        parts.append("$")
    return "".join(parts)


def text_of(rng: random.Random, pattern: str) -> str:
    """Return a text of the pattern's own characters and others, short more often than not."""
    near = [c for c in pattern if c not in "()[]{}|*+?\\"] or ["a"]
    size = rng.choice([0, 1, 2, 3, 5, 8, 13, 30, 80])
    wide = rng.random()
    pool = TEXTS if wide < 0.5 else string.printable[:70]
    text = "".join(
        rng.choice(near if rng.random() < 0.7 else pool) for _ in range(size)
    )
    if wide > 0.92:
        at = rng.randint(0, len(text))
        text = text[:at] + rng.choice(["\ud800", "\udfff", "\ud83d\ude00"]) + text[at:]
    return text


def seen(call: Callable[..., Any], *args: Any) -> Any:
    """Return what `call` gives as plain values, or the error it raises."""
    try:
        return plain(call(*args))
    except Exception as error:  # noqa: BLE001 -- every error is an answer to compare
        return type(error).__name__, str(error)


def plain(value: Any) -> Any:
    """Return `value` with each match as everything a caller can read from it."""
    if isinstance(value, list | tuple):
        return type(value)(plain(item) for item in value)
    if not hasattr(value, "lastindex"):
        return type(value), value
    groups = range(value.re.groups + 1)
    return (
        [(value.start(g), value.end(g), value.span(g), value[g]) for g in groups],
        value.groups("-"),
        value.groupdict(),
        value.regs,
        value.lastindex,
        value.lastgroup,
        (value.pos, value.endpos),
        type(value.group()),
        repr(value),
        seen(value.expand, r"<\1\g<0>>"),
        seen(value.expand, rb"\1\g<0>>"),
        seen(lambda: value.group(99)),
        seen(lambda: value.group("nope", 0)),
    )


def calls(rng: random.Random, text: Any) -> Iterator[tuple[str, Callable[[Any], Any]]]:
    """Yield each call to compare, named, with its arguments fixed."""
    size = len(text)
    pos, endpos = rng.randint(-1, size + 1), rng.randint(-1, size + 1)
    count = rng.choice([0, 0, 1, 2, -1])
    templates = [
        "-",
        r"[\1]",
        r"\g<0>\n",
        r"\2",
        r"\g<n1>",
        r"\2\1-",
        r"\g<n0>\\\1",
        r"\q",
        "\u00e9",
        r"\101\0",
        "",
        "\ud800",
    ]
    repl: Any = rng.choice(templates)
    if isinstance(text, str) == (rng.random() < 0.05):
        repl = repl.encode("latin-1", "replace")
    for name in ("search", "match", "fullmatch"):
        yield name, lambda p, name=name: getattr(p, name)(text)
        yield (
            f"{name}({pos}, {endpos})",
            lambda p, name=name: getattr(p, name)(text, pos, endpos),
        )
        yield f"{name}(pos={pos})", lambda p, name=name: getattr(p, name)(text, pos=pos)
    yield "findall", lambda p: p.findall(text)
    yield f"findall({pos}, {endpos})", lambda p: p.findall(text, pos, endpos)
    yield "finditer", lambda p: list(p.finditer(text))
    yield f"finditer({pos}, {endpos})", lambda p: list(p.finditer(text, pos, endpos))
    yield f"split({count})", lambda p: p.split(text, count)
    yield f"subn({repl!r}, {count})", lambda p: p.subn(repl, text, count)
    yield (
        f"subn(call, {count})",
        lambda p: p.subn(lambda m: m.group()[:0] or m[0], text, count),
    )
    yield "sub(None)", lambda p: p.sub(lambda _: None, text)
    yield "sub(span)", lambda p: p.sub(lambda m: m[0] + m[0], text)

    def scan(pattern: Any) -> list[Any]:
        scanner = pattern.scanner(text, pos)
        steps = [scanner.search, scanner.match, scanner.search, scanner.search]
        return [step() for step in steps]

    yield f"scanner({pos})", scan


def as_bytes(rng: random.Random, text: str) -> Any:
    """Return `text` as bytes that are often no UTF-8, at times in another buffer."""
    encoding = rng.choice(["utf-8", "utf-16-le", "latin-1"])
    errors = "replace" if encoding == "latin-1" else "surrogatepass"
    kind = rng.choice([bytes, bytes, bytes, bytearray, memoryview])
    return kind(text.encode(encoding, errors))


def groups_of(module: Any, pattern: Any, flags: int) -> int:
    """Return how many groups `pattern` has as `module` compiles it."""
    return module.compile(pattern, flags).groups


def compare(args: argparse.Namespace) -> int:
    """Compare `args.cases` generated cases on patterns grippo takes, and return 1 on a difference."""
    from grippo import _grippo
    from grippo import re as ours

    warnings.simplefilter("ignore")
    rng = random.Random(args.seed)
    cases = built = took = wide = 0
    while cases < args.cases:
        pattern: Any = row_of(rng) if rng.random() < 0.5 else pattern_of(rng)
        text = pattern
        flags = rng.choice([0, 0, 0, re.ASCII, re.UNICODE])
        if rng.random() < 0.25:
            pattern = pattern.encode()
        if built > 1000 * (took + 1):
            print(f"grippo took {took} patterns of {built}")
            return 1
        built += 1
        errors = [seen(groups_of, m, pattern, flags) for m in (re, ours)]
        if errors[0] != errors[1]:
            print(f"compile {pattern!r} {flags!r}: re {errors[0]}, grippo {errors[1]}")
            return 1
        if errors[0][0] is not int:
            continue
        theirs, mine = re.compile(pattern, flags), ours.compile(pattern, flags)
        if not isinstance(mine, _grippo._RePattern):
            continue
        took += 1
        for name in ("pattern", "flags", "groups", "groupindex"):
            if getattr(theirs, name) != getattr(mine, name):
                print(f"{pattern!r} {flags!r}: {name} differs")
                return 1
        if repr(theirs) != repr(mine):
            print(f"{theirs!r} is not {mine!r}")
            return 1
        for _ in range(4):
            subject: Any = text_of(rng, text)
            if isinstance(pattern, bytes):
                subject = as_bytes(rng, subject)
            elif rng.random() < 0.15:
                subject = Text(subject)
            if rng.random() < 0.01:
                subject = rng.choice([b"a", "a", 5, None, [1]])
            if hasattr(subject, "__len__"):
                made = list(calls(rng, subject))
            else:
                made = [("sub", lambda p, s=subject: p.sub("-", s))]
            cases += 1
            wide += isinstance(subject, str) and not subject.isascii()
            for name, call in made:
                want, got = seen(call, theirs), seen(call, mine)
                if want != got:
                    print(
                        f"{pattern!r} {flags!r} {name} on {type(subject).__name__} {subject!r}"
                    )
                    print(f"  re     {want}\n  grippo {got}")
                    return 1
    print(
        f"{cases} cases agree, {wide} on a str past ASCII, "
        f"on {took} patterns of {built} generated (seed {args.seed})"
    )
    return 0


# Cost

FRENCH = "\u00e9choue: h\u00f4te=caf\u00e9-7, dur\u00e9e 42 ms, r\u00e9seau priv\u00e9 (\u00e9tat: ferm\u00e9) apr\u00e8s 3 essais; "
KINDS = Path(__file__).with_name("py_re_kinds.json")
# The instructions of `re` and grippo at each length, by call and text.
Cost = dict[str, list[list[int]]]
CALLS: dict[str, Callable[[Any, str], Any]] = {
    "search": lambda p, t: p.search(t),
    "match": lambda p, t: p.match(t),
    "fullmatch": lambda p, t: p.fullmatch(t),
    "findall": lambda p, t: p.findall(t),
    "first of finditer": lambda p, t: next(p.finditer(t), None),
    "sub": lambda p, t: p.sub("-", t),
}


def compile_cold(module: Any, pattern: str) -> Any:
    """Compile `pattern` with nothing cached."""
    module._cache.clear()
    module._cache2.clear()
    return module.compile(pattern)


def texts_of(
    call: str, kind: dict[str, Any], lengths: list[int]
) -> Iterator[tuple[str, list[str]]]:
    """Yield texts of each length that `call` matches, doesn't, and matches past accents."""
    hit = kind["hit"]
    # The characters around it are none the pattern writes out.
    fill = "~" if r"\." in kind["pattern"] else "."
    if call == "fullmatch":
        yield "hit", [hit] * len(lengths)
    elif call == "match":
        yield "hit", [hit.ljust(n, fill) for n in lengths]
    else:
        yield "hit", [hit.rjust(n, fill) for n in lengths]
    none = next(c for c in f"{fill} \n" if not re.search(kind["pattern"], c * 4))
    yield "miss", [none * n for n in lengths]
    if call in ("match", "fullmatch"):
        yield "accented", [(hit + "\u00e9").ljust(n, fill) for n in lengths]
        yield "in French", [hit + (FRENCH * 4)[: max(n - len(hit), 0)] for n in lengths]
    else:
        yield "accented", ["\u00e9" + hit.rjust(n - 1, fill) for n in lengths]
        yield "in French", [(FRENCH * 4)[: max(n - len(hit), 0)] + hit for n in lengths]


def breaks(rule: dict[str, Any], cost: dict[str, list[list[int]]]) -> list[str]:
    """Return the calls of `cost` that take grippo longer than `rule` allows."""
    slow = []
    for name, pairs in cost.items():
        if not name.startswith(tuple(rule["calls"])):
            continue
        for length, (theirs, mine) in zip(rule["lengths"], pairs, strict=True):
            # `re`'s own count moves between runs, so a longer text has a margin too.
            most = rule["most_at_4" if length == 4 else "most_from_16"]
            if mine > theirs * most:
                slow.append(f"{name} at {length}: {theirs}/{mine}")
    # A script that compiles a pattern and uses it a few times gains too.
    length, times = rule["short"], rule["searches"]
    for name, pairs in cost.items():
        if name.startswith("search"):
            once = pairs[rule["lengths"].index(length)]
            theirs, mine = (
                c + times * s for c, s in zip(cost["compile"][0], once, strict=True)
            )
            if mine > theirs * rule["most_from_16"]:
                slow.append(
                    f"compile and {times} of {name} at {length}: {theirs}/{mine}"
                )
    return slow


def costs(table: dict[str, Any], loops: int) -> dict[str, Cost]:
    """Count each pattern of `table` grippo takes, on `re` and `grippo.re`."""
    from grippo import _grippo
    from grippo import re as ours

    counter, found = Instructions(), {}
    for kind in table["kinds"]:
        pattern = kind["pattern"]
        compiled = [module.compile(pattern) for module in (re, ours)]
        if not isinstance(compiled[1], _grippo._RePattern):
            continue
        cost = found[pattern] = {}
        for call, run in CALLS.items():
            for text, subjects in texts_of(call, kind, table["rule"]["lengths"]):
                cost[f"{call} {text}"] = [
                    [round(counter.of(loops, run, p, s)) for p in compiled]
                    for s in subjects
                ]
        cost["compile"] = [
            [round(counter.of(200, compile_cold, m, pattern)) for m in (re, ours)]
        ]
    return found


def lowest(loops: int, runs: int) -> dict[str, Cost]:
    """Return the lowest of each count over `runs` processes, as a hash seed moves some."""
    command = [sys.executable, __file__, "speed", "--in-process", "--loops", str(loops)]
    found: dict[str, Cost] = {}
    for seed in range(runs):
        done = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            check=True,
            env={**os.environ, "PYTHONHASHSEED": str(seed)},
        )
        for pattern, cost in json.loads(done.stdout).items():
            held = found.setdefault(pattern, cost)
            for call, pairs in cost.items():
                for low, pair in zip(held[call], pairs, strict=True):
                    low[:] = map(min, low, pair)
    return found


def speed(args: argparse.Namespace) -> int:
    """Count each kind of pattern on `re` and `grippo.re`, and return 1 where the table is wrong."""
    table = json.loads(KINDS.read_text(encoding="utf-8"))
    if args.in_process:
        print(json.dumps(costs(table, args.loops)))
        return 0
    found = lowest(args.loops, args.runs)
    rule, wrong = table["rule"], 0
    print("compile, re and grippo")
    for kind in table["kinds"]:
        pattern, name = kind["pattern"], kind["kind"]
        taken = pattern in found
        # grippo's `\w` and `\d` are Python 3.14's, so another Python keeps them on `re`.
        if sys.version_info[:2] != (3, 14) and re.search(r"\\[wd]", pattern):
            wrong += taken
            continue
        kind["cost"] = found.get(pattern, kind["cost"])
        if not kind["cost"]:
            # `re` has had this kind since before it was counted.
            wrong += kind["taken"]
            print(f"{'':18}  {name}: `{pattern}` is left to re, uncounted")
            continue
        slow = breaks(rule, kind["cost"])
        if args.write:
            kind["taken"] = not slow
        if kind["taken"] != taken or kind["taken"] == bool(slow):
            wrong += 1
        theirs, mine = kind["cost"]["compile"][0]
        where = "taken" if taken else "left to re"
        print(f"{theirs:>9}{mine:>9}  {name}: `{pattern}` is {where}")
        for line in slow:
            print(f"  slower than the rule allows: {line}")
    if args.write:
        text = json.dumps(table, indent=2)
        # The counts of a call on one line.
        text = re.sub(r"\[[\s\d,\[\]]+\]", lambda m: " ".join(m[0].split()), text)
        KINDS.write_text(text + "\n", encoding="utf-8")
        return 0
    return 1 if wrong else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("suite", help="run CPython's test_re.py on both")
    one.add_argument("--files", type=Path, help="where CPython's files are, or go")
    one.add_argument(
        "--side", choices=("re", "grippo", "count"), help=argparse.SUPPRESS
    )
    two = commands.add_parser("compare", help="compare generated cases")
    two.add_argument("--cases", type=int, default=200_000)
    two.add_argument("--seed", type=int, default=1)
    three = commands.add_parser("speed", help="count instructions a call")
    three.add_argument("--loops", type=int, default=2000)
    three.add_argument("--runs", type=int, default=5, help="processes to count in")
    three.add_argument("--in-process", action="store_true", help=argparse.SUPPRESS)
    three.add_argument("--write", action="store_true", help="write the table")
    args = parser.parse_args()
    if args.command == "suite" and args.side:
        print(json.dumps(run_suite(args.files, args.side)))
        return 0
    return {"suite": suite, "compare": compare, "speed": speed}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
