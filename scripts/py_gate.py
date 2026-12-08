#!/usr/bin/env python3
#  Project:   grippo
#  File:      scripts/py_gate.py
#  Purpose:   grippo-py's tests on each Python in test_pythons, with hypothesis and mypy
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Build grippo-py's debug wheel on each Python `test_pythons` lists and test it.

hyperi-ci runs the tests in an environment of pytest and the wheel alone, so
the hypothesis and stubtest tests skip there. This runs them, with
`GRIPPO_PY_FULL=1` so a missing extra fails the run. `quality.local_gates`
in `.hyperi-ci.yaml` calls it from `hyperi-ci check`.
"""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MATURIN = "maturin==1.16.0"
EXTRAS = ["pytest", "hypothesis==6.170.17", "mypy==2.4.1"]


def test_pythons() -> list[str]:
    """Return the interpreters `build.python_bindings.test_pythons` names."""
    config = (ROOT / ".hyperi-ci.yaml").read_text(encoding="utf-8")
    listed = re.search(r"^\s*test_pythons:\s*\[(.*?)\]", config, re.MULTILINE)
    if listed is None:
        sys.exit("py_gate: .hyperi-ci.yaml has no test_pythons list")
    return [p.strip(" \"'") for p in listed.group(1).split(",") if p.strip()]


def run(argv: list[str], env: dict[str, str] | None = None) -> int:
    print("+", " ".join(argv), flush=True)  # noqa: T201
    return subprocess.run(argv, cwd=ROOT, env=env, check=False).returncode  # noqa: S603


def interpreter(python: str) -> str:
    """Return the executable of `python`, installed by uv when it is missing.

    A bare `3.14` is asked for as `3.14+gil`: uv takes the newest patch release,
    which can be the free-threaded build, and `3.14t` names that one.
    """
    if run(["uv", "python", "install", python]) != 0:
        sys.exit(f"py_gate: uv can't install Python {python}")
    request = f"{python}+gil" if re.fullmatch(r"\d+\.\d+", python) else python
    found = subprocess.run(  # noqa: S603
        ["uv", "python", "find", request],  # noqa: S607
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return found.stdout.strip()


def main() -> int:
    """Test each Python named before `--` on the command line, else `test_pythons`.

    Whatever follows `--` goes to pytest.
    """
    args = sys.argv[1:]
    split = args.index("--") if "--" in args else len(args)
    named, pytest_args = args[:split], args[split + 1 :]
    for python in named or test_pythons():
        exe = interpreter(python)
        with tempfile.TemporaryDirectory(prefix="grippo-py-gate-") as out:
            build = [
                "uvx",
                "--from",
                MATURIN,
                "maturin",
                "build",
                "--manifest-path",
                "grippo-py/Cargo.toml",
                "--interpreter",
                exe,
                "--out",
                out,
            ]
            if (code := run(build)) != 0:
                return code
            (wheel,) = Path(out).glob("*.whl")
            withs = [arg for extra in EXTRAS for arg in ("--with", extra)]
            test = [
                "uv",
                "run",
                "--isolated",
                "--no-project",
                "--python",
                exe,
                *withs,
                "--with",
                str(wheel),
                "pytest",
                "--durations=12",
                "grippo-py/tests",
                *pytest_args,
            ]
            env = {**os.environ, "GRIPPO_PY_FULL": "1"}
            if (code := run(test, env)) != 0:
                return code
    return 0


if __name__ == "__main__":
    sys.exit(main())
