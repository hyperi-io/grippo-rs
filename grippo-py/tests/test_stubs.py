#  Project:   grippo
#  File:      grippo-py/tests/test_stubs.py
#  Purpose:   The type stub says what the compiled module has
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`python/grippo/_grippo.pyi` against the built `grippo._grippo`, by mypy's stubtest."""

import subprocess
import sys
from pathlib import Path

from _extras import optional

optional("mypy")

ALLOW = Path(__file__).with_name("stubtest_allow.txt")


def test_the_stub_matches_the_compiled_module() -> None:
    run = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "mypy.stubtest",
            "grippo._grippo",
            "--allowlist",
            str(ALLOW),
            "--ignore-unused-allowlist",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert run.returncode == 0, run.stdout + run.stderr
