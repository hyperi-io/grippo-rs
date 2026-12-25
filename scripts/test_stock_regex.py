"""The regex crate the benches compare against is built on its default features."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.skipif(shutil.which("cargo") is None, reason="needs cargo")
@pytest.mark.parametrize("package", ["grippo", "grippo-bench"])
def test_regex_has_its_own_engines(package: str) -> None:
    """Sharing grippo's regex-automata would give regex a full DFA, as `dfa-build` does.

    Its default features turn on the lazy DFA and the one-pass engine.
    """
    cmd = ["cargo", "tree", "--locked", "-p", package, "--all-features"]
    cmd += ["-e", "normal,dev", "--prefix", "depth", "-f", " {p} [{f}]"]
    done = subprocess.run(
        cmd,
        cwd=ROOT,
        check=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    engines: set[str] = set()
    path: list[str] = []
    for line in done.stdout.splitlines():
        depth, _, crate = line.partition(" ")
        if not depth.isdigit():
            continue
        path[int(depth) :] = [crate]
        if crate.startswith("regex-automata ") and path[-2].startswith("regex v"):
            engines.add(crate)
    assert engines, "cargo tree shows no regex-automata under regex"
    for engine in engines:
        built = set(re.split(r"[\[\], ]+", engine))
        assert "dfa-build" not in built
        assert built >= {"hybrid", "dfa-onepass", "perf-inline", "perf-literal"}
