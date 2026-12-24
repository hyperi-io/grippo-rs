#  Project:   grippo
#  File:      grippo-py/tests/test_stubs.py
#  Purpose:   The type stub says what the compiled module has
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`python/grippo/_grippo.pyi` against the built `grippo._grippo`, by mypy's stubtest."""

import ast
import subprocess
import sys
from pathlib import Path

from grippo import _grippo
from mypy import api

ALLOW = Path(__file__).with_name("stubtest_allow.txt")


def test_the_stub_matches_the_compiled_module() -> None:
    run = subprocess.run(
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


def test_the_package_type_checks() -> None:
    source = Path(__file__).parent.parent / "python"
    found, failed, code = api.run(["--strict", str(source)])
    assert code == 0, found + failed


def test_the_stub_lists_every_public_name_in_all() -> None:
    stub = Path(__file__).parent.parent / "python" / "grippo" / "_grippo.pyi"
    tree = ast.parse(stub.read_text(encoding="utf-8"))
    listed: list[str] = []
    defined: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            unhashable = "__hash__: ClassVar[None]" in map(ast.unparse, node.body)
            made = getattr(_grippo, node.name, None)
            if made is not None:
                assert (made.__hash__ is None) == unhashable, node.name
        if isinstance(node, ast.ClassDef | ast.FunctionDef):
            defined.add(node.name)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            defined.add(node.target.id)
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if names == ["__all__"] and isinstance(node.value, ast.List):
                listed = [ast.literal_eval(item) for item in node.value.elts]
            defined.update(names)
    public = {name for name in defined if not name.startswith("_")}
    assert len(listed) == len(set(listed))
    assert sorted(public - set(listed)) == []
