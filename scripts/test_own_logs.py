"""Tests for own_logs' docker helper, whose parsed output is read from stdout."""

import sys
from pathlib import Path

import own_logs
import pytest


def test_docker_returns_stdout_and_adds_stderr_only_when_asked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub = tmp_path / "docker_stub.py"
    stub.write_text(
        "import sys\nprint('listing')\nprint('a warning', file=sys.stderr)\n",
        encoding="utf-8",
        newline="\n",
    )
    monkeypatch.setattr(own_logs, "DOCKER", [sys.executable, str(stub)])

    assert own_logs.docker("exec", "own-server", "dpkg-query") == "listing\n"
    assert own_logs.docker("logs", "own-zk1", with_stderr=True) == (
        "listing\na warning\n"
    )
