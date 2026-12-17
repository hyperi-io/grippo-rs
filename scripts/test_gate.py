"""Tests for gate.sh's bench feature steps, run under bash with a stub python3."""

import os
import subprocess
from pathlib import Path

GATE = Path(__file__).resolve().parent / "gate.sh"


def test_a_failing_feature_listing_fails_the_bench_feature_steps(
    tmp_path: Path,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "python3"
    stub.write_text(
        "#!/bin/sh\necho 'no features' >&2\nexit 3\n", encoding="utf-8", newline="\n"
    )
    stub.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "GATE_DIR": str(tmp_path / "gate"),
    }
    script = (
        f'source "{GATE}"; failed=0; bench_feature_steps; echo "failed=${{failed}}"'
    )

    done = subprocess.run(
        ["bash", "-c", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        check=False,
    )

    assert done.returncode == 0, done.stderr
    assert "GATE gate_features rc=3, bench-features steps not run" in done.stdout
    assert "failed=1" in done.stdout
