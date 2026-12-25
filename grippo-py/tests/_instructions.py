#  Project:   grippo
#  File:      grippo-py/tests/_instructions.py
#  Purpose:   What a call costs in user instructions, for a test that would else read a clock
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The counter of `scripts/py_call_cost.py`, for tests."""

import os
import runpy
from collections.abc import Callable
from pathlib import Path

import pytest


def instructions(call: Callable[..., object], *args: object) -> float:
    """Return the user instructions of one `call`."""
    pytest.importorskip("fcntl", reason="the counter is Linux's")
    cost = runpy.run_path(
        str(Path(__file__).parents[2] / "scripts" / "py_call_cost.py")
    )
    try:
        return cost["Instructions"]().of(1, call, *args)
    except SystemExit as why:
        if "GRIPPO_REQUIRE_PMU" in os.environ:
            raise
        pytest.skip(str(why))
