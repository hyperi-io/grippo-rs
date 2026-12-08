#  Project:   grippo
#  File:      grippo-py/tests/_extras.py
#  Purpose:   Test dependencies the wheel's pytest environment may not hold
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`optional` imports a test-only package, and fails where the gate needs it.

`hyperi-ci` tests a wheel in an environment of pytest and the wheel alone, so
a test that needs hypothesis or mypy skips there. `scripts/py_gate.py` sets
`GRIPPO_PY_FULL=1` with both installed, and a missing one is then an error.
"""

import importlib
import os
from types import ModuleType

import pytest

FULL = os.environ.get("GRIPPO_PY_FULL") == "1"


def optional(name: str) -> ModuleType:
    """Return the module `name`, skipping the test file when it isn't installed."""
    if FULL:
        return importlib.import_module(name)
    return pytest.importorskip(name)
