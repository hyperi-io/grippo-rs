#  Project:   grippo
#  File:      grippo-py/tests/test_package.py
#  Purpose:   The package's names, version and exceptions
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`grippo` exports one flat list of names, its wheel's version and its exceptions."""

import importlib.metadata
import pickle
import tomllib
from pathlib import Path

import grippo
import pytest
from grippo import GrippoError, PanicError, Program, ProgramSet, Refusal, _grippo

MANIFEST = Path(__file__).resolve().parents[1] / "Cargo.toml"


def test_every_public_name_is_exported() -> None:
    public = {name for name in dir(grippo) if not name.startswith("_")}
    assert set(grippo.__all__) == public
    assert len(grippo.__all__) == len(set(grippo.__all__))
    assert "__version__" not in grippo.__all__


def test_the_version_is_the_wheels() -> None:
    assert grippo.__version__ == importlib.metadata.version("grippo")
    crate = tomllib.loads(MANIFEST.read_text(encoding="utf-8"))["package"]["version"]
    # The wheel writes a prerelease such as 1.2.0-beta.1 as 1.2.0b1.
    assert grippo.__version__.startswith(crate.split("-")[0])


def test_every_grippo_error_is_an_exception() -> None:
    assert issubclass(GrippoError, Exception)
    for error in (PanicError, Refusal):
        assert issubclass(error, GrippoError)
        assert error.__module__ == "grippo"
        assert getattr(grippo, error.__name__) is error


def test_a_refusal_keeps_its_parts_through_pickle() -> None:
    with pytest.raises(GrippoError) as caught:
        Program.compile("a < b")
    ((_, listed),) = ProgramSet.compile(["x == 1", "a < b"]).refused()
    for refusal in (caught.value, listed):
        assert isinstance(refusal, Refusal)
        copy = pickle.loads(pickle.dumps(refusal))  # noqa: S301
        assert type(copy) is Refusal
        parts = (copy.why, copy.span, copy.error_class, copy.index)
        assert parts == (refusal.why, refusal.span, refusal.error_class, refusal.index)
        assert str(copy) == str(refusal)
    assert (caught.value.index, listed.index) == (None, 1)


def test_a_panic_raises_panic_error() -> None:
    panic = getattr(_grippo, "_panic", None)
    if panic is None:
        pytest.skip("a release build has no panic hook")
    with pytest.raises(PanicError, match="^grippo test panic$"):
        panic("grippo test panic")
