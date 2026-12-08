#  Project:   grippo
#  File:      grippo-py/tests/test_errors.py
#  Purpose:   A panic is an Exception and each error type has a trigger
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""A Rust panic raises `PanicError`, an `Exception`, and never kills the interpreter.

pyo3 raises a bare panic as `PanicException`, a `BaseException` that
`except Exception` misses. The binding catches it and raises `PanicError`.
"""

import inspect
import itertools

import grippo
import pytest
from grippo import (
    Field,
    GrippoError,
    LiteralSet,
    PanicError,
    Program,
    ProgramSet,
    Refusal,
    Scrubber,
    ScrubRules,
    StrMatcher,
    ValueProgram,
    _grippo,
    names,
)

JUNK = [
    None,
    0,
    -1,
    2**70,
    1.5,
    float("nan"),
    "",
    "x",
    "\ud800",
    b"",
    b"\xff",
    [],
    [None],
    ["a", 1],
    {},
    object(),
]


def test_panic_error_is_an_exception_and_no_base_exception() -> None:
    assert issubclass(PanicError, Exception)
    assert issubclass(PanicError, GrippoError)
    assert [c.__name__ for c in PanicError.__mro__] == [
        "PanicError",
        "GrippoError",
        "Exception",
        "BaseException",
        "object",
    ]


def test_a_panic_is_caught_by_except_exception() -> None:
    panic = getattr(_grippo, "_panic", None)
    if panic is None:
        pytest.skip("a release build has no panic hook")
    try:
        panic("boom")
    except Exception as caught:  # noqa: BLE001
        assert type(caught) is PanicError
        assert str(caught) == "boom"
    else:
        pytest.fail("the panic hook returned")


@pytest.mark.parametrize(
    ("call", "error", "message"),
    [
        (lambda: Scrubber(layers=[]), ValueError, "layers is empty"),
        (lambda: Scrubber(layers=["nope"]), ValueError, "no layer named"),
        (lambda: Scrubber(redaction="nope"), ValueError, "redaction is"),
        (lambda: Scrubber(redaction="hash"), ValueError, "needs hash_key"),
        (
            lambda: Scrubber(redaction="mask", hash_key=b"k" * 16),
            ValueError,
            "hash_key",
        ),
        (
            lambda: Scrubber(redaction="hash", hash_key=b"short"),
            ValueError,
            "short_hash_key",
        ),
        (lambda: Scrubber(config="[["), ValueError, "."),
        (lambda: Scrubber(only_rules=["no-such-rule"]), ValueError, "no-such-rule"),
        (lambda: Scrubber(credential_terms=["--"]), ValueError, "."),
        (lambda: Scrubber().scrub_value({}, max_depth=1001), ValueError, "1000"),
        (lambda: ScrubRules(layers=["nope"]), ValueError, "no layer named"),
        (lambda: ScrubRules(layers=["secret"]).policy(layers=["pii"]), ValueError, "."),
        (lambda: grippo.known_rules("[["), ValueError, "."),
        (lambda: grippo.is_credential_name("a", extra=["--"]), ValueError, "."),
        (lambda: Field("NOPE"), ValueError, "no field named"),
        (lambda: LiteralSet("abc"), TypeError, "iterable of str"),
        (lambda: LiteralSet([1]), TypeError, "."),
        (lambda: LiteralSet([""]), ValueError, "empty"),
        (lambda: StrMatcher(""), ValueError, "empty"),
        (lambda: StrMatcher("("), ValueError, "."),
        (lambda: Program.compile("a == 1").eval(1), TypeError, "bytes or str"),
        (lambda: ProgramSet.compile("a == 1"), TypeError, "."),
        (lambda: ValueProgram.compile("a").eval("{}"), ValueError, "missing_root"),
        (lambda: names("'"), Refusal, "no closing quote"),
    ],
)
def test_each_bad_argument_raises_the_error_its_docs_name(
    call: object, error: type[Exception], message: str
) -> None:
    with pytest.raises(error, match=message) as caught:
        call()  # ty: ignore[call-non-callable]
    assert not isinstance(caught.value, PanicError)


def test_a_refusal_is_a_grippo_error_and_not_a_value_error() -> None:
    with pytest.raises(GrippoError) as caught:
        Program.compile("a < b")
    assert type(caught.value) is Refusal
    assert not isinstance(caught.value, ValueError | TypeError | PanicError)


def instances() -> list[object]:
    return [
        Scrubber(),
        ScrubRules(),
        Field("IPV4"),
        LiteralSet(["a"]),
        StrMatcher("a"),
        Program.compile("a == 1"),
        ValueProgram.compile("a"),
        ProgramSet.compile(["a == 1"]),
        names("a"),
        Scrubber().scrub_text("a")[1],
    ]


def callables() -> list[tuple[str, object]]:
    found: list[tuple[str, object]] = []
    for name in grippo.__all__:
        item = getattr(grippo, name)
        is_error = inspect.isclass(item) and issubclass(item, Exception)
        if callable(item) and not is_error:
            found.append((name, item))
    for instance in instances():
        for name in dir(instance):
            attr = getattr(instance, name)
            if not name.startswith("_") and callable(attr):
                found.append((f"{type(instance).__name__}.{name}", attr))
    for cls in (Program, ValueProgram, ProgramSet):
        found.append((f"{cls.__name__}.compile", cls.compile))
    return found


def test_no_junk_argument_panics_or_escapes_as_a_base_exception() -> None:
    calls = 0
    for name, function in callables():
        for count in (0, 1, 2):
            for args in itertools.product(JUNK, repeat=count):
                try:
                    function(*args)  # ty: ignore[call-non-callable]
                except PanicError as error:
                    pytest.fail(f"{name}{args!r} panicked: {error}")
                except Exception:  # noqa: BLE001, S110
                    pass
                calls += 1
    assert calls > 5_000
