#  Project:   grippo
#  File:      grippo-py/python/grippo/_errors.py
#  Purpose:   The exceptions grippo raises
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The exceptions grippo raises, each a `GrippoError`."""

from collections.abc import Iterable

from grippo._rows import Diag


class GrippoError(Exception):
    """An error grippo raises.

    An argument grippo can't take is still a `ValueError` or `TypeError`.
    """

    __module__ = "grippo"


class PanicError(GrippoError):
    """grippo panicked, which is a bug in grippo whatever the input."""

    __module__ = "grippo"


class Refusal(GrippoError):
    """The first form of a CEL text outside what grippo runs.

    The caller runs its own interpreter for that text, or compiles it with
    `fallback=True`.

    Attributes:
        why: What the form is, such as `a comparison between two fields`.
        span: `(start, end)` of the form in the text, as `str` indices.
        error_class: `refused` for a form outside what grippo runs,
            `malformed` for text that isn't an expression, or `limit` for
            text nested deeper than grippo or cel compiles.
        index: The text's place in the texts a `ProgramSet` compiled, None
            for one text.
        diags: A `grippo.expr.Diag` for each error cel made of the text when
            `grippo.expr.check` raised it, empty for any other refusal.
    """

    __module__ = "grippo"

    def __init__(
        self,
        why: str,
        span: tuple[int, int],
        error_class: str,
        index: int | None = None,
        diags: Iterable[Diag] | None = None,
    ) -> None:
        super().__init__(why, span, error_class)
        self.why = why
        self.span = span
        self.error_class = error_class
        self.index = index
        self.diags: list[Diag] = [] if diags is None else list(diags)

    def __str__(self) -> str:
        """Return the form and where it sits, as `why at start..end`."""
        start, end = self.span
        return f"{self.why} at {start}..{end}"
