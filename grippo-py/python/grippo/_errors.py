#  Project:   grippo
#  File:      grippo-py/python/grippo/_errors.py
#  Purpose:   The exceptions grippo raises
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The exceptions grippo raises, each a `GrippoError`."""

from collections.abc import Iterable

from grippo._grippo import _brief_message
from grippo._rows import Diag


class GrippoError(Exception):
    """An error grippo raises.

    An argument grippo can't take is still a `ValueError` or `TypeError`.

    Attributes:
        error_class: The word grippo classes the error as: `malformed`,
            `missing`, `limit`, `type`, `range`, `refused`, `state` or
            `external`. None where grippo gives it no class: a panic, or a
            config the JSON reader rejects.
    """

    __module__ = "grippo"
    error_class: str | None = None

    def __str__(self) -> str:
        """Return the message, which an error with more to say holds first."""
        return str(self.args[0]) if self.args else ""


class PanicError(GrippoError):
    """grippo panicked, which is a bug in grippo whatever the input."""

    __module__ = "grippo"


class BacktrackLimitError(GrippoError):
    """A backtracking search passed its step limit before it finished."""

    __module__ = "grippo"
    error_class = "limit"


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
        why = _brief_message(self.why)
        try:
            start, end = self.span
        except (TypeError, ValueError):
            return why
        return f"{why} at {_brief_message(start)}..{_brief_message(end)}"


class TimeError(GrippoError, ValueError):
    """A timestamp grippo couldn't read, or couldn't write.

    Attributes:
        kind: `shape` (the text isn't in the format), `no_year`, `syntax`,
            `range`, `never`, `unit_needed`, `dst`, `zone` or `other`.
        detail: What `kind` found: the field out of range for `range`
            (`year`, `month`, `day`, `hour`, `minute`, `second`, `offset`,
            `instant`, `field`, `impossible` or `incomplete`), `gap` or `fold`
            for `dst`, and `unknown`, `no_system_zone` or `ambiguous` for
            `zone`. `None` for any other kind.
    """

    __module__ = "grippo.time"

    def __init__(self, message: str, kind: str, detail: str | None = None) -> None:
        super().__init__(message, kind, detail)
        self.kind = kind
        self.detail = detail


class RangeError(TimeError):
    """The parts of a timestamp don't make a real instant."""

    __module__ = "grippo.time"


class ZoneError(TimeError):
    """Zone text that names no zone, or an ambiguous one."""

    __module__ = "grippo.time"


class FormatError(GrippoError, ValueError):
    """A time format that doesn't build.

    Attributes:
        kind: `directive` for a strptime directive with no reader, or
            `pattern` for a Java-style pattern that doesn't build.
    """

    __module__ = "grippo.time"

    def __init__(self, message: str, kind: str) -> None:
        super().__init__(message, kind)
        self.kind = kind
