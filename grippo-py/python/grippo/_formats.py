#  Project:   grippo
#  File:      grippo-py/python/grippo/_formats.py
#  Purpose:   The errors and rows ParsePlan and the format parsers return
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The exceptions a `ParsePlan` or a format parser raises, and the rows of a trace."""

from typing import NamedTuple

from grippo._errors import GrippoError


class PlanError(GrippoError, ValueError):
    """A parse config that doesn't compile into a plan."""

    __module__ = "grippo"


class ChainError(PlanError):
    """A chain string that isn't a chain.

    Attributes:
        offset: Byte offset into the chain where it breaks.
    """

    __module__ = "grippo"

    def __init__(self, message: str, offset: int) -> None:
        super().__init__(message, offset)
        self.offset = offset

    def __str__(self) -> str:
        """Return the message, which names the offset."""
        return str(self.args[0])


class ResolveError(PlanError):
    """A parser name or its settings the registry can't build.

    Attributes:
        name: The name asked for, empty when the error names none.
        kind: `unknown`, `not_registered`, `feature_off`, `bad_name`,
            `dotted_instance`, `undetectable`, `settings` or `other`.
    """

    __module__ = "grippo"

    def __init__(self, message: str, name: str, kind: str) -> None:
        super().__init__(message, name, kind)
        self.name = name
        self.kind = kind

    def __str__(self) -> str:
        """Return the message."""
        return str(self.args[0])


class ParseError(GrippoError):
    """A parser took its input and found it broken.

    Attributes:
        kind: `malformed`, `incomplete`, `limit`, `frame` or `other`.
        offset: Byte offset into the failing parser's own input, which is a
            nested field's value where the chain read one, or `None`.
        reason: What is wrong there.
    """

    __module__ = "grippo"

    def __init__(self, kind: str, offset: int | None, reason: str) -> None:
        super().__init__(kind, offset, reason)
        self.kind = kind
        self.offset = offset
        self.reason = reason

    def __str__(self) -> str:
        """Return the reason, with the offset when there is one."""
        if self.offset is None:
            return self.reason
        return f"{self.reason} at byte {self.offset}"


class TraceStep(NamedTuple):
    """What one hop did with one input.

    `input` is `record`, `body` or `field`, with `field` the name of the
    value a parent wrote. `event` is `parsed`, `fallback_parsed`, `error`,
    `unparsed`, `rejected`, `no_body`, `no_field`, `truncated`, `depth_limit`
    or `detection_dropped`, and `error` is set for `error`. `parent` is an
    index into the trace.
    """

    hop: int
    parent: int | None
    input: str
    field: str | None
    parser: str | None
    event: str
    error: ParseError | None
    kept: bool


TraceStep.__module__ = "grippo"
