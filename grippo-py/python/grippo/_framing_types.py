#  Project:   grippo
#  File:      grippo-py/python/grippo/_framing_types.py
#  Purpose:   The exceptions framing, charset and decode raise
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The exceptions `grippo.framing`, `grippo.charset` and `grippo.decode` raise."""

from collections.abc import Iterable
from typing import Any

from grippo._errors import GrippoError


class FrameError(GrippoError, ValueError):
    """A framer couldn't make records of its input.

    Attributes:
        kind: `malformed`, `truncated`, `too_long`, `too_many` or `too_many_groups`.
        offset: Where the input breaks the framing, for `malformed`.
        length: The frame's length, for `truncated` and `too_long`.
        limit: The cap, for `too_long`, `too_many` and `too_many_groups`.
        frames: The `Frame`s made before the error, and for a stream framing the
            ones after the bad record too.
    """

    __module__ = "grippo.framing"

    def __init__(
        self,
        message: str,
        kind: str,
        offset: int | None = None,
        length: int | None = None,
        limit: int | None = None,
        frames: Iterable[Any] = (),
    ) -> None:
        self.frames: list[Any] = list(frames)
        super().__init__(message, kind, offset, length, limit, self.frames)
        self.kind = kind
        self.offset = offset
        self.length = length
        self.limit = limit

    def __str__(self) -> str:
        """Return the message."""
        return str(self.args[0])


class WriteError(GrippoError, ValueError):
    """A writer refused a record a reader wouldn't read back as itself.

    Attributes:
        kind: `empty`, `delimiter`, `carriage_return`, `not_counted`,
            `not_one_value`, `byte_order_mark` or `too_long`.
    """

    __module__ = "grippo.framing"

    def __init__(self, message: str, kind: str) -> None:
        super().__init__(message, kind)
        self.kind = kind

    def __str__(self) -> str:
        """Return the message."""
        return str(self.args[0])


class TranscodeError(GrippoError, ValueError):
    """A chunk didn't decode, or a transcoder was pushed after its last chunk.

    Attributes:
        kind: `malformed`, `too_large` or `finished`.
        charset: The charset's name, for `malformed`.
        offset: Where the bad sequence starts, counted over every chunk pushed.
        partial: The text decoded before the bad bytes.
    """

    __module__ = "grippo.charset"

    def __init__(
        self,
        message: str,
        kind: str,
        charset: str | None = None,
        offset: int | None = None,
        partial: str = "",
    ) -> None:
        super().__init__(message, kind, charset, offset, partial)
        self.kind = kind
        self.charset = charset
        self.offset = offset
        self.partial = partial

    def __str__(self) -> str:
        """Return the message."""
        return str(self.args[0])


class DecodeError(GrippoError, ValueError):
    """Input a decoder couldn't take.

    Attributes:
        kind: `malformed` for bytes that aren't the codec's, `limit` for output past `max_bytes`.
        offset: Where the input breaks the codec, for `malformed`.
        reason: What is wrong, or which bound was hit.
    """

    __module__ = "grippo.decode"

    def __init__(
        self,
        message: str,
        kind: str,
        offset: int | None = None,
        reason: str | None = None,
    ) -> None:
        super().__init__(message, kind, offset, reason)
        self.kind = kind
        self.offset = offset
        self.reason = reason

    def __str__(self) -> str:
        """Return the message."""
        return str(self.args[0])
