#  Project:   grippo
#  File:      grippo-py/python/grippo/framing.py
#  Purpose:   Records cut from a byte stream, and records written back as one
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Records cut from a byte stream, and records written back as one.

`Scanner` frames the chunks you feed it and `frames` reads a file object. To
both, a frame over `max_bytes`, bytes that don't frame and the end of input
inside a frame are items of the stream, not exceptions, and a MessagePack
value that is malformed is the last item, as nothing after it says where the
next one starts. `FramingPlan` splits or joins inputs by a config dict
(multi-line records, container logs, JSON arrays and OTLP exports) and raises
`FrameError` for those faults.
"""

from grippo._framing_types import FrameError, WriteError
from grippo._grippo import (
    CutFrame,
    Frame,
    FrameState,
    FramingPlan,
    MalformedFrame,
    OversizeFrame,
    Scanner,
    Writer,
    frames,
    write_frames,
)

__all__ = [
    "CutFrame",
    "Frame",
    "FrameError",
    "FrameState",
    "FramingPlan",
    "MalformedFrame",
    "OversizeFrame",
    "Scanner",
    "WriteError",
    "Writer",
    "frames",
    "write_frames",
]
