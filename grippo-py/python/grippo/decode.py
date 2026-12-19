#  Project:   grippo
#  File:      grippo-py/python/grippo/decode.py
#  Purpose:   Decoding layers: base64, hex, compression, UTF-16, code pages and rsyslog escapes
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Decoding layers, each bounded by the bytes it may write.

A `Decoder` stops at `max_bytes` (16 MiB by default) and raises `DecodeError`
for input that would decode past it, so a small compressed input can't grow
without bound. zstd isn't built in.
"""

from grippo._framing_types import DecodeError
from grippo._grippo import Decoder

__all__ = ["DecodeError", "Decoder"]
