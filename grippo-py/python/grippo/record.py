#  Project:   grippo
#  File:      grippo-py/python/grippo/record.py
#  Purpose:   A text line and layered records, read by field path
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Records other than raw JSON, read by field path.

`Line` is a text line read as the record `{"message": line}`. `LayerPlan` reads a
record whose fields hold other formats, layer on layer, as one record.
"""

from grippo._grippo import RECORD_MAX_LAYERS as MAX_LAYERS
from grippo._grippo import LayerPlan, Line

__all__ = ["MAX_LAYERS", "LayerPlan", "Line"]
