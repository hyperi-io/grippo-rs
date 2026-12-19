#  Project:   grippo
#  File:      grippo-py/python/grippo/uri/java.py
#  Purpose:   URI parts as java.net.URI reads them
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""URI parts as `java.net.URI` reads them, with `java.net.URL` as the fallback."""

from grippo._grippo import uri_java_parts as parts
from grippo._text_types import JavaParts

__all__ = ["JavaParts", "parts"]
