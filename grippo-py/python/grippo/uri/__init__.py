#  Project:   grippo
#  File:      grippo-py/python/grippo/uri/__init__.py
#  Purpose:   URI references split into parts
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""URI references split into parts.

`split` is RFC 3986's generic split and never fails. `java` reads a reference
as `java.net.URI` does, `whatwg` as browsers do, and `percent` decodes escapes.
"""

from grippo._grippo import uri_extension as extension
from grippo._grippo import uri_split as split
from grippo._text_types import UriRef
from grippo.uri import java, percent, whatwg

__all__ = ["UriRef", "extension", "java", "percent", "split", "whatwg"]
