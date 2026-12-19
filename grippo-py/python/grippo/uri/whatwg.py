#  Project:   grippo
#  File:      grippo-py/python/grippo/uri/whatwg.py
#  Purpose:   URLs read as the WHATWG URL Standard reads them
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""URLs read as the WHATWG URL Standard reads them: normalised, as browsers do."""

from grippo._grippo import WhatwgUri
from grippo._grippo import uri_whatwg_parse as parse

__all__ = ["WhatwgUri", "parse"]
