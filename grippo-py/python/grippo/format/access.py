#  Project:   grippo
#  File:      grippo-py/python/grippo/format/access.py
#  Purpose:   Web server access logs read by the format string that wrote them
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""A parser for an nginx `log_format` or an Apache `LogFormat`, from the string itself."""

from grippo._grippo import access_apache as apache
from grippo._grippo import access_nginx as nginx

__all__ = ["apache", "nginx"]
