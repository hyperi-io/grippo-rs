#  Project:   grippo
#  File:      grippo-py/python/grippo/windows/__init__.py
#  Purpose:   A Windows command line split into arguments
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""A Windows command line split into arguments as the Microsoft C runtime reads it.

`argv` gives each argument's span. `normalized` gives the span with the value
the program receives, so a rule keyed on the value can't be dodged by quoting.
`powershell` reads command text as PowerShell does.
"""

from grippo._grippo import windows_argv as argv
from grippo._grippo import windows_normalized as normalized
from grippo._text_types import Arg
from grippo.windows import powershell

__all__ = ["Arg", "argv", "normalized", "powershell"]
