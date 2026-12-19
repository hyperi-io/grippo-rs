#  Project:   grippo
#  File:      grippo-py/python/grippo/windows/powershell.py
#  Purpose:   PowerShell command text read into words
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""PowerShell command text read into words, as its tokenizer reads them."""

from grippo._grippo import windows_powershell_args as args
from grippo._grippo import windows_powershell_normalized as normalized
from grippo._text_types import Arg

__all__ = ["Arg", "args", "normalized"]
