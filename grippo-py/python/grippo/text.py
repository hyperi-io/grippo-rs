#  Project:   grippo
#  File:      grippo-py/python/grippo/text.py
#  Purpose:   Text cleaned and filled in
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Text cleaned and filled in: white space, line breaks, code names and `${NAME}`."""

from grippo._grippo import text_collapse_whitespace as collapse_whitespace
from grippo._grippo import text_escape_line_breaks as escape_line_breaks
from grippo._grippo import text_expand_vars as expand_vars
from grippo._grippo import text_name_words as name_words
from grippo._grippo import text_to_camel_case as to_camel_case
from grippo._grippo import text_to_kebab_case as to_kebab_case
from grippo._grippo import text_to_pascal_case as to_pascal_case
from grippo._grippo import text_to_snake_case as to_snake_case

__all__ = [
    "collapse_whitespace",
    "escape_line_breaks",
    "expand_vars",
    "name_words",
    "to_camel_case",
    "to_kebab_case",
    "to_pascal_case",
    "to_snake_case",
]
