#  Project:   grippo
#  File:      grippo-py/python/grippo/convert.py
#  Purpose:   Field text and values read as an integer, a float, a boolean or an IP address
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Field text and values converted to a typed value, as Rust's and Java's readings do.

`parse_int`, `parse_float`, `parse_bool` and `parse_ip` read text. `to_int`,
`to_float`, `to_bool` and `to_ip` read a Python value (`grippo::convert::int`,
`float`, `bool` and `ip`). They raise `ConvertError`, a `ValueError`.
`java_format_double` and `java_trim` write and trim as Java's `Double.toString` and
`String.trim` do.
"""

from grippo._grippo import convert_java_format_double as java_format_double
from grippo._grippo import convert_java_trim as java_trim
from grippo._grippo import convert_narrow as narrow
from grippo._grippo import convert_parse_bool as parse_bool
from grippo._grippo import convert_parse_bool_words as parse_bool_words
from grippo._grippo import convert_parse_float as parse_float
from grippo._grippo import convert_parse_int as parse_int
from grippo._grippo import convert_parse_ip as parse_ip
from grippo._grippo import convert_to_bool as to_bool
from grippo._grippo import convert_to_float as to_float
from grippo._grippo import convert_to_int as to_int
from grippo._grippo import convert_to_ip as to_ip
from grippo._grippo import convert_truncate as truncate
from grippo._text_types import ConvertError, IpText

__all__ = [
    "ConvertError",
    "IpText",
    "java_format_double",
    "java_trim",
    "narrow",
    "parse_bool",
    "parse_bool_words",
    "parse_float",
    "parse_int",
    "parse_ip",
    "to_bool",
    "to_float",
    "to_int",
    "to_ip",
    "truncate",
]
