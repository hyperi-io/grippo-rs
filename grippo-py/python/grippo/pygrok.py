#  Project:   grippo
#  File:      grippo-py/python/grippo/pygrok.py
#  Purpose:   pygrok's API, on grippo's grok where it gives pygrok's answer
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""pygrok 1.0.0's API: change `from pygrok import Grok` to `from grippo.pygrok import Grok`.

A pattern grippo can't show to give pygrok's answer runs on the `regex` package, as it does
in pygrok. New code takes `grippo.grok`.
"""

import os
from collections.abc import Mapping
from typing import Any

from grippo._pygrok_native import compiled
from grippo._pygrok_read import defaults, expand, read, regex

__all__ = ["Grok", "Pattern"]


class Pattern:
    """A named definition.

    Attributes:
        pattern_name: The name a `%{NAME}` gives.
        regex_str: The definition's text.
        sub_patterns: Always empty, as in pygrok.
    """

    def __init__(
        self,
        pattern_name: str,
        regex_str: str,
        sub_patterns: Mapping[str, Any] | None = None,
    ) -> None:
        self.pattern_name = pattern_name
        self.regex_str = regex_str
        self.sub_patterns = {} if sub_patterns is None else sub_patterns

    def __str__(self) -> str:
        return f"<Pattern:{self.pattern_name},  {self.regex_str},  {self.sub_patterns}>"


class Grok:
    """A pattern, compiled once and matched against many texts.

    Attributes:
        pattern: The pattern as given.
        custom_patterns_dir: The folder of definitions, or `None`.
        type_mapper: The type each `%{NAME:field:type}` gives its field.
    """

    def __init__(
        self,
        pattern: str,
        custom_patterns_dir: str | os.PathLike[str] | None = None,
        custom_patterns: Mapping[str, str] = {},
    ) -> None:
        """Compile `pattern` over the defaults, then the folder's files, then `custom_patterns`.

        Raises:
            KeyError: For a name with no definition.
            regex.error: For a pattern that doesn't compile.
            RecursionError: For a definition that refers to itself.
            ImportError: For a pattern that needs the `regex` package where it isn't installed.
        """
        self.pattern = pattern
        self.custom_patterns_dir = custom_patterns_dir
        self.type_mapper: dict[str, str] = {}
        self._custom: dict[str, str] = {}
        if custom_patterns_dir is not None:
            for name in os.listdir(custom_patterns_dir):
                self._custom.update(read(os.path.join(custom_patterns_dir, name)))
        self._custom.update(custom_patterns.items())
        self._predefined: dict[str, Pattern] | None = None
        # The pattern as `regex` compiles it, and what a caller assigned in its place.
        self._made: Any = None
        self._assigned: Any = None
        self._text = expand(pattern, defaults() | self._custom, self.type_mapper)
        self._matcher, self._odd, self._anchored = compiled(self._text)
        if self._matcher is None:
            self._made = regex().compile(self._text)

    @property
    def predefined_patterns(self) -> dict[str, Pattern]:
        """Every definition the pattern was compiled with, by name."""
        if self._predefined is None:
            held = defaults() | self._custom
            self._predefined = {
                name: Pattern(name, text) for name, text in held.items()
            }
        return self._predefined

    @predefined_patterns.setter
    def predefined_patterns(self, value: dict[str, Pattern]) -> None:
        self._predefined = value

    @property
    def regex_obj(self) -> Any:
        """The pattern compiled by `regex`. One assigned here is the one `match` runs."""
        if self._assigned is not None:
            return self._assigned
        if self._made is None:
            self._made = regex().compile(self._text)
        return self._made

    @regex_obj.setter
    def regex_obj(self, value: Any) -> None:
        self._assigned = value
        self._matcher = None

    def match(self, text: str) -> dict[str, Any] | None:
        """Return the fields of the first match in `text`, or `None` where nothing matches.

        A field that took no part is `None`.

        Raises:
            ValueError: For an `int` or a `float` field whose text isn't one.
        """
        found: Any = NotImplemented
        # Another thread may set `regex_obj`, which clears `_matcher`.
        matcher = self._matcher
        if (
            matcher is not None
            and isinstance(text, str)
            and (text.isascii() or not self._odd or self._odd.search(text) is None)
            and not (self._anchored and "\n" in text)
        ):
            found = matcher.groupdict(text)
        if found is NotImplemented:
            match = self.regex_obj.search(text)
            found = None if match is None else match.groupdict()
        if found is None:
            return None
        fields: dict[str, Any] = found
        for name, kind in self.type_mapper.items():
            value = fields.get(name)
            if value is not None and kind in ("int", "float"):
                fields[name] = int(value) if kind == "int" else float(value)
        return fields
