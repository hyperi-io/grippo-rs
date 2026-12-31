#  Project:   grippo
#  File:      grippo-py/python/grippo/re.py
#  Purpose:   Python's `re`, with grippo's matcher under the patterns it takes
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Python's `re`, faster: change `import re` to `from grippo import re`.

Two kinds of pattern run on grippo, and `re` compiles every other: one that stands
for a few fixed texts, such as `GET|POST` or `[Ee]rror`, and a row of characters and
classes that starts with a repeated class or `^`, such as `([a-z]+)=([0-9]+)`. The
functions, flags, warnings and errors are the running interpreter's own. `re` also reads
every text that isn't a `str` or a `bytes` itself, such as a `bytearray` or a subclass, a
`str` with a lone surrogate, and one of up to 1,024 bytes with a character past U+07FF
where the pattern has a long count of `\\w`, such as `\\w{1,20}`. Its match is an
`re.Match`, so test `m.re == p`, not `is`.
"""

from __future__ import annotations

import re as _re
import types
from contextlib import suppress as _suppress

from grippo._grippo import _re_compile, _ReMatch, _RePattern

TYPE_CHECKING = False
if TYPE_CHECKING:
    from re import *
    from typing import Any


def _rebound(value: Any, module: Any, names: dict[str, Any]) -> Any:
    """Return `value`, or a copy that reads `names` when it is a function of `module`."""
    if not isinstance(value, types.FunctionType) or value.__globals__ is not vars(
        module
    ):
        return value
    copy = types.FunctionType(
        value.__code__, names, value.__name__, value.__defaults__, value.__closure__
    )
    copy.__kwdefaults__ = value.__kwdefaults__
    copy.__doc__ = value.__doc__
    # `__text_signature__` lives here.
    copy.__dict__.update(value.__dict__)
    return copy


def _fill(names: dict[str, Any], module: Any) -> None:
    """Add what `names`, those of a module standing in for `module`, lacks of it."""
    for name, value in tuple(vars(module).items()):
        # `__path__` would make a package of it.
        if name not in names and name != "__path__":
            names[name] = _rebound(value, module, names)


_fill(globals(), _re)


class _Kind(type):
    """A type both a library's objects and grippo's are instances of, as closed as its own."""

    _kinds: tuple[type, type]
    _find: Any

    # The types of `grippo.regex` extend those of `grippo.re`, and aren't of this kind.
    def __instancecheck__(cls, instance: object) -> bool:
        return instance.__class__ in cls._kinds

    def __subclasscheck__(cls, subclass: type) -> bool:
        return subclass is cls or (
            issubclass(subclass, cls._kinds) and subclass in cls._kinds
        )

    def __setattr__(cls, name: str, _value: object) -> None:
        raise TypeError(
            f"cannot set {name!r} attribute of immutable type"
            f" '{cls.__module__}.{cls.__name__}'"
        )

    def __delattr__(cls, name: str) -> None:
        _Kind.__setattr__(cls, name, None)


def _forward(method: str, theirs: Any, ours: Any) -> Any:
    """Return `method` as a function of the object, as `re.Match.group` is."""
    kind = theirs.__objclass__

    def forward(self: Any, /, *args: object, **kwargs: object) -> Any:
        # Each of the two methods rejects an object of any other type.
        return (theirs if type(self) is kind else ours)(self, *args, **kwargs)

    forward.__name__ = method
    forward.__qualname__ = f"{kind.__name__}.{method}"
    return forward


def _kind_of(name: str) -> Any:
    """Return `Pattern` or `Match`, for a pickle, which would find `re`'s own by its name."""
    return globals()[name]


def _kind(name: str, *kinds: type, find: Any = _kind_of) -> Any:
    home = kinds[0].__module__

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise TypeError(f"cannot create '{home}.{name}' instances")

    def closed(_cls: type, **_kwargs: object) -> None:
        raise TypeError(f"type '{home}.{name}' is not an acceptable base type")

    names = {
        "__new__": refuse,
        "__init_subclass__": closed,
        "__module__": home,
        "__doc__": kinds[0].__doc__,
        "__slots__": (),
        "__class_getitem__": classmethod(types.GenericAlias),
        "_kinds": kinds,
        "_find": staticmethod(find),
    }
    for method, theirs in vars(kinds[0]).items():
        if not method.startswith("_") and callable(theirs):
            names[method] = _forward(method, theirs, getattr(kinds[1], method))
    return _Kind(name, (), names)


class _Compiler:
    """`re._compiler`, whose `compile` gives grippo's `Pattern` where it can."""

    compile = staticmethod(_re_compile)

    def __getattr__(self, name: str) -> Any:
        return getattr(_re._compiler, name)  # type: ignore[attr-defined]


def _read_template(pattern: Any, repl: Any, kept: dict[Any, Any]) -> list[Any]:
    """Return the texts of a template with a group number between each two, and keep them."""
    parts: tuple[Any, list[Any]] | list[Any]
    parts = _re._parser.parse_template(repl, pattern)  # type: ignore[attr-defined]
    if isinstance(parts, tuple):
        # Python 3.11 gives each group's place apart from the texts.
        groups, parts = parts
        for place, group in groups:
            parts[place] = group
    if len(_templates) >= _re._MAXCACHE:  # type: ignore[attr-defined]
        _drop_templates()
    kept[repl] = parts
    _templates.append(kept)
    return parts


def _drop_templates() -> None:
    # Another thread may take the last one first.
    with _suppress(IndexError):
        while True:
            _templates.pop().clear()


def purge() -> None:  # type: ignore[no-redef]
    """Clear the regular expression caches"""
    _cache.clear()
    _cache2.clear()
    _drop_templates()
    # `re` keeps the templates of the patterns it compiled.
    _re.purge()


_compiler = _Compiler()
_cache: dict[Any, Any] = {}
_cache2: dict[Any, Any] = {}
# The dict of the pattern each template was read for, so once for each template in it.
_templates: list[dict[Any, Any]] = []

if not TYPE_CHECKING:
    Pattern = _kind("Pattern", _re.Pattern, _RePattern)
    Match = _kind("Match", _re.Match, _ReMatch)
    copyreg.pickle(_RePattern, _pickle)
    copyreg.pickle(_Kind, lambda kind: (kind._find, (kind.__name__,)))
