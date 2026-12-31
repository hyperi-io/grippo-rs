#  Project:   grippo
#  File:      grippo-py/python/grippo/regex.py
#  Purpose:   The `regex` package, with grippo's matcher under the patterns it takes
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The `regex` package, faster: change `import regex` to `from grippo import regex`.

Keep `regex` installed. It gives the functions, flags and errors, and compiles every
pattern grippo doesn't take. grippo takes the two kinds of pattern `grippo.re` takes,
under `VERSION0` and with no flag but `ASCII` or `UNICODE`.

`regex` also answers these on a pattern grippo has:

- an argument only `regex` has, such as `overlapped=True`
- a method only `regex` has, such as `captures`
- a `\\w` or `\\d` without `ASCII`, on a `str` with a character from U+0540 on, or on one
  past ASCII of over 4,096 bytes

A match holds its own pattern object, so test `m.re == p`, not `m.re is p`.
"""

import copyreg
import sys
from typing import TYPE_CHECKING, Any

from grippo._grippo import _regex_compile, _regex_own, _RegexMatch, _RegexPattern
from grippo.re import _fill, _kind

try:
    import regex as _package  # type: ignore[import-untyped, unused-ignore]
except ImportError as _error:
    raise ImportError(
        "`from grippo import regex` runs on the `regex` package, so keep it installed",
        name="regex",
    ) from _error

if TYPE_CHECKING:
    # Without the `types-regex` stubs, every name is `Any`.
    from regex import *  # type: ignore[import-untyped, unused-ignore]

    def __getattr__(name: str) -> Any: ...


# The module that defines its functions, whose name isn't the same in every release.
_main: Any = sys.modules[_package.compile.__module__]


def _compile(
    pattern: Any,
    flags: Any,
    ignore_unused: Any,
    kwargs: dict[str, Any],
    cache_it: Any,
    timeout: Any = None,
) -> Any:
    """Return `pattern` compiled, as the function of this name in `regex` does."""
    if type(pattern) is _RegexPattern:
        if flags:
            raise ValueError("cannot process flags argument with a compiled pattern")
        return pattern
    keep = cache_it and not kwargs and timeout is None
    version = _package.DEFAULT_VERSION
    if keep:
        key = (type(pattern), pattern, flags, version)
        found = _cache.get(key)
        if found is not None:
            return found
    made = None
    if not kwargs and timeout is None and version == _main.VERSION0:
        made = _regex_compile(pattern, flags)
    if made is None:
        # Releases before 2026.12.19 take no `timeout` here.
        last = () if timeout is None else (timeout,)
        made = _main._compile(pattern, flags, ignore_unused, kwargs, cache_it, *last)
    # A locale can change between two calls, and `DEBUG` prints at each.
    if keep and not (flags | made.flags) & (_main.DEBUG | _main.LOCALE):
        if len(_cache) >= _main._MAXCACHE:
            _cache.clear()
        _cache[key] = made
    return made


def purge() -> None:  # type: ignore[no-redef, unused-ignore]
    """Clear the regular expression cache"""
    _cache.clear()
    _main.purge()


def _kind_of(name: str) -> Any:
    """Return `Pattern` or `Match` for a pickle, which by name finds `regex`'s own."""
    return globals()[name]


def _on_own(name: str, theirs: Any) -> Any:
    """Return `name` for a type here that lacks it, answered by `regex`'s own object."""
    if not callable(theirs):
        return property(lambda self: getattr(_regex_own(self), name))

    def ours(self: Any, /, *args: object, **kwargs: object) -> Any:
        return getattr(_regex_own(self), name)(*args, **kwargs)

    ours.__name__ = name
    ours.__qualname__ = theirs.__qualname__
    ours.__doc__ = theirs.__doc__
    return ours


_cache: dict[Any, Any] = {}


class _Module(type(sys)):  # type: ignore[misc]
    """This module's type, which keeps `DEFAULT_VERSION` where `regex` reads it."""

    @property
    def DEFAULT_VERSION(self) -> Any:
        return _package.DEFAULT_VERSION

    @DEFAULT_VERSION.setter
    def DEFAULT_VERSION(self, version: Any) -> None:
        _package.DEFAULT_VERSION = version


if not TYPE_CHECKING:
    __all__ = _package.__all__
    # Its functions read the names of `_main`, so those copies go in first.
    _fill(globals(), _main)
    _fill(globals(), _package)
    Regex = compile
    for _ours, _theirs in (
        (_RegexPattern, _package.Pattern),
        (_RegexMatch, _package.Match),
    ):
        for _name, _value in vars(_theirs).items():
            if not hasattr(_ours, _name):
                setattr(_ours, _name, _on_own(_name, _value))
    Pattern = _kind("Pattern", _package.Pattern, _RegexPattern, find=_kind_of)
    Match = _kind("Match", _package.Match, _RegexMatch, find=_kind_of)
    copyreg.pickle(_RegexPattern, _pickle)
    sys.modules[__name__].__class__ = _Module
