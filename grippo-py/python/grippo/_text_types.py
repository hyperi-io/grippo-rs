#  Project:   grippo
#  File:      grippo-py/python/grippo/_text_types.py
#  Purpose:   The rows and exceptions of the text modules
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The named tuples and exceptions of `grippo.convert`, `domain`, `uri`, `windows`, `ua` and `ip`.

Each row is a named tuple, so it reads by name and still compares equal to the
plain tuple it holds.
"""

from typing import NamedTuple

from grippo._errors import GrippoError


class ConvertError(GrippoError, ValueError):
    """Text or a value that doesn't convert.

    Attributes:
        kind: `not_integer`, `out_of_range`, `not_float`, `not_boolean` or `not_ip`.
    """

    __module__ = "grippo.convert"

    def __init__(self, message: str, kind: str) -> None:
        super().__init__(message)
        self.kind = kind

    def __reduce__(self) -> tuple[object, ...]:
        """Return what `pickle` rebuilds the error from."""
        return (type(self), (str(self), self.kind), self.__dict__)


class PercentError(GrippoError, ValueError):
    """Text that `grippo.uri.percent.decode` refuses.

    Attributes:
        kind: `bad_escape` or `utf8`.
        offset: The `str` index of a `%` with no two hex digits after it, for `bad_escape`.
        valid_up_to: How many decoded bytes are UTF-8 before the first bad one, for `utf8`.
    """

    __module__ = "grippo.uri.percent"

    def __init__(
        self,
        message: str,
        kind: str,
        offset: int | None = None,
        valid_up_to: int | None = None,
    ) -> None:
        super().__init__(message)
        self.kind = kind
        self.offset = offset
        self.valid_up_to = valid_up_to

    def __reduce__(self) -> tuple[object, ...]:
        """Return what `pickle` rebuilds the error from."""
        return (
            type(self),
            (str(self), self.kind, self.offset, self.valid_up_to),
            self.__dict__,
        )


class UaError(GrippoError, ValueError):
    """A user agent rule table that doesn't build, such as a rule whose regex doesn't compile."""

    __module__ = "grippo.ua"


class IpNetworkError(GrippoError, ValueError):
    """Text that isn't a network in CIDR notation, or a prefix past the address family's width."""

    __module__ = "grippo.ip"


class IpSetError(GrippoError, ValueError):
    """An entry of an `IpSet` that is no range name, address or network.

    Attributes:
        index: The entry's place in the list, from 0.
    """

    __module__ = "grippo.ip"

    def __init__(self, message: str, index: int | None = None) -> None:
        super().__init__(message)
        self.index = index


class IpText(NamedTuple):
    """An IP address and the trimmed text it was read from, `addr` as `str`."""

    text: str
    addr: str


class DomainSplit(NamedTuple):
    """A host name split at its public suffix, each part as written.

    `registrable` is the suffix and one label, `subdomain` what is left of it
    without its dot, and `kind` is `icann`, `private` or `unlisted`.
    """

    suffix: str
    registrable: str | None
    subdomain: str | None
    kind: str

    @property
    def known(self) -> bool:
        """Whether the suffix is on the list."""
        return self.kind != "unlisted"


class UriRef(NamedTuple):
    """A URI reference split into its parts, each as written.

    `host` is `""` for an empty authority and `None` where there is none.
    `port` is the text after the port's `:`.
    """

    scheme: str | None
    user_info: str | None
    host: str | None
    port: str | None
    path: str
    query: str | None
    fragment: str | None


class JavaParts(NamedTuple):
    """A URI's parts as `java.net.URI` reads them, or `java.net.URL` where `URI` throws.

    `reading` is `uri`, `opaque` or `url`. `decoded_path` and `decoded_query`
    are what `getPath` and `getQuery` return.
    """

    reading: str
    scheme: str | None
    user_info: str | None
    host: str | None
    port: int | None
    path: str | None
    query: str | None
    fragment: str | None
    decoded_path: str | None
    decoded_query: str | None

    @property
    def username(self) -> str | None:
        """The user info before its first `:`, or all of it."""
        if self.user_info is None:
            return None
        return self.user_info.partition(":")[0]

    @property
    def password(self) -> str | None:
        """The user info after its first `:`."""
        if self.user_info is None or ":" not in self.user_info:
            return None
        return self.user_info.partition(":")[2]


class Arg(NamedTuple):
    """One argument of a command line: its `(start, end)` span as `str` indices, and its value.

    The value is the text the program gets, with its quoting read away.
    """

    span: tuple[int, int]
    value: str


class UserAgent(NamedTuple):
    """The browser a user agent rule named."""

    family: str
    major: str | None
    minor: str | None
    patch: str | None
    patch_minor: str | None


class Os(NamedTuple):
    """The operating system a user agent rule named."""

    family: str
    major: str | None
    minor: str | None
    patch: str | None
    patch_minor: str | None


class Device(NamedTuple):
    """The device a user agent rule named."""

    family: str
    brand: str | None
    model: str | None


class Client(NamedTuple):
    """All three answers for one user agent string, `None` where no rule matched."""

    user_agent: UserAgent | None
    os: Os | None
    device: Device | None


for _row, _module in (
    (IpText, "grippo.convert"),
    (DomainSplit, "grippo.domain"),
    (UriRef, "grippo.uri"),
    (JavaParts, "grippo.uri.java"),
    (Arg, "grippo.windows"),
    (UserAgent, "grippo.ua"),
    (Os, "grippo.ua"),
    (Device, "grippo.ua"),
    (Client, "grippo.ua"),
):
    _row.__module__ = _module
