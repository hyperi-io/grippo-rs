#  Project:   grippo
#  File:      grippo-py/python/grippo/xml.py
#  Purpose:   XML documents to JSON records, and many XML paths read at once
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""XML to JSON records, mechanically: one input always gives the same output.

Every attribute is `"@name": "value"`, every child element a key whose value
is an array of that child's values, and text is `"#text"`. A document splits
into records on its own, and a `<!DOCTYPE>` is refused, so a document defines no
entity. `XmlPathSet` reads many paths from a document in one pass instead,
with no tree and no JSON.
"""

from grippo._errors import GrippoError
from grippo._grippo import (
    XmlConfig,
    XmlPathSet,
    XmlRecords,
    is_xml_media_type,
)
from grippo._grippo import xml_to_json as to_json
from grippo._grippo import xml_to_records as to_records


class XmlError(GrippoError):
    """A document that didn't convert.

    Attributes:
        kind: `malformed`, `too_deep`, `record_too_large`,
            `too_many_attributes`, `doctype`, `encoding`, `soap_fault` or
            `finished`.
        offset: For `malformed`, the byte where the document went wrong,
            `None` from `XmlPathSet.read`.
        limit: For `too_deep`, `record_too_large` and `too_many_attributes`,
            the cap that was passed.
        label: For `encoding`, the encoding the document declared.
    """

    def __init__(
        self,
        kind: str,
        message: str,
        offset: int | None = None,
        limit: int | None = None,
        label: str | None = None,
    ) -> None:
        super().__init__(message)
        self.kind = kind
        self.offset = offset
        self.limit = limit
        self.label = label

    def __reduce__(self) -> tuple[object, ...]:
        """Return what `pickle` rebuilds the error from."""
        return (
            type(self),
            (self.kind, str(self), self.offset, self.limit, self.label),
            self.__dict__,
        )


class SoapFault(XmlError):
    """A document that is a SOAP Fault, its codes as local names.

    Attributes:
        version: The envelope's version label, `1.1` or `1.2` for SOAP.
        code: `faultcode`, or 1.2's `Code/Value`.
        subcode: 1.2's `Code/Subcode/Value`, else None.
        reason: `faultstring`, or 1.2's first `Reason/Text`.
        node: 1.2's `Node`, else None.
        role: `faultactor`, or 1.2's `Role`, else None.
        detail: The detail as JSON text, else None.
    """

    def __init__(
        self,
        version: str,
        code: str,
        subcode: str | None,
        reason: str,
        node: str | None,
        role: str | None,
        detail: str | None,
        fault_json: bytes,
        message: str,
    ) -> None:
        super().__init__("soap_fault", message)
        self.version = version
        self.code = code
        self.subcode = subcode
        self.reason = reason
        self.node = node
        self.role = role
        self.detail = detail
        self._json = fault_json

    def __reduce__(self) -> tuple[object, ...]:
        """Return what `pickle` rebuilds the error from."""
        return (
            type(self),
            (
                self.version,
                self.code,
                self.subcode,
                self.reason,
                self.node,
                self.role,
                self.detail,
                self._json,
                str(self),
            ),
            self.__dict__,
        )

    def to_json(self) -> bytes:
        """Return the fault as one JSON object."""
        return self._json


__all__ = [
    "SoapFault",
    "XmlConfig",
    "XmlError",
    "XmlPathSet",
    "XmlRecords",
    "is_xml_media_type",
    "to_json",
    "to_records",
]
