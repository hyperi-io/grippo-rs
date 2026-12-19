#  Project:   grippo
#  File:      grippo-py/python/grippo/domain.py
#  Purpose:   A host name split at its public suffix
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""A host name split at its public suffix, from the list grippo compiles in."""

from grippo._grippo import domain_split as split
from grippo._grippo import domain_split_with as split_with
from grippo._text_types import DomainSplit

__all__ = ["DomainSplit", "split", "split_with"]
