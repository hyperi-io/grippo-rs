#  Project:   grippo
#  File:      grippo-py/tests/_regex_lines.py
#  Purpose:   Real log lines for the matcher tests
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""A few lines from each committed text corpus file."""

from itertools import islice

from _corpus import committed_files

TEXT_TAGS = ["text", "syslog", "kv", "access", "cef", "w3c", "csv"]


def corpus_lines(files: int = 40, lines: int = 25) -> list[str]:
    """Return up to `lines` valid-UTF-8 lines from each of the first `files` files."""
    found: list[str] = []
    for file in islice(committed_files(TEXT_TAGS), files):
        found.extend(islice(file.texts(), lines))
    assert len(found) >= 400
    return found
