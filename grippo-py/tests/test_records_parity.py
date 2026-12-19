#  Project:   grippo
#  File:      grippo-py/tests/test_records_parity.py
#  Purpose:   grippo.json answers what the Rust raw JSON reads answer over the real corpus
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Over every committed JSON file, `grippo.json` digests as the Rust API does.

`tests/fixtures/py_parity_records.json` holds the Rust side, written by
`crates/grippo/tests/py_parity_records.rs`, which fails when the file goes stale.
Each digest covers every record of one file, so a mismatch names the file.
"""

import hashlib
import json
import struct
from collections.abc import Callable

import pytest
from _corpus import FIXTURES, CorpusFile, committed_files
from grippo import COMPOSITE, NULL
from grippo import json as gjson

GOLDEN = json.loads((FIXTURES / "py_parity_records.json").read_text(encoding="utf-8"))
DIGESTS = GOLDEN["digests"]
USIZE_MAX = 2**64 - 1


class Feed:
    """Digest input: each part written with its length, as the Rust side does."""

    def __init__(self) -> None:
        self.sha = hashlib.sha256()

    def bytes(self, part: bytes) -> None:
        self.sha.update(struct.pack("<Q", len(part)))
        self.sha.update(part)

    def number(self, n: int) -> None:
        self.sha.update(struct.pack("<Q", n))

    def hexdigest(self) -> str:
        return self.sha.hexdigest()


def checks(feed: Feed, text: str) -> None:
    feed.number(int(gjson.depth_within(text, gjson.MAX_DEPTH)))
    feed.number(int(gjson.depth_within(text, 4)))
    feed.number(int(gjson.is_valid(text)))
    feed.number(int(gjson.is_closed(text)))


def repeats(feed: Feed, text: str) -> None:
    try:
        found = gjson.repeated_key(text)
    except ValueError:
        feed.bytes(b"err")
        return
    if found is None:
        feed.bytes(b"none")
        return
    feed.bytes(found.name.encode("utf-8"))
    feed.number(found.offset)


def members(feed: Feed, text: str) -> None:
    try:
        rows = gjson.read_keys(text)
    except ValueError:
        feed.bytes(b"err")
        return
    feed.number(len(rows))
    for row in rows:
        feed.bytes(row.name.encode("utf-8"))
        feed.bytes(row.kind.encode())
        found = (
            repr(row.value)
            if row.value is NULL or row.value is COMPOSITE
            else row.value
        )
        feed.bytes(found.encode("utf-8"))
        for offset in (row.span[0], row.value_span[0], row.span[1]):
            feed.number(offset)


ROW_SET = gjson.LiteralRowSet(
    [(path, literal, compare) for path, literal, compare in GOLDEN["rows"]],
    dots_only=True,
)


def matches(feed: Feed, text: str) -> None:
    if not gjson.depth_within(text, gjson.MAX_DEPTH):
        feed.bytes(b"deep")
        return
    found = ROW_SET.matching(text)
    feed.number(len(found))
    for row in found:
        feed.number(row)
    first = ROW_SET.first(text)
    feed.number(USIZE_MAX if first is None else first)


def edited(feed: Feed, text: str) -> None:
    (strip, set_, park) = GOLDEN["edits"]
    edits = [
        gjson.Edit.strip(strip[1]),
        gjson.Edit.set(set_[1], set_[2]),
        gjson.Edit.set(park[1], "n", park=park[2]),
    ]
    try:
        out = gjson.edit_keys(text, edits)
    except ValueError:
        feed.bytes(b"err")
        return
    feed.bytes(out.encode("utf-8"))


PRIMITIVES: dict[str, Callable[[Feed, str], None]] = {
    "checks": checks,
    "repeated_key": repeats,
    "read_keys": members,
    "literal_rows": matches,
    "edit_keys": edited,
}


def digest(file: CorpusFile, each: Callable[[Feed, str], None]) -> str:
    feed = Feed()
    for text in file.texts():
        each(feed, text)
    return feed.hexdigest()


CASES = [
    pytest.param(primitive, file, id=f"{primitive}:{file.key}")
    for primitive in PRIMITIVES
    for file in committed_files(GOLDEN["tags"])
]


@pytest.mark.parametrize("primitive", PRIMITIVES)
def test_every_golden_file_is_in_the_corpus(primitive: str) -> None:
    here = {file.key for file in committed_files(GOLDEN["tags"])}
    assert here == set(DIGESTS[primitive])
    assert len(here) >= 20
    assert sum(row["records"] for row in DIGESTS[primitive].values()) >= 500


@pytest.mark.parametrize(("primitive", "file"), CASES)
def test_the_binding_digests_as_the_rust_api_does(
    primitive: str, file: CorpusFile
) -> None:
    want = DIGESTS[primitive][file.key]
    texts = file.texts()
    assert len(texts) == want["records"]
    assert digest(file, PRIMITIVES[primitive]) == want["sha256"]
