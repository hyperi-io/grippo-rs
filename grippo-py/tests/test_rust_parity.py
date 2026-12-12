#  Project:   grippo
#  File:      grippo-py/tests/test_rust_parity.py
#  Purpose:   The binding answers what the Rust API answers over the real corpus
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Over every committed corpus file, the binding digests as the Rust API does.

`tests/fixtures/py_parity.json` holds the Rust side, written by
`crates/grippo/tests/py_parity.rs`, which fails when the file goes stale. Each
digest covers every record of one file, so a mismatch names the file.
"""

import hashlib
import json
import struct
from collections.abc import Callable

import pytest
from _corpus import FIXTURES, CorpusFile, committed_files
from grippo import Field, Program, Refusal, Scrubber, StrMatcher, url_userinfos

GOLDEN = json.loads((FIXTURES / "py_parity.json").read_text(encoding="utf-8"))
DIGESTS = GOLDEN["digests"]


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


def scrub_digest(texts: list[str]) -> str:
    scrubber = Scrubber()
    feed = Feed()
    for text in texts:
        out, report = scrubber.scrub_text(text)
        feed.bytes(out.encode("utf-8"))
        rows = report.counts()
        feed.number(len(rows))
        for rule, layer, kind, count in rows:
            feed.bytes(rule.encode())
            feed.bytes(layer.encode())
            feed.bytes(kind.encode())
            feed.number(count)
    return feed.hexdigest()


def strmatch_digest(texts: list[str]) -> str:
    matchers = [StrMatcher(pattern) for pattern in GOLDEN["patterns"]]
    feed = Feed()
    for text in texts:
        for matcher in matchers:
            feed.number(int(matcher.is_match(text)))
    return feed.hexdigest()


def field_digest(texts: list[str]) -> str:
    fields = [Field(name) for name in GOLDEN["fields"]]
    feed = Feed()
    for text in texts:
        for field in fields:
            spans = field.find_all(text)
            feed.number(len(spans))
            for start, end in spans:
                feed.number(start)
                feed.number(end)
    return feed.hexdigest()


def expr_digest(texts: list[str]) -> str:
    programs: list[Program | None] = []
    for filter_text in GOLDEN["filters"]:
        try:
            programs.append(Program.compile(filter_text))
        except Refusal:
            programs.append(None)
    feed = Feed()
    for text in texts:
        for program in programs:
            if program is None:
                answer = "refused"
            else:
                outcome = program.eval(text)
                answer = outcome.error or ("true" if outcome else "false")
            feed.bytes(answer.encode())
    return feed.hexdigest()


def userinfo_digest(texts: list[str]) -> str:
    feed = Feed()
    for text in texts:
        found = url_userinfos(text)
        feed.number(len(found))
        for userinfo in found:
            feed.bytes(userinfo.encode("utf-8"))
    return feed.hexdigest()


PRIMITIVES: dict[str, tuple[list[str], Callable[[list[str]], str]]] = {
    "scrub": (GOLDEN["text_tags"], scrub_digest),
    "strmatch": (GOLDEN["text_tags"], strmatch_digest),
    "field": (GOLDEN["text_tags"], field_digest),
    "expr": (GOLDEN["json_tags"], expr_digest),
    "userinfo": (GOLDEN["userinfo_tags"], userinfo_digest),
}

CASES = [
    pytest.param(primitive, file, id=f"{primitive}:{file.key}")
    for primitive, (tags, _) in PRIMITIVES.items()
    for file in committed_files(tags)
]


@pytest.mark.parametrize("primitive", PRIMITIVES)
def test_every_golden_file_is_in_the_corpus(primitive: str) -> None:
    tags, _ = PRIMITIVES[primitive]
    here = {file.key for file in committed_files(tags)}
    assert here == set(DIGESTS[primitive])
    assert len(here) >= 20
    total = sum(row["records"] for row in DIGESTS[primitive].values())
    # The JSON files are mostly one record each, the text files a line each.
    assert total >= (50 if primitive == "expr" else 10_000)


@pytest.mark.parametrize(("primitive", "file"), CASES)
def test_the_binding_digests_as_the_rust_api_does(
    primitive: str, file: CorpusFile
) -> None:
    _, digest = PRIMITIVES[primitive]
    texts = file.texts()
    row = DIGESTS[primitive][file.key]
    assert len(texts) == row["records"]
    assert digest(texts) == row["sha256"]
