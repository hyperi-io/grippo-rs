#  Project:   grippo
#  File:      grippo-py/tests/_corpus.py
#  Purpose:   The real-world corpus's committed files, read as the Rust tests read them
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The sources of the corpus manifest, one record at a time."""

import gzip
import os
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CORPUS = REPO / "crates" / "grippo-bench" / "benches" / "instr" / "fixtures"
FIXTURES = REPO / "tests" / "fixtures"


@dataclass(frozen=True, slots=True)
class CorpusFile:
    """One corpus file: where it came from and what its records are."""

    key: str
    tags: frozenset[str]
    whole_file: bool
    path: Path
    gzipped: bool

    def read(self) -> bytes:
        """Return the file's bytes, unzipped."""
        raw = self.path.read_bytes()
        return gzip.decompress(raw) if self.gzipped else raw

    def records(self) -> list[bytes]:
        """Return each record: a line, or the whole file for a file unit.

        A line loses its `\\n` and a `\\r` before it, and an empty one is skipped.
        """
        data = self.read()
        if self.whole_file:
            return [data]
        lines = (line.removesuffix(b"\r") for line in data.split(b"\n"))
        return [line for line in lines if line]

    def texts(self) -> list[str]:
        """Return the records that are valid UTF-8."""
        found = []
        for record in self.records():
            try:
                found.append(record.decode("utf-8"))
            except UnicodeDecodeError:
                continue
        return found


def committed_files(tags: list[str]) -> Iterator[CorpusFile]:
    """Yield each committed file tagged with any of `tags`, in manifest order."""
    return _files(tags, "committed", CORPUS)


def fetched_files(tags: list[str]) -> Iterator[CorpusFile]:
    """Yield each file scripts/corpus_fetch.py keeps in its cache, by tag."""
    cache = os.environ.get("GRIPPO_CORPUS")
    root = Path(cache) if cache else Path.home() / ".cache" / "grippo-corpus"
    return _files(tags, "local", root)


def _files(tags: list[str], mode: str, root: Path) -> Iterator[CorpusFile]:
    manifest = tomllib.loads((CORPUS / "manifest.toml").read_text(encoding="utf-8"))
    wanted = set(tags)
    for source in manifest["source"]:
        if source["mode"] != mode:
            continue
        for entry in source["file"]:
            if not wanted.intersection(entry["tags"]):
                continue
            base = entry["path"].removesuffix(".gz")
            lines = ".lines" if entry["keep"].startswith("extract") else ""
            gzipped = entry.get("gzip", False) is True
            stored = f"{base}{lines}{'.gz' if gzipped else ''}"
            yield CorpusFile(
                key=f"{source['id']}/{entry['path']}",
                tags=frozenset(entry["tags"]),
                whole_file=entry["unit"] == "file",
                path=root / source["id"] / stored,
                gzipped=gzipped,
            )
