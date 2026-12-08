#!/usr/bin/env python3
# Project:   grippo
# File:      fuzz/seed_from_corpus.py
# Purpose:   Seed the parsers fuzz target from the committed real-world corpus
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Write each committed corpus line, once per stock parser, to
fuzz/corpus/parsers/. The first byte of a seed picks the parser, as the
target reads it. cargo-fuzz keeps that directory out of git."""

import hashlib
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Stock parsers in a full build: Formats::stock().candidates() holds this many.
PARSERS = 16


def main() -> int:
    corpus = ROOT / "tests" / "corpus"
    manifest = tomllib.loads((corpus / "manifest.toml").read_text(encoding="utf-8"))
    out = ROOT / "fuzz" / "corpus" / "parsers"
    out.mkdir(parents=True, exist_ok=True)
    written = 0
    for source in manifest["source"]:
        if source["mode"] != "committed":
            continue
        for row in source["file"]:
            path = row["path"] + (".lines" if row["keep"].startswith("extract") else "")
            data = (corpus / source["id"] / path).read_bytes()
            records = data.split(b"\n") if row["unit"] == "line" else [data]
            for record in records:
                if not record or len(record) > 4096:
                    continue
                for pick in range(PARSERS):
                    seed = bytes([pick]) + record
                    (out / hashlib.sha256(seed).hexdigest()).write_bytes(seed)
                    written += 1
    print(f"{written} seeds in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
