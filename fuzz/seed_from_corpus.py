#!/usr/bin/env python3
# Project:   grippo
# File:      fuzz/seed_from_corpus.py
# Purpose:   Seed the parsers, factory and framers fuzz targets from the committed real-world corpus
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Write each committed corpus line, once per stock parser, to
fuzz/corpus/parsers/. The first byte of a seed picks the parser, as the
target reads it. Each line also goes once to fuzz/corpus/factory/ and
fuzz/corpus/framers/, the picks taken in turn, and a framers seed's second
byte is its read size. cargo-fuzz keeps those directories out of git."""

import gzip
import hashlib
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def stock_parsers() -> int:
    """Return how many parsers Formats::stock().candidates() holds in the fuzz build."""
    manifest = str(ROOT / "fuzz" / "Cargo.toml")
    command = [
        "cargo",
        "run",
        "--quiet",
        "--manifest-path",
        manifest,
        "--bin",
        "stock_parsers",
    ]
    out = subprocess.run(
        command,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return int(out.stdout.strip())


def stored(source: Path, row: dict) -> Path:
    """Where the corpus keeps a manifest file, as the testkit's File::stored names it."""
    base = row["path"].removesuffix(".gz")
    lines = ".lines" if row["keep"].startswith("extract") else ""
    return source / f"{base}{lines}{'.gz' if row.get('gzip') else ''}"


def main() -> int:
    corpus = ROOT / "crates" / "grippo-bench" / "benches" / "instr" / "fixtures"
    manifest = tomllib.loads((corpus / "manifest.toml").read_text(encoding="utf-8"))
    dirs = {t: ROOT / "fuzz" / "corpus" / t for t in ("parsers", "factory", "framers")}
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    parsers = stock_parsers()
    written = taken = 0
    for source in manifest["source"]:
        if source["mode"] != "committed":
            continue
        for row in source["file"]:
            data = stored(corpus / source["id"], row).read_bytes()
            if row.get("gzip"):
                data = gzip.decompress(data)
            records = data.split(b"\n") if row["unit"] == "line" else [data]
            for record in records:
                if not record or len(record) > 4096:
                    continue
                seeds = [("parsers", bytes([pick]) + record) for pick in range(parsers)]
                turn = taken % 256
                seeds.append(("factory", bytes([turn]) + record))
                seeds.append(("framers", bytes([turn, 1 + taken % 64]) + record))
                taken += 1
                for target, seed in seeds:
                    (dirs[target] / hashlib.sha256(seed).hexdigest()).write_bytes(seed)
                    written += 1
    print(f"{written} seeds in {dirs['parsers'].parent}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
