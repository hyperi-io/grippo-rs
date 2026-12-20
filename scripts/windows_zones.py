#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/windows_zones.py
# Purpose:   Write the Windows zone name table from the CLDR rows in the corpus
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Write crates/grippo/src/sub/field/time/windows_zones.rs from the territory 001
rows of CLDR's windowsZones.xml that the corpus's cldr-windows-zones keeps.

    python3 scripts/windows_zones.py            # write the table
    python3 scripts/windows_zones.py --check    # fail if the file on disk differs

Names are upper case and sorted, so the lookup is a binary search on the
upper-cased text.
"""

import argparse
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = "cldr-windows-zones"
CORPUS = ROOT / "crates/grippo-bench/benches/instr/fixtures"
ROWS = CORPUS / SOURCE / "common/supplemental/windowsZones.xml.lines"
OUT = ROOT / "crates/grippo/src/sub/field/time/windows_zones.rs"


def render() -> str:
    manifest = tomllib.loads((CORPUS / "manifest.toml").read_text("utf-8"))
    source = next(s for s in manifest["source"] if s["id"] == SOURCE)
    rows = sorted(
        (name.upper(), iana)
        for name, iana in (
            line.split("\t") for line in ROWS.read_text("utf-8").splitlines()
        )
    )
    lines = [
        "// Project:   grippo",
        "// File:      crates/grippo/src/sub/field/time/windows_zones.rs",
        "// Purpose:   Windows zone names and the IANA zones they stand for",
        "// Language:  Rust",
        "//",
        "// License:   Apache-2.0",
        "// Copyright: (c) 2026 HYPERI PTY LIMITED",
        "",
        "//! Written by `scripts/windows_zones.py` from the territory 001 rows of CLDR's",
        f"//! common/supplemental/windowsZones.xml at <{source['url']}> {source['ref']}.",
        "//! CLDR is copyright Unicode, Inc. and used under the Unicode License v3",
        "//! (crates/grippo/LICENSES/CLDR-Unicode-3.0.txt). Names are upper case and sorted.",
        "",
        "/// Each Windows zone name in upper case and the tz database id CLDR gives it.",
        f"pub(super) static WINDOWS_ZONES: [(&str, &str); {len(rows)}] = [",
    ]
    lines += [f'    ("{name}", "{iana}"),' for name, iana in rows]
    lines += ["];", ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail if the file differs")
    text = render()
    if ap.parse_args().check:
        if OUT.read_text("utf-8") != text:
            print(f"{OUT} is not what the corpus rows give", file=sys.stderr)
            return 1
        return 0
    OUT.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
