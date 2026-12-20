# Project:   grippo
# File:      scripts/windows_lab.py
# Purpose:   Anonymise the Windows lab samples gen.ps1 made and write them as the windows-lab corpus source
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Copy the output of scripts/windows_lab_gen.ps1 into the corpus's windows-lab/,
swapping what names the lab for stand-ins.

    python3 scripts/windows_lab.py --raw <a directory of one directory per image> --rows rows.toml

What changes is read from the files themselves: the machine name, each domain
SID and each public address. The text is decoded as its BOM says, edited, and
encoded again with the same BOM, so encodings, byte order marks and line ends
stay as Windows wrote them. The run stops if a lab name is still in a file
under any of its encodings.
"""

import argparse
import hashlib
import ipaddress
import logging
import re
import sys
from collections.abc import Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = (
    ROOT / "crates" / "grippo-bench" / "benches" / "instr" / "fixtures" / "windows-lab"
)

log = logging.getLogger("windows_lab")

BOMS = (
    (b"\xff\xfe", "utf-16-le"),
    (b"\xfe\xff", "utf-16-be"),
    (b"\xef\xbb\xbf", "utf-8"),
)
MACHINE = re.compile(r"(?:Computer:\s*|<Computer>)([A-Za-z0-9-]+)")
DOMAIN_SID = re.compile(r"S-1-5-21-(\d+-\d+-\d+)(?=-\d+)")
IPV4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]*\d)")
KEEP_V4 = {"0.0.0.0", "127.0.0.1"}

# Each file's format tags and whether each of its lines is a record. A file
# read whole keeps its encoding in one piece.
ROWS = {
    "crlf_mixed.txt": (("crlf",), "file"),
    "culture_dates.txt": (("encoding", "crlf", "windows-time"), "file"),
    "encoded_command.txt": (("argv", "text"), "line"),
    "ps_date.json": (("json", "windows-time", "crlf"), "file"),
    "ps_outfile_default.txt": (("encoding", "crlf"), "file"),
    "ps_process.json": (("json", "encoding", "crlf", "windows-time"), "file"),
    "ps_redirect.txt": (("encoding", "crlf"), "file"),
    "ps_service_utf16.json": (("json", "encoding", "crlf"), "file"),
    "ps_setcontent_default.txt": (("encoding", "crlf"), "file"),
    "ps_utf16be.txt": (("encoding", "crlf"), "file"),
    "ps_utf16le.txt": (("encoding", "crlf"), "file"),
    "ps_utf8_bom.txt": (("encoding", "crlf"), "file"),
    "security_4688.txt": (("evtx-text", "argv", "encoding", "crlf"), "file"),
    "security_4688.xml": (("xml", "evtx-xml", "argv", "encoding", "crlf"), "file"),
    "system_events.csv": (("csv", "windows-time", "crlf"), "line"),
    "system_events_ps.json": (("json", "encoding", "crlf", "windows-time"), "file"),
    "versions.txt": (("crlf",), "file"),
    "win_time.csv": (("csv", "windows-time", "crlf"), "line"),
}


def decode(data: bytes) -> tuple[bytes, str, str]:
    """The BOM, the codec it names (UTF-8 with none) and the text after it."""
    for bom, codec in BOMS:
        if data.startswith(bom):
            return bom, codec, data[len(bom) :].decode(codec)
    return b"", "utf-8", data.decode("utf-8")


def is_private(ip: str) -> bool:
    """Whether `ip` is a private address. A quad past 255 is no address, so it is replaced as public."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def swaps(text: str, index: int) -> dict[str, str]:
    """The stand-in for each lab-specific string in one image's text."""
    out: dict[str, str] = {}
    for name in sorted(set(MACHINE.findall(text))):
        out[name] = f"LAB-WIN-{index:02d}"
    for n, tail in enumerate(sorted(set(DOMAIN_SID.findall(text)))):
        base = (index * 10 + n + 1) * 100_000_000
        out[tail] = f"{base + 1}-{base + 2}-{base + 3}"
    public = [
        ip
        for ip in sorted(set(IPV4.findall(text)))
        if ip not in KEEP_V4 and not is_private(ip)
    ]
    for n, ip in enumerate(public):
        out[ip] = f"192.0.2.{100 + index * 10 + n}"
    return out


def replace(text: str, mapping: dict[str, str]) -> str:
    for real, stand_in in mapping.items():
        text = re.sub(
            re.escape(real), lambda _, s=stand_in: s, text, flags=re.IGNORECASE
        )
    return text


def left_over(data: bytes, mapping: dict[str, str]) -> list[str]:
    """Each lab string still in `data` as UTF-8 or UTF-16, in either case."""
    found = []
    lower = data.lower()
    for real in mapping:
        forms = (real.encode(c).lower() for c in ("utf-8", "utf-16-le", "utf-16-be"))
        if any(form in lower for form in forms):
            found.append(real)
    return found


def main(argv: Sequence[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--raw", type=Path, required=True, help="one directory per Windows image"
    )
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument(
        "--rows", type=Path, required=True, help="where the manifest rows go"
    )
    args = ap.parse_args(argv[1:])

    rows: list[str] = []
    images = sorted(p for p in args.raw.iterdir() if p.is_dir())
    on = "; ".join(
        f"{p.name} (PowerShell and OS {(p / 'versions.txt').read_text(encoding='ascii').strip()})"
        for p in images
    )
    rows.append(
        '[[source]]\nid = "windows-lab"\nname = "Windows PowerShell 5.1 and event log samples, run by us"\n'
        'url = "https://github.com/hyperi-io/grippo-rs"\nref = "scripts/windows_lab_gen.ps1"\n'
        'licence = "Apache-2.0"\nlicence_read = "LICENSE"\nnotice = "grippo own logs"\n'
        'notice_pending = true\nmode = "committed"\nfetch = "own"\n'
        f'changes = "Real output of scripts/windows_lab_gen.ps1, run as Administrator on {on}. '
        "scripts/windows_lab.py swapped the machine name, the domain SID and the NTP server's public "
        "address for stand-ins in the decoded text and encoded it again with the same BOM, so "
        'encodings and line ends are as Windows wrote them."\n'
    )
    for index, image in enumerate(images, 1):
        raw = {p.name: p.read_bytes() for p in sorted(image.iterdir())}
        extra, missing = set(raw) - set(ROWS), set(ROWS) - set(raw)
        if extra or missing:
            raise SystemExit(
                f"{image.name}: extra {sorted(extra)}, missing {sorted(missing)}"
            )
        decoded = {name: decode(data) for name, data in raw.items()}
        mapping = swaps("\n".join(text for _, _, text in decoded.values()), index)
        log.info("%s: %d strings swapped", image.name, len(mapping))
        for name, (bom, codec, text) in sorted(decoded.items()):
            data = bom + replace(text, mapping).encode(codec)
            if found := left_over(data, mapping):
                raise SystemExit(
                    f"{image.name}/{name}: {len(found)} lab strings are still in it"
                )
            dest = args.out / image.name / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            tags, unit = ROWS[name]
            tag_list = ", ".join(f'"{t}"' for t in tags)
            rows.append(
                f'[[source.file]]\npath = "{image.name}/{name}"\n'
                f'sha256 = "{hashlib.sha256(data).hexdigest()}"\n'
                f'tags = [{tag_list}]\nunit = "{unit}"\nkeep = "all"\n'
            )
            log.info("%s/%s: %d bytes, %s", image.name, name, len(data), codec)
    args.rows.write_text("\n".join(rows), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
