#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/gitleaks_rules.py
# Purpose:   Refresh the bundled gitleaks.toml from a gitleaks release and print what changed
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Refresh the bundled gitleaks rules from an upstream release.

The file is gitleaks' config/gitleaks.toml at a release tag, read at the tag's
commit, with a `# Upstream:` header line and the local changes in LOCAL_EDITS
applied. A local change whose text is gone upstream stops the run, so a fix
upstream is noticed and the change dropped.

    scripts/gitleaks_rules.py                  refresh to the latest release
    scripts/gitleaks_rules.py --tag v8.30.1    refresh to that release
    scripts/gitleaks_rules.py --dry-run        print what would change, write nothing
    scripts/gitleaks_rules.py --check          check the file is its header's
                                               release plus the local changes

The report lists the rules added, removed and changed (by field) and the lines of
prose that still name another release. A rule that raises false positives is held
back by hand, after the fp recount and the corpus FP tables say so.
"""

import argparse
import json
import re
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRUB = ROOT / "crates" / "grippo" / "src" / "sub" / "scrub" / "scrub"
RULES = SCRUB / "gitleaks.toml"
PROSE = [
    path
    for path in (
        ROOT / "docs" / "scrub.md",
        SCRUB / "config.rs",
        ROOT / "LICENSES" / "gitleaks-MIT.txt",
        ROOT / "crates" / "grippo" / "LICENSES" / "gitleaks-MIT.txt",
    )
    if path.exists()
]
REPO = "gitleaks/gitleaks"
# The only hosts get() reaches, and the shapes a tag and a commit may take in a URL.
HOSTS = frozenset({"api.github.com", "raw.githubusercontent.com"})
TAG = re.compile(r"v\d+\.\d+\.\d+")
SHA = re.compile(r"[0-9a-f]{40}")
HEADER_RE = re.compile(
    r"^# Upstream: gitleaks (v\d+\.\d+\.\d+) ([0-9a-f]{40})$", re.MULTILINE
)
TIMEOUT_SECONDS = 60

# (what it is, pattern, replacement). Each pattern must match exactly once.
LOCAL_EDITS = [
    (
        "the global true|false|null allowlist regex is grouped (gitleaks #2293)",
        re.compile(re.escape("'''(?i)^true|false|null$''',")),
        lambda m: "'''(?i)^(?:true|false|null)$''',",
    ),
    (
        "generic-api-key sets grippo's logFpDigest",
        re.compile(
            r'(id = "generic-api-key"\n(?:(?!\[\[rules\]\]).)*?\nentropy = [0-9.]+\n)',
            re.DOTALL,
        ),
        lambda m: m.group(1) + "logFpDigest = true\n",
    ),
]


def get(url: str) -> bytes:
    """Return the body of `url`, an https URL on one of HOSTS, or stop the run."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in HOSTS:
        sys.exit(f"refusing to fetch {url}: only https on {sorted(HOSTS)}")
    request = urllib.request.Request(
        url, headers={"User-Agent": "grippo-gitleaks-rules"}
    )
    try:
        # The URL is https on HOSTS only, checked above.
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        response = urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS)
        with response:
            return response.read()
    except urllib.error.URLError as e:
        sys.exit(f"fetching {url} failed: {e}")


def checked(value: str, shape: re.Pattern[str], what: str) -> str:
    """Return `value` when it is wholly `shape`, or stop the run."""
    if not shape.fullmatch(value):
        sys.exit(f"refusing {what} {value!r}: it doesn't match {shape.pattern}")
    return value


def latest_tag() -> str:
    """Return the tag of the latest gitleaks release."""
    body = json.loads(get(f"https://api.github.com/repos/{REPO}/releases/latest"))
    return checked(body["tag_name"], TAG, "tag")


def tag_commit(tag: str) -> str:
    """Return the commit sha a gitleaks tag points at."""
    tag = checked(tag, TAG, "tag")
    body = json.loads(get(f"https://api.github.com/repos/{REPO}/commits/{tag}"))
    return checked(body["sha"], SHA, "commit")


def build(tag: str) -> tuple[str, str]:
    """Return the file text for `tag` and the commit it was read at."""
    sha = tag_commit(tag)
    url = f"https://raw.githubusercontent.com/{REPO}/{sha}/config/gitleaks.toml"
    text = get(url).decode("utf-8")
    for what, pattern, replacement in LOCAL_EDITS:
        text, count = pattern.subn(replacement, text)
        if count != 1:
            sys.exit(
                f"local change matched {count} times in {tag}, expected 1: {what}. "
                "Upstream moved: update or drop it in LOCAL_EDITS."
            )
    header = (
        f"# Upstream: gitleaks {tag} {sha}\n"
        f"# Source:   https://github.com/{REPO}/blob/{sha}/config/gitleaks.toml\n"
        "# Local changes: LOCAL_EDITS in scripts/gitleaks_rules.py, which refreshes this file.\n"
    )
    return header + text, sha


def split_rules(text: str) -> tuple[dict, dict]:
    """Return the rules by id and every other top-level key."""
    doc = tomllib.loads(text)
    rules = {r["id"]: r for r in doc.get("rules", [])}
    rest = {k: v for k, v in doc.items() if k != "rules"}
    return rules, rest


def report(old: str, new: str) -> None:
    """Print the rules added, removed and changed between two file texts."""
    old_rules, old_rest = split_rules(old)
    new_rules, new_rest = split_rules(new)
    added = sorted(new_rules.keys() - old_rules.keys())
    removed = sorted(old_rules.keys() - new_rules.keys())
    changed = {}
    for rule_id in sorted(old_rules.keys() & new_rules.keys()):
        before, after = old_rules[rule_id], new_rules[rule_id]
        fields = sorted(
            k for k in before.keys() | after.keys() if before.get(k) != after.get(k)
        )
        if fields:
            changed[rule_id] = fields
    print(f"rules: {len(old_rules)} -> {len(new_rules)}")
    print(f"added ({len(added)}): {', '.join(added) or 'none'}")
    print(f"removed ({len(removed)}): {', '.join(removed) or 'none'}")
    print(f"changed ({len(changed)}):")
    for rule_id, fields in changed.items():
        print(f"  {rule_id}: {', '.join(fields)}")
    if not changed:
        print("  none")
    keys = old_rest.keys() | new_rest.keys()
    top = sorted(k for k in keys if old_rest.get(k) != new_rest.get(k))
    print(
        f"top-level keys changed (global allowlist and the like): {', '.join(top) or 'none'}"
    )


def stale_prose(tag: str) -> None:
    """Print the prose lines that name a gitleaks release other than `tag`."""
    for path in PROSE:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r"gitleaks v\d+\.\d+\.\d+", line) and tag not in line:
                print(f"  {path.relative_to(ROOT)}:{number}: {line.strip()[:100]}")


def main() -> None:
    """Refresh, or with --check verify, the bundled rules."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument(
        "--tag", help="release tag, such as v8.30.1 (default: the latest)"
    )
    parser.add_argument("--dry-run", action="store_true", help="report, write nothing")
    parser.add_argument(
        "--check", action="store_true", help="check the file against its header"
    )
    args = parser.parse_args()

    current = RULES.read_text(encoding="utf-8")
    header = HEADER_RE.search(current)

    if args.check:
        if not header:
            sys.exit("no `# Upstream: gitleaks <tag> <sha>` header line")
        tag, sha_in_header = header.groups()
        expected, sha = build(tag)
        if sha != sha_in_header:
            sys.exit(f"header names commit {sha_in_header}, but {tag} is {sha}")
        if expected != current:
            sys.exit(
                f"{RULES.relative_to(ROOT)} differs from {tag} plus the local changes"
            )
        print(f"ok: {tag} {sha}")
        return

    tag = args.tag or latest_tag()
    new, sha = build(tag)
    print(f"{header.group(1) if header else 'unversioned'} -> {tag} ({sha})")
    report(current, new)
    if new == current:
        print("no change")
        return
    if args.dry_run:
        print("dry run: nothing written")
        return
    RULES.write_text(new, encoding="utf-8", newline="\n")
    print(f"wrote {RULES.relative_to(ROOT)}")
    print("prose naming another release (update by hand, with the test-string count):")
    stale_prose(tag)


if __name__ == "__main__":
    main()
