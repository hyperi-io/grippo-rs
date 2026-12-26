#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/regex_tests.py
# Purpose:   Run the regex crate's own tests on grippo::regex, beside the regex crate
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Run the regex crate's own tests on grippo::regex, beside the regex crate.

The tests and their data come from the regex repository at REV and are run as
they stand, with `regex` naming a crate that re-exports `grippo::regex`. The
same files then run on the regex crate itself, and the run fails unless both
pass the same cases. It prints the tier each pattern got.
"""

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from collections import Counter
from pathlib import Path

from corpus_fetch import download

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "target" / "regex-tests"

REV = "4226f214c56e584304520adb9080bcc4c792390e"
SHA256 = "4c7f5bad55490caf10d6b016c731b50f3d37ee9849a0235dcaf9d03c9e4e4d3c"
VERSION = "1.13.2"
UPSTREAM = f"regex-{REV}"
SHIM = "pub use grippo::regex::*;\n"

TIERS = """

#[test]
fn tiers() {
    for test in suite().unwrap().iter().filter(|t| t.regexes().len() == 1) {
        let mut builder = regex::RegexBuilder::new(&test.regexes()[0]);
        builder
            .case_insensitive(test.case_insensitive())
            .unicode(test.unicode())
            .line_terminator(test.line_terminator());
        if let Ok(re) = builder.build() {
            println!("tier {:?} {:?}", re.tier(), test.regexes()[0]);
        }
    }
}
"""


def package(name: str, dependencies: str, dev: str = "") -> str:
    """A manifest for the package `name`."""
    return f"""\
[package]
name = "{name}"
version = "0.0.0"
edition = "2021"
publish = false

[features]
default = ["unicode", "unicode-perl"]
unicode = []
unicode-perl = []

[lib]
path = "lib.rs"

[dependencies]
{dependencies}

[dev-dependencies]
{dev}
"""


def fetch() -> Path:
    """The regex repository at REV, unpacked under WORK."""
    tree = WORK / UPSTREAM
    if tree.is_dir():
        return tree
    data = download(f"https://github.com/rust-lang/regex/archive/{REV}.tar.gz")
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        raise SystemExit(f"regex at {REV}: sha256 {digest}, expected {SHA256}")
    WORK.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(WORK, filter="data")
    return tree


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def workspace(tree: Path) -> None:
    """Write the crates: the two test runs and the shim."""
    stock = f'"={VERSION}"'
    dev = f"""\
regex-test = {{ path = "{tree / "regex-test"}" }}
anyhow = "1"
env_logger = {{ version = "0.11", default-features = false }}
quickcheck = {{ version = "1", default-features = false }}
"""
    members = ["shim", "ours", "theirs"]
    write(
        WORK / "Cargo.toml",
        f'[workspace]\nresolver = "3"\nmembers = {json.dumps(members)}\n',
    )
    # The versions grippo is locked to, which cargo then adds the test crates to.
    shutil.copy2(ROOT / "Cargo.lock", WORK / "Cargo.lock")
    grippo = f'grippo = {{ path = "{ROOT / "crates/grippo"}", features = ["regex"] }}\n'
    write(
        WORK / "shim/Cargo.toml",
        package("regex-shim", grippo),
    )
    write(WORK / "shim/lib.rs", SHIM)
    lib = (tree / "tests/lib.rs").read_text(encoding="utf-8")
    for name, regex, extra in (
        ("ours", 'regex = { package = "regex-shim", path = "../shim" }', TIERS),
        ("theirs", f"regex = {stock}", ""),
    ):
        write(WORK / name / "Cargo.toml", package(name, "", regex + "\n" + dev))
        write(WORK / name / "lib.rs", "")
        for part in ("tests", "testdata"):
            shutil.copytree(tree / part, WORK / name / part, dirs_exist_ok=True)
        # One test binary, as upstream builds it.
        (WORK / name / "tests/lib.rs").unlink()
        write(WORK / name / "tests/integration.rs", lib + extra)
        manifest = WORK / name / "Cargo.toml"
        text = manifest.read_text(encoding="utf-8")
        write(
            manifest,
            text.replace("publish = false\n", "publish = false\nautotests = false\n")
            + '\n[[test]]\nname = "integration"\npath = "tests/integration.rs"\n',
        )


def cargo(*args: str, cwd: Path) -> str:
    """Run cargo on grippo's own target flags and return what it printed."""
    config = ROOT / ".cargo/config.toml"
    cmd = ["cargo", "--config", str(config), "--config", 'build.warnings="allow"']
    cmd += args
    env = {**os.environ, "REGEX_TEST_VERBOSE": "1"}
    print("+", " ".join(cmd), file=sys.stderr)
    done = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=None,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if done.returncode:
        sys.exit(f"{done.stdout}\n{' '.join(cmd)} failed")
    return done.stdout


def suite(name: str) -> tuple[dict[str, str], str]:
    """Each upstream test's result on `name`, and everything it printed."""
    # A TestRunner prints its counts to stderr, which --show-output sends to stdout.
    out = cargo("test", "--test", "integration", "--", "--show-output", cwd=WORK / name)
    results = dict(re.findall(r"(?m)^test (\S+).* \.\.\. (\w+)", out))
    results.pop("tiers", None)
    counts = re.findall(
        r"(?ms)^---- (\S+) stdout ----$(?:(?!^---- ).)*?"
        r"(passed: \d+, skipped: \d+, failed: \d+)",
        out,
    )
    if not counts:
        sys.exit(f"{out}\nno case counts from regex-test")
    results |= {f"{test} cases": count for test, count in counts}
    return results, out


def main() -> None:
    argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    ).parse_args()
    workspace(fetch())
    ours, out = suite("ours")
    theirs, _ = suite("theirs")
    print("| test | grippo::regex | regex |\n|---|---|---|")
    for test in sorted(ours.keys() | theirs.keys()):
        print(f"| {test} | {ours.get(test)} | {theirs.get(test)} |")
    print()
    tiers = Counter(re.findall(r"(?m)^tier (\w+) ", out))
    print("tiers: " + ", ".join(f"{tier} {n}" for tier, n in tiers.most_common()))
    if ours != theirs:
        sys.exit("the two runs differ")


if __name__ == "__main__":
    main()
