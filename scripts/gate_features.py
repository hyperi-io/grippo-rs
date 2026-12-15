#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/gate_features.py
# Purpose:   List a package's cargo features, or those that build no C, for scripts/gate.sh
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Print a workspace package's features as a comma list.

With `--no-c` the features whose closure reaches no dependency that builds C stay.
A package builds C when it has a `cc` or `cmake` build-dependency, and so does
every package that depends on one that does. A Linux host's C compiler can't build
those for another OS, such as darwin.
"""

import argparse
import json
import subprocess
import sys

# The build-dependencies that compile C, whichever crate wraps the C library.
C_DRIVERS = frozenset({"cc", "cmake"})


def load_metadata() -> dict:
    """Return `cargo metadata` with every feature on, so optional dependencies resolve."""
    done = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--all-features"],
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if done.returncode:
        sys.exit(f"cargo metadata failed:\n{done.stderr}")
    return json.loads(done.stdout)


def c_builders(meta: dict) -> set[str]:
    """Return the ids of the packages that build C, or depend on one that does."""
    own = {
        package["id"]
        for package in meta["packages"]
        if any(
            dep["kind"] == "build" and dep["name"] in C_DRIVERS
            for dep in package["dependencies"]
        )
    }
    uses = {
        node["id"]: [
            dep["pkg"]
            for dep in node["deps"]
            if any(kind["kind"] != "dev" for kind in dep["dep_kinds"])
        ]
        for node in meta["resolve"]["nodes"]
    }
    found = set(own)
    grew = True
    while grew:
        grew = False
        for package, deps in uses.items():
            if package not in found and any(dep in found for dep in deps):
                found.add(package)
                grew = True
    return found


def turned_on(features: dict[str, list[str]], name: str, seen: set[str]) -> set[str]:
    """Return the dependency names feature `name` enables, directly or through others."""
    deps: set[str] = set()
    for entry in features[name]:
        if entry.startswith("dep:"):
            deps.add(entry.removeprefix("dep:"))
        elif "/" in entry:
            deps.add(entry.split("/")[0].removesuffix("?"))
        elif entry in features:
            if entry not in seen:
                seen.add(entry)
                deps |= turned_on(features, entry, seen)
        else:
            deps.add(entry)
    return deps


def feature_list(meta: dict, name: str, *, no_c: bool) -> list[str]:
    """Return the features of package `name` except `default`, without C if `no_c`."""
    package = next(p for p in meta["packages"] if p["name"] == name)
    features = package["features"]
    wanted = sorted(f for f in features if f != "default")
    if not no_c:
        return wanted
    builders = c_builders(meta)
    node = next(n for n in meta["resolve"]["nodes"] if n["id"] == package["id"])
    resolved = {dep["name"]: dep["pkg"] for dep in node["deps"]}
    return [
        feature
        for feature in wanted
        if not any(
            resolved.get(dep.replace("-", "_")) in builders
            for dep in turned_on(features, feature, {feature})
        )
    ]


def main() -> None:
    """Print the feature list the command line asks for."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("package", help="a package of this workspace")
    parser.add_argument(
        "--no-c", action="store_true", help="keep the features that build no C"
    )
    args = parser.parse_args()
    print(",".join(feature_list(load_metadata(), args.package, no_c=args.no_c)))


if __name__ == "__main__":
    main()
