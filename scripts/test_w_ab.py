"""Tests for w_ab's comparison of builds whose arms differ."""

from pathlib import Path

import w_ab


def test_missing_arms_names_the_arms_an_older_build_lacks() -> None:
    runs = {
        "base": {"csv": ({}, Path("base/csv.out"))},
        "head": {
            "csv": ({}, Path("head/csv.out")),
            "csv-new": ({}, Path("head/csv-new.out")),
        },
    }

    assert w_ab.missing_arms(runs) == ["csv-new"]
