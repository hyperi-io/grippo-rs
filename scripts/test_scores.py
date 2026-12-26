"""Tests for scores: the evidence is up to date, and what counts as a line."""

from pathlib import Path

import pytest
import regex_jobs
import scores

RUST = """\
//! A module.
use std::fmt;

/// A public reader.
#[must_use]
pub fn reads(text: &str) -> usize {
    // Why, not what.
    #[cfg(test)]
    READ.with(|n| {
        n.set(1);
    });
    text.len()
}

#[cfg(test)]
pub static ONLY_IN_TESTS: usize = 1;

pub(crate) static TABLE: [u8; 2] = [
    1,
    2,
];

macro_rules! digits {
    () => {};
}

#[cfg(test)]
mod tests {
    fn helper() {}
}
"""


def test_the_evidence_and_its_marks_are_up_to_date() -> None:
    assert scores.stale() == []


def test_a_count_that_drifted_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    head, columns, rows = scores.recount()
    row = next(r for r in rows if r["source"] != "-")
    right = row["lines"]
    row["lines"] = str(2 * int(right))
    lines = [*head, "\t".join(columns), *("\t".join(r.values()) for r in rows)]
    (tmp_path / "scores.tsv").write_text("\n".join(lines), encoding="utf-8")
    (tmp_path / "marks.tsv").write_text(scores.table(head, rows), encoding="utf-8")
    monkeypatch.setattr(scores, "EVIDENCE", tmp_path / "scores.tsv")
    monkeypatch.setattr(scores, "MARKS", tmp_path / "marks.tsv")

    said = f"{row['job']}: {row['lines']} lines written, {right} counted"
    assert scores.stale() == [said]


def test_a_count_from_patterns_is_the_survey_s_own() -> None:
    head, _, rows = scores.read()
    survey = regex_jobs.read_tsv(regex_jobs.OUTPUT)
    matching = {row["lang"]: int(row["matching"]) for row in survey}
    assert f"# projects\t{sum(matching.values())}" in head
    named = {row["job"] for row in survey}
    for row in rows:
        if row["survey"] == "-":
            assert (row["projects"], row["counted"]) == ("-", "-")
            continue
        assert row["survey"] in named, row["job"]
        found = sum(int(r["either"]) for r in survey if r["job"] == row["survey"])
        assert row["counted"] in ("patterns", "sites")
        if row["counted"] == "patterns":
            assert int(row["projects"]) == found, row["job"]
        else:
            assert row["note"] != "-", f"{row['job']} doesn't say how it was read"


def test_a_line_is_code_outside_tests_by_item(tmp_path: Path) -> None:
    path = tmp_path / "part.rs"
    path.write_text(RUST, encoding="utf-8")
    assert scores.items(path) == {"": 1, "reads": 4, "TABLE": 4, "digits": 3}


def test_a_test_module_is_no_source(tmp_path: Path) -> None:
    root = "mod part;\n#[cfg(test)]\nmod part_tests;\n"
    (tmp_path / "mod.rs").write_text(root, encoding="utf-8")
    assert scores.test_module(tmp_path / "part_tests.rs")
    assert not scores.test_module(tmp_path / "part.rs")


def test_a_ratio_is_the_geometric_mean_of_its_cases() -> None:
    assert scores.ratio("-") is None
    assert scores.ratio("a 100/200 regex; b 100/800 std") == 4.0
    # A mark's band is a whole number, so a ratio on it has to be exact.
    assert scores.ratio("a 100/500 regex") == 5.0


@pytest.mark.parametrize(
    "cell",
    [
        "ok 100/400 regex; miss 200/50",
        "ok 100/400 regex; miss -/50 regex",
        "ok 0/400 regex",
        "ok 100/0 regex",
        "ok 100/400 regex;",
        "",
    ],
)
def test_a_case_that_cannot_be_read_is_no_ratio(cell: str) -> None:
    with pytest.raises(ValueError, match="no case of a bench cell"):
        scores.ratio(cell)


@pytest.mark.parametrize(
    ("arm", "case", "side"),
    [
        ("find-set-3-grippo", "find-set-3", "grippo"),
        ("grippo/user_agent", "user_agent", "grippo"),
        ("ua_parser/user_agent", "user_agent", "ua_parser"),
    ],
)
def test_an_arm_names_its_case_and_its_side(arm: str, case: str, side: str) -> None:
    assert scores.case_and_side(arm) == (case, side)
