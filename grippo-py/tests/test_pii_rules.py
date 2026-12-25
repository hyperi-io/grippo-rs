#  Project:   grippo
#  File:      grippo-py/tests/test_pii_rules.py
#  Purpose:   The PII and AU rule ids are listed, and each fires on its published sample
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`PII_RULES` names every default PII check, the AU ones follow, and each one masks."""

import json
from pathlib import Path

import grippo
import pytest
from grippo import PII_REGIONS, PII_RULES, Scrubber, known_rules, rule_token

PII_EXPECTED = json.loads(
    (
        Path(__file__).resolve().parents[2] / "tests/fixtures/scrub/pii_expected.json"
    ).read_text(encoding="utf-8")
)

# A rule id, and the fixture section holding its published samples.
SECTIONS = {
    "credit-card": ("credit_card", "valid"),
    "iban": ("iban", "valid"),
    "email": ("email", "valid"),
    "phone": ("phone", "valid"),
}

# The `au` region's rule ids, each run only once a build names the region.
AU = {
    "au-abn": ("au_abn", "valid_with_context"),
    "au-acn": ("au_acn", "valid_with_context"),
    "au-medicare": ("au_medicare", "valid_with_context"),
    "au-tfn": ("au_tfn", "valid_with_context"),
}


def test_the_pii_rules_are_these_and_the_au_ones_follow() -> None:
    assert tuple(SECTIONS) == PII_RULES
    pii = [rule for rule, layer in known_rules() if layer == "pii"]
    assert pii == [*PII_RULES, *AU]


def test_a_region_runs_only_once_named() -> None:
    text = "TFN 123 456 782"
    assert Scrubber(layers=["pii"]).scrub_text(text)[0] == text
    out, _ = Scrubber(layers=["pii"], regions=["au"]).scrub_text(text)
    assert out == "TFN [AU_TFN_REDACTED]"
    out, _ = Scrubber('[pii]\nregions = ["au"]\n', layers=["pii"]).scrub_text(text)
    assert out == "TFN [AU_TFN_REDACTED]"
    assert PII_REGIONS == ("au",)
    for regions in (["xx"], ["au", "AU"]):
        with pytest.raises(ValueError, match="unknown PII region"):
            Scrubber(regions=regions)


def test_a_check_of_your_own_is_data() -> None:
    def scrubber(call: str, rule: str) -> Scrubber:
        weighted = "{ weights = [9, 8, 7, 6, 5, 4, 3, 2, 10], modulus = 11 }"
        return Scrubber(
            grippo.BUNDLED_CONFIG
            + f'[[pii.{call}]]\nid = "{rule}"\ndigits = [9]\nwords = ["bsn"]\n'
            f"check = {{ weighted = {weighted} }}"
        )

    # The last fails the weighted sum.
    text = "order 111222333, BSN 111222333, BSN 111222334"
    for call, rule in (("add", "nl-bsn"), ("replace", "au-tfn")):
        out, _ = scrubber(call, rule).scrub_text(text)
        masked = f"[{rule_token(rule)}_REDACTED]"
        assert out == f"order 111222333, BSN {masked}, BSN 111222334"
    for call, rule in (("add", "au-tfn"), ("replace", "nl-bsn")):
        with pytest.raises(ValueError, match=rule):
            scrubber(call, rule)


@pytest.mark.parametrize("rule", [*PII_RULES, *AU])
def test_each_pii_rule_masks_its_published_samples(rule: str) -> None:
    section, kind = SECTIONS.get(rule) or AU[rule]
    samples = PII_EXPECTED[section][kind]
    assert samples
    scrubber = Scrubber(layers=["pii"], regions=["au"] if rule in AU else None)
    token = f"[{rule_token(rule)}_REDACTED]"
    masked = 0
    for text, expected in samples:
        out, report = scrubber.scrub_text(text)
        assert out == expected
        fired = {row[0] for row in report.counts() if row[1:3] == ("pii", "redacted")}
        # A published test number, such as the Visa 4111..., is left alone.
        if token in expected:
            assert token in out
            assert fired == {rule}, text
            masked += 1
        else:
            assert fired == set(), text
    assert masked > 0


def test_every_rule_id_has_its_own_token() -> None:
    tokens = {grippo.rule_token(rule) for rule in PII_RULES}
    assert len(tokens) == len(PII_RULES)
