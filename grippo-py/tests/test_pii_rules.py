#  Project:   grippo
#  File:      grippo-py/tests/test_pii_rules.py
#  Purpose:   The PII rule ids are listed, and each fires on its published sample
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`PII_RULES` names every PII check, and each one masks."""

import json
from pathlib import Path

import grippo
import pytest
from grippo import PII_RULES, Scrubber, known_rules, rule_token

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


def test_the_pii_rules_are_these() -> None:
    assert tuple(SECTIONS) == PII_RULES
    pii = [rule for rule, layer in known_rules() if layer == "pii"]
    assert pii == list(PII_RULES)


@pytest.mark.parametrize("rule", PII_RULES)
def test_each_pii_rule_masks_its_published_samples(rule: str) -> None:
    section, kind = SECTIONS[rule]
    samples = PII_EXPECTED[section][kind]
    assert samples
    scrubber = Scrubber(layers=["pii"])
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
