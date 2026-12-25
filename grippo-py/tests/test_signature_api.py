#  Project:   grippo
#  File:      grippo-py/tests/test_signature_api.py
#  Purpose:   Signature and SignatureSet pick the winner a plain Python reading of the literals picks
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Signatures over real log lines, against a reading of their literals written out in Python."""

from dataclasses import dataclass

import pytest
from _regex_lines import corpus_lines
from grippo import Signature, SignatureSet

LINES = corpus_lines()


@dataclass(frozen=True)
class Rule:
    """A signature's literals and the keywords that build it."""

    anchored: tuple[str, ...] = ()
    all_of: tuple[str, ...] = ()
    any_of: tuple[str, ...] = ()
    ignore_case: bool = False
    generic: bool = False
    priority: int = 0

    def build(self) -> Signature:
        return Signature(
            anchored=self.anchored,
            all_of=self.all_of,
            any_of=self.any_of,
            ignore_case=self.ignore_case,
            specificity="generic" if self.generic else "specific",
            priority=self.priority,
        )

    def fires(self, text: str) -> bool:
        hay = text.lower() if self.ignore_case else text

        def seen(literal: str) -> bool:
            return (literal.lower() if self.ignore_case else literal) in hay

        def opens(literal: str) -> bool:
            return hay.startswith(literal.lower() if self.ignore_case else literal)

        return (
            (not self.anchored or any(opens(a) for a in self.anchored))
            and all(seen(a) for a in self.all_of)
            and (not self.any_of or any(seen(a) for a in self.any_of))
        )


RULES = [
    Rule(anchored=("<",), generic=True),
    Rule(all_of=("GET", "HTTP"), priority=3),
    Rule(any_of=("error", "denied", "failure"), ignore_case=True),
    Rule(all_of=("sshd",), any_of=("Failed", "Accepted"), priority=5),
    Rule(anchored=("CEF:",), all_of=("|",)),
    Rule(all_of=("login",), any_of=("é", "ü"), generic=True, priority=9),
]


def winner(text: str) -> int | None:
    fired = [i for i, rule in enumerate(RULES) if rule.fires(text)]
    if not fired:
        return None
    return max(fired, key=lambda i: (not RULES[i].generic, RULES[i].priority, -i))


def test_the_set_picks_the_winner_over_the_corpus() -> None:
    signatures = [rule.build() for rule in RULES]
    chosen = SignatureSet(signatures)
    assert len(chosen) == len(RULES)
    won = set()
    for line in LINES:
        found = chosen.best(line)
        assert (found[0] if found else None) == winner(line), line
        assert chosen.best(line.encode()) is not None or found is None
        if found:
            won.add(found[0])
            assert chosen.could_fire(line)
        for rule, signature in zip(RULES, signatures, strict=True):
            assert signature.may_match(line) is rule.fires(line), (rule, line)
    assert len(won) >= 3


def test_at_is_a_character_index_of_an_any_of_hit() -> None:
    chosen = SignatureSet([Signature(any_of=["é"]), Signature(all_of=["zz"])])
    assert chosen.best("é\U0001f600 x é") == (0, 0)
    assert chosen.best("ab\U0001f600é") == (0, 3)
    assert chosen.best("ab\U0001f600é".encode()) == (0, 6)
    assert chosen.best("nothing") is None


@pytest.mark.parametrize(
    ("keywords", "error"),
    [
        ({"all_of": "abc"}, TypeError),
        ({"all_of": [1]}, TypeError),
        ({"all_of": [[65, 66]]}, TypeError),
        ({"any_of": [""]}, ValueError),
        ({"any_of": ["\udc80"]}, UnicodeEncodeError),
        ({"all_of": [str(n) for n in range(65)]}, ValueError),
        ({"specificity": "vague"}, ValueError),
        ({"priority": 256}, OverflowError),
    ],
)
def test_a_bad_signature_is_refused(
    keywords: dict[str, object], error: type[Exception]
) -> None:
    with pytest.raises(error):
        Signature(**keywords)  # type: ignore[arg-type]


def test_a_bytearray_literal_is_its_bytes() -> None:
    literal = bytearray(b"ERROR")
    assert Signature(any_of=[literal]).may_match("an ERROR")  # type: ignore[list-item]


def test_signature_properties_and_a_literal_free_set() -> None:
    free = Signature()
    assert free.literal_free
    assert not free.anchored
    start = Signature(anchored=[b"<"], priority=4)
    assert start.anchored
    assert start.priority == 4
    assert SignatureSet([]).best("anything") is None
    assert SignatureSet([free]).best("anything") is None
    assert Signature(json_keys=["user"]).may_match('{"user": 1}')
    assert not Signature(json_keys=["user"]).may_match('{"name": 1}')
    with pytest.raises(TypeError):
        SignatureSet([1])  # type: ignore[list-item]
