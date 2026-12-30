#  Project:   grippo
#  File:      grippo-py/tests/test_scrub.py
#  Purpose:   The binding against the corpora the crate is held to
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The binding gives the crate's answers on the crate's own corpora."""

import hashlib
import hmac
import json
import math
import random
import re
import sys
import threading
import tomllib
import tracemalloc
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from decimal import Decimal
from enum import IntEnum, StrEnum
from pathlib import Path
from time import perf_counter
from typing import Any
from uuid import UUID

import grippo
import pytest
from _corpus import CORPUS as CORPUS_DIR
from _corpus import committed_files
from _instructions import instructions
from grippo import (
    MASK_VALUE,
    is_credential_name,
    mask_url_userinfo,
    url_passwords,
    url_userinfos,
)

FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "scrub"
CORPUS = json.loads(
    (FIXTURES / "credential_masking_parity.json").read_text(encoding="utf-8")
)
NARROWING = tomllib.loads(
    (FIXTURES / "narrowing_fixtures.toml").read_text(encoding="utf-8")
)
PII_EXPECTED = json.loads((FIXTURES / "pii_expected.json").read_text(encoding="utf-8"))
# The checks a region turns on, in the order they run.
REGIONAL = ["au-abn", "au-acn", "au-medicare", "au-tfn"]
MASK = "[REDACTED]"
FIELD_MASK = "[CREDENTIAL_FIELD_REDACTED]"
SECRET = "FAKE-" + "credname" + "-" + "X" * 12


def fill(text: str, mask: str) -> str:
    """Fill the corpus placeholders, so no credential sits on disk."""
    return (
        text.replace("{pw}", "p@" + SECRET)
        .replace("{secret}", SECRET)
        .replace("{window}", "x" * 4096)
        .replace("{mask}", mask)
    )


# The corpus names alone, then a bare name under the holder that settles it.
NAME_CASES = [
    *[(name, "", True) for name in NARROWING["credential_names"]["credential"]],
    *[(name, "", False) for name in NARROWING["credential_names"]["not_credential"]],
    *[(c["name"], c["parent"], c["credential"]) for c in NARROWING["parent_cases"]],
    ("key", "tls", True),
    ("key", "kafka", False),
    ("routing_key", "", False),
]


@pytest.mark.parametrize(("name", "parent", "credential"), NAME_CASES)
def test_a_name_and_its_holder_are_judged_by_position(
    name: str, parent: str, credential: bool
) -> None:
    assert grippo.is_credential_name(name, parent) is credential


# grippo's credential names hold no regional tax id.
TEXT_CASES = [c for c in CORPUS["text_cases"] if c["id"] != "tfn-digit-groups"]


@pytest.mark.parametrize("case", TEXT_CASES, ids=lambda c: c["id"])
def test_text_cases_match_the_corpus(case: dict[str, str]) -> None:
    assert grippo.mask_text(fill(case["input"], MASK), MASK) == fill(
        case["expected"], MASK
    )


@pytest.mark.parametrize("case", CORPUS["structured_cases"], ids=lambda c: c["id"])
def test_structured_cases_match_the_corpus(case: dict[str, object]) -> None:
    scrubber = grippo.Scrubber(layers=["field"])
    record = json.loads(fill(json.dumps(case["input"]), FIELD_MASK))
    out, _ = scrubber.scrub_value(record)
    assert out == json.loads(fill(json.dumps(case["expected"]), FIELD_MASK))


PII_ROWS = [
    (section, pair[0], pair[1])
    for section, kinds in PII_EXPECTED.items()
    if not section.startswith("_")
    for pairs in kinds.values()
    for pair in pairs
]


@pytest.mark.parametrize(("section", "text", "want"), PII_ROWS)
def test_pii_samples_match_the_recorded_output(
    section: str, text: str, want: str
) -> None:
    out, _ = grippo.Scrubber(layers=["pii"], regions=["au"]).scrub_text(text)
    assert out == want


@pytest.mark.parametrize(
    ("checked", "skipped", "left"),
    [
        (None, None, False),
        (None, ["digit_columns"], True),
        (None, "all", True),
        ("all", None, False),
        (["digit_columns"], ["digit_columns"], True),
    ],
)
def test_digit_columns_is_checked_unless_skip_log_fp_names_it(
    checked: list[str] | str | None, skipped: list[str] | str | None, left: bool
) -> None:
    text = "Fan speeds ( 3000 4111 1111 1111 1111 3000 )"
    for s in (
        grippo.Scrubber(log_fp=checked, skip_log_fp=skipped),
        grippo.ScrubRules().policy(log_fp=checked, skip_log_fp=skipped),
    ):
        out, report = s.scrub_text(text)
        if left:
            assert out == text
            assert ("credit-card", "pii", "log_fp", 1) in report.counts()
        else:
            assert "4111" not in out
            assert "[CREDIT_CARD_REDACTED]" in out
        # A card word beats every member, an epoch's included.
        out, _ = s.scrub_text("card updated_at=1748503543012")
        assert out == "card updated_at=[CREDIT_CARD_REDACTED]"


@pytest.mark.parametrize("opted", [None, ["ssh_algo"], "all"])
def test_a_log_fp_member_is_left_unless_log_fp_opts_into_it(
    opted: list[str] | str | None,
) -> None:
    text = "kex: algorithm: curve25519-sha256@libssh.org"
    out, report = grippo.Scrubber(log_fp=opted).scrub_text(text)
    if opted is None:
        assert out == text
        assert ("email", "pii", "log_fp", 1) in report.counts()
    else:
        assert "[EMAIL_REDACTED]" in out


@pytest.mark.parametrize("bad", [["nope"], "epoch_ms"])
def test_log_fp_refuses_a_name_no_member_has(bad: list[str] | str) -> None:
    with pytest.raises(ValueError, match="log_fp|LogFP"):
        grippo.Scrubber(log_fp=bad)


def test_the_report_counts_by_rule_and_never_holds_a_value() -> None:
    out, report = grippo.Scrubber().scrub_text(
        "login password=hunter2 from alice@example.com"
    )
    assert "hunter2" not in out
    assert "alice@example.com" not in out
    assert report.changed
    assert "hunter2" not in repr(report.counts())
    assert grippo.HASH_ALGORITHM == "hmac-sha384-keyed-truncated-to-32-hex"


def test_the_report_and_listings_read_by_name() -> None:
    _, report = grippo.Scrubber(layers=["text"]).scrub_text("login password=hunter2")
    [count] = report.counts()
    assert isinstance(count, grippo.Count)
    assert (count.rule, count.layer, count.kind, count.count) == count
    assert count == (grippo.FIELD_RULE, "text", "redacted", 1)
    rule = grippo.ScrubRules().rules()[0]
    assert isinstance(rule, grippo.RuleId)
    assert (rule.rule, rule.layer) == rule
    listed = grippo.Scrubber(except_fields=["a..b"], strict=False).skipped()
    [skipped] = [row for row in listed if row.kind == "field_path"]
    assert isinstance(skipped, grippo.Skipped)
    assert (skipped.name, skipped.kind) == ("a..b", "field_path")


def test_clean_text_comes_back_unchanged() -> None:
    out, report = grippo.Scrubber().scrub_text("nothing to see")
    assert out == "nothing to see"
    assert not report.changed
    assert report.counts() == []


def test_bad_settings_say_why() -> None:
    with pytest.raises(ValueError, match="hash_key"):
        grippo.Scrubber(redaction="hash")
    with pytest.raises(ValueError, match="no layer"):
        grippo.Scrubber(layers=["nope"])
    with pytest.raises(ValueError, match="empty"):
        grippo.Scrubber(layers=[])
    with pytest.raises(ValueError, match="mask"):
        grippo.Scrubber(redaction="shred")
    with pytest.raises(ValueError, match='hash_key is for redaction="hash" only'):
        grippo.Scrubber(hash_key=b"fleet-key")
    with pytest.raises(TypeError):
        grippo.Scrubber(redaction="hash", hash_key="fleet-key")


REFUSED_CREDENTIALS = [
    "SSWS sentinel-ssws-4c1d",
    "Bearer sentinel-bearer-9e2a",
    "Basic c2VudGluZWwtYmFzaWMtN2Iz",
]


@pytest.mark.parametrize("credential", REFUSED_CREDENTIALS)
@pytest.mark.parametrize(
    ("shape", "want"),
    [
        ("Illegal header value b'{v}\\nX-Injected: 1'", "Illegal header value b'{m}'"),
        ("Illegal header value '{v}\\nX-Injected: 1'", "Illegal header value '{m}'"),
        (
            'Illegal header value b"{v}\\nX-Injected: it\'s"',
            'Illegal header value b"{m}"',
        ),
        (
            "ProtocolError(\"Illegal header value b'{v}\\\\nX-Injected: 1'\")",
            "ProtocolError(\"Illegal header value b'{m}'\")",
        ),
        ("Illegal header value b'{v}", "Illegal header value b'{m}'"),
        ("Invalid header value b'{v}\\n' then", "Invalid header value b'{m}' then"),
        (
            "reserved character(s), or return character(s) in header value: ' {v}'",
            "reserved character(s), or return character(s) in header value: '{m}'",
        ),
        (
            'net/http: invalid header field value "{v}\\n" for key X-Session',
            'net/http: invalid header field value "{m}" for key X-Session',
        ),
        (
            'invalid HTTP header value "{v}" for header "x-session"',
            'invalid HTTP header value "{m}" for header "x-session"',
        ),
    ],
    ids=[
        "bytes-repr",
        "str-repr",
        "double-quoted",
        "in-exception",
        "unclosed",
        "http-client",
        "requests",
        "net-http",
        "x-net",
    ],
)
def test_a_refused_header_value_masks_whole(
    credential: str, shape: str, want: str
) -> None:
    text = shape.format(v=credential)
    out, report = grippo.Scrubber().scrub_text(text)
    assert out == want.format(m=FIELD_MASK)
    assert credential.split()[1] not in out
    assert ("credential-field", "text", "redacted", 1) in report.counts()
    assert grippo.mask_text(text, MASK) == want.format(m=MASK)
    # Without a mask, mask_text writes the one mask_url_userinfo writes.
    assert grippo.mask_text(text) == want.format(m=grippo.MASK_VALUE)


@pytest.mark.parametrize(
    ("text", "want"),
    [
        ("Illegal header value b'hunter2 '", f"Illegal header value b'{FIELD_MASK}'"),
        ("illegal header value ''", f"illegal header value '{FIELD_MASK}'"),
        (
            "Illegal header name b'X Bad' and illegal header value without a quote",
            None,
        ),
        ("xillegal header value 'hunter2'", None),
        ("Illegal header value  'hunter2'", None),
        ('net/http: invalid header field name "X Bad"', None),
        ("or return character(s) in header name: ' X'", None),
    ],
)
def test_only_a_quoted_value_after_the_whole_head_is_masked(
    text: str, want: str | None
) -> None:
    assert grippo.Scrubber().scrub_text_or_none(text) == want
    assert grippo.mask_text(text, MASK) == (
        text if want is None else want.replace(FIELD_MASK, MASK)
    )


# The regex that defines a refused header value, as Python's re reads it. A quote after
# another head, or with a word character after it, is inside the value.
REFUSED_HEAD = (
    r"\b(?:(?:illegal|invalid(?: http)?) header value |invalid header field value "
    r"|return ?character\(s\) in header value: )b?"
)
REFUSED_HEADER = re.compile(
    rf"(?P<head>{REFUSED_HEAD})(?P<quote>['\"])"
    rf"(?:(?:\\|(?P=quote))?{REFUSED_HEAD}(?P=quote)|(?!(?P=quote))[^\\\n]|\\."
    r"|(?P=quote)\w)*(?:\\|(?P=quote))?",
    re.IGNORECASE,
)
REFUSED_PIECES = [
    "illegal header value ",
    "ILLEGAL Header value ",
    "Invalid header value ",
    "invalid header field value ",
    "invalid HTTP header value ",
    "return character(s) in header value: ",
    "Illegal header value b'",
    "b",
    "B",
    "'",
    '"',
    "\\",
    "\n",
    "x",
    " ",
    "_",
    "é",
    "v",
]


def test_a_refused_header_value_masks_as_the_logger_rule_reads() -> None:
    draw = random.Random(5)
    for _ in range(3000):
        text = "".join(draw.choice(REFUSED_PIECES) for _ in range(draw.randint(0, 12)))
        # The regex reads no string around the value.
        if re.search(r"value:? b?\\", text, re.IGNORECASE) or (
            '"' in text and "\\\\" in text
        ):
            continue
        want = REFUSED_HEADER.sub(
            lambda m: f"{m['head']}{m['quote']}{MASK}{m['quote']}", text
        )
        assert grippo.mask_text(text, MASK) == want, repr(text)


def test_url_passwords_are_listed_as_written() -> None:
    line = "a://u:p@ss/w@db/app b://v:@h c://git@h"
    assert grippo.url_passwords(line) == ["p@ss/w"]


def test_a_rule_names_its_token() -> None:
    assert grippo.rule_token("credit-card") == "CREDIT_CARD"
    text, report = grippo.Scrubber().scrub_text("mail bob@example.com now")
    assert f"[{grippo.rule_token('email')}_REDACTED]" in text
    assert ("email", "pii", "redacted", 1) in report.counts()


def test_rules_are_kept_or_left_out_by_id() -> None:
    token = "ghp_" + "".join(chr(ord("a") + i * 7 % 26) for i in range(36))
    line = f"used {token} from bob@example.com"
    every, _ = grippo.Scrubber().scrub_text(line)
    assert token not in every and "bob@example.com" not in every

    one = grippo.Scrubber(only_rules=["github-pat"], layers=["secret"])
    assert token not in one.scrub_text(line)[0]
    other = grippo.Scrubber(only_rules=["aws-access-token"], layers=["secret"])
    assert other.scrub_text(line)[0] == line

    kept, _ = grippo.Scrubber(without_rules=["email", "github-pat"]).scrub_text(line)
    assert "bob@example.com" in kept

    with pytest.raises(ValueError, match='only_rules names "github-pta"'):
        grippo.Scrubber(only_rules=["github-pta"])
    with pytest.raises(ValueError, match='without_rules names "credit-cards"'):
        grippo.Scrubber(without_rules=["email", "credit-cards"])
    # A PII id isn't a config rule, so only_rules doesn't take it.
    with pytest.raises(ValueError, match='only_rules names "email"'):
        grippo.Scrubber(only_rules=["email"])


def test_known_rules_list_every_id_a_build_accepts() -> None:
    known = grippo.known_rules()
    assert all(type(row) is grippo.RuleId for row in known)
    assert grippo.RuleId("email", "pii") in known
    secret = [row.rule for row in known if row.layer == "secret"]
    assert len(secret) == 228
    assert "github-pat" in secret
    assert ("email", "pii") in known
    assert ("credential-field", "field") in known
    assert ("credential-field", "text") in known
    # The wire list leaves out `phone`, which only a scrub-phone build has.
    wire = [
        line.split()
        for line in (FIXTURES.parent / "wire" / "rule_ids.txt")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    assert [[rule, layer] for rule, layer in known if rule != "phone"] == wire
    assert [rule for rule, layer in known if layer == "pii"] == [
        *grippo.PII_RULES,
        *REGIONAL,
    ]
    assert "phone" in grippo.PII_RULES
    assert {rule for rule, layer in wire if layer in ("field", "text")} == {
        grippo.FIELD_RULE
    }
    # without_rules takes every one, and builds no rule at all.
    left_out = grippo.Scrubber(without_rules=[rule for rule, _ in known])
    assert left_out.rules() == []
    # The PII and field ids don't depend on the config.
    other = [("email", "secret"), *[row for row in known if row[1] != "secret"]]
    assert grippo.known_rules(EMAIL_RULE) == other
    with pytest.raises(ValueError, match="TOML parse error"):
        grippo.known_rules("[[rules")


def test_a_scrubber_lists_the_rules_it_runs() -> None:
    scrubber = grippo.Scrubber()
    rules = scrubber.rules()
    known = grippo.known_rules()
    assert all(row in known for row in rules)
    assert len([rule for rule, layer in rules if layer == "secret"]) == 223
    # What it doesn't run is what the build skipped and the regions it wasn't given.
    not_run = {rule for rule, _ in known} - {rule for rule, _ in rules}
    assert not_run == {name for name, _, _ in scrubber.skipped()} | set(REGIONAL)
    assert {kind for _, kind, _ in scrubber.skipped()} == {"rule"}
    trimmed = grippo.Scrubber(config=EMAIL_RULE, without_rules=["email"])
    assert all(rule != "email" for rule, _ in trimmed.rules())
    pii = grippo.Scrubber(layers=["pii"]).rules()
    assert pii == [row for row in known if row[1] == "pii" and row[0] not in REGIONAL]


PUBLIC_LINES = [
    json.loads(record)["line"]
    for record in (FIXTURES.parent / "public" / "lines.jsonl")
    .read_text(encoding="utf-8")
    .splitlines()
]

POLICIES: list[dict[str, Any]] = [
    {},
    {"redaction": "observe"},
    {"redaction": "hash", "hash_key": b"fleet-key-sixteen"},
    {"redaction": "hash", "hash_key": b"fleet-key", "short_hash_key": True},
    {"layers": ["secret"]},
    {"layers": ["pii"]},
    {"layers": ["field", "text"]},
    {"except_fields": ["event.user", "auth.*"]},
    {"credential_terms": ["tenant", "password"]},
    {
        "redaction": "hash",
        "hash_key": b"fleet-key-sixteen",
        "layers": ["secret", "pii"],
        "except_fields": ["event.user"],
    },
]


@pytest.mark.parametrize("options", POLICIES)
def test_a_policy_over_shared_rules_scrubs_as_a_one_step_scrubber_does(
    options: dict[str, Any],
) -> None:
    rules = grippo.ScrubRules()
    policy = rules.policy(**options)
    one_step = grippo.Scrubber(**options)
    assert len(PUBLIC_LINES) >= 30
    for line in PUBLIC_LINES:
        got, got_report = policy.scrub_text(line)
        want, want_report = one_step.scrub_text(line)
        assert got == want, line
        assert got_report.counts() == want_report.counts(), line
    record = {
        "event": {"user": PUBLIC_LINES[0], "message": PUBLIC_LINES[1]},
        "auth": {"password": PUBLIC_LINES[2]},
    }
    assert policy.scrub_value(record)[0] == one_step.scrub_value(record)[0]


def test_rules_are_compiled_once_and_policies_over_them_are_cheap() -> None:
    # The fastest of several runs each, so one slow run on a shared host can't
    # decide the comparison.
    compile_times = []
    for _ in range(3):
        start = perf_counter()
        rules = grippo.ScrubRules()
        compile_times.append(perf_counter() - start)
    policy_times = []
    for _ in range(50):
        start = perf_counter()
        rules.policy(credential_terms=["tenant"], except_fields=["event.user"])
        policy_times.append(perf_counter() - start)
    compile_time = min(compile_times)
    policy_time = min(policy_times)
    assert policy_time * 20 < compile_time, (compile_time, policy_time)
    assert len(rules) == len(rules.rules())
    assert len([rule for rule, layer in rules.rules() if layer == "secret"]) == 223
    compiled = dict(rules.rules())
    assert {name for name, _, _ in rules.skipped()} | set(REGIONAL) == {
        rule for rule, _ in grippo.known_rules() if rule not in compiled
    }


def test_a_policy_runs_a_subset_of_the_compiled_layers() -> None:
    rules = grippo.ScrubRules(layers=["secret", "pii"])
    assert {layer for _, layer in rules.rules()} == {"secret", "pii"}
    assert {layer for _, layer in rules.policy(layers=["pii"]).rules()} == {"pii"}
    with pytest.raises(ValueError, match="layers the rules weren't compiled with"):
        rules.policy(layers=["field"])
    with pytest.raises(ValueError, match='without_rules names "credit-cards"'):
        grippo.ScrubRules(without_rules=["credit-cards"])
    with pytest.raises(ValueError, match='only_rules names "email"'):
        grippo.ScrubRules(only_rules=["email"])


def test_policies_over_the_same_rules_serve_calls_from_many_threads() -> None:
    rules = grippo.ScrubRules(config=EMAIL_RULE, layers=["secret"])
    enforce = rules.policy()
    observe = rules.policy(redaction="observe")
    text = "mail bob@example.com"

    def run(policy: grippo.Scrubber) -> str:
        return policy.scrub_text(text)[0]

    with ThreadPoolExecutor(max_workers=4) as pool:
        enforced = list(pool.map(run, [enforce] * 8))
        observed = list(pool.map(run, [observe] * 8))
    assert set(enforced) == {"mail [EMAIL_REDACTED]"}
    assert set(observed) == {text}


def has_userinfo(text: str) -> bool:
    """Return whether scalo-py's managed config refuses `text` for a URL userinfo.

    This is `_has_userinfo` from scalo-py's `src/scalo/config/managed.py`
    (Apache-2.0), copied as it stands.
    """
    _, separator, rest = text.partition("://")
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    return bool(separator) and "@" in authority


@pytest.mark.parametrize(
    ("text", "guard", "userinfos", "passwords"),
    [
        # The rows scalo-py's managed config refuses a value on, or keeps.
        ("https://u:p@h/x", True, ["u:p"], ["p"]),
        ("https://u@h/x", True, ["u"], []),
        ("postgres://svc@db:5432/app", True, ["svc"], []),
        ("https://h/x?a=b@c", False, [], []),
        ("https://h/a@b", False, [], []),
        ("https://h/#u@x", False, [], []),
        ("u:p@h", False, [], []),
        ("mailto:u@h", False, [], []),
        ("ssh://git@host/repo", True, ["git"], []),
        ("https://v:@host", True, ["v:"], []),
        ("no url here", False, [], []),
        ("", False, [], []),
        # Where the list reads the authority and the masker reads further.
        ("https://u:p@ss/w@h/x", True, ["u:p"], ["p@ss/w"]),
        ("https://u:a#b@evil@host/x", False, [], ["a#b@evil"]),
        ("https://host:8443/@scope/pkg", False, [], ["8443/"]),
        # The authority ends at `/`, `?` or `#` and not at white space, and an empty
        # userinfo is listed, as scalo-py's guard reads them.
        ("https://user :password@host", True, ["user :password"], []),
        ("https://u @h", True, ["u "], None),
        ("https://h/a b@c", False, [], None),
        ("https://@host", True, [""], None),
        ("https://:@host", True, [":"], None),
        ("https://@h/ https://:@h/", True, ["", ":"], []),
        ("ssh://git@host/ a://u:p@h/ b://v@h/", True, ["git", "u:p", "v"], ["p"]),
        ("db://u:p\ud800w@h/a", True, ["u:p\ufffdw"], ["p\ufffdw"]),
        # The guard reads the first `://` alone, so the list refuses a later URL it doesn't.
        ("https://h/x?next=https://u:p@h2/", False, ["u:p"], None),
        ("a://h/ b://u@h", False, ["u"], None),
    ],
)
def test_url_userinfos_refuse_what_the_managed_config_guard_refuses(
    text: str, guard: bool, userinfos: list[str], passwords: list[str] | None
) -> None:
    """`passwords`, where given, is what the masker replaces."""
    assert has_userinfo(text) is guard
    assert url_userinfos(text) == userinfos
    if passwords is not None:
        assert url_passwords(text) == passwords


def test_url_userinfos_refuse_what_the_guard_refuses_on_the_url_parser_cases() -> None:
    path = CORPUS_DIR / "wpt-url" / "url" / "resources" / "urltestdata.json"
    cases = json.loads(path.read_text(encoding="utf-8"))
    inputs = [c["input"] for c in cases if isinstance(c, dict) and "://" in c["input"]]
    assert len(inputs) == 568
    assert sum(has_userinfo(text) for text in inputs) == 43
    assert [t for t in inputs if bool(url_userinfos(t)) != has_userinfo(t)] == []


def test_url_userinfos_refuse_what_the_guard_refuses_on_corpus_text() -> None:
    tags = ["text", "syslog", "kv", "access", "cef", "w3c", "csv", "ua"]
    checked = refused = 0
    for file in committed_files(tags):
        for text in file.texts():
            checked += 1
            if has_userinfo(text):
                refused += 1
                assert url_userinfos(text), file.key
    assert checked > 1_000
    assert refused > 0


@pytest.mark.parametrize(
    ("text", "kept", "dropped"),
    [
        (
            "https://u:p@host/x?to=ops@example.com",
            "https://u:***REDACTED***@example.com",
            "https://***@example.com",
        ),
        (
            "postgres://svc:p@ss/word@db:5432/app",
            "postgres://svc:***REDACTED***@db:5432/app",
            "postgres://***@db:5432/app",
        ),
        (
            "Push to https://x-access-token:t0k3n@git.example/o/r.git successful.",
            "Push to https://x-access-token:***REDACTED***@git.example/o/r.git successful.",
            "Push to https://***@git.example/o/r.git successful.",
        ),
        ("ssh://git@host/repo", "ssh://git@host/repo", "ssh://git@host/repo"),
        ("https://v:@host", "https://v:@host", "https://***@host"),
        ("no url here", "no url here", "no url here"),
    ],
)
def test_url_masking_keeps_the_user_unless_asked(
    text: str, kept: str, dropped: str
) -> None:
    assert mask_url_userinfo(text, MASK_VALUE) == kept
    assert mask_url_userinfo(text) == kept
    assert mask_url_userinfo(text, "***", keep_user=False) == dropped


def test_keep_user_is_keyword_only() -> None:
    with pytest.raises(TypeError):
        mask_url_userinfo("https://u:p@host", "***", False)


@pytest.mark.parametrize(
    ("name", "parent", "extra", "credential"),
    [
        ("employee_code", "", (), False),
        ("employee_code", "", ["employee_code"], True),
        ("employeeCode", "", ("EMPLOYEE_CODE",), True),
        ("employee_codes", "", frozenset({"employee-code"}), True),
        ("employee_code", "", iter(["employee_code"]), True),
        ("code", "", ["employee_code"], False),
        ("key", "employee_code", ["employee_code"], True),
        ("k", "", ["\u212a"], True),
        ("db_password", "", ["employee_code"], True),
    ],
)
def test_extra_terms_count_for_one_call(
    name: str, parent: str, extra: Iterable[str], credential: bool
) -> None:
    assert is_credential_name(name, parent, extra=extra) is credential
    assert not is_credential_name("employee_code")


def test_extra_terms_must_be_strings_passed_by_keyword() -> None:
    with pytest.raises(TypeError):
        is_credential_name("x", extra=[1])
    with pytest.raises(TypeError):
        is_credential_name("x", extra=5)
    with pytest.raises(TypeError):
        is_credential_name("x", "", ["x"])
    with pytest.raises(TypeError, match="not one str"):
        grippo.mask_text("pin=1", extra="pin")
    assert is_credential_name("x", extra=None) is False


def test_the_text_helpers_read_a_lone_surrogate() -> None:
    assert (
        grippo.mask_text("password=hun\ud800ter x") == f"password={grippo.MASK_VALUE} x"
    )
    assert (
        grippo.mask_url_userinfo("db://u:p\ud800w@h/a")
        == f"db://u:{grippo.MASK_VALUE}@h/a"
    )
    assert grippo.url_passwords("db://u:p\ud800w@h/a") == ["p\ufffdw"]
    # U+FFFD breaks the name, so `pass` reads as a part.
    assert is_credential_name("pass\ud800word") is True
    assert is_credential_name("user\ud800name") is False
    assert is_credential_name("password", "\ud800") is True


def test_extra_terms_mask_their_values_in_text() -> None:
    line = "employee_code=1234 user=bob"
    assert grippo.mask_text(line, MASK) == line
    masked = grippo.mask_text(line, MASK, extra=["employee_code"])
    assert masked == f"employee_code={MASK} user=bob"
    # A matcher built for one set of terms answers for that set alone, however the calls interleave.
    alone = f"employee_code=1234 user={MASK}"
    both = f"employee_code={MASK} user={MASK}"
    for _ in range(3):
        for extra, want in [
            (["employee_code"], masked),
            (["user"], alone),
            (["employee_code", "user"], both),
            (["user", "employee_code"], both),
            ([], line),
            *[([f"term{n}"], line) for n in range(10)],
        ]:
            assert grippo.mask_text(line, MASK, extra=extra) == want, extra


def test_the_default_terms_are_a_frozen_set() -> None:
    assert isinstance(grippo.SENSITIVE_FIELDS, frozenset)
    assert "password" in grippo.SENSITIVE_FIELDS
    assert grippo.SENSITIVE_FIELDS | {"employee_code"} > grippo.SENSITIVE_FIELDS


EMAIL_RULE = """
[[rules]]
id = "email"
regex = '''[a-z]+@[a-z]+\\.com'''
"""


@pytest.mark.parametrize("key", [b"fleet-key", b"x" * 16, b"x" * 200, b"\x00"])
def test_a_hash_token_is_the_keyed_hmac_of_the_secret(key: bytes) -> None:
    scrubber = grippo.Scrubber(
        config=EMAIL_RULE,
        redaction="hash",
        hash_key=key,
        layers=["secret"],
        short_hash_key=len(key) < 16,
    )
    out, _ = scrubber.scrub_text("to alice@example.com.")
    digest = hmac.new(key, b"alice@example.com", hashlib.sha384).hexdigest()[:32]
    assert out == f"to [EMAIL_{digest}]."
    if key == b"fleet-key":
        assert digest == "9743fab4ac082f3864e0dbb56f8a2115"


@pytest.mark.parametrize(
    ("key", "short", "builds"),
    [
        (b"", False, False),
        (b"", True, False),
        (b"\x00", False, False),
        (b"\x00", True, True),
        (b"k" * 15, False, False),
        (b"k" * 15, True, True),
        (b"k" * 16, False, True),
        (b"k" * 16, True, True),
    ],
)
def test_a_hash_key_under_16_bytes_needs_short_hash_key(
    key: bytes, short: bool, builds: bool
) -> None:
    rules = grippo.ScrubRules(config=EMAIL_RULE)
    for build in (grippo.Scrubber, rules.policy):
        if builds:
            build(redaction="hash", hash_key=key, short_hash_key=short)
            continue
        with pytest.raises(ValueError, match=f"hash_key is {len(key)} bytes"):
            build(redaction="hash", hash_key=key, short_hash_key=short)


SKIPPING = """
[[rules]]
id = "on-a-path"
path = '''\\.pem$'''
regex = '''x'''

[[rules]]
id = "no-regex"
keywords = ["x"]

[[rules]]
id = "bad-regex"
regex = '''(unclosed'''

[[rules]]
id = "fine"
regex = '''secret-[0-9]+'''
"""


def test_skipped_lists_each_rule_left_out_and_why() -> None:
    scrubber = grippo.Scrubber(
        config=SKIPPING, except_fields=["a..b", "user.name"], strict=False
    )
    skipped = scrubber.skipped()
    assert [(name, kind) for name, kind, _ in skipped] == [
        ("on-a-path", "rule"),
        ("no-regex", "rule"),
        ("bad-regex", "rule"),
        ("a..b", "field_path"),
    ]
    assert skipped[0][2] == "it matches on a file path"
    assert skipped[1][2] == "it has no regex"
    assert skipped[2][2].startswith("a regex doesn't compile: ")
    assert skipped[3][2] == "the field path is malformed"
    assert scrubber.scrub_text("id secret-42")[0] == "id [FINE_REDACTED]"
    flag = "f" * 100
    rule = f'[[rules]]\nid = "x"\n[rules.command]\nprograms = ["curl"]\nnext = ["{flag}"]\n'
    assert flag in grippo.Scrubber(config=rule, strict=False).skipped()[0][2]
    assert grippo.Scrubber(config=EMAIL_RULE).skipped() == []
    # Strict by default, and a rule gated on a file path fails no build.
    with pytest.raises(ValueError, match="no-regex"):
        grippo.Scrubber(config=SKIPPING)
    on_a_path = SKIPPING.split('[[rules]]\nid = "no-regex"')[0]
    assert [n for n, _, _ in grippo.Scrubber(config=on_a_path).skipped()] == [
        "on-a-path"
    ]


def test_a_policy_takes_scope_observing_allowlists_and_the_marker() -> None:
    record = {"a": "x@corp.io", "b": "y@corp.io"}
    for s in (
        grippo.Scrubber(only_fields=["a"]),
        grippo.ScrubRules().policy(only_fields=["a"]),
    ):
        out, _ = s.scrub_value(record)
        assert out == {"a": "[EMAIL_REDACTED]", "b": "y@corp.io"}
    out, report = grippo.Scrubber(observe_rules=["email"]).scrub_text("x@corp.io")
    assert out == "x@corp.io"
    assert ("email", "pii", "observed", 1) in report.counts()
    example = {"regexes": [r"@example\.com$"]}
    for kwargs in ({"allow": [example]}, {"allow_rules": [(["email"], example)]}):
        out, _ = grippo.Scrubber(**kwargs).scrub_text("a@example.com b@corp.io")
        assert out == "a@example.com [EMAIL_REDACTED]"
    with pytest.raises(ValueError, match="no key"):
        grippo.Scrubber(allow=[{"regex": ["x"]}])
    # Built here so no token-shaped literal sits in source.
    line = (
        "token " + "ghp_" + "R7tK2mQ9xLw4ZpB8vNcY6hJ1sD5fG0aEtWqZ" + " gitleaks:allow"
    )
    assert grippo.Scrubber(allow_marker="honour").scrub_text(line)[0] == line
    assert grippo.Scrubber().scrub_text(line)[0] != line
    with pytest.raises(ValueError, match="allow_marker"):
        grippo.Scrubber(allow_marker="obey")


@pytest.mark.parametrize(
    ("strict", "fails"), [(None, True), (True, True), (False, False)]
)
def test_a_policy_takes_its_rules_strictness_unless_told(
    strict: bool | None, fails: bool
) -> None:
    rules = grippo.ScrubRules(config=EMAIL_RULE, strict=True)
    if fails:
        with pytest.raises(ValueError, match="a..b"):
            rules.policy(except_fields=["a..b"], strict=strict)
    else:
        assert (
            rules.policy(except_fields=["a..b"], strict=strict).skipped()[-1][0]
            == "a..b"
        )


MINIMAL_RULES = [
    "aws-access-token",
    "github-pat",
    "github-fine-grained-pat",
    "github-app-token",
    "github-oauth",
    "gitlab-pat",
    "gitlab-pat-routable",
    "stripe-access-token",
    "jwt",
    "private-key",
    "openai-api-key",
    "slack-bot-token",
    "slack-user-token",
]


def test_a_minimal_rule_set_builds_from_the_default_config() -> None:
    scrubber = grippo.Scrubber(only_rules=MINIMAL_RULES, layers=["secret"])
    assert scrubber.skipped() == []


CORPUS = (
    FIXTURES.parents[2]
    / "crates"
    / "grippo-bench"
    / "benches"
    / "instr"
    / "fixtures"
    / "logtriage"
    / "samples"
)


def corpus_lines(path: str) -> list[str]:
    """Return the lines of a committed log-triage sample."""
    return (CORPUS / path).read_text(encoding="utf-8").splitlines()


def test_a_scrubbed_line_scrubbed_again_changes_nothing() -> None:
    scrubber = grippo.Scrubber()
    lines = corpus_lines("f5-asm/benign/f5_asm_normal.log")
    lines += corpus_lines("f5-asm/malicious/f5_asm_attacks.log")
    lines += corpus_lines("auth-log/benign/authlog_normal.log")
    changed = 0
    for line in lines:
        once = scrubber.scrub_text_or_none(line)
        if once is None:
            continue
        changed += 1
        assert scrubber.scrub_text_or_none(once) is None, once
    assert changed > 5


def test_every_pwd_value_in_free_text_masks_sudos_included() -> None:
    scrubber = grippo.Scrubber()
    sudo = [
        line
        for line in corpus_lines("auth-log/benign/authlog_normal.log")
        if " sudo[" in line and " ; PWD=" in line
    ]
    assert len(sudo) >= 4
    for line in sudo:
        out, _ = scrubber.scrub_text(line)
        assert f" ; PWD={FIELD_MASK}" in out, out
    out, _ = scrubber.scrub_text("TTY=db ; PWD=/secret ; USER=sa")
    assert "/secret" not in out, out
    # Microsoft's ODBC Driver for SQL Server documents this connection string.
    odbc = (
        "Driver={ODBC Driver 18 for SQL Server};Server=tcp:<server>;"
        "Database=<database>;UID=<user_id>;PWD=<password>;Encrypt=yes;"
    )
    out, _ = scrubber.scrub_text(odbc)
    assert out.endswith(f"UID=<user_id>;PWD={FIELD_MASK};Encrypt=yes;")
    assert "<password>" not in out


def test_a_non_ascii_credential_term_names_a_field_and_a_text_key() -> None:
    scrubber = grippo.Scrubber(
        credential_terms=["\u5bc6\u78bc", "\u043f\u0430\u0440\u043e\u043b\u044c"]
    )
    for name in [
        "\u5bc6\u78bc",
        "db_\u5bc6\u78bc",
        "\u041f\u0410\u0420\u041e\u041b\u042c",
    ]:
        text, _ = scrubber.scrub_text(f"{name}=hunter2 next")
        assert text == f"{name}={FIELD_MASK} next", name
        value, _ = scrubber.scrub_value({name: "hunter2"})
        assert value == {name: FIELD_MASK}, name


@pytest.mark.parametrize(
    "name", ["\u043a\u043b\u044e\u0447", "\u540d\u524d", "caf\u00e9"]
)
def test_a_non_latin_name_meaning_something_else_is_left_alone(name: str) -> None:
    scrubber = grippo.Scrubber()
    assert scrubber.scrub_text_or_none(f"{name}=value next") is None
    assert not grippo.is_credential_name(name)


SURROGATES = [chr(0xD800), chr(0xDBFF), chr(0xDC00), chr(0xDCFF)]


@pytest.mark.parametrize("surrogate", SURROGATES)
def test_a_value_past_a_lone_surrogate_never_leaks(surrogate: str) -> None:
    scrubber = grippo.Scrubber()
    for value in ["hunter2", "s3cr3t-value"]:
        for at in range(len(value) + 1):
            line = f"password={value[:at]}{surrogate}{value[at:]}"
            out, report = scrubber.scrub_text(line)
            assert out == f"password={FIELD_MASK}", repr(line)
            assert report.changed
            assert scrubber.scrub_text_or_none(line) == out


@pytest.mark.parametrize(
    ("line", "want"),
    [
        ("plain {s} text", "plain {s} text"),
        ("{s} mail bob@example.com", "{s} mail [EMAIL_REDACTED]"),
        ("{s} password=x", "{s} password=" + FIELD_MASK),
        ('{{"secret": "{s}x"}}', '{{"secret": "' + FIELD_MASK + '"}}'),
        ("https://u:p{s}w@db/app", "https://u:" + FIELD_MASK + "@db/app"),
    ],
)
@pytest.mark.parametrize("surrogate", SURROGATES[::3])
def test_a_surrogate_outside_a_masked_value_is_kept(
    line: str, want: str, surrogate: str
) -> None:
    text = line.format(s=surrogate)
    out, report = grippo.Scrubber().scrub_text(text)
    assert out == want.format(s=surrogate)
    assert report.changed is (out != text)
    if out == text:
        assert out is text


class _OwnEncode(str):
    """A `str` whose `encode` hides what it holds."""

    def encode(self, encoding: str = "utf-8", errors: str = "strict") -> bytes:
        return b"nothing here"


def test_a_str_subclass_never_decides_the_bytes_a_scrub_reads() -> None:
    text = _OwnEncode("password=hunter2 \ud800 end")
    out, report = grippo.Scrubber().scrub_text(text)
    assert "hunter2" not in out
    assert report.changed


@pytest.mark.parametrize(
    ("text", "want"),
    [
        ("nothing to see", None),
        ("", None),
        ("login password=hunter2", f"login password={FIELD_MASK}"),
        ("mail bob@example.com", "mail [EMAIL_REDACTED]"),
        (f"{FIELD_MASK}", None),
    ],
)
def test_scrub_text_or_none_says_none_when_nothing_changes(
    text: str, want: str | None
) -> None:
    scrubber = grippo.Scrubber()
    assert scrubber.scrub_text_or_none(text) == want
    out, report = scrubber.scrub_text(text)
    assert out == (text if want is None else want)
    assert report.changed is (want is not None)
    observe = grippo.Scrubber(redaction="observe")
    assert observe.scrub_text_or_none(text) is None
    with pytest.raises(TypeError):
        scrubber.scrub_text_or_none(7)  # type: ignore[call-overload]


class Shown:
    """Renders as `shown`."""

    def __str__(self) -> str:
        return "shown"


class Boom:
    """Raises when rendered."""

    def __str__(self) -> str:
        raise RuntimeError("no")


class SaysItIsHuge(list[object]):
    """A list whose length is past what memory holds."""

    def __len__(self) -> int:
        return sys.maxsize


class ElidedName:
    """A key that reads as `<elided>`."""

    def __str__(self) -> str:
        return "<elided>"


class Colour(StrEnum):
    """A str value of its own type."""

    RED = "red"


class Level(IntEnum):
    """An int value of its own type."""

    HIGH = 3


def nested(depth: int, leaf: object) -> object:
    """`leaf` under `depth` dicts keyed `a`."""
    for _ in range(depth):
        leaf = {"a": leaf}
    return leaf


def self_holding() -> dict[str, object]:
    record: dict[str, object] = {}
    record["self"] = record
    return record


def list_holding() -> dict[str, object]:
    items: list[object] = []
    items.append(items)
    return {"l": items}


def shared() -> dict[str, object]:
    inner = {"x": 1}
    return {"a": inner, "b": inner}


T = FIELD_MASK
ELIDED_ONE = {"<elided>": "1 more entries"}

# Each case as scalo-py's log field walker (origin/main d80b8b4e) writes it with
# strings left as they are and `***REDACTED***` read as the field token, but for
# a container the budget cuts, which is elided whole.
WALK_CASES: list[tuple[str, Callable[[], object], object]] = [
    (
        "datetime",
        lambda: {"at": datetime(2026, 11, 30, 10, 0, tzinfo=UTC)},
        {"at": "2026-11-30 10:00:00+00:00"},
    ),
    ("bytes", lambda: {"b": b"x"}, {"b": "b'x'"}),
    (
        "set",
        lambda: {"s": {7}, "f": frozenset({"a"})},
        {"s": "{7}", "f": "frozenset({'a'})"},
    ),
    ("decimal", lambda: {"d": Decimal("1.50")}, {"d": "1.50"}),
    (
        "uuid",
        lambda: {"u": UUID("12345678-1234-5678-1234-567812345678")},
        {"u": "12345678-1234-5678-1234-567812345678"},
    ),
    (
        "objects",
        lambda: {"o": Shown(), "x": Boom()},
        {"o": "shown", "x": "<unprintable Boom>"},
    ),
    (
        "floats",
        lambda: {"nan": math.nan, "inf": math.inf, "ninf": -math.inf, "f": 1.5},
        {"nan": "NaN", "inf": "Infinity", "ninf": "-Infinity", "f": 1.5},
    ),
    (
        "scalars",
        lambda: {
            "t": True,
            "n": None,
            "i": 4111111111111111,
            "neg": -3,
            "c": Colour.RED,
        },
        {"t": True, "n": None, "i": 4111111111111111, "neg": -3, "c": "red"},
    ),
    ("int-subclass", lambda: {"level": Level.HIGH}, {"level": 3}),
    ("depth", lambda: {"a": nested(40, "end")}, {"a": nested(32, "<depth limit>")}),
    ("cycle", lambda: {"r": self_holding()}, {"r": {"self": "<cycle>"}}),
    ("cycle-at-the-top", self_holding, {"self": {"self": "<cycle>"}}),
    ("cycle-in-a-list", list_holding, {"l": ["<cycle>"]}),
    ("shared-is-no-cycle", shared, {"a": {"x": 1}, "b": {"x": 1}}),
    (
        "budget-list",
        lambda: {"items": [f"v{i}" for i in range(100)]},
        {"items": ["<elided: 100 more items>"]},
    ),
    (
        "budget-dict",
        lambda: {"m": {f"k{i}": f"v{i}" for i in range(40)}},
        {"m": {"<elided>": "40 more entries"}},
    ),
    (
        "top-level-never-elided",
        lambda: {f"k{i}": f"v{i}" for i in range(100)},
        {f"k{i}": f"v{i}" for i in range(100)},
    ),
    ("numbers-cost-nothing", lambda: {"n": list(range(100))}, {"n": list(range(100))}),
    (
        "budget-spent-by-the-key",
        lambda: {"m": {f"k{i}": i for i in range(63)} | {"z": "last"}},
        {"m": {"<elided>": "64 more entries"}},
    ),
    (
        "a-credential-costs-nothing",
        lambda: {
            "m": {f"k{i}": "v" for i in range(31)} | {"password": "s", "after": 1}
        },
        {"m": {f"k{i}": "v" for i in range(31)} | {"password": T, "after": 1}},
    ),
    (
        "credential-names",
        lambda: {
            "password": 1234,
            "ts": 4111111111111111,
            "max_tokens": 5,
            "tokens": "abc",
            "passwords": ["a", "b"],
            "nested": {"apiKey": {"a": 1}},
        },
        {
            "password": T,
            "ts": 4111111111111111,
            "max_tokens": 5,
            "tokens": T,
            "passwords": T,
            "nested": {"apiKey": T},
        },
    ),
    (
        "header-pairs",
        lambda: {"headers": [("Authorization", "Bearer abc"), ("Accept", "text/html")]},
        {"headers": [["Authorization", T], ["Accept", T]]},
    ),
    (
        "bare-pair",
        lambda: {"login": ("password", "hunter2")},
        {"login": ["password", T]},
    ),
    (
        "bytes-pair",
        lambda: {"h": [(b"authorization", b"Bearer x")], "tls": [(b"key", b"pem")]},
        {"h": [["b'authorization'", T]], "tls": [["b'key'", T]]},
    ),
    (
        "list-under-a-key",
        lambda: {"tags": ["password", "x"]},
        {"tags": ["password", "x"]},
    ),
    ("list-in-a-list", lambda: {"rows": [["secret", "x"]]}, {"rows": [["secret", T]]}),
    (
        "count-pair",
        lambda: {"rows": [("max_tokens", 5)]},
        {"rows": [["max_tokens", 5]]},
    ),
    (
        "keys",
        lambda: {1: "a", None: "b", b"k": "c", Boom(): "d"},
        {"1": "a", "None": "b", "b'k'": "c", "<unprintable Boom>": "d"},
    ),
    ("tuples", lambda: {"t": (1, "a"), "e": ()}, {"t": [1, "a"], "e": []}),
    (
        "bare-names",
        lambda: {"tls": {"key": "x"}, "kafka": {"key": "y"}},
        {"tls": {"key": T}, "kafka": {"key": "y"}},
    ),
    (
        "list-of-dicts",
        lambda: {"connections": [{"id": "a", "authToken": "s"}]},
        {"connections": [{"id": "a", "authToken": T}]},
    ),
]


PLACEHOLDERS = {
    "<depth limit>": "max_depth",
    "<cycle>": "cycle",
    "<duplicate keys>": "duplicate_keys",
}


def placeholders(value: object, elided: str) -> Counter[str]:
    """The placeholders `value` holds by kind, an elided container as `elided`."""
    found: Counter[str] = Counter()
    todo = [value]
    while todo:
        v = todo.pop()
        if isinstance(v, dict):
            if "<elided>" in v:
                found[elided] += 1
                continue
            found["unprintable"] += sum(k.startswith("<unprintable ") for k in v)
            todo.extend(v.values())
        elif isinstance(v, list):
            if len(v) == 1 and isinstance(v[0], str) and v[0].startswith("<elided: "):
                found[elided] += 1
                continue
            todo.extend(v)
        elif isinstance(v, str):
            kind = PLACEHOLDERS.get(
                v, "unprintable" if v.startswith("<unprintable ") else ""
            )
            found[kind] += bool(kind)
    return +found


def assert_stand_ins(
    report: grippo.Report, want: object, elided: str = "max_strings"
) -> None:
    rows = report.stand_ins()
    assert all(n > 0 for _, n in rows), rows
    assert Counter(dict(rows)) == placeholders(want, elided)


@pytest.mark.parametrize(
    ("build", "want"), [c[1:] for c in WALK_CASES], ids=[c[0] for c in WALK_CASES]
)
def test_scrub_value_walks_as_the_log_field_walker_does(
    build: Callable[[], object], want: object
) -> None:
    out, report = grippo.Scrubber(layers=["field"]).scrub_value(build())
    assert out == want
    assert_stand_ins(report, want)


class BreaksAfterBoom(list[object]):
    """Yields a `Boom`, then raises."""

    def __iter__(self) -> Iterator[object]:
        yield Boom()
        raise RuntimeError("no")


def test_a_list_that_raises_counts_only_its_own_placeholder() -> None:
    # The caller's string reads as the dropped child placeholder and may reuse its address.
    record = {"a": BreaksAfterBoom([0]), "b": "<unprintable Boom>"}
    out, report = grippo.Scrubber(layers=["field"]).scrub_value(record)
    assert out == {"a": "<unprintable BreaksAfterBoom>", "b": "<unprintable Boom>"}
    assert report.stand_ins() == [("unprintable", 1)]


def cyclic(
    build: Callable[[dict[str, object]], dict[str, object]],
) -> dict[str, object]:
    """Return `{"a": d}`, `d` a dict `build` fills with references back to `d`."""
    held: dict[str, object] = {}
    held.update(build(held))
    return {"a": held}


@pytest.mark.parametrize(
    ("build", "want", "rows"),
    [
        (
            lambda r: {
                "password": r,
                "token": Boom(),
                "secret": r,
                "keep": r,
                "b": "<cycle>",
            },
            {"password": T, "token": T, "secret": T, "keep": "<cycle>", "b": "<cycle>"},
            [("cycle", 1)],
        ),
        (
            lambda r: {"l": [r, ("password", r), r]},
            {"l": ["<cycle>", ["password", T], "<cycle>"]},
            [("cycle", 2)],
        ),
        (lambda r: {"bob@example.com": r}, {"[EMAIL_REDACTED]": "<cycle>"}, []),
    ],
    ids=["masks-take-freed-addresses", "list-indices", "renamed-key-undercounts"],
)
def test_stand_ins_counts_placeholders_where_the_walk_wrote_them(
    build: Callable[[dict[str, object]], dict[str, object]],
    want: object,
    rows: list[tuple[str, int]],
) -> None:
    out, report = grippo.Scrubber().scrub_value(cyclic(build))
    assert out == {"a": want}
    assert report.stand_ins() == rows


def test_an_observed_pair_counts_the_placeholders_its_value_holds() -> None:
    record = cyclic(lambda r: {"p": ("password", {"x": r})})
    out, report = grippo.Scrubber(redaction="observe").scrub_value(record)
    assert out == {"a": {"p": ["password", {"x": "<cycle>"}]}}
    assert report.stand_ins() == [("cycle", 1)]


def test_placeholders_under_one_long_deep_path_share_it() -> None:
    # Copied or walked once per placeholder, the path would take 10,000 x 100 KB.
    record = cyclic(lambda r: {"k" * 100_000: nested(20, [r] * 10_000)})
    out, report = grippo.Scrubber(layers=["field"]).scrub_value(
        record, max_strings=None
    )
    assert out == {"a": {"k" * 100_000: nested(20, ["<cycle>"] * 10_000)}}
    assert report.stand_ins() == [("cycle", 10_000)]


def test_scrub_value_keeps_the_key_order() -> None:
    moved = OrderedDict(z=1, a=2)
    moved.move_to_end("z")
    for record in [{"z": 1, "a": {"y": "x", "b": "w"}, "m": [{"q": 1, "c": 2}]}, moved]:
        out, _ = grippo.Scrubber().scrub_value(record)
        assert json.dumps(out) == json.dumps(record)


@pytest.mark.parametrize(
    ("record", "want", "changed"),
    [
        (
            {"msg": "mail bob@example.com", "m": {"note": "bob@example.com"}},
            {"msg": "mail [EMAIL_REDACTED]", "m": {"note": "[EMAIL_REDACTED]"}},
            True,
        ),
        ({"bob@example.com": 1}, {"[EMAIL_REDACTED]": 1}, True),
        (
            {"m": ["a"] * 64 + ["bob@example.com"]},
            {"m": ["<elided: 65 more items>"]},
            False,
        ),
        ({"msg": "password=\ud800hunter2"}, {"msg": f"password={T}"}, True),
        ({"password": None, "secret": ""}, {"password": None, "secret": ""}, False),
        ({"n": 2**70}, {"n": "1180591620717411303424"}, False),
        (
            ["bob@example.com", ("password", "x")],
            ["[EMAIL_REDACTED]", ["password", T]],
            True,
        ),
        ("bob@example.com", "[EMAIL_REDACTED]", True),
        (Decimal(2), "2", False),
    ],
)
def test_scrub_value_scrubs_keys_strings_and_rendered_values(
    record: object, want: object, changed: bool
) -> None:
    out, report = grippo.Scrubber().scrub_value(record)
    assert out == want
    assert report.changed is changed


def test_a_key_counts_once_and_two_keys_masked_alike_fail_closed() -> None:
    scrubber = grippo.Scrubber()
    out, report = scrubber.scrub_value({"bob@example.com": 1, "n": 2})
    assert out == {"[EMAIL_REDACTED]": 1, "n": 2}
    assert report.counts() == [("email", "pii", "redacted", 1)]
    two = {"bob@example.com": 1, "ann@example.org": 2}
    out, report = scrubber.scrub_value(two)
    assert out == {T: T, f"{T}_2": T}
    assert report.counts() == [("credential-field", "field", "malformed", 4)]
    hashed = grippo.Scrubber(redaction="hash", hash_key=b"fleet-key-sixteen")
    out, _ = hashed.scrub_value(two)
    assert isinstance(out, dict)
    assert len(out) == 2
    assert "@" not in json.dumps(out)


def test_default_renders_what_json_has_no_type_for() -> None:
    scrubber = grippo.Scrubber(layers=["field"])

    def typed(value: object) -> object:
        return {"type": type(value).__name__}

    out, _ = scrubber.scrub_value({"o": Shown(), "s": "x"}, default=typed)
    assert out == {"o": {"type": "Shown"}, "s": "x"}
    out, _ = scrubber.scrub_value({"o": Shown()}, default=lambda v: v)
    assert out == {"o": "shown"}
    out, _ = scrubber.scrub_value({"o": Shown()}, default=lambda v: 1 / 0)
    assert out == {"o": "<unprintable Shown>"}
    out, _ = scrubber.scrub_value({"o": Shown()}, default=lambda v: Shown())
    assert out == {"o": "shown"}


@pytest.mark.parametrize("raised", [KeyboardInterrupt, SystemExit, MemoryError])
def test_an_error_that_is_no_exception_ends_scrub_value(
    raised: type[BaseException],
) -> None:
    def default(value: object) -> object:
        raise raised

    with pytest.raises(raised):
        grippo.Scrubber().scrub_value({"o": Shown(), "s": "x"}, default=default)


class Interrupts:
    """Raises `KeyboardInterrupt` when rendered."""

    def __str__(self) -> str:
        raise KeyboardInterrupt


class InterruptsAsInt(int):
    """An int that raises `KeyboardInterrupt` when rendered."""

    def __str__(self) -> str:
        raise KeyboardInterrupt


def test_a_keyboard_interrupt_while_reading_a_name_ends_scrub_value() -> None:
    with pytest.raises(KeyboardInterrupt):
        grippo.Scrubber().scrub_value({Interrupts(): "x"})


def test_a_number_is_read_without_rendering_it() -> None:
    number = InterruptsAsInt(5)
    out, _ = grippo.Scrubber().scrub_value({"n": number, "login": ("a", number)})
    assert out == {"n": 5, "login": ["a", 5]}


@pytest.fixture
def deep_compare() -> Iterator[None]:
    """Python 3.11 counts each level of `==` on nested dicts against the recursion limit."""
    old = sys.getrecursionlimit()
    sys.setrecursionlimit(max(old, 5_000))
    yield
    sys.setrecursionlimit(old)


@pytest.mark.parametrize(
    ("record", "options", "want"),
    [
        ({"a": {"b": {"c": 1}}}, {"max_depth": 1}, {"a": {"b": "<depth limit>"}}),
        ({"a": {"b": 1}}, {"max_depth": 0}, {"a": "<depth limit>"}),
        ({"a": ["x"] * 100}, {"max_strings": None}, {"a": ["x"] * 100}),
        ({"a": ["x"]}, {"max_strings": 0}, {"a": ["<elided: 1 more items>"]}),
        ({"a": {"k": "v"}}, {"max_strings": 1}, {"a": ELIDED_ONE}),
        ({"a": ["x"] * 64}, {}, {"a": ["x"] * 64}),
        (
            {"env": [["x"] * 61, {"value": SECRET, "name": "DB_PASSWORD"}]},
            {},
            {"env": ["<elided: 2 more items>"]},
        ),
        (
            {"env": [["x"] * 62, {"value": SECRET, "name": "DB_PASSWORD"}]},
            {},
            {"env": ["<elided: 2 more items>"]},
        ),
        (
            {"env": [["x"] * 62, {"value": SECRET, "name": "DB_PASSWORD"}]},
            {"max_strings": None},
            {"env": [["x"] * 62, {"value": T, "name": "DB_PASSWORD"}]},
        ),
        (
            {"env": {"value": SECRET, "name": "password"}},
            {"max_strings": 2},
            {"env": {"<elided>": "2 more entries"}},
        ),
        (
            {"a": nested(70, 1)},
            {"max_strings": None},
            {"a": nested(32, "<depth limit>")},
        ),
        (
            {"a": nested(1000, 1)},
            {"max_depth": 1000, "max_strings": None},
            {"a": nested(1000, 1)},
        ),
        # Depth stays capped with no string or node budget, past Python's own limit.
        (
            {"a": nested(100_000, 1)},
            {"max_strings": None},
            {"a": nested(32, "<depth limit>")},
        ),
        (
            {"a": nested(100_000, 1)},
            {"max_depth": 1000, "max_strings": None, "max_nodes": None},
            {"a": nested(1000, "<depth limit>")},
        ),
        ({"a": nested(70, 1)}, {"max_depth": 100}, {"a": ELIDED_ONE}),
        ({"a": [1, 2, 3]}, {"max_nodes": 2}, {"a": ["<elided: 3 more items>"]}),
        (
            {"a": {"k": 1, "m": 2}},
            {"max_nodes": 1},
            {"a": {"<elided>": "2 more entries"}},
        ),
        (
            {"env": {"value": SECRET, "name": "password"}},
            {"max_nodes": 1},
            {"env": {"<elided>": "2 more entries"}},
        ),
        ({"a": [1] * 100}, {"max_nodes": None}, {"a": [1] * 100}),
        # A pair takes its two items from the node budget, as any list does.
        (
            {"a": ("password", SECRET)},
            {"max_nodes": 1},
            {"a": ["<elided: 2 more items>"]},
        ),
        (
            {"a": ("password", SECRET)},
            {"max_nodes": 2},
            {"a": ["password", FIELD_MASK]},
        ),
        ({"a": SaysItIsHuge([1])}, {"max_nodes": None}, {"a": [1]}),
        ({"a": {1: "x", "1": "y"}}, {}, {"a": "<duplicate keys>"}),
        ({1: "x", "1": "y"}, {}, "<duplicate keys>"),
        ({"<elided>": Boom(), ElidedName(): 1}, {}, "<duplicate keys>"),
        ({"a": {"<elided>": Boom(), ElidedName(): 1}}, {}, {"a": "<duplicate keys>"}),
        # A placeholder the field rule masks leaves the output and the counts.
        ({"password": Boom()}, {}, {"password": FIELD_MASK}),
        (
            {"password": {"a": nested(70, 1)}},
            {"max_strings": None},
            {"password": FIELD_MASK},
        ),
    ],
)
@pytest.mark.usefixtures("deep_compare")
def test_the_limits_are_options(
    record: object, options: dict[str, object], want: object
) -> None:
    out, report = grippo.Scrubber(layers=["field"]).scrub_value(record, **options)
    assert out == want
    nodes = isinstance(options.get("max_nodes"), int)
    assert_stand_ins(report, want, "max_nodes" if nodes else "max_strings")


@pytest.mark.parametrize(
    ("record", "want"),
    [
        ({1: "x", "1": "y", "password": "hunter2"}, "<duplicate keys>"),
        ({"password": "hunter2", 1: "x", "1": "y"}, "<duplicate keys>"),
        ({"a": {1: "x", "1": "y", "password": "hunter2"}}, {"a": "<duplicate keys>"}),
        ({1: ("password", "0123456789abcdef"), "1": "x"}, "<duplicate keys>"),
    ],
)
def test_a_dict_dropped_for_duplicate_keys_counts_nothing_read_inside_it(
    record: object, want: object
) -> None:
    out, report = grippo.Scrubber(layers=["field"]).scrub_value(record)
    assert out == want
    assert report.counts() == []
    assert report.stand_ins() == [("duplicate_keys", 1)]


def test_a_value_that_shares_its_parts_is_read_within_the_node_budget() -> None:
    # 2**40 numbers once expanded, from 41 lists.
    shared: object = list(range(2))
    for _ in range(40):
        shared = [shared, shared]
    out, _ = grippo.Scrubber(layers=["field"]).scrub_value(
        {"a": shared}, max_depth=64, max_nodes=1000
    )
    flat = json.dumps(out)
    assert "<elided" in flat
    assert flat.count("[") <= 1001


def test_a_dict_past_the_node_budget_is_read_without_copying_it_whole() -> None:
    # A million entries under one key, against a budget of ten nodes: a copy of the dict
    # alone takes tens of megabytes, while the budget reads ten entries.
    wide = dict.fromkeys(range(1_000_000), 0)
    tracemalloc.start()
    try:
        out, _ = grippo.Scrubber(layers=["field"]).scrub_value(
            {"a": wide}, max_nodes=10
        )
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert "<elided>" in out["a"]
    assert len(out["a"]) <= 11
    assert peak < 8 * 1024 * 1024, peak


@pytest.mark.parametrize("nodes", [100_000, None])
def test_a_dict_past_the_string_budget_is_not_read_again(nodes: int | None) -> None:
    # Copying the wide dict for each of its 2,000 places costs over 100 times the narrow one.
    def taken(entries: int) -> float:
        shared = {str(i): i for i in range(entries)}
        record = {f"f{i}": shared for i in range(2_000)}
        scrubber = grippo.Scrubber(layers=["field"])
        limits = {"max_strings": 0, "max_nodes": nodes}
        out, _ = scrubber.scrub_value(record, **limits)
        assert out["f1999"] == {"<elided>": f"{entries} more entries"}
        return instructions(lambda: scrubber.scrub_value(record, **limits))

    assert taken(20_000) < 10 * taken(1)


# Record members are not charged to the node budget, so each case nests its dict.
@pytest.mark.parametrize(
    ("record", "nodes", "want"),
    [
        ({"a": {}}, 0, {"a": {}}),
        ({"a": {"k": 1}}, 0, {"a": {"<elided>": "1 more entries"}}),
        ({"a": {"a": 1, "b": 2}}, 2, {"a": {"a": 1, "b": 2}}),
        ({"a": {"a": 1, "b": 2, "c": 3}}, 2, {"a": {"<elided>": "3 more entries"}}),
    ],
)
def test_a_dict_is_kept_when_the_node_budget_covers_its_entries(
    record: dict[str, object], nodes: int, want: dict[str, object]
) -> None:
    out, _ = grippo.Scrubber(layers=["field"]).scrub_value(record, max_nodes=nodes)
    assert out == want


def test_bad_limits_say_why() -> None:
    scrubber = grippo.Scrubber()
    with pytest.raises(ValueError, match="max_depth is at most 1000"):
        scrubber.scrub_value({}, max_depth=1001)
    with pytest.raises(OverflowError):
        scrubber.scrub_value({}, max_depth=-1)
    with pytest.raises(TypeError):
        scrubber.scrub_value({}, str)


@pytest.mark.usefixtures("deep_compare")
def test_the_deepest_limit_fits_a_one_megabyte_stack() -> None:
    # Windows gives a thread 1 MB of stack, Linux 8 MB.
    record = {"a": nested(1000, 1)}
    got: list[object] = []

    def scrub() -> None:
        scrubber = grippo.Scrubber(layers=["field"])
        out, _ = scrubber.scrub_value(record, max_depth=1000, max_strings=None)
        got.append(out)

    old = threading.stack_size(1 << 20)
    try:
        worker = threading.Thread(target=scrub)
        worker.start()
        worker.join()
    finally:
        threading.stack_size(old)
    assert got == [record]


def test_a_pair_hashes_as_the_field_it_names() -> None:
    key = b"fleet-key-sixteen"
    scrubber = grippo.Scrubber(redaction="hash", hash_key=key)
    pair, _ = scrubber.scrub_value({"login": ("password", "hunter2")})
    field, _ = scrubber.scrub_value({"login": {"password": "hunter2"}})
    digest = hmac.new(key, b"hunter2", hashlib.sha384).hexdigest()[:32]
    token = f"[CREDENTIAL_FIELD_{digest}]"
    assert pair == {"login": ["password", token]}
    assert field == {"login": {"password": token}}


def test_observe_counts_a_pair_as_it_counts_a_dict_entry() -> None:
    observe = grippo.Scrubber(redaction="observe")
    _, pair = observe.scrub_value({"login": ("password", "bob@example.com")})
    _, entry = observe.scrub_value({"login": {"password": "bob@example.com"}})
    assert entry.counts() != []
    assert pair.counts() == entry.counts()


@pytest.mark.parametrize(
    "options",
    [
        {},
        {"redaction": "observe"},
        {"redaction": "hash", "hash_key": b"fleet-key-sixteen"},
        {"config": '[[rules]]\nid = "bob"\nregex = "bob"\n'},
    ],
    ids=["mask", "observe", "hash", "own-rule"],
)
def test_an_excepted_bare_pair_keeps_its_value_as_its_dict_entry_does(
    options: dict[str, Any],
) -> None:
    scrubber = grippo.Scrubber(except_fields=["login.password"], **options)
    pair, pair_report = scrubber.scrub_value({"login": ("password", "bob@example.com")})
    entry, entry_report = scrubber.scrub_value(
        {"login": {"password": "bob@example.com"}}
    )
    assert entry == {"login": {"password": "bob@example.com"}}
    assert pair == {"login": ["password", "bob@example.com"]}
    assert pair_report.counts() == entry_report.counts()


@pytest.mark.parametrize(
    ("options", "want"),
    [
        ({}, {"kind": "Secret", "data": {"creds": "[CREDENTIAL_FIELD_REDACTED]"}}),
        (
            {"redaction": "observe"},
            {"kind": "Secret", "data": {"creds": [["password", "hunter2"]]}},
        ),
    ],
    ids=["mask", "observe"],
)
def test_a_pair_in_a_container_a_rule_replaces_whole_takes_the_mode_on_the_container(
    options: dict[str, Any], want: dict[str, Any]
) -> None:
    record = {"kind": "Secret", "data": {"creds": [("password", "hunter2")]}}
    out, _ = grippo.Scrubber(**options).scrub_value(record)
    assert out == want


@pytest.mark.parametrize(
    ("member", "digest"),
    [
        (lambda secret: [("password", secret)], "9e4429620eb85c3ffd67671ce17fbea0"),
        (lambda secret: {"x": ("password", secret)}, None),
        (
            lambda secret: {"x": {"password": secret}},
            "0c72fb1d3df47afc4746cac928d60da5",
        ),
    ],
    ids=["pair-in-list", "bare-pair", "dict-entry"],
)
def test_a_hash_of_a_container_replaced_whole_follows_the_secret_it_holds(
    member: Callable[[str], object], digest: str | None
) -> None:
    scrubber = grippo.Scrubber(redaction="hash", hash_key=b"fleet-key-sixteen")

    def hashed(secret: str) -> object:
        record = {"kind": "Secret", "data": {"dump": member(secret)}}
        out, _ = scrubber.scrub_value(record)
        return out["data"]["dump"]

    first = hashed("hunter2")
    assert hashed("hunter2") == first
    assert hashed("other") != first
    if digest is not None:
        assert first == f"[CREDENTIAL_FIELD_{digest}]"


@pytest.mark.parametrize(
    "creds",
    [
        [("password", "allowed-value"), ["x", "bob@example.com"]],
        {"p": ("password", "allowed-value"), "x": "bob@example.com"},
        {"x": "bob@example.com", "p": ("password", "allowed-value")},
    ],
    ids=["list-pair", "bare-pair-first", "bare-pair-last"],
)
def test_a_redaction_after_a_replaced_container_is_not_overwritten(
    creds: object,
) -> None:
    # The allowed pair sits in the Secret member a sibling's email makes
    # `creds` replace whole, then 300 redactions follow it and may reuse the
    # addresses its strings had.
    record = {
        "kind": "Secret",
        "data": {"creds": creds},
        "tail": ["bob@example.com"] * 300,
    }
    scrubber = grippo.Scrubber(allow=[{"regexes": ["^allowed-value$"]}])
    out, _ = scrubber.scrub_value(record, max_strings=None)
    assert out == {
        "kind": "Secret",
        "data": {"creds": "[CREDENTIAL_FIELD_REDACTED]"},
        "tail": ["[EMAIL_REDACTED]"] * 300,
    }
    assert "allowed-value" not in repr(out)


def test_a_hash_token_has_a_fixed_known_answer() -> None:
    scrubber = grippo.Scrubber(
        config='[[rules]]\nid = "password"\nregex = "hunter2"\n',
        redaction="hash",
        hash_key=b"grippo-test-key",
        layers=["secret"],
        short_hash_key=True,
    )
    out, _ = scrubber.scrub_text("hunter2")
    assert out == "[PASSWORD_da89a6cbe8515e1d3d60e426007c8421]"


def test_observe_counts_and_keeps_the_record() -> None:
    record = {"password": "x", "login": ("secret", "y"), "m": "bob@example.com"}
    out, report = grippo.Scrubber(redaction="observe").scrub_value(record)
    assert out == {"password": "x", "login": ["secret", "y"], "m": "bob@example.com"}
    assert not report.changed
    kinds = {(rule, kind) for rule, _, kind, _ in report.counts()}
    assert ("credential-field", "observed") in kinds
    assert ("email", "observed") in kinds


@pytest.mark.parametrize("surrogate", SURROGATES[::3])
def test_a_value_reads_a_lone_surrogate_as_u_fffd_where_text_keeps_it(
    surrogate: str,
) -> None:
    scrubber = grippo.Scrubber()
    value, _ = scrubber.scrub_value({"note": f"a{surrogate}b", "password": "hunter2"})
    assert value == {"note": "a\ufffdb", "password": FIELD_MASK}
    value, _ = scrubber.scrub_value({"note": f"password=hun{surrogate}ter2 end"})
    assert value == {"note": f"password={FIELD_MASK} end"}
    text, _ = scrubber.scrub_text(f"a{surrogate}b mail bob@example.com")
    assert text == f"a{surrogate}b mail [EMAIL_REDACTED]"


@pytest.mark.parametrize("term", ["", "  ", "--", "\u200b", "\u0301"])
def test_a_credential_term_with_no_letter_or_digit_is_a_build_error(
    term: str,
) -> None:
    with pytest.raises(ValueError, match="no letter or digit"):
        grippo.Scrubber(credential_terms=["tenant", term])
    with pytest.raises(ValueError, match="no letter or digit"):
        grippo.is_credential_name("x", extra=[term])
    with pytest.raises(ValueError, match="no letter or digit"):
        grippo.mask_text("x", "M", extra=[term])
    with pytest.raises(ValueError, match="no letter or digit"):
        grippo.ScrubRules().policy(credential_terms=[term])


@pytest.mark.parametrize(
    "line",
    [
        "password\uff1ahunter2Zx9 end",
        "password\uff1dhunter2Zx9 end",
        "password => hunter2Zx9 end",
        "password := hunter2Zx9 end",
        "password\u00a0=\u201chunter2 Zx9\u201d end",
        "password%3Dhunter2Zx9 end",
        "password%3Ahunter2Zx9 end",
    ],
)
def test_a_separator_other_than_ascii_still_holds_the_value(line: str) -> None:
    out, _ = grippo.Scrubber().scrub_text(line)
    assert "Zx9" not in out
    assert FIELD_MASK in out
    assert out.endswith(" end")


@pytest.mark.parametrize(
    "line",
    [
        "\u5361\u53f74111111111111111",
        "\u5361\u53f74111 1111 1111 1111",
    ],
)
def test_a_card_set_after_cjk_text_is_masked(line: str) -> None:
    out, _ = grippo.Scrubber().scrub_text(line)
    assert "[CREDIT_CARD_REDACTED]" in out
    assert "1111" not in out
