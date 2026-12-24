#  Project:   grippo
#  File:      grippo-py/tests/test_match.py
#  Purpose:   Regex patterns and CEL filters give the crate's answers
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`StrMatcher` reads a regex as Rust's regex does, and `Program` a CEL filter as cel does."""

import json
import random
import re
from pathlib import Path

import pytest
from grippo import Outcome, Program, ProgramSet, Refusal, StrMatcher
from grippo._grippo import _ERROR_NAMES

PUBLIC = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "public"
LINES = (PUBLIC / "lines.jsonl").read_text(encoding="utf-8").splitlines()
ROWS = [json.loads(line) for line in LINES]
# Each corpus row, and the event record each ndjson line holds.
RECORDS = LINES + [row["line"] for row in ROWS if row["parsed"].startswith("ndjson")]

# A rule's regex operand, anchored at both ends.
HOST_RULE = "^web-[0-9]+$"


@pytest.mark.parametrize(
    ("text", "matches"),
    [
        ("web-12", True),
        ("web-0", True),
        ("web-12\n", False),
        ("web-", False),
        ("xweb-12", False),
        ("web-12x", False),
        ("web-٣", False),
        ("", False),
    ],
)
def test_a_rule_regex_reads_as_rust_regex_does(text: str, matches: bool) -> None:
    assert StrMatcher(HOST_RULE).is_match(text) is matches


def test_dollar_matches_only_at_the_very_end() -> None:
    assert re.search("a$", "a\n") is not None
    assert not StrMatcher("a$").is_match("a\n")
    assert StrMatcher("a$").is_match("ba")
    assert StrMatcher("(?m)a$").is_match("a\nb")


@pytest.mark.parametrize(
    ("pattern", "why"),
    [
        ("", "empty pattern"),
        ("(?=a)b", "syntax"),
        ("(?<!a)b", "syntax"),
        (r"(a)\1", "syntax"),
        ("(", "syntax"),
        ("a{2,1}", "syntax"),
    ],
)
def test_a_pattern_the_engine_refuses_says_why(pattern: str, why: str) -> None:
    with pytest.raises(ValueError, match=why):
        StrMatcher(pattern)


@pytest.mark.parametrize(
    ("pattern", "tier"),
    [
        ("^/", "Byte"),
        ("AKIA", "Literal"),
        ("AKIA|ghp_|sk_live_", "LiteralSet"),
        (r"\w+@\w+", "Regex"),
        (r"\berror\b", "Regex"),
    ],
)
def test_a_matcher_names_the_check_it_runs(pattern: str, tier: str) -> None:
    matcher = StrMatcher(pattern)
    assert matcher.tier == tier
    assert matcher.pattern == pattern
    assert (matcher.hint != "") is (tier == "Regex")
    assert repr(matcher) == f"StrMatcher({pattern!r})"


def test_a_matcher_takes_a_str_pattern_and_a_str_or_bytes_text() -> None:
    matcher = StrMatcher("x")
    assert matcher.is_match(b"x")
    with pytest.raises(TypeError):
        matcher.is_match(1)
    with pytest.raises(TypeError):
        StrMatcher(b"x")
    assert matcher.is_match("a\ud800x")
    assert StrMatcher("�").is_match("a\ud800")


# Patterns Python's re reads with the same meaning as Rust's regex, on these pieces.
ORACLE_PATTERNS = [
    "ab",
    "^ab",
    "a|bc",
    "^(a|b)c",
    "[0-9]+x",
    "a.c",
    "^a.*c",
    "(?i)AB",
    "b{2,}",
    "^[a-c]+$",
    "x[^ab]y",
]
PIECES = ["a", "b", "c", "x", "y", "0", "9", "A", "B", " ", "é", "-"]


def texts(seed: int, count: int) -> list[str]:
    """Texts drawn from `PIECES`, the same for every run."""
    draw = random.Random(seed)
    return [
        "".join(draw.choice(PIECES) for _ in range(draw.randint(0, 8)))
        for _ in range(count)
    ]


@pytest.mark.parametrize("pattern", ORACLE_PATTERNS)
def test_a_matcher_agrees_with_re_where_both_read_alike(pattern: str) -> None:
    matcher = StrMatcher(pattern)
    regex = re.compile(pattern)
    for text in texts(11, 400):
        assert matcher.is_match(text) is (regex.search(text) is not None), repr(text)


# Each row: the filter, what `explain()` gives, or the text of the form refused
# and its error class.
FILTERS = [
    ("has(metadata.source)", "has(metadata.source)", None, None),
    # cel's parser rejects has() on a bare name, at the name.
    ("has(_table)", None, "_", "malformed"),
    ("  has( _internal )  ", None, "_", "malformed"),
    ("!has(_internal)", None, "_", "malformed"),
    ("! has(  _table  )", None, "_", "malformed"),
    ('source == "internal"', 'Eq(source, Str("internal"))', None, None),
    ('source != "external"', 'Ne(source, Str("external"))', None, None),
    ('host.startsWith("prod-")', 'prefix(host, "prod-")', None, None),
    ('host.endsWith(".internal")', 'suffix(host, ".internal")', None, None),
    ('message.contains("error")', 'memmem(message, "error")', None, None),
    ('metadata.host.startsWith("db-")', 'prefix(metadata.host, "db-")', None, None),
    (
        'field == "value with == in it"',
        'Eq(field, Str("value with == in it"))',
        None,
        None,
    ),
    ("severity > 3", "Gt(severity, Int(3))", None, None),
    (
        'severity > 3 && source != "internal"',
        'and(Gt(severity, Int(3)), Ne(source, Str("internal")))',
        None,
        None,
    ),
    (
        "count >= 10 || count <= 1",
        "or(Ge(count, Int(10)), Le(count, Int(1)))",
        None,
        None,
    ),
    ("size(tags) > 0", "Gt(size(tags), Int(0))", None, None),
    ("user.role == admin_role", None, "admin_role", "refused"),
    ('tags.exists(t, t == "hot")', None, "exists", "refused"),
    ("items.all(i, i.size > 0)", None, "all", "refused"),
    ('tags.filter(t, t.startsWith("prod")).size() > 0', None, "filter", "refused"),
    ('timestamp(created_at) > timestamp("2026-01-01")', None, "timestamp", "refused"),
    ('duration("5m") > duration("1m")', None, "duration", "refused"),
    ("source == 'internal'", 'Eq(source, Str("internal"))', None, None),
    ('host.startsWith ("prod-")', 'prefix(host, "prod-")', None, None),
    (r'msg == "say \"hi\""', r'Eq(msg, Str("say \"hi\""))', None, None),
    ('msg == "hé" && uint(x) > 0', None, "uint", "refused"),
    (
        'msg == "hé" && size(x) > 0',
        'and(Eq(msg, Str("hé")), Gt(size(x), Int(0)))',
        None,
        None,
    ),
    # cel's parser stops at the string the bad escape is in.
    ('a == "\\é"', None, '"', "malformed"),
    ("", None, "", "malformed"),
    ("a ==", None, "", "malformed"),
]


@pytest.mark.parametrize(("text", "explained", "refused_at", "error_class"), FILTERS)
def test_a_filter_lowers_or_raises_the_form_that_refused(
    text: str, explained: str | None, refused_at: str | None, error_class: str | None
) -> None:
    for allow_regex in (False, True):
        if explained is not None:
            program = Program.compile(text, allow_regex=allow_regex)
            assert program.explain() == explained
            assert repr(program) == f"Program({explained})"
            continue
        with pytest.raises(Refusal) as caught:
            Program.compile(text, allow_regex=allow_regex)
        refusal = caught.value
        start, end = refusal.span
        assert text[start:end] == refused_at, refusal
        assert refusal.why
        assert refusal.error_class == error_class
        assert str(refusal) == f"{refusal.why} at {start}..{end}"
        assert (
            repr(refusal)
            == f"Refusal({refusal.why!r}, {refusal.span!r}, {error_class!r})"
        )


def test_matches_lowers_only_where_the_caller_allows_regex() -> None:
    text = 'host.matches("^prod-.*$")'
    with pytest.raises(Refusal) as caught:
        Program.compile(text)
    assert text[slice(*caught.value.span)] == "matches"
    assert "allow_regex" in caught.value.why
    program = Program.compile(text, allow_regex=True)
    assert program.explain() == 'matches(host, "^prod-.*$")'
    assert program.matches(b'{"host":"prod-1"}')
    assert not program.matches(b'{"host":"dev-1"}')
    with pytest.raises(Refusal):
        Program.compile('a.matches("(?=x)")', allow_regex=True)


def test_the_error_names_are_frozen() -> None:
    """A caller branches on `Outcome.error`, so a renamed or dropped name breaks it."""
    assert _ERROR_NAMES == (
        "missing_root",
        "missing_field",
        "type_mismatch",
        "malformed",
        "overflow",
        "conversion",
        "out_of_range",
        "duplicate_key",
        "undeclared",
        "function",
        "other",
    )
    docs = (PUBLIC.parents[2] / "docs" / "python-cel.md").read_text(encoding="utf-8")
    assert all(f"`{name}`" in docs for name in _ERROR_NAMES)


@pytest.mark.parametrize(
    ("missing_parent_false", "record", "want"),
    [
        (False, b'{"x":1}', "missing_root"),
        (True, b'{"x":1}', True),
        (True, b'{"event":{"message":"m"}}', False),
        (False, b'{"event":{"message":"m"}}', False),
    ],
)
def test_an_absent_parent_reads_as_false_only_when_asked(
    missing_parent_false: bool, record: bytes, want: bool | str
) -> None:
    program = Program.compile(
        "!has(event.message)", missing_parent_false=missing_parent_false
    )
    got = program.eval(record)
    assert (got.error or bool(got)) == want


@pytest.mark.parametrize(
    ("dotted_root_keys", "record", "want"),
    [
        (False, b'{"a.x":1,"a":{"x":2}}', False),
        (True, b'{"a.x":1,"a":{"x":2}}', True),
        (True, b'{"a":{"x":1}}', True),
        (True, b'{"a.x":{"y":1}}', False),
        (True, b"{}", "missing_root"),
    ],
)
def test_a_dotted_root_key_reads_first_only_when_asked(
    dotted_root_keys: bool, record: bytes, want: bool | str
) -> None:
    program = Program.compile("a.x == 1", dotted_root_keys=dotted_root_keys)
    got = program.eval(record)
    assert (got.error or bool(got)) == want


@pytest.mark.parametrize(
    ("text", "record", "want"),
    [
        ('source == "internal"', b'{"source":"internal"}', True),
        ('source == "internal"', '{"source":"internal"}', True),
        ('source == "internal"', b'{"source":"x"}', False),
        ('source == "internal"', b"{}", "missing_root"),
        ('source == "internal"', b"[1]", "missing_root"),
        ('source == "internal"', b"", "missing_root"),
        ('source == "internal"', b'{"source":}', "malformed"),
        ("a.b == 1", '{"a":{"c":1}}', "missing_field"),
        ('a.startsWith("x")', '{"a":1}', "type_mismatch"),
        ('f == "hé"', '{"f":"hé"}', True),
        ('f == "hé"', '{"f":"h\\u00e9"}', True),
        ('f == "�"', '{"f":"\ud800"}', True),
        ("f == 1 || g == 2", b'{"g":2}', True),
        ("f == 1 && g == 2", b'{"g":3}', False),
    ],
)
def test_a_filter_gives_cels_answer_on_a_record(
    text: str, record: bytes | str, want: bool | str
) -> None:
    program = Program.compile(text)
    got = program.eval(record)
    assert isinstance(got, Outcome)
    assert got.error == (want if isinstance(want, str) else None)
    assert bool(got) is (want is True)
    assert program.matches(record) is (want is True)


def test_an_error_outcome_is_false_in_an_if() -> None:
    program = Program.compile('source == "internal"')
    match, miss, error = (
        program.eval(record)
        for record in (b'{"source":"internal"}', b'{"source":"x"}', b"{}")
    )
    assert [bool(o) for o in (match, miss, error)] == [True, False, False]
    assert [o.error for o in (match, miss, error)] == [None, None, "missing_root"]
    assert [repr(o) for o in (match, miss, error)] == [
        "Outcome(True)",
        "Outcome(False)",
        "Outcome(error='missing_root')",
    ]
    assert match == program.eval(b'{"source":"internal"}')
    assert error == program.eval(b"[1]")
    assert match != miss
    assert miss != error
    assert len({match, miss, error, program.eval(b"")}) == 3
    # An outcome equals another outcome only, never a bool or a name.
    assert match.__eq__(True) is NotImplemented
    assert error.__eq__("missing_root") is NotImplemented


def test_a_record_is_bytes_or_str_or_a_mapping() -> None:
    program = Program.compile("a == 1")
    found = ProgramSet.compile(["a == 1"])
    for record in (1, None, bytearray(b'{"a":1}'), [("a", 1)]):
        with pytest.raises(TypeError, match="bytes or str, or a Mapping"):
            program.eval(record)
        with pytest.raises(TypeError, match="bytes or str, or a Mapping"):
            program.matches(record)
        with pytest.raises(TypeError, match="bytes or str, or a Mapping"):
            found.matching(record)
    assert program.eval({"a": 1}) == program.eval(b'{"a":1}')
    assert program.matches({"a": 1}) is True
    assert found.matching({"a": 1}) == [0]


def test_programs_and_outcomes_come_only_from_their_methods() -> None:
    for made in (Program, Outcome, ProgramSet):
        with pytest.raises(TypeError):
            made()
    with pytest.raises(TypeError):
        Program.compile(b"a == 1")
    with pytest.raises(TypeError):
        Program.compile("a == 1", True)
    with pytest.raises(TypeError):
        ProgramSet.compile("a == 1")


# Filters over the public corpus's rows and the event records its ndjson lines
# hold. The last three refuse: two fields compared, a macro, a cast.
SET_FILTERS = [
    'parsed == "syslog"',
    'parsed == "cef"',
    'parsed == "syslog leef"',
    'parsed in ["ndjson", "ndjson syslog"]',
    'line.contains("sshd") && parsed == "syslog"',
    'line.startsWith("<34>")',
    "size(line) > 150",
    "has(parsed)",
    "rule.level >= 3",
    'agent.name.startsWith("web-")',
    "http.status == 200",
    'event_type == "http" || dest_port == 80',
    "!has(rule.mitre)",
    "parsed == line",
    'rule.groups.exists(g, g == "sshd")',
    'parsed == "hé" || uint(rule.level) > 2',
]


def compiled(fallback: bool) -> tuple[dict[int, Program], dict[int, Refusal]]:
    """Return each of `SET_FILTERS` compiled alone, or the refusal it raised."""
    programs: dict[int, Program] = {}
    refusals: dict[int, Refusal] = {}
    for at, text in enumerate(SET_FILTERS):
        try:
            programs[at] = Program.compile(text, root_presence=True, fallback=fallback)
        except Refusal as refusal:
            refusals[at] = refusal
    return programs, refusals


@pytest.mark.parametrize("fallback", [False, True])
def test_a_set_matches_what_each_filter_matches_alone(fallback: bool) -> None:
    programs, refusals = compiled(fallback)
    found = ProgramSet.compile(SET_FILTERS, root_presence=True, fallback=fallback)
    refused = found.refused()
    assert [at for at, _ in refused] == list(refusals)
    assert len(refused) == (0 if fallback else 3)
    for at, refusal in refused:
        alone = refusals[at]
        assert (refusal.why, refusal.span, refusal.error_class) == (
            alone.why,
            alone.span,
            alone.error_class,
        )
        assert (refusal.index, alone.index) == (at, None)
    matched = 0
    for record in RECORDS:
        want = [at for at, program in programs.items() if program.matches(record)]
        assert found.matching(record) == want, record
        matched += len(want)
    assert matched > len(RECORDS)


def test_an_outcome_on_the_public_corpus_is_true_only_where_matches_is() -> None:
    programs, _ = compiled(fallback=True)
    seen: set[bool | str] = set()
    for program in programs.values():
        for record in RECORDS:
            got = program.eval(record)
            assert bool(got) is program.matches(record)
            assert not (got and got.error)
            seen.add(got.error or bool(got))
    assert {True, False, "missing_root"} <= seen


# 64 filters on fields no corpus record has: a set with them reads no new field.
FULL = [f'pad{at} == "{"é" * (at % 3)}"' for at in range(64)]
# The corpus filters a set refuses, and a malformed one.
REFUSED_FILTERS = [*SET_FILTERS[-3:], "parsed =="]


@pytest.mark.parametrize("fallback", [False, True])
def test_a_full_set_lists_or_runs_what_it_would_below_its_limit(
    fallback: bool,
) -> None:
    below = ProgramSet.compile(REFUSED_FILTERS, root_presence=True, fallback=fallback)
    full = ProgramSet.compile(
        FULL + REFUSED_FILTERS, root_presence=True, fallback=fallback
    )
    listed = [(at, r.why, r.span, r.error_class) for at, r in below.refused()]
    shifted = [
        (at - len(FULL), r.why, r.span, r.error_class) for at, r in full.refused()
    ]
    assert shifted == listed
    assert [row[0] for row in listed] == ([3] if fallback else [0, 1, 2, 3])
    assert [r.index for at, r in full.refused()] == [at for at, _ in full.refused()]
    for record in RECORDS:
        want = [len(FULL) + at for at in below.matching(record)]
        assert full.matching(record) == want, record


@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize("lead", [[], ["parsed =="]], ids=["alone", "behind-refused"])
def test_a_new_field_past_a_full_set_raises_with_its_index(
    fallback: bool, lead: list[str]
) -> None:
    filled = ProgramSet.compile(lead + FULL, fallback=fallback)
    assert [at for at, _ in filled.refused()] == list(range(len(lead)))
    texts = [*lead, *FULL, 'line == "é"', 'parsed == "cef"']
    with pytest.raises(Refusal) as caught:
        ProgramSet.compile(texts, fallback=fallback)
    index = len(lead) + len(FULL)
    assert caught.value.index == index
    assert caught.value.why == "more field paths than one program holds"
    assert caught.value.span == (0, len(texts[index]))
    assert caught.value.error_class == "limit"
