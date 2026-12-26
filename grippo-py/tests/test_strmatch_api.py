#  Project:   grippo
#  File:      grippo-py/tests/test_strmatch_api.py
#  Purpose:   StrMatcher's `re`-style calls, StrMatcherSet and GlobMatcher against `re` and the Rust docs
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`dialect="python"` reads a pattern as CPython does, so `re` is the reference for it.

The corpus lines are real log text. The hand-written rows add the failures and
the bad arguments.
"""

import re
from collections.abc import Callable

import pytest
from _regex_lines import corpus_lines
from grippo import (
    BacktrackLimitError,
    Dialect,
    GlobMatcher,
    GrippoError,
    Match,
    StrMatcher,
    StrMatcherSet,
    Tier,
)
from hypothesis import given, settings
from hypothesis import strategies as st
from test_re import instructions

PATTERNS = [
    r"\d+",
    r"(\d+)\.(\d+)",
    r"(?P<key>\w+)=(?P<value>[^\s,;]+)",
    r"[A-Z][a-z]+( [A-Z][a-z]+)*",
    r"error|fail|denied",
    r"(\w+)@(\w+)\.com",
    r"^\S+",
    r"(a)|(b)",
    r"GET (/\S*)",
]


LINES = corpus_lines()


def view(m: "re.Match[str] | Match | None") -> object:
    if m is None:
        return None
    return (m.span(), m.group(0), m.groups(), m.groupdict())


@pytest.mark.parametrize("pattern", PATTERNS)
def test_each_call_agrees_with_re_over_the_corpus(pattern: str) -> None:
    ours = StrMatcher(pattern, dialect="python")
    theirs = re.compile(pattern)
    assert ours.groups == theirs.groups
    assert ours.groupindex == theirs.groupindex
    for line in LINES:
        assert view(ours.search(line)) == view(theirs.search(line)), line
        assert view(ours.match(line)) == view(theirs.match(line)), line
        assert view(ours.fullmatch(line)) == view(theirs.fullmatch(line)), line
        assert [view(m) for m in ours.finditer(line)] == [
            view(m) for m in theirs.finditer(line)
        ]
        assert ours.findall(line) == theirs.findall(line)
        assert ours.sub(r"<\g<0>>", line) == theirs.sub(r"<\g<0>>", line)
        assert ours.subn("-", line, 2) == theirs.subn("-", line, 2)
        assert ours.split(line) == theirs.split(line)
        assert ours.split(line, 1) == theirs.split(line, 1)
        assert ours.is_match(line) is (theirs.search(line) is not None)


@pytest.mark.parametrize("pattern", PATTERNS)
def test_bytes_give_byte_offsets_and_bytes(pattern: str) -> None:
    ours = StrMatcher(pattern, dialect="python")
    theirs = re.compile(pattern.encode())
    for line in LINES:
        if not line.isascii():
            continue
        data = line.encode()
        assert view(ours.search(data)) == view(theirs.search(data))
        assert ours.findall(data) == theirs.findall(data)
        assert ours.sub(rb"[\g<0>]", data) == theirs.sub(rb"[\g<0>]", data)
        assert ours.split(data) == theirs.split(data)


@pytest.mark.parametrize(
    ("pattern", "text"),
    [
        ("x*", "abxd"),
        ("x*", ""),
        ("a|ab", "ab"),
        (r"(a)|(b)", "b"),
        (r"\d+", "é\U0001f600 12 é 345"),
        (r"(?P<w>\w+)", "café naïve"),
        (r"", "abc"),
    ],
)
def test_empty_and_unicode_matches_agree_with_re(pattern: str, text: str) -> None:
    if not pattern:
        with pytest.raises(ValueError, match="empty"):
            StrMatcher(pattern, dialect="python")
        return
    ours = StrMatcher(pattern, dialect="python")
    theirs = re.compile(pattern)
    assert [view(m) for m in ours.finditer(text)] == [
        view(m) for m in theirs.finditer(text)
    ]
    assert view(ours.fullmatch(text)) == view(theirs.fullmatch(text))
    assert ours.sub("-", text) == theirs.sub("-", text)
    assert ours.split(text) == theirs.split(text)


def test_a_match_reads_as_re_reads_it() -> None:
    m = StrMatcher(r"(?P<a>x)(y)?(?P<c>z)", dialect="python").search("..xz..")
    assert m is not None
    assert (m.start(), m.end(), m.span()) == (2, 4, (2, 4))
    assert m.group() == "xz"
    assert m.group("a", 3) == ("x", "z")
    assert m[1] == "x"
    assert m.groups() == ("x", None, "z")
    assert m.groups("-") == ("x", "-", "z")
    assert m.groupdict() == {"a": "x", "c": "z"}
    assert m.span(2) == (-1, -1)
    assert (m.start(2), m.end(2)) == (-1, -1)
    assert m.string == "..xz.."
    assert "span=(2, 4)" in repr(m)
    for bad in (4, -1, "nope"):
        with pytest.raises(IndexError):
            m.group(bad)


@pytest.mark.parametrize(
    ("syntax", "template", "want"),
    [
        ("python", r"[\2-\1]", "[b-a] [d-c]"),
        ("rust", "[$2-$1]", "[b-a] [d-c]"),
        ("java", "[$2-$1]", "[b-a] [d-c]"),
        ("javascript", "[$2-$1]", "[b-a] [d-c]"),
        ("sed", r"[\2-\1]", "[b-a] [d-c]"),
        ("literal", r"$1\1", "$1\\1 $1\\1"),
    ],
)
def test_sub_reads_its_template_in_the_syntax_asked(
    syntax: str, template: str, want: str
) -> None:
    matcher = StrMatcher(r"(\w)(\w)", dialect="python")
    assert matcher.sub(template, "ab cd", syntax=syntax) == want


def test_an_octal_escape_in_a_bytes_template_is_one_byte() -> None:
    assert StrMatcher("x").sub(rb"\200", b"x") == re.sub(b"x", rb"\200", b"x")


def test_sub_takes_a_callable_and_counts() -> None:
    matcher = StrMatcher(r"\d+", dialect="python")
    seen: list[str] = []

    def double(m: Match) -> str:
        seen.append(m.group())
        return str(int(m.group()) * 2)

    assert matcher.sub(double, "1 22 333", 2) == "2 44 333"
    assert seen == ["1", "22"]
    assert matcher.subn(double, "a 5 b 6") == ("a 10 b 12", 2)
    assert matcher.subn("x", "none") == ("none", 0)
    assert matcher.sub(lambda m: m.group() + b"!", b"7") == b"7!"


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda m: m.sub(b"x", "text"), TypeError),
        (lambda m: m.sub("x", b"text"), TypeError),
        (lambda m: m.sub(1, "text"), TypeError),
        (lambda m: m.sub("b", 123), TypeError),
        (lambda m: m.sub(r"\9", "text"), ValueError),
        (lambda m: m.sub("x", "text", syntax="perl"), ValueError),
        (lambda m: m.search(3), TypeError),
        (lambda m: m.is_match(None), TypeError),
        (lambda m: m.search(bytearray(b"a")), TypeError),
    ],
)
def test_a_bad_argument_raises(call: object, error: type[Exception]) -> None:
    with pytest.raises(error):
        call(StrMatcher("(a)", dialect="python"))  # type: ignore[operator]


@pytest.mark.parametrize(
    "options",
    [
        {"dialect": "perl"},
        {"on_below_min": "sometimes"},
        {"min_tier": "Quick"},
        {"min_tier": "Byte", "on_below_min": "reject"},
        {"backtracking": False},
    ],
)
def test_a_bad_option_is_a_value_error(options: dict[str, object]) -> None:
    pattern = r"(?<=a)b" if options == {"backtracking": False} else r"\bx\d+"
    with pytest.raises(ValueError, match="."):
        StrMatcher(pattern, **options)  # type: ignore[arg-type]


def test_options_change_what_a_pattern_reads() -> None:
    assert StrMatcher("abc", ignore_case=True).is_match("xABCx")
    assert not StrMatcher("abc").is_match("xABCx")
    assert StrMatcher(r"\d", ascii_classes=True).search("٣") is None
    assert StrMatcher(r"(?<=a)b", backtracking=True).search("ab") is not None
    assert StrMatcher(r"a$", dialect="java").search("a\n") is not None
    assert StrMatcher(r"a$").search("a\n") is None
    assert StrMatcher("abc", dialect=Dialect.PCRE).dialect == "pcre"
    assert StrMatcher("abc", min_tier="Regex", on_below_min="reject").tier == "Literal"


def test_the_tier_and_its_properties() -> None:
    literal = StrMatcher("needle")
    regex = StrMatcher(r"\d+x")
    assert Tier(literal.tier) is Tier.Literal
    assert literal.never_empty
    assert literal.reason
    assert regex.hint == StrMatcher(r"\d+x").hint
    assert literal.match_overhead is not None
    assert regex.match_overhead is None
    assert [t.rank for t in Tier] == [7, 6, 5, 4, 3, 2, 1]
    assert [t.class_ for t in Tier] == [0, 1, 1, 1, 2, 3, 4]
    cost = regex.cost
    assert cost is None or set(cost) == {"hit", "miss"}


def test_a_catastrophic_pattern_raises_the_limit_error() -> None:
    matcher = StrMatcher(r"^(a+)+\1b", backtracking=True)
    assert matcher.tier == "Backtracking"
    for text in ("a" * 60 + "c", b"a" * 60 + b"c"):
        for call in (matcher.is_match, matcher.search, matcher.findall):
            with pytest.raises(BacktrackLimitError):
                call(text)
    with pytest.raises(BacktrackLimitError) as caught:
        matcher.search("a" * 60 + "c")
    assert isinstance(caught.value, GrippoError)
    assert caught.value.error_class == "limit"
    assert GrippoError().error_class is None


def test_fullmatch_and_match_wrap_a_verbose_pattern() -> None:
    verbose = StrMatcher("(?x) a b  # the pair\n", dialect="python")
    assert verbose.fullmatch("ab") is not None
    assert verbose.fullmatch("abc") is None
    assert verbose.match("abc") is not None
    assert verbose.match("cab") is None
    js = StrMatcher("a|ab", dialect="javascript")
    assert js.fullmatch("ab") is not None
    assert StrMatcher("a|ab").fullmatch("ab") is not None


SET_PATTERNS = ["AKIA[0-9A-Z]{16}", "password", r"\d+-\d+", "pass", "^start"]


def test_a_matcher_set_agrees_with_its_matchers_over_the_corpus() -> None:
    both = StrMatcherSet(SET_PATTERNS, dialect="python")
    singles = [re.compile(p) for p in SET_PATTERNS]
    assert len(both) == len(SET_PATTERNS)
    assert sum(both.tier_counts().values()) == len(SET_PATTERNS)
    assert list(both.tier_counts()) == [t.value for t in Tier]
    for line in LINES:
        assert both.is_match(line) is any(s.search(line) for s in singles)
        found = both.find(line)
        starts = [m.start() for s in singles if (m := s.search(line))]
        assert (found is None) == (not starts)
        if found is not None:
            assert found[0] == min(starts)
        for start, end, index in both.findall(line):
            assert singles[index].match(line, start) is not None
            assert end > start
    text = "pé password 12-34"
    assert both.find(text) == (3, 11, 1)
    assert both.findall(text.encode())[-1] == (13, 18, 2)


def test_the_patterns_of_a_set_keep_its_order() -> None:
    patterns = {f"p{i:04}" for i in range(1_000)}
    for gone in list(patterns)[20:]:
        patterns.discard(gone)
    both = StrMatcherSet(patterns)
    assert [both.findall(p)[0][2] for p in patterns] == list(range(20))


@pytest.mark.parametrize(
    ("patterns", "text", "want"),
    [
        ([r"(?-u:\xC3)"], "éa", []),
        ([r"(?-u:\xC3)"], "é", []),
        ([r"\B"], "é", []),
        # The one that splits `é` hides neither the one that takes it nor the one after.
        ([r"(?-u:\xC3)", "é"], "éa", [(0, 1, 1)]),
        ([r"(?-u:\xA9)a", "a"], "éa", [(1, 2, 1)]),
        ([r"(?-u:\xA9)a", "aa"], "éaaaa", [(1, 3, 1), (3, 5, 1)]),
        ([r"(?-u:\xA9)[a-z]", "[a-z]", "b"], "éab", [(1, 2, 1), (2, 3, 1), (2, 3, 2)]),
        # A split character leaves the rest of the text read by the set's one rule.
        ([r"(?-u:\xA9)", "ab", "b"], "ab é", [(0, 2, 1)]),
        ([r"(?-u:\xA9)", "a", "ab"], "é ab", [(2, 4, 2)]),
    ],
)
def test_a_match_of_part_of_a_character_is_none_of_a_str(
    patterns: list[str], text: str, want: list[tuple[int, int, int]]
) -> None:
    both = StrMatcherSet(patterns)
    assert both.findall(text) == want
    assert both.find(text) == (want[0] if want else None)
    assert both.is_match(text) is bool(want)
    alone = StrMatcher(patterns[0])
    assert (alone.search(text), alone.is_match(text)) == (None, False)
    assert (alone.match(text), alone.fullmatch(text)) == (None, None)
    if patterns[0] != r"\B":
        assert alone.is_match(text.encode())
        assert both.is_match(text.encode())


def test_is_match_takes_no_str_subclass_s_length() -> None:
    class Long(str):
        def __len__(self) -> int:
            return len(self.encode())

    assert not StrMatcherSet([r"(?-u:\xC3)"]).is_match(Long("é"))


def test_a_matcher_set_refuses_a_bad_argument() -> None:
    with pytest.raises(TypeError, match="iterable of str"):
        StrMatcherSet("abc")
    with pytest.raises(TypeError):
        StrMatcherSet(["a", 1])
    with pytest.raises(ValueError, match="."):
        StrMatcherSet(["a", "("])
    assert StrMatcherSet([]).find("anything") is None


@pytest.mark.parametrize(
    ("glob", "options", "yes", "no"),
    [
        ("*.log", {}, ["a.log", "dir/a.log"], ["a.txt", "a.log.1"]),
        ("*.log", {"literal_separator": True}, ["a.log"], ["dir/a.log"]),
        ("a?c", {"ignore_case": True}, ["abc", "AbC"], ["ac", "abbc"]),
        ("*", {"literal_separator": True, "literal_leading_dot": True}, ["a"], [".a"]),
        ("[a-c]x", {}, ["bx"], ["dx", "bxx"]),
        ("a\\*", {"backslash_literal": True}, ["a\\x"], ["a*"]),
        ("a/b", {"either_separator": True}, ["a/b", "a\\b"], ["a-b"]),
        ("café*", {}, ["café au lait"], ["cafe"]),
    ],
)
def test_a_glob_matches_the_whole_text(
    glob: str, options: dict[str, bool], yes: list[str], no: list[str]
) -> None:
    matcher = GlobMatcher(glob, **options)
    assert matcher.pattern == glob
    assert all(matcher.is_match(t) and matcher.is_match(t.encode()) for t in yes)
    assert not any(matcher.is_match(t) for t in no)
    assert matcher.tier in {t.value for t in Tier}
    assert isinstance(matcher.reason, str)
    assert isinstance(matcher.hint, str)


def test_a_glob_that_does_not_parse_is_a_value_error() -> None:
    with pytest.raises(ValueError, match="."):
        GlobMatcher("[a-")
    with pytest.raises(TypeError):
        GlobMatcher("*").is_match(1)  # type: ignore[arg-type]


@pytest.mark.parametrize("pattern", [*PATTERNS, r"^\S+", r"\bGET", r"(?<=[ =])\w+"])
@pytest.mark.parametrize(
    "window",
    [
        (0, None),
        (3, None),
        (10, 40),
        (0, 25),
        (7, 7),
        (-5, 12),
        (500, None),
        (9, 4),
        (12, -3),
        (0, -1),
        (-4, -1),
        (30, 500),
    ],
)
def test_pos_and_endpos_read_as_re_reads_them(
    pattern: str, window: tuple[int, int | None]
) -> None:
    pos, endpos = window
    try:
        ours = StrMatcher(pattern, dialect="python")
    except ValueError:
        pytest.skip("a Unicode lookaround pattern needs backtracking")
    theirs = re.compile(pattern)
    args = (pos,) if endpos is None else (pos, endpos)
    for line in LINES[:150]:
        theirs_at = theirs.search(line, *args)
        assert view(ours.search(line, *args)) == view(theirs_at), (line, args)
        assert [view(m) for m in ours.finditer(line, *args)] == [
            view(m) for m in theirs.finditer(line, *args)
        ], (line, args)
        data = line.encode()
        if line.isascii():
            assert view(ours.search(data, *args)) == view(
                re.compile(pattern.encode()).search(data, *args)
            )


WINDOW_PATTERNS = [r"a", r"x?", r"a*", r"(a)|b", r"\b", r"\w+"]
WINDOW_TEXTS = st.text(alphabet="ab \u00e9\U0001f600", max_size=12)
WINDOW_AT = st.integers(-15, 15)


@given(
    pattern=st.sampled_from(WINDOW_PATTERNS),
    text=WINDOW_TEXTS,
    pos=WINDOW_AT,
    endpos=st.none() | WINDOW_AT,
    count=WINDOW_AT,
)
@settings(max_examples=400, deadline=None)
def test_windows_and_counts_read_as_re_reads_them(
    pattern: str, text: str, pos: int, endpos: int | None, count: int
) -> None:
    ours = StrMatcher(pattern, dialect="python", backtracking=True)
    theirs = re.compile(pattern)
    args = (pos,) if endpos is None else (pos, endpos)
    assert view(ours.search(text, *args)) == view(theirs.search(text, *args)), args
    assert [view(m) for m in ours.finditer(text, *args)] == [
        view(m) for m in theirs.finditer(text, *args)
    ], args
    assert ours.subn("-", text, count) == theirs.subn("-", text, count)
    assert ours.sub("-", text, count) == theirs.sub("-", text, count)
    assert ours.subn(lambda m: "-", text, count) == theirs.subn(
        lambda m: "-", text, count
    )
    assert ours.split(text, count) == theirs.split(text, count)


@pytest.mark.parametrize("pattern", [r"a", r"a*", r"(a)|b", r"\s*", r"x?"])
@pytest.mark.parametrize("text", ["", "aaa", "ab ba", "caf\u00e9 a\U0001f600a"])
@pytest.mark.parametrize("count", [0, 1, 2, 100])
def test_subn_counts_what_the_one_pass_replaced(
    pattern: str, text: str, count: int
) -> None:
    ours = StrMatcher(pattern, dialect="python")
    theirs = re.compile(pattern)
    assert ours.subn("-", text, count) == theirs.subn("-", text, count)
    if text.isascii():
        data = text.encode()
        assert ours.subn(b"-", data, count) == re.compile(pattern.encode()).subn(
            b"-", data, count
        )


@pytest.mark.parametrize(
    ("pattern", "text"),
    [
        ("(?#note)(?i)abc", "ABC"),
        ("(?#note)(?i)abc", "ABCD"),
        ("(?#a)(?#b)(?x) a b # c\n", "ab"),
        ("(?i)(?#note)abc", "xABC"),
        ("(?#note)abc", "abc"),
        ("[(?x)]", "x"),
    ],
)
def test_flags_and_comments_are_read_where_they_stand(pattern: str, text: str) -> None:
    ours = StrMatcher(pattern, dialect="python")
    theirs = re.compile(pattern)
    assert view(ours.match(text)) == view(theirs.match(text))
    assert view(ours.fullmatch(text)) == view(theirs.fullmatch(text))


@pytest.mark.parametrize(
    ("pattern", "text", "match", "fullmatch"),
    [
        ("/ab+c/i", "ABBC", True, True),
        ("/ab+c/i", "ABBCD", True, False),
        ("/ab+c/i", "xABBC", False, False),
        ("/a|ab/", "ab", True, True),
        ("/a/gi", "AB", True, False),
        ("/\\d+/", "12x", True, False),
        ("a|ab", "ab", True, True),
        ("a|ab", "xa", False, False),
    ],
)
def test_a_javascript_literal_is_held_inside_its_slashes(
    pattern: str, text: str, match: bool, fullmatch: bool
) -> None:
    matcher = StrMatcher(pattern, dialect="javascript")
    assert (matcher.match(text) is not None) is match
    assert (matcher.fullmatch(text) is not None) is fullmatch


def test_a_javascript_multiline_literal_is_held_to_the_text_not_the_line() -> None:
    matcher = StrMatcher("/^b$/m", dialect="javascript", backtracking=True)
    assert matcher.search("a\nb\nc") is not None
    assert matcher.match("a\nb") is None
    assert matcher.fullmatch("a\nb") is None
    assert matcher.fullmatch("b") is not None
    assert matcher.match("b\nc") is not None
    assert matcher.fullmatch("b\nc") is None


def test_an_unclosed_javascript_literal_reports_its_own_error() -> None:
    with pytest.raises(ValueError, match="slash"):
        StrMatcher("/abc", dialect="javascript").match("abc")


def test_an_explicit_flag_wins_over_the_dialects() -> None:
    def count(**flags: bool) -> int:
        return len(list(StrMatcher("x*", dialect="python", **flags).finditer("abxd")))

    assert count() == 5
    assert count(java_empty_matches=True) == 5
    assert count(java_empty_matches=False) == 4


@pytest.mark.parametrize(
    "read",
    [
        lambda m, text: m.split(text, maxsplit=1),
        lambda m, text: m.sub(lambda _: b"-", text, count=1),
    ],
)
def test_a_limit_stops_the_search_of_bytes(
    read: Callable[[StrMatcher, bytes], object],
) -> None:
    matcher = StrMatcher(r"(\w+)@")
    text = b"a@" * 100_000
    assert read(matcher, text) in ([b"", b"a", text[2:]], b"-" + text[2:])
    # One match and a copy of the rest: reading every match costs a hundred times this.
    assert instructions(read, matcher, text) < 2_000_000
