#  Project:   grippo
#  File:      grippo-py/tests/test_scrub_more.py
#  Purpose:   Scrubber's JSON, XML, field, argument and find calls, the credential matcher, and the CEL and field extras
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""What `Scrubber` offers past `scrub_text` and `scrub_value`, over the corpus.

The text, JSON and XML records are real: every call is held to what the call
that already existed gives on the same input, so a mismatch names the file.
"""

import json
import xml.etree.ElementTree as ET
from enum import Enum
from itertools import islice
from pathlib import Path

import grippo
import pytest
from _corpus import CORPUS, CorpusFile, committed_files

TEXT_TAGS = ["text", "syslog", "kv", "access", "cef", "w3c", "csv"]
TEXT = list(committed_files(TEXT_TAGS))
JSON = list(committed_files(["json"]))
XML = [f for f in committed_files(["xml"]) if f.whole_file]
PER_FILE = 1500


def ids(files: list[CorpusFile]) -> list[str]:
    return [f.key for f in files]


def records(file: CorpusFile) -> list[bytes]:
    return list(islice(file.records(), PER_FILE))


@pytest.fixture(scope="module")
def scrubber() -> grippo.Scrubber:
    return grippo.Scrubber()


@pytest.mark.parametrize("file", TEXT, ids=ids(TEXT))
def test_bytes_text_scrubs_as_the_same_str_does(
    scrubber: grippo.Scrubber, file: CorpusFile
) -> None:
    for raw in records(file):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        out, report = scrubber.scrub_text(text)
        got, got_report = scrubber.scrub_text(raw)
        assert isinstance(got, bytes)
        assert got == out.encode("utf-8")
        assert got_report.counts() == report.counts()
        assert got_report.changed is report.changed
        if not report.changed:
            assert got is raw
        none = scrubber.scrub_text_or_none(raw)
        assert none == (got if report.changed else None)


def test_text_that_is_neither_str_nor_bytes_is_a_type_error(
    scrubber: grippo.Scrubber,
) -> None:
    for call in (
        scrubber.scrub_text,
        scrubber.scrub_text_or_none,
        scrubber.scrub_json,
        scrubber.scrub_xml,
        scrubber.find,
        lambda value: scrubber.scrub_field(["a"], value),
        lambda value: scrubber.scrub_argument(None, value),
    ):
        for bad in (3, None, bytearray(b"x"), ["x"], memoryview(b"x")):
            with pytest.raises(TypeError):
                call(bad)  # type: ignore[operator]


def test_bytes_that_are_not_utf8_are_scrubbed_around_and_returned_as_they_were(
    scrubber: grippo.Scrubber,
) -> None:
    raw = b"caf\xe9 password=hunter2 \xff\xfe end"
    out, report = scrubber.scrub_text(raw)
    assert report.changed
    assert b"hunter2" not in out
    assert out.startswith(b"caf\xe9 password=")
    assert out.endswith(b" \xff\xfe end")


@pytest.mark.parametrize("file", JSON, ids=ids(JSON))
def test_scrub_json_reads_a_record_as_scrub_value_does(
    scrubber: grippo.Scrubber, file: CorpusFile
) -> None:
    for raw in records(file):
        # The scan reads UTF-8, so a UTF-16 record is no JSON to it.
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            continue
        try:
            value = json.loads(raw)
        except ValueError:
            continue
        out, report = scrubber.scrub_json(raw)
        assert isinstance(out, bytes)
        try:
            as_text = raw.decode("utf-8")
        except UnicodeDecodeError:
            as_text = None
        if as_text is not None:
            text_out, text_report = scrubber.scrub_json(as_text)
            assert text_out == out.decode("utf-8")
            assert text_report.counts() == report.counts()
        assert report.changed is (out != raw)
        if not report.changed:
            assert out is raw
        # The record keeps its layout: only the strings that changed differ.
        want, _ = scrubber.scrub_value(value, max_strings=None, max_nodes=None)
        assert json.loads(out) == want


@pytest.mark.parametrize(
    ("raw", "marker"),
    [
        (b'{"password": "hunter2", "a": "ok"}', b"hunter2"),
        (b'{"a": {"token": "abc123def456"}}', b"abc123def456"),  # gitleaks:allow
        (b'{"a": "pw=hunter2 end', b"hunter2"),
        (b"", None),
        (b"{", None),
        (b'{"a": 1,}', None),
        (b"not json password=hunter2", b"hunter2"),
    ],
    ids=["field", "nested", "unclosed", "empty", "brace", "comma", "text"],
)
def test_scrub_json_masks_a_secret_and_fails_closed_on_a_bad_record(
    scrubber: grippo.Scrubber, raw: bytes, marker: bytes | None
) -> None:
    out, report = scrubber.scrub_json(raw)
    if marker is not None:
        assert marker not in out
        assert report.changed
    observed, seen = grippo.Scrubber(redaction="observe").scrub_json(raw)
    assert observed == raw
    assert seen.changed is False


def test_scrub_json_keeps_every_byte_outside_a_replaced_value(
    scrubber: grippo.Scrubber,
) -> None:
    raw = b'{ "a" :  1 ,\n  "password" : "hunter2" , "b":[1, 2] }'
    out, _ = scrubber.scrub_json(raw)
    assert (
        out
        == b'{ "a" :  1 ,\n  "password" : "[CREDENTIAL_FIELD_REDACTED]" , "b":[1, 2] }'
    )


@pytest.mark.parametrize("file", XML, ids=ids(XML))
def test_scrub_xml_masks_values_and_keeps_the_markup(
    scrubber: grippo.Scrubber, file: CorpusFile
) -> None:
    for raw in file.records():
        out, report = scrubber.scrub_xml(raw)
        assert isinstance(out, bytes)
        assert report.changed is (out != raw)
        if not report.changed:
            assert out is raw
        try:
            doc = raw.decode("utf-8")
            before = ET.fromstring(raw)
        except (UnicodeDecodeError, ET.ParseError, LookupError):
            continue
        text_out, text_report = scrubber.scrub_xml(doc)
        assert text_out == out.decode("utf-8")
        assert text_report.counts() == report.counts()
        if b"<!DOCTYPE" in raw:
            continue
        after = ET.fromstring(out)
        assert after.tag == before.tag
        # An element a rule replaces whole, children and all, is the only markup that goes.
        assert {e.tag for e in after.iter()} <= {e.tag for e in before.iter()}
        if not report.changed:
            assert [e.tag for e in after.iter()] == [e.tag for e in before.iter()]


@pytest.mark.parametrize(
    ("raw", "gone"),
    [
        (b"<a><password>hunter2</password><b>fine</b></a>", b"hunter2"),
        (b'<a password="hunter2"><b>fine</b></a>', b"hunter2"),
        (b"<a><b>password=hunter2</b></a>", b"hunter2"),
        (b"<a><password>hunter2</a>", b"hunter2"),
        (b"<a>", None),
        (b"", None),
    ],
    ids=["element", "attribute", "text", "malformed", "open", "empty"],
)
def test_scrub_xml_hand_cases(
    scrubber: grippo.Scrubber, raw: bytes, gone: bytes | None
) -> None:
    out, report = scrubber.scrub_xml(raw)
    if gone is not None:
        assert gone not in out
        assert report.changed
    if raw.count(b"<") == raw.count(b"</") * 2 and gone is not None and b"</a>" in raw:
        assert out.startswith(b"<a")


@pytest.mark.parametrize("file", TEXT, ids=ids(TEXT))
def test_find_reports_each_secret_the_secret_layer_would_replace(
    file: CorpusFile,
) -> None:
    secrets = grippo.Scrubber(layers=["secret"])
    for raw in records(file):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        found = secrets.find(text)
        _, report = secrets.scrub_text(text)
        assert bool(found) is report.changed
        by_bytes = secrets.find(raw)
        assert [f.rule for f in by_bytes] == [f.rule for f in found]
        for finding, in_bytes in zip(found, by_bytes, strict=True):
            assert isinstance(finding, grippo.Finding)
            (ms, me), (ss, se) = finding.matched, finding.secret
            assert 0 <= ms <= ss < se <= me <= len(text)
            assert text[ss:se].encode() == raw[in_bytes.secret[0] : in_bytes.secret[1]]
            assert (
                text[ms:me].encode() == raw[in_bytes.matched[0] : in_bytes.matched[1]]
            )


def test_find_counts_in_characters_for_a_str_and_in_bytes_for_bytes(
    scrubber: grippo.Scrubber,
) -> None:
    secret = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    text = f"éé \U0001f600 token {secret} end"
    (by_text,) = [
        f for f in scrubber.find(text) if secret in text[f.secret[0] : f.secret[1]]
    ][:1]
    assert text[by_text.secret[0] : by_text.secret[1]] == secret
    (by_bytes,) = [
        f
        for f in scrubber.find(text.encode())
        if secret.encode() in text.encode()[f.secret[0] : f.secret[1]]
    ][:1]
    assert text.encode()[by_bytes.secret[0] : by_bytes.secret[1]] == secret.encode()
    assert by_bytes.secret[0] > by_text.secret[0]
    assert scrubber.find("") == []
    assert scrubber.find(b"") == []
    assert scrubber.find("nothing to see here") == []


@pytest.mark.parametrize(
    ("kwargs", "path", "value", "want"),
    [
        ({}, ["password"], "hunter2", "[CREDENTIAL_FIELD_REDACTED]"),
        ({}, ["db", "password"], "hunter2", "[CREDENTIAL_FIELD_REDACTED]"),
        ({}, ["password", "inner"], "hunter2", "[CREDENTIAL_FIELD_REDACTED]"),
        ({}, ["note"], "hello", "hello"),
        ({}, ["note"], "password=hunter2", "password=[CREDENTIAL_FIELD_REDACTED]"),
        ({"only_fields": ["a.b"]}, ["password"], "hunter2", "hunter2"),
        (
            {"only_fields": ["password"]},
            ["password"],
            "hunter2",
            "[CREDENTIAL_FIELD_REDACTED]",
        ),
        ({"except_fields": ["password"]}, ["password"], "hunter2", "hunter2"),
        ({}, ["password"], "", ""),
    ],
    ids=[
        "field",
        "nested",
        "above",
        "plain",
        "text",
        "outside",
        "inside",
        "excepted",
        "empty",
    ],
)
def test_scrub_field_reads_a_value_as_the_field_its_path_names(
    kwargs: dict[str, object], path: list[str], value: str, want: str
) -> None:
    scrubber = grippo.Scrubber(**kwargs)  # type: ignore[arg-type]
    out, report = scrubber.scrub_field(path, value)
    assert out == want
    assert report.changed is (out != value)
    raw, raw_report = scrubber.scrub_field(path, value.encode())
    assert raw == want.encode()
    assert raw_report.changed is report.changed
    assert scrubber.scrub_field(tuple(path), value)[0] == want


def test_scrub_field_counts_an_excepted_field_and_rejects_a_bad_path() -> None:
    scrubber = grippo.Scrubber(except_fields=["password"])
    _, report = scrubber.scrub_field(["password"], "pw=hunter2 x")
    assert report.changed is False
    with pytest.raises(TypeError):
        scrubber.scrub_field("password", "x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        scrubber.scrub_field([1], "x")  # type: ignore[list-item]


@pytest.mark.parametrize(
    ("flag", "value", "want"),
    [
        ("--password", "hunter2", "[CREDENTIAL_FIELD_REDACTED]"),
        ("--password=hunter2", "x", "x"),
        (None, "--password=hunter2", "--password=[CREDENTIAL_FIELD_REDACTED]"),
        (None, "-token:abc123xyz", "-token:[CREDENTIAL_FIELD_REDACTED]"),
        ("-u", "bob:hunter2", "bob:[CREDENTIAL_FIELD_REDACTED]"),
        ("--user", "bob:hunter2", "bob:[CREDENTIAL_FIELD_REDACTED]"),
        ("--user", "1000:1000", "1000:[CREDENTIAL_FIELD_REDACTED]"),
        (None, "--user=bob:hunter2", "--user=bob:[CREDENTIAL_FIELD_REDACTED]"),
        ("--name", "alice", "alice"),
        (None, "plain", "plain"),
        (None, "", ""),
    ],
)
def test_scrub_argument_reads_a_value_by_the_flag_before_it(
    scrubber: grippo.Scrubber, flag: str | None, value: str, want: str
) -> None:
    out, report = scrubber.scrub_argument(flag, value)
    assert out == want
    assert report.changed is (out != value)
    raw, _ = scrubber.scrub_argument(flag, value.encode())
    assert raw == want.encode()


def test_layers_and_len_and_memory_describe_the_policy() -> None:
    full = grippo.Scrubber()
    assert full.layers() == ["secret", "field", "pii", "text"]
    assert len(full) == len(full.rules())
    only = grippo.Scrubber(layers=["secret", "text"])
    assert only.layers() == ["secret", "text"]
    assert 0 < len(only) < len(full)
    assert len(only) == len(only.rules())
    assert grippo.Scrubber(layers=["field"]).layers() == ["field"]
    rules = grippo.ScrubRules()
    assert (
        rules.policy().memory_usage() == rules.policy(layers=["secret"]).memory_usage()
    )
    allowed = rules.policy(allow=[{"regexes": ["^never-a-secret-[a-z]+$"]}])
    assert allowed.memory_usage() > rules.policy().memory_usage() > 0


def test_the_config_constants_are_the_configs_a_scrubber_reads() -> None:
    assert grippo.Scrubber(grippo.BUNDLED_CONFIG).rules() == grippo.Scrubber().rules()
    assert grippo.known_rules(grippo.BUNDLED_CONFIG) == grippo.known_rules()
    assert len(grippo.known_rules(grippo.GITLEAKS_CONFIG)) > 100
    assert "[[rules]]" in grippo.GITLEAKS_CONFIG
    assert "[[rules]]" in grippo.BUNDLED_CONFIG


def test_min_hash_key_is_the_shortest_key_a_scrubber_takes() -> None:
    short = b"k" * (grippo.MIN_HASH_KEY - 1)
    with pytest.raises(ValueError, match=str(grippo.MIN_HASH_KEY)):
        grippo.Scrubber(redaction="hash", hash_key=short)
    grippo.Scrubber(redaction="hash", hash_key=b"k" * grippo.MIN_HASH_KEY)
    grippo.Scrubber(redaction="hash", hash_key=short, short_hash_key=True)


@pytest.mark.parametrize(
    ("terms", "name", "parent", "want"),
    [
        (None, "password", None, True),
        (None, "api_key", None, True),
        (None, "ApiKey", None, True),
        (None, "username", None, False),
        (None, "key", "credentials", True),
        (None, "key", None, False),
        (None, "bypass", None, False),
        (["foo"], "my_foo", None, True),
        (["foo"], "password", None, False),
        (["api key"], "api-key", None, True),
        ([], "password", None, False),
    ],
)
def test_a_credential_matcher_decides_by_its_terms(
    terms: list[str] | None, name: str, parent: str | None, want: bool
) -> None:
    matcher = grippo.CredentialMatcher(terms)
    assert matcher.matches(name, parent) is want
    if terms is None and parent is None:
        assert want is grippo.is_credential_name(name)


def test_a_credential_matcher_reads_values_prefixes_and_text() -> None:
    matcher = grippo.CredentialMatcher()
    assert matcher.matches_value("max_tokens", "5") is False
    assert matcher.matches_value("max_tokens", b"5") is False
    assert matcher.matches_value("max_tokens", "abc") is True
    assert matcher.matches_value("password", "5") is True
    assert matcher.matches_value("key", "x", "secrets") is True
    assert matcher.parameter_term("Passw") == "passwd"
    assert matcher.parameter_term("password") is None
    assert matcher.parameter_term("zzzz") is None
    masked = matcher.mask_text("curl --password hunter2 -d x")
    assert "hunter2" not in masked
    assert matcher.mask_text("password=hunter2", "<>") == "password=<>"
    custom = grippo.CredentialMatcher(["foo"])
    assert (
        custom.mask_text("foo=bar password=baz")
        == f"foo={grippo.MASK_VALUE} password=baz"
    )
    assert repr(matcher) == "CredentialMatcher()"


@pytest.mark.parametrize(
    "call",
    [
        lambda: grippo.CredentialMatcher("password"),
        lambda: grippo.CredentialMatcher(["!!!"]),
        lambda: grippo.CredentialMatcher([""]),
        lambda: grippo.CredentialMatcher([1]),
        lambda: grippo.CredentialMatcher().matches(1),
        lambda: grippo.CredentialMatcher().matches_value("a", 1),
    ],
    ids=["one-str", "no-letter", "empty", "int-term", "int-name", "int-value"],
)
def test_a_credential_matcher_refuses_what_it_can_not_read(call: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        call()  # type: ignore[operator]


def test_a_matcher_masks_text_as_mask_text_does() -> None:
    text = "login password=hunter2 and url https://u:pw@host/x"
    assert grippo.CredentialMatcher().mask_text(text) == grippo.mask_text(text)
    plain = "login password=hunter2"
    assert grippo.CredentialMatcher(["foo"]).mask_text(plain) == plain


FILTERS = [
    'level == "error"',
    'severity == "high"',
    "status == 200",
    "has(message)",
    'host.name == "web-1"',
    'level == "error" && status == 500',
    'message.startsWith("GET")',
]


@pytest.mark.parametrize("file", JSON, ids=ids(JSON))
def test_a_program_set_gives_each_filters_own_outcome_and_the_first_that_holds(
    file: CorpusFile,
) -> None:
    programs = [grippo.Program.compile(text, root_presence=True) for text in FILTERS]
    ready = grippo.ProgramSet.compile(FILTERS, root_presence=True)
    for raw in records(file):
        outcomes = ready.outcomes(raw)
        assert len(outcomes) == len(FILTERS)
        refused = {at for at, _ in ready.refused()}
        for at, (outcome, program) in enumerate(zip(outcomes, programs, strict=True)):
            if at in refused:
                assert outcome is None
            else:
                assert outcome == program.eval(raw)
        matching = ready.matching(raw)
        assert ready.first(raw) == (matching[0] if matching else None)


def test_a_program_set_takes_a_mapping_and_refuses_a_bad_record_for_outcomes_and_first() -> (
    None
):
    ready = grippo.ProgramSet.compile(['a == "x"', "b == 1", "a == b"])
    record = {"a": "x", "b": 1}
    raw = json.dumps(record)
    assert ready.outcomes(record) == ready.outcomes(raw)
    assert ready.first(record) == ready.first(raw) == 0
    assert ready.first({"a": "no", "b": 1}) == 1
    assert ready.first({"a": "no", "b": 2}) is None
    assert [o is None for o in ready.outcomes(raw)] == [False, False, True]
    torn = ready.outcomes("{")
    assert [o.error if o else None for o in torn] == [None, None, None]
    assert [o.error if o is not None else None for o in torn] == [
        "malformed",
        "malformed",
        None,
    ]
    for bad in (3, None, ["a"]):
        with pytest.raises(TypeError):
            ready.outcomes(bad)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            ready.first(bad)  # type: ignore[arg-type]


def test_whole_record_checks_that_a_raw_record_is_one_json_value() -> None:
    plain = grippo.Program.compile("a == 1")
    whole = grippo.Program.compile("a == 1", whole_record=True)
    value = grippo.ValueProgram.compile("a", whole_record=True)
    both = grippo.ProgramSet.compile(["a == 1"], whole_record=True)
    for raw in (b'{"a":1}', b' {"a":1}\n'):
        assert plain.matches(raw) and whole.matches(raw) and both.matching(raw) == [0]
        assert value.eval(raw) == 1
    two = b'{"a":1} {"b":2}'
    assert plain.matches(two) is True
    assert whole.eval(two).error == "malformed"
    assert both.matching(two) == []
    assert whole.matches(two) is False


def test_a_program_reads_at_most_max_fields_paths_and_a_set_at_most_max_set_fields() -> (
    None
):
    assert (grippo.MAX_FIELDS, grippo.MAX_SET_FIELDS) == (16, 64)
    many = " && ".join(f"f{n} == 1" for n in range(grippo.MAX_FIELDS + 1))
    assert grippo.Program.compile(many, fallback=True).engine == "cel"
    with pytest.raises(grippo.Refusal):
        grippo.Program.compile(many)
    fits = " && ".join(f"f{n} == 1" for n in range(grippo.MAX_FIELDS))
    assert grippo.Program.compile(fits).engine == "lowered"
    texts = [f"g{n} == 1" for n in range(grippo.MAX_SET_FIELDS + 1)]
    with pytest.raises(grippo.Refusal) as raised:
        grippo.ProgramSet.compile(texts)
    assert raised.value.index == grippo.MAX_SET_FIELDS
    assert (
        len(grippo.ProgramSet.compile(texts[: grippo.MAX_SET_FIELDS]).outcomes("{}"))
        == 64
    )


def test_fields_is_every_field_by_name_with_its_hint_and_estimate() -> None:
    assert tuple(grippo.FIELDS) == grippo.FIELD_NAMES
    hints = {"text", "int", "float", "bool", "ip", "timestamp", "json"}
    for name, field in grippo.FIELDS.items():
        assert field.name == name
        assert field.regex
        assert field.hint in hints
        assert grippo.Field(name).hint == field.hint
        assert grippo.Field(name, validate=True).hint == field.hint
        estimate = field.fp_estimate()
        if estimate is not None:
            assert isinstance(estimate, grippo.fp.FpEstimate)
            assert estimate == grippo.fp.of_in("field", name)
            assert 0 <= estimate.value <= 100
            assert estimate.method in {"labelled", "reviewed", "worked", "judged"}
            assert isinstance(estimate.basis, tuple)
    assert grippo.FIELDS["IPV4"].hint == "ip"
    assert grippo.FIELDS["INT"].hint == "int"
    assert grippo.FIELDS["GREEDYDATA"].hint == "text"
    assert sum(f.fp_estimate() is not None for f in grippo.FIELDS.values()) > 20


LAB = sorted((CORPUS / "windows-lab").glob("*/ps_process.json"))
BOM = b"\xef\xbb\xbf"


@pytest.mark.parametrize("path", LAB, ids=[p.parent.name for p in LAB])
def test_scrub_json_scrubs_a_record_with_a_byte_order_mark_as_it_does_without(
    scrubber: grippo.Scrubber, path: Path
) -> None:
    body = path.read_bytes().removeprefix(BOM)
    assert body != path.read_bytes()
    at = body.index(b"{") + 1
    record = body[:at] + b'"password":"hunter2hunter2",' + body[at:]
    plain, plain_report = scrubber.scrub_json(record)
    marked, marked_report = scrubber.scrub_json(BOM + record)
    assert marked == BOM + plain
    assert b"hunter2" not in marked
    assert marked_report.counts() == plain_report.counts()
    assert not any(row.kind == "malformed" for row in marked_report.counts())
    assert json.loads(marked)[0]["Name"] == json.loads(plain)[0]["Name"]
    text, _ = scrubber.scrub_json((BOM + record).decode("utf-8"))
    assert text.encode("utf-8") == marked
    # A record with nothing to scrub comes back as it went in, mark included.
    quiet, report = scrubber.scrub_json(BOM + body)
    assert quiet == BOM + body
    assert not report.changed


NESTED = 'ndjson > field("doc"):ndjson'


@pytest.mark.parametrize("file", JSON, ids=[f.key for f in JSON])
def test_scrub_layered_scrubs_a_record_written_into_a_field_as_the_record_alone(
    scrubber: grippo.Scrubber, file: CorpusFile
) -> None:
    plan = grippo.record.LayerPlan(NESTED)
    seen = 0
    for text in file.texts()[:PER_FILE]:
        try:
            doc = json.loads(text)
        except ValueError:
            continue
        alone, _ = scrubber.scrub_json(text)
        outer = json.dumps({"id": 7, "doc": text})
        out, _ = scrubber.scrub_layered(plan, outer)
        written = json.loads(out)
        assert written["id"] == 7
        # The same values are scrubbed, in the layer that holds them.
        want, _ = scrubber.scrub_value(doc, max_strings=None, max_nodes=None)
        assert json.loads(written["doc"]) == want, file.key
        if alone == text:
            assert written["doc"] == text
        seen += 1
    if not seen:
        pytest.skip("no record of this file reads as JSON")


def test_scrub_layered_masks_in_the_layer_and_fails_closed_on_a_record_that_does_not_read() -> (
    None
):
    scrubber = grippo.Scrubber()
    plan = grippo.record.LayerPlan(NESTED)
    outer = json.dumps({"id": 1, "doc": '{"user": "a", "password": "hunter2hunter2"}'})
    out, report = scrubber.scrub_layered(plan, outer)
    assert isinstance(out, str)
    assert "hunter2" not in out
    assert json.loads(json.loads(out)["doc"])["user"] == "a"
    assert report.changed
    as_bytes, _ = scrubber.scrub_layered(plan, outer.encode())
    assert as_bytes == out.encode()
    clean = json.dumps({"id": 1, "doc": '{"user": "a"}'})
    same, quiet = scrubber.scrub_layered(plan, clean)
    assert same is clean
    assert not quiet.changed
    broken, broken_report = scrubber.scrub_layered(plan, "not json password=hunter2")
    assert "hunter2" not in broken
    assert broken_report.changed
    with pytest.raises(TypeError):
        scrubber.scrub_layered(plan, 5)  # type: ignore[call-overload]
    observed, seen = grippo.Scrubber(redaction="observe").scrub_layered(plan, outer)
    assert observed == outer
    assert not seen.changed


def test_a_layer_plan_resolves_its_chain_in_the_registry_it_is_given() -> None:
    plan = grippo.record.LayerPlan("kv", formats=grippo.Formats.stock())
    line = b"type=USER_AUTH pid=1 res=success"
    assert plan.read(line, ["res"]) == "success"
    assert grippo.record.LayerPlan("kv").read(line, ["res"]) == "success"
    with pytest.raises(ValueError, match="kv"):
        grippo.record.LayerPlan("kv", formats=grippo.Formats.empty())


SYSLOG = list(committed_files(["syslog"]))
KV = list(committed_files(["kv"]))


@pytest.mark.parametrize("file", KV, ids=ids(KV))
def test_scrub_fields_scrubs_each_field_as_scrub_field_does(
    scrubber: grippo.Scrubber, file: CorpusFile
) -> None:
    plan = grippo.ParsePlan("kv")
    checked = 0
    for raw in records(file)[:300]:
        parsed = plan.parse(raw)
        pairs = [(n, v) for n, v in parsed.items() if "." not in n and "[" not in n]
        if not pairs or len(pairs) != len(parsed.items()):
            continue
        out, report = scrubber.scrub_fields(pairs)
        assert isinstance(out, list)
        assert len(out) == len(pairs)
        for (name, value), (got_name, got) in zip(pairs, out, strict=True):
            assert got_name == name or not report.changed
            if isinstance(value, str) and got_name == name:
                want, _ = scrubber.scrub_field([name], value)
                assert got == want, (file.key, name)
        by_name, _ = scrubber.scrub_fields(dict(pairs))
        assert isinstance(by_name, dict)
        checked += 1
    if not checked:
        pytest.skip("the kv parser reads no record of this file into plain names")


class Loud(float):
    """A float that prints its class, as numpy's does."""

    def __repr__(self) -> str:
        return f"Loud({float(self)})"

    __str__ = __repr__


class Code(int, Enum):
    """An int that prints its name."""

    SMALL = 7
    LARGE = 1 << 70


def test_a_number_is_its_value_whatever_its_class_prints() -> None:
    scrubber = grippo.Scrubber()
    given = {"f": Loud(1.5), "c": Code.SMALL, "big": Code.LARGE, "nan": Loud("nan")}
    out, _ = scrubber.scrub_fields(given)
    assert out == {"f": 1.5, "c": 7, "big": 1 << 70, "nan": "nan"}
    value, _ = scrubber.scrub_value({**given, Code.SMALL: 1, Loud(2.5): 1})
    assert (value["f"], value["c"], value["big"]) == (1.5, 7, str(1 << 70))
    assert (value["nan"], value["7"], value["2.5"]) == ("NaN", 1, 1)


class Named(int, Enum):
    """An int that prints a field's name."""

    PASSWORD = 1
    HEADERS = 2
    NOTE = 3


class NamedFloat(float):
    """A float that prints a credential's name."""

    def __str__(self) -> str:
        return "api_key"


SECRET = "hunter2hunter2"


@pytest.mark.parametrize("key", [Named.PASSWORD, NamedFloat(2.5)])
def test_a_number_that_prints_a_credentials_name_masks_its_value(key: float) -> None:
    scrubber = grippo.Scrubber()
    number = repr(float(key)) if isinstance(key, float) else str(int(key))
    mask = scrubber.scrub_value({"password": SECRET})[0]["password"]
    assert mask != SECRET
    for value in (SECRET, 12345, [SECRET, 1], {"a": SECRET}):
        want = scrubber.scrub_value({"password": value})[0]["password"]
        assert SECRET not in repr(want)
        for wrap in (lambda d: d, lambda d: {"a": [d]}, lambda d: [d]):
            out, _ = scrubber.scrub_value(wrap({key: value, "b": 1}))
            assert out == wrap({number: want, "b": 1})


def test_a_number_that_is_a_credentials_name_masks_its_value() -> None:
    scrubber = grippo.Scrubber(credential_terms=["3", "password"])
    out, _ = scrubber.scrub_value({Named.NOTE: SECRET, 8.5: "a", 4: "b"})
    mask = scrubber.scrub_value({"password": SECRET})[0]["password"]
    assert mask != SECRET
    assert out == {"3": mask, "8.5": "a", "4": "b"}


class Silent(int):
    """An int that prints nothing."""

    def __str__(self) -> str:
        return ""


def test_a_number_that_prints_nothing_is_read_by_its_value() -> None:
    record = {Silent(5): [("password", SECRET)], Silent(6): "a"}
    out, _ = grippo.Scrubber().scrub_value(record)
    assert out["5"][0][0] == "password"
    assert SECRET not in repr(out)
    assert out["6"] == "a"


def test_two_keys_that_are_one_number_close_their_dict() -> None:
    scrubber = grippo.Scrubber()
    for pair in (
        {Code.SMALL: 1, "7": 2},
        {"7": 2, Code.SMALL: 1},
        {Loud(2.5): 1, "2.5": 2},
    ):
        assert scrubber.scrub_value({"a": pair})[0] == {"a": "<duplicate keys>"}
        out, report = scrubber.scrub_value(pair)
        assert out == "<duplicate keys>"
        assert report.stand_ins() == [("duplicate_keys", 1)]


def test_scrub_fields_takes_a_mapping_or_pairs_and_answers_in_kind() -> None:
    scrubber = grippo.Scrubber()
    fields = {"user": "a", "password": "hunter2hunter2", "n": 3, "gone": None}
    out, report = scrubber.scrub_fields(fields)
    assert out == {
        "user": "a",
        "password": "[CREDENTIAL_FIELD_REDACTED]",
        "n": 3,
        "gone": None,
    }
    assert report.changed
    leaked = ("k", "token=abc123def456abc")  # gitleaks:allow
    pairs, _ = scrubber.scrub_fields([("k", "x"), leaked])
    assert pairs[0] == ("k", "x")
    assert "abc123def456abc" not in pairs[1][1]
    same, quiet = scrubber.scrub_fields({"a": "b"})
    assert same == {"a": "b"}
    assert not quiet.changed
    nested, _ = scrubber.scrub_fields({"doc": {"password": "hunter2hunter2", "a": 1}})
    assert "hunter2" not in json.dumps(nested)
    assert nested["doc"]["a"] == 1  # type: ignore[index]
    for bad in ("text", b"bytes", 5, [1], [("a", 1, 2)]):
        with pytest.raises(TypeError):
            scrubber.scrub_fields(bad)  # type: ignore[arg-type]
    rule = '[[rules]]\nid = "example"\nregex = "secret42"\n'
    named = grippo.Scrubber(config=rule)
    mask = "[CREDENTIAL_FIELD_REDACTED]"
    assert named.scrub_fields({"secret42": None})[0] == {mask: None}
    twice, report = named.scrub_fields([("secret42", None), ("secret42", None)])
    assert twice == [(mask, None), (f"{mask}_2", None)]
    assert report.changed
    empty = {"password": None, "doc.a": None, "doc": ""}
    same, quiet = named.scrub_fields(empty)
    assert same == empty
    assert not quiet.changed
    observed, seen = grippo.Scrubber(redaction="observe").scrub_fields(fields)
    assert observed == fields
    assert not seen.changed
