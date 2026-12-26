#  Project:   grippo
#  File:      grippo-py/tests/test_xml.py
#  Purpose:   grippo.xml: documents to JSON records, a stream of them, and paths read at once
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`grippo.xml` over the corpus's XML documents, with ElementTree as the reference.

Every document is real: Windows event logs, Sysmon and nmap output, quick-xml's
own test documents in a dozen encodings. The hand-written ones are the failures
a corpus has none of.
"""

import json
import threading
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Callable, Iterator
from types import MappingProxyType

import grippo
import pytest
from _corpus import CorpusFile, committed_files
from grippo import xml

FILES = list(committed_files(["xml", "xml-lines"]))
WHOLE = [f for f in FILES if f.whole_file]
LINES = [f for f in FILES if not f.whole_file]
# A DOCTYPE is refused so no entity expands, and a document that isn't UTF-8
# or in an encoding label grippo knows is malformed or has an unknown label.
REFUSED = {"doctype", "encoding", "malformed"}


def plain_utf8(doc: bytes) -> bool:
    """Whether `doc` is UTF-8 with no DOCTYPE and a parser takes it."""
    try:
        doc.decode("utf-8")
        ET.fromstring(doc)
    except (UnicodeDecodeError, ET.ParseError, LookupError):
        return False
    return b"<!DOCTYPE" not in doc and b"encoding=" not in doc.split(b"?>", 1)[0]


def ids(files: list[CorpusFile]) -> list[str]:
    return [f.key for f in files]


def outcome(call: Callable[..., object], *args: object) -> tuple[str, object]:
    """What `call(*args)` returns, or the kind of the `XmlError` it raises."""
    try:
        return ("ok", call(*args))
    except xml.XmlError as error:
        return ("error", error.kind)


def streamed(doc: bytes, size: int) -> list[bytes]:
    reader = xml.XmlRecords()
    out: list[bytes] = []
    for at in range(0, len(doc), size):
        out.extend(reader.feed(doc[at : at + size]))
    out.extend(reader.finish())
    return out


@pytest.mark.parametrize("file", WHOLE, ids=ids(WHOLE))
@pytest.mark.parametrize("size", [1, 13, 4096])
def test_a_stream_reads_a_document_as_the_whole_call_does(
    file: CorpusFile, size: int
) -> None:
    for doc in file.records():
        assert outcome(streamed, doc, size) == outcome(xml.to_records, doc)


@pytest.mark.parametrize("file", LINES, ids=ids(LINES))
def test_a_stream_reads_a_line_of_a_log_as_the_whole_call_does(
    file: CorpusFile,
) -> None:
    for line in file.records():
        assert outcome(streamed, line, 64) == outcome(xml.to_records, line)


@pytest.mark.parametrize("file", FILES, ids=ids(FILES))
def test_every_record_is_a_json_object_with_its_place_in_the_document(
    file: CorpusFile,
) -> None:
    parsed = 0
    refused: set[object] = set()
    for doc in file.records():
        kind, records = outcome(xml.to_records, doc)
        if kind == "error":
            assert file.whole_file is False or not plain_utf8(doc), records
            refused.add(records)
            continue
        assert isinstance(records, list)
        for index, record in enumerate(records):
            value = json.loads(record)
            meta = value["_xml"]
            assert set(meta) >= {"element", "path", "index"}
            assert meta["index"] == index
            assert meta["path"].endswith("/" + meta["element"])
            parsed += 1
    assert parsed or refused <= REFUSED, refused


def reference_strings(element: ET.Element) -> Counter[str] | None:
    """The attribute values and element text of `element`, or None when text mixes with elements."""
    found: Counter[str] = Counter()
    todo = [element]
    while todo:
        node = todo.pop()
        for name, value in node.attrib.items():
            if not name.startswith("{http://www.w3.org/2000/xmlns"):
                found[value] += 1
        children = list(node)
        text = (node.text or "").strip()
        if children and (text or any((c.tail or "").strip() for c in children)):
            return None
        if text:
            found[text] += 1
        todo.extend(children)
    return found


def json_strings(value: object, found: Counter[str]) -> None:
    if isinstance(value, str):
        found[value] += 1
    elif isinstance(value, list):
        for item in value:
            json_strings(item, found)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key != "_xml":
                json_strings(item, found)


@pytest.mark.parametrize("file", WHOLE, ids=ids(WHOLE))
def test_to_json_holds_each_attribute_and_text_elementtree_reads(
    file: CorpusFile,
) -> None:
    checked = 0
    refused: set[object] = set()
    for doc in file.records():
        try:
            root = ET.fromstring(doc)
        except (ET.ParseError, LookupError):
            continue
        want = reference_strings(root)
        if want is None:
            continue
        kind, out = outcome(xml.to_json, doc)
        if kind == "error":
            refused.add(out)
            continue
        assert isinstance(out, bytes)
        got: Counter[str] = Counter()
        json_strings(json.loads(out), got)
        # Whitespace-only attributes and empty ones are kept as written, so compare the rest.
        assert {k: v for k, v in got.items() if k.strip()} == {
            k: v for k, v in want.items() if k.strip()
        }
        checked += 1
    assert checked or refused <= REFUSED, refused


def test_a_document_splits_at_its_repeated_element_and_a_path_overrides_it() -> None:
    doc = (
        b'<?xml version="1.0"?><feed><entry id="1"><t>a &amp; b</t></entry>'
        b'<entry id="2"><t>c</t></entry></feed>'
    )
    auto = [json.loads(r) for r in xml.to_records(doc)]
    assert [r["@id"] for r in auto] == ["1", "2"]
    assert auto[0]["t"] == ["a & b"]
    assert auto[1]["_xml"] == {"element": "entry", "path": "/feed/entry", "index": 1}
    whole = json.loads(xml.to_json(doc))
    assert [e["@id"] for e in whole["entry"]] == ["1", "2"]
    only = [json.loads(r) for r in xml.to_records(doc, {"record": "/feed"})]
    assert len(only) == 1
    assert xml.to_records(doc.decode()) == xml.to_records(doc)


@pytest.mark.parametrize(
    ("config", "doc", "want"),
    [
        ({"arrays": "auto"}, b"<a><b>t</b></a>", {"b": "t"}),
        ({"arrays": "always"}, b"<a><b>t</b></a>", {"b": ["t"]}),
        ({"single": ["/a/b"]}, b"<a><b>t</b></a>", {"b": "t"}),
        ({"attr_prefix": "_"}, b'<a x="1"/>', {"_x": "1"}),
        ({"text_key": "txt"}, b'<a x="1">t</a>', {"@x": "1", "txt": "t"}),
        ({"trim_text": False}, b"<a x='1'> t </a>", {"@x": "1", "#text": " t "}),
        ({"trim_text": True}, b"<a x='1'> t </a>", {"@x": "1", "#text": "t"}),
        (
            {"namespaces": "strip"},
            b'<p:a xmlns:p="urn:p"><p:b>t</p:b></p:a>',
            {"b": ["t"]},
        ),
        ({"namespaces": "keep"}, b'<p:a xmlns:p="urn:p"><p:b>t</p:b></p:a>', None),
        (
            {"namespaces": "expand"},
            b'<p:a xmlns:p="urn:p"><p:b>t</p:b></p:a>',
            {"@xmlns:p": "urn:p", "{urn:p}b": ["t"]},
        ),
    ],
    ids=lambda v: str(v) if isinstance(v, dict) else "",
)
def test_a_setting_changes_how_a_fragment_is_written(
    config: dict[str, object], doc: bytes, want: dict[str, object] | None
) -> None:
    got = json.loads(xml.to_json(doc, config))
    got.pop("_xml")
    if want is None:
        assert any(key.startswith("p:") for key in got)
    else:
        assert got == want


def test_meta_key_names_or_leaves_out_the_place() -> None:
    doc = b"<a><b>t</b></a>"
    assert "_xml" in json.loads(xml.to_json(doc))
    assert "where" in json.loads(xml.to_json(doc, {"meta_key": "where"}))
    assert set(json.loads(xml.to_json(doc, {"meta_key": None}))) == {"b"}


def test_carry_copies_an_attribute_of_an_open_element_into_each_record() -> None:
    doc = b'<feed id="f1"><e><v>1</v></e><e><v>2</v></e></feed>'
    records = [
        json.loads(r)
        for r in xml.to_records(
            doc, {"record": "/feed/e", "carry": {"feed": "/feed/@id"}}
        )
    ]
    assert [r["_xml"]["context"] for r in records] == [{"feed": "f1"}] * 2


SOAP11 = (
    b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
    b"<s:Header><h>x</h></s:Header><s:Body><r><i>1</i></r><r><i>2</i></r>"
    b"</s:Body></s:Envelope>"
)
FAULT11 = (
    b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
    b"<s:Fault><faultcode>s:Client</faultcode><faultstring>bad</faultstring>"
    b"<detail><e>1</e></detail></s:Fault></s:Body></s:Envelope>"
)
FAULT12 = (
    b'<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"><e:Body><e:Fault>'
    b"<e:Code><e:Value>e:Sender</e:Value><e:Subcode><e:Value>e:Bad</e:Value></e:Subcode></e:Code>"
    b'<e:Reason><e:Text xml:lang="en">no</e:Text></e:Reason><e:Role>r</e:Role>'
    b"</e:Fault></e:Body></e:Envelope>"
)


def test_a_soap_envelope_is_unwrapped_into_its_body_records() -> None:
    records = [json.loads(r) for r in xml.to_records(SOAP11)]
    assert [r["i"] for r in records] == [["1"], ["2"]]
    assert records[0]["_xml"]["soap"]["version"] == "1.1"
    off = xml.to_records(SOAP11, {"dialects": "off"})
    assert len(off) == 1


@pytest.mark.parametrize(
    ("doc", "version", "code", "subcode", "reason", "role"),
    [
        (FAULT11, "1.1", "Client", None, "bad", None),
        (FAULT12, "1.2", "Sender", "Bad", "no", "r"),
    ],
    ids=["soap-1.1", "soap-1.2"],
)
def test_a_soap_fault_raises_with_its_codes_and_json(
    doc: bytes,
    version: str,
    code: str,
    subcode: str | None,
    reason: str,
    role: str | None,
) -> None:
    with pytest.raises(xml.SoapFault) as raised:
        xml.to_records(doc)
    with pytest.raises(xml.SoapFault) as streamed_raised:
        streamed(doc, 7)
    for fault in (raised.value, streamed_raised.value):
        assert isinstance(fault, xml.XmlError)
        assert isinstance(fault, grippo.GrippoError)
        assert fault.kind == "soap_fault"
        assert (fault.version, fault.code, fault.subcode, fault.reason, fault.role) == (
            version,
            code,
            subcode,
            reason,
            role,
        )
        body = json.loads(fault.to_json())
        assert body["version"] == version
        assert body["reason"] == reason
    assert xml.to_records(doc, {"dialects": "off"})


def test_a_fault_ends_a_stream_and_every_later_call_raises_it_again() -> None:
    reader = xml.XmlRecords()
    with pytest.raises(xml.SoapFault):
        reader.feed(FAULT11)
        reader.finish()
    with pytest.raises(xml.SoapFault):
        reader.feed(b"<a/>")


@pytest.mark.parametrize(
    ("doc", "config", "kind", "detail"),
    [
        (b"<a><b></a>", None, "malformed", "offset"),
        (b"<a>", None, "malformed", "offset"),
        (b"", None, "malformed", "offset"),
        (b"not xml", None, "malformed", "offset"),
        (b"<!DOCTYPE a [<!ENTITY x 'y'>]><a>&x;</a>", None, "doctype", None),
        (b"<a><b><c/></b></a>", {"limits": {"max_depth": 2}}, "too_deep", "limit"),
        (
            b"<a>" + b"x" * 400 + b"</a>",
            {"limits": {"max_record_bytes": 100}},
            "record_too_large",
            "limit",
        ),
        (
            b"<a " + b" ".join(b'k%d="v"' % i for i in range(5)) + b"/>",
            {"limits": {"max_attributes": 3}},
            "too_many_attributes",
            "limit",
        ),
        (b'<?xml version="1.0" encoding="nonsense"?><a/>', None, "encoding", "label"),
    ],
    ids=[
        "mismatched",
        "unclosed",
        "empty",
        "text",
        "doctype",
        "deep",
        "large",
        "attributes",
        "encoding",
    ],
)
def test_a_document_that_fails_raises_xml_error_with_what_broke(
    doc: bytes, config: dict[str, object] | None, kind: str, detail: str | None
) -> None:
    with pytest.raises(xml.XmlError) as raised:
        xml.to_records(doc, config)
    error = raised.value
    assert error.kind == kind
    assert str(error).startswith("xml: ")
    if detail == "offset":
        assert isinstance(error.offset, int)
    elif detail == "limit":
        assert isinstance(error.limit, int)
    elif detail == "label":
        assert error.label is not None
        assert error.label == "nonsense"


@pytest.mark.parametrize(
    "config",
    [
        {"no_such_setting": 1},
        {"record": "feed/entry"},
        {"record": "/a//b"},
        {"arrays": "sometimes"},
        {"namespaces": 3},
        {"attr_prefix": ""},
        {"limits": {"max_depth": -1}},
        {"limits": {"depth": 1}},
        {"carry": {"x": "/a/b", "y": "/a/b/c"}},
        {
            "envelopes": [
                {"version": "1", "namespace": "n", "element": "E", "content": ""}
            ]
        },
        {
            "envelopes": [
                {"version": "1", "namespace": "n", "element": "E", "content": "Body"},
                {"version": "2", "namespace": "n", "element": "E", "content": "Body"},
            ]
        },
        {"trim_text": "yes"},
    ],
    ids=lambda c: next(iter(c)) + str(len(str(c))),
)
def test_a_config_serde_or_check_rejects_is_a_value_error(
    config: dict[str, object],
) -> None:
    with pytest.raises(ValueError):
        xml.XmlConfig(config)
    with pytest.raises(ValueError):
        xml.to_records(b"<a/>", config)
    with pytest.raises(ValueError):
        xml.XmlRecords(config)


@pytest.mark.parametrize("config", [3, "auto", ["record"], b"{}"])
def test_a_config_that_is_no_mapping_is_a_type_error(config: object) -> None:
    with pytest.raises(TypeError, match="an XmlConfig, a Mapping or None"):
        xml.XmlConfig(config)  # type: ignore[arg-type]


def test_a_config_with_a_key_that_is_no_str_is_a_type_error() -> None:
    with pytest.raises(TypeError, match="keys are str"):
        xml.XmlConfig({1: "a"})  # type: ignore[dict-item]


@pytest.mark.parametrize("doc", [3, None, ["<a/>"], bytearray(b"<a/>")])
def test_a_document_that_is_neither_bytes_nor_str_is_a_type_error(doc: object) -> None:
    with pytest.raises(TypeError):
        xml.to_records(doc)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        xml.to_json(doc)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        xml.XmlRecords().feed(doc)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        xml.XmlPathSet(["a"]).read(doc)  # type: ignore[arg-type]


def test_a_built_config_gives_what_the_dict_gives() -> None:
    config = {"arrays": "auto", "record": "/feed/entry"}
    doc = b"<feed><entry><t>a</t></entry><entry><t>b</t></entry></feed>"
    built = xml.XmlConfig(config)
    assert xml.to_records(doc, built) == xml.to_records(doc, config)
    assert xml.XmlRecords(built).feed(doc) == xml.to_records(doc, config)[:2]
    assert xml.to_records(doc, xml.XmlConfig()) == xml.to_records(doc, None)
    assert repr(built).startswith("XmlConfig(")


@pytest.mark.parametrize(
    ("content_type", "want"),
    [
        ("application/xml", True),
        ("text/xml", True),
        ("TEXT/XML; charset=utf-8", True),
        ("application/soap+xml", True),
        ("image/svg+xml;q=1", True),
        ("application/atom+XML", True),
        (" application/xml ", True),
        ("application/json", False),
        ("text/html", False),
        ("application/xml-dtd", False),
        ("xml", False),
        ("", False),
    ],
)
def test_is_xml_media_type_reads_the_essence_of_a_content_type(
    content_type: str, want: bool
) -> None:
    assert xml.is_xml_media_type(content_type) is want


EVENT = (
    b'<Event xmlns="urn:example:event"><System><Provider Name="Security"/>'
    b"<EventID>4624</EventID></System><EventData>"
    b'<Data Name="SubjectUserName">svc</Data>'
    b'<Data Name="TargetUserName">a &amp; b</Data></EventData></Event>'
)


@pytest.mark.parametrize(
    ("path", "want"),
    [
        ("Event.System.EventID", "4624"),
        ("Event.System.Provider@Name", "Security"),
        ('Event.EventData.Data[@Name="TargetUserName"]', "a & b"),
        ("Event.EventData.Data[1]", "a & b"),
        ("Event.EventData.Data", "svc"),
        ("Event.System.Provider", ""),
        ("Event.EventData", grippo.COMPOSITE),
        ("Event.Missing", grippo.MISSING),
        ("Other.System", grippo.MISSING),
        ("Event.System.EventID.Value", grippo.MISSING),
        ("Event.System.Provider@Nope", grippo.MISSING),
        ("Event.EventData.Data[9]", grippo.MISSING),
    ],
)
def test_a_path_reads_text_or_a_marker_in_one_pass(path: str, want: object) -> None:
    paths = xml.XmlPathSet([path, "Event.System.EventID"])
    assert len(paths) == 2
    first, second = paths.read(EVENT)
    assert first == want
    assert second == "4624"
    assert paths.read(EVENT.decode()) == [first, second]


def child_paths(root: ET.Element) -> Iterator[tuple[str, ET.Element]]:
    """Each distinct path of local names below the root, its first element."""
    seen: set[str] = set()
    todo: list[tuple[str, ET.Element]] = [(local(root.tag), root)]
    while todo:
        path, node = todo.pop(0)
        if path not in seen:
            seen.add(path)
            yield path, node
        todo.extend((f"{path}.{local(c.tag)}", c) for c in node)


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def first_by_path(root: ET.Element, path: str) -> ET.Element | None:
    steps = path.split(".")
    if local(root.tag) != steps[0]:
        return None
    node = root
    for step in steps[1:]:
        match = next((c for c in node if local(c.tag) == step), None)
        if match is None:
            return None
        node = match
    return node


@pytest.mark.parametrize("file", WHOLE, ids=ids(WHOLE))
def test_a_path_set_reads_what_elementtree_finds_at_each_path(file: CorpusFile) -> None:
    checked = 0
    unread = 0
    for doc in file.records():
        try:
            doc.decode("utf-8")
            root = ET.fromstring(doc)
        except (UnicodeDecodeError, ET.ParseError, LookupError):
            unread += 1
            continue
        # The first child of each name at each step, as a path reads, and names a path can spell.
        found = [
            (path, node)
            for path, _ in child_paths(root)
            if (node := first_by_path(root, path)) is not None
            and not any(c in "[]@=:'\" " for c in path)
        ][:40]
        paths = [path for path, _ in found]
        if not paths:
            continue
        try:
            got = xml.XmlPathSet(paths).read(doc)
        except xml.XmlError:
            unread += 1
            continue
        for (path, node), read in zip(found, got, strict=True):
            if len(node):
                assert read == grippo.COMPOSITE, path
            else:
                assert read == (node.text or "").replace("\r\n", "\n"), path
            checked += 1
    assert checked or unread, file.key


def test_a_path_set_binds_prefixes_to_namespaces() -> None:
    doc = b'<p:a xmlns:p="urn:p" xmlns:q="urn:q"><p:b>one</p:b><q:b>two</q:b></p:a>'
    paths = xml.XmlPathSet(
        ["a.p:b", "a.q:b", "a.b"], prefixes={"p": "urn:p", "q": "urn:q"}
    )
    assert paths.read(doc) == ["one", "two", "one"]
    held = xml.XmlPathSet(["a.p:b"], prefixes=MappingProxyType({"p": "urn:p"}))
    assert held.read(doc) == ["one"]
    with pytest.raises(ValueError, match="prefix"):
        xml.XmlPathSet(["a.z:b"], prefixes={"p": "urn:p"})
    with pytest.raises(TypeError, match="str"):
        xml.XmlPathSet(456, prefixes={1: "urn:p"})


@pytest.mark.parametrize(
    "paths",
    [
        [""],
        ["a..b"],
        ["a.[0]"],
        ["a.b["],
        ["a.b[x]"],
        ["a@"],
        ["a@b.c"],
        ["a b"],
        ["a.b='x'"],
    ],
)
def test_a_path_that_doesnt_parse_is_a_value_error(paths: list[str]) -> None:
    with pytest.raises(ValueError):
        xml.XmlPathSet(paths)


def test_one_str_in_place_of_paths_is_a_type_error() -> None:
    with pytest.raises(TypeError):
        xml.XmlPathSet("a.b")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        xml.XmlPathSet([1])  # type: ignore[list-item]


def test_a_path_set_reads_a_document_malformed_where_a_path_goes() -> None:
    paths = xml.XmlPathSet(["a.b", "a.c"])
    assert paths.read(b"<a><b>1</b><c>2</c></a>") == ["1", "2"]
    with pytest.raises(xml.XmlError) as raised:
        paths.read(b"<a><b>1</c></a>")
    assert raised.value.kind == "malformed"


def test_an_empty_path_set_reads_nothing() -> None:
    paths = xml.XmlPathSet([])
    assert len(paths) == 0
    assert paths.read(b"<a/>") == []
    assert repr(paths) == "XmlPathSet(len=0)"


def test_a_large_document_releases_the_gil_and_a_small_one_doesnt() -> None:
    big = b"<a>" + b"<r><v>x</v></r>" * 20_000 + b"</a>"
    before = grippo._detached_calls()
    assert len(xml.to_records(big)) == 20_000
    assert grippo._detached_calls() > before
    before = grippo._detached_calls()
    xml.to_records(b"<a><r/><r/></a>")
    assert grippo._detached_calls() == before


def test_streams_fed_from_threads_neither_mix_nor_deadlock() -> None:
    doc = b"<a>" + b"".join(b"<r><i>%d</i></r>" % n for n in range(2000)) + b"</a>"
    want = xml.to_records(doc)
    results: dict[int, list[bytes]] = {}
    shared = xml.XmlRecords()

    def worker(slot: int) -> None:
        results[slot] = streamed(doc, 97)

    def feeder(chunk: bytes) -> None:
        shared.feed(chunk)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
    threads += [threading.Thread(target=feeder, args=(b"<a>",)) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
        assert not thread.is_alive()
    assert all(results[n] == want for n in range(4))


def test_a_small_feed_waiting_on_a_large_one_doesnt_deadlock_the_stream() -> None:
    shared = xml.XmlRecords()
    big = b"<a>" + b"<r><v>x</v></r>" * 200_000
    done = threading.Event()
    seen: list[int] = []

    def large() -> None:
        seen.append(len(shared.feed(big)))
        done.set()

    def small() -> None:
        while not done.is_set():
            shared.feed(b" ")

    threads = [threading.Thread(target=large)] + [
        threading.Thread(target=small) for _ in range(3)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
        assert not thread.is_alive()
    assert len(seen) == 1


def test_a_path_read_s_error_gives_no_offset() -> None:
    with pytest.raises(xml.XmlError) as caught:
        xml.XmlPathSet(["a"]).read(b"<!DOCTYPE a><a/>")
    assert (caught.value.kind, caught.value.offset) == ("malformed", None)
