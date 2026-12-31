#  Project:   grippo
#  File:      grippo-py/tests/test_package.py
#  Purpose:   The package's names, version and exceptions
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""`grippo` exports one flat list of names, its wheel's version and its exceptions."""

import ast
import importlib
import importlib.metadata
import inspect
import pickle
import subprocess
import sys
import tomllib
import warnings
from pathlib import Path

import grippo
import pytest
from grippo import (
    GrippoError,
    PanicError,
    Program,
    ProgramSet,
    Refusal,
    _formats,
    _grippo,
    _grok,
    _rows,
    _text_types,
)

MANIFEST = Path(__file__).resolve().parents[1] / "Cargo.toml"


# `import *` leaves these, which would replace the caller's own `re`, `regex` and `score`.
BY_NAME = {"re", "regex", "score"}


def test_every_public_name_is_exported() -> None:
    for name in [*grippo.__all__, *BY_NAME]:
        getattr(grippo, name)
    public = {n for n in vars(grippo) if not n.startswith("_")}
    # `check` and `pygrok` are there once a test has imported them.
    unlisted = {"TYPE_CHECKING", "sys", "check", "pygrok"}
    assert set(grippo.__all__) == public - BY_NAME - unlisted
    assert set(dir(grippo)) >= {*grippo.__all__, *BY_NAME, "__version__"}
    assert len(grippo.__all__) == len(set(grippo.__all__))
    assert "__version__" not in grippo.__all__


def test_each_name_is_the_one_a_type_checker_sees() -> None:
    source = Path(grippo.__file__).read_text(encoding="utf-8")
    seen: dict[str, object] = {}
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.ImportFrom) or not node.module.startswith("grippo"):
            continue
        home = importlib.import_module(node.module)
        for alias in node.names:
            seen[alias.name] = (
                importlib.import_module(f"grippo.{alias.name}")
                if home is grippo
                else getattr(home, alias.name)
            )
    assert set(grippo.__all__) | BY_NAME == {n for n in seen if n[0] != "_"}
    assert [name for name in seen if getattr(grippo, name) is not seen[name]] == []


def test_one_module_loads_no_other() -> None:
    script = "import sys; from grippo import re; print(*sys.modules)"
    run = subprocess.run(
        [sys.executable, "-c", script],
        stdout=subprocess.PIPE,
        encoding="utf-8",
        check=True,
    )
    loaded = {name for name in run.stdout.split() if name.startswith("grippo")}
    assert loaded == {"grippo", "grippo._grippo", "grippo.re"}


def test_the_package_lists_its_members_where_regex_is_absent() -> None:
    script = (
        "import inspect, sys; sys.modules['regex'] = None; import grippo;"
        "print(*dict(inspect.getmembers(grippo)))"
    )
    run = subprocess.run(
        [sys.executable, "-c", script],
        stdout=subprocess.PIPE,
        encoding="utf-8",
        check=True,
    )
    assert BY_NAME - {*run.stdout.split()} == {"regex"}


@pytest.mark.parametrize(
    ("features", "warned"),
    [
        ("cpu:type:x86,ven0000fam0006mod001A:feature:,0000,0081,0093,\n", 1),
        ("cpu:type:x86,ven0002fam0019mod0021:feature:,0081,0125,0128,\n", 0),
        ("cpu:type:aarch64:feature:,0000,0001,0003,\n", 0),
        (None, 0),
    ],
    ids=["x86 without AVX2", "x86 with it", "arm64", "no such file"],
)
def test_a_cpu_the_wheel_cannot_run_on_is_named(
    features: str | None, warned: int, tmp_path: Path
) -> None:
    listing = tmp_path / "modalias"
    if features is not None:
        listing.write_text(features, encoding="ascii")
    with warnings.catch_warnings(record=True) as said:
        warnings.simplefilter("always")
        grippo._warn_without_avx2(str(listing))
    assert [each.category for each in said] == [RuntimeWarning] * warned


def test_the_avx2_warning_names_the_line_that_imports_grippo(tmp_path: Path) -> None:
    listing = tmp_path / "modalias"
    listing.write_text("cpu:type:x86,ven0000:feature:,0000,0081,\n", encoding="ascii")
    init = Path(grippo.__file__).read_text(encoding="utf-8")
    # The package's own start, run on a CPU without AVX2.
    start = init[: init.index("# The musl wheel")]
    probe = f"{start}_warn_without_avx2({str(listing)!r})\n"
    (tmp_path / "probe.py").write_text(probe, encoding="utf-8")
    caller = tmp_path / "caller.py"
    caller.write_text("\nimport probe\n", encoding="utf-8")
    done = subprocess.run(
        [sys.executable, str(caller)],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )
    assert f"{caller}:2: RuntimeWarning" in done.stderr


def test_a_name_grippo_lacks_is_an_attribute_error() -> None:
    with pytest.raises(AttributeError, match="has no attribute 'nope'"):
        _ = grippo.nope


def test_the_version_is_the_wheels() -> None:
    assert grippo.__version__ == importlib.metadata.version("grippo")


def test_the_wheel_carries_its_licence_and_that_of_each_part_copied_in() -> None:
    root = Path(__file__).parents[2]
    package = root / "grippo-py"
    # The package's LICENSE is a link, so the root's text is what the wheel has to hold.
    texts = [root / "LICENSE", package / "NOTICE", *(package / "LICENSES").iterdir()]
    carried = {
        path.name: path.read_text(encoding="utf-8")
        for path in importlib.metadata.files("grippo") or []
        if ".dist-info/licenses/" in path.as_posix()
    }
    assert carried == {path.name: path.read_text(encoding="utf-8") for path in texts}
    for path in (root / "crates/grippo/LICENSES").iterdir():
        assert carried[path.name] == path.read_text(encoding="utf-8")
    crate = tomllib.loads(MANIFEST.read_text(encoding="utf-8"))["package"]["version"]
    # The wheel writes a prerelease such as 1.2.0-beta.1 as 1.2.0b1.
    assert grippo.__version__.startswith(crate.split("-")[0])


def test_every_grippo_error_is_an_exception() -> None:
    assert issubclass(GrippoError, Exception)
    for error in (PanicError, Refusal):
        assert issubclass(error, GrippoError)
        assert error.__module__ == "grippo"
        assert getattr(grippo, error.__name__) is error


def test_a_refusal_keeps_its_parts_through_pickle() -> None:
    with pytest.raises(GrippoError) as caught:
        Program.compile("a < b")
    ((_, listed),) = ProgramSet.compile(["x == 1", "a < b"]).refused()
    for refusal in (caught.value, listed):
        assert isinstance(refusal, Refusal)
        copy = pickle.loads(pickle.dumps(refusal))  # noqa: S301
        assert type(copy) is Refusal
        parts = (copy.why, copy.span, copy.error_class, copy.index)
        assert parts == (refusal.why, refusal.span, refusal.error_class, refusal.index)
        assert str(copy) == str(refusal)
    assert (caught.value.index, listed.index) == (None, 1)


def test_a_panic_raises_panic_error() -> None:
    panic = getattr(_grippo, "_panic", None)
    if panic is None:
        pytest.skip("a release build has no panic hook")
    with pytest.raises(PanicError, match="^grippo test panic$"):
        panic("grippo test panic")


def made_rows() -> list[tuple]:
    """Return one of each named tuple the binding makes."""
    email = grippo.Scrubber()
    secret = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    cycle: dict[str, object] = {}
    cycle["a"] = cycle
    agents = {
        "user_agent_parsers": [{"regex": r"(Firefox)/(\d+)"}],
        "os_parsers": [{"regex": r"(Firefox)"}],
        "device_parsers": [{"regex": r"(Firefox)"}],
    }
    agent = _grippo.UaParser(agents).parse("Firefox/120")
    prometheus = _grippo.PrometheusReader()
    prometheus.line("# TYPE up gauge")
    with pytest.raises(Refusal) as refused:
        _grippo.check("a ==")
    expanded = _grippo.expand("%{WORD:user}")
    return [
        email.scrub_text("mail ann@example.com")[1].counts()[0],
        email.scrub_value(cycle)[1].stand_ins()[0],
        grippo.Scrubber(except_fields=["a..b"], strict=False).skipped()[-1],
        grippo.known_rules()[0],
        email.find(f"token {secret} end")[0],
        refused.value.diags[0],
        _grippo.check("a == 1"),
        _grippo.json_read_keys('{"a":1}')[0],
        _grippo.json_repeated_key('{"a":1,"a":2}'),
        prometheus.sample("up 1"),
        _grippo.convert_parse_ip("10.1.2.3"),
        _grippo.domain_split("a.b.com"),
        _grippo.uri_split("http://a/b"),
        _grippo.uri_java_parts("http://a/b"),
        _grippo.windows_normalized("a.exe b")[0],
        agent,
        agent.user_agent,
        agent.os,
        agent.device,
        expanded,
        expanded.captures[0],
        _grippo.ParsePlan("ndjson").parse_traced('{"a":1}')[1][0],
    ]


def test_each_named_tuple_the_binding_makes_has_every_field() -> None:
    rows = made_rows()
    assert [row for row in rows if type(row) is tuple] == []
    for row in rows:
        assert len(row) == len(type(row)._fields), type(row)
    classes = {
        each
        for module in (_formats, _grok, _rows, _text_types)
        for _, each in inspect.getmembers(module, inspect.isclass)
        if issubclass(each, tuple)
    }
    assert classes == {type(row) for row in rows}


def test_an_import_hook_may_call_back_into_the_binding() -> None:
    code = """
import builtins, grippo, ipaddress
from grippo import _grippo

real, calls, inside = builtins.__import__, [], False

def hooked(name, *args, **kwargs):
    global inside
    if not inside:
        inside = True
        for call in USES:
            call()
        calls.append(name)
        inside = False
    return real(name, *args, **kwargs)

def refused():
    try:
        _grippo.format_parser("ndjson").parse("{")
    except grippo.ParseError:
        pass

USES = [
    _grippo.known_rules,
    refused,
    lambda: grippo.read_path('{"a":1}', ("b",)),
    lambda: grippo.PathSet(["a"]).read_mapping(__import__("collections").ChainMap({"a": 1})),
    lambda: _grippo.IpNetwork.parse("10.0.0.0/8").contains(ipaddress.ip_address("10.1.2.3")),
]
builtins.__import__ = hooked
for call in USES:
    call()
builtins.__import__ = real
print(bool(calls))
"""
    done = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )
    assert (done.returncode, done.stdout, done.stderr) == (0, "True\n", ""), done.stderr
