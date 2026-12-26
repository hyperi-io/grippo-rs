"""Tests for regex_jobs: what is read from a package, and what each pattern counts as."""

import http.server
import io
import tarfile
import threading
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import regex_jobs

RUST = r"""
// Regex::new("in a comment")
/* Regex::new("in a block comment") */
/// Regex::new("in a doc comment")
fn f<'a>(x: &'a str) {
    let _ = Regex::new(r"\d+\.\d+");
    let _ = regex::bytes::RegexBuilder::new("a\\s\"b");
    let _ = RegexSet::new(&[r#"x"y"#, "z"]);
    let _ = regex!(r"mac");
    let _ = regex_is_match!(r"tested", "https://example.com");
    let _ = Regex::new(&format!("{x}"));
    let s = "Regex::new(\"inside a string\")";
    let c = '"';
}
#[cfg(test)]
mod tests {
    fn g() { Regex::new("only in a test"); let b = "}"; }
}
use semver::{Version, VersionReq};
"""

PYTHON = """
import re as _re
from re import sub as swap
import ipaddress
PART = r"\\d+"
A = _re.compile(PART + r"\\.x")
swap(pattern=r"\\s+", repl=" ", string="")
_re.match(build(), "x")
other.compile("not a regex")
ipaddress.ip_address("1.2.3.4")
def later():
    return _re.compile(WORD)
WORD = r"first"
_re.compile(WORD)
WORD = r"second"
_re.compile(WORD)
WORD = build()
_re.compile(WORD)
"""

JAVASCRIPT = r"""
// const a = /in a comment/;
/* /in a block/ */
import semver from "semver";
const ms = require('ms');
const a = /[/]\d+/g, b = 4 / 2 / 1;
if (x) return /^y$/.test(z);
const c = new RegExp("\\s+$", "i");
const d = `${a.replace(/in template/, "")} / not one`;
const e = "/not one either/";
const f = new RegExp(built);
const h = RegExp("(" + built + ")");
new URL(href);
const g = <div>text</div>;
"""


@pytest.mark.parametrize(
    ("lang", "text", "patterns", "uses", "built"),
    [
        (
            "rust",
            RUST,
            [r"\d+\.\d+", 'a\\s"b', 'x"y', "z", "mac", "tested"],
            {"semver::Version", "semver::VersionReq"},
            1,
        ),
        (
            "python",
            PYTHON,
            [r"\d+\.x", r"\s+", "first", "second"],
            {"ipaddress.ip_address"},
            3,
        ),
        (
            "javascript",
            JAVASCRIPT,
            [r"[/]\d+", "^y$", r"\s+$", "in template"],
            {"semver", "ms", "new URL"},
            2,
        ),
    ],
)
def test_reader_takes_literals_and_leaves_the_rest(
    lang: str, text: str, patterns: list[str], uses: set[str], built: int
) -> None:
    found, used, unread = regex_jobs.READERS[lang](text)

    assert sorted(found) == sorted(patterns)
    assert uses <= used
    assert unread == built


@pytest.mark.parametrize(
    ("lang", "text", "patterns"),
    [
        ("python", 'P = "^"\nP += r"\\d$"\nre.compile(P)', []),
        ("python", 'P: str = r"\\d+"\nre.compile(P)', [r"\d+"]),
        ("python", 'p = "abc"\ndef g(p):\n    re.compile(p)', []),
        ("python", 'p = "abc"\nf = lambda p: re.compile(p)', []),
        ("python", r're.compile("[ \n\t]+")', [r"[ \n\t]+"]),
        ("python", 're.sub("a\\n b", "", s, flags=re.I | re.X)', ["a\n b"]),
        ("python", 're.compile("(?ix)a\\n b")', ["(?ix)a\n b"]),
        (
            "rust",
            'regex_switch!("s", r"\\d+" => ["n"], "a"i => f("b"),)',
            [r"\d+", "a"],
        ),
        *(
            (
                "rust",
                f'#[cfg({test})]\n{between}mod t {{ fn a() {{ regex!("x") }} }}',
                [],
            )
            for test, between in (
                ("test", "#[allow(clippy::unwrap_used)]\n"),
                ("test", "pub(crate) "),
                ('all(test, feature = "std")', ""),
            )
        ),
        ("javascript", "const e = <p><A x={y} /><B z={w} /></p>;", []),
        ("javascript", "a = b.replace(/x>/g, '')", ["x>"]),
    ],
)
def test_reader_follows_each_form(lang: str, text: str, patterns: list[str]) -> None:
    given = f"import re\n{text}" if lang == "python" else text
    jsx = [True] if lang == "javascript" else []

    assert regex_jobs.READERS[lang](given, *jsx)[0] == patterns


def test_nested_use_groups_are_spelt_out() -> None:
    text = "use a::{b::{c, d as e}, f, self};\nuse g::{h::i};\nuse x}};"

    found = regex_jobs.rust_uses(text)

    assert {"a::b::c", "a::b::d", "a::f", "a::self", "g::h::i"} <= found


class Faulty(http.server.BaseHTTPRequestHandler):
    """A registry that drops a body halfway, or has no such file."""

    def do_GET(self) -> None:
        self.send_response(404 if "gone" in self.path else 200)
        self.send_header("Content-Length", "10")
        self.end_headers()
        self.wfile.write(b"short")

    def log_message(self, *rest: object) -> None:
        """Print nothing."""


@pytest.mark.parametrize(
    ("name", "status", "cached"),
    [("cut", "not fetched", False), ("gone", "not read", True)],
)
def test_only_a_file_that_is_gone_is_cached_as_unread(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    status: str,
    cached: bool,
) -> None:
    server = http.server.HTTPServer(("127.0.0.1", 0), Faulty)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{server.server_port}"
    package = regex_jobs.Package("rust", "top", 1, name, "1.0.0", "2026-01-01")
    urlopen = urllib.request.urlopen

    def local(request: urllib.request.Request, timeout: float) -> object:
        return urlopen(f"{address}/{name}", timeout=timeout)

    monkeypatch.setattr(urllib.request, "urlopen", local)
    monkeypatch.setattr(regex_jobs.time, "sleep", lambda _: None)
    try:
        held = regex_jobs.read_package((package, tmp_path))
    finally:
        server.shutdown()
        server.server_close()

    assert held["status"].startswith(status)
    assert any(tmp_path.rglob("*.json")) is cached


def test_no_table_is_written_while_a_package_is_not_fetched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package = regex_jobs.Package("rust", "top", 1, "a", "1.0.0", "2026-01-01")
    monkeypatch.setattr(regex_jobs, "load_sample", lambda: [package])
    monkeypatch.setattr(regex_jobs, "OUTPUT", tmp_path / "out.tsv")
    monkeypatch.setattr(regex_jobs, "ProcessPoolExecutor", ThreadPoolExecutor)
    monkeypatch.setattr(regex_jobs, "read_package", lambda _: {"status": "not fetched"})

    with pytest.raises(SystemExit, match="1 packages weren't fetched"):
        regex_jobs.main(["--cache", str(tmp_path)])

    assert not (tmp_path / "out.tsv").exists()


@pytest.mark.parametrize("lang", regex_jobs.LANGS)
@pytest.mark.parametrize(
    "text",
    [
        "",
        "\x00",
        '"never closed',
        '"' + "\\\n" * 40,
        "'" + "\\\n" * 40,
        "/* never closed",
        "`${",
        "def f(:",
        'r#"',
        "}}}",
    ],
)
def test_reader_survives_broken_source(lang: str, text: str) -> None:
    patterns, _, _ = regex_jobs.READERS[lang](text)

    assert patterns == []


@pytest.mark.parametrize(
    ("path", "why"),
    [
        ("src/lib.rs", None),
        ("pkg/core.py", None),
        ("tests/a.rs", "test"),
        ("pkg/test_core.py", "test"),
        ("lib/a.spec.ts", "test"),
        ("pkg/_vendor/six.py", "vendored"),
        ("node_modules/x/index.js", "vendored"),
        ("examples/demo.rs", "example"),
        ("dist/a.min.js", "generated"),
        ("index.d.ts", "types"),
        ("src/testament.rs", None),
    ],
)
def test_files_left_out_by_path(path: str, why: str | None) -> None:
    assert regex_jobs.skip_path(path) == why


@pytest.mark.parametrize(
    ("data", "lang", "expected"),
    [
        (b"// @generated by a tool\nfn a() {}", "rust", True),
        (b"# Code generated by protoc. DO NOT EDIT.\n", "python", True),
        (b"var a=1;" * 1000, "javascript", True),
        (b"var a = 1;\n" * 1000, "javascript", False),
        (b"x = 1\n", "python", False),
    ],
)
def test_generated_files_are_recognised(data: bytes, lang: str, expected: bool) -> None:
    assert regex_jobs.generated(data, lang) is expected


def tarball(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def wheel(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return out.getvalue()


@pytest.mark.parametrize(
    ("body", "is_wheel"),
    [
        (
            tarball(
                {
                    "p-1/src/a.py": b"import re\nre.compile('kept')",
                    "p-1/tests/b.py": b"import re\nre.compile('test')",
                    "p-1/README": b"re.compile('not source')",
                    "p-1/big.py": b"#" * (regex_jobs.FILE_CAP + 1),
                }
            ),
            False,
        ),
        (
            wheel(
                {
                    "tests_of_mine/a.py": b"import re\nre.compile('kept')",
                    "tests/b.py": b"import re\nre.compile('test')",
                }
            ),
            True,
        ),
    ],
)
def test_archive_is_read_in_memory(body: bytes, is_wheel: bool) -> None:
    held = regex_jobs.extract(body, "python", is_wheel)

    assert held["patterns"] == ["kept"]
    assert held["files"] == 1


@pytest.mark.parametrize(
    ("pattern", "job"),
    [
        (r"\x1b\[[0-9;]*m", "strip colour codes"),
        (r"^[\w.+-]+@[\w-]+\.[a-z]{2,}$", "email address"),
        (r"\s+", "white space clean-up"),
        (r"^[A-Za-z_][A-Za-z0-9_]*$", "identifier check"),
        (r"([a-z0-9])([A-Z])", "split names into words"),
        (r"\$\{([^}]+)\}", "${NAME} references"),
        (r"^(\d+)\.(\d+)\.(\d+)", "version number"),
        (r"^(\d+)\s*([KMGT]i?B)$", "size such as 10MB"),
        (r"^#(?:[0-9a-fA-F]{3}){1,2}$", "hex colour"),
        (r"(\d{1,3}\.){3}\d{1,3}", "IP address"),
        (r"\d{4}-\d{2}-\d{2}", "date and time"),
        (r"^-?\d+$", "number"),
        (r"^https?://", "URL"),
        (r"[0-9a-f]{8}-[0-9a-f]{4}", "UUID"),
        (r'"([^"\\]*)"', "quoted string"),
        (r"(\w+)=(\S+)", "key and value"),
        (r"[^/]+/", "path"),
        (r"^[a-z0-9-]+\.example\.com$", "host name"),
        (r"Mozilla/5\.0", "user agent"),
        (r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", "MAC address"),
    ],
)
def test_a_pattern_is_named_by_its_job(pattern: str, job: str) -> None:
    assert job in regex_jobs.jobs_of(pattern)


@pytest.mark.parametrize("pattern", ["", "abc", "^foo$", "[abc]", r"\b", ".*", "a|b"])
def test_a_plain_pattern_has_no_job(pattern: str) -> None:
    assert regex_jobs.jobs_of(pattern) == set()


@pytest.mark.parametrize(
    ("lang", "use", "job"),
    [
        ("rust", "semver::Version::parse", "version number"),
        ("rust", "url::Url", "URL"),
        ("python", "packaging.version.Version", "version number"),
        ("python", "uuid.UUID", "UUID"),
        ("javascript", "lodash/camelCase", "split names into words"),
        ("javascript", "node:querystring", "key and value"),
    ],
)
def test_a_package_use_counts_the_job(lang: str, use: str, job: str) -> None:
    assert job in regex_jobs.package_jobs(lang, [use])


@pytest.mark.parametrize(
    ("lang", "use"),
    [("rust", "semverish::Version"), ("python", "uuid.uuid4"), ("javascript", "msw")],
)
def test_a_near_name_counts_nothing(lang: str, use: str) -> None:
    assert regex_jobs.package_jobs(lang, [use]) == set()


@pytest.mark.parametrize(
    ("hits", "total", "low", "high"),
    [
        (0, 0, 0.0, 1.0),
        (0, 200, 0.0, 0.0188),
        (40, 40, 0.9124, 1.0),
        (32, 40, 0.652, 0.895),
    ],
)
def test_wilson_range(hits: int, total: int, low: float, high: float) -> None:
    assert regex_jobs.wilson(hits, total) == pytest.approx((low, high), abs=0.001)


def test_draw_is_stable_when_the_pool_grows() -> None:
    pool = [("rust", f"p{n}", f"x{n}") for n in range(100)]
    first = regex_jobs.draw(pool, "job", 10)

    grown = regex_jobs.draw([*pool, ("rust", "new", "y")], "job", 10)

    assert len(set(first) & set(grown)) >= 9


@pytest.mark.parametrize(
    ("job", "right", "read", "expected"),
    [
        ("URL", 32, 40, "measured"),
        ("URL", 31, 40, "not measured"),
        ("URL", 30, 39, "unread"),
        ("natural sort", 0, 0, "packages only"),
        ("message to template", 0, 0, "not measured"),
    ],
)
def test_a_job_under_the_bar_is_not_measured(
    job: str, right: int, read: int, expected: str
) -> None:
    score = regex_jobs.Error(
        right=right, read=read, drawn=40 if read else 0, missed=0, unnamed=0
    )

    assert score.status(job) == expected


@pytest.mark.parametrize(
    ("name", "verdict", "taken"),
    [
        ("URL", "y", True),
        ("URL", "n", True),
        ("URL", "Y", False),
        ("URL", "", False),
        ("URLs", "y", False),
        ("unnamed", "none", True),
        ("unnamed", "path;URL", True),
        ("unnamed", "paths", False),
        ("unnamed", "path;none", False),
        ("unnamed", "", False),
    ],
)
def test_a_verdict_is_one_the_survey_counts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    verdict: str,
    taken: bool,
) -> None:
    path = tmp_path / "verdicts.tsv"
    columns = ("set", "lang", "verdict", "pattern")
    regex_jobs.write_tsv(path, columns, [(name, "rust", verdict, "a+")])
    monkeypatch.setattr(regex_jobs, "VERDICTS", path)

    if taken:
        assert regex_jobs.verdicts() == {(name, "rust", "a+"): verdict}
    else:
        with pytest.raises(ValueError, match="has the verdict"):
            regex_jobs.verdicts()


def test_the_committed_verdicts_are_ones_the_survey_counts() -> None:
    assert regex_jobs.verdicts()
