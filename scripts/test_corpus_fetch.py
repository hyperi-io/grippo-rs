"""Tests for corpus_fetch: reading a member of an archive and the lines a row keeps."""

import gzip
import io
import json
import tarfile
import zipfile

import corpus_fetch
import pytest


def row(keep: str, **more: str) -> dict:
    return {"path": "a.log", "keep": keep, **more}


def tgz(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def zipped(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return out.getvalue()


@pytest.mark.parametrize("pack", [tgz, zipped])
def test_a_member_pattern_joins_the_files_it_matches_by_name(pack) -> None:
    archive = pack({"log/b.gz": gzip.compress(b"2\n"), "log/a": b"1\n", "x": b"no\n"})

    assert corpus_fetch.kept(archive, row("all", member="log/*")) == b"1\n2\n"
    with pytest.raises(SystemExit, match="no member matches 'none'"):
        corpus_fetch.members(archive, "none")


def test_a_range_over_one_zip_member_reads_it_with_no_directory() -> None:
    archive = zipped({"first": b"a\n", "second": b"b\n" * 50})
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        start = z.getinfo("second").header_offset
        end = z.start_dir
    cut = row("all", member="second", range=f"{start}-{end - 1}")

    assert corpus_fetch.kept(archive[start:end], cut) == b"b\n" * 50


def test_the_head_of_a_tgz_gives_the_files_it_holds_whole() -> None:
    noise = bytes(i * 7919 % 251 for i in range(200_000))
    archive = tgz({"whole": b"kept\n", "cut": noise})

    assert corpus_fetch.members(archive[: len(archive) // 2], "*") == b"kept\n"


def test_a_gzip_of_several_members_is_read_to_its_end() -> None:
    parts = gzip.compress(b"one") + gzip.compress(b"two")

    assert corpus_fetch.unpacked(parts) == b"onetwo"
    assert corpus_fetch.unpacked(b"plain") == b"plain"


def test_a_range_that_ends_inside_a_line_loses_that_line() -> None:
    cut = row("extract log-lines", range="0-9")

    assert corpus_fetch.kept(b"one\ntwo\nthr", cut) == b"one\ntwo\n"


@pytest.mark.parametrize(
    ("keep", "data", "want"),
    [
        ("log-lines", b"b\na\nb\n", b"b\na\nb\n"),
        ("json-array", b'[{"n": 1}, [], {"n": 1}]', b'{"n":1}\n[]\n{"n":1}\n'),
        ("find '[a-z]+'", b"b\0a\0b", b"b\na\nb\n"),
        ("lines", b"b\na\nb\n", b"b\na\n"),
        ("shell-lines", b"b\na\nb\n", b"b\na\n"),
        ("shell-lines", b"cc -c \\\n  a.c\nld\n", b"cc -c a.c\nld\n"),
        ("rst-json", b'One::\n\n  {"a":\n   1}\nTwo\n  no\n', b'{"a":1}\n'),
        ("lines match ^b", b"ab\nba\n", b"ba\n"),
    ],
)
def test_a_log_keeps_its_repeats_and_a_set_of_patterns_drops_them(
    keep: str, data: bytes, want: bytes
) -> None:
    assert corpus_fetch.kept(data, row(f"extract {keep}")) == want


@pytest.mark.parametrize(("most", "step"), [(4, 3), (5, 2), (10, 1), (99, 1)])
def test_spread_takes_lines_evenly_from_the_first(most: int, step: int) -> None:
    lines = ["same"] * 5 + [f"line {n}" for n in range(5)]
    data = "\r\n".join([*lines, ""]).encode()

    got = corpus_fetch.kept(data, row(f"extract log-lines spread {most}"))

    assert got.decode().splitlines() == lines[::step]


def test_a_log_line_is_cut_at_a_newline_alone_and_keeps_its_bytes() -> None:
    data = b"a\x0bb\xff\nc\xc2\x85d\n"

    assert corpus_fetch.kept(data, row("extract log-lines")) == data


def test_grep_keeps_the_same_lines_when_it_runs_before_the_split() -> None:
    data = b"no\rkey 1\nkey 1\nno\nkey 2"

    assert corpus_fetch.kept(data, row("extract lines grep key")) == b"key 1\nkey 2\n"


def test_splunk_events_are_the_one_line_records_as_logged() -> None:
    events = [{"result": {"_raw": raw}} for raw in ("one\n", "two\nthree")]
    data = "\n".join(map(json.dumps, [*events, {"preview": True}])).encode()

    assert corpus_fetch.kept(data, row("extract splunk-raw")) == b"one\n"


def test_find_takes_each_match_out_of_binary_data() -> None:
    data = b"\x01Aug 20 fw : %ASA-4-106023: Deny udp\x00\x02%ASA-6-302013: Built\n"
    keep = r"extract find '%ASA-\d-\d{6}: [\x20-\x7e]+' match Deny spread 9"

    assert corpus_fetch.kept(data, row(keep)) == b"%ASA-4-106023: Deny udp\n"


def test_a_cut_of_another_size_than_its_row_says_stops_the_fetch() -> None:
    assert corpus_fetch.checked(b"one\n", row("all")) == b"one\n"
    assert corpus_fetch.checked(b"one\n", row("all") | {"bytes": 4}) == b"one\n"
    with pytest.raises(SystemExit, match="keeps 4 bytes, manifest 9"):
        corpus_fetch.checked(b"one\n", row("all") | {"bytes": 9})
