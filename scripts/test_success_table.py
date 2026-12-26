# Project:   grippo
# File:      scripts/test_success_table.py
# Purpose:   Tests for the parts of success_table.py that read what the benches print
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Run with `python3 -m pytest scripts/test_success_table.py`."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
import success_table as st

# One line of `cargo bench -p grippo-bench --bench app -- --default-tool=perf
# --output-format=json "*loader::flat15_count"`, as Gungraun 0.20.1 printed it.
GUNGRAUN_LINE = r"""{"baselines":[null,null],"benchmark_exe":"/cache/app-2a1e3c48761fb8f3","benchmark_file":"crates/grippo-bench/benches/app.rs","description":"(setup_w1(\"flat15-count\"))","duration_ns":456111822,"function_name":"loader","group":"app","id":"flat15_count","kind":"LibraryBenchmark","module_path":"app::app::loader","output_dir":"/projects/target/gungraun/grippo-bench/app/app/loader.flat15_count","package_dir":"crates/grippo-bench","profiles":[{"data":{"parts":[{"metrics":{"branch-misses:u":{"values":{"new":{"event_runtime":331297581,"pcnt_running":100.0,"value":669723}}},"cache-misses:u":{"values":{"new":{"event_runtime":331297581,"pcnt_running":100.0,"value":1277383}}},"cpu-clock:u":{"values":{"new":{"event_runtime":331297581,"pcnt_running":100.0,"unit":"ms","value":331.325281}}},"cycles:u":{"values":{"new":{"event_runtime":331297581,"pcnt_running":100.0,"value":1055430438}}},"instructions:u":{"values":{"new":{"event_runtime":331297581,"pcnt_running":100.0,"value":2759510219}}},"task-clock:u":{"values":{"new":{"event_runtime":331297581,"pcnt_running":100.0,"unit":"ms","value":331.297581}}}},"tool_run":{"new":{"command":"perf stat","part":1,"pid":3398982}}}]},"duration_ns":456090111,"process_ns":455849510,"started_at":"2026-12-11T07:00:17.74563667Z","tool":"Perf"}],"project_root":"/projects/offload/success-table","started_at":"2026-12-11T07:00:17.7456254Z","version":"7"}"""
# The key that line's arm has in the N inventory_n returns.
KEY = "loader::flat15_count"

# The header and three rows of a vs_crates `check` listing: rule, engine, set, lines,
# mean bytes, took the same, wrote the same fields, then grippo's tier.
CHECK_LISTING = (
    "rule\tengine\tset\tlines\tmean_bytes\ttook_same\tfields_same\tnote\n"
    "syslog\tgrippo\thit\t114\t123\t114\t114\tField\n"
    "syslog\tregex\thit\t114\t123\t114\t114\t\n"
    "kv\tgrippo\tearly_miss\t60\t300\t60\t60\tRegex\n"
)

# What cargo printed for a ported example that needs a type 0.4.0 lacks.
COMPILE_FAILURE = """
   Checking grippo-testkit v0.1.0
error[E0432]: unresolved import `grippo::ip::IpSet`
  --> crates/grippo/examples/instr_ipset.rs:36:5
   |
36 | use grippo::ip::IpSet;
   |     ^^^^^^^^^^^^-----
"""


def test_gungraun_rows_reads_a_perf_summary() -> None:
    lines = [GUNGRAUN_LINE, "Gungraun result: Ok."]

    got = st.gungraun_rows(lines, {KEY: 200_000})

    assert list(got) == ["W1/flat15-count"]
    row = got["W1/flat15-count"]
    assert row.warm == pytest.approx(2_759_510_219 / 200_000)
    assert row.n == 200_000


@pytest.mark.parametrize(
    ("event", "unit", "value", "want_ns"),
    [
        ("task-clock:u", "ms", 331.297581, 331.297581e6 / 200_000),
        ("task-clock:u", "s", 2.5, 2.5e9 / 200_000),
        ("task-clock", "ms", 331.297581, 331.297581e6 / 200_000),
        ("task-clock:u", "fortnights", 1.0, None),
    ],
)
def test_gungraun_rows_reads_cpu_time_in_the_unit_it_is_given(
    event: str, unit: str, value: float, want_ns: float | None
) -> None:
    summary = json.loads(GUNGRAUN_LINE)
    metrics = summary["profiles"][0]["data"]["parts"][0]["metrics"]
    clock = metrics.pop("task-clock:u")
    clock["values"]["new"].update(unit=unit, value=value)
    metrics[event] = clock

    got = st.gungraun_rows([json.dumps(summary)], {KEY: 200_000})

    assert got["W1/flat15-count"].cpu_ns == pytest.approx(want_ns)


def test_gungraun_rows_reads_the_event_name_of_a_hybrid_cpu() -> None:
    summary = json.loads(GUNGRAUN_LINE)
    metrics = summary["profiles"][0]["data"]["parts"][0]["metrics"]
    metrics["cpu_core/instructions/u"] = metrics.pop("instructions:u")

    got = st.gungraun_rows([json.dumps(summary)], {KEY: 200_000})

    assert got["W1/flat15-count"].warm == pytest.approx(2_759_510_219 / 200_000)


def test_gungraun_rows_without_instructions_says_what_it_saw() -> None:
    summary = json.loads(GUNGRAUN_LINE)
    metrics = summary["profiles"][0]["data"]["parts"][0]["metrics"]
    del metrics["instructions:u"]

    got = st.gungraun_rows([json.dumps(summary)], {KEY: 1})

    assert got["W1/flat15-count"].warm is None
    assert "no instructions event, only branch-misses:u, cache-misses:u" in (
        got["W1/flat15-count"].why
    )


def test_inventory_n_keys_each_arm_by_function_and_id(tmp_path: Path) -> None:
    inventory = tmp_path / "instr-inventory.jsonl"
    lines = [
        {"id": "W1/flat15_count", "n": 900_000, "bench_key": f"instr::app::{KEY}"},
        {"id": "W7/compile", "n": 5, "bench_key": "instr::app::compile::compile"},
    ]
    inventory.write_text(
        "".join(f"BENCH_ROW {json.dumps(line)}\n" for line in lines), encoding="utf-8"
    )

    found = st.inventory_n(inventory)

    assert found == {KEY: 900_000, "compile::compile": 5}
    assert st.inventory_n(tmp_path / "missing.jsonl") == {}


def test_gungraun_rows_without_an_inventory_row_says_so() -> None:
    got = st.gungraun_rows([GUNGRAUN_LINE], {})

    assert got["W1/flat15-count"].warm is None
    assert got["W1/flat15-count"].why == f"no inventory row for {KEY}"


def test_the_instr_bench_has_a_workload_for_every_function() -> None:
    main = SCRIPTS.parent / "crates/grippo-bench/benches/instr/main.rs"
    found = set(
        re.findall(
            r"^fn (\w+)\(arm: Case\)", main.read_text(encoding="utf-8"), re.MULTILINE
        )
    )

    assert found == set(st.WORKLOADS)


def test_reason_picks_the_error_line_and_the_one_after() -> None:
    assert st.reason(COMPILE_FAILURE).startswith(
        "error[E0432]: unresolved import `grippo::ip::IpSet` --> crates/grippo/"
    )
    assert st.reason("") == "no output"
    panic = "thread 'main' panicked at src/a.rs:1:2:\nno arm x"
    assert st.reason(panic) == "thread 'main' panicked at src/a.rs:1:2: no arm x"


def test_failure_reads_the_stderr_of_a_failed_command() -> None:
    stop = subprocess.CalledProcessError(
        101, ["cargo"], output="", stderr=COMPILE_FAILURE
    )

    assert st.failure(stop).startswith("error[E0432]")
    assert st.failure(SystemExit("perf gave no count")) == "perf gave no count"


def test_a_check_that_found_a_difference_fails_its_part(tmp_path: Path) -> None:
    exe = tmp_path / "vs_crates"
    exe.write_text("#!/bin/sh\necho 'kv regex hit DIFF'\nexit 1\n", encoding="utf-8")
    exe.chmod(0o755)

    with pytest.raises(subprocess.CalledProcessError) as stop:
        st.check_listing(exe)

    assert st.failure(stop.value) == "kv regex hit DIFF"


def test_parse_check_keeps_only_grippo_rows_with_a_tier() -> None:
    assert st.parse_check(CHECK_LISTING) == {
        "vs_crates/syslog.grippo.hit": "Field",
        "vs_crates/kv.grippo.early_miss": "Regex",
    }


@pytest.mark.parametrize(
    ("before", "after", "want"),
    [
        (100.0, 110.0, 10.0),
        (100.0, 90.0, -10.0),
        (100.0, 100.0, 0.0),
        (0.0, 5.0, None),
        (None, 5.0, None),
        (5.0, None, None),
    ],
)
def test_delta(before: float | None, after: float | None, want: float | None) -> None:
    assert st.delta(before, after) == want


def test_two_counts_over_different_iterations_show_no_change() -> None:
    was, now = st.Reading(warm=100.0, n=10), st.Reading(warm=90.0, n=20)
    rows = st.compared({"instr_ua/os": was}, {"instr_ua/os": now})

    assert rows[0].cells()[2:5] == ("100.0", "90.0", "")
    assert "1 ran another count of iterations" in st.page(rows, ("1", "2"), {}, "")


def test_alternatives_picks_the_cheapest_other_engine() -> None:
    rows = {
        "vs_crates/syslog.grippo.hit": st.Reading(warm=100.0),
        "vs_crates/syslog.regex.hit": st.Reading(warm=240.0),
        "vs_crates/syslog.regex_reuse.hit": st.Reading(warm=230.0),
        "vs_crates/syslog.grok_crate.hit": st.Reading(warm=160.0),
        "vs_crates/syslog.regex_reuse.late_miss": st.Reading(warm=None, why="x"),
        "instr_csv/grippo": st.Reading(warm=1.0),
        "instr_csv/csv": st.Reading(warm=3.0),
        "instr_protobuf/grippo": st.Reading(warm=9.0),
        "instr_protobuf/decode": st.Reading(warm=2.0),
        "instr_protobuf/prost-reflect": st.Reading(warm=12.0),
        "instr_scrub/text-plain": st.Reading(warm=7.0),
    }

    found = st.alternatives(rows)

    assert found == {
        "vs_crates/syslog.grippo.hit": ("syslog.grok_crate.hit", 160.0),
        "instr_csv/grippo": ("csv", 3.0),
        "instr_protobuf/grippo": ("prost-reflect", 12.0),
    }


@pytest.mark.parametrize(
    ("source", "groups"),
    [
        (
            "instr_ua",
            {
                "grippo/device": ["grippo/device", "ua_parser/device"],
                "grippo/os": ["grippo/os", "ua_parser/os"],
            },
        ),
        (
            "instr_time",
            {
                "clf/grippo-clf": ["clf/hand", "clf/grippo-clf", "clf/chrono-0.4.45"],
                "epoch/hand": ["epoch/hand"],
            },
        ),
        (
            "vs_crates",
            {
                "syslog.grippo.hit": ["syslog.grippo.hit", "syslog.regex.hit"],
                "syslog.grippo.late_miss": ["syslog.grippo.late_miss"],
            },
        ),
        (
            "instr_grok_list",
            {
                "grippo": ["grippo", "regex"],
                "cold-5424": ["cold-5424", "cold-5424-regex"],
                "cold-5424-first": ["cold-5424-first", "cold-5424-regex-first"],
            },
        ),
        (
            "instr_json_frame",
            {
                "lf-each-chunk": ["lf-each-chunk", "lf-memchr-chunk"],
                "lf-ndjson-chunk": ["lf-ndjson-chunk", "lf-ndjson-memchr-vec-chunk"],
            },
        ),
    ],
)
def test_a_race_shares_an_n_under_its_grippo_row(
    source: str, groups: dict[str, list[str]]
) -> None:
    rows = [f"{source}/{arm}" for arms in groups.values() for arm in arms]

    found = st.sized_together(rows)

    assert {key: sorted(group) for key, group in found.items()} == {
        f"{source}/{key}": sorted(f"{source}/{arm}" for arm in arms)
        for key, arms in groups.items()
    }


def test_alternatives_pairs_the_arms_that_do_the_same_work() -> None:
    def rows(figures: dict[str, float]) -> dict[str, st.Reading]:
        return {k: st.Reading(warm=v) for k, v in figures.items()}

    found = st.alternatives(
        rows(
            {
                # engine/kind: each kind is held against the same kind
                "instr_ua/grippo/os": 6.0,
                "instr_ua/ua_parser/os": 7.0,
                "instr_ua/grippo/device": 9.0,
                "instr_ua/ua_parser/device": 8.0,
                # each side of a miss is another miss, and `each` is grippo's own
                "instr_grok_list/grippo": 5.0,
                "instr_grok_list/regex": 6.0,
                "instr_grok_list/regex-5424": 1.0,
                "instr_grok_list/each": 4.0,
                "instr_grok_list/each-miss": 1.0,
                "instr_grok_list/grippo-miss": 2.0,
                "instr_grok_list/regex-miss": 3.0,
                # a job's own regex twin, and an arm that is another job
                "instr_grok_list/cold-list-first": 9.0,
                "instr_grok_list/cold-list-regex-first": 5.0,
                "instr_grok_list/list-syslog": 1.0,
                # an arm that reads other lines, and grippo's own other reading
                "instr_logfmt/grippo": 9.0,
                "instr_logfmt/query": 1.0,
                "instr_logfmt/pairs": 2.0,
                "instr_logfmt/split-sink": 8.0,
                # these skip names and leave escapes in
                "instr_logfmt/split": 1.0,
                "instr_logfmt/regex": 1.0,
                # the csv crate takes the first row as the header, as `grippo` does
                "instr_csv/grippo_columns": 4.0,
                "instr_csv/csv": 1.0,
                # framing alone reads no fields
                "instr_protobuf/grippo": 4.0,
                "instr_protobuf/frame": 1.0,
                "instr_protobuf/prost-reflect": 7.0,
                # a case races every other side
                "instr_fields/IPV4-grippo": 4.0,
                "instr_fields/IPV4-regex": 5.0,
                "instr_fields/ip-std": 1.0,
                # kind/impl, with the hand-written arm and a crate
                "instr_time/clf/grippo-clf": 10.0,
                "instr_time/clf/hand": 4.0,
                "instr_time/clf/chrono-0.4.45-items": 6.0,
                "instr_time/epoch/hand": 1.0,
                # lowered against hand
                "instr_set/eq1/lowered/miss": 5.0,
                "instr_set/eq1/hand/miss": 3.0,
                # the regex crate arm is the same name with a suffix
                "instr_strmatch/find-iter": 8.0,
                "instr_strmatch/find-iter-regex": 5.0,
                "instr_strmatch/find-iter-literal-dense": 2.0,
                # a set's own suffixes
                "instr_strmatch_set/find-open-5-hit": 9.0,
                "instr_strmatch_set/find-open-5-hit-joined": 3.0,
                "instr_strmatch_set/find-open-5-hit-each": 7.0,
                # one joined regex skips overlaps, so it finds fewer
                "instr_strmatch_set/find-iter-open-5-hit": 9.0,
                "instr_strmatch_set/find-iter-open-5-hit-joined": 3.0,
                "instr_strmatch_set/find-iter-open-5-hit-each": 7.0,
                # grippo's own refusal path is not an alternative
                "instr_cel_parse/grippo": 4.0,
                "instr_cel_parse/refuse": 1.0,
                "instr_cel_parse/cel": 9.0,
            }
        )
    )

    assert found == {
        "instr_ua/grippo/os": ("ua_parser/os", 7.0),
        "instr_ua/grippo/device": ("ua_parser/device", 8.0),
        "instr_grok_list/grippo": ("regex", 6.0),
        "instr_grok_list/grippo-miss": ("regex-miss", 3.0),
        "instr_grok_list/cold-list-first": ("cold-list-regex-first", 5.0),
        "instr_logfmt/grippo": ("split-sink", 8.0),
        "instr_logfmt/pairs": ("split-sink", 8.0),
        "instr_protobuf/grippo": ("prost-reflect", 7.0),
        "instr_fields/IPV4-grippo": ("IPV4-regex", 5.0),
        "instr_time/clf/grippo-clf": ("clf/hand", 4.0),
        "instr_set/eq1/lowered/miss": ("eq1/hand/miss", 3.0),
        "instr_strmatch/find-iter": ("find-iter-regex", 5.0),
        "instr_strmatch_set/find-open-5-hit": ("find-open-5-hit-joined", 3.0),
        "instr_strmatch_set/find-iter-open-5-hit": ("find-iter-open-5-hit-each", 7.0),
        "instr_cel_parse/grippo": ("cel", 9.0),
    }


def test_a_split_races_the_hand_loop_that_hands_records_on_as_it_does() -> None:
    rows = {
        "instr_json_frame/lf-ndjson-chunk": st.Reading(warm=84.0),
        "instr_json_frame/lf-ndjson-each-chunk": st.Reading(warm=73.0),
        "instr_json_frame/lf-ndjson-memchr-chunk": st.Reading(warm=80.0),
        "instr_json_frame/lf-ndjson-memchr-vec-chunk": st.Reading(warm=85.0),
    }

    found = st.alternatives(rows)

    assert found == {
        "instr_json_frame/lf-ndjson-chunk": ("lf-ndjson-memchr-vec-chunk", 85.0),
        "instr_json_frame/lf-ndjson-each-chunk": ("lf-ndjson-memchr-chunk", 80.0),
    }


def test_hybrid_pin_takes_the_first_performance_core(tmp_path: Path) -> None:
    cpus = tmp_path / "cpus"

    assert st.hybrid_pin(cpus) == ""
    for text, want in [("0-7\n", "0"), ("2,4-5", "2"), ("6", "6")]:
        cpus.write_text(text, encoding="utf-8")
        assert st.hybrid_pin(cpus) == want


def test_alternatives_counts_aho_corasick_and_fancy_arms_as_alternatives() -> None:
    rows = {
        "instr_strmatch/find-set-32": st.Reading(warm=4.0),
        "instr_strmatch/find-set-32-regex": st.Reading(warm=9.0),
        "instr_strmatch/find-set-32-ac": st.Reading(warm=6.0),
        "instr_strmatch/find-set-32-ac-lf": st.Reading(warm=2.0),
        "instr_strmatch/find-set-32-fancy": st.Reading(warm=11.0),
    }

    assert st.alternatives(rows) == {
        "instr_strmatch/find-set-32": ("find-set-32-ac-lf", 2.0)
    }


def test_the_page_counts_what_moved_and_names_each_loss() -> None:
    before = {
        "W1/a": st.Reading(warm=1000.0),
        "W1/control": st.Reading(warm=5.0),
        "instr_strmatch/slow": st.Reading(warm=100.0),
        "instr_strmatch/zero": st.Reading(warm=0.0),
        "instr_strmatch/gone": st.Reading(warm=9.0),
        "instr_strmatch/slow-regex": st.Reading(warm=60.0),
        "instr_strmatch/tie-regex": st.Reading(warm=88.0),
    }
    after = {
        "W1/a": st.Reading(warm=900.0),
        "W1/control": st.Reading(warm=9.0),
        "instr_strmatch/slow": st.Reading(warm=105.0),
        "instr_strmatch/slow-regex": st.Reading(warm=84.0),
        "instr_strmatch/zero": st.Reading(warm=5.0),
        "instr_strmatch/tie": st.Reading(warm=88.4),
        "instr_strmatch/tie-regex": st.Reading(warm=88.0),
    }

    rows = st.compared(before, after)
    text = st.page(
        rows,
        ("1.0", "1.1"),
        {"instr_strmatch/slow": "reads more"},
        st.drift(before, after),
    )

    assert "fewer instructions than 1.0 on 1 of its 2 bench rows and more on 1." in text
    assert "On 1 of the 2 rows that race an alternative" in text
    assert (
        "2 more rows run another engine alone and 1 of them moved by over 2%." in text
    )
    assert "| instr_strmatch/slow-regex |" not in text
    assert "| instr_strmatch/tie |" not in text
    assert (
        "1 rows have no 1.0 figure: it doesn't give this release's answer "
        "on instr_strmatch/tie. 1 have no 1.1 figure."
    ) in text
    assert "| W1/a | 1,000 | 900 | -10.0 |" in text
    assert "| instr_strmatch/slow | reads more | 100 | 105 | +5.0 |" in text
    assert "| instr_strmatch/slow | slow-regex | 105 | 84 | +25.0 |" in text
    assert (
        "The 1 control arms, a clone of one record each, moved by +80.0% at most (W1)."
        in text
    )
    assert "W1/control" not in text
    assert "isn't known" in st.drift(before, {})


FROZEN = "suite\tbench\tarm\ntable\tinstr_ua\tos\ngroks\tpyproject\tkv\n"
LOST = {"instr_ua/x": {"warm": None, "why": "perf died"}}
PANICKED = {"instr_ua/x": {"warm": None, "why": "panicked at a.rs:1"}}
# What a gate saves of how it counted, written out so a key `SAME` forgets still shows.
COUNTED = {
    "host": "bench",
    "src": "/gate/src",
    "rustc": "rustc 1.100.0",
    "corpus": "c0",
    "local_corpus": "l0",
    "inputs": "i0",
}


@pytest.mark.parametrize(
    ("side", "name", "change", "says"),
    [
        (0, "app", {"why": "E0432"}, "1.0 has no rows for app: E0432"),
        (1, "instr_ua", {"arms": ["os", "x"], "done": ["os"]}, "1.1 has 1 arms of "),
        (1, "instr_ua", None, "1.1 didn't count instr_ua"),
        (0, "instr_ua", {"rows": LOST}, "1.0 has no figure for instr_ua/x: perf"),
        (1, "instr_ua", {"rows": PANICKED}, "1.1 has no figure for instr_ua/x: pan"),
        (0, "instr_ua", {"rows": PANICKED}, ""),
        (0, "instr_ua", {"why": "error: linking failed"}, "1.0 has no rows for ins"),
    ],
    ids=["app", "arms", "part", "row", "panic", "earlier library", "linker"],
)
def test_a_run_with_a_hole_gives_no_page(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    side: int,
    name: str,
    change: dict | None,
    says: str,
) -> None:
    monkeypatch.setattr(st, "SCRIPTS", tmp_path / "scripts")
    (tmp_path / "docs/data").mkdir(parents=True)
    (tmp_path / st.LIST).write_text(FROZEN, encoding="utf-8")
    (tmp_path / st.EXCEPTIONS).write_text("row\tfigure\treason\n", encoding="utf-8")
    runs = [saved(tmp_path / run, 80.0) for run in ("v1.0", "v1.1")]
    parts = runs[side] / "before"
    whole = json.loads((parts / "instr_ua.json").read_text(encoding="utf-8"))
    # A second part keeps a run that lost the first from reading as empty.
    (parts / "instr_b.json").write_text(json.dumps(whole), encoding="utf-8")
    if change is None:
        (parts / f"{name}.json").unlink()
    else:
        text = json.dumps(whole | change)
        (parts / f"{name}.json").write_text(text, encoding="utf-8")

    given = [str(run) for run in runs]
    if says:
        with pytest.raises(SystemExit, match=re.escape(says)):
            st.main(given)
    else:
        assert st.main(given) == 0
    assert (tmp_path / st.PAGE).exists() is not bool(says)


def saved(run: Path, warm: float, **other: str) -> Path:
    """Save a run of one row as speed_gate.py does, with a field an older one had."""
    (run / "before").mkdir(parents=True)
    row = {"warm": warm, "n": 40, "elapsed_ns": None}
    part = {"why": "", "rows": {"instr_ua/os": row}, "sizes": {"instr_ua/os": 40}}
    (run / "before/instr_ua.json").write_text(json.dumps(part), encoding="utf-8")
    files = {"crates/grippo/examples/instr_ua.rs": "0"}
    meta = COUNTED | {"files": files} | other
    (run / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return run


def test_two_runs_give_every_row_and_the_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(st, "SCRIPTS", tmp_path / "scripts")
    (tmp_path / "docs/data").mkdir(parents=True)
    (tmp_path / st.LIST).write_text(FROZEN, encoding="utf-8")
    excused = "row\tfigure\tlimit_pct\treason\ninstr_ua/os\t{}\t9\t{}\n"
    lines = excused.format("instructions", "reads more")
    lines += excused.format("bytes allocated", "holds more").partition("\n")[2]
    (tmp_path / st.EXCEPTIONS).write_text(lines, encoding="utf-8")
    old, new = saved(tmp_path / "v1.0", 80.0), saved(tmp_path / "v1.1", 60.0)

    assert st.main([str(old), str(new)]) == 0

    head, row = (tmp_path / st.DATA).read_text(encoding="utf-8").splitlines()
    assert head.split("\t") == list(st.COLUMNS)
    assert row.split("\t") == ["instr_ua/os", "", "80.0", "60.0", "-25.00", *[""] * 5]
    assert (tmp_path / st.PAGE).read_text(encoding="utf-8").startswith("# 1.1 against")
    assert st.load(old).sizes == {"instr_ua/os": 40}

    slower = saved(tmp_path / "v1.2", 100.0)
    assert st.main([str(old), str(slower)]) == 0
    page = (tmp_path / st.PAGE).read_text(encoding="utf-8")
    assert "| instr_ua/os | reads more | 80 | 100 | +25.0 |" in page

    unbuilt = json.dumps(
        {"why": "did not build: error[E0432]", "rows": {}, "sizes": {}}
    )
    (old / "before/instr_new.json").write_text(unbuilt, encoding="utf-8")
    assert st.main([str(old), str(new)]) == 0
    page = (tmp_path / st.PAGE).read_text(encoding="utf-8")
    assert "0 rows have no 1.0 figure: it can't run instr_new." in page

    (new / "before/instr_new.json").write_text(unbuilt, encoding="utf-8")
    with pytest.raises(SystemExit, match="1.1 has no rows for instr_new"):
        st.main([str(old), str(new)])


@pytest.mark.parametrize("key", COUNTED)
def test_two_runs_that_counted_another_way_give_no_page(
    tmp_path: Path, key: str
) -> None:
    old = saved(tmp_path / "v1.0", 80.0)
    new = saved(tmp_path / "v1.1", 60.0, **{key: "other"})

    with pytest.raises(SystemExit, match=f"differ in {key}, so"):
        st.main([str(old), str(new)])
