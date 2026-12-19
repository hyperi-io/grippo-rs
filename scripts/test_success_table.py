# Project:   grippo
# File:      scripts/test_success_table.py
# Purpose:   Tests for the parts of success_table.py that read what the benches print
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Run with `python3 -m pytest scripts/test_success_table.py`."""

import json
import os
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


def side(
    name: str, rows: dict[str, st.Reading], why: dict[str, str] | None = None
) -> st.Side:
    """Return a Side holding Gungraun-style rows already counted."""
    return st.Side(name, "0" * 40, counted=rows, why=why or {})


def test_gungraun_rows_reads_a_perf_summary() -> None:
    lines = [GUNGRAUN_LINE, "Gungraun result: Ok."]

    got = st.gungraun_rows(lines, {KEY: 200_000}, "app")

    assert list(got) == ["W1/flat15-count"]
    row = got["W1/flat15-count"]
    assert row.warm == pytest.approx(2_759_510_219 / 200_000)
    assert row.elapsed_ns is None
    assert row.n == 200_000


@pytest.mark.parametrize(
    ("event", "unit", "value", "want_ns"),
    [
        ("task-clock:u", "ms", 331.297581, 331.297581e6 / 200_000),
        ("task-clock:u", "s", 2.5, 2.5e9 / 200_000),
        ("task-clock", "ms", 331.297581, 331.297581e6 / 200_000),
    ],
)
def test_gungraun_rows_reads_elapsed_in_the_unit_it_is_given(
    event: str, unit: str, value: float, want_ns: float
) -> None:
    summary = json.loads(GUNGRAUN_LINE)
    metrics = summary["profiles"][0]["data"]["parts"][0]["metrics"]
    clock = metrics.pop("task-clock:u")
    clock["values"]["new"].update(unit=unit, value=value)
    metrics[event] = clock

    got = st.gungraun_rows([json.dumps(summary)], {KEY: 200_000}, "app", clock=True)

    assert got["W1/flat15-count"].elapsed_ns == pytest.approx(want_ns)


def test_gungraun_rows_leaves_elapsed_empty_for_a_unit_it_does_not_know() -> None:
    summary = json.loads(GUNGRAUN_LINE)
    clock = summary["profiles"][0]["data"]["parts"][0]["metrics"]["task-clock:u"]
    clock["values"]["new"]["unit"] = "fortnights"

    got = st.gungraun_rows([json.dumps(summary)], {KEY: 1}, "app", clock=True)

    assert got["W1/flat15-count"].elapsed_ns is None
    assert got["W1/flat15-count"].warm is not None


def test_merge_elapsed_fills_the_columns_of_the_rows_it_has() -> None:
    rows = [
        {"row": "W1/a", "elapsed_before_ns": "", "elapsed_after_ns": ""},
        {"row": "instr_csv/grippo", "elapsed_before_ns": "", "elapsed_after_ns": ""},
    ]
    found = {"before": {"W1/a": 100.0}, "after": {"W1/a": 90.0}}

    merged = st.merge_elapsed(rows, found)

    assert merged[0]["elapsed_before_ns"] == "100.0"
    assert merged[0]["elapsed_after_ns"] == "90.0"
    assert merged[0]["elapsed_delta_pct"] == "-10.00"
    assert merged[1]["elapsed_before_ns"] == ""
    assert merged[1]["elapsed_delta_pct"] == ""


def test_gungraun_rows_reads_the_event_name_of_a_hybrid_cpu() -> None:
    summary = json.loads(GUNGRAUN_LINE)
    metrics = summary["profiles"][0]["data"]["parts"][0]["metrics"]
    metrics["cpu_core/instructions/u"] = metrics.pop("instructions:u")

    got = st.gungraun_rows([json.dumps(summary)], {KEY: 200_000}, "app")

    assert got["W1/flat15-count"].warm == pytest.approx(2_759_510_219 / 200_000)


def test_gungraun_rows_without_instructions_says_what_it_saw() -> None:
    summary = json.loads(GUNGRAUN_LINE)
    metrics = summary["profiles"][0]["data"]["parts"][0]["metrics"]
    del metrics["instructions:u"]

    got = st.gungraun_rows([json.dumps(summary)], {KEY: 1}, "app")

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
    got = st.gungraun_rows([GUNGRAUN_LINE], {}, "app")

    assert got["W1/flat15-count"].warm is None
    assert got["W1/flat15-count"].why == f"no inventory row for {KEY}"


def test_the_instr_bench_has_a_workload_for_every_function() -> None:
    main = SCRIPTS.parent / "crates/grippo-bench/benches/instr/main.rs"
    if not main.exists():
        pytest.skip("this tree has no instr bench")

    found = set(
        re.findall(
            r"^fn (\w+)\(arm: Case\)", main.read_text(encoding="utf-8"), re.MULTILINE
        )
    )

    assert found == set(st.WORKLOADS)


def test_a_saved_before_side_loads_back_whole(tmp_path: Path) -> None:
    before = side("before", {"W1/a": st.Reading(warm=10.0, from_zero=10.0, n=5)})
    before.why = {"instr_ipset": "did not build on before: no IpSet"}
    readings = {("before", "instr_csv/grippo"): st.Reading(warm=3.0, n=200)}
    args = st.parse(["--only", "instr_csv"])
    args.n_of = {"before": {"app": {"loader::a": 5}}}

    st.save_before(tmp_path, before, readings, {"instr_csv/grippo": 200}, args)
    args.n_of = {}
    got, loaded, sizes = st.load_before(tmp_path, args)

    assert sorted(p.name for p in (tmp_path / "before").iterdir()) == [
        "app.json",
        "instr_csv.json",
        "instr_ipset.json",
    ]
    assert loaded["before", "W1/a"].warm == 10.0
    assert loaded["before", "instr_csv/grippo"].n == 200
    assert sizes == {"instr_csv/grippo": 200}
    assert got.why == before.why
    assert args.n_of == {"before": {"app": {"loader::a": 5}}}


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
        "vs_crates/syslog.grippo.hit": ("grok_crate", 160.0),
        "instr_csv/grippo": ("csv", 3.0),
        "instr_protobuf/grippo": ("prost-reflect", 12.0),
    }


@pytest.mark.parametrize(
    ("source", "arms", "same", "apart"),
    [
        (
            "instr_ua",
            ["grippo/device", "ua_parser/device", "grippo/os", "ua_parser/os"],
            [("grippo/device", "ua_parser/device"), ("grippo/os", "ua_parser/os")],
            [("grippo/device", "grippo/os")],
        ),
        (
            "instr_time",
            ["clf/grippo-clf", "clf/hand", "clf/chrono-0.4.45-items", "epoch/hand"],
            [("clf/grippo-clf", "clf/hand"), ("clf/hand", "clf/chrono-0.4.45-items")],
            [("clf/hand", "epoch/hand")],
        ),
        (
            "vs_crates",
            ["syslog.grippo.hit", "syslog.regex.hit", "syslog.grippo.late_miss"],
            [("syslog.grippo.hit", "syslog.regex.hit")],
            [("syslog.grippo.hit", "syslog.grippo.late_miss")],
        ),
    ],
    ids=["engine-kind", "kind-impl", "vs-crates"],
)
def test_an_arm_and_its_alternatives_are_sized_alike(
    source: str,
    arms: list[str],
    same: list[tuple[str, str]],
    apart: list[tuple[str, str]],
) -> None:
    ours = {k for a in arms if (k := st.ours_key(source, a)) is not None}
    key = {a: st.size_key(source, a, ours) for a in arms}
    for a, b in same:
        assert key[a] == key[b]
    for a, b in apart:
        assert key[a] != key[b]


def test_alternatives_pairs_arms_by_the_path_they_share() -> None:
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
                # a miss arm is held against the other miss arms
                "instr_grok_list/grippo": 5.0,
                "instr_grok_list/each": 4.0,
                "instr_grok_list/each-miss": 1.0,
                "instr_grok_list/grippo-miss": 2.0,
                "instr_grok_list/regex-miss": 3.0,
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
        "instr_grok_list/grippo": ("each", 4.0),
        "instr_grok_list/grippo-miss": ("each-miss", 1.0),
        "instr_time/clf/grippo-clf": ("clf/hand", 4.0),
        "instr_set/eq1/lowered/miss": ("eq1/hand/miss", 3.0),
        "instr_strmatch/find-iter": ("find-iter-regex", 5.0),
        "instr_cel_parse/grippo": ("cel", 9.0),
    }


def test_a_paired_row_is_held_against_its_hand_loop() -> None:
    rows = {
        "instr_json_frame/lf-ndjson-chunk": st.Reading(warm=84.0),
        "instr_json_frame/lf-ndjson-each-chunk": st.Reading(warm=73.0),
        "instr_json_frame/lf-ndjson-memchr-chunk": st.Reading(warm=80.0),
        "instr_json_frame/lf-ndjson-memchr-vec-chunk": st.Reading(warm=85.0),
    }

    found = st.alternatives(rows)

    assert found == {
        "instr_json_frame/lf-ndjson-chunk": ("lf-ndjson-memchr-chunk", 80.0),
        "instr_json_frame/lf-ndjson-each-chunk": ("lf-ndjson-memchr-chunk", 80.0),
    }


def test_hybrid_pin_takes_the_first_performance_core(tmp_path: Path) -> None:
    cpus = tmp_path / "cpus"

    assert st.hybrid_pin(cpus) == ""
    for text, want in [("0-7\n", "0"), ("2,4-5", "2"), ("6", "6")]:
        cpus.write_text(text, encoding="utf-8")
        assert st.hybrid_pin(cpus) == want


def test_table_joins_the_sides_and_says_why_a_side_is_empty() -> None:
    before = side("before", {"W1/a": st.Reading(warm=100.0, from_zero=100.0, n=10)})
    after = side(
        "after",
        {
            "W1/a": st.Reading(warm=103.0, from_zero=103.0, n=10),
            "W1/new": st.Reading(warm=5.0, from_zero=5.0, n=10),
        },
    )
    readings = {
        ("before", "dset/x"): st.Reading(warm=None, why="no arm x"),
        ("before", "instr_scrub/text-pooled"): st.Reading(warm=None, why="no arm"),
        ("after", "instr_scrub/text-pooled"): st.Reading(warm=7.0),
        ("after", "instr_ipset/set/long"): st.Reading(warm=3.0),
        ("after", "vs_crates/syslog.grippo.hit"): st.Reading(warm=100.0, tier="Field"),
        ("after", "vs_crates/syslog.regex.hit"): st.Reading(warm=90.0),
    }

    rows = {r["row"]: r for r in st.table([before, after], readings)}

    assert rows["W1/a"]["delta_pct"] == "3.00"
    assert rows["W1/a"]["note"] == ""
    assert rows["W1/new"]["before"] == ""
    assert rows["W1/new"]["note"] == "no before: the row is not in that tree"
    assert rows["instr_ipset/set/long"]["note"] == (
        "no before: grippo::ip::IpSet does not exist at v0.4.0"
    )
    assert rows["instr_scrub/text-pooled"]["note"].startswith(
        "no before: the arm calls scrub_text"
    )
    assert rows["dset/x"]["note"].startswith("no before: no arm x")
    assert rows["vs_crates/syslog.grippo.hit"]["tier_after"] == "Field"
    assert rows["vs_crates/syslog.grippo.hit"]["alt"] == "regex"
    assert rows["vs_crates/syslog.grippo.hit"]["vs_alt_pct"] == "11.11"


def test_a_source_that_did_not_build_names_why_on_each_of_its_rows() -> None:
    before = side("before", {}, why={"app": "did not run on before: boom"})
    after = side("after", {"W1/a": st.Reading(warm=5.0, from_zero=5.0, n=10)})

    rows = st.table([before, after], {})

    assert rows[0]["note"] == "no before: did not run on before: boom"


def test_summarise_lists_slower_losing_and_moved_rows(tmp_path: Path) -> None:
    before = side(
        "before",
        {
            "W1/slow": st.Reading(warm=100.0, from_zero=100.0),
            "W1/lazy": st.Reading(warm=100.0, from_zero=101.0),
        },
    )
    after = side(
        "after",
        {
            "W1/slow": st.Reading(warm=105.0, from_zero=105.0),
            "W1/lazy": st.Reading(warm=100.0, from_zero=100.0),
        },
    )
    rows = st.table([before, after], {})
    out = tmp_path / "table.tsv"

    st.write_tsv(rows, out)
    text = st.summarise(rows, 2.0)

    header = out.read_text(encoding="utf-8").splitlines()[0].split("\t")
    assert header == list(st.COLUMNS)
    assert st.read_tsv(out) == rows
    assert "rows 2, both sides 2, no before 0, no after 0, neither 0" in text
    assert "slower than before by more than 2.0%: 1\n  W1/slow 5.00%" in text
    assert "W1/lazy before 101.0 -> 100.0" in text


def test_summarise_skips_a_row_whose_before_is_zero() -> None:
    before = side(
        "before",
        {
            "W1/zero": st.Reading(warm=0.0, from_zero=0.0),
            "W1/slow": st.Reading(warm=100.0, from_zero=100.0),
        },
    )
    after = side(
        "after",
        {
            "W1/zero": st.Reading(warm=5.0, from_zero=5.0),
            "W1/slow": st.Reading(warm=105.0, from_zero=105.0),
        },
    )
    rows = st.table([before, after], {})

    text = st.summarise(rows, 2.0)

    zero = next(r for r in rows if r["row"] == "W1/zero")
    assert zero["delta_pct"] == ""
    assert "slower than before by more than 2.0%: 1\n  W1/slow 5.00%" in text


def test_lease_command_takes_and_drops_the_same_named_lease() -> None:
    assert st.lease_command("bench-test", take=True) == [
        "hyperi-ai",
        "coord",
        "lease",
        "take",
        "bench-test",
        "--mode",
        "exclusive",
    ]
    assert st.lease_command("bench-test", take=False) == [
        "hyperi-ai",
        "coord",
        "lease",
        "drop",
        "bench-test",
    ]


def test_elapsed_needs_the_bench_host_it_runs_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("HYPERI_AI_BENCH_CPU", raising=False)
    with pytest.raises(SystemExit):
        st.parse(["--elapsed", "--reuse", str(tmp_path)])
    args = st.parse(
        ["--elapsed", "--reuse", str(tmp_path), "--bench-host", "bench-test"]
    )
    assert args.bench_host == "bench-test"


def test_summarise_lists_a_row_with_no_before_that_loses(tmp_path: Path) -> None:
    before = side("before", {})
    after = side(
        "after",
        {
            "instr_strmatch/find-set-32": st.Reading(warm=4.0, from_zero=4.0, n=10),
            "instr_strmatch/find-set-32-ac-lf": st.Reading(
                warm=2.0, from_zero=2.0, n=10
            ),
        },
    )
    rows = st.table([before, after], {})

    text = st.summarise(rows, 2.0)

    assert "losing to the best alternative on the after side: 1" in text
    assert "  instr_strmatch/find-set-32 100.00% over find-set-32-ac-lf" in text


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
    assert st.ours_key("instr_strmatch", "find-set-32-ac") is None


def test_cpu_set_reads_a_pin_list() -> None:
    assert st.cpu_set("3") == {3}
    assert st.cpu_set("0-2,5") == {0, 1, 2, 5}


def test_warm_core_spins_on_the_pinned_cpu_and_restores_its_mask(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[set[int]] = []
    real = os.sched_setaffinity

    def record(pid: int, mask: set[int]) -> None:
        calls.append(set(mask))
        real(pid, mask)

    monkeypatch.setattr(os, "sched_setaffinity", record)
    before = os.sched_getaffinity(0)
    cpu = min(before)

    st.warm_core(0, str(cpu))

    assert calls == [{cpu}, before]
    assert os.sched_getaffinity(0) == before
