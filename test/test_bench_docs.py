"""The bench page holds what its data gives, and each chart draws the data beside it."""

import json
import sys
from pathlib import Path

import pytest

TEST = Path(__file__).resolve().parent
sys.path.insert(0, str(TEST / "lab"))

import bench_docs  # noqa: E402

ENDS = ("-dark.svg", "-light.svg")
DATA = sorted((bench_docs.DOCS / "data").glob("audit-bench-*.tsv"))


def test_the_page_holds_what_the_data_gives() -> None:
    page = bench_docs.PAGE.read_text(encoding="utf-8")
    fix = "run: cd test && uv run --locked python lab/bench_docs.py page"
    assert bench_docs.fill(page, bench_docs.blocks()) == page, fix


@pytest.mark.parametrize("path", DATA, ids=lambda x: x.stem)
def test_each_chart_drew_the_data_beside_it(path: Path) -> None:
    distro = path.stem.removeprefix("audit-bench-")
    drawn = bench_docs.DOCS / f"data/audit-cost-{distro}.tsv"
    stamp = bench_docs.DOCS / f"img/audit-cost-{distro}.sha256"
    assert bench_docs.chart_rows(distro) == bench_docs.read_tsv(drawn)
    assert stamp.read_text(encoding="utf-8").strip() == bench_docs.digest(distro)


def test_every_block_is_on_the_page() -> None:
    page = bench_docs.PAGE.read_text(encoding="utf-8")
    assert [x for x in bench_docs.blocks() if f"<!-- bench: {x} -->" not in page] == []


def test_each_chart_has_a_light_and_a_dark_drawing() -> None:
    found = {x.name for x in (bench_docs.DOCS / "img").glob("audit-cost-*.svg")}
    names = [x.stem.replace("audit-bench", "audit-cost") for x in DATA]
    assert found == {f"{x}{end}" for x in names for end in ENDS}


def run(turn: int, rules: str, cost: float) -> list[dict[str, object]]:
    return [
        {"distro": "x", "round": turn, "rules": rules, "workload": x, "kcycles": cost}
        for x in ("syscalls", *bench_docs.WORKLOADS)
    ]


def test_a_change_is_read_against_the_same_round(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Each round counts the same, however slow the host was in it.
    runs = run(0, "none", 100) + run(0, "none-again", 100) + run(0, "low", 90)
    # A busy moment cost the first run with no rules more, so the second one counts.
    runs += run(1, "none", 90) + run(1, "none-again", 50) + run(1, "low", 50)
    for turn in (0, 1):
        runs += run(turn, "medium", 100) + run(turn, "high", 100)
    results = keep(tmp_path, runs)
    monkeypatch.setattr(bench_docs, "DOCS", tmp_path)
    rows = bench_docs.read_tsv(bench_docs.add("x", results))
    assert bench_docs.change(rows, "low", "web-static", "kcycles") == pytest.approx(-5)
    assert bench_docs.change(rows, "stig", "web-static", "kcycles") is None


def keep(folder: Path, runs: list[dict[str, object]]) -> Path:
    results = folder / "run.jsonl"
    results.write_text("".join(json.dumps(x) + "\n" for x in runs), encoding="utf-8")
    return results


def test_part_of_a_bench_is_refused(tmp_path: Path) -> None:
    names = ("none", "none-again", "low", "medium")
    whole = [x for name in (*names, "high") for x in run(0, name, 100)]
    runs = whole + [x for name in names for x in run(1, name, 100)]
    with pytest.raises(SystemExit, match="no high syscalls in round 1"):
        bench_docs.add("x", keep(tmp_path, runs))


@pytest.mark.parametrize("path", sorted(bench_docs.DOCS.glob("data/audit-bench-*.tsv")))
def test_the_committed_runs_are_whole(path: Path) -> None:
    assert bench_docs.missing(bench_docs.read_tsv(path)) == []


def test_an_event_costs_what_every_run_of_the_file_job_adds() -> None:
    rows = [
        {
            "round": 0,
            "rules": rules,
            "workload": "syscalls",
            "getppid": cycles,
            "walked": walked,
        }
        for rules, cycles, walked in (("none", 300, 0), ("high", 1300, 100))
    ]
    # Three runs of 1,000,000 cycles each, over 60 events.
    rows += [
        {
            "round": 0,
            "rules": rules,
            "workload": "files",
            "kcycles": cost,
            "events": events,
        }
        for rules, cost, events in (("medium", 500, 40), ("high", 1500, 100))
    ]
    figures = [{key: str(x) for key, x in row.items()} for row in rows]
    assert bench_docs.unit_cost(figures) == (10, 50_000)


def test_a_block_with_no_data_stops_the_page() -> None:
    with pytest.raises(SystemExit, match="no data fills"):
        bench_docs.fill("<!-- bench: gone rate -->\n<!-- /bench -->", {})
