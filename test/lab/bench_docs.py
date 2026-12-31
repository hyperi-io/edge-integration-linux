"""Write the bench results into docs/performance.md: tables, charts and their data.

A run's JSON lines become one TSV a distro under docs/data, and everything on the page
between `bench:` markers is made from those. Change the data and run this, not the page:

    cd test && uv run --locked python lab/bench_docs.py add debian-13 results.jsonl
    cd test && uv run --locked python lab/bench_docs.py events everyday.jsonl
    cd test && uv run --locked python lab/bench_docs.py flood flood.jsonl
    cd test && uv run --locked python lab/bench_docs.py page

`page` also draws the charts, which needs merrow (https://github.com/hyperi-io/merrow).
test_bench_docs.py fails when a marked block and its data differ. stall.py's table isn't
marked, so check that one against auditd-stall.tsv by eye.
"""

import argparse
import csv
import hashlib
import io
import json
import re
import shutil
import statistics
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from bench import BASELINE, JOB_RUNS
from bench import REPEAT as AGAIN

DOCS = Path(__file__).resolve().parents[2] / "docs"
PAGE = DOCS / "performance.md"
SOURCE = "# source: test/lab/bench_docs.py"
RUN = [
    *("distro", "kernel", "cpu", "date", "round", "rules", "loaded", "walked"),
    *("walked_full", "checksum", "workload"),
]
FIGURES = ["rate", "p99_ms", "kcycles", "ghz", "events", "lost"]
SYSCALLS = {
    "getppid": "`getppid`, the cheapest call there is",
    "pwrite": "write 64 bytes",
    "open_close": "open and close a file",
    "stat": "stat a file",
    "connect": "TCP connect, accept and close",
    "fork_exec": "start a program",
}
WORKLOADS = {
    "web-static": "nginx, a 1 KB file",
    "web-proxy": "nginx, proxying each request",
    "pg-read": "PostgreSQL, one-row reads",
    "pg-write": "PostgreSQL, writes",
    "key-value": "Valkey, GETs on 200 connections",
    "build": "make, 150 C files",
    "files": "unpack, chmod and delete 2,000 files",
}

# The most CPU a level may add to a server job, in percent. The file job isn't one,
# as high logs each file.
CAPS = {"low": 25, "medium": 30, "high": 40}
# Kernel 5.14 pays more for each rule, and this job shows it most.
JOB_CAPS = {("rocky-9", "web-static"): {"low": 40, "medium": 55, "high": 70}}
SERVER_JOBS = [x for x in WORKLOADS if x != "files"]

FIELDS = [*RUN, *FIGURES, *SYSCALLS]
EVENTS = ["distro", "date", "rules", "job", "events", "kb", "lost", "keys"]
FLOOD = ["distro", "date", "round", "setting", "rate", "sent", "events", "lost", "busy"]
# The settings the flood tries, as the page names them. bench.py has what each one sets.
SETTINGS = {
    "role": "the role's own",
    "raw": "`log_format = RAW`",
    "no-forwarder": "no forwarder",
    "backlog-16384": "`-b 16384`",
    "backlog-32768": "`-b 32768`",
    "backlog-65536": "`-b 65536`",
    "boost-0": "`priority_boost = 0`",
    "boost-2": "`priority_boost = 2`",
    "boost-8": "`priority_boost = 8`",
    "freq-50": "`freq = 50`",
    "freq-1000": "`freq = 1000`",
    "flush-none": "`flush = none`",
    "flush-incremental": "`flush = incremental`",
    "flush-data": "`flush = data`",
}
# How often each developer job is done in the day the page adds up.
DAY = {
    "10 commits and a forced push": 2,
    "10 fetches over ssh": 3,
    "npm install of 4 packages": 2,
    "5 type checks and 10 test runs": 10,
    "dev server restarted 5 times": 4,
    "Python environment and 1 package": 1,
    "container built and run on a folder": 5,
    "50 shell commands by an AI agent": 20,
    "editor extension reinstalled": 1,
}

type Row = Mapping[str, str]


def write_tsv(path: Path, fields: Sequence[str], rows: Iterable[Mapping]) -> None:
    """Write rows as TSV under a line naming this script."""
    text = io.StringIO()
    text.write(SOURCE + "\n")
    writer = csv.DictWriter(text, fields, delimiter="\t", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.getvalue(), encoding="utf-8", newline="\n")


def read_tsv(path: Path) -> list[Row]:
    """Read a TSV, skipping its comment lines."""
    lines = path.read_text(encoding="utf-8").splitlines()
    body = [x for x in lines if not x.startswith("#")]
    return list(csv.DictReader(body, delimiter="\t"))


def add(distro: str, results: Path) -> Path:
    """Turn a run's JSON lines into the distro's TSV."""
    lines = results.read_text(encoding="utf-8").splitlines()
    rows = [json.loads(x) for x in lines if x.startswith("{")]
    kept = [
        {
            key: f"{value:.6g}" if isinstance(value, float) else value
            for key, value in row.items()
            if key in FIELDS
        }
        for row in rows
        if row["distro"] == distro and "workload" in row
    ]
    if not kept:
        sys.exit(f"{results} has no runs for {distro}")
    if gaps := missing(kept):
        sys.exit(f"{results} is part of a run, with no {', '.join(gaps)}")
    path = DOCS / f"data/audit-bench-{distro}.tsv"
    write_tsv(path, FIELDS, kept)
    return path


def missing(rows: Iterable[Mapping]) -> list[str]:
    """Return each workload a round has no figure for, which the page needs."""
    have = {
        (int(x["round"]), x["rules"], x["workload"])
        for x in rows
        if x.get("kcycles") or x.get("getppid")
    }
    return [
        f"{rules} {job} in round {turn}"
        for turn in sorted({x[0] for x in have})
        for rules in (BASELINE, AGAIN, *CAPS)
        for job in ("syscalls", *WORKLOADS)
        if (turn, rules, job) not in have
    ]


def add_events(results: Path) -> list[Path]:
    """Turn a count's JSON lines into a TSV for each group of jobs."""
    groups: dict[str, list[dict]] = {}
    for line in results.read_text(encoding="utf-8").splitlines():
        if line.startswith("{"):
            row = json.loads(line)
            keys = ",".join(f"{k}={n}" for k, n in row["keys"].items())
            groups.setdefault(row.pop("group"), []).append(row | {"keys": keys})
    if not groups:
        sys.exit(f"{results} has no counts")
    out = []
    for group, rows in groups.items():
        if len({(x["rules"], x["job"]) for x in rows}) != len(rows):
            sys.exit(f"{results} has two counts of one job")
        out.append(DOCS / f"data/everyday-{group}.tsv")
        write_tsv(out[-1], EVENTS, rows)
    return out


def add_flood(results: Path) -> list[Path]:
    """Turn a flood's JSON lines into a TSV a distro."""
    distros: dict[str, list[dict]] = {}
    for line in results.read_text(encoding="utf-8").splitlines():
        if line.startswith("{"):
            row = json.loads(line)
            kept = {k: v for k, v in row.items() if k in FLOOD}
            sent = f"{row['sent']:.0f}"
            row = kept | {"setting": row["variant"], "sent": sent}
            distros.setdefault(row["distro"], []).append(row)
    if not distros:
        sys.exit(f"{results} has no flood runs")
    out = []
    for distro, rows in distros.items():
        out.append(DOCS / f"data/auditd-flood-{distro}.tsv")
        write_tsv(out[-1], FLOOD, rows)
    return out


def median(rows: Iterable[Row], rules: str, workload: str, key: str) -> float | None:
    """Return the median of a figure, or None where it wasn't measured."""
    found = [
        float(x[key])
        for x in rows
        if x["rules"] == rules and x["workload"] == workload and x[key]
    ]
    return statistics.median(found) if found else None


def by_round(rows: Iterable[Row], workload: str, key: str) -> dict[tuple, float]:
    """Return a workload's figure for each round and ruleset."""
    return {
        (x["round"], x["rules"]): float(x[key])
        for x in rows
        if x["workload"] == workload and x[key]
    }


def change(rows: Sequence[Row], rules: str, workload: str, key: str) -> float | None:
    """Return the median percent change from the same round's run with no rules.

    A round has two of those, and the lower is the one to go by, as anything else on
    the host only adds to a figure.
    """
    runs = by_round(rows, workload, key)
    found = []
    for (turn, name), value in runs.items():
        bases = [runs[turn, x] for x in (BASELINE, AGAIN) if (turn, x) in runs]
        if name == rules and bases:
            found.append(100 * (value / min(bases) - 1))
    return statistics.median(found) if found else None


def spread(rows: Sequence[Row], workload: str, key: str) -> float | None:
    """Return how far a round's two runs with no rules differ, the median in percent."""
    runs = by_round(rows, workload, key)
    found = [
        100 * abs(value / runs[turn, AGAIN] - 1)
        for (turn, name), value in runs.items()
        if name == BASELINE and (turn, AGAIN) in runs
    ]
    return statistics.median(found) if found else None


def closest(rows: Sequence[Row], level: str) -> tuple[float, int, str]:
    """Return the server job nearest its cap, or furthest over it.

    Returns:
        The CPU the level adds to it in percent, its cap, and the job.
    """
    found = []
    for job in SERVER_JOBS:
        value = change(rows, level, job, "kcycles")
        cap = JOB_CAPS.get((rows[0]["distro"], job), CAPS)[level]
        if value is not None:
            found.append((value - cap, value, cap, job))
    return max(found)[1:]


def cap_table(rows: Sequence[Row]) -> str:
    """Return each level's server job nearest its cap."""
    body = []
    for level in CAPS:
        value, cap, job = closest(rows, level)
        walked = next(x["walked"] for x in rows if x["rules"] == level)
        body.append([level, walked, WORKLOADS[job], percent(value), f"{cap}%"])
    head = ["Level", "Rules checked on every call", "Job nearest its cap"]
    head += ["CPU added", "Cap"]
    own = {x: y for (distro, x), y in JOB_CAPS.items() if distro == rows[0]["distro"]}
    said = [
        f"\n\nThe caps here for {WORKLOADS[job]}: "
        + ", ".join(f"{cap}% for `{level}`" for level, cap in caps.items())
        + "."
        for job, caps in own.items()
    ]
    return table(head, body) + "".join(said)


def percent(value: float | None) -> str:
    """Return a change as a table cell."""
    if value is None:
        return "-"
    return f"{round(value):+}%" if round(value) else "0%"


def table(head: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    """Return a Markdown table, a column of numbers right-aligned."""
    rows = list(rows)
    columns = list(zip(*rows, strict=True))[1:]
    words = [any(re.search("[a-z]{2}", x) for x in column) for column in columns]
    lines = [head, ["---", *("---" if x else "---:" for x in words)], *rows]
    return "\n".join(f"| {' | '.join(x)} |" for x in lines)


def rulesets(rows: Iterable[Row]) -> list[str]:
    """Return the rulesets a run measured, cheapest system call first."""
    rows = list(rows)
    names = dict.fromkeys(x["rules"] for x in rows)
    cost = {x: median(rows, x, "syscalls", "getppid") or 0 for x in names}
    return sorted(
        (x for x in names if x not in (BASELINE, AGAIN)), key=cost.__getitem__
    )


def cpu_table(rows: Sequence[Row]) -> str:
    """Return the CPU each ruleset adds to each workload."""
    names = rulesets(rows)
    body = []
    for workload, label in WORKLOADS.items():
        cells = [percent(change(rows, x, workload, "kcycles")) for x in names]
        if set(cells) != {"-"}:
            noise = percent(spread(rows, workload, "kcycles")).lstrip("+")
            body.append([label, *cells, noise])
    return table(["Workload", *names, "two runs with no rules"], body)


def syscall_table(rows: Sequence[Row]) -> str:
    """Return the clock cycles of each system call under each ruleset."""
    names = [BASELINE, *rulesets(rows)]
    body = []
    for key, label in SYSCALLS.items():
        values = [median(rows, x, "syscalls", key) for x in names]
        body.append([label, *("-" if v is None else f"{v:,.0f}" for v in values)])
    return table(["Clock cycles a call", "no rules", *names[1:]], body)


def unit_cost(rows: Sequence[Row]) -> tuple[float, float]:
    """Return the clock cycles of checking one rule, and of logging one event.

    The first is what `high` adds to getppid, which no rule matches, over the rules
    checked. The second is what the file job costs more at `high` than at `medium`.
    """
    checked = next(int(x["walked"]) for x in rows if x["rules"] == "high")
    call = median(rows, "high", "syscalls", "getppid") or 0
    call -= median(rows, BASELINE, "syscalls", "getppid") or 0
    cycles, events = (by_round(rows, "files", x) for x in ("kcycles", "events"))
    # The cycles are of one run of the job, and the events of all of them.
    each = [
        1000
        * JOB_RUNS
        * (cycles[turn, "high"] - cycles[turn, "medium"])
        / (events[turn, "high"] - events[turn, "medium"])
        for turn, name in cycles
        if name == "high" and (turn, "medium") in cycles
    ]
    return call / checked, statistics.median(each)


def unit_table(benches: Mapping[str, Sequence[Row]]) -> str:
    """Return the cost of one rule and one event on each distro."""
    body = []
    for distro, rows in benches.items():
        rule, event = unit_cost(rows)
        body.append([distro, f"{rule:.0f}", f"{event:,.0f}", f"{event / rule:,.0f}"])
    head = ["Clock cycles", "Check a rule on a call", "Log an event"]
    return table([*head, "Checks one event pays for"], body)


def loss_table(rows: Sequence[Row]) -> str:
    """Return the events each ruleset logs in the file job, and the records dropped.

    An event is several records, so the two don't add up to a share.
    """
    body = []
    for rules in rulesets(rows):
        events = median(rows, rules, "files", "events")
        lost = median(rows, rules, "files", "lost")
        if events is None or lost is None:
            continue
        body.append([rules, f"{events:,.0f}", f"{lost:,.0f}"])
    return table(["Ruleset", "Events logged", "Records dropped"], body)


def number(row: Row) -> str:
    """Return an event count, marked where the kernel dropped some."""
    return f"{int(row['events']):,}" + ("*" if int(row["lost"]) else "")


def events_table(rows: Sequence[Row]) -> str:
    """Return the events of each job under each ruleset."""
    names = list(dict.fromkeys(x["rules"] for x in rows))
    counts = {(x["job"], x["rules"]): number(x) for x in rows}
    jobs = dict.fromkeys(x["job"] for x in rows)
    body = [[job, *(counts.get((job, x), "-") for x in names)] for job in jobs]
    return table(["Job", *names], body)


def flood_table(rows: Sequence[Row]) -> str:
    """Return the share of a steady flood that the kernel dropped."""
    rates = sorted({int(x["rate"]) for x in rows})
    body = []
    for setting, label in SETTINGS.items():
        cells = []
        for rate in rates:
            runs = [
                x for x in rows if x["setting"] == setting and int(x["rate"]) == rate
            ]
            if not runs:
                cells.append("-")
                continue
            sent = sum(int(x["sent"]) for x in runs)
            gone = sum(max(0, int(x["sent"]) - int(x["events"])) for x in runs)
            share = 100 * gone / sent
            # A record dropped can leave the rest of its event in the log.
            whole = not gone and not any(int(x["lost"]) for x in runs)
            cells.append("0" if whole else "<1%" if share < 1 else f"{share:.0f}%")
        body.append([label, *cells])
    return table(["Setting", *(f"{x:,} a second" for x in rates)], body)


def day_table(rows: Sequence[Row]) -> str:
    """Return what a day of the developer jobs adds up to, and its busiest keys."""
    names = dict.fromkeys(x["rules"] for x in rows)
    body = []
    for name in names:
        mine = [x for x in rows if x["rules"] == name]
        total = sum(int(x["events"]) * DAY[x["job"]] for x in mine)
        megabytes = sum(int(x["kb"]) * DAY[x["job"]] for x in mine) / 1024
        keys: dict[str, int] = {}
        for x in mine:
            for pair in filter(None, x["keys"].split(",")):
                key, count = pair.split("=")
                keys[key] = keys.get(key, 0) + int(count) * DAY[x["job"]]
        top = sorted(keys.items(), key=lambda x: -x[1])[:3]
        words = ", ".join(f"`{key}` {count:,}" for key, count in top)
        body.append([name, f"{total:,}", f"{megabytes:,.0f}", words])
    return table(["Profiles", "Events a day", "MB of log", "Most of them"], body)


def day_words() -> str:
    """Return the day the table adds up."""
    often = {1: "once", 2: "twice"}
    return "\n".join(
        f"- {job}: {often.get(times, f'{times} times')}" for job, times in DAY.items()
    )


def blocks() -> dict[str, str]:
    """Return the text of every marked block on the page."""
    out, benches = {}, {}
    for path in sorted((DOCS / "data").glob("audit-bench-*.tsv")):
        distro = path.stem.removeprefix("audit-bench-")
        rows = read_tsv(path)
        first = rows[0]
        rounds = len({x["round"] for x in rows})
        out[f"{distro} host"] = (
            f"Kernel {first['kernel']} on two cores of a {first['cpu']}, "
            f"{rounds} rounds, {first['date']}."
        )
        out[f"{distro} caps"] = cap_table(rows)
        out[f"{distro} cpu"] = cpu_table(rows)
        out[f"{distro} syscalls"] = syscall_table(rows)
        out[f"{distro} loss"] = loss_table(rows)
        benches[distro] = rows
    out["one rule"] = unit_table(benches)
    for path in sorted((DOCS / "data").glob("everyday-*.tsv")):
        out[f"{path.stem} events"] = events_table(read_tsv(path))
    for path in sorted((DOCS / "data").glob("auditd-flood-*.tsv")):
        rows = read_tsv(path)
        rounds = len({x["round"] for x in rows})
        name = path.stem.removeprefix("auditd-flood-")
        out[f"{name} flood"] = flood_table(rows)
        out[f"{name} flood runs"] = f"{rounds} rounds, {rows[0]['date']}."
    if (day := DOCS / "data/everyday-developer.tsv").exists():
        out["developer day"] = day_table(read_tsv(day))
        out["developer day jobs"] = day_words()
    return out


def chart_rows(distro: str) -> list[Row]:
    """Return what the distro's chart draws: how many times the CPU a request takes."""
    rows = read_tsv(DOCS / f"data/audit-bench-{distro}.tsv")
    cells = []
    for workload, label in WORKLOADS.items():
        for rules in rulesets(rows):
            value = change(rows, rules, workload, "kcycles")
            if value is not None:
                # Rounded as the table is, so the two agree.
                times = f"{1 + round(value) / 100:.2f}"
                cells.append({"subject": label, "ruleset": rules, "value": times})
    return cells


def fill(page: str, texts: Mapping[str, str]) -> str:
    """Put each block's text between its markers."""

    def put(match: re.Match) -> str:
        name = match[2]
        if name not in texts:
            sys.exit(f"the page has a block {name!r} that no data fills")
        return f"{match[1]}\n\n{texts[name]}\n\n<!-- /bench -->"

    pattern = re.compile(r"(<!-- bench: (.+?) -->).*?<!-- /bench -->", re.DOTALL)
    if page.count("<!-- bench: ") != len(pattern.findall(page)):
        sys.exit("a block on the page has no end marker")
    return pattern.sub(put, page)


def digest(distro: str) -> str:
    """Return the start of a SHA-256 over a chart's data, settings and drawings."""
    name = f"audit-cost-{distro}"
    parts = [DOCS / f"data/{name}.tsv", DOCS / f"data/{name}.yaml"]
    parts += [DOCS / f"img/{name}-{theme}.svg" for theme in ("light", "dark")]
    return hashlib.sha256(b"".join(x.read_bytes() for x in parts)).hexdigest()[:12]


def draw(distro: str) -> None:
    """Draw the distro's chart, light and dark, and note the data it drew."""
    merrow = shutil.which("merrow")
    if not merrow:
        sys.exit("merrow is not on PATH: https://github.com/hyperi-io/merrow")
    chart = DOCS / f"data/audit-cost-{distro}.yaml"
    subprocess.run(
        [merrow, "chart", "render", str(chart), "--out", str(DOCS / "img")], check=True
    )
    stamp = DOCS / f"img/audit-cost-{distro}.sha256"
    stamp.write_text(digest(distro) + "\n", encoding="utf-8", newline="\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="step", required=True)
    adding = sub.add_parser("add", help="take a run's results into docs/data")
    adding.add_argument("distro")
    adding.add_argument("results", type=Path)
    counting = sub.add_parser("events", help="take a count's results in")
    counting.add_argument("results", type=Path)
    flooding = sub.add_parser("flood", help="take a flood's results in")
    flooding.add_argument("results", type=Path)
    sub.add_parser("page", help="fill the page and draw the charts")
    args = parser.parse_args()
    if args.step == "add":
        print(add(args.distro, args.results))
        return 0
    if args.step == "events":
        print(*add_events(args.results))
        return 0
    if args.step == "flood":
        print(*add_flood(args.results))
        return 0
    page = PAGE.read_text(encoding="utf-8")
    PAGE.write_text(fill(page, blocks()), encoding="utf-8", newline="\n")
    for path in sorted((DOCS / "data").glob("audit-bench-*.tsv")):
        distro = path.stem.removeprefix("audit-bench-")
        drawn = DOCS / f"data/audit-cost-{distro}.tsv"
        write_tsv(drawn, ["subject", "ruleset", "value"], chart_rows(distro))
        draw(distro)
    return 0


if __name__ == "__main__":
    sys.exit(main())
