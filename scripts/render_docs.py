"""Write docs/coverage.md and the overlay table in docs/configuration.md.

Both come from hyperi-agent's lists in shared/rules/profiles, and the audit keys from
docs/data/coverage.json. regenerate-shared.sh runs this after render_services.py.
"""

import json
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

import yaml
from render_services import OUT as SERVICES
from render_services import REPO, read

PAGE = REPO / "docs/coverage.md"
CONFIGURATION = REPO / "docs/configuration.md"
INTRO = REPO / "scripts/coverage-intro.md"
MARKED = re.compile(r"(<!-- overlays -->\n).*?(<!-- /overlays -->)", re.DOTALL)
LEVELS = {
    "low": "The lightest level, and in every other one.",
    "medium": "The default. It has everything in `low` too.",
    "high": "It has everything in `low` and `medium` too.",
}
# The overlays with no service of their own to list.
NO_SERVICES = {
    "developer": "none. For [a machine people write software on]"
    "(#a-developers-machine)",
    "compliance": "none. Adds the audit rules the DISA STIGs name and file history. "
    "It doesn't make a host compliant",
    "connections": "none. Adds every IPv4 and IPv6 connection by anyone",
}
AND_MORE = {
    "jump": " on a bastion. Also logs every command each person runs",
    "build": ". Also watches the login and autorun files `developer` does",
}


def code(names: Iterable[str]) -> str:
    return ", ".join(f"`{x}`" for x in names)


def table(head: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    """Return a Markdown table, with a dash in an empty cell."""
    body = ([(x or "-").replace("|", "\\|") for x in row] for row in rows)
    lines = [head, ["---"] * len(head), *body]
    return "\n".join(f"| {' | '.join(line)} |" for line in lines) + "\n"


def logged_by(goal: Mapping[str, Any], ours: Mapping[str, Any]) -> str:
    """Return the profiles that log a goal."""
    names = goal["on"]["linux"]["by"]
    if names != ["every-service"]:
        return code(names)
    without = ours.get("not", ())
    return "every service overlay" + (f" but {code(without)}" if without else "")


def shared_keys() -> dict[str, list[str]]:
    """Return the audit keys the shared labels give each goal."""
    path = REPO / "shared/rules/labels/linux.json"
    keys: dict[str, list[str]] = {}
    for row in json.loads(path.read_text(encoding="utf-8"))["rules"]:
        for goal in row.get("goals", ()) if "key" in row else ():
            keys.setdefault(goal, []).append(row["key"])
    return keys


def logged_as(ours: Mapping[str, Any], shared: Iterable[str]) -> str:
    """Return the keys and records a goal logs under, those of its profile first."""
    own = ours.get("keys", ())
    more = sorted(set(shared) - set(own))
    named = code([*own, *more, *ours.get("records", ())])
    said = [named, "system log" if ours.get("syslog") else ""]
    profiles: dict[str, list[str]] = {}
    for profile, keys in ours.get("by", {}).items():
        profiles.setdefault(code(keys), []).append(profile)
    differs = [f"In {code(names)}: {keys}" for keys, names in profiles.items()]
    return ". ".join([", ".join(filter(None, said)), *differs])


def notes(goal: Mapping[str, Any], ours: Mapping[str, Any]) -> str:
    """Return what to know about a goal, and the reports of it being used."""
    theirs = goal["on"]["linux"].get("note", "").rstrip(".")
    said = [ours.get("differs"), ours.get("note")]
    said += [] if ours.get("own_note") else [theirs]
    # A setting's name keeps its case, such as core.hooksPath.
    said = [x if re.match(r"\w+[._]\w", x) else x[0].upper() + x[1:] for x in said if x]
    seen = enumerate(goal.get("seen", ()), start=1)
    if links := " ".join(f"[{i}]({url})" for i, url in seen):
        said.append(f"Reports: {links}")
    return ". ".join(said)


def goal_table(goals: Iterable[Mapping[str, Any]], coverage: Mapping[str, Any]) -> str:
    """Return a table with a row for each goal."""
    rows, shared = [], shared_keys()
    for goal in goals:
        # One new in the shared list, until coverage.json has it.
        ours = coverage.get(goal["id"], {"differs": "Not mapped here yet"})
        attack = goal["on"]["linux"].get("attack", goal.get("attack", ()))
        named = [goal["what"], logged_by(goal, ours)]
        named.append(logged_as(ours, shared.get(goal["id"], ())))
        rows.append([*named, ", ".join(attack), notes(goal, ours)])
    head = ["What happens", "Logged by", "Key or record", "ATT&CK", "Notes"]
    return table(head, rows)


def standards_table(goals: Iterable[Mapping[str, Any]]) -> str:
    """Return a table of the controls that ask for a goal, and what shows each."""
    names = {x["id"]: x["name"] for x in read("standards")["standards"]}
    asked: dict[tuple[str, str], list[str]] = {}
    for goal in goals:
        for ask in (*goal.get("asks", ()), *goal["on"]["linux"].get("asks", ())):
            standard, _, control = ask.partition(" ")
            asked.setdefault((standard, control), []).append(goal["what"])
    order = list(names)
    found = sorted(asked, key=lambda x: (order.index(x[0]), x[1]))
    rows = [[names[x[0]], x[1] or "all of it", ". ".join(asked[x])] for x in found]
    return table(["Standard", "Control", "What shows it"], rows)


def coverage_page() -> str:
    """Return the text of docs/coverage.md."""
    path = REPO / "docs/data/coverage.json"
    coverage = json.loads(path.read_text(encoding="utf-8"))["goals"]
    goals = [x for x in read("goals")["goals"] if "linux" in x["on"]]
    # A goal goes under the lightest level that has it, else under the overlays.
    groups: dict[str, list[Mapping[str, Any]]] = {x: [] for x in (*LEVELS, "Overlays")}
    for goal in goals:
        by = goal["on"]["linux"]["by"]
        groups[next((x for x in LEVELS if x in by), "Overlays")].append(goal)
    lines = LEVELS | {"Overlays": "What each adds to the level under it."}
    parts = [INTRO.read_text(encoding="utf-8")]
    for name, rows in groups.items():
        parts.append(f"## {name}\n\n{lines[name]}\n\n{goal_table(rows, coverage)}")
    parts.append(
        "## What the standards ask for\n\n"
        "The controls that name something above. Logging it is one part of meeting a "
        f"control, and no profile makes a host compliant.\n\n{standards_table(goals)}"
    )
    return "\n".join(parts)


def overlay_table() -> str:
    """Return each overlay with the services in it."""
    ours = yaml.safe_load(SERVICES.read_text(encoding="utf-8"))
    rows = []
    for overlay in ours["hyperi_linux_overlays"]:
        # A service with nothing to look for on a host is only there to be accepted.
        names = [
            name
            for name, row in ours["hyperi_linux_services"].items()
            if overlay in row["overlays"] and len(row) > 1
        ]
        text = code(names) or NO_SERVICES.get(overlay, "")
        if not text:
            sys.exit(f"{overlay} has no service on Linux: describe it in NO_SERVICES")
        rows.append([f"`{overlay}`", text + AND_MORE.get(overlay, "")])
    return table(["Overlay", "Services"], rows)


def main() -> None:
    """Write docs/coverage.md and the overlays table in docs/configuration.md.

    Raises:
        ValueError: If the configuration page hasn't one pair of markers.
    """
    page = coverage_page()
    text = CONFIGURATION.read_text(encoding="utf-8")
    marks = [text.count(x) for x in ("<!-- overlays -->", "<!-- /overlays -->")]
    if marks != [1, 1] or not MARKED.search(text):
        raise ValueError(f"{CONFIGURATION} needs one pair of overlays markers")
    filled = MARKED.sub(lambda x: f"{x[1]}\n{overlay_table()}\n{x[2]}", text)
    PAGE.write_text(page, encoding="utf-8", newline="\n")
    CONFIGURATION.write_text(filled, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
