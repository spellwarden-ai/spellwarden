"""Writes the tables of the README and of `docs/test-report.md` from `benchmarks/comparison.json`, so that they always say the same. The charts
in `docs/assets/` belong to the pages of 2.0.0, which PyPI still shows, and stay as they are. Development only: not part of the wheel.

    uv run --locked python scripts/comparison_report.py            # writes
    uv run --locked python scripts/comparison_report.py --check    # exit 1 when a file is not what it would write

The pages name the newest release, always: `tested` in `benchmarks/comparison.json` holds the version of each scanner and the day, and a
test fails while the version of Spellwarden there is not the one of this source. So every release is counted again on the same skills.

`benchmarks/comparison.json` holds totals: mode, set, and for each scanner, setting and level how many malicious skills had
something at that level and how many harmless ones."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "benchmarks" / "comparison.json"
COST = ROOT / "benchmarks" / "comparison-cost.json"  # what each scanner asked of the model for the public set of the mode `claude`
REPORT = ROOT / "docs" / "test-report.md"
README = ROOT / "README.md"
NAMES = {"ours": "Spellwarden", "skillspector": "NVIDIA SkillSpector", "cisco": "Cisco skill-scanner"}
SETS = {"msb-test": "Public test set", "held-out": "Our own small set"}
LEVELS = {
    "recommended": "`--fail-on recommended` (the default)", "judged high+": "`--fail-on high`",
    "judged medium+": "`--fail-on medium`",
    "high+": "a finding shown at high or above",
    "medium+": "a finding shown at medium or above",
    "verdict attack": "the verdict \"signs of an attack\"",
    "verdict look+": "the verdict \"look at it before you use it\" or stronger",
    "verdict look+ with the model": "the verdict \"look at it before you use it\" or stronger, with the model's review",
    "model": "the model reports something, of medium confidence or more",
    "high+ or model": "the model reports something, or a finding shown at high or above",
    "model says malicious or stops": "the model calls the skill malicious, or refuses to review it",
    "high+ or malicious or stop": ("the model calls the skill malicious or refuses to review it, "
                                   "or a finding shown at high or above"),
    "DO_NOT_INSTALL": "DO NOT INSTALL (what fails a build by default)", "not SAFE": "CAUTION or DO NOT INSTALL",
    "score>20": "a score above 20"}
RIVAL_LEVELS = {"high+": "a finding at high or above", "medium+": "a finding at medium or above"}
SHORT = {"recommended": "default level", "medium+": "medium or above", "high+": "high or above", "score>20": "score above 20",
         "not SAFE": "not SAFE", "DO_NOT_INSTALL": "DO NOT INSTALL"}


def share(part: int, whole: int) -> float:
    return 100 * part / whole


def gap(row: list, one: dict) -> float:
    return share(row[3], one["malicious"]) - share(row[4], one["harmless"])


def best(name: str, one: dict) -> list:
    return max((row for row in one["rows"] if row[0] == name), key=lambda row: gap(row, one))


def shown(one: dict) -> list[list]:
    """Spellwarden at its default, and each other scanner at the setting and level that did best for it on this set."""
    ours = next(row for row in one["rows"] if row[0] == "ours" and row[2] == "recommended")
    return [ours, *(best(name, one) for name in NAMES if name != "ours")]


def right(row: list) -> float:
    """Of the skills a scanner flags in the test, the share that is malicious."""
    return share(row[3], row[3] + row[4])


def table(one: dict, title: str) -> str:
    """Every level with a name above. The totals hold more mixes of our own findings with the model's; the best of them all is
    always in the table."""
    lines = [f"| {title} | Malicious skills found | Harmless skills flagged | Points apart |", "|---|---|---|---|"]
    for row in one["rows"]:
        if row[2] not in LEVELS:
            if row is best(row[0], one):
                raise SystemExit(f"the best level has no name: {row}")
            continue
        level = LEVELS[row[2]] if row[0] == "ours" else RIVAL_LEVELS.get(row[2], LEVELS[row[2]])
        policy, _, more = row[1].partition("+")
        setting = "" if policy == "default" else f", `--policy {policy}{' --use-behavioral' if more else ''}`"
        apart = f"{gap(row, one):.1f}"
        apart = f"**{apart}**" if row is best(row[0], one) else apart
        lines.append(f"| {NAMES[row[0]]}{setting}: {level} | {share(row[3], one['malicious']):.1f}% ({row[3]:,}) | "
                     f"{share(row[4], one['harmless']):.1f}% ({row[4]:,}) | {apart} |")
    return "\n".join(lines)


def scanner(name: str, tested: dict) -> str:
    return f"{NAMES[name]} {tested[name]}"


def tested_line(tested: dict) -> str:
    ours, *others = (scanner(name, tested) for name in NAMES)
    return f"Tested on {tested['day']}: {ours}, {' and '.join(others)}{', the newest releases on that day' if tested['newest'] else ''}."


def readme_line(tested: dict) -> str:
    """The same for the README, whose rows name the versions."""
    return f"Tested on {tested['day']}{', with the newest release of each' if tested['newest'] else ''}."


def readme_table(one: dict, tested: dict) -> str:
    """The README's table: the two shares and the two measures made of them, for the three rows `shown` picks. Bold is the best value
    of a measure, whoever has it."""
    rows = shown(one)
    lines = ["| Scanner | Malicious skills found | Harmless skills flagged | Points apart | Alarms that are right |", "|---|---|---|---|---|"]
    for row in rows:
        apart, alarms = f"{gap(row, one):.1f}", f"{right(row):.1f}%"
        apart = f"**{apart}**" if gap(row, one) == max(gap(other, one) for other in rows) else apart
        alarms = f"**{alarms}**" if right(row) == max(map(right, rows)) else alarms
        lines.append(f"| {scanner(row[0], tested)} | {share(row[3], one['malicious']):.1f}% | {share(row[4], one['harmless']):.1f}% | {apart} | {alarms} |")
    return "\n".join(lines)


def shown_with_a_model(one: dict) -> list[list]:
    """Spellwarden at the verdict a user of `--analyze` sees, and each other scanner at the setting and level that did best for it."""
    ours = next(row for row in one["rows"] if row[0] == "ours" and row[2] == "verdict look+ with the model")
    return [ours, *(best(name, one) for name in NAMES if name != "ours")]


def readme_model_table(one: dict, cost: dict, tested: dict) -> str:
    """The README's second table. Nothing is bold: the gaps in points are small enough to be chance."""
    lines = ["| Scanner | Malicious skills found | Harmless skills flagged | Points apart | Tokens used |", "|---|---|---|---|---|"]
    for row in shown_with_a_model(one):
        lines.append(f"| {scanner(row[0], tested)} | {share(row[3], one['malicious']):.1f}% | {share(row[4], one['harmless']):.1f}% | {gap(row, one):.1f} | "
                     f"{cost[row[0]]['tokens_millions']:.1f} million |")
    return "\n".join(lines)


def cost_table(cost: dict) -> str:
    lines = ["| Scanner | Questions to the model | Tokens sent and received |", "|---|---|---|"]
    lines += [f"| {title} | {cost[name]['calls']:,} | {cost[name]['tokens_millions']:.1f} million |" for name, title in NAMES.items()]
    return "\n".join(lines)


def summary_table(sets: dict) -> str:
    """The report's first table: the three rows `shown` picks, on both sets."""
    lines = ["| Scanner | Set | Malicious skills found | Harmless skills flagged | Points apart |", "|---|---|---|---|---|"]
    for name, title in SETS.items():
        one = sets[name]
        for row in shown(one):
            found, flagged = share(row[3], one["malicious"]), share(row[4], one["harmless"])
            lines.append(f"| {NAMES[row[0]]}, {SHORT[row[2]]} | {title} | {found:.1f}% | {flagged:.1f}% | {gap(row, one):.1f} |")
    return "\n".join(lines)


def put_line(text: str, mark: str, line: str, page: Path) -> str:
    text, count = re.subn(re.escape(mark) + r"\n.*\n", lambda _: f"{mark}\n{line}\n", text)
    if count != 1:
        raise SystemExit(f"{page.name} has {count} places for {mark}")
    return text


def put(text: str, mark: str, body: str, page: Path) -> str:
    text, count = re.subn(re.escape(mark) + r"\n(?:\|.*\n)*", lambda _: f"{mark}\n{body}\n", text)
    if count != 1:
        raise SystemExit(f"{page.name} has {count} places for {mark}")
    return text


def texts() -> dict[Path, str]:
    modes, cost = (json.loads(path.read_text(encoding="utf-8")) for path in (DATA, COST))
    tested = modes.pop("tested")
    text = REPORT.read_text(encoding="utf-8").replace("\r\n", "\n")
    text = put(text, "<!-- table summary -->", summary_table(modes["none"]), REPORT)
    text = put(text, "<!-- table cost -->", cost_table(cost), REPORT)
    for mode, sets in modes.items():
        for name, one in sets.items():
            mark = f"<!-- table {mode} {name} -->"
            body = table(one, f"{SETS[name]}, {one['malicious']:,} malicious and {one['harmless']:,} harmless")
            text = put(text, mark, body, REPORT)
    readme = put(README.read_text(encoding="utf-8").replace("\r\n", "\n"), "<!-- table readme -->", readme_table(modes["none"]["msb-test"], tested), README)
    readme = put(readme, "<!-- table readme model -->", readme_model_table(modes["claude"]["msb-test"], cost, tested), README)
    text = put_line(text, "<!-- tested -->", tested_line(tested), REPORT)
    readme = put_line(readme, "<!-- tested -->", readme_line(tested), README)
    return {REPORT: text, README: readme}


def main() -> int:
    wrong = [path for path, text in texts().items()
             if not path.exists() or path.read_text(encoding="utf-8").replace("\r\n", "\n") != text]
    if "--check" in sys.argv[1:]:
        print("\n".join(f"not up to date: {path.relative_to(ROOT)}" for path in wrong) or "up to date")
        return bool(wrong)
    for path, text in texts().items():
        path.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
