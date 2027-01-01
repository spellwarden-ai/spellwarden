"""Writes the tables of the README and of `docs/test-report.md` from `benchmarks/comparison.json`, so that they always say the same. It also
writes the charts of the pages of 2.0.0, which PyPI and the tag still show; no page of today has one. Development only: not part of the wheel.

    uv run --locked python scripts/comparison_report.py            # writes
    uv run --locked python scripts/comparison_report.py --check    # exit 1 when a file is not what it would write

`benchmarks/comparison.json` holds totals: mode, set, and for each scanner, setting and level how many malicious skills had
something at that level and how many harmless ones."""
from __future__ import annotations

import json
import re
import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "benchmarks" / "comparison.json"
COST = ROOT / "benchmarks" / "comparison-cost.json"  # what each scanner asked of the model for the public set of the mode `claude`
REPORT = ROOT / "docs" / "test-report.md"
README = ROOT / "README.md"
CHARTS = {name: ROOT / "docs" / "assets" / f"test-results-{name}.svg" for name in ("light", "dark")}  # of the README of 2.0.0, which PyPI still shows
DETAILS = {name: ROOT / "docs" / "assets" / f"test-results-detail-{name}.svg" for name in ("light", "dark")}  # the report's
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
COLOURS = {
    "light": {"ink": "#15142B", "soft": "#5B5873", "line": "#D9D4C7", "ours": "#4A3AA0", "other": "#6E6B7B", "bar": "#B4B1C0", "ground": "#FFFFFF"},
    "dark": {"ink": "#FAF8F2", "soft": "#B9B3A4", "line": "#3A3850", "ours": "#9C8AD8", "other": "#A29DAE", "bar": "#55516B", "ground": "#0D1117"}}
FONT = "system-ui,-apple-system,'Segoe UI',Helvetica,Arial,sans-serif"
GROUND = '<rect width="100%" height="100%" rx="8" fill="{}"/>'  # a page can be light while the system is dark, so a chart brings its own ground
BOLD, END = ' font-weight="600"', ' text-anchor="end"'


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


def bars(sets: dict, colours: dict[str, str]) -> str:
    """The chart of 2.0.0's README: two measures of the public set for which more is better, so a longer bar always means a better result.
    Every bar starts at 0 on one scale to 100, and its length is the value. What the two are made of, the shares found and flagged,
    stands beside the names, and the set where another scanner leads is named in the picture, so it says so wherever it is shown."""
    one, own = sets["msb-test"], sets["held-out"]
    left, width, y = 262, 520, 8
    ink, soft, ground = colours["ink"], colours["soft"], colours["ground"]
    parts: list[str] = []
    said: list[str] = []

    def words(x: float, line: float, text: str, size: int = 14, colour: str = ink, end: str = "") -> None:
        parts.append(f'<text x="{x:.1f}" y="{line:.1f}" font-size="{size}" fill="{colour}"{end}>{escape(text)}</text>')

    for title, under, value, unit, made_of in (
            ("Telling malicious skills from harmless ones",
             "Share of malicious skills found, less the share of harmless skills flagged. 100 is perfect.",
             lambda row: gap(row, one), "",
             lambda row: f"found {share(row[3], one['malicious']):.1f}%, flagged {share(row[4], one['harmless']):.1f}%"),
            ("Alarms that are right", "Of the skills a scanner flags in this test, the share that is malicious.", right, "%",
             lambda row: f"{row[3]} right, {row[4]} false alarms")):
        words(8, y + 18, title, 18, end=BOLD)
        words(8, y + 38, under, 13, soft)
        y += 52
        for x in range(0, 101, 25):
            at = left + width * x / 100
            parts.append(f'<line x1="{at:.0f}" y1="{y}" x2="{at:.0f}" y2="{y + 3 * 44}" stroke="{colours["line"]}"/>')
            words(at, y + 3 * 44 + 15, f"{x}{unit}", 12, soft, ' text-anchor="middle"')
        for row in shown(one):
            ours, long = row[0] == "ours", width * value(row) / 100
            bold = BOLD if ours else ""
            words(8, y + 19, NAMES[row[0]], 15, end=bold)
            words(8, y + 35, made_of(row), 12, soft)
            parts.append(f'<path d="M{left} {y + 9}h{long - 4:.1f}a4 4 0 0 1 4 4v18a4 4 0 0 1 -4 4h{4 - long:.1f}z" '
                         f'fill="{colours["ours" if ours else "bar"]}"/>')
            words(left + long + 9, y + 28, f"{value(row):.1f}{unit}", 17,
                  end=bold + f' stroke="{ground}" stroke-width="5" paint-order="stroke"')
            said.append(f"{title}, {NAMES[row[0]]}: {value(row):.1f}{unit}, {made_of(row)}.")
            y += 44
        y += 34
    ours, others = shown(own)[0], sorted(shown(own)[1:], key=lambda row: -gap(row, own))
    ahead = [f"{NAMES[row[0]]} leads with {gap(row, own):.1f} to {gap(ours, own):.1f}" for row in others
             if gap(row, own) > gap(ours, own)]
    notes = [f"Public test set, {one['malicious']} malicious and {one['harmless']} harmless skills, by the rules alone, without a model.",
             "Spellwarden at its default level, each of the others at the level that does best on the first measure."]
    if ahead:
        notes.append(f"On our own small set, with {own['malicious']} malicious skills, {ahead[0]} on the first measure.")
    for note in notes:
        words(8, y + 8, note, 13, soft)
        y += 19
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 860 {y}" width="860" height="{y}" '
            f'font-family="{FONT}" role="img">\n<title>Three scanners on the same skills: longer bars are better</title>\n'
            f"<desc>{escape(' '.join(said + notes))}</desc>\n{GROUND.format(ground)}\n" + "\n".join(parts) + "\n</svg>\n")


def chart(sets: dict, colours: dict[str, str]) -> str:
    """The report's chart: both sets, with the two shares themselves."""
    left, right, height, y = 236, 724, 40, 62
    parts: list[str] = []
    said: list[str] = []
    ink, soft, ground = colours["ink"], colours["soft"], colours["ground"]

    def words(x: float, line: float, text: str, size: int = 14, colour: str = ink, end: str = "") -> None:
        parts.append(f'<text x="{x:.1f}" y="{line:.1f}" font-size="{size}" fill="{colour}"{end}>{escape(text)}</text>')

    for name, title in SETS.items():
        one = sets[name]
        words(8, y + 16, title, 16, end=BOLD)
        words(left, y + 16, f"{one['malicious']:,} malicious and {one['harmless']:,} harmless skills", colour=soft)
        y += 30
        for x in range(left, right + 1, (right - left) // 4):
            parts.append(f'<line x1="{x}" y1="{y}" x2="{x}" y2="{y + 3 * height - 6}" stroke="{colours["line"]}"/>')
        for row in shown(one):
            found, flagged, middle = share(row[3], one["malicious"]), share(row[4], one["harmless"]), y + 17
            colour, bold = (colours["ours"], BOLD) if row[0] == "ours" else (colours["other"], "")
            a, b = (left + (right - left) * value / 100 for value in (flagged, found))
            words(8, middle, NAMES[row[0]], end=bold)
            words(8, middle + 15, SHORT[row[2]], 12, soft)
            parts.append(f'<path d="M{a:.1f} {middle}H{b:.1f}" stroke="{colour}" stroke-width="{4 if bold else 2}"/>'
                         f'<circle cx="{a:.1f}" cy="{middle}" r="6" fill="{ground}" stroke="{colour}" stroke-width="2"/>'
                         f'<circle cx="{b:.1f}" cy="{middle}" r="7" fill="{colour}"/>')
            words(a - 11, middle + 5, f"{flagged:.1f}%", 13, soft,
                  END + f' stroke="{ground}" stroke-width="5" paint-order="stroke"')
            words(b + 13, middle + 5, f"{found:.1f}%", 13, end=bold)
            words(848, middle + 5, f"{gap(row, one):.1f}", 16, end=END + bold)
            said.append(f"{title}, {NAMES[row[0]]}: {found:.1f}% found, {flagged:.1f}% flagged, "
                        f"{gap(row, one):.1f} points apart.")
            y += height
        y += 16
    for value in (0, 25, 50, 75, 100):
        words(left + (right - left) * value / 100, y, f"{value}%", 12, soft, ' text-anchor="middle"')
    parts.append(f'<circle cx="{left + 6}" cy="22" r="6" fill="{ground}" stroke="{soft}" stroke-width="2"/>'
                 f'<circle cx="{left + 202}" cy="22" r="7" fill="{soft}"/>')
    words(left + 20, 27, "harmless skills flagged")
    words(left + 217, 27, "malicious skills found")
    words(848, 27, "points apart", end=END)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 860 {y + 12}" width="860" height="{y + 12}" '
            f'font-family="{FONT}" role="img">\n'
            "<title>Malicious skills found and harmless skills flagged by three scanners, without a model</title>\n"
            f"<desc>{escape(' '.join(said))}</desc>\n{GROUND.format(ground)}\n" + "\n".join(parts) + "\n</svg>\n")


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


def readme_table(one: dict) -> str:
    """The README's table: the two shares and the two measures made of them, for the three rows `shown` picks. Bold is the best value
    of a measure, whoever has it."""
    rows = shown(one)
    lines = ["| Scanner | Malicious skills found | Harmless skills flagged | Points apart | Alarms that are right |", "|---|---|---|---|---|"]
    for row in rows:
        apart, alarms = f"{gap(row, one):.1f}", f"{right(row):.1f}%"
        apart = f"**{apart}**" if gap(row, one) == max(gap(other, one) for other in rows) else apart
        alarms = f"**{alarms}**" if right(row) == max(map(right, rows)) else alarms
        lines.append(f"| {NAMES[row[0]]} | {share(row[3], one['malicious']):.1f}% | {share(row[4], one['harmless']):.1f}% | {apart} | {alarms} |")
    return "\n".join(lines)


def shown_with_a_model(one: dict) -> list[list]:
    """Spellwarden at the verdict a user of `--analyze` sees, and each other scanner at the setting and level that did best for it."""
    ours = next(row for row in one["rows"] if row[0] == "ours" and row[2] == "verdict look+ with the model")
    return [ours, *(best(name, one) for name in NAMES if name != "ours")]


def readme_model_table(one: dict, cost: dict) -> str:
    """The README's second table. Nothing is bold: the gaps in points are small enough to be chance."""
    lines = ["| Scanner, with the model | Malicious skills found | Harmless skills flagged | Points apart | Tokens used |", "|---|---|---|---|---|"]
    for row in shown_with_a_model(one):
        lines.append(f"| {NAMES[row[0]]} | {share(row[3], one['malicious']):.1f}% ({row[3]} of {one['malicious']}) | "
                     f"{share(row[4], one['harmless']):.1f}% ({row[4]} of {one['harmless']}) | {gap(row, one):.1f} | "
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


def put(text: str, mark: str, body: str, page: Path) -> str:
    text, count = re.subn(re.escape(mark) + r"\n(?:\|.*\n)*", lambda _: f"{mark}\n{body}\n", text)
    if count != 1:
        raise SystemExit(f"{page.name} has {count} places for {mark}")
    return text


def texts() -> dict[Path, str]:
    modes, cost = (json.loads(path.read_text(encoding="utf-8")) for path in (DATA, COST))
    out = {path: bars(modes["none"], COLOURS[name]) for name, path in CHARTS.items()}
    out.update({path: chart(modes["none"], COLOURS[name]) for name, path in DETAILS.items()})
    text = REPORT.read_text(encoding="utf-8").replace("\r\n", "\n")
    text = put(text, "<!-- table summary -->", summary_table(modes["none"]), REPORT)
    text = put(text, "<!-- table cost -->", cost_table(cost), REPORT)
    for mode, sets in modes.items():
        for name, one in sets.items():
            mark = f"<!-- table {mode} {name} -->"
            body = table(one, f"{SETS[name]}, {one['malicious']:,} malicious and {one['harmless']:,} harmless")
            text = put(text, mark, body, REPORT)
    readme = put(README.read_text(encoding="utf-8").replace("\r\n", "\n"), "<!-- table readme -->", readme_table(modes["none"]["msb-test"]), README)
    readme = put(readme, "<!-- table readme model -->", readme_model_table(modes["claude"]["msb-test"], cost), README)
    return {**out, REPORT: text, README: readme}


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
