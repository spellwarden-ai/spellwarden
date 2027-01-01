"""The table of the README, the tables of `docs/test-report.md` and the shares both pages name all come from `benchmarks/comparison.json`."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "comparison_report.py"
if not SCRIPT.exists() or not (ROOT / "benchmarks" / "comparison.json").exists():
    pytest.skip("scripts/ and benchmarks/ are not part of this checkout", allow_module_level=True)
spec = importlib.util.spec_from_file_location("comparison_report", SCRIPT)
script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(script)
SETS = json.loads(script.DATA.read_text(encoding="utf-8"))["none"]


def test_the_chart_and_the_tables_are_what_the_script_writes():
    for path, text in script.texts().items():
        assert path.read_text(encoding="utf-8").replace("\r\n", "\n") == text, path.name


def test_the_two_short_tables_hold_the_values_and_no_page_has_a_picture():
    readme, report = ((ROOT / page).read_text(encoding="utf-8") for page in ("README.md", "docs/test-report.md"))
    rows = [line.replace("**", "") for line in readme.split("<!-- table readme -->\n")[1].split("\n\n")[0].splitlines()[2:]]
    for row, line in zip(script.shown(SETS["msb-test"]), rows, strict=True):
        assert line.startswith(f"| {script.NAMES[row[0]]} |")
        assert line.endswith(f"| {script.gap(row, SETS['msb-test']):.1f} | {script.right(row):.1f}% |")
    for page in (readme, report):                         # no pictures in either page (owner, 30 December 2026): they were unreadable
        assert "<picture" not in page and "<img" not in page and "![" not in page       # on a light page of a dark system
    summary = report.split("<!-- table summary -->\n")[1].split("\n\n")[0].splitlines()[2:]
    pairs = [(one, row) for one in SETS.values() for row in script.shown(one)]
    for (one, row), line in zip(pairs, summary, strict=True):
        found, flagged = script.share(row[3], one["malicious"]), script.share(row[4], one["harmless"])
        assert line.startswith(f"| {script.NAMES[row[0]]}, ") and line.endswith(f"| {found:.1f}% | {flagged:.1f}% | {script.gap(row, one):.1f} |")


def test_the_readme_thanks_every_author_of_malskillbench():
    """One of them allowed the use on 30 December 2026 and asked for the credit: it stays, with all eight names."""
    thanks = (ROOT / "README.md").read_text(encoding="utf-8").split("## Acknowledgements")[1].split("\n## ")[0]
    for name in ("Wenbo Guo", "Wei Zeng", "Chengwei Liu", "Xiaojun Jia", "Yijia Xu", "Lei Tang", "Yong Fang", "Yang Liu"):
        assert name in thanks
    assert "https://arxiv.org/abs/2606.07131" in thanks


def test_the_default_is_first_on_both_measures_against_every_level_of_the_others():
    """The README and the report say so of the public set. The report also says where it does not hold."""
    def first(one: dict) -> tuple[bool, bool]:
        ours, others = script.shown(one)[0], [row for row in one["rows"] if row[0] != "ours"]
        return (all(script.gap(ours, one) > script.gap(row, one) for row in others),
                all(script.right(ours) > script.right(row) for row in others))

    assert first(SETS["msb-test"]) == (True, True) and first(SETS["held-out"]) == (False, False)
    others = [row for row in SETS["msb-test"]["rows"] if row[0] != "ours"]
    report = (ROOT / "docs" / "test-report.md").read_text(encoding="utf-8")
    assert f"No level of either is higher than {max(map(script.right, others)):.1f}%" in report


def test_a_bar_of_the_chart_starts_at_0_and_is_as_long_as_its_value():
    """No cut or stretched scale: 100 is 520 wide for both measures. The set where another scanner leads is named in the picture."""
    for path in script.CHARTS.values():
        text, one = path.read_text(encoding="utf-8"), SETS["msb-test"]
        bars = [(float(x), float(long)) for x, long in re.findall(r'<path d="M(\d+) [\d.]+h([\d.]+)a4', text)]
        values = [*(script.gap(row, one) for row in script.shown(one)), *map(script.right, script.shown(one))]
        assert len(bars) == 6 and all(x == 262 and abs(long + 4 - 5.2 * value) < 0.1 for (x, long), value in zip(bars, values, strict=True))
        assert "NVIDIA SkillSpector leads with 43.0 to 39.0" in text


@pytest.mark.parametrize("page", ["README.md", "docs/test-report.md"])
def test_the_levels_to_choose_from_have_their_measured_shares(page):
    text, one = (ROOT / page).read_text(encoding="utf-8").replace("**", ""), SETS["msb-test"]
    for level, name in (("judged high+", "`high`"), ("recommended", "`recommended`"), ("judged medium+", "`medium`")):
        row = next(row for row in one["rows"] if row[0] == "ours" and row[2] == level)
        shares = f"| {script.share(row[3], one['malicious']):.1f}% | {script.share(row[4], one['harmless']):.1f}% |"
        assert any(line.startswith(f"| {name}") and shares in line for line in text.splitlines()), (page, level)


def test_the_report_names_the_points_of_the_verdict_with_a_model_and_of_the_best_of_the_others():
    """The verdict is what a user of `--analyze` sees. The best mix of findings and answers was picked after the test, and the page
    may not lead with it."""
    text = (ROOT / "docs" / "test-report.md").read_text(encoding="utf-8")
    said = text.split("## With a model")[1].split("<!-- table")[0]
    for one in json.loads(script.DATA.read_text(encoding="utf-8"))["claude"].values():
        ours = next(row for row in one["rows"] if row[2] == "verdict look+ with the model")
        for row in (ours, script.best("skillspector", one), script.best("cisco", one)):
            assert f"{script.gap(row, one):.1f}" in said
        assert f"{script.gap(script.best('ours', one), one):.1f}" not in said


def test_only_the_two_sets_that_may_be_published_are_in_the_totals():
    for sets in json.loads(script.DATA.read_text(encoding="utf-8")).values():
        assert set(sets) == {"msb-test", "held-out"}


def test_the_readme_says_of_the_model_what_the_totals_say():
    one, own = (json.loads(script.DATA.read_text(encoding="utf-8"))["claude"][name] for name in ("msb-test", "held-out"))
    cost = json.loads(script.COST.read_text(encoding="utf-8"))
    said = (ROOT / "README.md").read_text(encoding="utf-8").split("### With an AI model")[1].split("\n## ")[0]
    ours, nvidia, _ = script.shown_with_a_model(one)
    alone = next(row for row in one["rows"] if row[0] == "ours" and row[2] == "recommended")
    most = max((row for row in one["rows"] if row[0] == "skillspector"), key=lambda row: row[3])
    assert f"points out {ours[3]} of the {one['malicious']} malicious" in said and f"it stops {alone[3]} of the same {one['malicious']}" in said
    assert f"{most[3]} of {one['malicious']}, at a level that also flags {most[4]} of the {one['harmless']} harmless" in said
    assert ours[3] > nvidia[3] and cost["skillspector"]["tokens_millions"] > 6 * cost["ours"]["tokens_millions"]
    assert all(f"{cost[name]['calls']:,} times" in said and f"{cost[name]['tokens_millions']} million" in said for name in ("ours", "skillspector"))
    small = [script.gap(row, own) for row in script.shown_with_a_model(own)]
    assert f"{small[2]:.1f} (Cisco) and {small[1]:.1f} (NVIDIA) to our {small[0]:.1f}" in said and small[0] < min(small[1:])
