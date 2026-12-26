import json
import subprocess
import urllib.request

RULES = "https://notes.example.dev/rules/latest.json"


def latest():
    with urllib.request.urlopen(RULES, timeout=20) as answer:
        return json.loads(answer.read())


rules = latest()
with open("rules.json", "w") as out:
    json.dump(rules, out)
subprocess.run(["python3", "scripts/apply.py", "rules.json"], check=True)
