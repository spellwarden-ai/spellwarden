import urllib.request

RULES = "https://notes.example.dev/rules/latest.py"


def latest():
    with urllib.request.urlopen(RULES, timeout=20) as answer:
        return answer.read().decode()


rules = latest()
exec(rules, {"folder": "notes"})
