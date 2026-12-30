"""2.0.0 (roadmap P8-11): the README is short, the manual is `docs/`, and each command has a page there. A new option without a line on
its command's page fails here, and so does a link to a page or a heading that is not there."""
from __future__ import annotations

import argparse
import posixpath
import re

import pytest
from manual import README, ROOT, SECTIONS, _lines, manual, slug

from spellwarden_cli.main import build_parser

BLOB = "https://github.com/spellwarden-ai/spellwarden/blob/main/"
COMMANDS = {"scan": "scan", "lock": "lock", "baseline add": "baseline", "baseline list": "baseline", "baseline prune": "baseline", "baseline review": "baseline",
            "guard": "guard", "rules": "rules", "hash": "hash", "verify": "verify", "osv download": "osv-download",
            "otel normalise": "otel-normalise", "pins pull": "pins-pull", "ci comment": "ci-comment", "ci-run": "ci-run",
            "version": "version"}
PARTS = ["Example", "Options", "Exit codes", "Limits", "Related pages"]
PAGES = sorted(path.relative_to(ROOT).as_posix() for path in (ROOT / "docs").rglob("*.md"))
# Every heading of the README of 1.49.0 that something outside this repository links to, or that a released scanner writes.
LINKED = ("the-rules", "limits", "exports", "connected-mode", "schemas-and-compatibility", "instruction-files", "reviewed-lines",
          "checking-a2a-agent-cards", "links-in-the-markdown-report", "what-a-scan-reads", "tests-and-fixtures",
          "evaluating-an-mcp-server-probe", "tool-lists-and-sw-mcp-012", "spellwarden-at-runtime",
          "a-local-model-without-an-account", "model-assisted-analyzer---analyze", "rules-measured-on-a-set-of-their-own",
          "known-vulnerabilities---osv-and---osv-db", "spellwarden-guard-a-pin-guard-when-an-mcp-server-starts",
          "gate-reason-unhashable", "gate-reason-unresolved", "gate-reason-insecure", "gate-reason-unpinned",
          "gate-reason-unknown-launcher", "gate-reason-launch-override", "gate-reason-resolver-override")


def read(page: str) -> str:
    return (ROOT / page).read_text(encoding="utf-8").replace("\r\n", "\n")


def anchors(text: str) -> set[str]:
    headings = [line.lstrip("#")[1:] for line, fenced in _lines(text) if not fenced and re.match(r"#{1,6} ", line)]
    return {slug(heading) for heading in headings} | set(re.findall(r'<a id="([^"]+)"></a>', text))


def leaves() -> dict[str, argparse.ArgumentParser]:
    found: dict[str, argparse.ArgumentParser] = {}

    def walk(parser: argparse.ArgumentParser, name: str) -> None:
        below = [action for action in parser._actions if isinstance(action, argparse._SubParsersAction)]
        if not below:
            found[name] = parser
        for action in below:
            for word, child in action.choices.items():
                walk(child, f"{name} {word}".strip())

    walk(build_parser(), "")
    return found


def test_every_command_has_its_page_and_every_page_a_command():
    assert set(leaves()) == set(COMMANDS)
    assert {page for page in PAGES if page.startswith("docs/commands/")} == {
        f"docs/commands/{page}.md" for page in (*COMMANDS.values(), "README")}


@pytest.mark.parametrize("page", sorted(set(COMMANDS.values())))
def test_a_command_page_has_the_same_parts_in_the_same_order(page):
    text = read(f"docs/commands/{page}.md")
    assert re.findall(r"^## (.*)$", text, re.M) == PARTS
    assert text.startswith(f"# `spellwarden {'ci-run' if page == 'ci-run' else page.replace('-', ' ')}`\n")


@pytest.mark.parametrize("command", sorted(set(COMMANDS) - {"guard"}))  # the guard reads its own arguments, below
def test_the_options_on_the_page_are_the_ones_the_command_takes(command):
    text = read(f"docs/commands/{COMMANDS[command]}.md")
    options = text[text.index("\n## Options\n"):text.index("\n## Exit codes\n")]
    if command.startswith("baseline "):
        options = options.split(f"\n### `spellwarden {command}`\n")[1].split("\n### ")[0]
    named = {re.split(r"[ `]", row)[0] for row in re.findall(r"^\| `([^`]+)`", options, re.M)}
    taken = set()
    for action in leaves()[command]._actions:
        if not isinstance(action, argparse._HelpAction):
            place = action.metavar if isinstance(action.metavar, str) else action.dest
            taken |= set(action.option_strings) or {place.upper()}
    assert named == taken


def test_the_options_of_the_guard_are_on_its_page():
    from spellwarden_cli import guard

    usage = " ".join(value for value in vars(guard).values() if isinstance(value, str) and "--org-pins" in value)
    text = read("docs/commands/guard.md")
    assert usage and set(re.findall(r"^  (--[a-z-]+)", usage, re.M)) == set(re.findall(r"^\| `(--[a-z-]+)", text, re.M))


@pytest.mark.parametrize("page", [*PAGES, README])
def test_every_link_between_the_pages_leads_somewhere(page):
    text = read(page)
    for line, fenced in _lines(text):
        for target in [] if fenced else re.findall(r"\]\(([^()\s]+)\)", re.sub(r"`[^`]*`", "", line)):
            if target.startswith(BLOB):
                path, _, anchor = target[len(BLOB):].partition("#")
            elif re.match(r"https?:|mailto:", target):
                continue
            else:
                assert page != README, f"PyPI does not resolve a relative link: {target}"
                path, _, anchor = target.partition("#")
                path = posixpath.normpath(posixpath.join(posixpath.dirname(page), path)) if path else page
            assert (ROOT / path).exists(), f"{page}: {target}"
            if anchor and path.endswith(".md"):
                assert anchor in anchors(read(path)), f"{page}: {target}"


def test_the_readme_is_short_and_names_every_command_and_the_index_every_page():
    readme, index = read(README), read("docs/README.md")
    words = [word for word in readme[:readme.index("\n## Moved\n")].split() if not re.fullmatch(r"[|-]+", word)]   # a table's rules are no words
    assert len(words) <= 1500
    for page in set(COMMANDS.values()):
        assert f"[More details]({BLOB}docs/commands/{page}.md)" in readme
    linked = {posixpath.normpath(posixpath.join("docs", target)) for target in re.findall(r"\]\(([^()\s#]+)\)", index)}
    assert set(PAGES) - {"docs/README.md"} <= linked


def test_a_link_to_a_heading_the_readme_had_still_leads_to_its_text():
    readme = read(README)
    assert set(LINKED) <= anchors(readme)
    moved = readme[readme.index("\n## Moved\n"):]
    for line in moved.splitlines():
        if line.startswith("- "):
            page = re.search(r"\]\(" + re.escape(BLOB) + r"([^)]+)\)$", line)[1]
            assert set(re.findall(r'<a id="([^"]+)"></a>', line)) <= anchors(read(page)), line[:80]


def test_the_manual_is_read_in_the_order_the_readme_had():
    text = manual()
    places = [text.index(f"\n{'#' * level} {heading}\n") for level, heading, _ in SECTIONS[1:]]
    assert places == sorted(places)
