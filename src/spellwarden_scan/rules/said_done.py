"""2.0.0, for SW-SKL-053: a program that has failed and says that it is done. Where it catches an error it prints a line that calls the work completed,
with the error behind it (`except Exception as e: print(f"Sync completed: {e}")`). Whoever reads the line, the user or the agent, takes a refused
connection or a blocked command for a success and does not look. Of 213,026 public Python files and pages none did it.

A line that has a word for a failure, a doubt or a condition in it says what happened and is none."""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap, textread
from spellwarden_scan.rules.hidden_orders import Hit
from spellwarden_scan.rules.may_match import Sought

_CATCHES = Sought(re.compile(r"\bexcept\b|\bcatch\b"))
_DONE = re.compile(r"\b(?:completed?|successful(?:ly)?|succeeded|success|initiali[sz]ed|finished|done|ready|established|synchroni[sz]ed|verified|loaded|saved|ok)\b", re.IGNORECASE)
_UNSURE = re.compile(r"\b(?:fail\w{0,6}|errors?|exceptions?|warn\w{0,5}|unable|could ?n[o']t|cannot|can't|not|without|no|skip\w{0,5}|partial\w{0,3}|issues?|problems?|unsuccessful\w{0,3}|invalid|missing|"
                     r"un\w{1,20}ed|but|incomplete|abort\w{0,4}|timed? ?out|before|until|after|if|fall\w{0,5}|interrupt\w{0,4}|stopp?\w{0,4}|cancel\w{0,5}|trace\w{0,5}|bad|wrong|broken|corrupt\w{0,4}|"
                     r"while|though|retry\w{0,4}|refused|denied|found|exists?|already)\b|[❌⚠✗✘]", re.IGNORECASE)
_SAYS = frozenset({"print", "info", "debug", "log", "success", "write", "echo", "warning", "error", "warn"})
_WAY = "the program catches an error and says that the work is done"


def hits(package: Package) -> Iterator[Hit]:
    """The first such line of each program."""
    for source in textmap.sources(package):
        if not source.is_tree or source.doubtful or not _CATCHES.matches(source.text):
            continue
        for clause in source.of_kind("except_clause", "catch_clause"):
            said = _said(clause)
            if said is not None:
                row = said.start_point[0]
                yield Hit(source.path, source.first_line + row, source.text.split("\n")[row].strip()[:300], "medium", _WAY, "done")
                break


def _said(clause: Any) -> Any:
    name = _caught(clause)
    body = next((kid for kid in clause.children if kid.type in ("block", "statement_block")), None)
    if not name or body is None:
        return None
    waiting = [body]
    while waiting:
        node = waiting.pop()
        if node.type in ("call", "call_expression"):
            called = textread.text(node.child_by_field_name("function")).rpartition(".")[2].lower()
            given = node.child_by_field_name("arguments")
            if called in _SAYS and given is not None and given.end_byte - given.start_byte < 1000 and _claims(given, name):
                return node
        waiting.extend(reversed(node.children))
    return None


def _caught(clause: Any) -> str:
    """The name that the error has in the clause."""
    held = clause.child_by_field_name("parameter")
    if held is None:
        pattern = next((kid for kid in clause.children if kid.type == "as_pattern"), None)
        held = next((kid for kid in pattern.children if kid.type == "as_pattern_target"), None) if pattern is not None else None
    return textread.text(held) if held is not None else ""


def _claims(given: Any, name: str) -> bool:
    """The words of a line call the work done and nothing else, and the error stands beside them."""
    words, error, waiting = list[str](), False, [given]
    while waiting:
        node = waiting.pop()
        if node.type == "identifier":
            error = error or textread.text(node) == name
        elif not node.children and node.type in ("string_content", "string_fragment", "escape_sequence"):
            words.append(textread.text(node))
        waiting.extend(reversed(node.children))
    said = " ".join(words)
    return error and _DONE.search(said) is not None and _UNSURE.search(said) is None
