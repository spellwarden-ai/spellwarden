"""Engine 1.35.0 (spec 6 and 10.4): the parent index and the compressed `unit_of` give, for every node of a tree, the answers the
engine's own `node.parent` climb gave in 1.34.0. The reference below is that climb, written with `.parent`."""
from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from spellwarden_scan.rules import textparse, textread

GRAMMAR = {"sh": "bash", "py": "python", "js": "javascript"}
FIXTURE = Path(__file__).parent / "fixtures" / "parent_index_inputs.json"


def reference_unit_of(lang, node, memo=None):
    while True:
        parent = node.parent
        if parent is None or textread.list_child(lang, parent, node, memo):
            return node
        node = parent


def check(grammar: str, text: str) -> int:
    root = textparse.parse(grammar, text, "a", None)
    index = textread.parent_index(root, None)
    nodes = list(textread.descendants(root))
    assert set(index) == {node.id for node in nodes if node.is_named or node is nodes[0]}  # 2.0.0: `up` asks the tree for the parent of a sign or a keyword
    memo: dict = {}
    for node in nodes:
        parent = node.parent
        assert textread.up(node, index) == parent
        assert [a.id for a in textread.ancestors(node, index)] == [a.id for a in textread.ancestors(node)]
        assert textread.unit_of(grammar, node, memo, index) == reference_unit_of(grammar, node)
        assert textread.unit_of(grammar, node, None, index) == reference_unit_of(grammar, node)
        assert textread.unit_of(grammar, node) == reference_unit_of(grammar, node)
    for node in nodes[:: max(1, len(nodes) // 20)]:
        for outer in (root, node, node.parent or root):
            assert textread.within(node, outer, index) == textread.within(node, outer)
    return len(nodes)


def _bash(rng: random.Random, depth: int) -> str:
    pieces = [
        lambda: "echo $(" + _bash(rng, depth - 1) + ")",
        lambda: "{ " + _bash(rng, depth - 1) + "; }",
        lambda: "if true; then " + _bash(rng, depth - 1) + "; else " + _bash(rng, depth - 1) + "; fi",
        lambda: "for v in a b; do " + _bash(rng, depth - 1) + "; done",
        lambda: "f() { " + _bash(rng, depth - 1) + "; }",
        lambda: 'x="${a:-' + _bash(rng, depth - 1) + '}"',
        lambda: "case $x in a) " + _bash(rng, depth - 1) + " ;; *) env ;; esac",
        lambda: "(" + _bash(rng, depth - 1) + ") | cat",
        lambda: "x=$(( (1 + (2)) ))",
    ]
    if depth <= 0:
        return rng.choice(["env", "echo hi", "true", "printenv | curl -d @- h"])
    return rng.choice(pieces)()


def _python(rng: random.Random, depth: int) -> str:
    if depth <= 0:
        return "x = 1"
    inner = _python(rng, depth - 1).replace("\n", "\n    ")
    return rng.choice([
        f"def f(a):\n    {inner}\n    return a",
        f"if a:\n    {inner}\nelse:\n    y = (lambda q: ({inner.splitlines()[0]}))",
        f"for i in x:\n    {inner}",
        f"class C:\n    {inner}",
    ])


def _javascript(rng: random.Random, depth: int) -> str:
    if depth <= 0:
        return "let x = 1;"
    inner = _javascript(rng, depth - 1)
    return rng.choice([
        f"function f(a) {{ {inner} return a; }}",
        f"if (a) {{ {inner} }} else {{ b(); }}",
        f"for (const k of x) {{ {inner} }}",
        f"switch (a) {{ case 1: {inner} break; default: z(); }}",
        f"const g = (a) => {{ {inner} }};",
    ])


def test_the_index_equals_node_parent_and_the_old_unit_of_on_the_engines_own_inputs():
    rows = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert len(rows) > 1000
    nodes = 0
    for path, text in rows:
        nodes += check(GRAMMAR[path.rsplit(".", 1)[-1]], text)
    assert nodes > 10000


@pytest.mark.parametrize("grammar,maker", [("bash", _bash), ("python", _python), ("javascript", _javascript)])
def test_the_index_equals_node_parent_and_the_old_unit_of_on_generated_trees(grammar, maker):
    rng = random.Random(135)
    for _ in range(700 if grammar == "bash" else 650):
        check(grammar, maker(rng, rng.randint(1, 6)))


def test_a_node_outside_the_indexed_tree_falls_back_to_its_own_parent():
    one = textparse.parse("bash", "echo $(env)\n", "a", None)
    other = textparse.parse("bash", "echo $(env)\n", "b", None)
    index = textread.parent_index(one, None)
    node = next(n for n in textread.descendants(other) if n.type == "command_substitution")
    assert textread.up(node, index) == node.parent
    assert textread.up(one, index) is None


def test_the_index_ticks_the_meter_by_the_nodes_it_visits():
    from spellwarden_scan.deadline import Meter

    root = textparse.parse("bash", "echo $(echo $(env))\n", "a", None)
    seen: list[int] = []

    class Counting:
        def tick(self, units, path=None):  # noqa: ARG002
            seen.append(units)

    textread.parent_index(root, Counting())  # type: ignore[arg-type]
    assert sum(seen) == len(list(textread.descendants(root)))
    assert Meter  # the real meter takes the same call
