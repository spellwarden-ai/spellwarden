"""Engine 1.34.0 (text reading model spec 3.2 and 3.8): the shared definitions of the text rules on a syntax tree: a unit and the
statement list it stands in, and a name or a literal as the interpreter reads it (NFKC identifiers, decoded escapes, constant
concatenation in Python; escapes in JavaScript; quote removal, ANSI-C strings and base names in the shell)."""
from __future__ import annotations

import pytest

from spellwarden_scan.rules import textparse, textread


def tree(grammar: str, text: str):
    return textparse.parse(grammar, text, "a", None)


def first(root, kind: str):
    return next(node for node in textread.descendants(root) if node.type == kind)


def test_a_unit_is_the_child_of_a_statement_list_and_a_compound_statements_header_is_its_own_unit():
    root = tree("bash", "if true; then\n  env\nfi\nfor v in a; do\n  echo $v\ndone\n")
    env = next(node for node in textread.descendants(root) if node.type == "command" and textread.text(node) == "env")
    assert textread.text(textread.unit_of("bash", env)) == "env"  # the `then` branch is a list of its own
    header = first(root, "if_statement")
    assert textread.unit_of("bash", first(root, "command")) == header  # `true` is in the header
    echo = next(node for node in textread.descendants(root) if node.type == "command" and textread.text(node).startswith("echo"))
    assert textread.unit_of("bash", echo) == echo


def test_python_and_javascript_units_follow_their_blocks():
    root = tree("python", "def f(a):\n    x = a\n    return x\n")
    call = next(node for node in textread.descendants(root) if node.type == "assignment")
    assert textread.function_of("python", call) is not None and textread.unit_of("python", call).type == "expression_statement"
    js = tree("javascript", "function f(a) { const x = a; return x; }\nswitch (a) { case 1: foo(); break; }\n")
    foo = next(node for node in textread.descendants(js) if node.type == "call_expression" and textread.text(node) == "foo()")
    assert textread.unit_of("javascript", foo).type == "expression_statement"


def test_siblings_after_a_unit_are_the_later_units_of_its_own_list_only():
    root = tree("python", "a = 1\nb = 2\nif a:\n    c = 3\n    d = 4\n")
    first_unit = root.children[0]
    assert [textread.text(unit) for unit in textread.siblings_after("python", first_unit)][:2] == ["b = 2", "if a:\n    c = 3\n    d = 4"]


def test_c_a9_python_reads_identifiers_in_nfkc_decodes_escapes_and_folds_constant_concatenation():
    root = tree("python", "\uff4f\uff53.environ\nx = 'en' 'v'\ny = 'e' + '\\x6e' + 'v'\nz = f'{a}'\nw = b'ab'\n")
    attribute = first(root, "attribute")
    assert textread.py_dotted(attribute) == "os.environ"
    values = [textread.py_string(node) for node in textread.descendants(root)
              if node.type in ("concatenated_string", "binary_operator", "string")
              and node.parent is not None and node.parent.type == "assignment"]
    assert values == ["env", "env", None, "ab"]


def test_c_a9_aliases_are_followed_one_level():
    root = tree("python", "o.environ\n")
    assert textread.py_dotted(first(root, "attribute"), {"o": "os"}) == "os.environ"


def test_c_a9_javascript_escapes_and_constant_members_are_read_as_the_engine_reads_them():
    root = tree("javascript", 'process["\\x65nv"]; process.\\u0065nv;\nconst s = "a" + `b`;\n')
    subscript, member = first(root, "subscript_expression"), first(root, "member_expression")
    assert textread.js_dotted(subscript) == "process.env"
    assert textread.js_string(first(root, "binary_expression")) == "ab"
    assert textread.js_unescape("\\u{65}\\x6e\\v") == "en\v"
    assert member is not None


@pytest.mark.parametrize(("source", "value"), [
    ("e\"\"nv", "env"), ("'env'", "env"), ("\\env", "env"), ("$'\\x65nv'", "env"), ("\"e\"'n'v", "env"),
    ("/usr/bin/env", "/usr/bin/env"), ("${NAME:-env}", "env"), ("${NAME-env}", "env"), ("$NAME", None), ("$(echo env)", None)])
def test_c_a9_shell_quote_removal_ansi_c_and_defaults_give_the_word_the_shell_reads(source, value):
    root = tree("bash", f"{source}\n")
    word = first(root, "command").child_by_field_name("name")
    assert textread.sh_value(word) == value


def test_a_default_is_used_only_when_the_name_has_no_value_and_a_resolver_gives_one_binding():
    root = tree("bash", "${NAME:-fallback}\n")
    word = first(root, "command").child_by_field_name("name")
    assert textread.sh_value(word, lambda name: "bound" if name == "NAME" else None) == "bound"
    assert textread.sh_value(word, lambda _name: "") == "fallback"


def test_base_names_compare_commands_by_their_last_path_segment():
    assert [textread.base_name(word) for word in ("/usr/bin/env", "./node_modules/.bin/npm", "env")] == ["env", "npm", "env"]


@pytest.mark.parametrize(("line", "name", "wrapper"), [
    ("env A=1 make all", "make", "env"), ("sudo -u root env", "env", "env"), ("exec nice -n 5 ls", "ls", "nice"),
    ("env", "env", "env"), ("command -v git", "git", "command"), ("ls -l", "ls", "")])
def test_wrappers_are_taken_off_before_a_command_is_judged(line, name, wrapper):
    cmd = textread.shell_command(first(tree("bash", line + "\n"), "command"))
    assert (cmd.name, cmd.wrapper) == (name, wrapper)


def test_more_wrappers_than_the_depth_are_read_as_the_environment_never_as_a_pass(monkeypatch):
    monkeypatch.setattr(textread, "_WRAPPER_DEPTH", 2)
    cmd = textread.shell_command(first(tree("bash", "sudo nice time ls\n"), "command"))
    assert cmd.name == "env"
