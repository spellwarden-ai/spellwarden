"""Whose `exec` and `eval` a line of a program writes (engine 2.0.0), read from the syntax tree: SW-SKL-014 is low only for the name of a function
that is defined there, for a longer name (`$eval`) and for the `exec` of a regular expression that the file itself writes down. The method of any
other object, a line outside the tree and a file that may put another function under the name leave the severity as it was."""
from __future__ import annotations

import re
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import regex_exec, textmap, textread, weigh_shell

_WRITTEN = re.compile(rb"(?<![\w])(?:eval|exec)\s*\(")
_CALLS = 32  # of one line that are judged
_JS = frozenset(textmap.JS_EXTENSIONS.values())
_DEFINITIONS = frozenset(("function_declaration", "generator_function_declaration", "function_signature", "method_definition", "method_signature", "abstract_method_signature", "function_definition"))
_SEARCHES = frozenset(("match", "matchAll", "replace", "replaceAll", "search", "split"))  # what a string takes a regular expression for
# a function put under the name `exec`, on whatever object
_PUT = re.compile(r"\.\s*exec\s*=(?!=)|\[\s*[\"'`]exec[\"'`]\s*\]\s*=(?!=)|\bdefinePropert(?:y|ies)\([^\n]{0,200}\bexec\b|\bassign\([^\n]{0,200}(?:\bexec\b|child_process)")
# a prototype used for anything but a member with another name (`Object.prototype.toString`), and an escape that spells a letter of `exec`
_PROTOTYPE = re.compile(r"\.\s*prototype\b(?!\s*\.\s*(?!exec\b)\w|\s*,\s*[\"'](?!exec\b)\w+[\"'])|\[\s*[\"'`]prototype[\"'`]|[\"']prototype[\"']\s*[:,)]|[{,]\s*prototype\s*[,:}]|__proto__|PrototypeOf\b|" + regex_exec._ESCAPED)
_ARROW = re.compile(r"(?:^|\r|\u2028|\u2029|\*/)[^\S\r\n\u2028\u2029]*-->", re.M)  # starts a comment in JavaScript, which the grammar does not know


def _read(package: Package, path: str, line: int) -> textmap.Source | None:
    """The one program a line belongs to, when its tree has no error."""
    held = package.shared.get("weigh_code_sources")
    if held is None:
        held = package.shared["weigh_code_sources"] = {}
        for source in textmap.sources(package):
            for at in range(source.first_line, source.first_line + source.text.count("\n") + 1):
                held.setdefault((source.path, at), []).append(source)
    found = held.get((path, line), [])
    if len(found) != 1 or found[0].lang not in _JS | {"python"} or found[0].nested or found[0].doubtful:
        return None
    return None if found[0].root is None or found[0].root.has_error else found[0]


def _unpatched(package: Package) -> bool:
    """No program of the package changes a prototype, and none puts something under the name `exec`."""
    if "weigh_code_unpatched" not in package.shared:
        texts = [source.text for source in textmap.sources(package) if source.lang in _JS]
        others = [unit.text for unit in package.text_files if not package._is_markdown(unit.path)]
        package.shared["weigh_code_unpatched"] = not any(_PROTOTYPE.search(text) or _PUT.search(text) for text in texts) and not any(_PUT.search(text) for text in others)
    held: bool = package.shared["weigh_code_unpatched"]
    return held


# `eval` or `exec` as a value: what holds it runs code under any name (`const $eval = eval`, `{ exec as $exec }`, `globalThis["eval"]`)
_AS_A_VALUE = re.compile(r"(?:[=:(,?|&\[{]|\breturn|=>)\s*(?:[\w$]+\s*(?:\?\.|\.)\s*)*[\"'`]?(?:eval|exec|execSync|Function)[\"'`]?\s*(?:[;,)\]?|&}\n]|$|as\b)|\b(?:eval|exec)\s*\.\s*(?:bind|call|apply)\b")


_OF_A_PATTERN = re.compile(r"RegExp\s*(?:\?\.|\.)\s*prototype\b|RegExp\s*\[")


def _nothing_put(package: Package) -> bool:
    """No program of the package puts something under the name `exec`, or reaches for what all patterns share."""
    if "weigh_code_put" not in package.shared:
        package.shared["weigh_code_put"] = any(_PUT.search(each.text) or _OF_A_PATTERN.search(each.text) for each in package.text_files if not package._is_markdown(each.path))
    return not package.shared["weigh_code_put"]


def _unpatched_here(package: Package, path: str) -> bool:
    """And the file of the line changes no prototype: for the readers that change only what is shown."""
    held = package.shared.setdefault("weigh_code_unpatched_here", {})
    if path not in held:
        unit = package.file_at(path)
        held[path] = unit is not None and _PROTOTYPE.search(unit.text) is None
    return bool(held[path]) and _nothing_put(package)


def _handed_on(package: Package) -> bool:
    if "weigh_code_handed_on" not in package.shared:
        package.shared["weigh_code_handed_on"] = any(_AS_A_VALUE.search(source.text) is not None for source in textmap.sources(package) if source.lang in _JS | {"python"})
    held: bool = package.shared["weigh_code_handed_on"]
    return held


def _commented(package: Package, source: textmap.Source) -> bool:
    held = package.shared.setdefault("weigh_code_commented", {})
    if id(source) not in held:
        held[id(source)] = _ARROW.search(source.text) is not None
    found: bool = held[id(source)]
    return found


def _patterns(package: Package, source: textmap.Source) -> frozenset[str]:
    """The names of a file that only ever hold a regular expression it writes down, and that nothing is put on."""
    held = package.shared.setdefault("weigh_code_patterns", {})
    if id(source) in held:
        return held[id(source)]
    made = regex_exec._only_called(package)[1]
    good: set[str] = set()
    bad: set[str] = set()
    for node in source.of_kind("shorthand_property_identifier_pattern", "with_statement", "identifier"):
        if node.type in ("shorthand_property_identifier_pattern", "with_statement"):
            bad.add(textread.text(node) if node.type != "with_statement" else "")
        if node.type != "identifier":
            continue
        name, outer = textread.text(node), node.parent
        kind = outer.type
        if kind == "variable_declarator" and outer.child_by_field_name("name") == node:
            value = outer.child_by_field_name("value")
            if value is not None:
                (good if _pattern(package, source, value, made) else bad).add(name)
        elif kind == "assignment_expression" and outer.child_by_field_name("left") == node:
            (good if _pattern(package, source, outer.child_by_field_name("right"), made) else bad).add(name)
        elif kind == "member_expression" and outer.child_by_field_name("object") == node:
            if textread.text(outer.child_by_field_name("property")) not in regex_exec._ASKED:
                bad.add(name)
        elif kind == "arguments":
            called = outer.parent.child_by_field_name("function")
            member = called.child_by_field_name("property") if called is not None and called.type == "member_expression" else None
            if member is None or textread.text(member) not in _SEARCHES:
                bad.add(name)
        elif kind not in _USED:
            bad.add(name)
    held[id(source)] = frozenset() if "" in bad else frozenset(good - bad)
    return held[id(source)]


# where a name is only read and nothing else gets hold of what it stands for
_USED = frozenset(("binary_expression", "unary_expression", "expression_statement", "template_substitution"))


def _pattern(package: Package, source: textmap.Source, node: Any, made: bool) -> bool:
    held = package.shared.setdefault("weigh_code_bytes", {})
    if id(source) not in held:
        held[id(source)] = source.root.text
    data, first = held[id(source)], source.root.start_byte

    def before(at: Any) -> str:
        begin = at.start_byte - first
        return data[max(0, begin - 60):begin].decode("utf-8", "replace")
    return regex_exec._is_pattern(node, before, made)


_MATCH_LOOP = re.compile(r"while\s{0,8}\(\s{0,8}(?:\(\s{0,8})?(?:const\s{1,8}|let\s{1,8})?\w{1,40}\s{0,8}=\s{0,8}[\w$.]{1,80}\.exec\s{0,8}\([^()]{1,200}\)\s{0,8}(?:\)\s{0,8})?(?:!==?\s{0,8}(?:null|undefined)\s{0,8})?\)")  # `while ((m = tag.exec(text)))`
_MATCH_PART = re.compile(r"[\w$/)]\.exec\s{0,8}\([^()]{1,200}\)\s{0,8}(?:\?\.|!)?\[\d\]")  # `pattern.exec(name)[1]`
_PATTERN_NAME = re.compile(r"(?i:regexp?|pattern|matcher|_re|_rx)\)?\.exec\s*\(|(?<=[a-z])(?:Re|Rx)\.exec\s*\(")
_WRITTEN_DOWN = re.compile(r"(?:^|[=(,:?!&|\s])/(?![*/])(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.)*+\]){1,400}+/[dgimsuvy]{0,8}\.exec\s{0,8}\(")  # `/^v(\d+)$/.exec(name)`
_ANY_CALL = re.compile(r"\b(?:eval|exec\w*|spawn\w*|fork|Function|require|import|system)\s{0,8}\(")
_ASKED = re.compile(r"([A-Za-z_$][\w$]*)(?:\.[\w$]+)*\)?\.exec\s{0,8}\(")
_PACKAGES = re.compile(r"(?m)^[^\n]{0,400}?(?:\bfrom\s{0,8}|\brequire\s{0,8}\(\s{0,8}|\bimport\s{0,8}\(\s{0,8})[\"'`](?!\.{1,2}/)[^\n]{0,200}$")


_A_METHOD = re.compile(r"([\w$]+|[)\]/])(?:\?|!)?\.(?:exec|eval)\s{0,8}\(")
_RUNNERS = re.compile(r"(?i:child_?process|run(?:ner)?|exec(?:utor)?|cmd|command|childproc|cp|proc(?:ess)?|shell(?:js)?|sh|bash|terminal|ssh\w*|conn(?:ection)?|client|container|docker|vm|window|global|globalThis|self|builtins?|__builtins__|execa?|util|promisify\w*|os|sys|runtime|host)")


_RUNS_TOO = re.compile(r"(?<![\w$.])(?:eval|exec)\s{0,8}\(|b64decode|\batob\b|fromCharCode|fromhex|unhexlify|decompress|\bdecode\(|Buffer\.from|\b(?:execSync|spawn\w*|child_process|require|import)\b")
_OF_THE_SYSTEM = re.compile(r"(?m)^[^\n]{0,400}?(?:child_process|\bbuiltins\b|__builtins__|\bexeca\b|\bshelljs\b)[^\n]{0,200}$")
_GIVEN_WHOLE = re.compile(r"(?m)^[^\n=]{0,200}=\s{0,8}(?:globalThis|window|global|self|process|os|sys|__import__|importlib)\b[^\n]{0,80}$")


def asks_an_object(package: Package, path: str, line: str) -> bool:
    """Every `exec` and `eval` of the line is the method of an object (`db.exec(sql)`, `rule(x).exec(text)`, `page.eval(...)`), and its name is not one that runs
    commands or stands for the language itself. What the object is stays unknown, so this never makes a finding milder than a marker does."""
    if len(line) > 2_000:
        return False
    asked = list(_A_METHOD.finditer(line))
    if not asked or _RUNS_TOO.search(_A_METHOD.sub(" ", line)) is not None or any(_RUNNERS.fullmatch(one[1]) for one in asked) or not _unpatched_here(package, path):
        return False
    unit = package.file_at(path)
    names = {one[1] for one in asked if one[1][0].isalpha() or one[1][0] in "_$"} - {"this"}
    if unit is None or not names:
        return unit is not None
    word = re.compile(rf"(?<![\w$])(?:{'|'.join(map(re.escape, sorted(names)))})(?![\w$])")
    return not any(word.search(taken.group(0)) for form in (_OF_THE_SYSTEM, _GIVEN_WHOLE) for taken in form.finditer(unit.text))


_WRITTEN_SHORT = re.compile(r"\b(?:eval|exec)\(")
_OF_AN_OBJECT = re.compile(r"[\w$)\]/]\.exec\(")


def only_methods(package: Package, line: str) -> bool:
    """A line of a program that was packed into a few long lines, where each `exec(` is the method of an object and there is no `eval(`: nobody reads
    such a line, and what each object is stays unknown."""
    return len(line) > 2_000 and len(_WRITTEN_SHORT.findall(line)) == len(_OF_AN_OBJECT.findall(line)) > 0 and _nothing_put(package)


def matches_a_pattern(package: Package, path: str, line: str) -> bool:
    """The one call of the line is written as a regular expression is asked: in a loop over its matches, for a part of the match, or by a name that says so.
    That is how it reads and no proof, so it changes what a reader sees first and never what a threshold judges. A name that the file takes from a package
    (`import * as pattern from "child_process"`), or gives another name to there, is none."""
    if len(line) > 2_000 or len(_ANY_CALL.findall(line)) != 1 or not any(form.search(line) is not None for form in (_MATCH_LOOP, _MATCH_PART, _PATTERN_NAME, _WRITTEN_DOWN)) \
            or not (_nothing_put(package) if _MATCH_LOOP.search(line) or _WRITTEN_DOWN.search(line) else _unpatched_here(package, path)):
        return False
    asked, unit = _ASKED.search(line), package.file_at(path)
    if asked is None:
        return True  # `/a|b/.exec(text)`: written down where it is asked
    word = re.compile(rf"(?<![\w$]){re.escape(asked[1])}(?![\w$])")
    return unit is not None and not any(word.search(taken.group(0)) for taken in _PACKAGES.finditer(unit.text))


def names_no_runner(package: Package, path: str, line: int) -> bool:
    """Every `exec(` and `eval(` of the line is the name of a function defined there, a longer name, or the `exec` of a regular expression."""
    source = _read(package, path, line)
    if source is None:
        return False
    row = line - source.first_line
    text = weigh_shell.rows_of(source, package)[row].encode("utf-8", "surrogatepass")
    found = list(_WRITTEN.finditer(text))
    if not found or len(found) > _CALLS:
        return False
    for each in found:
        node = source.root.descendant_for_point_range((row, each.start()), (row, each.start() + 4))
        if node is None or node.type not in ("identifier", "property_identifier"):
            return False
        if textread.text(node) not in ("eval", "exec"):
            if _handed_on(package):
                return False
            continue
        outer = node.parent
        if outer.type in _DEFINITIONS and outer.child_by_field_name("name") == node:
            continue
        if source.lang == "python" or outer.type != "member_expression" or textread.text(node) != "exec" or not _unpatched(package) or _commented(package, source):
            return False
        asked = outer.child_by_field_name("object")
        if not (_pattern(package, source, asked, regex_exec._only_called(package)[1]) or asked.type == "identifier" and textread.text(asked) in _patterns(package, source)):
            return False
    return True


__all__ = ["asks_an_object", "matches_a_pattern", "names_no_runner", "only_methods"]
