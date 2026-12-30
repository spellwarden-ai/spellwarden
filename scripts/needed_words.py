"""Writes `src/spellwarden_scan/rules/needed_words.py`: what the expressions of the package need to match.

    uv run --locked python scripts/needed_words.py          writes the file
    uv run --locked python scripts/needed_words.py --check  says whether it is up to date

No scan has to work it out then. An expression that is not in the file is worked out when it is asked for: the file only
saves time. Run this after a change of an expression."""
from __future__ import annotations

import importlib
import pathlib
import pkgutil
import sys
from collections.abc import Iterator
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import spellwarden_scan  # noqa: E402
from spellwarden_scan import RuleSet, scan_skill_package  # noqa: E402
from spellwarden_scan.rules import may_match  # noqa: E402

PLACE = ROOT / "src/spellwarden_scan/rules/needed_words.py"
HEAD = '''"""What the expressions of the package need to match (`may_match`), each under a sum of its flags and its text.
Written by `scripts/needed_words.py`: its words, where a list `a|b|c` is cut, the words that are a match by themselves, and
whether a match can be empty."""
from __future__ import annotations

from typing import Any

KNOWN: dict[str, tuple[Any, ...]] = {
'''


def held(value: Any, seen: set[int]) -> Iterator[may_match.Sought]:
    """The lists of expressions that stand in a value."""
    if id(value) in seen:
        return
    seen.add(id(value))
    if isinstance(value, may_match.Sought):
        yield value
    elif isinstance(value, dict):
        for each in value.values():
            yield from held(each, seen)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for each in value:
            yield from held(each, seen)


def expressions() -> dict[str, may_match.Expression]:
    """Those that a module holds as a list, their ways, and those that a scan of the fixtures asks for."""
    found: dict[str, may_match.Expression] = {}
    asked = may_match._about.__wrapped__

    def about(pattern: str, flags: int) -> tuple[Any, ...]:
        one = may_match.Later(pattern, flags)
        found[may_match.key_of(one)] = one
        return asked(pattern, flags)

    may_match._about = about  # type: ignore[assignment]
    for module in pkgutil.walk_packages(spellwarden_scan.__path__, "spellwarden_scan."):
        for sought in held(list(vars(importlib.import_module(module.name)).values()), set()):
            for way in may_match._ways_of(sought):
                may_match._all_words_of(way)
    for folder in sorted({path.parent for path in (ROOT / "fixtures").rglob("SKILL.md")}):
        paths = [path for path in sorted(folder.rglob("*")) if path.is_file() and not path.is_symlink()]
        files = {path.relative_to(folder).as_posix(): path.read_bytes() for path in paths}
        scan_skill_package(files, RuleSet.baseline(), root="")
    may_match._about = asked  # type: ignore[assignment]
    return found


def written() -> str:
    rows = [f"    {key!r}: {may_match.worked_out(one)!r},\n" for key, one in sorted(expressions().items())]
    return HEAD + "".join(rows) + "}\n"


def main() -> int:
    text = written()
    if "--check" in sys.argv[1:]:
        same = PLACE.read_text(encoding="utf-8") == text
        print("up to date" if same else "not up to date: run scripts/needed_words.py")
        return 0 if same else 1
    PLACE.write_text(text, encoding="utf-8")
    print(f"{text.count(chr(10)) - 8} expressions, {len(text) // 1024} KB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
