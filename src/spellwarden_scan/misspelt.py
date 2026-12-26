"""2.0.0: package names one slip of the hand from a widely used one (SW-DEP-003): two neighbouring letters swapped (`reqeusts`),
a letter doubled (`numpyy`) or one of a double letter left out. Any other letter in between names another honest package far
too often: of 24,000 public skills five install a package with a name one changed, added or missing letter away from a popular
one, and all five mean it. Pure."""

from __future__ import annotations

import re
from collections.abc import Iterator
from functools import lru_cache

from spellwarden_scan.osv import normalise

# the commands that install every package they name, and those that run the first one and give it the rest
_NPM = r"npm\s+(?:i|install|add)|pnpm\s+(?:i|install|add)|yarn\s+(?:global\s+)?add|bun\s+(?:i|install|add)"
_NPM_RUN = r"npx|npm\s+(?:exec|x)|pnpx|pnpm\s+dlx|yarn\s+dlx|bunx|bun\s+x"
_PYPI = (
    r"(?:uv\s+)?pip[\d.]{0,5}\s+(?:install|download)|uv\s+(?:add|tool\s+install)|pipx\s+install"
    r"|(?:poetry|pdm|hatch)\s+add|pipenv\s+install"
)
_PYPI_RUN = r"uvx|uv\s+tool\s+run|pipx\s+run"
_COMMAND = re.compile(
    rf"(?<![\w./-])(?:(?P<npm>{_NPM})|(?P<npm_run>{_NPM_RUN})|(?P<pypi>{_PYPI})|(?P<pypi_run>{_PYPI_RUN}))"
    r"(?P<words>(?:[ \t]+[^\s;|&`<>]{1,120}){1,60})",
    re.IGNORECASE,
)
_NAME = re.compile(r"(@[\w.~-]+/)?[A-Za-z0-9][\w.~-]*")
LONGEST = 100


@lru_cache(maxsize=1)
def _names() -> tuple[dict[str, frozenset[str]], dict[str, frozenset[str]]]:
    from spellwarden_scan.popular_names import KNOWN, POPULAR  # here: 10,000 names that most scans compare nothing with

    return POPULAR, KNOWN


def meant(ecosystem: str, name: str) -> str | None:
    """The widely used package that `name` is one slip from, None when there is none or `name` is widely used itself."""
    name = normalise(ecosystem, name)
    if not 4 <= len(name) <= LONGEST:
        return None
    popular, known = _names()
    targets = popular.get(ecosystem, frozenset())
    if name in targets or name in known.get(ecosystem, frozenset()):
        return None
    for at in range(len(name)):
        for slip in (
            name[:at] + name[at + 1 : at + 2] + name[at] + name[at + 2 :],
            name[:at] + name[at] + name[at:],
            name[:at] + name[at + 1 :] if name[at : at + 1] == name[at + 1 : at + 2] else name,
        ):
            if slip in targets:
                return slip
    return None


def in_commands(text: str) -> Iterator[tuple[str, str, int]]:
    """`(ecosystem, name, line)` of each package that an install or run command in `text` names and `meant` answers for."""
    for number, line in enumerate(text.splitlines(), start=1):
        for match in _COMMAND.finditer(line):
            ecosystem = "npm" if (match["npm"] or match["npm_run"]) else "PyPI"
            words = [word.strip("\"'") for word in match["words"].split()]
            if match["npm_run"] or match["pypi_run"]:
                words = [word for word in words if not word.startswith("-")][:1]
            for word in words:
                named = _NAME.match(word)
                if named is not None and meant(ecosystem, named.group()) is not None:
                    yield ecosystem, named.group(), number


__all__ = ["in_commands", "meant"]
