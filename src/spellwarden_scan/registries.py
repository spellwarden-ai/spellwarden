"""Which registry a launcher takes a package from (1.37.0), for the advisory check: the same name and version in another registry
is another package. Pure, and no reader of command lines: `rules.config` hands over the options and the variables of one launch.

A package is from another registry only when that is certain: every address that replaces the launcher's own registry, at the
level the launcher reads first, is the URL of another host. An address that is added to the registry replaces nothing, a scope's
address counts for the packages of that scope only, and whatever is unclear (a reference such as `${NAME}`, a path, an option
another tool reads) leaves the package what it is without it: one of the public registry."""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence

from spellwarden_scan.agentconfig import url_parts

PUBLIC_HOSTS = {"npm": frozenset({"registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com"}),
                "PyPI": frozenset({"pypi.org", "pypi.python.org", "files.pythonhosted.org"})}
# The tool behind each launcher word.
TOOLS = {"npx": "npm", "npm": "npm", "pnpx": "pnpm", "pnpm": "pnpm", "yarn": "yarn", "bunx": "bun", "bun": "bun", "uvx": "uv",
         "uv": "uv", "pipx": "pipx"}
# What replaces the tool's own registry, and what adds a source beside it. Yarn's and Bun's commands document no option for it.
OWN_OPTIONS = {"npm": ("--registry",), "pnpm": ("--registry", "--config.registry"), "yarn": (), "bun": (),
               "uv": ("--default-index", "--index-url", "-i"), "pipx": ("--index-url", "-i")}
ADDED_OPTIONS = {"uv": ("--index", "--extra-index-url"), "pipx": ("--extra-index-url",)}
LINK_OPTIONS = {"uv": ("--find-links", "-f"), "pipx": ("--find-links", "-f")}
_NPM = ("NPM_CONFIG_REGISTRY", "npm_config_registry", "*npm_config_registry")  # npm and pnpm read it in any case
OWN_VARIABLES = {"npm": _NPM, "pnpm": _NPM, "yarn": ("YARN_NPM_REGISTRY_SERVER",),
                 "bun": ("BUN_CONFIG_REGISTRY", "NPM_CONFIG_REGISTRY", "npm_config_registry"),
                 "uv": ("UV_DEFAULT_INDEX", "UV_INDEX_URL"), "pipx": ("PIP_INDEX_URL",)}
ADDED_VARIABLES = {"uv": ("UV_INDEX", "UV_EXTRA_INDEX_URL"), "pipx": ("PIP_EXTRA_INDEX_URL",)}
LINK_VARIABLES = {"uv": ("UV_FIND_LINKS",), "pipx": ("PIP_FIND_LINKS",)}
VARIABLES = frozenset(name for table in (OWN_VARIABLES, ADDED_VARIABLES, LINK_VARIABLES) for names in table.values()
                      for name in names)
_SCOPED = re.compile(r"npm_config_@[^:]+:registry")
_HOST = re.compile(r"[a-z0-9._-]+|[0-9a-f:.]*:[0-9a-f:.]*")
_NAMED = re.compile(r"[A-Za-z0-9_.-]+=(?=[A-Za-z][A-Za-z0-9+.-]*://)")  # uv's `--index name=https://...`
PUBLIC, OTHER, UNCLEAR = "public", "other", "unclear"


def address(ecosystem: str, value: str) -> str:
    """What the address `value` names: `public`, whatever its scheme, port and path; `other`, an http or https URL of another
    host; or `unclear`."""
    text = value.strip().strip("\"'").strip()
    parts = url_parts(text)
    if parts is None or parts.scheme not in ("http", "https") or "\\" in text.split("/", 3)[2]:
        return UNCLEAR
    host = parts.host.rstrip(".")
    if host in PUBLIC_HOSTS[ecosystem]:
        return PUBLIC
    return OTHER if _HOST.fullmatch(host) else UNCLEAR


def variable(name: str) -> str | None:
    """The name a variable is kept under, or None when no launcher takes a registry from it. npm's are kept apart when they are in
    a case that only npm and pnpm read."""
    if name in VARIABLES and not name.startswith("*"):
        return name
    lower = name.lower()
    return "*" + lower if lower == "npm_config_registry" or _SCOPED.fullmatch(lower) else None


def environment(pairs: Iterable[tuple[str, object]]) -> dict[str, str | None]:
    """The registry variables among `pairs`; two names npm reads as one are unclear."""
    found: dict[str, str | None] = {}
    for name, value in pairs:
        key = variable(name)
        if key is not None and isinstance(value, str):
            found[key] = "" if key.startswith("*") and key in found else value
    return found


def is_option(tool: str, option: str) -> bool:
    """Whether the tool takes the address of a registry or of a package source with `option`."""
    return any(option in table.get(tool, ()) for table in (OWN_OPTIONS, ADDED_OPTIONS, LINK_OPTIONS)) or (
        tool in ("npm", "pnpm") and option.startswith("--@") and option.endswith(":registry"))


def from_elsewhere(tool: str, ecosystem: str, package: str, options: Sequence[tuple[str, str]],
                   variables: Mapping[str, str | None]) -> bool:
    """Whether `tool` certainly takes `package` from another registry than the public one, with these options before the package
    and these variables (`environment`; None is an unset one)."""
    def given(names: Iterable[str]) -> list[str]:
        return [value for option, value in options if option in names]

    def kept(names: Iterable[str]) -> list[str]:
        return [value for name in names if (value := variables.get(name)) is not None]

    own: list[str] = []
    if tool in ("npm", "pnpm") and package.startswith("@"):  # a scope's address comes before the registry's at every level
        scope = package.partition("/")[0]
        own = given((f"--{scope}:registry",)) or kept((f"*npm_config_{scope.lower()}:registry",))
    own = own or given(OWN_OPTIONS[tool]) or kept(OWN_VARIABLES[tool])
    if not own or any(address(ecosystem, value) != OTHER for value in own):
        return False
    added = [*given(ADDED_OPTIONS.get(tool, ())), *kept(ADDED_VARIABLES.get(tool, ()))]
    links = [*given(LINK_OPTIONS.get(tool, ())), *kept(LINK_VARIABLES.get(tool, ()))]
    return (all(address(ecosystem, _NAMED.sub("", word, count=1)) == OTHER for value in added for word in value.split())
            and all(address(ecosystem, word) != PUBLIC for value in links for word in re.split(r"[\s,]+", value)))


__all__ = ["ADDED_OPTIONS", "ADDED_VARIABLES", "OWN_OPTIONS", "OWN_VARIABLES", "PUBLIC_HOSTS", "TOOLS", "address", "environment",
           "from_elsewhere", "is_option", "variable"]
