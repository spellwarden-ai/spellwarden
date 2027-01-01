"""The readers of dependency manifests and lock files (engine 1.31.0 spec 5.2, 5.3). Pure: a path and its bytes in, a
`ManifestRead` out; nothing is opened, and a file that a requirements file includes with `-r` is named in `includes` for the
caller to read.

| File | Ecosystem | Read |
|---|---|---|
| `package-lock.json`, `npm-shrinkwrap.json` | npm | v1 `dependencies` tree, v2 and v3 `packages` map |
| `yarn.lock` | npm | v1 (its own format) and Berry (YAML with `__metadata`) |
| `pnpm-lock.yaml` | npm | lockfile v6 (`/name@version`) and v9 (`name@version`) keys of `packages` |
| `requirements*.txt` | PyPI | `name==V` and `name===V` lines; other lines unpinned; `-e`, URLs, paths: no registry version |
| `pyproject.toml` | PyPI | PEP 621 dependencies and optional dependencies, PEP 735 dependency groups |
| `uv.lock`, `poetry.lock` | PyPI | `[[package]]` entries |
| `Pipfile.lock` | PyPI | `default` and `develop` |
| `package.json` (`as_format="package-json"`, review osv M5) | npm | `dependencies`, `devDependencies`, `optionalDependencies` |

JSON is read with the engine's line-recording reader (`_json.load_json`, every key's line), TOML with `tomllib`, YAML from one
pass over the parser's events (libyaml's `CSafeLoader` when PyYAML has it), whose nodes carry the line of every key; a node
reached twice (an alias) is `not_yaml`, nesting deeper than `MAX_DEPTH` is `too_deep` before anything deeper is built. A file
over `MAX_ENTRIES` entries is `too_many_entries`. One `(name, version)` named twice in a file is one dependency, at its first
line."""
from __future__ import annotations

import base64
import binascii
import bisect
import posixpath
import re
import tomllib
from collections.abc import Iterator
from typing import Any

import yaml
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from spellwarden_scan import split_words
from spellwarden_scan._json import Obj, Refused, load_json
from spellwarden_scan.model import Dependency, ManifestRead, PinnedArchive
from spellwarden_scan.versions import semver_key

MAX_ENTRIES = 50_000
MAX_DEPTH = 32
MAX_BYTES = 10 * 2**20  # the command's file cap: a manifest over it never reaches the engine
LOCK_NAMES = {"package-lock.json": "package-lock", "npm-shrinkwrap.json": "package-lock", "yarn.lock": "yarn",
              "pnpm-lock.yaml": "pnpm", "uv.lock": "uv", "poetry.lock": "poetry", "Pipfile.lock": "pipfile"}
FORMAT_WORDS = {"package-lock": "package-lock.json", "yarn": "yarn.lock", "pnpm": "pnpm-lock.yaml",
                "package-json": "package.json",
                "requirements": "a requirements file", "pyproject": "pyproject.toml", "uv": "uv.lock", "poetry": "poetry.lock",
                "pipfile": "Pipfile.lock"}
ERRORS = ("not_json", "not_toml", "not_yaml", "not_utf8", "too_deep", "unknown_format_version", "too_many_entries",
          "reader_failed")
_REQUIREMENTS_NAME = re.compile(r"requirements.*\.txt")
_LOADER = yaml.CSafeLoader if getattr(yaml, "__with_libyaml__", False) else yaml.SafeLoader


class _Refusal(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def manifest_format(path: str) -> str | None:
    """The format `read_manifest` reads `path` as, by its base name; None when it is no manifest of the table."""
    name = posixpath.basename(path)
    if name in LOCK_NAMES:
        return LOCK_NAMES[name]
    if name == "pyproject.toml":
        return "pyproject"
    if _REQUIREMENTS_NAME.fullmatch(name):
        return "requirements"
    return None


class _Collector:
    """The dependencies of one file, each `(name, version)` once at its first line, with the counts."""

    def __init__(self, path: str, ecosystem: str, origin: str) -> None:
        self.path, self.ecosystem, self.origin = path, ecosystem, origin
        self.found: dict[tuple[str, str | None], Dependency] = {}
        self.unpinned = 0
        self.not_registry = 0
        self.entries = 0
        self.names: dict[str, None] = {}  # every name the file holds an entry for, looked up or not (review osv M5)
        self.archives: dict[tuple[str, str], PinnedArchive] = {}

    def _count(self) -> None:
        self.entries += 1
        if self.entries > MAX_ENTRIES:
            raise _Refusal("too_many_entries")

    def name(self, name: object) -> None:
        """A name the file holds an entry for, whether or not the entry is looked up: the project's own workspace packages too
        (`ManifestRead.names`)."""
        if isinstance(name, str) and name:
            self.names.setdefault(name, None)

    def add(self, name: str, version: str | None, line: int | None) -> None:
        self._count()
        self.name(name)
        if version is None:
            self.unpinned += 1
        key = (name, version)
        if key not in self.found:
            self.found[key] = Dependency(self.ecosystem, name, version, self.path, line, self.origin)

    def pin(self, name: str, version: str, hashes: tuple[str, ...], *, public: bool | None = None, runs: bool = False) -> None:
        """What the file pins of the archives of a package it was given with `add`. Two entries of one package add up, and one
        that names another registry decides. `public`: None when the file does not say which registry it is."""
        held = self.archives.get((name, version))
        if held is not None:
            hashes = tuple(dict.fromkeys((*held.hashes, *hashes)))
            public = False if False in (public, held.public) else None if None in (public, held.public) else True
            runs = runs or held.runs_on_install
        self.archives[(name, version)] = PinnedArchive(name, version, hashes, public, runs)

    def skip(self, name: object = None) -> None:
        """An entry that names no registry version: counted, never looked up; its name, when known, is in `names`."""
        self._count()
        self.not_registry += 1
        self.name(name)

    def result(self, includes: tuple[str, ...] = (), not_read: tuple[str, ...] = ()) -> ManifestRead:
        return ManifestRead(tuple(self.found.values()), self.unpinned, self.not_registry, None, includes, not_read,
                            tuple(self.names), tuple(self.archives.values()))


def read_manifest(path: str, content: bytes, *, as_format: str | None = None) -> ManifestRead:
    """The dependencies `path` names (spec 5.2), by the format its base name gives (`manifest_format`), or by `as_format` (a
    key of `FORMAT_WORDS`: `requirements` for a file another requirements file includes with `-r`, whatever its name). Never
    raises for any content; a file that cannot be read as its format is a `ManifestRead` with `error` set and no dependency (an
    unexpected exception in a reader is `reader_failed`: the file is unread, never passed). A
    path that is no manifest, or an unknown `as_format`, is a `ValueError` (a caller error)."""
    kind = as_format if as_format is not None else manifest_format(path)
    if kind not in FORMAT_WORDS:
        raise ValueError(f"{path} is not a manifest the engine reads")
    try:
        if content.startswith(b"\xef\xbb\xbf"):
            content = content[3:]
        if kind in ("package-lock", "pipfile", "package-json"):
            reader = {"package-lock": _package_lock, "pipfile": _pipfile_lock, "package-json": _package_json}[kind]
            return reader(path, _json(content))
        text = _utf8(content)
        return {"yarn": _yarn, "pnpm": _pnpm, "requirements": _requirements, "pyproject": _pyproject, "uv": _uv_lock,
                "poetry": _poetry_lock}[kind](path, text)
    except _Refusal as refusal:
        return ManifestRead((), 0, 0, refusal.code)
    except RecursionError:
        return ManifestRead((), 0, 0, "too_deep")
    except Exception:  # noqa: BLE001 - security flag 3: a fault of a reader leaves the file unread (exit 2), never a crash
        return ManifestRead((), 0, 0, "reader_failed")


# --- the hashes of archives (2.0.0) ---------------------------------------------------------------------------------------

_HASH_BYTES = {"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}
_NPM_HOSTS = re.compile(r"https?://registry\.(?:npmjs\.org|yarnpkg\.com)/", re.IGNORECASE)
_PYPI_HOSTS = re.compile(r"https?://(?:pypi\.org|pypi\.python\.org|files\.pythonhosted\.org)(?:/|$)", re.IGNORECASE)


def _hex_hash(value: object) -> tuple[str, ...]:
    """`sha256:<hex>` as the Python lock files write it."""
    kind, _, digest = value.strip().partition(":") if isinstance(value, str) else ("", "", "")
    kind, digest = kind.lower(), digest.lower()
    good = len(digest) == 2 * _HASH_BYTES.get(kind, 0) != 0 and re.fullmatch(r"[0-9a-f]+", digest) is not None
    return (f"{kind}-{digest}",) if good else ()


def _integrity(value: object) -> tuple[str, ...]:
    """`sha512-<base64>`, one or more with a space between, as the npm lock files write it. The strongest kind counts alone, as
    for npm: an archive that matches only a weaker one is another archive."""
    held: dict[str, list[str]] = {}
    for word in value.split()[:20] if isinstance(value, str) else ():
        kind, _, rest = word.partition("-")
        try:
            digest = base64.b64decode(rest.partition("?")[0], validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(digest) == _HASH_BYTES.get(kind.lower()):
            held.setdefault(kind.lower(), []).append(f"{kind.lower()}-{digest.hex()}")
    return tuple(held[max(held, key=_HASH_BYTES.__getitem__)]) if held else ()


def _pin_npm(found: _Collector, name: str, version: str, resolved: object, integrity: object, runs: bool = False) -> None:
    """The archive npm installs is the one the address names, when it names one."""
    name, version = _tarball(resolved) or (name, version)
    public = _NPM_HOSTS.match(resolved) is not None if isinstance(resolved, str) else None
    found.pin(name, version, _integrity(integrity), public=public, runs=runs)


# --- shared -------------------------------------------------------------------------------------------------------------

def _utf8(content: bytes) -> str:
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        raise _Refusal("not_utf8") from None


def _json(content: bytes) -> Any:
    try:
        return load_json(content, max_bytes=MAX_BYTES + 3, max_depth=2 * MAX_DEPTH)
    except Refused as refused:
        raise _Refusal(refused.code if refused.code in ("not_utf8", "too_deep") else "not_json") from None


def _toml(text: str) -> dict:
    try:
        return tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        raise _Refusal("not_toml") from None


def _compose(text: str) -> yaml.Node | None:
    """The document's node tree, built from the parser's events one at a time (security flag 4: `yaml.compose` built the whole
    tree first, and libyaml's composer recursed once per level, so 100,000 nested `[` overflowed the C stack). A collection
    deeper than `MAX_DEPTH` is `too_deep` as soon as its start event is read; an alias (a node reached twice) and a second
    document are `not_yaml`. Nodes carry no resolved tag: the readers use only scalar values and key lines."""
    root: yaml.Node | None = None
    stack: list[yaml.Node] = []  # the open collections
    keys: list[yaml.Node | None] = []  # per open collection, a mapping's key waiting for its value
    documents = 0
    try:
        for event in yaml.parse(text, Loader=_LOADER):
            if isinstance(event, yaml.AliasEvent):
                raise _Refusal("not_yaml")
            if isinstance(event, yaml.DocumentStartEvent):
                documents += 1
                if documents > 1:
                    raise _Refusal("not_yaml")
                continue
            if isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                stack.pop()
                keys.pop()
                continue
            if isinstance(event, yaml.ScalarEvent):
                node: yaml.Node = yaml.ScalarNode(event.tag, event.value, event.start_mark, event.end_mark, style=event.style)
            elif isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
                kind = yaml.MappingNode if isinstance(event, yaml.MappingStartEvent) else yaml.SequenceNode
                node = kind(event.tag, [], event.start_mark, event.end_mark, flow_style=event.flow_style)
            else:
                continue  # stream start and end, document end
            if len(stack) + 1 > MAX_DEPTH:  # the root is depth 1, as `MAX_DEPTH` counts it
                raise _Refusal("too_deep")
            if not stack:
                root = node
            elif isinstance(stack[-1], yaml.SequenceNode):
                stack[-1].value.append(node)
            elif keys[-1] is None:
                keys[-1] = node
            else:
                stack[-1].value.append((keys[-1], node))
                keys[-1] = None
            if isinstance(node, (yaml.MappingNode, yaml.SequenceNode)):
                stack.append(node)
                keys.append(None)
    except yaml.YAMLError:
        raise _Refusal("not_yaml") from None
    return root


def _pairs(node: yaml.Node | None) -> Iterator[tuple[str, yaml.Node, int]]:
    """`(key text, value node, 1-based line of the key)` of a mapping node whose keys are scalars; nothing for any other node."""
    if not isinstance(node, yaml.MappingNode):
        return
    for key, value in node.value:
        if isinstance(key, yaml.ScalarNode):
            yield key.value, value, key.start_mark.line + 1


def _scalar(node: yaml.Node | None, name: str) -> str | None:
    for key, value, _line in _pairs(node):
        if key == name and isinstance(value, yaml.ScalarNode):
            return value.value
    return None


def _npm_name_version(spec: str) -> tuple[str, str]:
    """`name@rest` with a scoped name kept whole (`@scope/name@1.0.0` is `@scope/name` and `1.0.0`)."""
    at = spec.find("@", 1)
    return (spec, "") if at < 0 else (spec[:at], spec[at + 1:])


_NOT_REGISTRY_VERSION = re.compile(r"^(file:|link:|portal:|workspace:|patch:|exec:|git[+:]|github:|gitlab:|bitbucket:"
                                   r"|https?:|\.|/)")


# --- npm ----------------------------------------------------------------------------------------------------------------

def _package_lock(path: str, document: Any) -> ManifestRead:
    if not isinstance(document, Obj):
        raise _Refusal("not_json")
    version = document.get("lockfileVersion")
    if version is not None and version not in (1, 2, 3):
        raise _Refusal("unknown_format_version")
    found = _Collector(path, "npm", "lockfile")
    packages = document.get("packages")
    if isinstance(packages, Obj) and version != 1:
        for key, entry in packages.items():
            if key == "":
                continue
            if "node_modules/" not in key:
                if isinstance(entry, dict) and _registry_url(entry.get("resolved")) and isinstance(entry.get("version"), str):
                    # review osv m2: an entry outside node_modules that names a registry tarball is installed from it
                    _npm_entry(found, entry.get("name") if isinstance(entry.get("name"), str) else key.rsplit("/", 1)[-1],
                               entry, packages.lines[key])
                    continue
                found.name(entry.get("name") if isinstance(entry, dict) else None)
                continue  # a workspace member: the project's own code, like `packages[""]`
            if not isinstance(entry, dict):
                found.skip(key.rsplit("node_modules/", 1)[1])
                continue
            if _workspace_link(entry, packages):
                found.name(key.rsplit("node_modules/", 1)[1])
                continue  # `node_modules/<member>` linking a workspace member: the project's own code, read at its own key
            name = entry.get("name") if isinstance(entry.get("name"), str) else key.rsplit("node_modules/", 1)[1]
            _npm_entry(found, name, entry, packages.lines[key])
        return found.result()
    dependencies = document.get("dependencies")
    if version == 1 or isinstance(dependencies, Obj):
        trees = [dependencies] if isinstance(dependencies, Obj) else []
        for tree in trees:  # breadth first: `trees` grows while it is walked
            for name, entry in tree.items():
                if not isinstance(entry, Obj):
                    found.skip(name)
                    continue
                _npm_entry(found, name, entry, tree.lines[name])
                if isinstance(entry.get("dependencies"), Obj):
                    trees.append(entry["dependencies"])
        return found.result()
    raise _Refusal("unknown_format_version")


def _workspace_link(entry: dict, packages: Obj) -> bool:
    """Whether a v2/v3 entry is a link to a workspace member: `link: true` with a `resolved` that is a key of `packages` below
    the lock's own directory and outside any `node_modules`. A link to a path outside it (`../lib`) or to no entry is not."""
    resolved = entry.get("resolved")
    if entry.get("link") is not True or not isinstance(resolved, str) or resolved not in packages:
        return False
    normal = posixpath.normpath(resolved)
    return (resolved not in ("", ".") and normal == resolved and not normal.startswith(("../", "/")) and normal != ".."
            and "node_modules" not in normal.split("/"))


def _npm_entry(found: _Collector, name: str, entry: dict, line: int) -> None:
    version = entry.get("version")
    resolved = entry.get("resolved")
    if entry.get("link") is True or not isinstance(version, str):
        found.skip(name)
        return
    if version.startswith("npm:"):  # a v1 alias: `"version": "npm:real-name@1.2.3"`
        found.name(name)
        name, version = _npm_name_version(version[4:])
    if _NOT_REGISTRY_VERSION.match(version) or (isinstance(resolved, str) and not resolved.startswith(("https://", "http://"))):
        found.skip(name)
        return
    found.add(name, version, line)
    _resolved_too(found, name, version, resolved, line)
    _pin_npm(found, name, version, resolved, entry.get("integrity"), entry.get("hasInstallScript") is True)


def _registry_url(resolved: object) -> bool:
    return isinstance(resolved, str) and resolved.startswith(("https://", "http://"))


def _tarball(resolved: object) -> tuple[str, str] | None:
    """`(name, version)` of a registry tarball address, `.../<name>/-/<base>-<version>.tgz` (`<name>` may be `@scope/base`,
    behind any path prefix of a private registry); None for any other address."""
    if not _registry_url(resolved):
        return None
    rest = resolved.split("://", 1)[1]
    path = re.split(r"[?#]", rest[rest.find("/"):] if "/" in rest else "", maxsplit=1)[0]  # the engine imports no urllib
    path = re.sub(r"%([0-9A-Fa-f]{2})", lambda escape: chr(int(escape.group(1), 16)), path)
    left, separator, file = path.rpartition("/-/")
    if not separator or not file.endswith(".tgz") or "/" in file:
        return None
    parts = left.strip("/").split("/")
    name = "/".join(parts[-2:]) if len(parts) >= 2 and parts[-2].startswith("@") else parts[-1]
    base = name.rsplit("/", 1)[-1]
    if not base or not file.startswith(base + "-") or len(file) <= len(base) + 5:
        return None
    return name, file[len(base) + 1:-4]


def _resolved_too(found: _Collector, name: str, version: str, resolved: object, line: int | None) -> None:
    """Review osv m2: npm and Yarn install the tarball `resolved` names. When its registry address names another package or
    version than the entry, that one is looked up too (both, never the entry alone: the entry may be the lie, or the address)."""
    named = _tarball(resolved)
    if named is not None and named != (name, version):
        found.add(named[0], named[1], line)


_PACKAGE_JSON_TABLES = ("dependencies", "devDependencies", "optionalDependencies")


def _package_json(path: str, document: Any) -> ManifestRead:
    """The direct requirements of a `package.json` (review osv M5), read only as `as_format="package-json"` for one that a lock
    covers: `dependencies`, `devDependencies` and `optionalDependencies`. An exact version (`1.2.3`, `=1.2.3`, `v1.2.3`) is
    pinned, a range or a tag unpinned, a path, link, URL, git or `workspace:` source names no registry version; `npm:real@1.2.3`
    is `real`. The caller compares each name with the lock's and looks up from here only what the lock lacks."""
    if not isinstance(document, Obj):
        raise _Refusal("not_json")
    found = _Collector(path, "npm", "manifest")
    for table in _PACKAGE_JSON_TABLES:
        entries = document.get(table)
        if not isinstance(entries, Obj):
            continue
        for name, spec in entries.items():
            line = entries.lines[name]
            if not isinstance(spec, str):
                found.skip(name)
                continue
            spec = spec.strip()
            if spec.startswith("npm:"):
                found.name(name)
                name, spec = _npm_name_version(spec[4:])
            if _NOT_REGISTRY_VERSION.match(spec) or "/" in spec or ":" in spec:
                found.skip(name)
                continue
            exact = semver_key(spec) is not None
            found.add(name, (spec[1:] if spec[:1] in ("v", "=") else spec) if exact else None, line)
    return found.result()


def _yarn(path: str, text: str) -> ManifestRead:
    if re.search(r"^__metadata:\s*$", text, re.M):
        return _yarn_berry(path, text)
    found = _Collector(path, "npm", "lockfile")
    header: tuple[str, int] | None = None
    fields: dict[str, str] = {}

    def close() -> None:
        if header is None:
            return
        descriptor, line = header
        name, rest = _npm_name_version(descriptor)
        if rest.startswith("npm:"):  # an alias: `alias@npm:real@^1.0.0`
            found.name(name)
            name, rest = _npm_name_version(rest[4:])
        version, resolved = fields.get("version"), fields.get("resolved")
        if (version is None or _NOT_REGISTRY_VERSION.match(rest) or _NOT_REGISTRY_VERSION.match(version)
                or (resolved is not None and not resolved.startswith(("https://", "http://")))):
            found.skip(name)
        else:
            found.add(name, version, line)
            _resolved_too(found, name, version, resolved, line)
            _pin_npm(found, name, version, resolved, fields.get("integrity"))

    for number, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw[0].isspace():
            if not raw.rstrip().endswith(":"):
                raise _Refusal("not_yaml")
            close()
            first = raw.rstrip()[:-1].split(",")[0].strip()
            header, fields = (first[1:-1] if first.startswith('"') and first.endswith('"') else first, number), {}
            continue
        if header is None:
            raise _Refusal("not_yaml")
        if raw.startswith("  ") and not raw.startswith("   "):
            key, _, value = raw.strip().partition(" ")
            if key in ("version", "resolved", "integrity") and value:
                fields[key] = value.strip().strip('"')
    close()
    return found.result()


def _yarn_berry(path: str, text: str) -> ManifestRead:
    root = _compose(text)
    found = _Collector(path, "npm", "lockfile")
    for key, value, line in _pairs(root):
        if key == "__metadata":
            continue
        resolution = _scalar(value, "resolution")
        version = _scalar(value, "version")
        if resolution is None or version is None:
            found.skip(_npm_name_version(key.split(",", 1)[0].strip())[0])
            continue
        name, rest = _npm_name_version(resolution)
        found.name(_npm_name_version(key.split(",", 1)[0].strip())[0])  # an alias's own name, as package.json writes it
        if rest.startswith("workspace:"):
            found.name(name)
            continue  # the project's own workspaces, like `packages[""]` of a package-lock
        if not rest.startswith("npm:"):
            found.skip(name)
            continue
        found.add(name, version, line)
    return found.result()


_PNPM_VERSION = re.compile(r"(\d{1,4})(?:\.\d{1,4})?")


def _pnpm(path: str, text: str) -> ManifestRead:
    root = _compose(text)
    raw_version = _scalar(root, "lockfileVersion")
    number = _PNPM_VERSION.fullmatch(raw_version) if raw_version is not None else None  # never float(): `inf` overflows int()
    major = int(number.group(1)) if number is not None else None
    if major not in (6, 9):
        raise _Refusal("unknown_format_version")
    found = _Collector(path, "npm", "lockfile")
    packages = next((value for key, value, _line in _pairs(root) if key == "packages"), None)
    for key, value, line in _pairs(packages):
        spec = key[1:] if major == 6 and key.startswith("/") else key
        spec = spec.split("(", 1)[0]  # a peer suffix: `react-dom@18.2.0(react@18.2.0)`
        name, version = _npm_name_version(spec)
        if not version or _NOT_REGISTRY_VERSION.match(version) or "/" in version or ":" in version:
            found.skip(name)
            continue
        found.add(name, version, line)
        resolution = next((held for field, held, _line in _pairs(value) if field == "resolution"), None)
        _pin_npm(found, name, version, _scalar(resolution, "tarball"), _scalar(resolution, "integrity"))
    return found.result()


# --- PyPI ---------------------------------------------------------------------------------------------------------------

def pinned_version(requirement: Requirement) -> str | None:
    """The exact version of a requirement with one specifier `==V` or `===V`; None for any other (a prefix match `==V.*`, a
    range, several specifiers, none)."""
    specifiers = list(requirement.specifier)
    if len(specifiers) != 1 or specifiers[0].operator not in ("==", "===") or specifiers[0].version.endswith(".*"):
        return None
    return specifiers[0].version


def _requirement(found: _Collector, text: str, line: int | None) -> None:
    """One PEP 508 requirement string: pinned, unpinned, or no registry version (a URL, a path, a string that is no
    requirement, which is counted and never guessed at)."""
    try:
        requirement = Requirement(text)
    except InvalidRequirement:
        found.skip()
        return
    if requirement.url is not None:
        found.skip(requirement.name)
        return
    found.add(requirement.name, pinned_version(requirement), line)


_PATH_OR_URL = re.compile(r"^(\.|/|~|[A-Za-z]:[\\/]|[a-z][a-z0-9+.-]*://|file:|git\+)")
# pip's `COMMENT_RE` (`req_file.py`), `(^|\s+)#.*$`, in linear time: the white space before the `#` is left to `strip`
_COMMENT = re.compile(r"(?:^|(?<=\s))#.*$")
# The options pip reads in a requirements file (`req_file.SUPPORTED_OPTIONS` and `SUPPORTED_OPTIONS_REQ`, pip 24), long name ->
# whether it takes a value; the short names and the alias are their long names'. Review osv M3: a long name may be written as
# any prefix that names one option only, as `optparse` reads it.
_PIP_OPTIONS = {"--index-url": True, "--pypi-url": True, "--extra-index-url": True, "--no-index": False, "--constraint": True,
                "--requirement": True, "--editable": True, "--find-links": True, "--no-binary": True, "--only-binary": True,
                "--prefer-binary": False, "--require-hashes": False, "--pre": False, "--trusted-host": True,
                "--use-feature": True, "--global-option": True, "--hash": True, "--config-settings": True}
_PIP_SHORT = {"-i": "--index-url", "-c": "--constraint", "-r": "--requirement", "-e": "--editable", "-f": "--find-links",
              "-C": "--config-settings"}


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """`(first line, text)` of each line of a requirements file as pip reads it (`req_file.join_lines`, `ignore_comments`;
    review osv M3): a line ending in `\\` is joined to the next with nothing between, unless it is a comment line (only white
    space before its `#`), which is never continued; then a `#` at the start or after white space cuts the rest."""
    pending: list[str] = []
    first = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        comment = raw.lstrip().startswith("#")
        if not raw.endswith("\\") or comment:
            if pending:
                pending.append(" " + raw if comment else raw)
                yield first, _COMMENT.sub("", "".join(pending)).strip()
                pending = []
            else:
                yield number, _COMMENT.sub("", raw).strip()
        else:
            if not pending:
                first = number
            pending.append(raw.strip("\\"))
    if pending:
        yield first, _COMMENT.sub("", "".join(pending)).strip()


def _pip_option(word: str) -> str | None:
    """The long option `word` names (`--requirem` is `--requirement`), None when it names none or more than one."""
    if word in _PIP_OPTIONS:
        return word
    named = [option for option in _PIP_OPTIONS if option.startswith(word)]
    return named[0] if len(named) == 1 else None


def _option_line(options: str) -> list[tuple[str, str]] | None:
    """`(long option, value)` of each option of a requirements file's option line, read as pip reads it: split as `shlex` does,
    a long option by any prefix that names one, a value after `=` or in the next word, a short option's value attached
    (`-rfile`) or in the next word; a word that is no option is left over, as pip leaves it. None when pip would refuse the
    line (a quote not closed, an option it does not know or that is ambiguous, a missing value, a value given to a flag)."""
    try:
        words = split_words.split(options)
    except ValueError:
        return None
    found: list[tuple[str, str]] = []
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word == "--":
            break
        if word.startswith("--"):
            name, equals, value = word.partition("=")
            option = _pip_option(name)
            if option is None or (equals and not _PIP_OPTIONS[option]):
                return None
            if _PIP_OPTIONS[option] and not equals:
                if index >= len(words):
                    return None
                value, index = words[index], index + 1
            found.append((option, value))
        elif word.startswith("-") and len(word) > 1:
            option = _PIP_SHORT.get(word[:2])
            if option is None:
                return None
            if len(word) > 2:
                value = word[2:]
            elif index < len(words):
                value, index = words[index], index + 1
            else:
                return None
            found.append((option, value))
    return found


def _requirements(path: str, text: str) -> ManifestRead:
    """A requirements file as pip reads it (review osv M3): a line whose first word starts with `-` is an option line, read
    whole (`-r` and `--requirement` wherever they stand, `-e` a source with no registry version, every other option names no
    package); any other line is a requirement up to its first word that starts with `-` (`--hash` and the like). An option
    line pip would refuse is not read: `not_read` names it, so the file never reads as checked."""
    found = _Collector(path, "PyPI", "manifest")
    includes: list[str] = []
    refused: list[str] = []
    pinned: list[tuple[str, tuple[str, ...]]] = []
    public = None  # pip can have another index in its own settings
    for line, logical in _logical_lines(text):
        if not logical:
            continue
        words = logical.split(" ")  # pip's `break_args_options`: the requirement is the words before the first option
        cut = next((index for index, word in enumerate(words) if word.startswith("-")), len(words))
        if cut == 0:
            options = _option_line(logical)
            if options is None:
                refused.append(f"line {line}, an option line pip would refuse or the scanner cannot read as pip does")
                continue
            for option, value in options:
                if option == "--requirement":
                    includes.append(value)
                elif option == "--editable":
                    found.skip()
                elif option in ("--index-url", "--pypi-url", "--extra-index-url", "--find-links"):
                    public = public if _PYPI_HOSTS.match(value) is not None else False
            continue
        spec = " ".join(words[:cut]).strip()
        if _PATH_OR_URL.match(spec):
            found.skip()
            continue
        _requirement(found, spec, line)
        hashes = tuple(held for one in re.findall(r"--hash(?:=|\s+)(\S+)", " ".join(words[cut:])) for held in _hex_hash(one))
        if hashes:
            pinned.append((spec, hashes))
    for spec, hashes in pinned:
        try:
            requirement = Requirement(spec)
        except InvalidRequirement:
            continue
        version = pinned_version(requirement) if requirement.url is None else None
        if version is not None:
            found.pin(requirement.name, version, hashes, public=public)
    return found.result(tuple(includes), tuple(refused))


# A string or a comment of a TOML document that `tomllib` has read: leftmost-first, so a quote inside a comment or a `#` inside a
# string is consumed by its token. Multi-line forms first.
_TOML_TOKEN = re.compile(r'"""(?:[^"\\]|\\.|"(?!""))*"{3,5}'  # a multi-line basic string
                         r"|'''(?:[^']|'(?!''))*'{3,5}"  # a multi-line literal string
                         r'|"(?:[^"\\\n]|\\.)*"'  # a basic string
                         r"|'[^'\n]*'"  # a literal string
                         r"|#[^\n]*", re.S)  # a comment


def _string_index(text: str) -> tuple[dict[str, list[int]], list[int]]:
    """Every string value of a TOML document mapped to the offsets where it is written, in order, and the offsets where lines
    start: one pass over the text (security flag 2), so each requirement is placed by a dictionary look-up and a bisection,
    never by a search of the text from its table to the end of the file."""
    index: dict[str, list[int]] = {}
    for match in _TOML_TOKEN.finditer(text):
        token = match.group()
        if token.startswith("#"):
            continue
        if token.startswith("'") and not token.startswith("\'\'\'"):
            value = token[1:-1]
        elif token.startswith('"') and not token.startswith('"""') and "\\" not in token:
            value = token[1:-1]
        else:
            try:
                value = tomllib.loads("v = " + token)["v"]
            except (tomllib.TOMLDecodeError, KeyError, ValueError):
                continue
        index.setdefault(value, []).append(match.start())
    starts = [0, *(match.end() for match in re.finditer(r"\n", text))]
    return index, starts


def _pyproject(path: str, text: str) -> ManifestRead:
    document = _toml(text)
    found = _Collector(path, "PyPI", "manifest")
    strings, starts = _string_index(text)
    project = document.get("project") if isinstance(document.get("project"), dict) else {}
    tables: list[tuple[str, list]] = []
    if isinstance(project.get("dependencies"), list):
        tables.append(("[project]", project["dependencies"]))
    optional = project.get("optional-dependencies")
    for _extra, items in (optional.items() if isinstance(optional, dict) else ()):
        if isinstance(items, list):
            tables.append(("[project.optional-dependencies]", items))
    groups = document.get("dependency-groups")
    for _group, items in (groups.items() if isinstance(groups, dict) else ()):
        if isinstance(items, list):
            tables.append(("[dependency-groups]", items))
    build = document.get("build-system") if isinstance(document.get("build-system"), dict) else {}
    if isinstance(build.get("requires"), list):  # PEP 518: what `pip install .` installs to build; PEP 508 strings like the rest
        tables.append(("[build-system]", build["requires"]))
    cursors: dict[str, int] = {}
    for header, items in tables:
        if header not in cursors:
            cursors[header] = max(text.find(header), 0)  # the table's header, else the whole file (an inline table)
        for item in items:
            if not isinstance(item, str):
                continue  # `{include-group = "x"}`: the group it names is read on its own
            offsets = strings.get(item, ())
            at = bisect.bisect_left(offsets, cursors[header])
            line = None
            if at < len(offsets):
                line = bisect.bisect_right(starts, offsets[at])
                cursors[header] = offsets[at] + 1
            _requirement(found, item, line)
    for name in _locked_names(document):
        found.name(name)
    return found.result(not_read=_tables_not_read(document))


def _locked_names(document: dict) -> list[str]:
    """The names of the Poetry tables (beyond `python`) and of `[tool.uv].dev-dependencies`: not read as requirements, but
    a lock beside the file holds them, and review osv M5 compares each name with it (`ManifestRead.names`)."""
    tool = document.get("tool") if isinstance(document.get("tool"), dict) else {}
    poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
    tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    groups = poetry.get("group") if isinstance(poetry.get("group"), dict) else {}
    tables += [group.get("dependencies") for group in groups.values() if isinstance(group, dict)]
    names = [name for table in tables if isinstance(table, dict) for name in table if name != "python"]
    uv = tool.get("uv") if isinstance(tool.get("uv"), dict) else {}
    for item in uv.get("dev-dependencies") if isinstance(uv.get("dev-dependencies"), list) else ():
        try:
            names.append(Requirement(item).name if isinstance(item, str) else "")
        except InvalidRequirement:
            continue
    return names


def _tables_not_read(document: dict) -> tuple[str, ...]:
    """The non-empty Poetry and PDM dependency tables of a pyproject.toml (`ManifestRead.not_read`), and since review osv m1
    `[tool.uv].dev-dependencies` and a `dynamic` dependency list (`[build-system].requires` is read as requirements).
    Poetry's are resolved only by a `poetry.lock` beside the file (the command then reads the lock, never this file); PDM's
    development groups by a `pdm.lock`, which is not read. Either way their packages are not looked up, and the file never
    reads as complete."""
    tool = document.get("tool") if isinstance(document.get("tool"), dict) else {}
    poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
    pdm = tool.get("pdm") if isinstance(tool.get("pdm"), dict) else {}
    tables: list[str] = []
    main = poetry.get("dependencies")
    if isinstance(main, dict) and any(name != "python" for name in main):
        tables.append("[tool.poetry.dependencies]")
    if poetry.get("dev-dependencies"):
        tables.append("[tool.poetry.dev-dependencies]")
    groups = poetry.get("group") if isinstance(poetry.get("group"), dict) else {}
    for name, group in groups.items():
        if isinstance(group, dict) and group.get("dependencies"):
            tables.append(f"[tool.poetry.group.{name}.dependencies]")
    development = pdm.get("dev-dependencies")
    if any(development.values()) if isinstance(development, dict) else development:
        tables.append("[tool.pdm.dev-dependencies]")
    # review osv m1: declared, installed, and not read (a uv.lock beside the file holds the development list)
    uv = tool.get("uv") if isinstance(tool.get("uv"), dict) else {}
    if uv.get("dev-dependencies"):
        tables.append("[tool.uv].dev-dependencies")
    project = document.get("project") if isinstance(document.get("project"), dict) else {}
    dynamic = project.get("dynamic") if isinstance(project.get("dynamic"), list) else []
    if "dependencies" in dynamic or "optional-dependencies" in dynamic:
        tables.append("[project].dynamic (dependencies computed when the package is built)")
    return tuple(tables)


def _package_headers(text: str) -> list[int]:
    """The 1-based line of each `[[package]]` header, in one pass with a running newline count (security flag 1: counting from
    the start for each header grew with the square of the file). More than `MAX_ENTRIES` headers is `too_many_entries`."""
    lines: list[int] = []
    line, offset = 1, 0
    for match in re.finditer(r"^\[\[package\]\][ \t]*$", text, re.M):
        line += text.count("\n", offset, match.start())
        offset = match.start()
        lines.append(line)
        if len(lines) > MAX_ENTRIES:
            raise _Refusal("too_many_entries")
    return lines


def _uv_lock(path: str, text: str) -> ManifestRead:
    document = _toml(text)
    if document.get("version") != 1:
        raise _Refusal("unknown_format_version")
    found = _Collector(path, "PyPI", "lockfile")
    headers = _package_headers(text)
    manifest = document.get("manifest") if isinstance(document.get("manifest"), dict) else {}
    members = {canonicalize_name(member) for member in manifest.get("members", ()) if isinstance(member, str)} \
        if isinstance(manifest.get("members"), list) else set()
    packages = document.get("package") if isinstance(document.get("package"), list) else []
    for index, entry in enumerate(packages):
        line = headers[index] if index < len(headers) else None
        source = entry.get("source") if isinstance(entry, dict) else None
        name, version = (entry.get("name"), entry.get("version")) if isinstance(entry, dict) else (None, None)
        own = isinstance(source, dict) and ("virtual" in source or "editable" in source)
        if own and (source.get("virtual") == "." or source.get("editable") == "."
                    or (isinstance(name, str) and canonicalize_name(name) in members)):
            found.name(name)
            continue  # the project itself, or a member of its workspace (`[manifest] members`)
        if not (isinstance(source, dict) and "registry" in source and isinstance(name, str) and isinstance(version, str)):
            found.skip(name)  # a git, path, directory, editable or url source
            continue
        found.add(name, version, line)
        sdist = entry.get("sdist")
        wheels = entry.get("wheels") if isinstance(entry.get("wheels"), list) else []
        files = [one for one in (sdist, *wheels) if isinstance(one, dict)]
        found.pin(name, version, tuple(held for one in files for held in _hex_hash(one.get("hash"))),
                  public=_PYPI_HOSTS.match(str(source["registry"])) is not None)
    return found.result()


def _poetry_lock(path: str, text: str) -> ManifestRead:
    document = _toml(text)
    found = _Collector(path, "PyPI", "lockfile")
    headers = _package_headers(text)
    packages = document.get("package") if isinstance(document.get("package"), list) else []
    for index, entry in enumerate(packages):
        line = headers[index] if index < len(headers) else None
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str) or not isinstance(entry.get("version"), str):
            found.skip(entry.get("name") if isinstance(entry, dict) else None)
            continue
        source = entry.get("source")
        if isinstance(source, dict) and source.get("type") in ("git", "directory", "file", "url"):
            found.skip(entry["name"])
            continue
        found.add(entry["name"], entry["version"], line)
        files = entry.get("files")
        if files is None and isinstance(document.get("metadata"), dict):  # Poetry before 1.5 keeps them at the end of the file
            kept = document["metadata"].get("files")
            files = kept.get(entry["name"]) if isinstance(kept, dict) else None
        hashes = tuple(held for one in files if isinstance(one, dict) for held in _hex_hash(one.get("hash"))) \
            if isinstance(files, list) else ()
        public = not isinstance(source, dict) or _PYPI_HOSTS.match(str(source.get("url"))) is not None
        found.pin(entry["name"], entry["version"], hashes, public=public)
    return found.result()


def _pipfile_lock(path: str, document: Any) -> ManifestRead:
    if not isinstance(document, Obj):
        raise _Refusal("not_json")
    found = _Collector(path, "PyPI", "lockfile")
    meta = document.get("_meta")
    sources = meta.get("sources") if isinstance(meta, dict) and isinstance(meta.get("sources"), list) else []
    public = {str(one.get("name")): _PYPI_HOSTS.match(str(one.get("url"))) is not None for one in sources
              if isinstance(one, dict)}
    for section in ("default", "develop"):
        packages = document.get(section)
        if not isinstance(packages, Obj):
            continue
        for name, entry in packages.items():
            version = entry.get("version") if isinstance(entry, dict) else None
            if not isinstance(version, str):
                found.skip(name)  # git, path or editable
                continue
            pinned = version[2:].strip() if version.startswith("==") and not version.startswith("===") else None
            found.add(name, pinned or None, packages.lines[name])
            if pinned:
                hashes = entry.get("hashes") if isinstance(entry.get("hashes"), list) else []
                found.pin(name, pinned, tuple(held for one in hashes for held in _hex_hash(one)),
                          public=public.get(entry["index"], False) if isinstance(entry.get("index"), str)
                          else all(public.values()) if public else None)
    return found.result()


# --- workspaces ---------------------------------------------------------------------------------------------------------

WORKSPACE_FILES = ("package.json", "pnpm-workspace.yaml")


def workspace_globs(path: str, content: bytes) -> tuple[str, ...] | None:
    """The member patterns a workspace root declares, as written (`!` negations kept): `workspaces` of a `package.json` (a list,
    or the `packages` list of the object form; npm, Yarn) or `packages` of a `pnpm-workspace.yaml`. None when the file declares
    none or cannot be read (never raises): its members are then not covered by the lock beside it (1.31.0 review r1:F2)."""
    name = posixpath.basename(path)
    try:
        if content.startswith(b"\xef\xbb\xbf"):
            content = content[3:]
        if name == "package.json":
            document = _json(content)
            declared = document.get("workspaces") if isinstance(document, dict) else None
            if isinstance(declared, dict):
                declared = declared.get("packages")
        elif name == "pnpm-workspace.yaml":
            root = _compose(_utf8(content))
            declared = next((value for key, value, _line in _pairs(root) if key == "packages"), None)
            if not isinstance(declared, yaml.SequenceNode):
                return None
            declared = [node.value if isinstance(node, yaml.ScalarNode) else None for node in declared.value]
        else:
            return None
    except (_Refusal, RecursionError):
        return None
    if not isinstance(declared, list) or not all(isinstance(item, str) for item in declared):
        return None
    return tuple(declared)


__all__ = ["ERRORS", "FORMAT_WORDS", "LOCK_NAMES", "MAX_DEPTH", "MAX_ENTRIES", "manifest_format", "pinned_version",
           "read_manifest", "WORKSPACE_FILES", "workspace_globs"]
