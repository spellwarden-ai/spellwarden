"""The dependency manifests a scan with `--osv` or `--osv-db` reads (engine 1.31.0 spec 5.2): which files of the file set are
manifests, the segment test that keeps vendored copies out, the locks that cover a `pyproject.toml` or a `package.json` (whose
names each is compared with: review osv M5), and the cap on their number.
Discovery calls `collect` only when a lookup option is in effect; without one nothing here runs.

A path with a segment named `node_modules`, `.venv`, `venv` or `__pycache__` is never a manifest, whatever its name: a walk of
the directory never enters those, but the git listing holds what is tracked (or untracked and not ignored) below them, and a
committed `node_modules` would otherwise be read as thousands of manifests.

Since 1.31.1 `other_ecosystems` names the manifests and lock files of the ecosystems the lookup does not read (Go, Rust, Ruby,
PHP, Maven and Gradle, NuGet, Swift, Dart, Elixir, Deno, Conda): by name only, never read, each one notice and an unread source,
so the lookup is never complete while one exists. A copy in the vendor directory of its own ecosystem (`vendor/` for Go, PHP,
Ruby and Cargo, `deps/` and `_build/` for Elixir, `target/` for Cargo and Maven, ...) is no new manifest when a file of the same
ecosystem stands above that directory, which governs it and is named itself (review F2); with none above, the copy is named."""
from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field

from spellwarden_scan.deadline import Deadline
from spellwarden_scan.manifests import manifest_format, workspace_globs

from spellwarden_cli.report import Notice

MAX_MANIFESTS = 1000
MAX_MANIFEST_BYTES = 256 * 2**20  # review osv m6: the manifests a scan holds in all, as framework code's 256 MiB
VENDORED = frozenset({"node_modules", ".venv", "venv", "__pycache__"})
WAY_OUT = "leave files out with `exclude` in .spellwarden/config.yml"


@dataclass(frozen=True)
class ManifestFile:
    """One manifest discovery read: its scan-root path and its bytes. `locks` (review osv M5): the lock files that hold what
    this manifest installs, for a `pyproject.toml` with a `uv.lock` or `poetry.lock` beside it and a `package.json` an npm lock
    covers; its direct requirements are then compared with those locks' names and only what they lack is looked up from it.
    `format` is the reader's format when the base name does not give it (`package-json`)."""
    path: str
    content: bytes = field(repr=False)
    locks: tuple[str, ...] = ()
    format: str | None = None


@dataclass(frozen=True)
class ManifestCollection:
    """`files` read, in path order; `oversize` the manifests over the file cap (each the error `unreadable` of
    `discover._oversize_files`); `lockless` the `package.json` files with no npm lock file beside them and none at a workspace
    root that names them as members (`_covered`); `errors` the cap's;
    `unread` the count of manifests of the file set that were not read (the oversize ones, every one when their number is over
    the cap, and one whose read failed): the lookup is then never `complete`."""
    files: tuple[ManifestFile, ...] = ()
    oversize: frozenset[str] = frozenset()
    lockless: tuple[str, ...] = ()
    errors: tuple[Notice, ...] = ()
    unread: int = 0
    # review osv m1: the files that declare dependencies the scanner does not read, `(path, what the notice says)`: a
    # `Pipfile` without its lock, a `setup.py`, a `setup.cfg` with `install_requires`
    declared: tuple[tuple[str, str], ...] = ()
    # 1.31.1: the files of ecosystems the lookup does not read, `(path, the ecosystem's words)`, in path order
    other_ecosystems: tuple[tuple[str, str], ...] = ()


def vendored(path: str) -> bool:
    """Whether `path` lies below a `node_modules`, `.venv`, `venv` or `__pycache__` directory (spec 5.2's segment test)."""
    return any(segment in VENDORED for segment in path.split("/")[:-1])


def is_manifest(path: str) -> bool:
    """Whether `path` is read as a manifest: a name of the table (`manifests.manifest_format`) and not vendored. Since review
    osv M5 a `pyproject.toml` with a lock beside it is read too: "the lock wins" for each name the lock holds, never for the
    names it lacks (`python_locks`)."""
    return not vendored(path) and manifest_format(path) is not None


# The other names the lookup reads or names in a notice: a workspace or npm manifest, and the Python files declared but not read
MANIFEST_NAMES = frozenset({"package.json", "pnpm-workspace.yaml", "Pipfile", "setup.py", "setup.cfg"})


def manifest_named(path: str) -> bool:
    """Whether a path's name is one the dependency lookup reads or names (review osv M7: a symbolic link at such a path is
    followed when a lookup option is in effect), outside a vendored directory."""
    return not vendored(path) and (manifest_format(path) is not None or posixpath.basename(path) in MANIFEST_NAMES)


def python_locks(path: str, siblings: Collection[str]) -> tuple[str, ...]:
    """The `uv.lock` and `poetry.lock` beside the `pyproject.toml` at `path` (`siblings`: every path of the file set)."""
    if posixpath.basename(path) != "pyproject.toml":
        return ()
    directory = posixpath.dirname(path)
    return tuple(lock for lock in (posixpath.join(directory, name) for name in ("uv.lock", "poetry.lock")) if lock in siblings)


_NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
# The workspace file each lock honours: npm and Yarn read `workspaces` of package.json, pnpm only pnpm-workspace.yaml.
_WORKSPACE_LOCKS = (("package.json", ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock")),
                    ("pnpm-workspace.yaml", ("pnpm-lock.yaml",)))


MAX_WORKSPACE_PATTERNS = 1000  # 1.31.0 review osv M1: more patterns than this and the workspace file covers no member
MAX_PATTERN_LENGTH = 1024  # one pattern longer than this: the same
MAX_PATTERN_CHARACTERS = 64 * 1024  # all patterns of one workspace file together: the same
MAX_PATTERN_WILDCARDS = 1024  # `?` in all patterns of one workspace file together: the same


class _Expired(Exception):
    """The scan's deadline passed while a `package.json` was being placed (`collect` turns it into `time_limit`)."""


def _check(deadline: Deadline | None) -> None:
    if deadline is not None and deadline.expired():
        raise _Expired


class _Chunk:
    """A piece of a pattern segment between two `*`: literal characters, `?` any one. A literal piece is found with `str.find`;
    one with `?` with the Shift-And walk, one pass over the text whatever the piece holds (linear: review osv M1)."""
    __slots__ = ("text", "size", "masks", "any", "last")

    def __init__(self, text: str) -> None:
        self.text, self.size = text, len(text)
        self.masks: dict[str, int] = {}
        self.any = 0
        for bit, char in enumerate(text):
            if char == "?":
                self.any |= 1 << bit
            else:
                self.masks[char] = self.masks.get(char, 0) | 1 << bit
        self.last = 1 << (self.size - 1) if self.size else 0

    def at(self, text: str, index: int) -> bool:
        """Whether the piece stands in `text` at `index`."""
        if index < 0 or index + self.size > len(text):
            return False
        if not self.any:
            return text.startswith(self.text, index)
        return all(want in ("?", have) for want, have in zip(self.text, text[index:index + self.size], strict=True))

    def find(self, text: str, start: int, end: int) -> int:
        """The first index from `start` where the piece stands in `text[:end]`; -1 when nowhere."""
        if not self.any:
            return text.find(self.text, start, end)
        if not self.size:
            return start if start <= end else -1
        state = 0
        for index in range(start, end):
            state = ((state << 1) | 1) & (self.masks.get(text[index], 0) | self.any)
            if state & self.last:
                return index - self.size + 1
        return -1


def _segment(chunks: tuple[_Chunk, ...], text: str) -> bool:
    """Whether one path segment `text` matches one pattern segment, given as its pieces between stars: `*` any run of
    characters, `?` one character, anything else itself (no bracket class). The pieces are placed leftmost first, which is exact
    for this grammar and linear in the segment (review osv M1: the regular expression this replaced backtracked)."""
    if len(chunks) == 1:
        return chunks[0].size == len(text) and chunks[0].at(text, 0)
    head, *middle, tail = chunks
    if head.size + tail.size > len(text) or not head.at(text, 0) or not tail.at(text, len(text) - tail.size):
        return False
    position, end = head.size, len(text) - tail.size
    for chunk in middle:
        found = chunk.find(text, position, end)
        if found < 0:
            return False
        position = found + chunk.size
    return True


_ANY_SEGMENTS = None  # a `**` segment of a compiled pattern


def _segments(pattern: tuple, parts: Sequence[str]) -> bool:
    """Whether the path `parts` matches the compiled pattern segments, `**` any number of segments: the walk with one point to
    go back to (the walk of a `*` in `_segment`, one level up)."""
    p = t = 0
    star, mark = -1, 0
    while t < len(parts):
        if p < len(pattern) and pattern[p] is not _ANY_SEGMENTS and _segment(pattern[p], parts[t]):
            p += 1
            t += 1
        elif p < len(pattern) and pattern[p] is _ANY_SEGMENTS:
            star, mark = p, t
            p += 1
        elif star >= 0:
            p, mark = star + 1, mark + 1
            t = mark
        else:
            return False
    while p < len(pattern) and pattern[p] is _ANY_SEGMENTS:
        p += 1
    return p == len(pattern)


def workspace_matcher(globs: Sequence[str]) -> Callable[..., bool]:
    """The member test of one workspace file's patterns, built once (1.31.0 review osv M1): a directory (relative to the
    workspace root) is a member when a pattern names it and no later `!` pattern excludes it. A pattern as npm and pnpm write
    it: `*` and `?` within one segment, `**` as a whole segment any number of segments; a leading `./` and a trailing `/` are
    dropped. The test takes the scan's deadline and reads it before each pattern (`_Expired`)."""
    compiled: list[tuple[bool, tuple]] = []
    for raw in globs:
        negated = raw.startswith("!")
        text = (raw[1:] if negated else raw).strip()
        while text.startswith("./"):
            text = text[2:]
        compiled.append((negated, tuple(_ANY_SEGMENTS if segment == "**" else tuple(_Chunk(c) for c in segment.split("*"))
                                        for segment in text.rstrip("/").split("/"))))

    def member(relative: str, deadline: Deadline | None = None) -> bool:
        parts = relative.split("/")
        found = False
        for negated, pattern in compiled:
            if found == negated:  # only a pattern that could change the answer is tried
                _check(deadline)
                if _segments(pattern, parts):
                    found = not negated
        return found

    return member


def _workspace(where: str, content: bytes | None) -> Callable[..., bool] | None:
    """The member test of the workspace file `where`, None when it covers nothing: it cannot be read, declares no member, or
    is past a cap of its patterns (review osv M1): more than `MAX_WORKSPACE_PATTERNS`, one longer than `MAX_PATTERN_LENGTH`,
    more than `MAX_PATTERN_CHARACTERS` in all or more than `MAX_PATTERN_WILDCARDS` `?` in all."""
    globs = workspace_globs(where, content) if content is not None else None
    if (globs is None or len(globs) > MAX_WORKSPACE_PATTERNS or any(len(glob) > MAX_PATTERN_LENGTH for glob in globs)
            or sum(map(len, globs)) > MAX_PATTERN_CHARACTERS or sum(glob.count("?") for glob in globs) > MAX_PATTERN_WILDCARDS):
        return None
    return workspace_matcher(globs)


def _covered(path: str, every: Collection[str], readable: Collection[str], read: Callable[[str], bytes | None],
             declared: dict[str, Callable[..., bool] | None], deadline: Deadline | None = None) -> tuple[str, ...]:
    """The locks of the `package.json` at `path`, none when it has none: the npm locks beside it, else those of the nearest
    ancestor directory up to the scan root
    holding a lock whose workspace file there names this directory as a member (1.31.0 review r1:F2). The strict reading: the
    lock alone is not enough, since a directory below it that is no member (an example, a fixture) is not installed from it, and
    a workspace file that cannot be read covers nothing. `declared` keeps each workspace file's member test, built once; the
    deadline is read before each ancestor and each pattern (`_Expired`)."""
    directory = posixpath.dirname(path)
    beside = tuple(posixpath.join(directory, lock) for lock in _NPM_LOCKS if posixpath.join(directory, lock) in every)
    if beside:
        return beside
    ancestor = directory
    while ancestor:
        _check(deadline)
        ancestor = posixpath.dirname(ancestor)
        relative = directory[len(ancestor) + 1:] if ancestor else directory
        for workspace_file, locks in _WORKSPACE_LOCKS:
            where = posixpath.join(ancestor, workspace_file)
            if where not in every or not any(posixpath.join(ancestor, lock) in every for lock in locks):
                continue
            if where not in declared:  # one over the file cap is not read: no cover
                declared[where] = _workspace(where, read(where) if where in readable else None)
            member = declared[where]
            if member is not None and member(relative, deadline):
                return tuple(posixpath.join(ancestor, lock) for lock in locks if posixpath.join(ancestor, lock) in every)
    return ()


_TIME = ("the scan's time limit was reached before the dependency manifests were all found and read; {left} not looked up, so "
         "the scan is incomplete: leave files out with `exclude` in .spellwarden/config.yml, or raise --time-limit")


def _files(count: int) -> str:
    return f"{count} file" if count == 1 else f"{count} files"


_DECLARED = {"Pipfile": "a Pipfile without a Pipfile.lock beside it: the versions pipenv installs are not known; not looked up",
             "setup.py": "setup.py is a program the scanner neither runs nor reads: what it installs is not looked up",
             "setup.cfg": "setup.cfg declares install_requires, which the scanner does not read; not looked up"}
_INSTALL_REQUIRES = re.compile(rb"install_requires", re.IGNORECASE)


def _declared(every: Collection[str], too_large: Collection[str], read: Callable[[str], bytes | None]) -> list[tuple[str, str]]:
    """Review osv m1: the `Pipfile` files with no `Pipfile.lock` beside them, every `setup.py`, and each `setup.cfg` whose text
    names `install_requires` (one over the file cap, or one that cannot be read, counts too), outside vendored directories."""
    found = []
    for path in sorted(every):
        name = posixpath.basename(path)
        if name not in _DECLARED or vendored(path):
            continue
        if name == "Pipfile" and posixpath.join(posixpath.dirname(path), "Pipfile.lock") in every:
            continue
        if name == "setup.cfg" and path not in too_large:
            content = read(path)
            if content is not None and _INSTALL_REQUIRES.search(content) is None:
                continue
        found.append((path, _DECLARED[name]))
    return found


MAX_ECOSYSTEM_NOTICES = 10  # 1.31.1 (review F4): notices for files of unread ecosystems, then one with the count left out
# 1.31.1: the ecosystems the lookup does not read: (the words a notice names, exact base names and base-name suffixes, both
# compared in lower case (review F3), the directory segments that hold that ecosystem's vendored or built copies, and the family:
# a file below a copy directory is hidden only under a file of the same family in a directory above it, which governs the copy
# (review F2)). Review F5: sibling tools of one registry are one family (dep and Go modules, rebar and mix, SwiftPM, CocoaPods
# and Carthage, Pixi and Conda). Only these names are named: any other name, and any other ecosystem, gives no notice. Review
# F6: `vendor` is a copy directory of every ecosystem.
_SWIFT_COPIES = ("vendor", ".build", "Pods", "Carthage")  # review F6: SwiftPM's build tree, CocoaPods' and Carthage's checkouts
_OTHER_ECOSYSTEMS = (
    ("Go modules", ("go.mod", "go.sum", "go.work", "go.work.sum"), (), ("vendor",), "Go"),
    ("Go dep packages", ("Gopkg.toml", "Gopkg.lock"), (), ("vendor",), "Go"),
    ("Rust crates", ("Cargo.toml", "Cargo.lock"), (), ("vendor", "target"), "Rust"),
    ("Ruby gems", ("Gemfile", "Gemfile.lock", "gems.rb", "gems.locked"), (".gemspec",), ("vendor", ".bundle"), "Ruby"),
    ("PHP Composer packages", ("composer.json", "composer.lock"), (), ("vendor",), "PHP"),
    ("Maven and Gradle packages", ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
                                   "gradle.lockfile", "libs.versions.toml", "build.sbt"), (),
     ("vendor", "target", ".gradle", ".m2"), "Maven"),
    ("NuGet packages", ("packages.config", "packages.lock.json", "Directory.Packages.props", "paket.dependencies", "paket.lock"),
     (".csproj", ".fsproj", ".vbproj"), ("vendor",), "NuGet"),
    ("Swift packages", ("Package.swift", "Package.resolved"), (), _SWIFT_COPIES, "Swift"),
    ("CocoaPods packages", ("Podfile", "Podfile.lock"), (), _SWIFT_COPIES, "Swift"),
    ("Carthage packages", ("Cartfile", "Cartfile.resolved"), (), _SWIFT_COPIES, "Swift"),
    ("Dart and Flutter packages", ("pubspec.yaml", "pubspec.lock"), (), ("vendor", ".dart_tool", ".pub-cache", ".symlinks"),
     "Dart"),
    ("Elixir Hex packages", ("mix.exs", "mix.lock"), (), ("vendor", "deps", "_build"), "Hex"),
    ("Erlang Hex packages", ("rebar.config", "rebar.lock"), (), ("vendor", "deps", "_build"), "Hex"),
    ("Deno packages", ("deno.json", "deno.jsonc", "deno.lock"), (), ("vendor",), "Deno"),
    ("Conda packages", ("environment.yml", "environment.yaml", "conda-lock.yml"), (), ("vendor",), "Conda"),
    ("Pixi packages", ("pixi.toml", "pixi.lock"), (), ("vendor", ".pixi"), "Conda"),
)
# keyed by the lower-cased name (review F3): a case-insensitive file system, and several tools, accept `Pom.xml` or `gemfile`
_OTHER_NAMES = {name.lower(): (words, frozenset(copies), family)
                for words, names, _suffixes, copies, family in _OTHER_ECOSYSTEMS for name in names}
_OTHER_SUFFIXES = tuple((suffix, (words, frozenset(copies), family))
                        for words, _names, suffixes, copies, family in _OTHER_ECOSYSTEMS for suffix in suffixes)


def _ecosystem_of(path: str) -> tuple[str, frozenset[str], str] | None:
    """The words, copy directories and family of the ecosystem whose file `path` is, by its base name in any case; None for
    any other name."""
    lower = posixpath.basename(path).lower()
    found = _OTHER_NAMES.get(lower)
    if found is None:
        found = next((ecosystem for suffix, ecosystem in _OTHER_SUFFIXES
                      if lower.endswith(suffix) and len(lower) > len(suffix)), None)
    return found


def other_ecosystem(path: str) -> str | None:
    """1.31.1: the words of the ecosystem the lookup does not read whose manifest or lock file `path` is, by its base name; None
    for any other file and for one below a `node_modules`, `.venv`, `venv` or `__pycache__` directory. Whether a copy directory
    hides it depends on the rest of the file set (`_other_ecosystems`)."""
    found = _ecosystem_of(path)
    return None if found is None or vendored(path) else found[0]


_DEADLINE_EVERY = 1000  # `_other_ecosystems` reads the deadline after each this many files of each pass


def _other_ecosystems(every: Collection[str], deadline: Deadline | None = None) -> tuple[tuple[str, str], ...]:
    """The files of `every` of an ecosystem the lookup does not read, `(path, words)` in path order. A file below a copy
    directory of its own ecosystem (`vendor`, `target`, `deps`, ...) is hidden only when a file of the same ecosystem stands in
    a directory above that copy directory, at any level (review F2; of the same family since F5): that manifest governs the copy
    and is named itself. With
    none above, the copy is named, so third-party code with no root manifest, and a first-party project that happens to sit in a
    directory named `vendor` or `target`, are never silently left out.
    Linear in the paths' length (security hook on F2): the directories holding a file of each ecosystem form a tree of
    segments, and each path walks it once, segment by segment, remembering whether such a directory was passed; a copy segment
    hides the file iff one was. The deadline is read after every `_DEADLINE_EVERY` files of each pass (`_Expired`)."""
    found: dict[str, tuple[str, frozenset[str], str]] = {}
    for index, path in enumerate(every):
        if index and index % _DEADLINE_EVERY == 0:
            _check(deadline)
        if not vendored(path) and (ecosystem := _ecosystem_of(path)) is not None:
            found[path] = ecosystem
    trees: dict[str, dict] = {}  # per family: segment -> subtree; the key None marks a directory holding one of its files
    for path, (_words, _copies, family) in found.items():
        node = trees.setdefault(family, {})
        for segment in path.split("/")[:-1]:
            node = node.setdefault(segment, {})
        node[None] = True
    named = []
    for index, path in enumerate(sorted(found)):
        if index and index % _DEADLINE_EVERY == 0:
            _check(deadline)
        words, copies, family = found[path]
        node = trees[family]
        governed = None in node
        hidden = False
        for segment in path.split("/")[:-1]:
            if governed and segment in copies:
                hidden = True
                break
            if node is not None:
                node = node.get(segment)
                governed = governed or (node is not None and None in node)
        if not hidden:
            named.append((path, words))
    return tuple(named)


LIMIT_ERRORS = ("dependencies_limit",)  # the lookup's own limits; an oversize manifest is `unreadable` "larger than ..."
REMOTE_TIER = ("; a limit of the lookup the organisation's policy chose (Spellwarden's copy of the OSV database) is a "
               "notice, never an exit code; they may have known vulnerabilities")


def remote_tier(error: Notice) -> Notice:
    """1.34.0 (spec 24, D83 extended; r0:F8): an error a lookup limit gave, as the notice `osv_lookup_incomplete` of the remote
    tier, for a run whose lookup the server chose (no option of the user's): the exit code does not change."""
    words = re.sub(r",? so the scan is incomplete", "", error.message)
    return Notice("osv_lookup_incomplete", error.path, words + REMOTE_TIER)


def is_limit(error: Notice) -> bool:
    """Whether `error` is a lookup limit reached (`remote_tier` makes it a notice under the hosted default): `dependencies_limit`,
    or a dependency file over the file limit (`unreadable`, "larger than ..."). A file that does not parse stays an error."""
    return error.code in LIMIT_ERRORS or (error.code == "unreadable" and error.message.startswith("larger than "))


def collect(paths: Collection[str], read: Callable[[str], bytes | None], too_large: Collection[str], *,
            deadline: Deadline | None = None, links: Collection[str] = ()) -> ManifestCollection:
    """The manifests of the file set (`paths`, read through `read`, which returns None for a file it could not read and records
    that error itself) and of its oversize files (`too_large`). More than `MAX_MANIFESTS` is the error `dependencies_limit` and
    reads none: the scan is incomplete. `deadline` is the scan's `--time-limit` (1.31.0 review osv M1), read before each
    `package.json` is placed and each manifest read: past it, the error `time_limit`, every manifest not yet read is unread and
    every `package.json` not yet placed counts as one without a lock. `links` (1.31.1 review F1): the symbolic links of the file
set, never followed here; one named like a file of an ecosystem the lookup does not read is named like a regular file."""
    every = set(paths) | set(too_large)
    locked = {path: python_locks(path, every) for path in paths if is_manifest(path)}
    oversize = {path for path in too_large if is_manifest(path)}
    declared: dict[str, Callable[..., bool] | None] = {}
    readable = set(paths)
    candidates = sorted(path for path in every if posixpath.basename(path) == "package.json" and not vendored(path))
    chosen = sorted(locked)
    lockless: list[str] = []
    try:  # by name only, nothing is read; a link too, wherever it leads (review F1); under the deadline (security hook on F2)
        others = _other_ecosystems(every | set(links), deadline)
    except _Expired:
        return ManifestCollection(oversize=oversize, lockless=tuple(candidates), unread=len(chosen) + len(oversize),
                                  errors=(Notice("time_limit", "", _TIME.format(left="they were")),))
    for index, path in enumerate(candidates):
        try:
            _check(deadline)
            covered = _covered(path, every, readable, read, declared, deadline)
        except _Expired:
            lockless.extend(candidates[index:])
            left = len(chosen) + len(candidates) - index
            return ManifestCollection(oversize=oversize, lockless=tuple(lockless), unread=len(chosen) + len(oversize),
                                      errors=(Notice("time_limit", path, _TIME.format(left=_files(left))),),
                                      other_ecosystems=others)
        if not covered:
            lockless.append(path)
        elif path in too_large:
            oversize.add(path)
        else:
            locked[path] = covered  # review osv M5: read for its direct requirements, compared with the lock's names
    chosen = sorted(locked)
    oversize = frozenset(oversize)
    declared = tuple(_declared(every, too_large, read))
    if len(chosen) + len(oversize) > MAX_MANIFESTS:
        message = (f"{len(chosen) + len(oversize)} dependency manifests, more than the {MAX_MANIFESTS:,} a scan reads; none was "
                   f"looked up, so the scan is incomplete: {WAY_OUT}")
        return ManifestCollection(oversize=oversize, lockless=tuple(lockless), declared=declared,
                                  errors=(Notice("dependencies_limit", "", message),), unread=len(chosen) + len(oversize),
                                  other_ecosystems=others)
    files = []
    size = 0
    for index, path in enumerate(chosen):
        if deadline is not None and deadline.expired():
            left = len(chosen) - index
            return ManifestCollection(tuple(files), oversize, tuple(lockless), unread=len(oversize) + left, declared=declared,
                                      errors=(Notice("time_limit", path, _TIME.format(left=_files(left))),),
                                      other_ecosystems=others)
        content = read(path)
        if content is not None and size + len(content) > MAX_MANIFEST_BYTES:  # review osv m6: the rest are not read
            left = len(chosen) - index
            message = (f"the dependency manifests reach {MAX_MANIFEST_BYTES // 2**20} MiB; {_files(left)} not looked up, so "
                       f"the scan is incomplete: {WAY_OUT}")
            return ManifestCollection(tuple(files), oversize, tuple(lockless), unread=len(oversize) + left, declared=declared,
                                      errors=(Notice("dependencies_limit", path, message),), other_ecosystems=others)
        if content is not None:
            size += len(content)
            files.append(ManifestFile(path, content, locked[path],
                                      "package-json" if posixpath.basename(path) == "package.json" else None))
    return ManifestCollection(tuple(files), oversize, tuple(lockless), unread=len(oversize) + len(chosen) - len(files),
                              declared=declared, other_ecosystems=others)


__all__ = ["MAX_ECOSYSTEM_NOTICES", "MAX_MANIFESTS", "MAX_MANIFEST_BYTES", "VENDORED", "ManifestCollection", "ManifestFile",
           "collect", "is_manifest",
           "manifest_named", "other_ecosystem", "python_locks",
           "vendored",
           "workspace_matcher", "MAX_WORKSPACE_PATTERNS", "MAX_PATTERN_LENGTH", "MAX_PATTERN_CHARACTERS",
           "MAX_PATTERN_WILDCARDS"]
