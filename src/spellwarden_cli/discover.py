"""Items from the file set (spec 6.5). Every document and skill is keyed by
its scan-root-relative path, so a file reached both by the global filename
rules and through a plugin is parsed once and listed once (one owner per
file). Only skill packages and configuration documents are read (plan P12)."""
from __future__ import annotations

import bisect
import errno
import functools
import ntpath
import os
import posixpath
import re
import stat
import sys
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import NamedTuple

from spellwarden_scan import parse_agent_card
from spellwarden_scan.a2a import AgentCardDocument
from spellwarden_scan.agentconfig import MAX_PLUGINS, ConfigDocument, parse_document, reference_kind
from spellwarden_scan.archive import DEFAULT_LIMITS
from spellwarden_scan.containers import document_name, package_over
from spellwarden_scan.codeservers import is_candidate as _code_candidate
from spellwarden_scan.deadline import Deadline
# The skill-file rule and the folding of names live in the engine (O3 plan P52): the gate's package identity and this
# module must call a file a skill file for the same reasons. `_fold`: NFC, then case folding, as macOS and Windows open
# names and as the `case_collision` check of the file set compares paths (6.4); targets and references are never
# resolved through it (`_Builder.twin`), and outputs keep each path as written.
from spellwarden_scan.identity import fold_skill_name as _fold
from spellwarden_scan.identity import is_loaded_variant as _is_loaded_variant
from spellwarden_scan.identity import is_skill_file as _is_skill_file
from spellwarden_scan.identity import is_skill_name_variant as _is_skill_name_variant
from spellwarden_scan.relpath import UnsafePath, contain

from spellwarden_cli import (
    closed_folders, dependency_folders, distant_links, framework_code, instruction_files, manifest_files, nested_repositories,
    paths, userdocs)
from spellwarden_cli.files import FILE_MAX, FileEntry, FileSet, inside_installed, source_times
from spellwarden_cli.report import Notice

SKILL_FILE = "SKILL.md"
MAX_CARDS = 300  # discovered and listed agent cards together (O4 spec 6.3; 300 since 1.13.0); more is the error `a2a_cards_limit`
# 1.18.0: the paths the pre-commit hook runs on (`.pre-commit-hooks.yaml`, written from this by scripts/write_hooks_yaml.py):
# every kind of path a scan discovers as agent content or settings, and more, since a regular expression cannot know which
# folders hold a SKILL.md: SKILL.md anywhere, everything under the agent folders, the MCP configuration names, a plugin's hooks
# file, the instruction file names and agent cards. Since 1.20.0 also everything under `.gemini`, `.devin`, `.windsurf`, `.agents`
# and four `.github` folders, and the memory-file variants (Engine 1.20.0: scan selection, 7.17). A local plugin's `commands/`
# and `agents/`, and the target of a followed link, cannot be told from ordinary folders by a pattern. The scan itself always
# covers the whole root, so a change this misses is judged the next time the hook runs, or in CI. Matched with `re.search`
# against a POSIX path, whatever its case.
AGENT_CONTENT_REGEX = (
    r"(?i)(^|/)("
    r"skill\.md"
    r"|(skills|\.claude|\.cursor|\.codex|\.gemini|\.devin|\.windsurf|\.agents|\.vscode|\.claude-plugin|\.spellwarden"
    r"|\.well-known)/.+"
    r"|\.github/(hooks|instructions|agents|copilot)/.+"
    r"|\.mcp\.json|mcp\.json|claude_desktop_config\.json|hooks/hooks\.json"
    r"|agents\.md|claude\.md|gemini\.md|claude\.local\.md|agents\.(override|local)\.md|agent\.md"
    r"|\.github/copilot-instructions\.md|\.cursorrules|\.windsurfrules"
    r"|agent-card\.json"
    r")$"
)
_ITEM_KIND = {"mcp": "mcp-config", "settings": "settings", "marketplace": "marketplace", "hooks": "hooks",
              "plugin": "plugin-manifest"}


@dataclass(frozen=True)
class Item:
    kind: str
    path: str
    name: str
    plugin: str | None = None
    # Instruction files only (kind `instructions`, Phase 3 batch 1 spec 10.3): the `format` of the table of
    # `instruction_files` and the front matter of a rule file, None when it has none or it could not be read.
    format: str | None = None
    front_matter: dict | None = field(default=None, hash=False)
    # `scan --user` only (phase 3 batch 2a spec 11.3): the clients whose table rows reach the item, in the order of
    # `clients.CLIENTS`, and the project directory of a project-scoped server (`~/...` or `outside-home:<8 hex>/<name>`).
    # Written only when set, so a repository report is byte-identical to 1.13.0's.
    clients: tuple[str, ...] = ()
    scope: str | None = None
    # 1.33.0 (skill recall spec 10.6): skills only, the files of the package that are on disk (R-SHIP) and the files the listing
    # of 1.32.0 did not list (judged, never hashed). Written only when not zero, so every other report is as 1.32.0 wrote it.
    on_disk: int = 0
    unlisted: int = 0

    def to_dict(self) -> dict:
        data = {"kind": self.kind, "path": self.path, "name": self.name, "plugin": self.plugin}
        if self.kind == "instructions":  # written for these items only, so every other item is byte-identical to 1.12.0's
            data["format"], data["front_matter"] = self.format, self.front_matter
        if self.clients:
            data["clients"] = list(self.clients)
        if self.scope is not None:
            data["scope"] = self.scope
        if self.on_disk:
            data["on_disk"] = self.on_disk
        if self.unlisted:
            data["unlisted"] = self.unlisted
        return data


@dataclass(frozen=True)
class SkillPackage:
    path: str  # the skill directory, "." for a SKILL.md at the scan root (plan P13)
    name: str
    files: dict[str, bytes] = field(hash=False)
    executable: frozenset[str] = frozenset()
    plugin: str | None = None
    # member links that could not be followed (r2:F6): link path -> target text, hashed into the lock, never scanned
    links: dict[str, bytes] = field(default_factory=dict, hash=False)
    # a case variant of SKILL.md where agents load skills (`skills/<name>/skill.md`), as written; None for SKILL.md
    variant: str | None = None
    # member links followed to the lock itself (`lockfile.LOCK_PATH`): scanned, left out of the lock hash
    own: frozenset[str] = frozenset()
    # the skill directories inside this one (`identity.nested_skill_roots` over the file set), scan-root paths: their
    # files are not part of this package's identity
    nested: tuple[str, ...] = ()
    # the files the followed member links point at, scan-root paths (O3 spec 6.6: a change to one is a change to the skill)
    targets: frozenset[str] = frozenset()
    # 1.13.0 (Phase 3 batch 1 spec 10.2): the instruction files this skill owns, scan-root paths, which its scan reads as
    # Markdown whatever their suffix (a `.mdc`, `.cursorrules` or `.windsurfrules` file); empty with `instructions: false`
    markdown: frozenset[str] = frozenset()
    # 1.30.1 (engine 1.30.1 spec 5.1.4): for each accepted directory link of `links`, the directory of the file set it names,
    # both scan-root paths (`_Resolution.directory`); `skill_identity.skill_hashes` folds them into the identity
    directories: dict[str, str] = field(default_factory=dict, hash=False)
    # 1.33.0 (skill recall spec 7.9, 10.6): the `.pyc` files the listing of 1.32.0 did not list (`FileSet.caches`), judged by the
    # engine and never hashed: not in `files`, so the lock, the identity and the connected gate read what they read in 1.32.0.
    # `on_disk`: the paths of `files` and `caches` that are on disk (spec 3, R-SHIP)
    caches: dict[str, bytes] = field(default_factory=dict, hash=False)
    on_disk: frozenset[str] = frozenset()
    # 1.33.0 (owner decision D42): the modification time on disk, whole seconds, of the source of each on-disk cache
    # (`files.source_times`), handed to the engine as `source_times`
    source_times: dict[str, int] = field(default_factory=dict, hash=False)
    # 1.37.0, set by `scan --user` only: the paths under the skill that its walk did not read, so that it has no package hash;
    # and, for a skill in a git work tree inside the home, that work tree and the skill's directory on disk
    left_out: tuple[str, ...] = ()
    work_tree: tuple[str, str] | None = None
    # 1.49.0: the scripts of the skill's dependency folders that can hold a payload (`dependency_folders.read`), judged by
    # SW-SKL-004 alone and in no hash
    vendored: dict[str, bytes] = field(default_factory=dict, hash=False)
    # 2.2.0: the paths of `caches` that `closed_folders.read` gave
    closed: frozenset[str] = frozenset()
    # 2.3.0: only the setting `dependency_folders` finds this skill: every skill file directly in its directory is an added entry
    added: bool = False

    def is_added_file(self, path: str, *, link: bool = False) -> bool:
        """2.3.0: whether a path that the setting `dependency_folders` added to the listing below this skill's directory, outside
        the skills nested in its package, is an added file of the skill: judged with it, and in no hash. For a skill that a scan
        without the setting finds, every such path is one. A skill that only the setting finds holds its files as in any folder,
        but those in a dependency folder below its own directory; `link` says that `path` is a symbolic link, which then counts
        by its own name too."""
        return _is_added_file(self.path, self.added, path, link)

    def without(self, paths: Collection[str]) -> SkillPackage:
        """The skill without these files of its closed folders."""
        return replace(self, caches={path: content for path, content in self.caches.items() if path not in paths},
                       on_disk=self.on_disk - frozenset(paths), closed=self.closed - frozenset(paths))

    def engine_key(self) -> str:
        """The key the engine reads the skill file under (`frontmatter.skill_md_path`)."""
        return SKILL_FILE if self.path == "." else f"{self.path}/{SKILL_FILE}"

    def engine_files(self) -> dict[str, bytes]:
        """`files` as the engine reads them: a case variant under `engine_key()`, every other path as written."""
        if self.variant is None:
            return self.files
        return {self.engine_key() if path == self.variant else path: content for path, content in self.files.items()}

    def judged_files(self) -> dict[str, bytes]:
        """1.33.0: what `scan_skill_package` judges: `engine_files()` and the unlisted caches (passed as `unlisted`)."""
        return {**self.engine_files(), **self.caches}

    def engine_executable(self) -> frozenset[str]:
        if self.variant is None or self.variant not in self.executable:
            return self.executable
        return (self.executable - {self.variant}) | {self.engine_key()}

    def as_written(self, path: str) -> str:
        """A path the engine reported, as the package writes it: `engine_key()` back to the variant."""
        return self.variant if self.variant is not None and path == self.engine_key() else path


@dataclass(frozen=True)
class PluginDir:
    path: str  # the plugin directory; files keyed by scan-root-relative paths, like SkillPackage.files
    files: dict[str, bytes] = field(hash=False)
    links: dict[str, bytes] = field(default_factory=dict, hash=False)  # as SkillPackage.links
    own: frozenset[str] = frozenset()  # as SkillPackage.own


@dataclass(frozen=True)
class InstructionFile:
    """An instruction file (Phase 3 batch 1 spec 10.2): `path` is the scan-root path, `name` the file name without its directory,
    `format` one of `instruction_files.FORMATS`, `front_matter` as `instruction_files.front_matter_of` read it, `content` the
    bytes (a followed link holds its target's, under the link's path). `plugin` (Engine 1.20.0: scan selection, 7.7) names the
    local plugin directory whose `commands/` or `agents/` holds the file, None for every other file. `executable` (1.28.0, spec
    4.4) is the file's executable bit as the file set lists it, the same `FileEntry.executable` skills use (a followed link's is
    its target's); the scan passes it to the engine, so an executable file with a `#!` first line is read as a script."""
    path: str
    name: str
    format: str
    front_matter: dict | None
    content: bytes = field(hash=False)
    plugin: str | None = None
    executable: bool = False


@dataclass(frozen=True)
class CardFile:
    """A file to be checked as an A2A agent card (O4 spec 6.3). `path_form` is `well_known`, `legacy_path`, `named` or
    `listed` (`a2a.cards`); `content` is what was read, whatever it holds (`agents.py` parses it). `read_error` is
    `(code, message)` with `code` `unsafe_path` or `unreadable` for a `well_known` or `listed` file that could not be read (a
    link that escapes the scan root, dangles or names a link or a directory; a read the OS refuses): `content` is then empty
    and the card is the finding SW-A2A-018, never a run error (r1:F2, invariant 10)."""
    path: str
    path_form: str
    content: bytes = field(hash=False)
    read_error: tuple[str, str] | None = None


def is_card(card: CardFile, document: AgentCardDocument | None = None) -> bool:
    """Whether a card file is checked as a card: a `well_known` or `listed` file always is (its read failure is SW-A2A-018, a
    missing shape SW-A2A-001), a `legacy_path` or `named` file only when it parses strictly and has the card shape. `document` is
    the parse of `card.content` when the caller has it (O4 spec 6.3)."""
    if card.path_form in ("well_known", "listed"):
        return True
    document = document if document is not None else parse_agent_card(card.path, card.content)
    return document.error is None and document.card_shape


@dataclass(frozen=True)
class Discovery:
    items: tuple[Item, ...]
    skills: tuple[SkillPackage, ...]
    documents: tuple[ConfigDocument, ...]
    plugin_dirs: tuple[PluginDir, ...]
    notices: tuple[Notice, ...]
    errors: tuple[Notice, ...]
    # The file set this discovery came from (O3 Task 9): the connected gate reads the directories the walk skipped, the
    # paths the settings dropped and the resolver files from it. None for a discovery built by hand.
    fileset: FileSet | None = field(default=None, compare=False, repr=False)
    # O4 spec 6.3: the files checked as agent cards, sorted by path. Not items and not in the lock (P6).
    agent_cards: tuple[CardFile, ...] = ()
    # Phase 3 batch 1 spec 10.2: the instruction files, sorted by path, each also an item of kind `instructions` and a lock item.
    instruction_files: tuple[InstructionFile, ...] = ()
    # Engine 1.20.0 (scan selection, 7.8): the facts of the items that are no document, server or skill (the `[plugins]` and
    # `[marketplaces]` entries of a repository's `.codex/config.toml`), merged into `details` by `run.scan_details`.
    facts: dict[str, dict] = field(default_factory=dict, compare=False)
    # 1.31.0 (spec 6.4, 6.5, D19): one synthetic `mcp` document per framework source file that declares a server, sorted by path.
    # Read by the config rules, the probe, the lock's `mcp-server` items, the items and the details only; never a `document` lock
    # item, an `mcp-config` item or a candidate of the connected registry gate.
    code_documents: tuple[ConfigDocument, ...] = ()
    framework_projects: tuple[str, ...] = ()  # 1.46.0: the directories whose source files were read for them
    framework_unread: tuple[str, ...] = ()  # and the files a limit left unread
    # 1.31.0 (engine 1.31.0 spec 5.2, 5.12): the dependency manifests of the file set and the `package.json` files with no npm
    # lock beside them, read only by `discover(..., dependencies=True)` (a scan with `--osv` or `--osv-db`); empty otherwise
    manifests: tuple[manifest_files.ManifestFile, ...] = ()
    package_json_without_lock: tuple[str, ...] = ()
    # the count of manifests of the file set that were not read (over the file cap, past the cap of manifests, a read that
    # failed): `dependencies.run_phase` then never reports the lookup as complete
    manifests_unread: int = 0
    # review osv m1: the files that declare dependencies the scanner does not read, `(path, notice text)`
    manifests_declared: tuple[tuple[str, str], ...] = ()
    # 1.31.1: the manifests and lock files of ecosystems the lookup does not read, `(path, the ecosystem's words)`
    manifests_other_ecosystems: tuple[tuple[str, str], ...] = ()
    # 1.37.0 (P6-7): the instruction files this scan could not read (over 10 MiB, a chain of links not followed, a failed read),
    # each an error of the scan already; the model-assisted analyzer gives each an `incomplete` entry. Sorted, no item.
    instructions_unread: tuple[str, ...] = field(default=(), compare=False)
    # 2.3.0: what the setting `dependency_folders` added to the listing (`_Builder.added`): it comes last where there is a limit
    added: frozenset[str] = field(default=frozenset(), compare=False, repr=False)
    # 2.3.0: what a scan without that setting judges where this one reads more, so that no finding of that scan is missing here:
    # the skills it finds, each with what it reads of their folders (`_Readers.usual`), and as `(skill, file)` the instruction
    # files it judges by themselves, which lie in a skill that is found or read only with the setting
    usual_skills: tuple[SkillPackage, ...] = field(default=(), compare=False, repr=False)
    usual_instructions: tuple[tuple[str, InstructionFile], ...] = field(default=(), compare=False, repr=False)


def _lock_path() -> str:
    from spellwarden_cli.lockfile import LOCK_PATH  # lockfile imports this module

    return LOCK_PATH


def _named(path: str, suffix: str) -> bool:
    return path == suffix or path.endswith("/" + suffix)


@dataclass(frozen=True)
class _Reader:
    """How the repository scan reads a configuration document at a path (Engine 1.20.0: scan selection, 7.1, 7.2, D1): `kind` is
    the document's kind; `read` the workstation scan's reader of the same shape, None for the three kinds of 1.19.0, which
    `_parse` reads as before; `toml` marks Codex's `config.toml`, read by `userdocs.read_codex_config` without `notify` (D3)."""
    kind: str
    read: Callable[[str, bytes], ConfigDocument] | None = None
    toml: bool = False


def _named_any(path: str, *suffixes: str) -> bool:
    return any(_named(path, suffix) for suffix in suffixes)


def _copilot_hooks_file(path: str) -> bool:
    """A `.json` file directly in a `.github/hooks/` folder, at any depth (a folded path)."""
    parts = path.split("/")
    return len(parts) >= 3 and parts[-3:-1] == [".github", "hooks"] and parts[-1].endswith(".json")


# One table from a path to its reader (Engine 1.20.0: scan selection, 7.2.1, D1, D10), matched on the folded path at any depth,
# first match wins. Its first three rows are the `_global_kind` of 1.19.0, unchanged. The link loop, the document loop,
# `_oversize_files` and the gate's base revision (`base_parses`) all read it.
_READERS: tuple[tuple[Callable[[str], bool], _Reader], ...] = (
    (lambda p: posixpath.basename(p) == ".mcp.json" or _named_any(p, ".vscode/mcp.json", ".cursor/mcp.json"), _Reader("mcp")),
    (lambda p: _named_any(p, ".claude/settings.json", ".claude/settings.local.json"), _Reader("settings")),
    (lambda p: _named(p, ".claude-plugin/marketplace.json"), _Reader("marketplace")),
    (lambda p: _named(p, ".codex/config.toml"), _Reader("settings", toml=True)),
    (lambda p: _named(p, ".codex/hooks.json"), _Reader("hooks", userdocs.read_hooks)),
    (lambda p: _named(p, ".gemini/settings.json"), _Reader("settings", userdocs.read_gemini_settings)),
    (lambda p: _named_any(p, ".cursor/hooks.json", ".windsurf/hooks.json"), _Reader("hooks", userdocs.read_cursor_hooks)),
    (lambda p: _named_any(p, ".devin/mcp_config.json", ".devin/mcp_config.local.json"),
     _Reader("mcp", userdocs.read_windsurf_mcp)),
    (lambda p: _named(p, ".devin/hooks.v1.json"), _Reader("hooks", userdocs.read_devin_hooks)),
    (lambda p: _named_any(p, ".devin/config.json", ".devin/config.local.json"), _Reader("settings", userdocs.read_devin_config)),
    (_copilot_hooks_file, _Reader("hooks", userdocs.read_copilot_hooks)),
    (lambda p: _named_any(p, ".github/copilot/settings.json", ".github/copilot/settings.local.json"),
     _Reader("settings", userdocs.read_copilot_settings)),
    (lambda p: _named(p, ".github/mcp.json"), _Reader("mcp", userdocs.read_copilot_mcp)),
)


def _reader(path: str) -> _Reader | None:
    """The row of `_READERS` whose path `path` is, after NFC and case folding; None for any other path."""
    folded = _fold(path)
    return next((reader for matches, reader in _READERS if matches(folded)), None)


def _global_kind(path: str) -> str | None:
    """The document kind a file has by its name alone, wherever it sits (spec 6.5), whatever its case: the kind of its row of
    `_READERS`."""
    reader = _reader(path)
    return None if reader is None else reader.kind


def _card_form(path: str) -> str | None:
    """How a file name makes an agent card (O4 spec 6.3), after NFC and case folding like the global names: the `path_form`
    of `.well-known/agent-card.json` (`well_known`), `.well-known/agent.json` (`legacy_path`) and any other file named
    `agent-card.json` (`named`); None for every other name."""
    folded = _fold(path)
    if _named(folded, ".well-known/agent-card.json"):
        return "well_known"
    if _named(folded, ".well-known/agent.json"):
        return "legacy_path"
    return "named" if posixpath.basename(folded) == "agent-card.json" else None


def _under(path: str, directory: str) -> bool:
    return directory == "." or path.startswith(directory + "/")


def _join(directory: str, name: str) -> str:
    """`name` inside the scan-root directory `directory`, `"."` being the scan root (a plugin source `"./"`)."""
    return name if directory == "." else f"{directory}/{name}"


class _Escape(UnsafePath):
    """A relative link target refused because it resolves, lexically, outside the scan root (`_Builder._link_target`).
    Since 1.23.0 (P6-10 spec 7.7, owner spec:Q1) it is an error wherever it leads, like every other refusal; the class
    only lets a member link and a linked instruction directory name the case in their message."""


class _LockDirAbsent(UnsafePath):
    """`_Builder._link_target`'s refusal of a target whose walk, through directories of the file set and no link, reaches
    `.spellwarden` at the scan root, which is not a directory of the file set, with `lock.json` as its last segment: the lock
    before the first `spellwarden lock` (1.16.2), if `_Builder._lock_absent` confirms nothing is there. Any other refusal of
    the walk is raised as a plain `UnsafePath`."""


# Case-insensitive by default: there the real scan root and a target that climbs out and back in are compared folded.
_CASE_INSENSITIVE = sys.platform in ("win32", "darwin")
# POSIX directories whose paths mean something different to every process that reads them (`/proc/self/cwd`,
# `/dev/fd`): a target that enters one outside the scan root is never "outside", wherever it ends (r3:N2).
_PROCESS_RELATIVE = ("proc", "dev")


def _absolute(text: str) -> bool:
    """Whether a link target is absolute in the sense of ANY operating system, whichever one runs the scan (r3:N1): a
    leading `/` or `\\` (POSIX, UNC `//host` and `\\\\host`, device `\\\\?\\` and `\\\\.\\`), or a drive (`C:`, `C:x`)."""
    return posixpath.isabs(text) or text.startswith("\\") or ntpath.isabs(text) or bool(ntpath.splitdrive(text)[0])


def _parts(path: str) -> list[str]:
    """The components of the operator's real scan root below its anchor (drive and root)."""
    rest = os.path.splitdrive(path)[1]
    for separator in filter(None, (os.altsep,)):
        rest = rest.replace(separator, os.sep)
    return [part for part in rest.split(os.sep) if part]


def _same(a: str, b: str) -> bool:
    a, b = os.path.normcase(a), os.path.normcase(b)
    return _fold(a) == _fold(b) if _CASE_INSENSITIVE else a == b


def _may_name(segment: str, component: str) -> bool:
    """Whether a file system might open `segment` as the directory `component`, on any OS and any volume: NFC and case
    folding everywhere (APFS, a case-insensitive Linux volume), trailing dots and spaces stripped (Windows), and any
    `~` (an 8.3 short name such as `REPO~1`), `:` (an NTFS stream) or non-ASCII character taken as possibly equal: HFS+
    and older Linux casefold directories ignore default-ignorable code points (`n\u200c4` opens `n4`), and other
    look-alikes are a file system's own business (r4:R4-4). Liberal on purpose: a yes fails closed (orchestrator
    decision after r3:N1)."""
    if "~" in segment or ":" in segment or not segment.isascii():
        return True
    return _fold(segment).rstrip(". ") == _fold(component).rstrip(". ")


class _Resolution(NamedTuple):
    target: str | None  # the file of the set the link names, when it can be followed
    text: bytes | None  # the target text, None when it could not be read
    refusal: Notice | None  # why the link is not followed
    outside: bool  # a relative target that resolves, lexically, outside the scan root (`_Builder._link_target`)
    # 1.29.0 (engine 1.29.0 false-positives spec 5.16): the directory of the file set inside the scan root that a refused link
    # names, for a package member that `_Builder.member` may accept as the notice `symlink_skipped`; None for every other refusal
    directory: str | None = None


class _End(NamedTuple):
    """2.3.0: where a link ends as the system follows it, through any number of links (`_Builder.real_end`)."""
    path: str | None  # the scan-root path, "" for the scan root itself; None for a place outside it
    there: bool = True  # False when nothing is at that path
    read: bool = False  # the file set holds the path, or it is a folder that holds nothing


class _Builder:
    def __init__(self, fileset: FileSet) -> None:
        self.fileset = fileset
        self.paths = set(fileset.paths())  # grows by the symbolic links followed (`follow`)
        self.entries = {entry.path: entry for entry in fileset.entries}
        self.links = {link.path: link for link in fileset.links}
        # 2.3.0: what the setting `dependency_folders` added to the listing: files, links and compiled Python files; also a link
        # of the usual listing that `follow` follows to one of them
        self.added = {item.path for item in (*fileset.entries, *fileset.links, *fileset.caches) if item.added}
        self.opened = frozenset(fileset.opened_dirs)
        self.added.update(path for path in fileset.caches_too_large if self.is_opened(path))
        self.caches = {cache.path: cache for cache in fileset.caches}
        self.large_caches = frozenset(fileset.caches_too_large)
        self.cache_universe = tuple(sorted({*self.caches, *self.large_caches}))  # as `universe`
        # Every path a package can hold, sorted: `paths` only grows by links it follows, so this never goes stale. A
        # directory's files are one slice of it (`_under_range`), which keeps discovery linear in the repository's size.
        self.universe = tuple(sorted({*self.paths, *self.links}))
        self.own_universe = tuple(path for path in self.universe if path not in self.added) if self.added else self.universe
        self.added_universe = tuple(path for path in self.universe if path in self.added)
        # what the listing leaves out: files over the size limit and what the settings drop (`dropped`, sorted), and the folders
        # it did not enter. `own_unread`, sorted: the part of it that a scan without the setting `dependency_folders` leaves out
        # too; `added_unread`: the rest. Outside git a scan of an ordinary folder names the `__pycache__` folders in it as well
        self.dropped = tuple(sorted((*fileset.deselected, *fileset.too_large)))
        self.left_out = frozenset((*fileset.left_out_dirs, *self.dropped))
        self.added_folders = frozenset(fileset.left_out_dirs).difference(fileset.skipped_dirs)
        only_added = self.added_folders | fileset.added_unread
        self.own_unread = tuple(sorted(self.left_out - only_added))
        self.added_unread = tuple(sorted(only_added.union(() if fileset.git_listed else fileset.opened_caches)))
        self.held: dict[str, tuple[str, ...]] = {}  # `_held`'s answer per directory
        # colliding names were dropped from the file set (6.4), so one folded name is one path; used only to name the
        # listed spelling when a target or reference matches one only after folding (`twin`, r4:R4-2)
        self.folded = {_fold(p): p for p in (*self.paths, *self.links)}
        self.followed: set[str] = set()  # every link followed, or refused with an error
        self.resolved: dict[str, _Resolution] = {}  # package member links, resolved once, adopted only when accepted
        self.own: dict[str, str] = {}  # member links followed to the lock itself -> the lock's path
        # links whose target text names the lock while the file set holds none (`_resolve`); a package member among them is
        # the package's own, like a member link followed to the lock (`member`, 1.16.2), any other stays `unsafe_path`
        self.to_lock: set[str] = set()
        self.lock_links: set[str] = set()  # package member links to the lock before it exists: members left out of the hash
        self.targets: dict[str, str] = {}  # every link followed -> the file it names
        # an oversize file's directory is one of the set too, so a link through it names the file (1.16.1)
        self.directories = {posixpath.dirname(p) for p in (*self.paths, *self.links, *fileset.too_large)}
        for directory in list(self.directories):
            while directory:
                directory = posixpath.dirname(directory)
                self.directories.add(directory)
        self.folded_directories = {_fold(d): d for d in self.directories}
        self.twins: set[str] = set()  # document paths already reported as naming a listed path in another spelling
        self.real_root: list[str] | None = None  # `_root_parts`: computed once, from the operator's scan root only
        self.documents: dict[str, ConfigDocument] = {}
        self.read_before: frozenset[str] = frozenset()  # 1.46.0: instruction files another discovery of the folder judged
        self.owners: dict[str, str] = {}  # document path -> plugin name
        self.roles: dict[str, set[str]] = {}  # document path -> every kind it was parsed as
        self.notices: list[Notice] = []
        self.errors: list[Notice] = []
        self.contents: dict[str, bytes] = {}  # each file is read at most once, whoever asks
        self.card_failures: dict[str, tuple[str, str]] = {}  # card links that could not be followed or read -> (code, message)
        self.too_large = frozenset(fileset.too_large)  # files over `FILE_MAX`: not read, never entries (1.16.1)
        self.too_large_links: set[str] = set()  # links refused because their target is one of them
        # 1.29.0 (spec 5.16): package member links to a directory whose files the scan reads at their own paths -> their
        # resolution; the notice `symlink_skipped`, their target text in the package's `links`
        self.directory_links: dict[str, _Resolution] = {}
        self.plugin_directories: frozenset[str] = frozenset()  # set by `discover` once the local plugin directories are known
        # 1.29.1 (review N5): `_reading` caches a path's reading once the plugin directories are final, and the mapping it passes
        # to `_plugin_instruction` is built once
        self.plugin_directories_final = False
        self.plugin_names: dict[str, str] | None = None
        self.readings: dict[str, tuple[object, ...]] = {}
        self.shallow: dict[str, list[tuple[str, str]]] = {}  # `_shallow`'s listing per target directory
        self.link_verdicts: dict[tuple[str, ...], bool] = {}  # `_hidden_through`'s verdict per target and link name (R1)
        # 1.30.0 (engine 1.30.0 spec 5.13, C1): `_above_instruction_folder`'s verdict per target, folded last segment of the link
        # and whether the link stands at the scan root; and the links above an instruction folder that `--follow-links` follows
        self.above_verdicts: dict[tuple[str, str, bool], str | None] = {}
        self.above_links: set[str] = set()
        self.above_kinds: dict[str, str | None] = {}  # review 3, m5: `_gains_instructions`' verdict per plugin directory link
        # 2.3.0: the same per end of a link in an opened folder, with the format that a plugin gives the files behind the link
        self.end_verdicts: dict[tuple[object, ...], str | None] = {}
        self.added_verdicts: dict[tuple[str, ...], bool] = {}  # `_reads_added`'s answers
        self.real_top: str | None = None  # the real path of the scan root (`real_end`)
        self.empty: dict[str, bool] = {}  # `_holds_nothing`'s answer per folder
        self.looks = dependency_folders.MAX_ENTRIES  # the files and folders it may still look at
        # 1.29.1 (review F5): a link that a plugin manifest reference runs through -> the `file_missing` notices it caused;
        # `member` does not accept such a link, and the notices are dropped for the error it gives instead
        self.reference_links: dict[str, list[Notice]] = {}
        self.listed_cards: frozenset[str] = frozenset()  # the paths of `a2a.cards`, set by `discover`
        self.listed_folded: frozenset[str] = frozenset()  # the same paths, folded (1.29.0 condition 5)
        self.conventional_folded: dict[str, str] = {}  # folded path -> `_CONVENTIONAL` name, for every local plugin directory
        # Engine 1.20.0 (scan selection, 7.2.1, 7.8): the `.codex/config.toml` paths read by the TOML reader, whether it read them
        # or refused them (no JSON role is parsed over one), and the `[plugins]` and `[marketplaces]` entries of each it read
        self.toml: set[str] = set()
        self.listings: dict[str, userdocs.Listing] = {}

    def read(self, path: str) -> bytes | None:
        if path in self.contents:
            return self.contents[path]
        try:
            content = self.fileset.read(path)
        except UnsafePath as exc:
            self.errors.append(Notice("unsafe_path", path, str(exc)))
            return None
        except paths.TooLarge:
            self.errors.append(Notice("unreadable", path, "grew past the size limit while it was read"))
            return None
        except OSError as exc:
            self.errors.append(Notice("unreadable", path, f"cannot be read ({exc.strerror or type(exc).__name__})"))
            return None
        self.contents[path] = content
        return content

    def twin(self, path: str) -> str | None:
        """The listed file, link or directory that `path`, or the first of its directories the file set does not hold,
        names only after NFC normalisation and case folding; None when `path` is listed exactly or nothing folds alike.
        A link target, its directories, a manifest reference and a plugin's conventional path resolve by exact match
        only: on a case-sensitive file system the other spelling is another file, which may be one the file set does
        not list (inside a submodule, under `node_modules`), so a folded match is `unsafe_path`, never a fallback
        (orchestrator decision after r4:R4-2)."""
        if path in self.paths or path in self.links or path in self.directories:
            return None
        listed = self.folded.get(_fold(path)) or self.folded_directories.get(_fold(path))
        if listed is not None:
            return listed
        parts = path.split("/")
        for depth in range(1, len(parts)):
            directory = "/".join(parts[:depth])
            if directory not in self.directories:
                return self.folded_directories.get(_fold(directory))
        return None

    def follow(self, path: str) -> bool:
        """Whether `path` is a file of the set, following it first when it is a listed symbolic link at an
        agent-content path (owner decision, 2026-10-20). A link is followed when its target, resolved against the
        link's directory by the containment rule (6.13), is a regular file of the set; the target's bytes are then
        the link path's content, and findings, items and the lock name the link. An absolute or escaping target, a
        target that is itself a link and a target outside the file set are `unsafe_path`."""
        if path not in self.links:
            return path in self.paths
        if path in self.followed:
            return path in self.paths
        self.followed.add(path)
        resolution = self._resolve(path)
        if resolution.target is None:
            self.errors.append(resolution.refusal)  # type: ignore[arg-type]
            return False
        if resolution.target in self.added:  # 2.3.0: a scan without the setting `dependency_folders` reads nothing at the link
            self.added.add(path)
        return self.adopt(path, resolution.target)

    def follow_card(self, path: str) -> bool:
        """`follow` for a `well_known` or `listed` card: a link that cannot be followed is not a run error but a failure of that
        card, kept in `card_failures` (the first one, whoever asks first) for SW-A2A-018. The link stays marked followed, so it is
        no `symlink_skipped` either (r1:F2, invariant 10). A link to a file over `FILE_MAX` stays the run error `unreadable`, as
        for every agent-content path: repository content left unread makes the scan incomplete (1.16.1)."""
        mark = len(self.errors)
        followed = self.follow(path)
        if len(self.errors) > mark and path not in self.too_large_links:
            refusal = self.errors[mark]
            self.card_failures.setdefault(path, (refusal.code, refusal.message))
            del self.errors[mark:]
        return followed

    def member(self, path: str, inside: Callable[[str], bool], judged: Callable[[str], bool]) -> _Resolution | None:
        """The resolution of a link inside a skill package or local plugin directory, by the rules of `follow`
        (r2:F6); None for a link already followed or already an error. A member link is followed or is an error: a
        chain, a path through a directory link, a link to a directory, a missing or excluded target inside the scan
        root and an unreadable target text are `unsafe_path` or `unreadable`, so what the lock covers cannot change
        behind it. Since 1.23.0 (P6-10 spec 7.7, owner spec:Q1) a target outside the scan root is the error
        `unsafe_path` too, with the way out (`_MEMBER_OUTSIDE`): it was a notice with its target text in the
        package's lock hash. Only the target text is read here; resolving marks nothing followed (a package over the
        limits leaves its links to the next package), `adopt` does. 1.29.0 (spec 5.16): a link to a directory inside the scan root
        whose files this scan reads at their own paths as members of the package `inside` names (`directory_link_read`) is kept in
        `directory_links` and gives None; judged again for every package that holds it, the first refusal is the error, once.
        2.3.0: `judged` says whether an added file is judged with that package."""
        if path not in self.links or path in self.followed:
            return None
        if path not in self.resolved:
            resolution = self._resolve(path)
            if path in self.to_lock:  # the lock file before the first `spellwarden lock` (1.16.2): no content, no error
                self.lock_links.add(path)
                self.followed.add(path)
                return None
            if resolution.refusal is not None and resolution.directory is None:
                self.errors.append(_member_refused(path, resolution))
                self.followed.add(path)
                return None
            self.resolved[path] = resolution
        resolution = self.resolved[path]
        if resolution.directory is not None:
            if self.directory_link_read(path, resolution.directory, inside, judged):
                if path not in self.reference_links:
                    self.directory_links[path] = resolution
                    return None
                self.drop_missing(path)
            self.directory_links.pop(path, None)
            self.errors.append(resolution.refusal)  # type: ignore[arg-type]
            self.followed.add(path)
            return None
        return resolution

    def drop_missing(self, link: str) -> None:
        """1.29.1 (review F5): a manifest reference names a file below `link`, which the scan never read there: the error on the
        link stands for its notice `file_missing`."""
        dropped = self.reference_links[link]
        self.notices[:] = [notice for notice in self.notices if not any(notice is one for one in dropped)]

    def directory_link_read(self, link: str, directory: str, inside: Callable[[str], bool],
                            judged: Callable[[str], bool]) -> bool:
        """1.29.0 (spec 5.16, conditions 1 to 5): the member link `link` names `directory`, a directory of the file set that the
        same scan walks and reads whole as members of the package `inside` names, at paths that give each file every part the
        link's path would. Not the scan root and no directory holding the link (1); reached through real directories, itself no
        link (2); no segment that the listing enters nowhere, not at or under a directory it left out, and no such directory,
        deselected path or file over the size limit under it (3); every path under it in the package (4); and no file under it
        that the path through the link would make a configuration document, a plugin's conventional document, an instruction file
        or an agent card it is not at its own path (5). The limits rule: content left unread never looks like a pass.

        2.3.0: a file or link that the setting `dependency_folders` added counts as in the package when it is `judged` with it
        (4). What the setting added in a dependency folder below `directory` does not count at all (`_held`)."""
        if directory == "" or link.startswith(directory + "/") or directory in self.links:
            return False
        skip, prefix = self.fileset.skip_names, directory + "/"
        if any(part in skip for part in directory.split("/")) or self.leaves_out(directory):
            return False
        members = self._held(directory)
        if not members or not all(inside(path) or path in self.added and judged(path) for path in members):
            return False
        for path in members:
            if path in self.links:  # content reached through a chain of links is never accepted (a link inside the target)
                return False
            if any(part in skip for part in path[len(prefix):].split("/")):
                return False
            if path in self.entries and not _same_reading(self, link + path[len(directory):], path):
                return False
        return True

    def _held(self, directory: str) -> tuple[str, ...]:
        """2.3.0: the files and links below `directory` that a link to it stands for; none when the listing leaves one out there,
        or when the setting `dependency_folders` added more than a package may hold. What it added in a dependency folder below
        `directory` is no part of them: a scan without the setting accepts the link without a look at that folder, and what is in
        it is judged at its own path."""
        held = self.held.get(directory)
        if held is None:
            added = self._added_below(directory) if self.is_opened(directory) else []
            left_out = added is None or _slice(self.own_unread, directory)
            held = self.held[directory] = () if left_out else (*_slice(self.own_universe, directory), *added)
        return held

    def _added_below(self, directory: str) -> list[str] | None:
        """The paths of `added_universe` below `directory`, but those in a dependency folder below it; None when one of
        `added_unread` is among them, or when they are too many."""
        found: list[str] = []
        for keys in (self.added_unread, self.added_universe):
            at, end = bisect.bisect_left(keys, directory + "/"), bisect.bisect_left(keys, directory + "0")
            steps = 0
            while at < end:
                path, at, steps = keys[at], at + 1, steps + 1
                if steps > DEFAULT_LIMITS.max_files:
                    return None
                # outside git a scan of an ordinary folder names a dependency folder that the settings leave out
                itself = path in self.links or path in self.added_folders and self.fileset.git_listed
                folder = _dependency_folder_below(directory, path, itself=itself)
                if folder is None:
                    if keys is self.added_unread:
                        return None
                    found.append(path)
                elif folder != path:
                    at = bisect.bisect_left(keys, folder + "0", at)  # past all of the folder: `0` follows `/`
        return found

    def is_opened(self, path: str) -> bool:
        """2.3.0: whether `path` is a dependency folder that the setting had read, or lies in one."""
        opened = self.opened
        return bool(opened) and ("." in opened or path in opened or not opened.isdisjoint(_parents(path)))

    def has_added(self, directory: str) -> bool:
        """2.3.0: whether the setting had something read below `directory`."""
        return bool(_slice(self.fileset.opened_dirs, directory) or not self.added.isdisjoint(_slice(self.universe, directory))
                    or not self.added.isdisjoint(_slice(self.cache_universe, directory)))

    def leaves_out(self, path: str) -> bool:
        """Whether the listing leaves `path` out, or a directory above it: a directory it did not enter, a path the settings drop
        or a file over the size limit."""
        return path in self.left_out or not self.left_out.isdisjoint(_parents(path))

    def real_end(self, link: str) -> _End:
        """2.3.0: where the listed link `link` ends, by the file system and not by its text as in `_link_target`, which refuses a
        path through another link: that is how pnpm and the workspaces of npm link their packages. Asked only for a link of an
        opened folder or behind one, as `dependency_folders` and `closed_folders` ask it for those of a skill. Nothing is read
        through the link; it says only which path of the file set stands for it."""
        try:
            if self.real_top is None:
                self.real_top = distant_links.real(self.fileset.root)
            place = distant_links.real(_on_disk_path(self.real_top, link))
        except (OSError, ValueError):  # it cannot be followed
            return _End(link)
        if not dependency_folders.inside(place, self.real_top):
            return _End(None)
        path = os.path.relpath(place, self.real_top).replace(os.sep, "/")
        path = "" if path == "." else path
        if path in self.entries or path in self.directories:
            return _End(path, read=True)
        try:
            found = os.stat(place)
        except OSError as exc:
            return _End(path, there=not isinstance(exc, (FileNotFoundError, NotADirectoryError)) and exc.errno != errno.ELOOP)
        return _End(path, read=stat.S_ISDIR(found.st_mode) and self._holds_nothing(place))

    def _holds_nothing(self, place: str) -> bool:
        """Whether the folder `place` holds folders only, at every depth, like the `lib` of a new virtual environment: no listing
        shows such a folder. False when it cannot be told."""
        if place not in self.empty:
            failed: list[OSError] = []
            for directory, below, names in os.walk(place, onerror=failed.append):
                self.looks -= 1 + len(below) + len(names)
                if (names or failed or self.looks < 0
                        or any(dependency_folders.is_link(os.path.join(directory, name)) for name in below)):
                    self.empty[place] = False
                    break
            self.empty.setdefault(place, not failed)
        return self.empty[place]

    def _resolve(self, path: str) -> _Resolution:
        """The file of the set the listed link `path` names, or the `unsafe_path` or `unreadable` notice saying why
        it is not followed."""
        try:
            raw = self.fileset.link_target(path)
        except (UnsafePath, paths.TooLarge) as exc:
            return _Resolution(None, None, Notice("unsafe_path", path, f"symbolic link: {exc}"), False)
        except OSError as exc:
            return _Resolution(None, None, Notice("unreadable", path, "symbolic link cannot be read "
                                                  f"({exc.strerror or type(exc).__name__})"), False)
        try:
            text = raw.decode("utf-8")
            target = self._link_target(path, text)
        except UnicodeDecodeError:
            return _Resolution(None, raw, Notice("unsafe_path", path, "symbolic link: target is not UTF-8"), False)
        except _Escape as exc:
            return _Resolution(None, raw, Notice("unsafe_path", path, f"symbolic link: {exc}"), True)
        except UnsafePath as exc:
            # before the first lock `.spellwarden/` may not be a directory of the file set yet (1.16.2): a target the walk
            # followed to it through real directories only is the lock not yet written, when nothing is there on disk
            # (`member` decides whether that is allowed); the link text is never normalised across a segment
            if isinstance(exc, _LockDirAbsent) and self._lock_absent(directory_too=True):
                self.to_lock.add(path)
            return _Resolution(None, raw, Notice("unsafe_path", path, f"symbolic link: {exc}"), False)
        if target in self.links:
            return _Resolution(None, raw, Notice("unsafe_path", path, f"symbolic link to {target!r}, itself a symbolic "
                                                 "link"), False)
        if target not in self.entries and (target in self.directories or target == ""):
            return _Resolution(None, raw, Notice("unsafe_path", path, f"symbolic link to {target!r}, a directory inside "
                                                 "the scan root; a link to a directory is not followed: replace it with "
                                                 "the files it should hold"), False, target or None)
        if target not in self.entries and (twin := self.twin(target)) is not None:
            return _Resolution(None, raw, Notice("unsafe_path", path, f"symbolic link to {target!r}, which names "
                                                 f"{twin!r} only in another case or Unicode form; use the exact name"),
                               False)
        if target in self.too_large:  # repository content an agent loads through the link, left unread (1.16.1)
            self.too_large_links.add(path)
            return _Resolution(None, raw, Notice("unreadable", path, f"symbolic link to {target!r}, {_TOO_LARGE}"), False)
        if target not in self.entries:
            # before the first `spellwarden lock`, `.spellwarden/` a real directory of the file set: a package member is its
            # own (`member`), when no file of any kind is at the lock's path
            if target == _lock_path() and self._lock_absent(directory_too=False):
                self.to_lock.add(path)
            return _Resolution(None, raw, Notice("unsafe_path", path, f"symbolic link to {target!r}, not a file of the "
                                                 "file set"), False)
        return _Resolution(target, raw, None, False)

    def directory_link(self, path: str) -> _Resolution:
        """With `--follow-links` (Engine 1.20.0: scan selection, 7.20.3, D40, D41): the directory of the file set that the listed
        link `path` in an instruction folder names, read from the link's text by `_link_target`, as every link is (no file-system
        call receives the text). `target` is that directory when the link can be followed: inside the scan root, reached through
        real directories only, not the scan root and not a directory that holds the link. No `target` and no `refusal`: the link
        names a regular file of the set, left to the rules of 1.19.0. Otherwise `refusal` says why: `unreadable` for a text the
        system cannot read, `unsafe_path` for every other target, with the way out; since 1.23.0 (P6-10 spec 7.7, owner
        spec:Q1) a relative target outside the scan root is `unsafe_path` too (it was the notice `symlink_skipped`)."""
        try:
            raw = self.fileset.link_target(path)
        except (UnsafePath, paths.TooLarge) as exc:
            return _Resolution(None, None, _link_refused(path, f"symbolic link: {exc}"), False)
        except OSError as exc:
            return _Resolution(None, None, Notice("unreadable", path, "symbolic link cannot be read "
                                                  f"({exc.strerror or type(exc).__name__})"), False)
        try:
            target = self._link_target(path, raw.decode("utf-8"))
        except UnicodeDecodeError:
            return _Resolution(None, raw, _link_refused(path, "symbolic link: target is not UTF-8"), False)
        except _Escape:
            return _Resolution(None, raw, _link_refused(path, "symbolic link to a place outside the scan root"), True)
        except UnsafePath as exc:
            return _Resolution(None, raw, _link_refused(path, f"symbolic link: {exc}"), False)
        if target in self.links:
            return _Resolution(None, raw, _link_refused(path, f"symbolic link to {target!r}, itself a symbolic link"), False)
        if target in self.entries or target in self.too_large:
            return _Resolution(None, raw, None, False)
        if target == "":
            return _Resolution(None, raw, _link_refused(path, "symbolic link to the scan root"), False)
        if path.startswith(target + "/"):
            return _Resolution(None, raw, _link_refused(path, f"symbolic link to {target!r}, a directory that holds the link"),
                               False)
        if target not in self.directories:
            twin = self.twin(target)
            why = (f"symbolic link to {target!r}, which names {twin!r} only in another case or Unicode form; use the exact name"
                   if twin is not None else f"symbolic link to {target!r}, not a directory of the file set")
            return _Resolution(None, raw, _link_refused(path, why), False)
        return _Resolution(target, raw, None, False)

    def adopt(self, path: str, target: str) -> bool:
        """The followed link `path` becomes a file of the set holding `target`'s bytes, named by the link."""
        self.followed.add(path)
        content = self.read(target)
        if content is None:
            return False
        self.targets[path] = target
        entry = self.entries[target]
        self.entries[path] = FileEntry(path, entry.size, entry.executable, self.links[path].tracked, added=self.links[path].added)
        self.contents[path] = content
        self.paths.add(path)
        return True

    def _link_target(self, link: str, text: str) -> str:
        """The scan-root path a link's target names, decided from the text alone: no file-system call ever receives
        link-target text from the repository (r3:N1). A target absolute in the sense of any OS is refused first. Every
        other refusal of the containment rule (6.13) applies except the parent segment: the target is resolved
        lexically, `os.path.normpath(os.path.join(REALROOT, link_dir, text))` with REALROOT the real path of the
        operator's scan root, and compared lexically with REALROOT (`_same`). Inside, it may climb with `..`, out and
        back in by the root's own name included, through directories of the file set that are not links (an agent's
        file system would resolve a link, the scanner reads paths as written). Outside, it is `_Escape`, except when it
        enters `/proc` or `/dev` on the way, whose paths depend on the process reading them (r3:N2). It fails closed
        where a file system might read the text otherwise: a target that names a directory above the root, a segment
        of only dots and spaces, and a descent from above the root by a name that `_may_name` the root's own
        directory at that depth without being it (`REPO`, `repo.`, `REPO~1`) are `unsafe_path`."""
        if _absolute(text):
            raise UnsafePath("absolute target; use a relative link or a real file")
        contain("", "/".join("_" if segment == ".." else segment for segment in text.split("/")))
        segments = (text[2:] if text.startswith("./") else text).rstrip("/").split("/")
        root = self._root_parts()
        directory = posixpath.dirname(link)
        stack = [*root, *(directory.split("/") if directory else [])]
        for index, segment in enumerate(segments):
            if segment == "..":
                if stack:  # `..` at the anchor stays there, as `normpath` and every file system do
                    stack.pop()
            else:
                if not segment.rstrip(". "):  # Windows may read `...` as `.`, so the lexical walk would be wrong
                    raise UnsafePath(f"target holds the segment {segment!r}, only dots and spaces")
                depth = len(stack)
                if depth < len(root) and self._ancestor(stack, root) and not _same(segment, root[depth]) \
                        and _may_name(segment, root[depth]):
                    raise UnsafePath(f"target climbs out of the scan root and {segment!r} may lead back into it under "
                                     "another spelling; use a path that stays inside the scan root")
                stack.append(segment)
            inside = self._inside_root(stack, root)
            if inside is None:
                if segment != ".." and os.name != "nt" and stack[0] in _PROCESS_RELATIVE:
                    raise UnsafePath(f"target passes through /{stack[0]}, where a path depends on the process "
                                     "reading it")
                continue
            if index == len(segments) - 1:
                continue
            if inside in self.links:
                raise UnsafePath("target passes through a symbolic link")
            if inside not in self.directories:
                twin = self.twin(inside)
                message = f"target passes through {inside!r}, " + (
                    f"which names {twin!r} only in another case or Unicode form; use the exact name" if twin
                    else "not a directory of the file set")
                lock_dir, lock_name = _lock_path().split("/")
                if twin is None and inside == lock_dir and index == len(segments) - 2 and segments[-1] == lock_name:
                    raise _LockDirAbsent(message)  # every segment before it was a directory of the file set, no link
                raise UnsafePath(message)
        inside = self._inside_root(stack, root)
        if inside is not None:
            return inside
        if self._ancestor(stack, root):
            raise UnsafePath("target names a directory above the scan root")
        raise _Escape("target leaves the scan root")

    def _lock_absent(self, *, directory_too: bool) -> bool:
        """Whether the lock file is not there at all (1.16.2), judged on the fixed paths `.spellwarden` and
        `.spellwarden/lock.json` under the operator's scan root, never on link text: no entry, link, oversize file or path
        the settings dropped at the lock's path or (`directory_too`) at `.spellwarden` or below it, and on disk nothing at
        the lock's path (`lstat`) and `.spellwarden` absent (`directory_too`) or a real directory, never a link."""
        lock = _lock_path()
        lock_dir = lock.split("/")[0]
        listed = (self.entries.keys() | self.links | set(self.too_large) | set(self.fileset.deselected))
        if lock in listed or lock_dir in self.links or lock_dir in self.paths:
            return False
        if directory_too and any(name == lock_dir or name.startswith(lock_dir + "/") for name in listed):
            return False
        if self.fileset.index is not None:  # 1.19.0, `--staged`: the index is the whole file set, so nothing listed is absent
            return True
        try:
            directory = os.lstat(os.path.join(self.fileset.root, lock_dir))
        except FileNotFoundError:
            return directory_too
        except OSError:
            return False
        if not stat.S_ISDIR(directory.st_mode):
            return False
        try:
            os.lstat(os.path.join(self.fileset.root, lock))
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return False

    def _root_parts(self) -> list[str]:
        """The components of the real path of the operator's scan root, computed once (never from repository text);
        a root that cannot be resolved refuses every link target (fail closed)."""
        if self.real_root is None:
            try:
                self.real_root = _parts(distant_links.real(self.fileset.root))
            except (OSError, ValueError) as exc:
                raise UnsafePath(f"the scan root cannot be resolved ({type(exc).__name__})") from exc
        return self.real_root

    @staticmethod
    def _ancestor(stack: list[str], root: list[str]) -> bool:
        """Whether the absolute components `stack` name a directory above the real root (one of its ancestors)."""
        return len(stack) < len(root) and all(_same(a, b) for a, b in zip(stack, root, strict=False))

    @staticmethod
    def _inside_root(stack: list[str], root: list[str]) -> str | None:
        """The scan-root path of the absolute components `stack`, or None when they are not under the real root."""
        if len(stack) < len(root) or not all(_same(a, b) for a, b in zip(stack, root, strict=False)):
            return None
        return "/".join(stack[len(root):])

    def document(self, kind: str, path: str, plugin: str | None = None, *,
                 drop_references: bool = False, reader: _Reader | None = None) -> ConfigDocument | None:
        """The one document of `path`. A file reached in a second role (a global name, a plugin's conventional
        path, a manifest reference read by its JSON shape) stays one document of its first kind, but is also
        parsed in the new role and keeps what that role finds (r1:F1): what an agent loads in either role is
        judged, listed and locked. A path the file set holds only in another spelling is `unsafe_path` (`twin`).
        `reader` (Engine 1.20.0: scan selection, 7.2.1): the row of `_READERS` that reaches a path by its name first. A row of
        1.19.0's three kinds reads it as before; a new row reads it with its own reader, which counts as no role, so a later
        role of any kind, the row's own included, parses the bytes again and adds what it finds; the TOML row takes no JSON
        role at all."""
        if path in self.documents:
            if plugin is not None:
                self.owners.setdefault(path, plugin)
            if path in self.toml:  # 7.2.1: no JSON role is parsed over Codex's TOML
                return self.documents[path]
            if kind not in self.roles[path]:
                self.roles[path].add(kind)
                content = self.contents.get(path)
                if content is not None:
                    self.documents[path] = self._merge(self.documents[path], _parse(kind, path, content))
            return self.documents[path]
        if path in self.toml:  # a `config.toml` the TOML reader refused: its error is reported once
            return None
        if (twin := self.twin(path)) is not None:
            if path not in self.twins:  # reported once, whichever role asks again
                self.twins.add(path)
                self.errors.append(Notice("unsafe_path", path, f"names {twin!r} only in another case or Unicode form; "
                                          "use the exact name"))
            return None
        if not self.follow(path):
            return None
        content = self.read(path)
        if content is None:
            return None
        if reader is not None and reader.toml:
            return self._codex(path, content, plugin)
        roles = {kind}
        if reader is not None and reader.read is not None:
            parsed = reader.read(path, content)
            roles = set()  # the row's own read is no role (7.2.1)
        else:
            parsed = _parse(kind, path, content)
        if drop_references:
            parsed = replace(parsed, references=())
        self.documents[path] = parsed
        self.roles[path] = roles
        if plugin is not None:
            self.owners[path] = plugin
        self._report(parsed.error, path)
        return parsed

    def _codex(self, path: str, content: bytes, plugin: str | None) -> ConfigDocument | None:
        """A repository's `.codex/config.toml` (Engine 1.20.0: scan selection, 7.2.3, 7.8): one settings document without
        `notify` (D3) and its `[plugins]` and `[marketplaces]` entries (`listings`). A file that is not UTF-8 TOML is the error
        `unreadable` with its way out and no document; entries whose item path a server takes, and more than `MAX_PLUGINS`
        plugins or marketplaces, are errors as in `scan --user`: the scan is incomplete, never a pass."""
        self.toml.add(path)
        config = userdocs.read_codex_config(path, content, notify=False)
        if config.document is None:
            self.errors.append(Notice("unreadable", path, f"{config.error}; not judged, so the scan is incomplete: fix the file, "
                                      "or leave it out with `exclude` in .spellwarden/config.yml"))
            return None
        self.documents[path] = config.document
        self.roles[path] = set()
        if plugin is not None:
            self.owners[path] = plugin
        self._report(config.document.error, path)
        self.listings[path] = config.listing
        if config.error is not None:
            self.errors.append(Notice("unreadable", path, f"{config.error}; not judged"))
        if config.listing.cut:
            self.errors.append(Notice("truncated", path, f"{config.listing.cut} more entries were not read: the scanner reads at "
                                      f"most {MAX_PLUGINS} plugins and {MAX_PLUGINS} marketplaces per file, so the scan is "
                                      "incomplete; leave the file out with `exclude` in .spellwarden/config.yml"))
        return config.document

    def _report(self, error: str | None, path: str) -> None:
        if error is not None:
            self.errors.append(Notice(error, path, _DOCUMENT_MESSAGES.get(error, error)))

    def _merge(self, document: ConfigDocument, role: ConfigDocument) -> ConfigDocument:
        """`document` plus the servers and hooks `role` (the same bytes read by another parser) adds. Its kind,
        path and hash stay (both parses hash the same canonical JSON). A document that is already an error stays
        as it is; a role that refuses the bytes (a server name under both `mcpServers` and `servers`, which the
        settings parser does not read) makes the document that error, as one parser alone would."""
        if document.error in (None, "truncated"):  # the two parsers read the same hooks, so neither count is added to the other
            document = replace(document, hooks_not_read=max(document.hooks_not_read, role.hooks_not_read))
        if document.error not in (None, "truncated") or role.error is None and not role.servers and not role.hooks:
            return document
        if role.error not in (None, "truncated"):
            self._report(role.error, document.path)
            return replace(document, error=role.error, servers=(), hooks=(), settings=(), plugins=(), references=(),
                           truncated=False, sha256=role.sha256)
        names = {server.name for server in document.servers}
        seen = {(hook.event, hook.matcher, hook.command, hook.args, hook.line) for hook in document.hooks}
        added = [hook for hook in role.hooks if (hook.event, hook.matcher, hook.command, hook.args, hook.line) not in seen]
        hooks = document.hooks + tuple(replace(hook, index=len(document.hooks) + offset) for offset, hook in enumerate(added))
        truncated = document.truncated or role.truncated
        if truncated and not document.truncated:
            self._report("truncated", document.path)
        return replace(document, servers=document.servers + tuple(s for s in role.servers if s.name not in names),
                       hooks=hooks, truncated=truncated, error="truncated" if truncated else None)


def _parse(kind: str, path: str, content: bytes) -> ConfigDocument:
    """`parse_document`, with a marketplace parsed under its name in lower case so that its root (the parent of
    `.claude-plugin`, 5.6) does not depend on the case it is written in; the document keeps its real path."""
    if kind != "marketplace":
        return parse_document(kind, path, content)
    parent = posixpath.dirname(posixpath.dirname(path))
    parsed = parse_document(kind, posixpath.join(parent, ".claude-plugin", "marketplace.json"), content)
    return replace(parsed, path=path)


def base_parses(kind: str, path: str, content: bytes) -> tuple[ConfigDocument, ...]:
    """The parses of a gated document's base revision (`connected._base_view`; Engine 1.20.0: scan selection, 7.2.1): at a path
    of 1.19.0's three kinds, or a path no row of `_READERS` names, by `kind` and then by the MCP parser, as before; at a new JSON
    path by its row's reader and then by the MCP parser; at `.codex/config.toml` by the TOML reader only, none when it refuses."""
    reader = _reader(path)
    if reader is None or (reader.read is None and not reader.toml):
        return tuple(_parse(parse_as, path, content) for parse_as in dict.fromkeys((kind, "mcp")))
    if reader.toml:
        config = userdocs.read_codex_config(path, content, notify=False)
        return () if config.document is None else (config.document,)
    return reader.read(path, content), _parse("mcp", path, content)


_SKILL_NAME_CASE = ("an agent on a case-insensitive file system may load this as SKILL.md; rename it to SKILL.md to "
                    "have it scanned as a skill, or rename it away")
# a variant under `skills/<name>/` is scanned as the skill's SKILL.md (`_is_loaded_variant`), so it says so (r3:N5)
_SKILL_NAME_CASE_LOADED = ("scanned as a skill because agents on case-insensitive file systems load it as SKILL.md; "
                           "rename it to SKILL.md so every agent loads it the same way")

_DOCUMENT_MESSAGES = {
    "too_large": "configuration document over 1 MiB; not judged",
    "not_utf8": "configuration document is not UTF-8; not judged",
    "not_json": "configuration document is not valid JSON (comments and trailing commas are accepted); not judged",
    "duplicate_key": "a key repeats in one object, and agents disagree on which value wins; not judged",
    "too_deep": "configuration document nests deeper than 32 levels; not judged",
    "not_an_object": "configuration document is not a JSON object; not judged",
    "truncated": "more entries than the scanner reads; the first entries were judged, the rest were not",
}


_TOO_LARGE = (f"larger than {FILE_MAX // 2**20} MiB; not read, so the scan is incomplete: make the file smaller, or leave it "
              "out with `exclude` in .spellwarden/config.yml")

# Engine 1.20.0 (scan selection, 7.20.3, D41): a linked instruction directory that `--follow-links` cannot follow
_LINK_WAY_OUT = ("not followed, so the scan is incomplete: replace the link with the files it should hold, or leave it out with "
                 "`exclude` in .spellwarden/config.yml")
# P6-10 spec 7.7 (1.23.0, owner spec:Q1): a link inside a skill or a local plugin directory whose target leaves the scan root
_MEMBER_OUTSIDE = ("symbolic link to a place outside the scan root; not followed, so the scan is incomplete: replace the link "
                   "with the file it names, or leave it out with `exclude` in .spellwarden/config.yml")


# 1.29.1 (review F5): a marketplace's local plugin source that is itself a link to a directory
_SOURCE_LINK = ("a plugin source that is a symbolic link is not followed; replace the link with the directory, or point the "
                "source at the real directory")


def _parents(path: str) -> list[str]:
    """The directory paths above `path`, nearest first, without the scan root."""
    found = []
    parent = posixpath.dirname(path)
    while parent:
        found.append(parent)
        parent = posixpath.dirname(parent)
    return found


# a local plugin directory's documents read by their path (the layouts `discover` reads; `.mcp.json` is also read at any depth)
_CONVENTIONAL = ("hooks/hooks.json", ".claude-plugin/plugin.json", ".mcp.json")


def _reading(builder: _Builder, path: str) -> tuple[object, ...]:
    """What discovery reads a file at `path` as by its path alone (spec 5.16, condition 5): its row of `_READERS`, a local plugin
    directory's conventional document, its instruction-file format, its agent-card form (or a path of `a2a.cards`) and, since
    1.29.1 (review F5), the format a local plugin's `commands/` or `agents/` folder gives it (`_plugin_instruction`) and (r0:F2)
    whether it is a skill file, `SKILL.md` or a loaded variant under `skills/<name>/` (`_is_skill_file`)."""
    cached = builder.readings.get(path)
    if cached is not None:  # 1.29.1 (review N5): a path's reading is read once per scan
        return cached
    folded = _fold(path)  # both sides folded: a case variant of a document name is that document (NFC, then case folding)
    conventional = builder.conventional_folded.get(folded)
    card = "listed" if folded in builder.listed_folded else _card_form(path)
    # 1.29.1 (review F5): the `commands/` and `agents/` folders of a local plugin directory; only the format is compared
    if builder.plugin_names is None or len(builder.plugin_names) != len(builder.plugin_directories):
        builder.plugin_names = dict.fromkeys(builder.plugin_directories, "")
    plugin = _plugin_instruction(path, builder.plugin_names)
    reading = (_reader(path), conventional, instruction_files.format_of(path), card, plugin[0] if plugin else None,
               True if _is_skill_file(path) else None)
    if builder.plugin_directories_final:
        builder.readings[path] = reading
    return reading


def _same_reading(builder: _Builder, through: str, own: str) -> bool:
    """Condition 5: every part `through` (the path through the link) gives a file, its own path `own` gives it too."""
    pairs = zip(_reading(builder, through), _reading(builder, own), strict=True)
    return all(linked is None or linked == mine for linked, mine in pairs)


_CHAIN_HOPS = 8


def _hidden_through(builder: _Builder, link: str) -> Notice | None:
    """1.29.1 (found while reviewing T16; the same on 1.28.0): a link that no package holds was the notice `symlink_skipped`
    whatever it named, so `.claude -> agent-config` at the root of a repository with `agent-config/settings.json` scanned as
    holding no agent content while Claude Code loads the file as `.claude/settings.json`. The link's target is resolved from its
    text as discovery resolves every link (`_link_target`), through a chain of at most eight links. It stays the notice when the
    target is outside the scan root or absolute, names nothing, or is a regular file (file links keep the rules of 1.19.0). It
    is the error `unsafe_path` when the target cannot be resolved inside the root, is reached through a link or after more than
    eight links, names a listed path only in another case or Unicode form, is or lies in a directory that the listing left out,
    in one of a name it never enters (`FileSet.skip_names`) or in an `exclude` match; or when it is a directory of the file set
    (the root included) holding an `exclude` match or a file over the size limit, an `a2a.cards` path runs through the link, a
    link to a directory lies at most two levels below
    it, or a file (or followed file link) at most two levels below it gets, at the path through the link, a reading this scan
    gives by path that its own path does not (a configuration document, a plugin's conventional document, a skill file, an
    agent card). Deeper files need no check: every reading looks at the last three segments of a path at most. A skipped
    directory below the target is skipped by name through the link as well. Instruction files are left out of the comparison
    on purpose: a linked instruction folder is the notice of 1.19.0 unless `--follow-links` reads it (Engine 1.20.0: scan
    selection, D40, D41)."""
    target, refusal = _chain_end(builder, link)
    return refusal if refusal is not None or target is None else _hidden_at(builder, link, target)


def _hidden_at(builder: _Builder, link: str, target: str) -> Notice | None:
    """`_hidden_through` for the link `link` that ends at the scan-root path `target`."""
    if target in builder.entries:
        return None
    if any(part in builder.fileset.skip_names for part in target.split("/")) or builder.leaves_out(target):
        return _link_refused(link, f"symbolic link to {target!r}, which this scan leaves out (a skipped directory, an `exclude` "
                                   "match or a file over the size limit)")
    if target != "" and target not in builder.directories:
        if builder.twin(target) is not None:
            return _link_refused(link, f"symbolic link to {target!r}, which names a listed path only in another case or Unicode "
                                       "form")
        return None  # names nothing the file set holds: a dangling link, nothing for an agent to load
    shown = target or "(the scan root)"
    folded_link = _fold(link)
    if any(_fold(card).startswith(folded_link + "/") for card in builder.listed_cards):
        return _link_refused(link, f"symbolic link to {shown!r}, holding a path of `a2a.cards`")
    if not _names_a_reader_folder(link):
        return None  # no file below can gain a reading through this link's name (round-4 review Q2): nothing to read
    prefix = target + "/" if target else ""
    if _slice(builder.dropped, target or "."):  # a skipped directory below is skipped by name through the link too
        return _link_refused(link, f"symbolic link to {shown!r}, a directory holding content this scan leaves out (an `exclude` "
                                   "match or a file over the size limit)")
    hidden = _link_refused(link, f"symbolic link to {shown!r}, a directory whose files an agent would read through the link as "
                                 "agent content this scan does not read there")
    # round-5 review R1: outside its target, the verdict depends only on the target and the link's last two segments (every
    # reading looks at the last three of a path), so links named alike to one target share one pass
    key = (target, *_reader_names(link)) if not (target == "" or link.startswith(prefix)) else None
    if key is not None and key in builder.link_verdicts:
        return hidden if builder.link_verdicts[key] else None
    verdict = _reads_differently(builder, link, target)
    if key is not None:
        builder.link_verdicts[key] = verdict
    return hidden if verdict else None


def _reads_differently(builder: _Builder, link: str, target: str) -> bool:
    """`_hidden_through`'s file pass: True when a file at most two levels below `target`, or below a link there, gets a reading
    through `link` that it does not get where the scan reads it."""
    for path, rest in _shallow(builder, target):
        if path == link or link.startswith(path + "/"):
            continue
        through = f"{link}/{rest}"
        if path in builder.links and path not in builder.followed:
            # a link below, judged where it ends, through the same chain walk (round-4 review Q1, Q3)
            inner, inner_refusal = _chain_end(builder, path)
            if inner_refusal is not None:
                return True
            if inner is None:
                continue  # outside the scan root: nothing this scan reads, through either path
            if any(part in builder.fileset.skip_names for part in inner.split("/")) or builder.leaves_out(inner):
                return True  # it ends at content this scan leaves out: the outer link would hide it (automated security review)
            if inner in builder.entries:
                if not _same_document_reading(builder, through, inner):
                    return True
            elif inner == "" or inner in builder.directories:
                if "/" in rest:
                    continue  # two levels below: the last three segments of a path through it are the same either way
                below_inner = len(inner) + 1 if inner else 0
                if any("/" not in out[below_inner:] for out in _slice(builder.dropped, inner or ".")):
                    return True  # an excluded or oversize file directly in it (round-5 review R2)
                for below, below_rest in _shallow(builder, inner):
                    if "/" in below_rest:
                        continue
                    if below in builder.links and below not in builder.followed:
                        return True  # a third link: not judged here, fail closed
                    if not _same_document_reading(builder, f"{through}/{below_rest}", below):
                        return True
            continue
        if (path in builder.entries or path in builder.links) and not _same_document_reading(builder, through, path):
            return True
    return False


# The directory names some reader looks for in the last three segments of a path (`_READERS`, `_card_form`, `_is_skill_file`,
# `_copilot_hooks_file`), folded. A file can gain a reading through a link only when the link's own name or its parent's is one of
# them; a test checks that every reading of a path holding none of them is the same at another directory (round-4 review Q2).
_READER_FOLDERS = frozenset({".claude", ".vscode", ".cursor", ".codex", ".gemini", ".windsurf", ".devin", ".github", "copilot",
                             "hooks", ".claude-plugin", ".well-known", "skills"})


def _names_a_reader_folder(link: str) -> bool:
    return any(_reader_names(link))


def _reader_names(link: str) -> tuple[str, ...]:
    """The last two segments of `link`, folded, each "" unless it is one of `_READER_FOLDERS`: only those count."""
    return tuple(part if part in _READER_FOLDERS else "" for part in _fold(link).split("/")[-2:])


def read_elsewhere(fileset: FileSet, links: Sequence[str]) -> frozenset[str]:
    """1.46.0: those of `links`, links of `fileset`, that end at a file or a folder of the file set, which is then read at its own
    path. Every other one leads out of the scan root, into a folder no listing enters, or nowhere."""
    builder = _Builder(fileset)
    ends = {link: _chain_end(builder, link)[0] for link in links}
    return frozenset(link for link, end in ends.items()
                     if end is not None and (end in builder.entries or end in builder.too_large or end in builder.directories))


# 1.46.0: the skills folder of an agent, and anything below it
_AGENT_SKILLS = re.compile(r"(.*/)?\.[^/]+/skills(/.*)?", re.S)


def reads_any_name(path: str, named: Sequence[str] = ()) -> bool:
    """1.46.0: whether an agent reads what is at `path` whatever it is called: an entry of a `skills` folder, or anything at any
    depth in an instruction folder, in the skills folder of an agent or in one of `named`: the plugin sources and agent cards the
    repository names, which a folder above them counts for too."""
    folded = _fold(path)
    parts = folded.split("/")
    return (parts[-2:-1] == ["skills"] or _AGENT_SKILLS.fullmatch(folded) is not None
            or any(folded == name or _under(folded, name) or _under(name, folded) for name in map(_fold, named))
            or any(instruction_files.holds_instructions("/".join(parts[:count])) for count in range(1, len(parts) + 1)))


def agent_reads(path: str, named: Sequence[str] = ()) -> bool:
    """1.46.0: whether an agent reads what is at `path`, a file, a folder or a link, whatever it turns out to be: it does under
    any name (`reads_any_name`), or `path` is one of the names the scan reads (`AGENTS.md`, `.mcp.json`), or a folder some reader
    looks into (`.claude`, `hooks`, `.github`) or anything at any depth in one."""
    return (reads_any_name(path, named) or not _READER_FOLDERS.isdisjoint(_fold(path).split("/")) or _reader(path) is not None
            or _card_form(path) is not None or _is_skill_file(path) or instruction_files.format_of(path) is not None
            or instruction_files.above_instructions(path))


def _chain_end(builder: _Builder, link: str) -> tuple[str | None, Notice | None]:
    """Where the link `link` ends, resolved from its text as discovery resolves every link (`_link_target`), through a chain of at
    most eight links: `(target, None)` for a path inside the scan root (a file, a directory, "" for the root, or a name the file
    set does not hold); `(None, None)` for an absolute target or one outside the root (never followed: the notice);
    `(None, refusal)` when the text cannot be resolved inside the root, or the chain is longer."""
    current = link
    for _hop in range(_CHAIN_HOPS + 1):
        try:
            raw = builder.fileset.link_target(current)
            text = raw.decode("utf-8")
            if _absolute(text):
                return None, None
            target = builder._link_target(current, text)
        except _Escape:
            return None, None
        except (UnsafePath, paths.TooLarge, OSError, UnicodeDecodeError) as exc:
            return None, _link_refused(link, f"symbolic link that cannot be resolved inside the scan root ({exc})")
        if target in builder.links:
            current = target
            continue
        return target, None
    return None, _link_refused(link, f"symbolic link at the start of a chain of more than {_CHAIN_HOPS} links")


def _shallow(builder: _Builder, target: str) -> list[tuple[str, str]]:
    """The paths and links of the file set at most two levels below the directory `target` ("" for the scan root), each with its
    path below `target`, listed once per target and kept on the builder: every reading looks at the last three segments of a
    path at most, so deeper files read the same through a link, and every link to the same directory shares one listing, so many
    links cost one pass over the target (round-3 review P2, P4 and the automated security review)."""
    cached = builder.shallow.get(target)
    if cached is None:
        prefix = target + "/" if target else ""
        cached = [(path, path[len(prefix):]) for path in _under_range(builder, target or ".")
                  if path[len(prefix):].count("/") < 2]
        builder.shallow[target] = cached
    return cached


def _same_document_reading(builder: _Builder, through: str, own: str) -> bool:
    """`_same_reading` without the two instruction-file readings (an instruction format and a plugin command or agent format),
    which `--follow-links` governs for links outside packages."""
    pairs = zip(_reading(builder, through), _reading(builder, own), strict=True)
    return all(linked is None or linked == mine for index, (linked, mine) in enumerate(pairs) if index not in (2, 4))


def _link_refused(path: str, why: str) -> Notice:
    return Notice("unsafe_path", path, f"{why}; {_LINK_WAY_OUT}")


# 1.30.0 (engine 1.30.0 spec 5.13, C1, owner decision 2026-12-02): a link above an instruction folder, and the way out it names
_ABOVE_WAY_OUT = ("not followed, so the scan is incomplete: replace the link with the files it should hold, follow it with "
                  "`--follow-links`, or leave it out with `exclude` in .spellwarden/config.yml")


# Review 3, m5: when `--follow-links` would not read those files either, the message says why and names only the other ways out
_ABOVE_NO_FOLLOW = ("not followed, so the scan is incomplete, and `--follow-links` would not read them either ({why}): replace "
                    "the link with the files it should hold, or leave it out with `exclude` in .spellwarden/config.yml")
_ABOVE_SECOND_LINK = "they are reached through a second symbolic link below the target, and a link is followed one level only"


def _above_refused(builder: _Builder, path: str, target: str) -> Notice:
    shown = target or "(the scan root)"
    why = _above_no_follow(builder, path, target)
    way_out = _ABOVE_WAY_OUT if why is None else _ABOVE_NO_FOLLOW.format(why=why)
    return Notice("unsafe_path", path, f"symbolic link to {shown!r}, a directory whose files an agent would read through the "
                                       f"link as instruction files this scan does not read there; {way_out}")


def _above_no_follow(builder: _Builder, link: str, target: str) -> str | None:
    """Review 3, m5: why `--follow-links` would not read the files the link above an instruction folder `link` gives a reading to,
    or None when it would: its target (`target`, the end of its chain) is reached through another link, is the scan root or holds
    the link (`directory_link` refuses each), or the files gain their reading only through a second link below the target."""
    try:
        first = builder._link_target(link, builder.fileset.link_target(link).decode("utf-8"))
    except (_Escape, UnsafePath, paths.TooLarge, OSError, UnicodeDecodeError):
        first = None
    if first is None or first in builder.links:
        return "its target is itself a symbolic link, and a link is followed one level only"
    if target == "":
        return "its target is the scan root"
    if link.startswith(target + "/"):
        return "its target holds the link"
    if builder.above_verdicts.get(_above_key(link, target)) == "link" or builder.above_kinds.get(link) == "link":
        return _ABOVE_SECOND_LINK
    return None


def _above_key(link: str, target: str) -> tuple[str, str, bool]:
    return target, _fold(link).rsplit("/", 1)[-1], "/" not in link


def _above_instruction_folder(builder: _Builder, link: str, end: str | None = None) -> str | None:
    """1.30.0 (engine 1.30.0 spec 5.13, C1): the target directory of `link` when the link is above an instruction folder, None
    otherwise. That is a link to a directory of the file set inside the scan root (resolved as `_hidden_through` resolves it) that
    is no instruction folder itself, through which some file below the target gains an instruction reading it does not have at its
    own path: `format_of` names a format there that differs, or, for a link inside a local plugin directory, `_plugin_instruction`
    does. Only a candidate is walked: a link that `instruction_files.above_instructions` names, or one inside a local plugin
    directory; any other link costs nothing, however many there are. The walk stops at the first file that gains a reading, and
    its verdict is kept per target, folded last segment and whether the link stands at the scan root (for a link outside plugin
    directories, which is all an instruction reading through it depends on).

    2.3.0: `end` is where a link of an opened folder ends (`_Builder.real_end`), of which there can be thousands in one plugin
    directory. The plugin's own reading depends only on whether such a link is, or lies in, its `commands/` or `agents/`: any
    other one is no candidate for being inside the plugin, and the verdict of these is kept too."""
    if instruction_files.holds_instructions(link):
        return None
    in_plugin = any(_under(link, directory) for directory in builder.plugin_directories)
    if end is not None:
        place = _in_plugin_folder(builder, link) if in_plugin else None
        in_plugin = place is not None
    above = instruction_files.above_instructions(link)
    if not (in_plugin or above):
        return None
    target, refusal = _chain_end(builder, link) if end is None else (end, None)
    if refusal is not None or target is None or target in builder.entries or (target != "" and target not in builder.directories):
        return None
    if end is not None:
        kept = (*_above_key(link, end), place) if above else (end, place)  # no rule looks at another name
        if kept not in builder.end_verdicts:
            builder.end_verdicts[kept] = _gains_instructions(builder, link, end, in_plugin)
        return end if builder.end_verdicts[kept] is not None else None
    key = _above_key(link, target)
    if not in_plugin and key in builder.above_verdicts:
        return target if builder.above_verdicts[key] is not None else None
    verdict = _gains_instructions(builder, link, target, in_plugin)
    if in_plugin:
        builder.above_kinds[link] = verdict
    else:
        builder.above_verdicts[key] = verdict
    return target if verdict is not None else None


def _gains_instructions(builder: _Builder, link: str, target: str, in_plugin: bool) -> str | None:
    """C1: "file" when a file below `target`, at any depth, gains through `link` an instruction reading it does not have at
    its own path (the walk stops at the first one), "link" when only a link below `target` does (review 3, M6: its path
    through `link` is an instruction file or is, or lies in, an instruction folder, and its own path is neither: a second link
    an agent follows, and `--follow-links` does not), None when nothing does. Review 3, m6: outside plugin directories a file
    whose name takes no folder rule's reading (`instruction_files.takes_folder_reading`) is passed over, as no link above it
    changes its reading."""
    prefix = target + "/" if target else ""
    plugins = dict.fromkeys(builder.plugin_directories, "")
    oversize = (path for path in sorted(builder.too_large) if path.startswith(prefix))
    second = False
    for path in (*_under_range(builder, target or "."), *oversize):
        if path == link or path.startswith(link + "/"):
            continue
        through = f"{link}/{path[len(prefix):]}"
        if path in builder.links:
            if not second and (_instruction_place(through) and not _instruction_place(path)
                               or in_plugin and _plugin_place(through, plugins) not in (None, _plugin_place(path, plugins))):
                second = True
            continue
        if not in_plugin and not instruction_files.takes_folder_reading(path):
            continue
        linked = instruction_files.format_of(through)
        if linked is not None and linked != instruction_files.format_of(path):
            return "file"
        if in_plugin:
            local = _plugin_instruction(through, plugins)
            own = _plugin_instruction(path, plugins)
            if local is not None and (own is None or own[0] != local[0]):
                return "file"
    return "link" if second else None


def _plugin_place(path: str, plugins: Mapping[str, str]) -> str | None:
    """Review 3 (security review of M6): the plugin instruction format a link below a followed directory would give inside a local
    plugin directory (`_plugin_instruction`): at `path` itself, or at a file below it as a directory, None when neither."""
    found = _plugin_instruction(path, plugins) or _plugin_instruction(f"{path}/x.md", plugins)
    return found[0] if found is not None else None


def _instruction_place(path: str) -> bool:
    """Review 3, M6: `_linked_files`' test for a link below a followed directory: at `path` it would be an instruction file, or an
    instruction folder or a directory inside one."""
    return instruction_files.format_of(path) is not None or instruction_files.holds_instructions(path)


def _is_interpreter(builder: _Builder, link: str) -> bool:
    """2.3.0: whether `link` is the interpreter of a virtual environment, by its path below an opened folder that holds it."""
    inner = [link[len(folder) + 1:] for folder in _parents(link) if folder in builder.opened]
    return any(map(closed_folders.is_interpreter, [*inner, link] if "." in builder.opened else inner))


def _is_linked_interpreter(link: str) -> bool:
    """2.3.0: the same for a path behind a link in a dependency folder, by the names of the folders above it."""
    return any(closed_folders.is_interpreter(link[len(folder) + 1:]) for folder in _parents(link)
               if posixpath.basename(folder).lower() in _DEPENDENCY_FOLDERS)


def _behind_refused(link: str, end: _End) -> Notice:
    """2.3.0: the error on a link behind a link in a dependency folder of a skill; `end`, where it ends, is nothing this scan
    reads."""
    if end.path is None:
        return Notice("unsafe_path", link, _MEMBER_OUTSIDE)
    where = "a file that was not read" if end.there else "nothing that is there"
    return Notice("unreadable", link, f"symbolic link to {where}; {_LINK_WAY_OUT}")


def _reads_through(builder: _Builder, link: str, end: str, instructions: bool) -> bool:
    """2.3.0: whether an agent would read through the link `link` of an opened folder, which ends at `end`, what the scan does not
    read as what it is there. The checks for a link in any folder, `_hidden_through` and `_above_instruction_folder`, made for
    the real end; and two for places at which those leave a link to the notice `symlink_skipped`: a file that gets another
    reading under the link's own name, and a link that is an instruction folder."""
    if end in builder.entries:
        return not (_same_reading if instructions else _same_document_reading)(builder, link, end)
    if _hidden_at(builder, link, end) is not None:
        return True
    return instructions and end in builder.directories and (
        instruction_files.holds_instructions(link) or _above_instruction_folder(builder, link, end) is not None)


def _reads_added(builder: _Builder, link: str, target: str, instructions: bool) -> bool:
    """2.3.0: whether an agent would read, through the link `link` of a package to the directory `target`, a file that the setting
    `dependency_folders` added below it as what the file is not at its own path. `_Builder._held` leaves those files out, so
    condition 5 of `directory_link_read` was not asked of them. The answers are kept per target, as many links can name one."""
    if not _slice(builder.added_universe, target):
        return False
    prefix, own = _fold(link) + "/", _fold(target) + "/"
    cards = [own + card[len(prefix):] for card in map(_fold, builder.listed_cards) if card.startswith(prefix)]
    if any(builder.folded.get(card) in builder.added for card in cards):
        return True
    names = _reader_names(link)
    if any(names):
        if (target, *names) not in builder.added_verdicts:
            builder.added_verdicts[(target, *names)] = any(
                path in builder.added and not _same_document_reading(builder, f"{link}/{rest}", path)
                for path, rest in _shallow(builder, target))
        if builder.added_verdicts[(target, *names)]:
            return True
    if not instructions:
        return False
    if not instruction_files.holds_instructions(link):
        return _above_instruction_folder(builder, link, target) is not None
    if (target,) not in builder.added_verdicts:  # a rule file there, or a link that may lead to a folder with some
        builder.added_verdicts[(target,)] = any(
            instruction_files.takes_folder_reading(path)
            or path in builder.links and path not in builder.entries and builder.real_end(path).path not in builder.entries
            for path in _slice(builder.added_universe, target))
    return builder.added_verdicts[(target,)]


def _opened_link(builder: _Builder, link: str, in_skill: bool, instructions: bool) -> Notice | None:
    """2.3.0: what is said of a link of an opened folder that discovery has not followed; None for nothing.

    Virtual environments and the folders of npm and pnpm are full of links, so one that ends at what this scan reads, at its own
    path, is passed over, and so is the interpreter of an environment, which is this machine's. That comes last: a link through
    which an agent would read something else than the scan does has the result of a link in any folder. `in_skill`: it is among
    the added files of a skill (`SkillPackage.is_added_file`), and is refused as a member link is."""
    if link in builder.reference_links and builder._resolve(link).refusal is not None:  # as in `_Builder.member`
        builder.drop_missing(link)  # a manifest names a file below it
        return _member_refused(link, builder._resolve(link))
    end = builder.real_end(link)
    if end.path is None and _is_interpreter(builder, link):
        return None
    through = end.path is not None and end.there and _reads_through(builder, link, end.path, instructions)
    if end.read and not through:
        return None
    if in_skill:
        refused = _member_refused(link, builder._resolve(link))
        return Notice("symlink_skipped", link, _LINK_SKIPPED) if link in builder.to_lock else refused
    if not end.there or not through and not _agent_place(builder, link):
        return Notice("symlink_skipped", link, _LINK_SKIPPED)
    said = _link_said(builder, link, instructions)
    if said.code != "symlink_skipped" and end.path is not None:  # its text may lead through a link: name what is there
        said = _hidden_at(builder, link, end.path) or said
    return said


def _agent_place(builder: _Builder, link: str) -> bool:
    """2.3.0: whether an agent, or a local plugin of the repository, reads what is at the path of `link`."""
    return agent_reads(link, tuple(builder.listed_cards)) or _in_plugin_folder(builder, link) is not None


def _in_plugin_folder(builder: _Builder, link: str) -> str | None:
    """2.3.0: the format a local plugin gives a Markdown file below `link`; None unless `link` is, or lies in, the `commands/` or
    `agents/` of one."""
    found = _plugin_instruction(f"{link}/x.md", dict.fromkeys(builder.plugin_directories, ""))
    return None if found is None else found[0]


def _member_refused(link: str, resolution: _Resolution) -> Notice:
    """The error on a link of a package that is not followed."""
    if resolution.outside:
        return Notice("unsafe_path", link, _MEMBER_OUTSIDE)
    return resolution.refusal or Notice("unreadable", link, f"symbolic link to a file that was not read; {_LINK_WAY_OUT}")


_LINK_SKIPPED = "symbolic link; skipped"


def _link_said(builder: _Builder, link: str, instructions: bool) -> Notice:
    """The error or the notice on a link that discovery has not followed and no package holds."""
    hidden = _hidden_through(builder, link)
    if hidden is None and instructions and (above := _above_instruction_folder(builder, link)) is not None:
        hidden = _above_refused(builder, link, above)  # 1.30.0 (C1): what an agent reads through it is unread here
    return hidden or Notice("symlink_skipped", link, _LINK_SKIPPED)


def _follow_references(builder: _Builder, manifest: ConfigDocument, directory: str, plugin: str) -> None:
    """Every reference of a plugin manifest that the containment rule accepts and that names a file of the set is
    followed, whatever its name; the JSON shape picks the parser (`reference_kind`). A referenced manifest's own
    references are not followed (one level). A file that is no configuration gets a notice and stays covered by
    the plugin directory's hash in the lock. A file that is already a document (a global name such as
    `.claude/settings.json`, a plugin's conventional path, an earlier reference) stays one document of its kind and
    is also judged in the role its shape gives it here (`_Builder.document`, r1:F1)."""
    for reference in manifest.references:
        try:
            target = contain(directory, reference)
        except UnsafePath as exc:
            builder.errors.append(Notice("unsafe_path", manifest.path, f"reference {reference!r}: {exc}"))
            continue
        if (twin := builder.twin(target)) is not None:
            builder.errors.append(Notice("unsafe_path", manifest.path, f"reference {reference!r} names {twin!r} only in "
                                         "another case or Unicode form; use the exact name"))
            continue
        if not builder.follow(target):
            if target not in builder.links and target not in builder.too_large:  # either is already an error
                notice = Notice("file_missing", target, f"referenced by {manifest.path} but not in the file set")
                builder.notices.append(notice)
                # 1.29.1 (review F5): below a link to a directory, T16 must not accept the link: the file is read nowhere
                folded_links = {_fold(link): link for link in builder.links}  # a case or NFC variant names the same link
                for parent in _parents(target):
                    if (link := folded_links.get(_fold(parent))) is not None:
                        builder.reference_links.setdefault(link, []).append(notice)
            continue
        content = builder.read(target)
        if content is None:
            continue
        kind = reference_kind(content)
        if kind is not None:
            builder.document(kind, target, plugin, drop_references=kind == "plugin")
        elif target in builder.documents:  # one owner per file: the plugin is recorded, the document is unchanged
            builder.document(builder.documents[target].kind, target, plugin)
        else:
            builder.notices.append(Notice("reference_not_config", target,
                                          f"referenced by {manifest.path} but holds no hooks or MCP servers; not parsed"))


def discover(fileset: FileSet, *, listed_cards: Sequence[str] = (), agents_configured: bool = False,
             instructions: bool = True, follow_links: bool = False, deadline: Deadline | None = None,
             dependencies: bool = False, lookup_chosen_by_server: bool = False,
             before: Discovery | None = None, vendored: Callable[[str], bool] | None = None,
             vendored_folder: Callable[[str], bool] | None = None) -> Discovery:
    """`listed_cards` are the paths of `a2a.cards`; `agents_configured` says `a2a.agents` is not empty (so that a repository
    whose only agent content is a configured agent is not told there is none). `instructions` is the setting of that name: with
    it off, no instruction file is looked for (Phase 3 batch 1 spec 10.5). `follow_links` is `--follow-links` (Engine 1.20.0:
    scan selection, 7.20): with it, and with instruction files on, a linked directory in an instruction folder is followed and
    its files are instruction files under the link's path; without it, such a link is the notice `symlink_skipped`, as on
    1.19.0. Since 1.31.0 the MCP servers declared in framework code are read too (`framework_code`, always on); `deadline` is the
    scan's `--time-limit`, read before each framework source file. `dependencies` (1.31.0, a scan with `--osv` or `--osv-db`)
    reads the dependency manifests too (`manifest_files.collect`); one over the file cap is then agent content (`unreadable`).
    `lookup_chosen_by_server` (1.34.0, spec 24, D83 extended): the lookup is the hosted default no option of the user's chose, so
    a manifest past a lookup limit is the notice `osv_lookup_incomplete` instead (`manifest_files.remote_tier`), not an error.
    `before` (1.46.0): another discovery of the same folder; the instruction files and the framework code it read are neither
    given again nor counted toward a limit. `vendored` (1.49.0, a scan) reads the dependency folders inside skills too
    (`dependency_folders`): whether the settings keep a path in one, and `vendored_folder` whether they leave out a whole folder;
    without it, as for a lock file, they are not looked at."""
    builder = _Builder(fileset)
    builder.notices.extend(Notice("skill_name_case", path,
                                  _SKILL_NAME_CASE_LOADED if _is_loaded_variant(path) else _SKILL_NAME_CASE)
                           for path in sorted({*builder.paths, *builder.links}) if _is_skill_name_variant(path))
    plugin_dirs: dict[str, str] = {}  # directory -> plugin name
    plugin_items: list[Item] = []
    for path in sorted(builder.links):  # links at a global name; plugin paths and references follow theirs below
        if _card_form(path) == "well_known":
            builder.follow_card(path)  # a failure is the card's, found again by `_agent_cards` (r1:F2)
        elif _global_kind(path) is not None or _is_skill_file(path):
            builder.follow(path)
    for path in sorted(p for p in builder.paths if _global_kind(p) == "marketplace"):
        marketplace = builder.document("marketplace", path)
        if marketplace is None or marketplace.error not in (None, "truncated"):
            continue
        for plugin in marketplace.plugins:
            plugin_items.append(Item("plugin", f"{path}#{plugin.name}", plugin.name))
            source = plugin.source
            if source.kind == "local" and source.error is not None:  # an error entry, never skipped silently (r2:F12)
                builder.errors.append(Notice("unsafe_path", path, f"plugin {plugin.name!r}: local source "
                                             f"{source.canonical.removeprefix('local-raw:')} is not a path inside the "
                                             "marketplace root; not read"))
                continue
            if source.kind != "local" or source.local_path is None:
                continue  # remote plugins are inventory only: listed, locked, judged by SW-CFG-009, never fetched
            directory = source.local_path
            # 1.29.1 (review F5, r0:F3): a source that is a link, or lies below one, would have its files read nowhere
            folded_links = {_fold(link): link for link in builder.links}  # a case or NFC variant names the same link
            through = next((folded_links[_fold(p)] for p in [directory, *_parents(directory)] if _fold(p) in folded_links), None)
            if through is not None:
                if through not in builder.followed:  # one error per link, however many sources lie below it (r1:F2)
                    message = _SOURCE_LINK if _fold(through) == _fold(directory) else (
                        f"the plugin source {directory!r} lies below the symbolic link {through!r}, which is not followed; "
                        "replace the link with the directory, or point the source at the real directory")
                    builder.errors.append(Notice("unsafe_path", through, message))
                    builder.followed.add(through)
                continue
            plugin_dirs.setdefault(directory, plugin.name)
    builder.plugin_directories = frozenset(plugin_dirs)  # 1.29.0 (spec 5.16, condition 5)
    builder.listed_cards = frozenset(listed_cards)
    builder.conventional_folded = {_fold(_join(d, n)): n for d in plugin_dirs for n in reversed(_CONVENTIONAL)}
    builder.listed_folded = frozenset(_fold(card) for card in listed_cards)
    builder.plugin_directories_final = True  # every input of `_reading` is now known: it may cache
    # A file's kind is the first role that reaches it: its global name, then a plugin's conventional path, then a
    # manifest reference; every later role adds what it finds to that one document (r1:F1). Since 1.20.0 the global name's row
    # of `_READERS` picks the reader (Engine 1.20.0: scan selection, 7.2.1).
    for path in sorted(builder.paths):
        reader = _reader(path)
        if reader is not None and reader.kind != "marketplace":
            builder.document(reader.kind, path, reader=reader)
    for directory, name in plugin_dirs.items():
        builder.document("mcp", _join(directory, ".mcp.json"), name)
        builder.document("hooks", _join(directory, "hooks/hooks.json"), name)
        builder.document("plugin", _join(directory, ".claude-plugin/plugin.json"), name)
    for directory, name in plugin_dirs.items():
        manifest = builder.documents.get(_join(directory, ".claude-plugin/plugin.json"))
        if manifest is not None:
            _follow_references(builder, manifest, "" if directory == "." else directory, name)
    skills, usual_skills = _skills(builder, plugin_dirs, deadline, vendored, vendored_folder)
    # A local plugin whose directory holds no file of the set is listed and locked by its source only; one over the
    # package limits is an item error and is not read whole, like a skill (r0:F8).
    dirs: list[PluginDir] = []
    for directory in sorted(plugin_dirs):
        # 2.3.0: a scan without the setting `dependency_folders` finds the directory by any entry that is not an added one
        inside = _member_of(builder, directory, [], builder.added.issuperset(_under_range(builder, directory)))
        members = _package(builder, directory, inside, "plugin directory", _inside(directory, []))
        if members:
            dirs.append(PluginDir(directory, _read_all(builder, members), links=_directory_links(builder, directory, inside),
                                  own=frozenset(p for p in members if p in builder.own)))
    cards = _agent_cards(builder, listed_cards)
    # Before the loop below: a link followed here is no `symlink_skipped`.
    skill_directories = frozenset(skill.path for skill in skills)
    if before is not None:
        builder.read_before = frozenset(file.path for file in before.instruction_files)
    linked = (_linked_files(builder, _linked_directories(builder, skill_directories, plugin_dirs))
              if instructions and follow_links else {})
    instruction_list = (_instruction_files(builder, skill_directories, plugin_dirs, linked, follow_links=follow_links)
                        if instructions else [])
    usual_instructions = _usual_instructions(builder, skills, plugin_dirs, instruction_list) if instructions else ()
    if instructions:
        # an instruction file inside a skill is scanned by that skill, once (one owner per file), and read as Markdown there
        # as it would be on its own: otherwise a root SKILL.md would turn the Markdown rules off for every rule file
        skills = [replace(skill, markdown=_markdown(skill, builder.added)) for skill in skills]
        usual_skills = [replace(skill, markdown=_markdown(skill, frozenset())) for skill in usual_skills]
    # review osv M7: with a lookup option, a link named like a dependency manifest is followed by the agent-content link rule;
    # one that cannot be followed is that rule's error and an unread manifest, so the lookup is never complete
    linked_manifests = sum(1 for path in sorted(builder.links)
                           if dependencies and manifest_files.manifest_named(path) and path not in builder.followed
                           and not builder.follow(path))
    packages = {skill.path: skill for skill in skills}
    # 2.3.0: every folder with a skill file: the links of a skill that was not read are none of the skill around it
    holders = frozenset(posixpath.dirname(p) or "." for p in builder.paths if _is_skill_file(p)) if builder.added else frozenset()
    told = {error.path for error in builder.errors}  # one error for a link: the reading of a linked folder can have given it
    for path in sorted(builder.links):
        if path in builder.lock_links:  # 1.16.2: as `own`, before the lock exists
            builder.notices.append(Notice("symlink_skipped", path, "symbolic link to the scanner's own file "
                                                                   "'.spellwarden/lock.json', which does not exist yet: left "
                                                                   "out of the package's lock hash like that file"))
        elif path in builder.own:  # r3 nit: hashing the lock into itself would make every lock stale
            builder.notices.append(Notice("symlink_skipped", path, f"symbolic link to the scanner's own file "
                                                                   f"{builder.own[path]!r}: scanned, but left out of the "
                                                                   "package's lock hash like that file"))
        elif path in builder.directory_links:  # 1.29.0 (spec 5.16)
            target = builder.directory_links[path].directory
            builder.notices.append(Notice("symlink_skipped", path, f"symbolic link to {target!r}, a directory inside the scan "
                                          "root whose files this scan reads at their own paths as members of the same package; "
                                          "not followed again"))
            # 2.3.0: `_held` leaves out what the setting added below the target: the package is the same, but not what is read
            if _reads_added(builder, path, target, instructions):
                builder.errors.append(_link_refused(path, f"symbolic link to {target!r}, a directory whose files an agent would "
                                                          "read through the link as agent content this scan does not read there"))
        elif path not in builder.followed:
            if path in builder.added or builder.is_opened(path):  # 2.3.0
                holder = _owner(path, holders)
                in_skill = holder in packages and path in builder.added and packages[holder].is_added_file(path, link=True)
                said = None if path in told else _opened_link(builder, path, in_skill, instructions)
            else:
                said = _link_said(builder, path, instructions)
            if said is not None:
                (builder.notices if said.code == "symlink_skipped" else builder.errors).append(said)
    code_before = frozenset() if before is None or before.fileset is None else frozenset(  # what it read, not what it listed
        path for path in before.fileset.paths() if framework_code.in_project(path, frozenset(before.framework_projects))
    ).difference(before.framework_unread)
    code = framework_code.read_framework_code(builder.paths, builder.read, deadline=deadline, before=code_before)
    builder.notices.extend(code.notices)
    builder.errors.extend(code.errors)
    manifests = (manifest_files.collect(builder.paths, builder.read, builder.too_large, deadline=deadline,
                                        links=tuple(builder.links))
                 if dependencies
                 else manifest_files.ManifestCollection())
    oversize = manifests.oversize
    if lookup_chosen_by_server:  # spec 24 (D83 extended, r0:F8): a lookup limit is a notice of the remote tier
        builder.notices.extend(manifest_files.remote_tier(error) for error in manifests.errors if manifest_files.is_limit(error))
        builder.errors.extend(error for error in manifests.errors if not manifest_files.is_limit(error))
        builder.notices.extend(manifest_files.remote_tier(Notice("unreadable", path, f"larger than {FILE_MAX // 2**20} MiB; not "
                                                                 "looked up, so the scan is incomplete"))
                               for path in sorted(oversize))
        oversize = frozenset()  # not agent content for being a manifest: whatever else it is decides
    else:
        builder.errors.extend(manifests.errors)
    unread = _oversize_files(builder, {skill.path: skill for skill in skills}, plugin_dirs, listed_cards, instructions,
                             frozenset(code.projects), oversize)
    items = _items(builder, skills, plugin_items, code.documents)
    items = sorted([*items, *(Item("instructions", f.path, f.name, f.plugin, f.format, f.front_matter)
                              for f in instruction_list)], key=lambda item: (item.kind, item.path))
    unentered = _unentered(builder, functools.partial(
        discover, listed_cards=listed_cards, agents_configured=agents_configured, instructions=instructions,
        follow_links=follow_links, deadline=deadline), instructions)
    builder.errors.extend(unentered)
    # a look-alike file that is not a card is no agent content (r0:F3)
    # framework code that imports a framework, or was not read, is agent content even when it gave no server (r1:F6)
    if (not items and not any(is_card(card) for card in cards) and not agents_configured and not unread
            and not code.agent_content and not unentered):
        builder.notices.append(Notice("no_agent_content", "", "No agent content found"))
    return Discovery(tuple(items), tuple(skills), tuple(builder.documents[p] for p in sorted(builder.documents)),
                     tuple(dirs), tuple(builder.notices), tuple(builder.errors), fileset, tuple(cards),
                     instruction_files=tuple(instruction_list), facts=_facts(builder), code_documents=code.documents,
                     framework_projects=code.projects, framework_unread=code.unread,
                     manifests=manifests.files, package_json_without_lock=manifests.lockless,
                     manifests_unread=manifests.unread + linked_manifests, manifests_declared=manifests.declared,
                     manifests_other_ecosystems=manifests.other_ecosystems,
                     instructions_unread=_instructions_unread(builder, skill_directories, plugin_dirs, instruction_list)
                     if instructions else (), added=frozenset(builder.added), usual_skills=tuple(usual_skills),
                     usual_instructions=usual_instructions)


def _markdown(skill: SkillPackage, added: Collection[str]) -> frozenset[str]:
    """`SkillPackage.markdown`: of the skill's own files, and of those of its closed folders that are among `added`."""
    return frozenset(path for path in (*skill.files, *(skill.closed.intersection(added)))
                     if instruction_files.format_of(path) is not None)


def _content_paths(found: Discovery) -> list[str]:
    """1.46.0: the files `found` holds as agent content, by path: what the rules, the probe or the lock would read."""
    content = [path for skill in found.skills for path in (*skill.files, *skill.caches)]
    content += [document.path for document in (*found.documents, *found.code_documents)]
    content += [file.path for file in found.instruction_files]
    content += [card.path for card in found.agent_cards if is_card(card)]
    return content + [path for plugin in found.plugin_dirs for path in plugin.files]


def _unentered(builder: _Builder, again: Callable[[FileSet], Discovery], instructions: bool) -> list[Notice]:
    """1.46.0: the errors for the submodules and nested repositories of the file set (`FileSet.repositories`) that hold agent
    content, or were not looked at whole. Discovery itself says what agent content is: `again` runs it on the same file set with
    the files of those folders in their places, so that a file counts for the reasons it would count in a plain folder: its name,
    a skill or a plugin around it, a marketplace or a manifest that names it, a link that leads to it."""
    repositories = [repository for repository in builder.fileset.repositories if repository.state == "listed"]
    if not repositories:
        return []
    found = again(builder.fileset.joined(builder.contents))
    borrowed = found.fileset.borrowed if found.fileset is not None else None
    if borrowed is None:  # never: `joined` sets it
        raise AssertionError("the file set was not joined")
    content = {repository.path: set(nested_repositories.at_a_top(repository, borrowed) if instructions else ())
               for repository in repositories}
    unread = {repository.path: repository.unread for repository in repositories}
    for path in _content_paths(found):
        if path in borrowed.members:
            content[borrowed.owners[path]].add(path)
        elif path not in builder.paths:  # read through a link of the folder that `--follow-links` follows
            holder = next((folder for folder in content if path.startswith(folder + "/")), None)
            if holder is not None:
                content[holder].add(path)
    known = {(error.code, error.path, error.message) for error in builder.errors}
    errors: list[Notice] = []
    for error in found.errors:
        if (error.code, error.path, error.message) in known:
            continue
        below = [folder for folder in content if error.path == "." or folder.startswith(error.path + "/")] if error.path else []
        if error.path in borrowed.members:
            content[borrowed.owners[error.path]].add(error.path)
        elif holder := next((folder for folder in content if error.path == folder or error.path.startswith(folder + "/")), None):
            content[holder].add(error.path)  # a skill or a plugin in the folder that is not read whole
        elif error.code == "time_limit":
            unread = {folder: why or "the scan's time limit was reached before" for folder, why in unread.items()}
        elif below:  # a skill or a plugin around the folder that is not read whole with it
            for folder in below:
                unread[folder] = unread[folder] or f"{nested_repositories.named(error.path)}: {error.message}"
        else:  # a link into the folder, or a limit its files pass: the error a plain folder would give
            errors.append(error)
    return [*errors, *(nested_repositories.error(repository, sorted(content[repository.path]), unread[repository.path])
                       for repository in repositories if content[repository.path] or unread[repository.path])]


def _instructions_unread(builder: _Builder, skill_directories: frozenset[str], plugin_dirs: Mapping[str, str],
                         read: Sequence[InstructionFile]) -> tuple[str, ...]:
    """1.37.0 (P6-7): `Discovery.instructions_unread`: the paths of the errors that say a file was not read, where the path is an
    instruction file's and no skill owns it (its skill's analysis says it then)."""
    known = {one.path for one in read}
    return tuple(sorted({notice.path for notice in (*builder.fileset.errors, *builder.errors)
                         if notice.code in ("unreadable", "unsafe_path") and notice.path not in known
                         and not _owned_by_a_skill(notice.path, skill_directories)
                         and (instruction_files.format_of(notice.path) is not None
                              or _plugin_instruction(notice.path, plugin_dirs) is not None)}))


def _oversize_files(builder: _Builder, skills: Mapping[str, SkillPackage], plugin_dirs: dict[str, str],
                    listed_cards: Sequence[str], instructions: bool, framework_projects: frozenset[str] = frozenset(),
                    manifests: frozenset[str] = frozenset()) -> bool:
    """The files over `FILE_MAX` (1.16.1, docs/limits.md). One that is agent content by the rules discovery reads it by (a
    configuration document's name, a skill file or any file of a skill, any file of a local plugin directory, an instruction
    file while they are on, a file named like an agent card or listed in `a2a.cards`) is the error `unreadable`: what the
    repository holds and the scanner leaves unread makes the scan incomplete (exit 2), and `exclude` is the way out. Any other
    file is the notice `file_too_large`, as before. Since 1.31.0 a candidate source file of a framework project
    (`framework_projects`) is agent content too, and so is a dependency manifest of a scan with a lookup option (`manifests`).
    Returns whether one was agent content.

    1.34.0 (engine 1.34.0 spec 9, D67): a document over `FILE_MAX` that the listing kept as an entry (`FileEntry.document`) is
    read by the skill that owns it, within the bound of its documents (r1:F5); one that no skill owns is what a file over
    `FILE_MAX` was. 2.3.0: so is an added file of the skill (`SkillPackage.is_added_file`)."""
    listed = frozenset(listed_cards)
    unread = False
    documents = builder.fileset.documents
    for path in sorted(builder.too_large | documents):
        owner = _owner(path, skills)
        if path in documents and owner is not None and not (path in builder.added and skills[owner].is_added_file(path)):
            continue
        agent = (_global_kind(path) is not None or _is_skill_file(path) or owner is not None
                 or any(_under(path, directory) for directory in plugin_dirs)
                 or (instructions and instruction_files.format_of(path) is not None)
                 or _card_form(path) is not None or path in listed
                 or (_code_candidate(path) and framework_code.in_project(path, framework_projects))
                 or path in manifests)
        if agent:
            unread = True
            builder.errors.append(Notice("unreadable", path, _TOO_LARGE))
        else:
            builder.notices.append(Notice("file_too_large", path, f"larger than {FILE_MAX // 2**20} MiB; skipped"))
    return unread


def _owned_by_a_skill(path: str, skill_directories: frozenset[str]) -> bool:
    """Whether `path` is inside a skill directory (`"."` is the scan root, so a root skill owns every file): the skill's scan
    already reads it, so it is not listed again and a finding appears once (spec 10.2, one owner per file). A plugin directory
    scans none of its files, so it owns none."""
    return _owner(path, skill_directories) is not None


def _owner(path: str, skill_directories: Collection[str]) -> str | None:
    """The deepest of the skill directories that holds `path`, or None."""
    head = path
    while (cut := head.rfind("/")) > 0:
        head = head[:cut]
        if head in skill_directories:
            return head
    return "." if "." in skill_directories else None


def _plugin_instruction(path: str, plugin_dirs: Mapping[str, str]) -> tuple[str, str] | None:
    """`(format, plugin name)` of a Markdown file below the `commands/` or `agents/` folder of a local plugin directory, at every
    depth (Engine 1.20.0: scan selection, 7.7, D16): `claude-command` or `claude-agent`. Matched after NFC and case folding, as
    the instruction formats are; a plugin at the marketplace root (`.`) reads the root folders; the deepest plugin directory that
    holds the path names it. None for any other path."""
    folded = _fold(path)
    if not folded.endswith(".md"):
        return None
    for directory in sorted(plugin_dirs, key=lambda d: 0 if d == "." else len(d), reverse=True):
        base = "" if directory == "." else _fold(directory) + "/"
        for folder, format in (("commands/", "claude-command"), ("agents/", "claude-agent")):
            if folded.startswith(base + folder):
                return format, plugin_dirs[directory]
    return None


def _instruction_files(builder: _Builder, skill_directories: frozenset[str], plugin_dirs: Mapping[str, str],
                       linked: Mapping[str, str] | None = None, *, follow_links: bool = False) -> list[InstructionFile]:
    """The instruction files of the file set (Phase 3 batch 1 spec 10.2, 10.3), in path order, at most
    `instruction_files.MAX_FILES`, root places first (the error `instructions_limit` counts the rest, which are not read).
    Since 1.20.0 also the commands and agents of a local plugin directory that no format names (`_plugin_instruction`), which
    carry the plugin's name, count toward the limit and are never loaded first (Engine 1.20.0: scan selection, 7.7), and, with
    `--follow-links`, the files of `linked` (`{linked path: file of the set}`, `_linked_files`), which are read from their file
    and named by their linked path, ordered by it like every other (7.20.4).
    A symbolic link at one of these names is followed when it can be, as at the names of a configuration file; one that cannot
    be followed is the notice
    `symlink_skipped` it was on 1.12.0, never an error, except a link to another link of the file set (1.30.1, engine 1.30.1
    spec 5.4: `_instruction_chain`), which is the error `unsafe_path` unless `follow_links` (`--follow-links`) reads the chain.
    A rule file whose front matter cannot be read still scans and has the notice `instructions_front_matter`."""
    # Past the limit, the files an agent reads at the root of the repository come first (`instruction_files.loaded_first`),
    # then the rest shallowest first: decoys anywhere in the tree cannot push the root `AGENTS.md`, `CLAUDE.md` or a root
    # Cursor or Windsurf rule out of the scan. What only the setting `dependency_folders` adds comes behind all of them (2.3.0).
    # What is read is then handled in path order.
    candidates: dict[str, tuple[str, str | None, str]] = {}  # path -> (format, plugin, the file of the set it reads)
    for path in {*builder.paths, *builder.links}:
        if _owned_by_a_skill(path, skill_directories):
            continue
        format = instruction_files.format_of(path)
        if format is not None:
            candidates[path] = (format, None, path)
        elif (local := _plugin_instruction(path, plugin_dirs)) is not None:
            candidates[path] = (local[0], local[1], path)
    for path, source in (linked or {}).items():
        format = instruction_files.format_of(path)
        if format is not None:  # `_linked_files` offers only such paths
            candidates[path] = (format, None, source)
    chosen = sorted(candidates.keys() - builder.read_before,
                    key=lambda path: (not builder.added.isdisjoint((path, candidates[path][2])),
                                      not instruction_files.loaded_first(path), path.count("/"), path))
    limit = instruction_files.MAX_FILES
    if len(chosen) > limit:
        builder.errors.append(Notice("instructions_limit", "", f"{len(chosen) - limit} more instruction files were not read: the "
                                     f"scanner reads at most {limit} per scan root, so the scan is incomplete; leave directories "
                                     "out with `exclude` in .spellwarden/config.yml"))
    found: list[InstructionFile] = []
    # 1.30.1 (final review r0:F1, the Fable review): the instruction files this scan judges at their own path, regular files and
    # links alike; a chain whose next link is one of them, or that ends at a regular one, leaves nothing unread
    # (that file is judged, or is its own error), so `_instruction_chain` keeps the notice of 1.19.0 for it instead of the error
    judged = frozenset(path for path in chosen[:limit] if candidates[path][2] == path) | builder.read_before
    scanned = frozenset(path for path in judged if path in builder.entries)
    for path in sorted(chosen[:limit]):
        format, plugin, source = candidates[path]
        if source == path:
            first = _chain_start(builder, path)
            if first is not None:
                if not _instruction_chain(builder, path, first, follow_links, scanned, judged):
                    continue
            elif not _follow_quietly(builder, path):
                continue
        content = builder.read(source)
        if content is None:
            continue
        front_matter, readable = instruction_files.front_matter_of(format, content)
        if not readable:
            builder.notices.append(Notice("instructions_front_matter", path, "the front matter of this rule file could not be "
                                          "read, so its scope is not shown; the file is still scanned"))
        entry = builder.entries.get(source)
        found.append(InstructionFile(path, posixpath.basename(path), format, front_matter, content, plugin,
                                     executable=entry is not None and entry.executable))
    return found


def _usual_instructions(builder: _Builder, skills: Sequence[SkillPackage], plugin_dirs: Mapping[str, str],
                        listed: Sequence[InstructionFile]) -> tuple[tuple[str, InstructionFile], ...]:
    """2.3.0: `Discovery.usual_instructions`: what is not among the instruction files `listed` because a skill that only the
    setting `dependency_folders` finds or completes is around it. That skill can hold the file or not, since one in it can be an
    error. `usual` are the skills that a scan without the setting surely reads: not one that only the setting finds, and none with
    a link that ends at what the setting had read, or at a folder with such a file or folder in it. That scan can refuse the link,
    and with it the skill."""
    if not builder.added:
        return ()
    judged = frozenset(skill.path for skill in skills)
    usual = frozenset(skill.path for skill in skills if not skill.added and builder.added.isdisjoint(skill.targets) and not any(
        builder.is_opened(target) or builder.has_added(target) for target in skill.directories.values()))
    if usual == judged:
        return ()
    found = []
    for path in sorted({*builder.paths, *builder.links} - builder.added - builder.read_before - {file.path for file in listed}):
        plugin = _plugin_instruction(path, plugin_dirs)
        format = instruction_files.format_of(path) or (plugin and plugin[0])
        holder = _owner(path, judged)
        if not format or holder is None or holder in usual or not _follow_quietly(builder, path):
            continue
        content = builder.read(path)
        if content is not None:
            found.append((holder, InstructionFile(path, posixpath.basename(path), format, None, content, plugin and plugin[1],
                                                  executable=builder.entries[path].executable)))
    return tuple(found)


def _chain_start(builder: _Builder, path: str) -> str | None:
    """1.30.1 (engine 1.30.1 spec 5.4): the first target of the instruction-file candidate `path` when it starts a chain of links:
    `path` is a listed link not yet followed whose text resolves (as `_resolve` resolves it) to a path inside the scan root that
    is itself a listed link. None for every other candidate: a target that is absolute, escapes, cannot be read or is no link
    keeps the rules of 1.19.0 (`_follow_quietly`)."""
    if path not in builder.links or path in builder.followed:
        return None
    try:
        target = builder._link_target(path, builder.fileset.link_target(path).decode("utf-8"))
    except (_Escape, UnsafePath, paths.TooLarge, OSError, UnicodeDecodeError):
        return None
    return target if target in builder.links else None


# 1.30.1 (engine 1.30.1 spec 5.4): the ways out of an instruction-file chain, with and without `--follow-links` reading it
_CHAIN_FOLLOW = ("not followed, so the scan is incomplete: replace the link with the file it should hold or with a link straight "
                 "to {end!r}, follow the chain with `--follow-links`, or leave it out with `exclude` in .spellwarden/config.yml")
_CHAIN_NO_FOLLOW = ("not followed, so the scan is incomplete, and `--follow-links` would not read it either: replace the link "
                    "with the file it should hold, or leave it out with `exclude` in .spellwarden/config.yml")


def _instruction_chain(builder: _Builder, path: str, first: str, follow_links: bool,
                       scanned: frozenset[str] = frozenset(), judged: frozenset[str] = frozenset()) -> bool:
    """1.30.1 (engine 1.30.1 spec 5.4): the instruction-file candidate `path` is a link to the link `first`. An agent loads what
    the chain ends at, so by the limits rule a chain the scan does not read is an error that makes the scan incomplete (exit 2),
    never the notice `symlink_skipped`. `_chain_end` gives the end (the candidate and at most eight further links). A regular file
    of the file set is read under the candidate's path (`adopt`) when `follow_links` is on, else the error `unsafe_path` names
    `--follow-links`; a file over 10 MiB is the error `unreadable`; any other end (outside the scan root or absolute, unresolved,
    a directory, not a file of the set) is `unsafe_path` without that way out. The candidate is marked followed either way, so it
    gives no notice and no second error; the other links of the chain keep their own handling. A chain without `follow_links`
    that ends at an instruction file of `scanned` (one this scan reads whole under its own path, such as `copilot-instructions.md
    -> CLAUDE.md -> AGENTS.md`) leaves nothing unread: it is the notice `symlink_skipped`, as on 1.30.0, not the error (final
    review r0:F1). So is one whose first link is itself an instruction file of `judged` (`CLAUDE.md -> AGENTS.md -> docs/ai.md`:
    `AGENTS.md` is read through its own link, or is its own error; the Fable review). A chain that ends inside a skill stays the
    error: the skill's package need not read that file as instructions (the security review of the fold-in). Returns whether
    `path` is read."""
    end, refusal = _chain_end(builder, path)
    builder.followed.add(path)
    head = f"instruction file that is a symbolic link to {first!r}, itself a symbolic link"
    if end is not None and end in builder.entries:
        if follow_links:
            return builder.adopt(path, end)
        if end in scanned or first in judged:
            builder.notices.append(Notice("symlink_skipped", path, f"{head} (a chain of links ending at {end!r}, which this scan "
                                                                   "reads elsewhere); not read again under this name"))
            return False
        builder.errors.append(Notice("unsafe_path", path, f"{head} (a chain of links ending at {end!r}); "
                                                          + _CHAIN_FOLLOW.format(end=end)))
        return False
    if end is not None and end in builder.too_large:
        builder.errors.append(Notice("unreadable", path, f"{head}, ending at {end!r}, {_TOO_LARGE}"))
        return False
    if end is None:
        why = ("a link of the chain leads outside the scan root or is absolute" if refusal is None else
               "the chain cannot be resolved inside the scan root within eight further links: a loop, a longer chain or a link "
               "that cannot be read")
    elif end == "" or end in builder.directories:
        why = f"the chain ends at {end or '(the scan root)'!r}, a directory"
    else:
        why = f"the chain ends at {end!r}, which is not a file of the file set"
    builder.errors.append(Notice("unsafe_path", path, f"{head} ({why}); {_CHAIN_NO_FOLLOW}"))
    return False


def _linked_directories(builder: _Builder, skill_directories: frozenset[str],
                        plugin_dirs: Mapping[str, str]) -> list[tuple[str, str]]:
    """With `--follow-links` (Engine 1.20.0: scan selection, 7.20.2, 7.20.3, D39 to D42): `(link, target directory)` of each
    linked instruction directory that is followed, in the order of `instruction_files.linked_first` and then path, at most
    `instruction_files.MAX_LINKED_DIRECTORIES`. A candidate is a link of the file set not yet followed or refused, at a path where
    a directory could hold an instruction file (`holds_instructions`), and not inside a skill or a local plugin directory, whose
    own link rules of 1.19.0 hold. A refusal of `directory_link` is recorded, and a link to a regular file is left to the rules of
    1.19.0. Every link counted here, followed or past the limit, is marked followed: it gives no `symlink_skipped`. 1.30.0 (engine
    1.30.0 spec 5.13, C1): a link above an instruction folder (`_above_instruction_folder`) that `_hidden_through` accepts is a
    candidate too; it is recorded in `builder.above_links`, so `_linked_files` offers only the files that gain a reading."""
    followed: list[tuple[str, str]] = []
    above: set[str] = set()
    for path in sorted(builder.links):
        if (path in builder.followed or _owned_by_a_skill(path, skill_directories)
                or any(_under(path, directory) for directory in plugin_dirs)):
            continue
        if not instruction_files.holds_instructions(path):
            # 1.30.0 (engine 1.30.0 spec 5.13, C1, owner decision 2026-12-02): a link above an instruction folder that the 1.29.1
            # document check accepts is followed too; one it refuses stays that error and is read through nothing
            if _above_instruction_folder(builder, path) is None or _hidden_through(builder, path) is not None:
                continue
            above.add(path)
        elif instruction_files.format_of(path) is not None and _chain_start(builder, path) is not None:
            continue  # 1.30.1 (spec 5.4): an instruction file that is a link to a link; `_instruction_chain` judges it
        resolution = builder.directory_link(path)
        if resolution.outside and instruction_files.format_of(path) is not None:
            continue  # a rule, command or agent file that is a link out of the scan root: the notice of spec:Q2, not a folder
        if resolution.refusal is not None:
            builder.followed.add(path)
            builder.errors.append(resolution.refusal)
        elif resolution.target is not None:
            followed.append((path, resolution.target))
    followed.sort(key=lambda pair: (pair[0] in builder.added or not _slice(builder.own_universe, pair[1]),  # 2.3.0
                                    not instruction_files.linked_first(pair[0]), pair[0]))
    limit = instruction_files.MAX_LINKED_DIRECTORIES
    if len(followed) > limit:
        builder.errors.append(Notice("instructions_limit", "", f"{len(followed) - limit} more linked directories in instruction "
                                     f"folders were not followed: the scanner follows at most {limit} per scan root, so the scan "
                                     "is incomplete; leave them out with `exclude` in .spellwarden/config.yml"))
    builder.followed.update(link for link, _ in followed)
    builder.above_links.update(link for link, _ in followed[:limit] if link in above)
    return followed[:limit]


def _linked_files(builder: _Builder, linked: Sequence[tuple[str, str]]) -> dict[str, str]:
    """`{linked path: file of the set}` for the files below each followed directory (7.20.4, D40): each regular file `T/r` of the
    set, at every depth, is offered at `L/r`, and is an instruction file there when `format_of(L/r)` names one (the folder's own
    rule). Only instruction files are made: no document, skill, plugin or agent card. A link below `T` is not followed through
    `L`: where its linked path would be an instruction file or a linked instruction directory it is the error `unsafe_path`, else
    nothing. A file of `T` over 10 MiB whose linked path has a format is the error `unreadable` at that path."""
    offered: dict[str, str] = {}
    for link, target in linked:
        prefix = target + "/"
        for path in _under_range(builder, target):
            linked_path = link + "/" + path[len(prefix):]
            if path in builder.links:
                if (instruction_files.format_of(linked_path) is not None
                        or instruction_files.holds_instructions(linked_path)):
                    builder.errors.append(Notice("unsafe_path", linked_path, f"reached through the link `{link}`; a link is "
                                                 "followed one level only: replace it with the file or directory it names"))
            elif path in builder.paths and (format := instruction_files.format_of(linked_path)) is not None:
                if link in builder.above_links and format == instruction_files.format_of(path):
                    continue  # 1.30.0 (C1): it reads the same at its own path, where it is judged once
                offered[linked_path] = path
        for path in sorted(builder.too_large):
            if path.startswith(prefix):
                linked_path = link + "/" + path[len(prefix):]
                if instruction_files.format_of(linked_path) is not None:
                    builder.errors.append(Notice("unreadable", linked_path, _TOO_LARGE))
    return offered


def _agent_cards(builder: _Builder, listed: Sequence[str]) -> list[CardFile]:
    """The agent card files (O4 spec 6.3): every file whose name makes a card and every path of `a2a.cards`, in path order,
    at most `MAX_CARDS` (the error `a2a_cards_limit` counts the rest). A listed path that is not in the file set is the notice
    `file_missing`. 2.3.0: past the limit, those that only the setting `dependency_folders` adds are left out first. A path both
    discovered and listed is one card: `listed` when its name alone would make it only a
    `named` or `legacy_path` card (an unreadable one is then a finding, not a notice), else the form its name gives. A
    `well_known` or `listed` card that cannot be followed or read is a `CardFile` with `read_error` (SW-A2A-018), never an error
    of the run (r1:F2)."""
    forms: dict[str, str] = {}
    for path in sorted({*builder.paths, *builder.links}):
        form = _card_form(path)
        if form is None:
            continue
        if form == "well_known":
            if builder.follow_card(path) or path in builder.card_failures:
                forms[path] = form
        elif _follow_quietly(builder, path):
            forms[path] = form
    for path in dict.fromkeys(listed):
        if not builder.follow_card(path) and path not in builder.card_failures:
            if path in builder.too_large or path in builder.too_large_links:  # the error `unreadable`, not a missing file
                continue
            builder.notices.append(Notice("file_missing", path, "listed in a2a.cards but not in the file set"))
            continue
        if forms.get(path) != "well_known":
            forms[path] = "listed"
    chosen = sorted(forms)
    if len(chosen) > MAX_CARDS:
        builder.errors.append(Notice("a2a_cards_limit", "", f"{len(chosen) - MAX_CARDS} more agent cards were not read: the "
                                     f"scanner checks at most {MAX_CARDS} per run, so the scan is incomplete; leave directories "
                                     "out with `exclude` in .spellwarden/config.yml"))
    cards = []
    for path in sorted(sorted(chosen, key=builder.added.__contains__)[:MAX_CARDS]):
        mark = len(builder.errors)
        failure = builder.card_failures.get(path)
        content = None if failure is not None else builder.read(path)
        if content is None and failure is None and len(builder.errors) > mark:
            failure = (builder.errors[mark].code, builder.errors[mark].message)
        del builder.errors[mark:]  # a card that cannot be read is a finding or a notice, never an error (r0:F2, r1:F2)
        if content is not None:
            cards.append(CardFile(path, forms[path], content))
        elif forms[path] in ("legacy_path", "named"):
            builder.notices.append(Notice("a2a_not_card", path, "not checked as an agent card: cannot be read"))
        else:
            cards.append(CardFile(path, forms[path], b"", failure or ("unreadable", "cannot be read")))
    return cards


def _follow_quietly(builder: _Builder, path: str) -> bool:
    """`builder.follow` for a look-alike name (`legacy_path`, `named`), which other software uses: a link that cannot be
    followed records no error and is not marked followed, so it stays the notice `symlink_skipped` it was in 1.2.1 (r0:F2,
    spec 6.3, invariant 10). A path listed in `a2a.cards` follows the link again and records the error then."""
    if path not in builder.links or path in builder.followed:
        return builder.follow(path)
    mark = len(builder.errors)
    if builder.follow(path):
        return True
    if path in builder.too_large_links:  # its target is repository content left unread: the error stays (1.16.1)
        return False
    del builder.errors[mark:]
    builder.followed.discard(path)
    return False


def _owns(plugin: str, skill: str) -> bool:
    """Whether the local plugin directory `plugin` owns the skill directory `skill`. A plugin at the marketplace root
    (`"."`, r2:F12) owns only the skills of its conventional `skills/` directory, whatever its case: the rest of the
    repository (`.claude/skills/<x>` above all) holds project skills, not the plugin's (r3 nit). A plugin in a
    subdirectory owns every skill under it."""
    if plugin == ".":
        return _fold(skill).startswith("skills/")
    return _under(skill, plugin)


def _under_range(builder: _Builder, directory: str) -> Sequence[str]:
    """The paths and links of the file set under the scan-root directory `directory` (`"."` is all of them), sorted:
    the names starting with `directory/` are one contiguous slice of the sorted universe, ending before `directory0`
    (`0` follows `/`). Reading a package's slice rather than every path keeps a repository with thousands of skills
    from taking minutes (rule growth follow-up, 2026-11-03)."""
    return _slice(builder.universe, directory)


def _slice(keys: Sequence[str], directory: str) -> Sequence[str]:
    if directory == ".":
        return keys
    return keys[bisect.bisect_left(keys, directory + "/"):bisect.bisect_left(keys, directory + "0")]


def _nested_roots(builder: _Builder, directory: str) -> tuple[str, ...]:
    """The skill directories strictly under `directory`, sorted, as `identity.nested_skill_roots(builder.paths, ...)`
    finds them, from the directory's own slice."""
    root = "" if directory == "." else directory
    found = {p.rpartition("/")[0] for p in _under_range(builder, directory) if p in builder.paths and _is_skill_file(p)}
    return tuple(sorted(d for d in found if d != root))


def _inside(directory: str, nested: Collection[str]) -> Callable[[str], bool]:
    """Whether a path is in the package at `directory` and in none of the skills nested in it. A path is under a nested
    root exactly when one of its parent directories is that root, so the test walks the parents (its depth) rather
    than every nested root, and only those below `directory`."""
    inner = frozenset(nested)
    top = 0 if directory == "." else len(directory)

    def inside(path: str) -> bool:
        if not _under(path, directory):
            return False
        head = path
        while inner and (cut := head.rfind("/")) > top:
            head = head[:cut]
            if head in inner:
                return False
        return True

    return inside


_DEPENDENCY_FOLDERS = frozenset(dependency_folders.NAMES)


def _is_added_file(directory: str, only_added: bool, path: str, link: bool) -> bool:
    """2.3.0: `SkillPackage.is_added_file` for the skill or local plugin directory `directory`; `only_added`: only the setting
    `dependency_folders` finds it."""
    if not only_added:
        return True
    parts = (path if directory == "." else path[len(directory) + 1:]).split("/")
    return not _DEPENDENCY_FOLDERS.isdisjoint(parts if link else parts[:-1])


def _member_of(builder: _Builder, directory: str, nested: Sequence[str], only_added: bool) -> Callable[[str], bool]:
    """2.3.0: whether a path is in the package at `directory`: `_inside`, and none of its added files."""
    inside = _inside(directory, nested)
    return lambda path: not (
        path in builder.added and _is_added_file(directory, only_added, path, path in builder.links)) and inside(path)


def _dependency_folder_below(directory: str, path: str, *, itself: bool) -> str | None:
    """2.3.0: the outermost dependency folder on `path` below `directory`, which holds it; with `itself` also `path` itself."""
    parts = path.split("/")
    for count in range(directory.count("/") + 2, len(parts) + itself):
        if parts[count - 1] in _DEPENDENCY_FOLDERS:
            return "/".join(parts[:count])
    return None


def _package(builder: _Builder, directory: str, inside: Callable[[str], bool], what: str,
             judged: Callable[[str], bool] | None = None) -> list[str] | None:
    """The members of a skill package or local plugin directory: its files of the set, with every member link the rules
    of `_Builder.follow` accept followed (its target's bytes are the member's content under the link's path, r2:F6); a
    member link they refuse is an error (`_Builder.member`; since 1.23.0 one whose target leaves the scan root too,
    P6-10 spec 7.7). None, with the item error recorded, when the package is over the limits, judged before any member
    or link target is read: the count with every link, the bytes with the listed size of each target followed. `judged`: whether
    a path is judged with the package, as a member or as an added file (2.3.0); without it only the members are."""
    candidates = _under_range(builder, directory)
    regular = [p for p in candidates if p in builder.paths and inside(p)]
    pending = [p for p in candidates if p in builder.links and p not in builder.paths and inside(p)]
    count = len(regular) + len(pending)
    size = sum(builder.entries[p].size for p in regular if not document_name(p))
    documents = sum(builder.entries[p].size for p in regular if document_name(p))  # r1:F5: a bound of their own
    if _too_large(builder, directory, count, size, what, documents):
        return None
    judged = judged or inside
    resolved = {link: resolution for link in pending if (resolution := builder.member(link, inside, judged)) is not None}
    targets = {link: r.target for link, r in resolved.items() if r.target is not None}
    size += sum(builder.entries[t].size for t in targets.values() if not document_name(t))
    documents += sum(builder.entries[t].size for t in targets.values() if document_name(t))
    if _too_large(builder, directory, count, size, what, documents):
        return None
    from spellwarden_cli.lockfile import LOCK_PATH  # lockfile imports this module

    # Only a link to the lock is left out of the lock hash (it would hash the lock into itself); a link to the settings
    # or the baseline is package content like any other file it reaches (r4:R4-3).
    for link, target in targets.items():
        if builder.adopt(link, target) and target == LOCK_PATH:
            builder.own[link] = target
    return [p for p in candidates if p in builder.paths and inside(p)]


def _directory_links(builder: _Builder, directory: str, inside: Callable[[str], bool]) -> dict[str, bytes]:
    """1.29.0 (spec 5.16, D18): the member links of the package at `directory` that `_Builder.member` kept as links to a directory
    the scan reads, link path -> target text: the package's `links`, hashed into its lock item, so re-pointing one makes the lock
    stale."""
    return {path: builder.directory_links[path].text or b"" for path in _under_range(builder, directory)
            if path in builder.directory_links and inside(path)}


def _link_directories(builder: _Builder, directory: str, inside: Callable[[str], bool]) -> dict[str, str]:
    """1.30.1 (engine 1.30.1 spec 5.1.4): the keys of `_directory_links` with the directory each names (`_Resolution.directory`,
    a scan-root path), as discovery resolved it."""
    return {path: builder.directory_links[path].directory or "" for path in _under_range(builder, directory)
            if path in builder.directory_links and inside(path)}


def _too_large(builder: _Builder, directory: str, count: int, size: int, what: str, documents: int = 0) -> bool:
    """A package over the `ArchiveLimits` totals (spec 6.5) is the item error `package_too_large`, judged from
    the listing's sizes before any member is read. Since 1.34.0 (r1:F5, D67 extended) `size` holds the files without a document
    name and `documents` those with one, which count against `containers.DOCUMENTS_MAX` instead of the 50 MiB."""
    over = package_over(count, size, documents, DEFAULT_LIMITS.max_files, DEFAULT_LIMITS.max_uncompressed)
    if over is None:
        return False
    if not documents:  # the words of 1.33.0 for a package without documents
        over = f"{count} files and {size} bytes is over the limits ({DEFAULT_LIMITS.max_files} files, " \
               f"{DEFAULT_LIMITS.max_uncompressed // 2**20} MiB)"
    builder.errors.append(Notice("package_too_large", directory, f"{what} of {over}"))
    return True


def _read_all(builder: _Builder, files: list[str]) -> dict[str, bytes]:
    read: dict[str, bytes] = {}
    for path in files:
        content = builder.read(path)
        if content is not None:
            read[path] = content
    return read


def _on_disk_path(root: str, path: str) -> str:
    return os.path.join(root, *path.split("/"))


def _caches(builder: _Builder, directory: str, inside: Callable[[str], bool]) -> dict[str, bytes] | None:
    """1.33.0 (skill recall spec 7.9): the unlisted caches of the skill at `directory` (`FileSet.caches`) that are `inside` its
    package, read as members are; one over `FILE_MAX` is the error `unreadable` (agent content left unread, docs/limits.md).
    Verification r7 AA13: the caches have package limits of their own (2,000 files, 50 MiB), judged from the listing's sizes
    before any cache is read: None, with the error `package_too_large`, past them. Their own, not the members' limits shared:
    a skill that vendors 1,500 Python files and holds their caches stays within the limits it had on 1.32.0. 2.3.0: those among
    the added files of the skill are not `inside`: they are judged, and counted, with its other added files."""
    # by directory and then by name, the order of `FileSet.caches`
    mine = sorted(filter(inside, _slice(builder.cache_universe, directory)), key=lambda path: path.rpartition("/"))
    own = [builder.caches[path] for path in mine if path in builder.caches]
    if own and _too_large(builder, directory, len(own), sum(entry.size for entry in own),
                          "skill package's set of compiled Python caches, counted apart from its files,"):
        return None
    builder.errors.extend(_large_cache(path) for path in mine if path not in builder.caches)
    read: dict[str, bytes] = {}
    for entry in own:
        # verification r2, V1: a cache reached through a link is judged at the link's path and read from its target
        content = builder.read(builder.fileset.cache_targets.get(entry.path, entry.path))
        if content is not None:
            read[entry.path] = content
    return read


def _large_cache(path: str) -> Notice:
    return Notice("unreadable", path, f"larger than {FILE_MAX // 2**20} MiB; not read, so the scan is incomplete: delete the "
                                      "compiled file, or leave it out with `exclude` in .spellwarden/config.yml")


# verification r7 AA13: a skill discovery did not read because the time limit had passed
_SKILL_TIME = ("the scan's time limit was reached before this skill was read; it was not judged, so the scan is incomplete: "
               "split the content, leave a file out with `exclude` in .spellwarden/config.yml, or raise --time-limit")


def _skills(builder: _Builder, plugin_of_dir: dict[str, str], deadline: Deadline | None = None,
            selected: Callable[[str], bool] | None = None,
            left_out: Callable[[str], bool] | None = None) -> tuple[list[SkillPackage], list[SkillPackage]]:
    """The skill packages of the set, and `Discovery.usual_skills`. Verification r7 AA13: the deadline is read before each skill
    is read and again after its files and caches are read; a skill not read in time is the item error `time_limit`, as the
    engine words it.

    2.3.0: `alone` is a skill that only the setting `dependency_folders` finds. Two sets of nested skills: every one of them is
    judged by itself (`apart`), and `nested` holds those that are out of the package. For a skill that is found without the
    setting these are the ones found without it too, so its package is the same; for one that is not, the ones that lie in no
    dependency folder of its own. The skills found without the setting are read first, and what only the setting reads has
    budgets of its own, so that neither takes anything from them. What a scan without the setting reads in the folders of a skill,
    and no skill here holds, stays with that skill (`_Readers.around`)."""
    entries = builder.entries
    skill_files = [path for path in builder.paths if _is_skill_file(path)]
    directories = {posixpath.dirname(path) or "." for path in skill_files}
    only_added = directories - {posixpath.dirname(path) or "." for path in skill_files if path not in builder.added}
    packages: list[SkillPackage] = []
    readers = _Readers(builder, deadline, selected, left_out or (lambda _folder: False))
    for directory in sorted(directories, key=lambda one: (one in only_added, one)):
        if deadline is not None and deadline.expired():
            builder.errors.append(Notice("time_limit", directory, _SKILL_TIME))
            continue
        alone, every = directory in only_added, _nested_roots(builder, directory)
        nested = tuple(one for one in every
                       if one not in only_added or alone and not _is_added_file(directory, True, one, link=True))
        before = len(builder.errors)
        inside, apart = _member_of(builder, directory, nested, alone), _inside(directory, every)
        members = _package(builder, directory, inside, "skill package", apart)
        if members is None:
            continue
        caches = _caches(builder, directory, lambda path, apart=apart, inside=inside: apart(path) and inside(path))
        if caches is None:
            continue
        files = _read_all(builder, members)
        if len(builder.errors) != before:
            continue  # an unreadable member makes the skill an item error, not a partial scan
        # 2.3.0: of the links among its added files, one that is an instruction file by its path is followed as a member is
        for path in _slice(builder.added_universe, directory):
            if (path in builder.links and path not in builder.followed and apart(path) and not inside(path)
                    and any(_reading(builder, path))):
                _follow_quietly(builder, path)
        added = [path for path in (*_under_range(builder, directory), *_slice(builder.cache_universe, directory))
                 if path in builder.added and apart(path) and not inside(path)]
        builder.errors.extend(_large_cache(path) for path in added if path in builder.large_caches)
        closed = readers.closed(directory, files, frozenset(every), added, alone)
        caches = {**caches, **closed.files}
        if deadline is not None and deadline.expired():
            builder.errors.append(Notice("time_limit", directory, _SKILL_TIME))
            continue
        on_disk, times = _on_disk(builder, directory, files, caches)
        owners = [d for d in plugin_of_dir if _owns(d, directory)]
        plugin = plugin_of_dir[max(owners, key=lambda d: 0 if d == "." else len(d))] if owners else None
        # the root skill is "." and never the checkout directory's name: a lock and a report must not depend on where
        # the repository sits on disk (r0:F4)
        name = posixpath.basename(directory) if directory != "." else "."
        # one skill file per directory: two names that fold alike are a `case_collision` and left out of the set
        variant = next((p for p in members if posixpath.dirname(p) == directory and _is_loaded_variant(p)), None)
        vendored = readers.vendored(directory, frozenset(every), added, alone, closed)
        packages.append(SkillPackage(directory, name, files, frozenset(p for p in members if entries[p].executable), plugin,
                                     links=_directory_links(builder, directory, inside),
                                     directories=_link_directories(builder, directory, inside),
                                     variant=variant, own=frozenset(p for p in members if p in builder.own), nested=nested,
                                     targets=frozenset(builder.targets[p] for p in members if p in builder.targets),
                                     caches=caches, on_disk=on_disk, source_times=times, vendored=vendored,
                                     closed=frozenset(closed.files), added=alone))
    packages.sort(key=lambda skill: skill.path)
    return readers.around(packages)


def _on_disk(builder: _Builder, directory: str, files: Collection[str],
             caches: Collection[str]) -> tuple[frozenset[str], dict[str, int]]:
    """`SkillPackage.on_disk` and `source_times` of the skill at `directory` with these members and caches. Spec 3 (R-SHIP), the
    table of spec 7.8: in git mode an untracked member and every unlisted cache are on disk; outside git every file ships, except
    inside an installed-skill location (D34), where every file is on disk."""
    fileset = builder.fileset
    if fileset.git_listed:
        shipped = {path for path in caches if path in builder.caches and builder.caches[path].tracked}  # V1: a tracked link
        on_disk = frozenset(p for p in caches if p not in shipped) | frozenset(p for p in files if not builder.entries[p].tracked)
    elif inside_installed(directory, fileset.installed):
        on_disk = frozenset(files) | frozenset(caches)
    else:
        on_disk = frozenset()
    return on_disk, source_times([path for path in on_disk if path.lower().endswith(".pyc")], [*files, *caches],
                                 functools.partial(_on_disk_path, fileset.root))


class _Readers:
    """The two readings of the folders of a skill that no listing enters (`closed_folders`, `dependency_folders`), with their
    budgets for the whole scan. `selected` is None where neither is made, as for a lock file."""

    def __init__(self, builder: _Builder, deadline: Deadline | None, selected: Callable[[str], bool] | None,
                 left_out: Callable[[str], bool]) -> None:
        self.builder, self.fileset, self.deadline = builder, builder.fileset, deadline
        self.selected, self.left_out = selected, left_out
        self.opened = frozenset(self.fileset.opened_dirs)
        self.behind: dict[str, str] = {}  # see `_behind_links`: the files of the skill at hand, with their own paths
        self.unread = self.fileset.added_unread | (builder.added & builder.large_caches)
        # 2.3.0: the second of each pays for what only the setting `dependency_folders` reads
        self.looked, self.looked_further = closed_folders.Budget(), closed_folders.Budget()
        self.budget, self.further = dependency_folders.Budget(), dependency_folders.Budget()
        # and it has to end when half of the time that is left now is over, the search for hidden payloads after it at three
        # quarters: the rest is for the skills' own files, which are still to be judged
        self.half = self.most = deadline
        if deadline is not None and self.opened:
            now = deadline.clock()
            self.half, self.most = (replace(deadline, at=now + (deadline.at - now) * part) for part in (0.5, 0.75))

    def _place(self, directory: str) -> tuple[str, str]:
        return (_on_disk_path(self.fileset.root, directory), directory) if directory != "." else (self.fileset.root, "")

    def _is_top(self, directory: str) -> bool:
        return directory == "." and self.fileset.git_listed and not self.fileset.repo_prefix

    def _reads_further(self, directory: str, added: Sequence[str], alone: bool) -> bool:
        return alone or bool(added) or bool(_slice(self.fileset.opened_dirs, directory))

    def _known(self, added: Collection[str]) -> Callable[[str], bool]:
        """Whether the listing speaks for a path: it is judged where it is listed, or an error or the settings say why it is not.
        Not so for `added`, the skill's added files, which these readings are to judge, but for the documents over `FILE_MAX`."""
        listed, unread = self.builder.paths, self.unread
        mine = frozenset(added) - self.fileset.documents - unread
        return lambda path: path not in mine and (path in listed or path in unread)

    def closed(self, directory: str, files: Mapping[str, bytes], nested: frozenset[str], added: Sequence[str],
               alone: bool) -> closed_folders.Read:
        """2.2.0: what every rule judges besides the skill's own `files`. `added` are the paths of its added files."""
        fileset = self.fileset
        self.behind = {}
        if self.selected is None or fileset.index is not None:  # `--staged` judges the index
            return closed_folders.Read()
        known = self._known(added)
        return closed_folders.read(
            *self._place(directory), files, self.looked_further if alone else self.looked, root=fileset.root, known=known,
            selected=self.selected, left_out=self.left_out, nested=nested.__contains__,
            deadline=self.half if self._reads_further(directory, added, alone) else self.deadline, top=self._is_top(directory),
            opened=self.opened.__contains__, added_budget=self.looked_further,
            added=[*(path for path in added if self._is_file(path) and not known(path)),
                   *self._behind_links(directory, nested, added)])

    def _behind_links(self, directory: str, nested: Collection[str], added: Sequence[str]) -> list[str]:
        """The files that the links among `added`, the added files of the skill, lead to and that are not judged with this skill
        at their own path, as they lie in a folder beside it or in a skill of their own: each by its path behind the link, where
        what runs the package finds it, and once, behind the first link to it whose path the settings keep. A link that ends at
        nothing the listing holds is refused: one of `added` by `_opened_link`, and one behind it here, since its own path says
        nothing of this skill."""
        builder, own = self.builder, _inside(directory, nested)
        selected = self.selected or (lambda _path: True)
        found: dict[str, str] = {}
        taken: set[str] = set()
        looks = closed_folders.MAX_ENTRIES
        first = {path for path in added if path in builder.links and path not in builder.paths}
        waiting = sorted(first, reverse=True)
        while waiting and len(found) <= closed_folders.MAX_FILES:  # past that the reading ends with an error
            link = waiting.pop()
            end = builder.real_end(link)
            if end.path is None or not end.read:
                if link not in first and not (end.path is None and _is_linked_interpreter(link)):
                    builder.errors.append(_behind_refused(link, end))
                continue
            if own(end.path):
                continue
            if end.path in builder.entries:
                found[link] = end.path
                continue
            inside = [path for keys in (builder.universe, builder.cache_universe, builder.dropped)
                      for path in _slice(keys, end.path or ".")]
            looks -= len(inside)
            if looks < 0:
                builder.errors.append(Notice("unreadable", link, "the links in the dependency folders of the skill lead to more "
                                             f"than {closed_folders.MAX_ENTRIES:,} files; {_LINK_WAY_OUT}"))
                break
            for path in sorted(set(inside).difference(taken), reverse=True):
                behind = f"{link}/{path[len(end.path) + 1:] if end.path else path}"
                if own(path) or not selected(behind) or self.left_out(behind):
                    continue
                taken.add(path)
                if path in builder.links and path not in builder.entries:
                    waiting.append(behind)
                else:
                    found[behind] = path
        self.behind = found
        return sorted(found)

    def _judged(self, directory: str, nested: Collection[str], files: Collection[str]) -> Callable[[str, str], bool] | None:
        """Of a file behind a link in a dependency folder, by its path there and its place on the disk: whether every rule judges
        it with the skill in `directory`, of whose closed folders `files` are judged, or it is the interpreter of an environment.
        None when nothing lies behind such a link."""
        if not self.behind:
            return None
        builder, own = self.builder, _inside(directory, nested)
        ends = {end for path, end in self.behind.items() if path in files}

        def judged(path: str, place: str) -> bool:
            if path in files:
                return True
            real, top = distant_links.real(place), builder.real_top or ""
            if not dependency_folders.inside(real, top):
                return _is_linked_interpreter(path)
            end = os.path.relpath(real, top).replace(os.sep, "/")
            return end in ends or own(end) and self._is_file(end)
        return judged

    def _is_file(self, path: str) -> bool:
        return path in self.builder.paths or path in self.builder.caches

    def vendored(self, directory: str, nested: frozenset[str], added: Sequence[str], alone: bool,
                 closed: closed_folders.Read) -> dict[str, bytes]:
        """1.49.0: what `dependency_folders` reads of the skill at `directory`. `--staged` judges the index, which lists every
        file. The folder of a skill that is the top of a git work tree is the project's own (`dependency_folders.unread`).
        2.3.0: every rule judges the added files, so this reads what their links lead to, and the files too when `closed`, the
        reading before it, came to a limit."""
        builder, fileset = self.builder, self.fileset
        if self.selected is None or fileset.index is not None:
            return {}
        known = self._known(added if closed.ended else ())
        deadline = self.most if self._reads_further(directory, added, alone) else self.deadline
        judged = self._judged(directory, nested, closed.files)
        if self._is_top(directory):
            builder.notices.extend(closed.notices(dependency_folders.unread(fileset.root, known, self.left_out,
                                                                            nested.__contains__, deadline,
                                                                            self.opened.__contains__, judged)))
            builder.errors.extend(closed.errors)
            return {}
        found = dependency_folders.read(*self._place(directory), self.further if alone else self.budget,
                                        root=fileset.root, known=known, selected=self.selected, left_out=self.left_out,
                                        nested=nested.__contains__, deadline=deadline, opened=self.opened.__contains__,
                                        judged=judged)
        builder.notices.extend(closed.notices(found.notices))
        builder.errors.extend((*found.errors, *closed.unsaid(found.errors)))
        return {path: content for path, content in found.files.items() if path not in closed.files}

    def around(self, skills: list[SkillPackage]) -> tuple[list[SkillPackage], list[SkillPackage]]:
        """2.3.0: `skills`, and as a scan without the setting `dependency_folders` judges them (`usual`) those that it finds too
        and that are not the same there. What that scan reads and none of `skills` holds goes to the skill around it: a skill that
        only the setting finds can be an error or be read in part, and what differs from another name only in case, or lies behind
        a link that is refused, is in no skill."""
        if self.selected is None or self.fileset.index is not None or not self.opened:
            return skills, []
        judged = {path for skill in skills for path in (*skill.files, *skill.caches)}
        searched = {path for skill in skills for path in skill.vendored}
        budgets = closed_folders.Budget(), dependency_folders.Budget()
        usual = {skill.path: self.usual(skill, *budgets) for skill in skills
                 if not skill.added and self.builder.has_added(skill.path)}
        skills = [self._with_the_rest(skill, usual[skill.path], judged, searched) if skill.path in usual else skill
                  for skill in skills]
        return skills, [usual[skill.path] for skill in skills if skill.path in usual
                        and (usual[skill.path].caches != skill.caches or usual[skill.path].vendored != skill.vendored)]

    def usual(self, skill: SkillPackage, looked: closed_folders.Budget, budget: dependency_folders.Budget) -> SkillPackage:
        """2.3.0: `skill` as a scan without the setting judges it: both readings are made as that scan makes them, which knows
        of no skill in a folder it does not list. They have budgets of their own. What they cannot read is no news: this scan was
        to read the same files, and has the error."""
        builder = self.builder

        def known(path: str) -> bool:
            return path in self.unread or path in builder.paths and path not in builder.added

        given = {"root": self.fileset.root, "known": known, "selected": self.selected, "left_out": self.left_out,
                 "nested": frozenset(skill.nested).__contains__, "deadline": self.most}
        place, top = self._place(skill.path), self._is_top(skill.path)
        closed = closed_folders.read(*place, skill.files, looked, top=top, **given).files
        scripts = {} if top else dependency_folders.read(*place, budget, **given).files
        own = {path: content for path, content in skill.caches.items() if path not in skill.closed}
        return self._with_folders(skill, {**own, **closed}, frozenset(closed),
                                  {path: content for path, content in scripts.items() if path not in closed})

    def _with_the_rest(self, skill: SkillPackage, usual: SkillPackage, judged: Collection[str],
                       searched: Collection[str]) -> SkillPackage:
        more = {path: usual.caches[path] for path in usual.closed if path not in judged}
        scripts = {path: content for path, content in usual.vendored.items() if path not in judged and path not in searched}
        if not more and not scripts:
            return skill
        return self._with_folders(skill, {**skill.caches, **more}, skill.closed | more.keys(), {
            **scripts, **{path: content for path, content in skill.vendored.items() if path not in more}})

    def _with_folders(self, skill: SkillPackage, caches: dict[str, bytes], closed: frozenset[str],
                      vendored: dict[str, bytes]) -> SkillPackage:
        on_disk, times = _on_disk(self.builder, skill.path, skill.files, caches)
        return replace(skill, caches=caches, on_disk=on_disk, source_times=times, vendored=vendored, closed=closed)


def _items(builder: _Builder, skills: list[SkillPackage], plugin_items: list[Item],
           code_documents: Sequence[ConfigDocument] = ()) -> list[Item]:
    items = [Item("skill", skill.path, skill.name, skill.plugin, on_disk=len(skill.on_disk), unlisted=len(skill.caches))
             for skill in skills]
    items.extend(plugin_items)
    for path, document in builder.documents.items():
        owner = builder.owners.get(path)
        items.append(Item(_ITEM_KIND[document.kind], path, posixpath.basename(path), owner))
        for server in document.servers:
            items.append(Item("mcp-server", f"{path}#{server.name}", server.name, owner))
    for path, listing in builder.listings.items():  # 1.20.0 (7.8): Codex's entries, covered by the document's lock hash
        owner = builder.owners.get(path)
        items.extend(Item(entry.kind, entry.path, entry.name, owner) for entry in listing.entries)
    for document in code_documents:  # 1.31.0 (spec 6.5): a server declared in framework code; the source file is no item
        items.extend(Item("mcp-server", f"{document.path}#{server.name}", server.name) for server in document.servers)
    return sorted(items, key=lambda item: (item.kind, item.path))


def _facts(builder: _Builder) -> dict[str, dict]:
    """The facts of the `[plugins]` and `[marketplaces]` entries of each `.codex/config.toml` read (Engine 1.20.0: scan selection,
    7.8), as `scan --user` gives them: a marketplace's reduced source URL, or its local source as the file wrote it; a plugin's
    `marketplace_item` when the same file lists that marketplace."""
    facts: dict[str, dict] = {}
    for path, listing in builder.listings.items():
        listed = {entry.path for entry in listing.entries}
        for entry in listing.entries:
            if entry.kind == "marketplace":
                source = entry.facts.get("source_url") or entry.facts.get("source_path")
                facts[entry.path] = {"source": source} if source else {}
            elif entry.facts.get("marketplace"):
                item = f"{path}#marketplaces.{entry.facts['marketplace']}"
                facts[entry.path] = {"marketplace_item": item} if item in listed else {}
    return facts


__all__ = ["Discovery", "InstructionFile", "Item", "PluginDir", "SkillPackage", "discover"]
